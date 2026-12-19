package engine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

const (
	// maxDatagram is the largest UDP datagram.
	maxDatagram = 1<<16 - 1
	// sendHeadroom is the room, in bytes, magicsock needs ahead of a datagram it
	// sends, for the Geneve header of a direct send.
	sendHeadroom = 8
	// receiveSlabBytes is the space one receive batch has for its datagrams.
	receiveSlabBytes = 2 * maxDatagram
)

// DirectPacketLimit is 1500 minus the IPv6 (40) and UDP (8) headers.
// IPv4 permits 1472, but pinned quic-go caps packets at this common limit.
// Magicsock strips our eight bytes of headroom on direct UDP sends.
const DirectPacketLimit = 1452

// Counters are cumulative from socket creation, including establishment.
// Relayed includes both received media packets and successful media sends, even
// when the relay drops those sends before delivery. Disco frames are excluded.
// The JSON tags keep the names the fields had before they were renamed.
type Counters struct {
	UDP4        uint64 `json:"udp4"`
	UDP6        uint64 `json:"udp6"`
	Relayed     uint64 `json:"derp"`
	RelayedSent uint64 `json:"derp_sent"`

	UnknownSourceDrops uint64 `json:"lazy_drops"`
	RelayedDrops       uint64 `json:"derp_drops"`

	GSOEnabled           bool    `json:"gso_enabled"`
	BindSends            uint64  `json:"bind_sends"`
	SendDatagrams        uint64  `json:"send_datagrams"`
	MeanDatagramsPerSend float64 `json:"mean_datagrams_per_bind_send"`
	// Receive batches and their mean include only datagrams admitted to ReadFrom
	// or to a subscriber.
	ReceiveBatches               uint64  `json:"receive_batches"`
	MeanDatagramsPerReceiveBatch float64 `json:"mean_datagrams_per_receive_batch"`
}
type incomingBatch struct {
	slab      []byte
	packets   []conn.ReceivedPacket
	addresses []net.Addr
	count     int
}

// packetConn borrows receive slabs until ReadFrom copies each datagram. There
// is no unbounded queue and no user-space congestion drop.
type packetConn struct {
	bind               conn.Bind
	relayedDataAllowed func(protocol.NodeKey) bool
	mu                 sync.Mutex
	peers              map[key.NodePublic]conn.Endpoint
	reverse            map[conn.Endpoint]net.Addr
	counts             Counters
	receiveDatagrams   uint64
	gso                bool

	queue         chan *incomingBatch
	readErrors    chan error
	readMu        sync.Mutex
	current       *incomingBatch
	next          int
	closed        chan struct{}
	isClosed      atomic.Bool
	once          sync.Once
	workers       sync.WaitGroup
	readDeadline  atomic.Pointer[time.Time]
	writeDeadline time.Time
	wake          chan struct{}
	pool          sync.Pool

	// subscriber, when set, takes each admitted datagram on the receive worker
	// that read it, and ReadFrom gets none. Only a client transport sets it,
	// through ClientPacketConn. subscribing holds the read side while a worker
	// delivers, and a detach takes the write side, which waits for those workers,
	// and clears the subscriber while it holds it.
	// subChange is closed and replaced, under mu, when the subscriber changes, so
	// a worker parked on queue looks again.
	subscriber  atomic.Pointer[packetSubscription]
	subscribing sync.RWMutex
	subChange   chan struct{}
}

// packetSubscription is the pair of callbacks a QUIC transport gives the receive
// workers.
type packetSubscription struct {
	deliver func(data []byte, addr net.Addr)
	onErr   func(error)
}

// receiveKind says which transport a bind receive function reads.
type receiveKind uint8

const (
	receiveUDP4 receiveKind = iota
	receiveUDP6
	receiveDERP
)

// receiveKinds maps the receive function names magicsock reports through
// ReceiveNames to a kind each. It accepts exactly one ReceiveIPv4, one
// ReceiveIPv6 and one ReceiveDERP, in any order, and refuses every other
// set, so that a bind with several sockets per family, or a name it does not
// know, fails closed instead of being classified by position.
func receiveKinds(names []string) ([]receiveKind, error) {
	kinds := make([]receiveKind, len(names))
	var seen [3]bool
	for i, name := range names {
		var kind receiveKind
		switch name {
		case "ReceiveIPv4":
			kind = receiveUDP4
		case "ReceiveIPv6":
			kind = receiveUDP6
		case "ReceiveDERP":
			kind = receiveDERP
		default:
			return nil, fmt.Errorf("bind receive function %q is unknown; want ReceiveIPv4, ReceiveIPv6 and ReceiveDERP once each", name)
		}
		if seen[kind] {
			return nil, fmt.Errorf("bind receive function %q appears twice; want ReceiveIPv4, ReceiveIPv6 and ReceiveDERP once each", name)
		}
		seen[kind] = true
		kinds[i] = kind
	}
	if len(names) != len(seen) {
		return nil, fmt.Errorf("bind has %d receive functions %q; want ReceiveIPv4, ReceiveIPv6 and ReceiveDERP once each", len(names), names)
	}
	return kinds, nil
}

// newNamedPacketConn consumes the bind's receive functions, each classified by
// the name at the same index of names. The relayed-data gate applies to the
// function named ReceiveDERP, wherever it sits. It refuses names that are not
// exactly one of each of the three. Close owns the bind.
func newNamedPacketConn(b conn.Bind, fns []conn.ReceiveFunc, names []string, allow func(protocol.NodeKey) bool) (*packetConn, error) {
	if len(fns) != len(names) {
		return nil, fmt.Errorf("bind has %d receive functions and %d names", len(fns), len(names))
	}
	kinds, err := receiveKinds(names)
	if err != nil {
		return nil, err
	}
	return startPacketConn(b, fns, kinds, allow), nil
}

// startPacketConn starts one receive worker per function, reading the kind
// from kinds at the same index.
func startPacketConn(b conn.Bind, fns []conn.ReceiveFunc, kinds []receiveKind, allow func(protocol.NodeKey) bool) *packetConn {
	p := &packetConn{bind: b, relayedDataAllowed: allow, peers: map[key.NodePublic]conn.Endpoint{}, reverse: map[conn.Endpoint]net.Addr{}, queue: make(chan *incomingBatch), readErrors: make(chan error, 1), closed: make(chan struct{}), wake: make(chan struct{}), subChange: make(chan struct{})}
	p.pool.New = func() any { b := make([]byte, maxDatagram+sendHeadroom); return &b }
	for i, fn := range fns {
		p.workers.Add(1)
		go p.receive(kinds[i], fn)
	}
	return p
}
func (p *packetConn) receive(kind receiveKind, fn conn.ReceiveFunc) {
	defer p.workers.Done()
	// The reader accepts a new batch only after copying its current batch.
	// Once a send on the unbuffered queue completes, this worker's previous
	// slab is free. Two slabs therefore overlap receive and copy without a
	// separate release handshake, including when other workers interleave.
	var ring [2]incomingBatch
	for i := range ring {
		ring[i] = incomingBatch{slab: make([]byte, receiveSlabBytes), packets: make([]conn.ReceivedPacket, p.bind.BatchSize()), addresses: make([]net.Addr, p.bind.BatchSize())}
	}
	next := 0
	for {
		batch := &ring[next]
		n, err := fn(batch.slab, batch.packets)
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
			}
			select {
			case p.readErrors <- err:
			default:
			}
			p.forwardReadError()
			return
		}
		batch.count = 0
		p.mu.Lock()
		for _, packet := range batch.packets[:n] {
			// magicsock blanks Size on consumed control packets, but can
			// leave the previous endpoint and offset in the slot.
			if packet.Size == 0 {
				continue
			}
			switch kind {
			case receiveUDP4:
				p.counts.UDP4++
			case receiveUDP6:
				p.counts.UDP6++
			case receiveDERP:
				p.counts.Relayed++
			}
			addr, known := p.reverse[packet.Endpoint]
			drop := false
			if !known {
				p.counts.UnknownSourceDrops++
				drop = true
			}
			if kind == receiveDERP && (p.relayedDataAllowed == nil || !p.relayedDataAllowed(addrKey(addr))) {
				p.counts.RelayedDrops++
				drop = true
			}
			if !drop {
				batch.packets[batch.count] = packet
				batch.addresses[batch.count] = addr
				batch.count++
			}
		}
		if batch.count > 0 {
			p.counts.ReceiveBatches++
			p.receiveDatagrams += uint64(batch.count)
		}
		p.mu.Unlock()
		if batch.count == 0 {
			continue
		}
		if p.handOff(batch) {
			next ^= 1
		}
	}
}

// handOff gives a filtered batch to the subscriber, or else to ReadFrom through
// the queue. It reports whether the batch went through the queue: only then is
// the slab held by a reader, so only then the worker moves to its other slab.
func (p *packetConn) handOff(batch *incomingBatch) (queued bool) {
	for {
		if sub := p.subscriber.Load(); sub != nil {
			if p.deliverTo(sub, batch) {
				return false
			}
			continue
		}
		// Take the change channel, then look at the subscriber again: a subscriber
		// that attaches after this look closes the channel taken here.
		p.mu.Lock()
		changed := p.subChange
		p.mu.Unlock()
		if p.subscriber.Load() != nil {
			continue
		}
		select {
		case p.queue <- batch:
			return true
		case <-changed:
		case <-p.closed:
			// Drop the batch and keep receiving until the bind reports closure.
			// magicsock's Bind.Close sends a sentinel into a one-slot DERP
			// channel while holding its mutex, so it still needs a consumer.
			return false
		}
	}
}

// deliverTo hands every datagram of the batch to sub, outside p.mu, and reports
// false when sub was detached or replaced before it could. Each deliver call
// copies the datagram, so the slab is free as soon as this returns.
func (p *packetConn) deliverTo(sub *packetSubscription, batch *incomingBatch) bool {
	p.subscribing.RLock()
	defer p.subscribing.RUnlock()
	if p.subscriber.Load() != sub {
		return false
	}
	for i := range batch.count {
		sub.deliver(batch.packets[i].Bytes(batch.slab), batch.addresses[i])
	}
	return true
}

// forwardReadError moves a stored read error to the subscriber, if there is one.
// The worker that stores an error and the attach that stores a subscriber each
// call it after their store, so the error reaches onErr whichever came first,
// and the channel receive makes it reach onErr once. It runs inside the
// subscription, like a deliver call: a detach waits for it, and an error is
// taken from the channel only while a subscriber is attached to receive it.
func (p *packetConn) forwardReadError() {
	p.subscribing.RLock()
	defer p.subscribing.RUnlock()
	sub := p.subscriber.Load()
	if sub == nil {
		return
	}
	select {
	case err := <-p.readErrors:
		sub.onErr(err)
	default:
	}
}

// notifySubscriber gives err to the attached subscriber, if there is one, inside
// the subscription as forwardReadError does.
func (p *packetConn) notifySubscriber(err error) {
	p.subscribing.RLock()
	defer p.subscribing.RUnlock()
	if sub := p.subscriber.Load(); sub != nil {
		sub.onErr(err)
	}
}

// subscribingConn is the packet conn of a QUIC client transport. Its type is the
// opt-in: the plain packetConn has no SubscribePackets, so a server transport on
// Engine.PacketConn keeps reading through ReadFrom.
type subscribingConn struct{ *packetConn }

// SubscribePackets attaches deliver and onErr to the receive workers. It reports
// false when another subscriber is attached or the conn is closed. It does not
// wait for running workers, because the caller may hold locks that a delivering
// worker waits for. A read error stored before the attach reaches onErr from this
// call, which is safe because onErr only queues; the hand-off takes only the read
// side of the subscription, so it waits only behind another subscriber's detach
// that is already running. Close also gives onErr
// net.ErrClosed. unsubscribe detaches, then returns after every running deliver
// and onErr call has returned; none starts after it.
func (c subscribingConn) SubscribePackets(deliver func(data []byte, addr net.Addr), onErr func(error)) (unsubscribe func(), ok bool) {
	p := c.packetConn
	sub := &packetSubscription{deliver: deliver, onErr: onErr}
	p.mu.Lock()
	if p.isClosed.Load() || p.subscriber.Load() != nil {
		p.mu.Unlock()
		return nil, false
	}
	p.subscriber.Store(sub)
	p.signalSubscriptionChange()
	p.mu.Unlock()
	p.forwardReadError()
	return func() {
		// The write side is granted only after every deliver and onErr call that
		// holds the read side has returned, and the detach happens inside it, so a
		// call that takes the read side later sees the subscriber already gone.
		// p.mu nests inside the write side. Nothing takes the read side while
		// holding p.mu: deliverTo, forwardReadError and notifySubscriber take the
		// read side and never p.mu, and an attach or Close drops p.mu before it
		// takes the read side. So no cycle forms. A deliver call that blocks only
		// delays this wait, as it did before the detach moved inside the lock.
		p.subscribing.Lock()
		defer p.subscribing.Unlock()
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.subscriber.Load() == sub {
			p.subscriber.Store(nil)
			p.signalSubscriptionChange()
		}
	}, true
}

// signalSubscriptionChange wakes the workers parked on queue so that each looks
// at the subscriber again. The caller holds p.mu.
func (p *packetConn) signalSubscriptionChange() {
	close(p.subChange)
	p.subChange = make(chan struct{})
}

// setPeers replaces both pointer-to-address attribution and outbound handles.
func (p *packetConn) setPeers(peers map[key.NodePublic]conn.Endpoint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.peers = make(map[key.NodePublic]conn.Endpoint, len(peers))
	p.reverse = make(map[conn.Endpoint]net.Addr, len(peers))
	// Cache boxed addresses so ReadFrom reuses the same net.Addr value.
	for k, ep := range peers {
		p.peers[k] = ep
		p.reverse[ep] = Addr{Key: nodeKey(k)}
	}
}

// Counters returns a consistent snapshot without resetting any counter.
func (p *packetConn) Counters() Counters {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := p.counts
	counts.GSOEnabled = p.gso
	if counts.BindSends > 0 {
		counts.MeanDatagramsPerSend = float64(counts.SendDatagrams) / float64(counts.BindSends)
	}
	if counts.ReceiveBatches > 0 {
		counts.MeanDatagramsPerReceiveBatch = float64(p.receiveDatagrams) / float64(counts.ReceiveBatches)
	}
	if sender, ok := p.bind.(interface{ DERPDataSent() int64 }); ok {
		counts.RelayedSent = uint64(sender.DERPDataSent())
		counts.Relayed += counts.RelayedSent
	}
	return counts
}

// ReadFrom copies one admitted datagram, respecting closure and deadlines.
func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	for {
		if p.isClosed.Load() {
			return 0, nil, net.ErrClosed
		}
		deadline := p.readDeadline.Load()
		if deadline != nil && !deadline.IsZero() && !time.Now().Before(*deadline) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		if batch := p.current; batch != nil {
			packet := batch.packets[p.next]
			addr := batch.addresses[p.next]
			n := copy(b, packet.Bytes(batch.slab))
			p.next++
			if p.next == batch.count {
				p.current = nil
				p.next = 0
			}
			return n, addr, nil
		}
		// Snapshot the wake channel and deadline together to avoid missing a
		// deadline change between the fast check and the blocking select.
		p.mu.Lock()
		deadline, wake := p.readDeadline.Load(), p.wake
		p.mu.Unlock()
		var timer *time.Timer
		var timeout <-chan time.Time
		if deadline != nil && !deadline.IsZero() {
			timer = time.NewTimer(time.Until(*deadline))
			timeout = timer.C
		}
		select {
		case <-p.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case err := <-p.readErrors:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, err
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case batch := <-p.queue:
			if timer != nil {
				timer.Stop()
			}
			p.current = batch
			p.next = 0
		}
	}
}
func (p *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return p.writeTo(b, addr)
}
func (p *packetConn) writeTo(b []byte, addr net.Addr) (int, error) {
	a, ok := addr.(Addr)
	if !ok {
		return 0, conn.ErrWrongEndpointType
	}
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	p.mu.Lock()
	ep, known := p.peers[nodePublic(a.Key)]
	deadline := p.writeDeadline
	p.mu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if !known {
		return 0, fmt.Errorf("peer has no active lease")
	}
	if len(b) > DirectPacketLimit {
		return 0, syscall.EMSGSIZE
	}
	buf := p.pool.Get().(*[]byte)
	defer p.pool.Put(buf)
	copy((*buf)[sendHeadroom:], b)
	p.mu.Lock()
	p.counts.BindSends++
	p.counts.SendDatagrams++
	p.mu.Unlock()
	err := p.bind.Send([][]byte{(*buf)[:len(b)+sendHeadroom]}, ep, sendHeadroom)
	// These are the pinned implementation's unexported loss-like refusals.
	if err != nil && (err.Error() == "magicsock: network down" || err.Error() == "no UDP or DERP addr" || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)) {
		err = nil
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// SetGSO enables the optional quic-go segmented-write hook before QUIC starts.
func (p *packetConn) SetGSO(enabled bool) { p.mu.Lock(); p.gso = enabled; p.mu.Unlock() }

// SupportsGSO reports whether quic-go may submit a paced train of datagrams.
func (p *packetConn) SupportsGSO() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.gso }

// segmentSender is implemented by a bind that sends a train of datagrams from
// one buffer, so the caller need not split it. The Tailscale fork's magicsock
// Conn implements it, and sends the train as one UDP GSO message where the
// path allows it. The segments are size bytes each, the last one shorter if
// need be. The bind borrows b only until it returns.
type segmentSender interface {
	SendSegments(b []byte, size int, ep conn.Endpoint) error
}

// A fork without SendSegments would fail to compile here rather than split
// every train in silence.
var _ segmentSender = (*magicsock.Conn)(nil)

// WriteSegments sends a train of datagrams of size bytes each, the last one
// shorter if need be. A bind that is a segmentSender takes the train as it is.
// With any other bind, WriteSegments splits it into independent buffers with
// Geneve headroom. A zero segment size sends one datagram. Send borrows buffers
// only until return. Address, deadline, and loss-like errors follow WriteTo's
// contract.
func (p *packetConn) WriteSegments(b []byte, addr net.Addr, size uint16) (int, error) {
	if size == 0 {
		return p.WriteTo(b, addr)
	}
	return p.writeSegments(b, addr, int(size))
}

func (p *packetConn) writeSegments(b []byte, addr net.Addr, size int) (int, error) {
	a, ok := addr.(Addr)
	if !ok {
		return 0, conn.ErrWrongEndpointType
	}
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	p.mu.Lock()
	ep, known := p.peers[nodePublic(a.Key)]
	deadline := p.writeDeadline
	p.mu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if !known {
		return 0, fmt.Errorf("peer has no active lease")
	}
	if size > DirectPacketLimit {
		return 0, syscall.EMSGSIZE
	}
	var err error
	if train, ok := p.bind.(segmentSender); ok && len(b) > 0 {
		p.mu.Lock()
		p.counts.BindSends++
		p.counts.SendDatagrams += uint64((len(b) + size - 1) / size)
		p.mu.Unlock()
		err = train.SendSegments(b, size, ep)
	} else {
		err = p.sendSplit(b, size, ep)
	}
	// These are the pinned implementation's unexported loss-like refusals.
	if err != nil && (err.Error() == "magicsock: network down" || err.Error() == "no UDP or DERP addr" || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)) {
		err = nil
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// sendSplit copies each segment of b into its own buffer with Geneve headroom
// and sends them as one batch.
func (p *packetConn) sendSplit(b []byte, size int, ep conn.Endpoint) error {
	var buffers [][]byte
	var borrowed []*[]byte
	defer func() {
		for _, buf := range borrowed {
			p.pool.Put(buf)
		}
	}()
	for offset := 0; offset < len(b) || offset == 0; offset += size {
		n := min(size, len(b)-offset)
		buf := p.pool.Get().(*[]byte)
		borrowed = append(borrowed, buf)
		copy((*buf)[sendHeadroom:], b[offset:offset+n])
		buffers = append(buffers, (*buf)[:n+sendHeadroom])
		if len(b) == 0 {
			break
		}
	}
	p.mu.Lock()
	p.counts.BindSends++
	p.counts.SendDatagrams += uint64(len(buffers))
	p.mu.Unlock()
	return p.bind.Send(buffers, ep, sendHeadroom)
}
func (p *packetConn) Close() error {
	var err error
	p.once.Do(func() {
		// SubscribePackets checks isClosed under mu, so a subscriber either attached
		// before this and hears the close below, or is refused.
		p.mu.Lock()
		p.isClosed.Store(true)
		close(p.closed)
		p.mu.Unlock()
		p.notifySubscriber(net.ErrClosed)
		err = p.bind.Close()
		p.workers.Wait()
	})
	return err
}
func (p *packetConn) LocalAddr() net.Addr { return Addr{} }
func (p *packetConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readDeadline.Store(&t)
	p.writeDeadline = t
	close(p.wake)
	p.wake = make(chan struct{})
	return nil
}
func (p *packetConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readDeadline.Store(&t)
	close(p.wake)
	p.wake = make(chan struct{})
	return nil
}
func (p *packetConn) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.writeDeadline = t
	return nil
}

var _ net.PacketConn = (*packetConn)(nil)

// SupportsDF tells the pinned quic-go overlay whether magicsock installs DF
// before exposing every socket. Unrecognized binds keep PMTU discovery off.
func (p *packetConn) SupportsDF() bool {
	b, ok := p.bind.(interface{ SupportsDF() bool })
	return ok && b.SupportsDF()
}

func addrKey(addr net.Addr) protocol.NodeKey {
	if a, ok := addr.(Addr); ok {
		return a.Key
	}
	return protocol.NodeKey{}
}
