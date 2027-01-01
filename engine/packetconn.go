package engine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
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
// Relayed counts data packets received by relay and data packets queued to a
// relay; RelayedSent counts the second. A queued packet can still be dropped
// before delivery. Disco frames are excluded.
// The JSON tags keep the names the fields had before they were renamed.
type Counters struct {
	UDP4        uint64 `json:"udp4"`
	UDP6        uint64 `json:"udp6"`
	Relayed     uint64 `json:"derp"`
	RelayedSent uint64 `json:"derp_sent"`

	UnknownSourceDrops uint64 `json:"lazy_drops"`
	RelayedDrops       uint64 `json:"derp_drops"`
	// NoEndpointDrops counts admitted datagrams dropped because the engine's
	// QUIC endpoint was not running: before the first Dial of an engine
	// without Serve, and after Close.
	NoEndpointDrops uint64 `json:"no_endpoint_drops"`
	// PermitDrops counts datagrams the engine dropped because
	// Config.PacketPermitDeadline had ended: admitted datagrams not handed to the
	// QUIC endpoint, and datagrams the endpoint tried to send. A datagram counts
	// here and in no other drop counter, and a send it counts for adds nothing to
	// BindSends or SendDatagrams.
	PermitDrops uint64 `json:"permit_drops"`

	GSOEnabled           bool    `json:"gso_enabled"`
	BindSends            uint64  `json:"bind_sends"`
	SendDatagrams        uint64  `json:"send_datagrams"`
	MeanDatagramsPerSend float64 `json:"mean_datagrams_per_bind_send"`
	// Receive batches and their mean include only datagrams handed to the
	// engine's QUIC endpoint. A batch counts when at least one datagram of it was
	// handed over.
	ReceiveBatches               uint64  `json:"receive_batches"`
	MeanDatagramsPerReceiveBatch float64 `json:"mean_datagrams_per_receive_batch"`
}
type incomingBatch struct {
	slab      []byte
	packets   []conn.ReceivedPacket
	addresses []net.Addr
	count     int
}

// peerRelayed counts the data packets relayed to and from one peer.
type peerRelayed struct {
	received uint64
	sent     uint64
}

// packetConn gives each admitted datagram to the QUIC endpoint's subscription on
// the receive worker that read it, and drops it when no endpoint is subscribed.
// A worker never waits for a reader, so there is no queue and no user-space
// congestion drop here. While the engine's permission to exchange packets has
// ended, it also drops each datagram at the bind boundary: an inbound one right
// before it is delivered, and an outbound one before it reaches the bind.
type packetConn struct {
	bind               conn.Bind
	relayedDataAllowed func(protocol.NodeKey) bool
	// onRelayRefusal is told, with no packetConn lock held, of each peer whose
	// relayed data relayedDataAllowed refused in a receive batch. It may be nil.
	onRelayRefusal func(key.NodePublic)
	// permit reports whether the engine may still exchange packets with peers. It
	// is nil when the engine has no permission deadline. It runs on the receive
	// workers, inside the subscription's read side and before each delivery, and on
	// the sending goroutine before each send, with no packetConn lock held. It must
	// not block, wait on a lock a sender or receiver holds, or call the packetConn.
	permit func() bool

	// mu is a leaf lock. Nothing holding it calls magicsock, takes Engine.mu, or
	// takes subscribing, except relayedDataAllowed, which the host keeps free of
	// engine calls.
	mu sync.Mutex
	// +checklocks:mu
	peers map[key.NodePublic]conn.Endpoint
	// +checklocks:mu
	reverse map[conn.Endpoint]net.Addr
	// +checklocks:mu
	relayed map[key.NodePublic]peerRelayed
	// +checklocks:mu
	counts Counters
	// +checklocks:mu
	receiveDatagrams uint64
	// +checklocks:mu
	gso bool

	readErrors chan error
	closed     chan struct{}
	isClosed   atomic.Bool
	once       sync.Once
	workers    sync.WaitGroup
	// +checklocks:mu
	writeDeadline time.Time
	pool          sync.Pool

	// subscriber, when set, takes each admitted datagram on the receive worker
	// that read it. subscribing holds the read side while a worker delivers, and
	// a detach takes the write side, which waits for those workers, and clears the
	// subscriber while it holds it. Lock order: subscribing, then mu.
	subscriber  atomic.Pointer[packetSubscription]
	subscribing sync.RWMutex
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
// exactly one of each of the three. onRelayRefusal, which may be nil, is set
// before any receive worker starts. permit, which may be nil, says whether the
// engine may still exchange packets: once it returns false, the conn drops every
// datagram in both directions. Close owns the bind.
func newNamedPacketConn(b conn.Bind, fns []conn.ReceiveFunc, names []string, allow func(protocol.NodeKey) bool, onRelayRefusal func(key.NodePublic), permit func() bool) (*packetConn, error) {
	if len(fns) != len(names) {
		return nil, fmt.Errorf("bind has %d receive functions and %d names", len(fns), len(names))
	}
	kinds, err := receiveKinds(names)
	if err != nil {
		return nil, err
	}
	return startPacketConn(b, fns, kinds, allow, onRelayRefusal, permit), nil
}

// startPacketConn starts one receive worker per function, reading the kind
// from kinds at the same index.
func startPacketConn(b conn.Bind, fns []conn.ReceiveFunc, kinds []receiveKind, allow func(protocol.NodeKey) bool, onRelayRefusal func(key.NodePublic), permit func() bool) *packetConn {
	p := &packetConn{
		bind:               b,
		relayedDataAllowed: allow,
		onRelayRefusal:     onRelayRefusal,
		permit:             permit,
		peers:              map[key.NodePublic]conn.Endpoint{},
		reverse:            map[conn.Endpoint]net.Addr{},
		relayed:            map[key.NodePublic]peerRelayed{},
		readErrors:         make(chan error, 1),
		closed:             make(chan struct{}),
	}
	p.pool.New = func() any { b := make([]byte, maxDatagram+sendHeadroom); return &b }
	for i, fn := range fns {
		p.workers.Add(1)
		go p.receive(kinds[i], fn)
	}
	return p
}

func (p *packetConn) receive(kind receiveKind, fn conn.ReceiveFunc) {
	defer p.workers.Done()
	// deliverBatch copies each datagram before it returns, so one slab serves
	// every batch this worker reads.
	batch := incomingBatch{slab: make([]byte, receiveSlabBytes), packets: make([]conn.ReceivedPacket, p.bind.BatchSize()), addresses: make([]net.Addr, p.bind.BatchSize())}
	var refused []key.NodePublic
	for {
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
		refused = refused[:0]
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
			if kind == receiveDERP {
				if p.relayedDataAllowed == nil || !p.relayedDataAllowed(addrKey(addr)) {
					p.counts.RelayedDrops++
					drop = true
					if known {
						if k := nodePublic(addrKey(addr)); !slices.Contains(refused, k) {
							refused = append(refused, k)
						}
					}
				} else if known {
					k := nodePublic(addrKey(addr))
					r := p.relayed[k]
					r.received++
					p.relayed[k] = r
				}
			}
			if !drop {
				batch.packets[batch.count] = packet
				batch.addresses[batch.count] = addr
				batch.count++
			}
		}
		p.mu.Unlock()
		if batch.count > 0 {
			delivered, hasSub, permitDrops := p.deliverBatch(&batch)
			// The subscription is released, so taking mu here keeps the lock order.
			p.mu.Lock()
			if !hasSub {
				p.counts.NoEndpointDrops += uint64(batch.count)
			}
			p.counts.PermitDrops += uint64(permitDrops)
			if delivered > 0 {
				p.counts.ReceiveBatches++
				p.receiveDatagrams += uint64(delivered)
			}
			p.mu.Unlock()
		}
		if p.onRelayRefusal != nil {
			for _, k := range refused {
				p.onRelayRefusal(k)
			}
		}
	}
}

// deliverBatch hands the datagrams of the batch to the subscriber, outside
// p.mu. With no subscriber attached it hands over none, and reports hasSub false
// so the caller counts the whole batch as dropped. Otherwise it asks permit, when
// set, right before each delivery. The first refusal stops the batch: that
// datagram and every later one are counted in permitDrops and not delivered, so a
// permission that ends while the subscriber holds one datagram still stops the
// rest. Each deliver call copies the datagram, so the slab is free as soon as
// this returns.
func (p *packetConn) deliverBatch(batch *incomingBatch) (delivered int, hasSub bool, permitDrops int) {
	p.subscribing.RLock()
	defer p.subscribing.RUnlock()
	sub := p.subscriber.Load()
	if sub == nil {
		return 0, false, 0
	}
	for i := range batch.count {
		if p.permit != nil && !p.permit() {
			return delivered, true, batch.count - i
		}
		sub.deliver(batch.packets[i].Bytes(batch.slab), batch.addresses[i])
		delivered++
	}
	return delivered, true, 0
}

// permitOver reports whether the engine's permission to exchange packets has
// ended. It is false when the engine has no permission deadline.
func (p *packetConn) permitOver() bool {
	return p.permit != nil && !p.permit()
}

// countPermitDrops counts datagrams a sender dropped because the permission
// ended.
func (p *packetConn) countPermitDrops(datagrams int) {
	p.mu.Lock()
	p.counts.PermitDrops += uint64(datagrams)
	p.mu.Unlock()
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

// SubscribePackets attaches deliver and onErr to the receive workers; it is the
// only way to read from a packetConn, and quic-go's Transport uses it in place of
// ReadFrom. It reports false when another subscriber is attached or the conn is
// closed. It does not wait for running workers, because the caller may hold locks
// that a delivering worker waits for. A read error stored before the attach
// reaches onErr from this call, which is safe because onErr only queues; the
// hand-off takes only the read side of the subscription, so it waits only behind
// another subscriber's detach that is already running. Close also gives onErr
// net.ErrClosed. unsubscribe detaches, then returns after every running deliver
// and onErr call has returned; none starts after it.
func (p *packetConn) SubscribePackets(deliver func(data []byte, addr net.Addr), onErr func(error)) (unsubscribe func(), ok bool) {
	sub := &packetSubscription{deliver: deliver, onErr: onErr}
	p.mu.Lock()
	if p.isClosed.Load() || p.subscriber.Load() != nil {
		p.mu.Unlock()
		return nil, false
	}
	p.subscriber.Store(sub)
	p.mu.Unlock()
	p.forwardReadError()
	return func() {
		// The write side is granted only after every deliver and onErr call that
		// holds the read side has returned, and the detach happens inside it, so a
		// call that takes the read side later sees the subscriber already gone.
		// p.mu nests inside the write side. Nothing takes the read side while
		// holding p.mu: deliverBatch, forwardReadError and notifySubscriber take
		// the read side and never p.mu, and an attach or Close drops p.mu before it
		// takes the read side. So no cycle forms. A deliver call that blocks only
		// delays this wait.
		p.subscribing.Lock()
		defer p.subscribing.Unlock()
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.subscriber.Load() == sub {
			p.subscriber.Store(nil)
		}
	}, true
}

// setPeers replaces both pointer-to-address attribution and outbound handles.
// Relayed counts stay for peers that remain and go for peers that left, so a
// peer's counts run from when it last joined.
func (p *packetConn) setPeers(peers map[key.NodePublic]conn.Endpoint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.peers = make(map[key.NodePublic]conn.Endpoint, len(peers))
	p.reverse = make(map[conn.Endpoint]net.Addr, len(peers))
	// Cache boxed addresses so each datagram reuses the same net.Addr value.
	for k, ep := range peers {
		p.peers[k] = ep
		p.reverse[ep] = Addr{Key: nodeKey(k)}
	}
	for k := range p.relayed {
		if _, ok := peers[k]; !ok {
			delete(p.relayed, k)
		}
	}
}

// recordRelayedSent counts one data packet queued to a relay for peer k.
func (p *packetConn) recordRelayedSent(k key.NodePublic) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counts.RelayedSent++
	p.counts.Relayed++
	if _, ok := p.peers[k]; ok {
		r := p.relayed[k]
		r.sent++
		p.relayed[k] = r
	}
}

// peerRelayedCounts returns the data packets received from and queued to a relay
// for peer k since k last joined the peer set.
func (p *packetConn) peerRelayedCounts(k key.NodePublic) (received, sent uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.relayed[k]
	return r.received, r.sent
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
	return counts
}

// ReadFrom exists only so *packetConn is a net.PacketConn for quic.Transport,
// which reads through SubscribePackets instead. It never blocks.
func (p *packetConn) ReadFrom([]byte) (int, net.Addr, error) {
	if p.isClosed.Load() {
		return 0, nil, net.ErrClosed
	}
	return 0, nil, errors.New("engine: packetConn reads through SubscribePackets")
}

// WriteTo sends one datagram to the peer addr names. A send that fails for a
// passing reason, such as a full send buffer, a firewall's refusal or a network
// that is down or unreachable, is reported as written, like any loss on the
// path, and QUIC sends the data again. Every other error is returned: QUIC takes
// "message too long" as a datagram too big for the path and carries on, and any
// other one ends the connection that sent. Once the engine's permission to
// exchange packets has ended, WriteTo sends nothing, counts the datagram in
// Counters.PermitDrops and reports it as written, even for a peer that has no
// lease.
func (p *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return p.writeTo(b, addr)
}

// lostSend reports whether err, from a send through the bind, means only that
// this packet did not leave.
func lostSend(err error) bool {
	// These are the pinned implementation's unexported loss-like refusals.
	if msg := err.Error(); msg == "magicsock: network down" || msg == "no UDP or DERP addr" {
		return true
	}
	for _, errno := range []syscall.Errno{
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, // no route now
		syscall.ENETDOWN, syscall.EADDRNOTAVAIL, // the interface or its address is gone for now
		syscall.ENOBUFS, // the send buffer is full
		syscall.EPERM,   // a firewall or security software refused this send
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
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
	// Before the peer lookup, so a peer the expiry loop already removed sees silent
	// loss, as every sender does once the permission is over, not a lease error.
	if p.permitOver() {
		p.countPermitDrops(1)
		return len(b), nil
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
	if err != nil && !lostSend(err) {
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
// only until return. Address, deadline, loss-like errors and the end of the
// engine's permission to exchange packets follow WriteTo's contract. A
// loss-like error may come after part of the train left: the whole train is
// still reported as written, and QUIC sends again what did not arrive. A train
// dropped for the permission counts each datagram it holds in
// Counters.PermitDrops.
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
	// A train counts as the datagrams it holds, whichever way the bind would send
	// it, and an empty one as the one empty datagram it would send.
	if p.permitOver() {
		datagrams := 1
		if len(b) > 0 {
			datagrams = (len(b) + size - 1) / size
		}
		p.countPermitDrops(datagrams)
		return len(b), nil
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
	if err != nil && !lostSend(err) {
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

// SetDeadline sets the write deadline. Reads take no deadline, since the conn
// has no blocking read.
func (p *packetConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.writeDeadline = t
	return nil
}

// SetReadDeadline accepts and ignores t: reads never block.
func (p *packetConn) SetReadDeadline(time.Time) error { return nil }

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
