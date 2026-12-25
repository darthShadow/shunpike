package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// quicPacketSubscriber is quic-go's unexported packetSubscriber, which Transport
// uses in place of its ReadFrom loop when its Conn implements it.
type quicPacketSubscriber interface {
	SubscribePackets(deliver func(data []byte, addr net.Addr), onErr func(error)) (unsubscribe func(), ok bool)
}

// taggedEndpoint is an endpoint that names its peer, so a test can tell which
// receive worker's datagram it holds.
type taggedEndpoint struct {
	fixtureEndpoint
	id int
}

// strangerEndpoint is an endpoint no peer is registered for.
type strangerEndpoint struct{ fixtureEndpoint }

// feedConn starts a packet conn with one UDP4 receive worker. Each call of feed
// is one receive batch of the given datagrams, copied to the start of the
// worker's slab, from the one known peer. feed returns when the worker has taken
// the batch from the fake socket, not when the batch is delivered.
func feedConn(t *testing.T) (p *packetConn, feed func(datagrams ...string)) {
	t.Helper()
	b := &sizedFixtureBind{fixtureBind{closed: make(chan struct{})}, 4}
	batches := make(chan []string)
	ep := fixtureEndpoint{}
	p = newPacketConn(b, []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-b.closed:
			return 0, net.ErrClosed
		case datagrams := <-batches:
			off := 0
			for i, d := range datagrams {
				packets[i] = conn.ReceivedPacket{Offset: off, Size: copy(slab[off:], d), Endpoint: ep}
				off += len(d)
			}
			return len(datagrams), nil
		}
	}}, nil)
	p.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): ep})
	t.Cleanup(func() { _ = p.Close() })
	return p, func(datagrams ...string) { batches <- datagrams }
}

// collector records the datagrams a subscription delivers, and where from.
type collector struct {
	mu    sync.Mutex
	got   []string
	froms []net.Addr
}

func (c *collector) deliver(data []byte, from net.Addr) {
	c.mu.Lock()
	c.got = append(c.got, string(data))
	c.froms = append(c.froms, from)
	c.mu.Unlock()
}

func (c *collector) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.got...)
}

func (c *collector) takeWithAddrs() ([]string, []net.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.got...), append([]net.Addr(nil), c.froms...)
}

func subscribeTo(t *testing.T, p *packetConn, deliver func([]byte, net.Addr), onErr func(error)) func() {
	t.Helper()
	unsubscribe, ok := p.SubscribePackets(deliver, onErr)
	if !ok {
		t.Fatal("SubscribePackets refused the first subscriber")
	}
	return unsubscribe
}

func noErr(error) {}

// With no subscriber, an admitted datagram is dropped and counted at once, so a
// receive worker never waits for a reader. Delivered datagrams count as receive
// batches, and dropped ones do not.
func TestNoEndpointDropsWithoutSubscriber(t *testing.T) {
	p, feed := feedConn(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	fed := make(chan struct{})
	go func() {
		feed("a", "b", "c")
		feed("d") // the worker takes this only if it did not block on "a".."c"
		close(fed)
	}()
	select {
	case <-fed:
	case <-ctx.Done():
		t.Fatal("the receive worker blocked on a datagram with no subscriber")
	}
	poll(t, ctx, func() bool { return p.Counters().NoEndpointDrops == 4 })
	if counts := p.Counters(); counts.ReceiveBatches != 0 || counts.MeanDatagramsPerReceiveBatch != 0 {
		t.Errorf("counters=%+v: dropped datagrams counted as receive batches", counts)
	}

	var c collector
	unsubscribe := subscribeTo(t, p, c.deliver, noErr)
	feed("e", "f")
	poll(t, ctx, func() bool { return p.Counters().ReceiveBatches == 1 })
	unsubscribe()
	feed("g")
	poll(t, ctx, func() bool { return p.Counters().NoEndpointDrops == 5 })
	counts := p.Counters()
	if got := c.take(); len(got) != 2 || got[0] != "e" || got[1] != "f" {
		t.Errorf("subscriber took %q, want [e f]", got)
	}
	if counts.ReceiveBatches != 1 || counts.MeanDatagramsPerReceiveBatch != 2 {
		t.Errorf("counters=%+v, want one receive batch of 2 datagrams", counts)
	}
}

// subscribeDatagram is the datagram of one worker's sequence number; the bytes
// tell the receiver which it holds.
func subscribeDatagram(worker, seq int) []byte {
	d := make([]byte, 24)
	d[0] = byte(worker)
	binary.BigEndian.PutUint32(d[1:], uint32(seq))
	for i := 5; i < len(d); i++ {
		d[i] = byte(worker*7 + seq + i)
	}
	return d
}

// Three workers deliver at once, each with the address of its own peer. After
// unsubscribe returns no deliver call runs, and the datagrams that follow are
// dropped and counted.
func TestSubscribeConcurrentWorkersDetach(t *testing.T) {
	const workers, perBatch = 3, 4
	b := &sizedFixtureBind{fixtureBind{closed: make(chan struct{})}, perBatch}
	fns := make([]conn.ReceiveFunc, workers)
	for w := range fns {
		seq := 0
		fns[w] = func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
			select {
			case <-b.closed:
				return 0, net.ErrClosed
			default:
			}
			for i := range perBatch {
				off := i * 24
				packets[i] = conn.ReceivedPacket{Offset: off, Size: copy(slab[off:], subscribeDatagram(w, seq)), Endpoint: taggedEndpoint{id: w}}
				seq++
			}
			return perBatch, nil
		}
	}
	p := newPacketConn(b, fns, func(protocol.NodeKey) bool { return true })
	defer func() { _ = p.Close() }()
	keys := make([]key.NodePublic, workers)
	peers := map[key.NodePublic]conn.Endpoint{}
	for w := range keys {
		keys[w] = key.NewNode().Public()
		peers[keys[w]] = taggedEndpoint{id: w}
	}
	p.setPeers(peers)

	var delivered, bad, late atomic.Int64
	var detached atomic.Bool
	check := func(data []byte, addr net.Addr) bool {
		if len(data) != 24 || int(data[0]) >= workers {
			return false
		}
		w := int(data[0])
		return bytes.Equal(data, subscribeDatagram(w, int(binary.BigEndian.Uint32(data[1:])))) && addr == net.Addr(Addr{Key: nodeKey(keys[w])})
	}
	unsubscribe := subscribeTo(t, p, func(data []byte, addr net.Addr) {
		if detached.Load() {
			late.Add(1)
		}
		if !check(data, addr) {
			bad.Add(1)
		}
		delivered.Add(1)
	}, noErr)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	poll(t, ctx, func() bool { return delivered.Load() >= 300 })
	unsubscribe()
	detached.Store(true)
	atDetach := delivered.Load()

	dropsAtDetach := p.Counters().NoEndpointDrops
	poll(t, ctx, func() bool { return p.Counters().NoEndpointDrops >= dropsAtDetach+100 })
	if bad.Load() != 0 {
		t.Errorf("%d delivered datagrams had the wrong bytes or address", bad.Load())
	}
	if late.Load() != 0 || delivered.Load() != atDetach {
		t.Errorf("%d deliver calls began after unsubscribe returned, and the count moved from %d to %d", late.Load(), atDetach, delivered.Load())
	}
}

// *packetConn itself takes a subscription, and keeps every hook of a plain conn,
// or quic-go would lose GSO and DF without any error.
func TestPacketConnTakesSubscriptionAndKeepsHooks(t *testing.T) {
	b := &fixtureBind{closed: make(chan struct{})}
	p := newPacketConn(b, nil, nil)
	t.Cleanup(func() { _ = p.Close() })
	var c net.PacketConn = p
	if _, ok := c.(quicPacketSubscriber); !ok {
		t.Error("packetConn does not take a subscription")
	}
	if _, ok := c.(interface{ SupportsGSO() bool }); !ok {
		t.Error("packetConn lost SupportsGSO")
	}
	if _, ok := c.(interface {
		WriteSegments(b []byte, addr net.Addr, size uint16) (int, error)
	}); !ok {
		t.Error("packetConn lost WriteSegments")
	}
	if _, ok := c.(interface{ SupportsDF() bool }); !ok {
		t.Error("packetConn lost SupportsDF")
	}
	// ReadFrom exists for net.PacketConn only: it never blocks, and reads nothing.
	if n, from, err := c.ReadFrom(make([]byte, 1200)); n != 0 || from != nil || err == nil || errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom on an open conn: n=%d from=%v err=%v, want an immediate error that is not net.ErrClosed", n, from, err)
	}
	if err := c.SetReadDeadline(time.Now()); err != nil {
		t.Errorf("SetReadDeadline=%v, want nil", err)
	}
	_ = p.Close()
	if _, _, err := c.ReadFrom(make([]byte, 1200)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom on a closed conn error=%v, want %v", err, net.ErrClosed)
	}
}

// The filters and counters act before the hand-off, so a subscriber sees only the
// datagrams of known peers that the relayed-data check admits, and counts them.
func TestSubscribeFilterAndCounters(t *testing.T) {
	b := &sizedFixtureBind{fixtureBind{closed: make(chan struct{})}, 4}
	blocked := func([]byte, []conn.ReceivedPacket) (int, error) { <-b.closed; return 0, net.ErrClosed }
	known := fixtureEndpoint{}
	second := make(chan struct{})
	// The workers start inside newNamedPacketConn; the peer is set after it, so
	// nothing is received before ready closes or its endpoint would be unknown.
	ready := make(chan struct{})
	waitReady := func() error {
		select {
		case <-ready:
			return nil
		case <-b.closed:
			return net.ErrClosed
		}
	}
	udp4Calls := 0
	udp4 := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		udp4Calls++
		switch udp4Calls {
		case 1:
			if err := waitReady(); err != nil {
				return 0, err
			}
			copy(slab, "aaxxbb")
			packets[0] = conn.ReceivedPacket{Offset: 0, Size: 2, Endpoint: known}
			packets[1] = conn.ReceivedPacket{Offset: 2, Size: 2, Endpoint: strangerEndpoint{}}
			packets[2] = conn.ReceivedPacket{Offset: 4, Size: 2, Endpoint: known}
			return 3, nil
		case 2:
			select {
			case <-second:
			case <-b.closed:
				return 0, net.ErrClosed
			}
			packets[0] = conn.ReceivedPacket{Size: copy(slab, "cc"), Endpoint: known}
			return 1, nil
		}
		return blocked(slab, packets)
	}
	derpCalls := 0
	derp := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		if derpCalls++; derpCalls > 1 {
			return blocked(slab, packets)
		}
		if err := waitReady(); err != nil {
			return 0, err
		}
		packets[0] = conn.ReceivedPacket{Size: copy(slab, "dd"), Endpoint: known}
		return 1, nil
	}
	// The relayed-data check refuses every peer, so the DERP datagram is dropped.
	p, err := newNamedPacketConn(b, []conn.ReceiveFunc{udp4, blocked, derp}, []string{"ReceiveIPv4", "ReceiveIPv6", "ReceiveDERP"}, func(protocol.NodeKey) bool { return false }, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	p.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): known})
	var c collector
	subscribeTo(t, p, c.deliver, noErr)
	close(ready)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	poll(t, ctx, func() bool { return len(c.take()) == 2 })
	close(second)
	poll(t, ctx, func() bool { n := p.Counters(); return n.Relayed == 1 && n.RelayedDrops == 1 && n.ReceiveBatches == 2 })

	if got, want := c.take(), []string{"aa", "bb", "cc"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	want := Counters{UDP4: 4, Relayed: 1, UnknownSourceDrops: 1, RelayedDrops: 1, ReceiveBatches: 2, MeanDatagramsPerReceiveBatch: 1.5}
	if counts := p.Counters(); counts != want {
		t.Errorf("counters=%+v, want %+v", counts, want)
	}
}

// One subscriber at a time; unsubscribe waits for a deliver call that is
// running, and a closed conn takes none.
func TestSubscribeOneAtATimeAndDetachWaits(t *testing.T) {
	p, feed := feedConn(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	unsubscribe := subscribeTo(t, p, func([]byte, net.Addr) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}, noErr)
	if _, ok := p.SubscribePackets(func([]byte, net.Addr) {}, noErr); ok {
		t.Error("a second subscriber was accepted")
	}
	feed("one")
	select {
	case <-entered: // a worker is inside deliver
	case <-ctx.Done():
		t.Fatal("no worker delivered the datagram")
	}

	detached := make(chan struct{})
	go func() { unsubscribe(); close(detached) }()
	// A reader cannot enter once a writer waits, so this fails exactly while
	// unsubscribe waits for the running deliver call.
	poll(t, ctx, func() bool {
		if p.subscribing.TryRLock() {
			p.subscribing.RUnlock()
			return false
		}
		return true
	})
	select {
	case <-detached:
		t.Fatal("unsubscribe returned while a deliver call was running")
	default:
	}
	close(release)
	select {
	case <-detached:
	case <-ctx.Done():
		t.Fatal("unsubscribe did not return after the deliver call ended")
	}

	feed("two") // dropped and counted: the detached subscriber gets no call
	poll(t, ctx, func() bool { return p.Counters().NoEndpointDrops == 1 })
	if got := calls.Load(); got != 1 {
		t.Errorf("deliver ran %d times, want 1", got)
	}
	subscribeTo(t, p, func([]byte, net.Addr) {}, noErr)()
	_ = p.Close()
	if _, ok := p.SubscribePackets(func([]byte, net.Addr) {}, noErr); ok {
		t.Error("a closed conn took a subscription")
	}
}

// A read error reaches onErr whether the worker failed before or after the
// attach. onErr runs on the attaching goroutine in the first case, and only
// queues, so it can run under the transport's lock.
func TestSubscribeReadErrors(t *testing.T) {
	want := errors.New("receive failed")
	failWhen := func(t *testing.T) (p *packetConn, fail chan struct{}) {
		b := &fixtureBind{closed: make(chan struct{})}
		fail = make(chan struct{})
		p = newPacketConn(b, []conn.ReceiveFunc{func([]byte, []conn.ReceivedPacket) (int, error) {
			<-fail
			return 0, want
		}}, nil)
		t.Cleanup(func() { _ = p.Close() })
		return p, fail
	}
	t.Run("before attach", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, fail := failWhen(t)
			close(fail)
			synctest.Wait() // the worker has stored the error and stopped
			var errs []error
			subscribeTo(t, p, func([]byte, net.Addr) {}, func(err error) { errs = append(errs, err) })
			if len(errs) != 1 || !errors.Is(errs[0], want) {
				t.Fatalf("onErr calls=%v, want one with %v by the time SubscribePackets returns", errs, want)
			}
		})
	})
	t.Run("after attach", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, fail := failWhen(t)
			var mu sync.Mutex
			var errs []error
			subscribeTo(t, p, func([]byte, net.Addr) {}, func(err error) { mu.Lock(); errs = append(errs, err); mu.Unlock() })
			close(fail)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if len(errs) != 1 || !errors.Is(errs[0], want) {
				t.Fatalf("onErr calls=%v, want one with %v", errs, want)
			}
		})
	})
}

// onErr runs inside the subscription, so unsubscribe waits for it as it waits for
// a deliver call: no onErr call runs after unsubscribe returns. A read error is
// held inside onErr while another goroutine unsubscribes.
func TestSubscribeDetachWaitsForErrorCallback(t *testing.T) {
	b := &fixtureBind{closed: make(chan struct{})}
	fail := make(chan struct{})
	p := newPacketConn(b, []conn.ReceiveFunc{func([]byte, []conn.ReceivedPacket) (int, error) {
		<-fail
		return 0, errors.New("receive failed")
	}}, nil)
	t.Cleanup(func() { _ = p.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseErr := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseErr() // a callback left blocked would hold Close in the cleanup above
	var calls atomic.Int32
	unsubscribe := subscribeTo(t, p, func([]byte, net.Addr) {}, func(error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	})
	close(fail)
	select {
	case <-entered: // the worker is inside onErr
	case <-ctx.Done():
		t.Fatal("the read error never reached onErr")
	}

	detached := make(chan struct{})
	go func() { unsubscribe(); close(detached) }()
	// A reader cannot enter once a writer waits, so this holds exactly while
	// unsubscribe waits for the running onErr call.
	poll(t, ctx, func() bool {
		select {
		case <-detached:
			t.Fatal("unsubscribe returned while onErr was still running")
		default:
		}
		if p.subscribing.TryRLock() {
			p.subscribing.RUnlock()
			return false
		}
		return true
	})
	releaseErr()
	select {
	case <-detached:
	case <-ctx.Done():
		t.Fatal("unsubscribe did not return after onErr ended")
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("onErr ran %d times, want 1", got)
	}
}

// Closing the conn tells the subscriber, so a client transport whose engine
// closes first stops with an error instead of waiting for packets that never
// come. A second Close tells nobody again.
func TestSubscribeCloseNotifiesSubscriber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, _ := feedConn(t)
		var errs []error
		subscribeTo(t, p, func([]byte, net.Addr) {}, func(err error) { errs = append(errs, err) })
		_ = p.Close()
		_ = p.Close()
		synctest.Wait()
		if len(errs) != 1 || !errors.Is(errs[0], net.ErrClosed) {
			t.Fatalf("onErr calls=%v, want one with %v", errs, net.ErrClosed)
		}
		if _, ok := p.SubscribePackets(func([]byte, net.Addr) {}, noErr); ok {
			t.Error("a closed conn took a subscription")
		}
	})
}
