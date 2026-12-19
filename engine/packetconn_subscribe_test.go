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

// collector records the datagrams a subscription delivers.
type collector struct {
	mu  sync.Mutex
	got []string
}

func (c *collector) deliver(data []byte, _ net.Addr) {
	c.mu.Lock()
	c.got = append(c.got, string(data))
	c.mu.Unlock()
}

func (c *collector) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.got...)
}

func subscribeTo(t *testing.T, p *packetConn, deliver func([]byte, net.Addr), onErr func(error)) func() {
	t.Helper()
	unsubscribe, ok := subscribingConn{p}.SubscribePackets(deliver, onErr)
	if !ok {
		t.Fatal("SubscribePackets refused the first subscriber")
	}
	return unsubscribe
}

func noErr(error) {}

// A worker that has read a batch before any transport attached waits on the
// queue for a ReadFrom that will never come. Attaching must wake it, or the
// first batch of a client is lost.
func TestSubscribeDeliversParkedBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, feed := feedConn(t)
		feed("first")
		synctest.Wait() // the worker is parked on the queue
		var c collector
		subscribeTo(t, p, c.deliver, noErr)
		synctest.Wait()
		if got := c.take(); len(got) != 1 || got[0] != "first" {
			t.Fatalf("delivered %q after attach, want the parked batch [first]", got)
		}
	})
}

// A ReadFrom caller holds a batch it has read only the first datagram of. A
// subscriber that attaches then must get later batches without the worker
// reusing the slab the reader still holds.
func TestSubscribeKeepsHeldReadFromBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, feed := feedConn(t)
		_ = p.SetReadDeadline(time.Now().Add(time.Minute))
		feed("A1", "A2")
		buf := make([]byte, 8)
		if n, _, err := p.ReadFrom(buf); err != nil || string(buf[:n]) != "A1" {
			t.Fatalf("first read=%q err=%v, want A1", buf[:n], err)
		}
		feed("B1", "B2")
		synctest.Wait() // the worker holds the second batch, because the reader still holds the first
		var c collector
		subscribeTo(t, p, c.deliver, noErr)
		synctest.Wait()
		feed("C1", "C2")
		synctest.Wait()
		if got := c.take(); len(got) != 4 || got[0] != "B1" || got[1] != "B2" || got[2] != "C1" || got[3] != "C2" {
			t.Fatalf("delivered %q, want [B1 B2 C1 C2]", got)
		}
		if n, _, err := p.ReadFrom(buf); err != nil || string(buf[:n]) != "A2" {
			t.Fatalf("second read=%q err=%v, want A2: a later batch reused the reader's slab", buf[:n], err)
		}
	})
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
// unsubscribe returns no deliver call runs, and the datagrams that follow reach
// ReadFrom unharmed.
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

	_ = p.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	for range 100 {
		n, from, err := p.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom after detach: %v", err)
		}
		if !check(buf[:n], from) {
			t.Fatalf("ReadFrom after detach returned %x from %v, not a datagram of its worker", buf[:n], from)
		}
	}
	if bad.Load() != 0 {
		t.Errorf("%d delivered datagrams had the wrong bytes or address", bad.Load())
	}
	if late.Load() != 0 || delivered.Load() != atDetach {
		t.Errorf("%d deliver calls began after unsubscribe returned, and the count moved from %d to %d", late.Load(), atDetach, delivered.Load())
	}
}

// Only the type that ClientPacketConn returns takes a subscription: a server
// transport on PacketConn keeps its ReadFrom loop. The client conn keeps every
// hook of the plain one, or quic-go would lose GSO and DF without any error.
func TestClientPacketConnIsTheOnlySubscribable(t *testing.T) {
	e := &Engine{packets: fixturePacketConn(t, 2)}
	if _, ok := e.PacketConn().(quicPacketSubscriber); ok {
		t.Error("Engine.PacketConn takes a subscription: a server transport would stop reading through ReadFrom")
	}
	client := e.ClientPacketConn()
	if _, ok := client.(quicPacketSubscriber); !ok {
		t.Fatal("Engine.ClientPacketConn does not take a subscription")
	}
	for _, name := range []string{"SupportsGSO", "WriteSegments", "SupportsDF"} {
		if _, ok := reflect.TypeOf(client).MethodByName(name); !ok {
			t.Errorf("ClientPacketConn lost the %s hook of the plain conn", name)
		}
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := client.ReadFrom(make([]byte, 1200)); err != nil || n != 1200 {
		t.Errorf("ReadFrom through ClientPacketConn: n=%d err=%v", n, err)
	}
}

// The filters and counters act before the hand-off, so a subscriber sees the
// datagrams and counts ReadFrom would have, and ReadFrom works again after a
// detach.
func TestSubscribeFilterAndCountersMatchReadFrom(t *testing.T) {
	run := func(t *testing.T, subscribe bool) ([]string, Counters) {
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
		p, err := newNamedPacketConn(b, []conn.ReceiveFunc{udp4, blocked, derp}, []string{"ReceiveIPv4", "ReceiveIPv6", "ReceiveDERP"}, func(protocol.NodeKey) bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = p.Close() }()
		p.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): known})
		close(ready)
		_ = p.SetReadDeadline(time.Now().Add(10 * time.Second))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		var got []string
		buf := make([]byte, 8)
		read := func(n int) {
			for range n {
				m, _, err := p.ReadFrom(buf)
				if err != nil {
					t.Fatalf("ReadFrom: %v", err)
				}
				got = append(got, string(buf[:m]))
			}
		}
		if subscribe {
			var c collector
			unsubscribe := subscribeTo(t, p, c.deliver, noErr)
			poll(t, ctx, func() bool { return len(c.take()) == 2 })
			unsubscribe()
			got = c.take()
		} else {
			read(2)
		}
		close(second)
		read(1)
		poll(t, ctx, func() bool { c := p.Counters(); return c.Relayed == 1 && c.RelayedDrops == 1 })
		return got, p.Counters()
	}
	want := Counters{UDP4: 4, Relayed: 1, UnknownSourceDrops: 1, RelayedDrops: 1, ReceiveBatches: 2, MeanDatagramsPerReceiveBatch: 1.5}
	for _, subscribe := range []bool{false, true} {
		got, counts := run(t, subscribe)
		if want := []string{"aa", "bb", "cc"}; !reflect.DeepEqual(got, want) {
			t.Errorf("subscribe=%v: got %q, want %q", subscribe, got, want)
		}
		if counts != want {
			t.Errorf("subscribe=%v: counters=%+v, want %+v", subscribe, counts, want)
		}
	}
}

// One subscriber at a time; unsubscribe waits for a deliver call that is
// running, and a closed conn takes none.
func TestSubscribeOneAtATimeAndDetachWaits(t *testing.T) {
	p, feed := feedConn(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_ = p.SetReadDeadline(time.Now().Add(10 * time.Second))
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	unsubscribe := subscribeTo(t, p, func([]byte, net.Addr) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}, noErr)
	if _, ok := (subscribingConn{p}).SubscribePackets(func([]byte, net.Addr) {}, noErr); ok {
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

	feed("two") // goes to the queue: the detached subscriber gets no call
	buf := make([]byte, 8)
	if n, _, err := p.ReadFrom(buf); err != nil || string(buf[:n]) != "two" {
		t.Fatalf("ReadFrom after detach=%q err=%v, want two", buf[:n], err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("deliver ran %d times, want 1", got)
	}
	subscribeTo(t, p, func([]byte, net.Addr) {}, noErr)()
	_ = p.Close()
	if _, ok := (subscribingConn{p}).SubscribePackets(func([]byte, net.Addr) {}, noErr); ok {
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
		if _, ok := (subscribingConn{p}).SubscribePackets(func([]byte, net.Addr) {}, noErr); ok {
			t.Error("a closed conn took a subscription")
		}
	})
}
