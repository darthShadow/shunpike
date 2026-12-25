package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

type fixtureBind struct {
	closed chan struct{}
	once   sync.Once
}

func (b *fixtureBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (b *fixtureBind) Close() error                                    { b.once.Do(func() { close(b.closed) }); return nil }
func (b *fixtureBind) SetMark(uint32) error                            { return nil }
func (b *fixtureBind) Send([][]byte, conn.Endpoint, int) error         { return nil }
func (b *fixtureBind) ParseEndpoint(string) (conn.Endpoint, error)     { return fixtureEndpoint{}, nil }
func (b *fixtureBind) BatchSize() int                                  { return 2 }

type fixtureEndpoint struct{}

func (fixtureEndpoint) ClearSrc()           {}
func (fixtureEndpoint) SrcToString() string { return "" }
func (fixtureEndpoint) DstToString() string { return "fixture" }
func (fixtureEndpoint) DstToBytes() []byte  { return nil }
func (fixtureEndpoint) DstIP() netip.Addr   { return netip.Addr{} }
func (fixtureEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type sentinelBind struct {
	fixtureBind
	mu       sync.Mutex
	isClosed bool
	frames   chan []byte
	taken    chan struct{}
}

func (b *sentinelBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.isClosed = true
	// Like magicsock, send the sentinel while holding the closure mutex.
	b.frames <- nil
	return b.fixtureBind.Close()
}

func (b *sentinelBind) receive(slab []byte, packets []conn.ReceivedPacket) (int, error) {
	for frame := range b.frames {
		b.mu.Lock()
		closed := b.isClosed
		b.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		if frame == nil {
			continue
		}
		packets[0] = conn.ReceivedPacket{Size: copy(slab, frame), Endpoint: fixtureEndpoint{}}
		b.taken <- struct{}{}
		return 1, nil
	}
	return 0, net.ErrClosed
}

func TestPacketConnCloseDrainsBindSentinel(t *testing.T) {
	b := &sentinelBind{
		fixtureBind: fixtureBind{closed: make(chan struct{})},
		frames:      make(chan []byte, 1),
		taken:       make(chan struct{}, 1),
	}
	blocked := func([]byte, []conn.ReceivedPacket) (int, error) {
		<-b.closed
		return 0, net.ErrClosed
	}
	p := newPacketConn(b, []conn.ReceiveFunc{blocked, blocked, b.receive}, func(protocol.NodeKey) bool { return true })
	p.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): fixtureEndpoint{}})
	done := make(chan error, 1)
	var once sync.Once
	startClose := func() { once.Do(func() { go func() { done <- p.Close() }() }) }
	t.Cleanup(func() {
		startClose()
		// Release the blocked sentinel send on the red run and join Close.
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("cleanup Close: %v", err)
				}
				return
			case <-b.frames:
			case <-timer.C:
				t.Error("cleanup could not release PacketConn.Close")
				return
			}
		}
	})
	// No subscriber: the QUIC endpoint has already stopped consuming.
	b.frames <- []byte("A")
	select {
	case <-b.taken:
	case <-time.After(2 * time.Second):
		t.Fatal("receive worker did not take frame A")
	}
	// A worker that dropped frame A must be back at the bind for frame B. One that
	// waited for a reader would leave B unread, and Close's sentinel without a
	// consumer.
	b.frames <- []byte("B")
	select {
	case <-b.taken:
	case <-time.After(2 * time.Second):
		t.Fatal("receive worker did not take frame B after dropping frame A")
	}
	startClose()
	select {
	case err := <-done:
		// Leave the completion available for cleanup to join without draining.
		done <- err
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PacketConn.Close blocked: bind sentinel had no consumer")
	}
}

func TestPacketConnReportsReceiveFailure(t *testing.T) {
	b := &fixtureBind{closed: make(chan struct{})}
	want := errors.New("receive failed")
	first := true
	p := newPacketConn(b, []conn.ReceiveFunc{func([]byte, []conn.ReceivedPacket) (int, error) {
		if first {
			first = false
			return 0, want
		}
		<-b.closed
		return 0, net.ErrClosed
	}}, nil)
	defer func() { _ = p.Close() }()
	errs := make(chan error, 2)
	subscribeTo(t, p, func([]byte, net.Addr) {}, func(err error) { errs <- err })
	select {
	case err := <-errs:
		if !errors.Is(err, want) {
			t.Fatalf("subscriber error=%v, want %v", err, want)
		}
	case <-time.After(time.Second):
		t.Fatal("receive failure never reached the subscriber")
	}
}

type sizedFixtureBind struct {
	fixtureBind
	size int
}

func (b *sizedFixtureBind) BatchSize() int { return b.size }

func TestPacketConnFiltersEmptyEntries(t *testing.T) {
	b := &sizedFixtureBind{fixtureBind{closed: make(chan struct{})}, 5}
	ready := make(chan struct{})
	ep := fixtureEndpoint{}
	peer := key.NewNode().Public()
	first := true
	p := newPacketConn(b, []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		<-ready
		if !first {
			<-b.closed
			return 0, net.ErrClosed
		}
		first = false
		copy(slab[8:], "left\x07right")
		packets[0] = conn.ReceivedPacket{Offset: 8, Size: 4, Endpoint: ep}
		// magicsock blanks only Size, leaving the previous endpoint and offset.
		packets[1] = conn.ReceivedPacket{Offset: len(slab), Endpoint: ep}
		packets[2] = conn.ReceivedPacket{}
		// The batching layer can append this one-byte GSO sentinel.
		packets[3] = conn.ReceivedPacket{Offset: 12, Size: 1, Endpoint: ep}
		packets[4] = conn.ReceivedPacket{Offset: 13, Size: 5, Endpoint: ep}
		return 5, nil
	}}, nil)
	defer func() { _ = p.Close() }()
	p.setPeers(map[key.NodePublic]conn.Endpoint{peer: ep})
	var c collector
	subscribeTo(t, p, c.deliver, noErr)
	close(ready)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	poll(t, ctx, func() bool { return len(c.take()) == 3 })
	got, froms := c.takeWithAddrs()
	for i, data := range []string{"left", "\x07", "right"} {
		if got[i] != data || froms[i] != (Addr{Key: nodeKey(peer)}) {
			t.Errorf("datagram %d=%q from %v, want %q from %v", i, got[i], froms[i], data, Addr{Key: nodeKey(peer)})
		}
	}
	if counts := p.Counters(); counts.UDP4 != 3 || counts.UnknownSourceDrops != 0 {
		t.Errorf("counters=%+v, want 3 UDP datagrams and no lazy drops for blank slots", counts)
	}
}

func TestPacketConnReceiveBatchCounters(t *testing.T) {
	b := &fixtureBind{closed: make(chan struct{})}
	ready := make(chan struct{})
	processed := make(chan struct{})
	ep := fixtureEndpoint{}
	call := 0
	p := newPacketConn(b, []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		<-ready
		call++
		switch call {
		case 1:
			packets[0] = conn.ReceivedPacket{} // Blank-only receives do not count.
			return 1, nil
		case 2, 3:
			copy(slab, "ab")
			packets[0] = conn.ReceivedPacket{Size: 1, Endpoint: ep}
			packets[1] = conn.ReceivedPacket{Offset: 1, Size: 1, Endpoint: ep}
			return call - 1, nil
		case 4:
			packets[0] = conn.ReceivedPacket{Size: 1} // Unattributed packets do not count.
			return 1, nil
		default:
			close(processed)
			<-b.closed
			return 0, net.ErrClosed
		}
	}}, nil)
	defer func() { _ = p.Close() }()
	p.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): ep})
	var c collector
	subscribeTo(t, p, c.deliver, noErr)
	close(ready)
	select {
	case <-processed: // The dropped-only call has passed through receive filtering.
	case <-time.After(5 * time.Second):
		t.Fatal("receive worker did not reach the last call")
	}
	if got := c.take(); len(got) != 3 {
		t.Fatalf("delivered %q, want 3 datagrams", got)
	}
	_ = p.Close()
	data, err := json.Marshal(p.Counters())
	if err != nil {
		t.Fatal(err)
	}
	var counts map[string]any
	if err := json.Unmarshal(data, &counts); err != nil {
		t.Fatal(err)
	}
	if counts["receive_batches"] != float64(2) || counts["mean_datagrams_per_receive_batch"] != 1.5 {
		t.Fatalf("counters=%s, want receive_batches=2 and mean_datagrams_per_receive_batch=1.5", data)
	}
}

// newPacketConn starts a packet conn whose receive functions are classified by
// position, in the order ReceiveIPv4, ReceiveIPv6, ReceiveDERP. It takes at most
// three functions. Production code classifies by name (newNamedPacketConn).
func newPacketConn(b conn.Bind, fns []conn.ReceiveFunc, allow func(protocol.NodeKey) bool) *packetConn {
	return newPacketConnWithRefusal(b, fns, allow, nil)
}

// newPacketConnWithRefusal is newPacketConn with a relay-refusal callback.
func newPacketConnWithRefusal(b conn.Bind, fns []conn.ReceiveFunc, allow func(protocol.NodeKey) bool, onRelayRefusal func(key.NodePublic)) *packetConn {
	return startPacketConn(b, fns, []receiveKind{receiveUDP4, receiveUDP6, receiveDERP}[:len(fns)], allow, onRelayRefusal, nil)
}

// feedRelayed starts a packet conn whose relay worker reads one packet from each
// endpoint of every feed call, as one receive batch, with the bytes "x". feed
// returns when the worker has taken the batch from the fake socket, not when the
// batch is delivered.
func feedRelayed(t *testing.T, allow func(protocol.NodeKey) bool, onRelayRefusal func(key.NodePublic)) (p *packetConn, feed func(eps ...conn.Endpoint)) {
	t.Helper()
	b := &sizedFixtureBind{fixtureBind{closed: make(chan struct{})}, 8}
	batches := make(chan []conn.Endpoint)
	blocked := func([]byte, []conn.ReceivedPacket) (int, error) { <-b.closed; return 0, net.ErrClosed }
	relay := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-b.closed:
			return 0, net.ErrClosed
		case eps := <-batches:
			for i, ep := range eps {
				packets[i] = conn.ReceivedPacket{Offset: i, Size: copy(slab[i:], "x"), Endpoint: ep}
			}
			return len(eps), nil
		}
	}
	p = newPacketConnWithRefusal(b, []conn.ReceiveFunc{blocked, blocked, relay}, allow, onRelayRefusal)
	t.Cleanup(func() { _ = p.Close() })
	return p, func(eps ...conn.Endpoint) { batches <- eps }
}

func TestPacketConnRelayedCounts(t *testing.T) {
	ka, kb := key.NewNode().Public(), key.NewNode().Public()
	epA, epB := taggedEndpoint{id: 1}, taggedEndpoint{id: 2}
	p, feed := feedRelayed(t, func(protocol.NodeKey) bool { return true }, nil)
	p.setPeers(map[key.NodePublic]conn.Endpoint{ka: epA})
	var c collector
	subscribeTo(t, p, c.deliver, noErr)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	want := func(step string, relayed, relayedSent uint64, a, b [2]uint64) {
		t.Helper()
		counts := p.Counters()
		if counts.Relayed != relayed || counts.RelayedSent != relayedSent {
			t.Errorf("%s: Relayed=%d RelayedSent=%d, want %d and %d", step, counts.Relayed, counts.RelayedSent, relayed, relayedSent)
		}
		if r, s := p.peerRelayedCounts(ka); [2]uint64{r, s} != a {
			t.Errorf("%s: peer a received,sent=%d,%d, want %v", step, r, s, a)
		}
		if r, s := p.peerRelayedCounts(kb); [2]uint64{r, s} != b {
			t.Errorf("%s: peer b received,sent=%d,%d, want %v", step, r, s, b)
		}
	}

	feed(epA, epA)
	poll(t, ctx, func() bool { return p.Counters().ReceiveBatches == 1 })
	want("admitted receive", 2, 0, [2]uint64{2, 0}, [2]uint64{})

	p.recordRelayedSent(ka)
	p.recordRelayedSent(kb) // not a peer: only the totals move
	want("sends", 4, 2, [2]uint64{2, 1}, [2]uint64{})

	p.setPeers(map[key.NodePublic]conn.Endpoint{ka: epA, kb: epB})
	want("a peer joins", 4, 2, [2]uint64{2, 1}, [2]uint64{})

	p.setPeers(map[key.NodePublic]conn.Endpoint{kb: epB})
	p.setPeers(map[key.NodePublic]conn.Endpoint{ka: epA, kb: epB})
	want("a peer leaves and rejoins", 4, 2, [2]uint64{}, [2]uint64{})
}

func TestPacketConnRelayRefusalRunsUnlocked(t *testing.T) {
	ka, kb := key.NewNode().Public(), key.NewNode().Public()
	epA, epB, stranger := taggedEndpoint{id: 1}, taggedEndpoint{id: 2}, taggedEndpoint{id: 9}
	var p *packetConn
	var mu sync.Mutex
	var refused []key.NodePublic
	onRefusal := func(k key.NodePublic) {
		// The callback runs on the receive worker, which must not hold p.mu.
		if !p.mu.TryLock() {
			t.Error("onRelayRefusal ran with packetConn.mu held")
		} else {
			p.mu.Unlock()
		}
		mu.Lock()
		refused = append(refused, k)
		mu.Unlock()
	}
	p, feed := feedRelayed(t, func(protocol.NodeKey) bool { return false }, onRefusal)
	p.setPeers(map[key.NodePublic]conn.Endpoint{ka: epA, kb: epB})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	refusals := func() []key.NodePublic {
		mu.Lock()
		defer mu.Unlock()
		return append([]key.NodePublic(nil), refused...)
	}

	// One refusal per peer per batch; a datagram from a source that is no peer
	// is refused by the gate too but names no peer.
	feed(epA, epA, epB, stranger)
	poll(t, ctx, func() bool { return len(refusals()) == 2 })
	feed(epA)
	poll(t, ctx, func() bool { return len(refusals()) == 3 })
	if got, want := refusals(), []key.NodePublic{ka, kb, ka}; !slices.Equal(got, want) {
		t.Errorf("refused peers=%v, want %v", got, want)
	}
	if counts := p.Counters(); counts.RelayedDrops != 5 || counts.ReceiveBatches != 0 || counts.NoEndpointDrops != 0 {
		t.Errorf("counters=%+v, want 5 relayed drops and no delivered batch", counts)
	}
	if r, _ := p.peerRelayedCounts(ka); r != 0 {
		t.Errorf("refused datagrams counted as received for peer a: %d", r)
	}
}

func TestReceiveFunctionsClassifiedByName(t *testing.T) {
	// The names come in another order than magicsock's, with ReceiveDERP first.
	names := []string{"ReceiveDERP", "ReceiveIPv4", "ReceiveIPv6"}
	// receiveAt starts a packet conn over those names, makes the function at
	// index deliver one packet from a known peer while the relayed-data check
	// refuses every peer, and returns the conn once its counters show the packet.
	// It also returns what the subscriber took and the peers named in refusals.
	receiveAt := func(t *testing.T, index int) (*packetConn, *collector, chan key.NodePublic) {
		t.Helper()
		b := &fixtureBind{closed: make(chan struct{})}
		blocked := func([]byte, []conn.ReceivedPacket) (int, error) { <-b.closed; return 0, net.ErrClosed }
		ready := make(chan struct{})
		ep := fixtureEndpoint{}
		peer := key.NewNode().Public()
		refused := make(chan key.NodePublic, 4)
		sent := false
		fns := []conn.ReceiveFunc{blocked, blocked, blocked}
		fns[index] = func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
			<-ready
			if sent {
				return blocked(slab, packets)
			}
			sent = true
			packets[0] = conn.ReceivedPacket{Size: copy(slab, "data"), Endpoint: ep}
			return 1, nil
		}
		p, err := newNamedPacketConn(b, fns, names, func(protocol.NodeKey) bool { return false }, func(k key.NodePublic) { refused <- k }, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		p.setPeers(map[key.NodePublic]conn.Endpoint{peer: ep})
		var c collector
		subscribeTo(t, p, c.deliver, noErr)
		close(ready)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		poll(t, ctx, func() bool { n := p.Counters(); return n.UDP4+n.UDP6+n.Relayed == 1 })
		return p, &c, refused
	}
	for _, tc := range []struct {
		index int
		gated bool
	}{{0, true}, {1, false}, {2, false}} {
		t.Run(names[tc.index], func(t *testing.T) {
			p, c, refused := receiveAt(t, tc.index)
			counts := p.Counters()
			where := fmt.Sprintf("function named %s at index %d", names[tc.index], tc.index)
			wantDrops := uint64(0)
			if tc.gated {
				wantDrops = 1
			}
			if counts.RelayedDrops != wantDrops {
				t.Errorf("%s: RelayedDrops=%d, want %d", where, counts.RelayedDrops, wantDrops)
			}
			if gotRelayed := counts.Relayed == 1; gotRelayed != tc.gated {
				t.Errorf("%s: Relayed counter=%d, UDP4=%d, UDP6=%d", where, counts.Relayed, counts.UDP4, counts.UDP6)
			}
			if tc.gated {
				select {
				case <-refused:
				case <-time.After(5 * time.Second):
					t.Errorf("%s: the refusal was not reported", where)
				}
				if got := c.take(); len(got) != 0 {
					t.Errorf("%s: refused datagram was delivered: %q", where, got)
				}
				return
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			poll(t, ctx, func() bool { return len(c.take()) == 1 })
			if got := c.take(); got[0] != "data" {
				t.Errorf("%s: delivered %q, want the datagram", where, got)
			}
			if len(refused) != 0 {
				t.Errorf("%s: a conn that was not relayed reported a refusal", where)
			}
		})
	}
	for name, got := range map[string][]string{
		"unknown name":   {"ReceiveIPv4", "ReceiveIPv6", "ReceiveOther"},
		"repeated name":  {"ReceiveIPv4", "ReceiveIPv4", "ReceiveDERP"},
		"missing family": {"ReceiveIPv4", "ReceiveDERP"},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			b := &fixtureBind{closed: make(chan struct{})}
			blocked := func([]byte, []conn.ReceivedPacket) (int, error) { <-b.closed; return 0, net.ErrClosed }
			fns := make([]conn.ReceiveFunc, len(got))
			for i := range fns {
				fns[i] = blocked
			}
			p, err := newNamedPacketConn(b, fns, got, func(protocol.NodeKey) bool { return true }, nil, nil)
			if p != nil {
				_ = p.Close()
			}
			if err == nil || p != nil {
				t.Fatalf("receive names %v: error=%v, conn=%v, want a refusal and no conn", got, err, p != nil)
			}
		})
	}
}
