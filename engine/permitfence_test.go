package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// permitFixture is an engine state whose packet permit a test closes, and the
// permit check the engine hands its packet conn.
type permitFixture struct {
	e *Engine
	w *permitAt
}

// newPermitFixture returns a fixture whose permission is open for an hour.
func newPermitFixture() permitFixture {
	w := &permitAt{end: time.Now().Add(time.Hour)}
	return permitFixture{e: newEngineState(Config{PacketPermitDeadline: w.until}), w: w}
}

// closePermit ends the permission, as the host does when a lease ends.
func (f permitFixture) closePermit() { f.w.set(time.Now().Add(-time.Second)) }

func (f permitFixture) permit() func() bool { return f.e.packetPermitOpen }

// newPermitConn starts a packet conn over b with the fixture's permit check, one
// receive function (a UDP4 one) and no peers.
func newPermitConn(t *testing.T, f permitFixture, b conn.Bind, receive conn.ReceiveFunc) *packetConn {
	t.Helper()
	fns := []conn.ReceiveFunc{receive}
	p := startPacketConn(b, fns, []receiveKind{receiveUDP4}, func(protocol.NodeKey) bool { return true }, nil, f.permit())
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// idleReceive is a receive function that reads nothing until the bind closes.
func idleReceive(closed <-chan struct{}) conn.ReceiveFunc {
	return func([]byte, []conn.ReceivedPacket) (int, error) { <-closed; return 0, net.ErrClosed }
}

// A permission that ends while the subscriber holds the first datagram of a batch
// stops the rest of the batch: the engine checks the permit before each delivery,
// not once per batch.
func TestPermitFenceInbound(t *testing.T) {
	f := newPermitFixture()
	b := &sizedFixtureBind{fixtureBind{closed: make(chan struct{})}, 4}
	ep := fixtureEndpoint{}
	feed := make(chan struct{})
	receive := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-b.closed:
			return 0, net.ErrClosed
		case <-feed:
		}
		copy(slab, "ab")
		packets[0] = conn.ReceivedPacket{Offset: 0, Size: 1, Endpoint: ep}
		packets[1] = conn.ReceivedPacket{Offset: 1, Size: 1, Endpoint: ep}
		return 2, nil
	}
	p := newPermitConn(t, f, b, receive)
	p.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): ep})

	var c collector
	entered, release := make(chan struct{}), make(chan struct{})
	subscribeTo(t, p, func(data []byte, from net.Addr) {
		c.deliver(data, from)
		if len(c.take()) == 1 {
			close(entered)
			<-release
		}
	}, noErr)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	feed <- struct{}{}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the first datagram was not delivered")
	}
	f.closePermit()
	close(release)
	poll(t, ctx, func() bool { return p.Counters().ReceiveBatches == 1 })

	counts := p.Counters()
	if got := c.take(); len(got) != 1 || got[0] != "a" {
		t.Errorf("datagram 2 delivered after the permit closed: delivered %q, want only %q", got, "a")
	}
	if counts.PermitDrops != 1 || counts.NoEndpointDrops != 0 || counts.ReceiveBatches != 1 || counts.MeanDatagramsPerReceiveBatch != 1 {
		t.Errorf("PermitDrops=%d NoEndpointDrops=%d ReceiveBatches=%d MeanDatagramsPerReceiveBatch=%v, want 1, 0, 1 and 1", counts.PermitDrops, counts.NoEndpointDrops, counts.ReceiveBatches, counts.MeanDatagramsPerReceiveBatch)
	}
}

// Once the permission has ended, an outbound datagram or train reaches no bind
// send on either bind branch, counts as the datagrams it holds, and reports
// success, as a lost datagram does.
func TestPermitFenceOutbound(t *testing.T) {
	// bindSends reports the bind's Send calls and SendSegments calls so far.
	type bindSends func() (sends, trains int)
	for _, tc := range []struct {
		name string
		bind func() (conn.Bind, <-chan struct{}, bindSends)
	}{
		{"bind with SendSegments", func() (conn.Bind, <-chan struct{}, bindSends) {
			b := &trainBind{segmentBind: segmentBind{fixtureBind: fixtureBind{closed: make(chan struct{})}}}
			return b, b.closed, func() (int, int) { return b.calls, len(b.trains) }
		}},
		{"bind without SendSegments", func() (conn.Bind, <-chan struct{}, bindSends) {
			b := &segmentBind{fixtureBind: fixtureBind{closed: make(chan struct{})}}
			return b, b.closed, func() (int, int) { return b.calls, 0 }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPermitFixture()
			b, closed, sent := tc.bind()
			p := newPermitConn(t, f, b, idleReceive(closed))
			k := key.NewNode().Public()
			p.setPeers(map[key.NodePublic]conn.Endpoint{k: fixtureEndpoint{}})
			addr := Addr{Key: nodeKey(k)}

			// While the permission is open, the same write reaches the bind.
			if n, err := p.WriteTo([]byte("open"), addr); err != nil || n != 4 {
				t.Fatalf("write while open: n=%d err=%v", n, err)
			}
			before := p.Counters()
			if sends, _ := sent(); sends != 1 || before.BindSends != 1 || before.SendDatagrams != 1 || before.PermitDrops != 0 {
				t.Fatalf("while open: bind sends=%d counters=%+v, want one send and no permit drop", sends, before)
			}

			f.closePermit()
			if n, err := p.WriteTo([]byte("closed"), addr); err != nil || n != 6 {
				t.Errorf("WriteTo after the permit closed: n=%d err=%v, want 6 and nil", n, err)
			}
			// A 3-segment train, then a train of two segments and a short one.
			if n, err := p.WriteSegments([]byte("aaaabbbbcccc"), addr, 4); err != nil || n != 12 {
				t.Errorf("WriteSegments after the permit closed: n=%d err=%v, want 12 and nil", n, err)
			}
			if n, err := p.WriteSegments([]byte("aaaabbbbc"), addr, 4); err != nil || n != 9 {
				t.Errorf("WriteSegments with a short last segment after the permit closed: n=%d err=%v, want 9 and nil", n, err)
			}

			sends, trains := sent()
			counts := p.Counters()
			if sends != 1 || trains != 0 {
				t.Errorf("after the permit closed: Send calls=%d SendSegments calls=%d, want the one send from before and no train", sends, trains)
			}
			if counts.PermitDrops != 1+3+3 {
				t.Errorf("PermitDrops=%d, want 7 (1 datagram, then 3 and 3 segments)", counts.PermitDrops)
			}
			if counts.BindSends != before.BindSends || counts.SendDatagrams != before.SendDatagrams {
				t.Errorf("BindSends=%d SendDatagrams=%d after the permit closed, want %d and %d as before it", counts.BindSends, counts.SendDatagrams, before.BindSends, before.SendDatagrams)
			}
		})
	}
}

// A peer the expiry loop already removed sees silent loss once the permission
// has ended, not a lease error. Before it ends, the lease error stands.
func TestPermitFenceUnknownPeer(t *testing.T) {
	f := newPermitFixture()
	b := &fixtureBind{closed: make(chan struct{})}
	p := newPermitConn(t, f, b, idleReceive(b.closed))
	addr := Addr{Key: nodeKey(key.NewNode().Public())}
	payload := []byte("hello")

	if _, err := p.writeTo(payload, addr); err == nil || !strings.Contains(err.Error(), "no active lease") {
		t.Fatalf("writeTo to an unknown peer while open: err=%v, want the lease error", err)
	}
	if got := p.Counters().PermitDrops; got != 0 {
		t.Fatalf("PermitDrops=%d while open, want 0", got)
	}
	f.closePermit()
	if n, err := p.writeTo(payload, addr); err != nil || n != len(payload) {
		t.Errorf("writeTo to an unknown peer after the permit closed: n=%d err=%v, want %d and nil, not the lease error", n, err, len(payload))
	}
	if got := p.Counters().PermitDrops; got != 1 {
		t.Errorf("PermitDrops=%d after the permit closed, want 1", got)
	}
}

// The first read that finds the permission ended latches it and wakes the
// expiry loop, so the loop removes the peers at once, whichever path made the
// read.
func TestPermitFenceWakesExpiry(t *testing.T) {
	f := newPermitFixture()
	b := &fixtureBind{closed: make(chan struct{})}
	p := newPermitConn(t, f, b, idleReceive(b.closed))
	addr := Addr{Key: nodeKey(key.NewNode().Public())}

	if _, err := p.writeTo([]byte("open"), addr); err == nil {
		t.Fatal("setup: writeTo to an unknown peer while open returned no error")
	}
	select {
	case <-f.e.leaseChanged:
		t.Fatal("leaseChanged signaled while the permission was open")
	default:
	}
	f.closePermit()
	// The write itself is TestPermitFenceUnknownPeer's subject, so its result is
	// not checked here.
	_, _ = p.writeTo([]byte("closed"), addr)
	if !f.e.permitEnded.Load() {
		t.Error("the first closed read did not latch the permit")
	}
	select {
	case <-f.e.leaseChanged:
	default:
		t.Error("the first closed read did not signal leaseChanged")
	}
}
