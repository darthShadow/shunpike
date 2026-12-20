package engine

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

func TestPacketConnDropsUnknownSource(t *testing.T) {
	b := &fixtureBind{closed: make(chan struct{})}
	processed := make(chan struct{})
	calls := 0
	p := newPacketConn(b, []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		calls++
		if calls == 1 {
			packets[0] = conn.ReceivedPacket{Size: copy(slab, "unknown"), Endpoint: fixtureEndpoint{}}
			return 1, nil
		}
		close(processed)
		<-b.closed
		return 0, net.ErrClosed
	}}, nil)
	defer func() { _ = p.Close() }()
	var c collector
	subscribeTo(t, p, c.deliver, noErr)
	select {
	case <-processed:
	case <-time.After(time.Second):
		t.Fatal("unknown source was not dropped")
	}
	counts := p.Counters()
	if counts.UnknownSourceDrops != 1 {
		t.Fatalf("UnknownSourceDrops=%d, want 1", counts.UnknownSourceDrops)
	}
	if got := c.take(); len(got) != 0 {
		t.Fatalf("subscriber got %q from an unknown source", got)
	}
	if counts.NoEndpointDrops != 0 || counts.ReceiveBatches != 0 {
		t.Fatalf("counters=%+v: a datagram dropped for its source is neither a delivered batch nor a no-endpoint drop", counts)
	}
}

func TestReceiveFunctionOrder(t *testing.T) {
	for kind := range 3 {
		t.Run(string(rune('0'+kind)), func(t *testing.T) {
			b := &fixtureBind{closed: make(chan struct{})}
			ready := make(chan struct{})
			ep := fixtureEndpoint{}
			k := key.NewNode().Public()
			blocked := func([]byte, []conn.ReceivedPacket) (int, error) { <-b.closed; return 0, net.ErrClosed }
			fns := []conn.ReceiveFunc{blocked, blocked, blocked}
			once := false
			fns[kind] = func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
				<-ready
				if once {
					return blocked(slab, packets)
				}
				once = true
				packets[0] = conn.ReceivedPacket{Size: copy(slab, "data"), Endpoint: ep}
				return 1, nil
			}
			p := newPacketConn(b, fns, func(protocol.NodeKey) bool { return true })
			defer func() { _ = p.Close() }()
			p.setPeers(map[key.NodePublic]conn.Endpoint{k: ep})
			var c collector
			subscribeTo(t, p, c.deliver, noErr)
			close(ready)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			poll(t, ctx, func() bool { return p.Counters().ReceiveBatches == 1 })
			counts := p.Counters()
			for i, n := range []uint64{counts.UDP4, counts.UDP6, counts.Relayed} {
				want := uint64(0)
				if i == kind {
					want = 1
				}
				if n != want {
					t.Fatalf("kind=%d counter=%d got=%d want=%d", kind, i, n, want)
				}
			}
		})
	}
}
