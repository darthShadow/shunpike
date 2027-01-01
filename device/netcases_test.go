package device

// Network cases: two engines with raw connections and streams on the simulated
// network, each case one thing a real path does to them. Like the rest of the
// rig's tests, none runs in parallel.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/disco"
	"tailscale.com/net/stun"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

var netProto = engine.Protocol{Name: "net-case/1", CloseCode: 0x301}

// netWait bounds a wait for a state that a working network reaches.
const netWait = 30 * time.Second

// netPair is a vpair whose a accepts connections and whose b dials it.
type netPair struct {
	*vpair
	pin      string
	accepted <-chan *engine.Conn
}

// newNetPair links two engines that far apart and waits for their direct path.
func newNetPair(t *testing.T, rtt time.Duration) *netPair {
	t.Helper()
	tc, pin := hostTLS(t)
	p := &netPair{pin: pin, vpair: newVPair(t, rtt/2, func(c *engine.Config) {
		c.Serve = &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()}
	})}
	p.accepted = handOver(t, p.a)
	p.waitDirect(t, netWait)
	return p
}

// handOver serves netProto on e: each connection is sent on the channel and
// stays open until it ends.
func handOver(t *testing.T, e *engine.Engine) <-chan *engine.Conn {
	t.Helper()
	accepted := make(chan *engine.Conn, 1)
	if _, err := e.Handle(netProto, func(c *engine.Conn) {
		accepted <- c
		<-c.Context().Done()
	}); err != nil {
		t.Fatal(err)
	}
	return accepted
}

// dial connects b to a and returns both ends of the connection.
func (p *netPair) dial(ctx context.Context, t *testing.T, policy engine.Policy) (dialer, accepter *engine.Conn) {
	t.Helper()
	dialer, err := p.b.Dial(ctx, p.a.PublicKey(), engine.DialConfig{Protocol: netProto, Pin: p.pin, Policy: policy})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	select {
	case accepter = <-p.accepted:
	case <-ctx.Done():
		t.Fatalf("the dialed connection was not accepted: %v", ctx.Err())
	}
	return dialer, accepter
}

// netPayload is the byte sequence every case sends and checks.
func netPayload() *rand.ChaCha8 { return rand.NewChaCha8([32]byte{1}) }

func netBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = netPayload().Read(b)
	return b
}

// netStream is a stream both ways whose reads and writes end with ctx's deadline.
func netStream(ctx context.Context, open func(context.Context) (*engine.Stream, error)) (*engine.Stream, error) {
	s, err := open(ctx)
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		if err := s.SetDeadline(d); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// writeAll writes b on s and ends the write side.
func writeAll(s *engine.Stream, b []byte) error {
	if _, err := s.Write(b); err != nil {
		return err
	}
	return s.Close()
}

// sendBytes sends size bytes on a new stream and checks that all arrive intact.
func sendBytes(ctx context.Context, t *testing.T, from, to *engine.Conn, size int) {
	t.Helper()
	want := netBytes(size)
	sent := make(chan error, 1)
	go func() {
		s, err := netStream(ctx, from.OpenStream)
		if err == nil {
			err = writeAll(s, want)
		}
		sent <- err
	}()
	s, err := netStream(ctx, to.AcceptStream)
	if err != nil {
		t.Fatalf("accept the stream: %v", err)
	}
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read %d of %d bytes, intact=%t: %v", len(got), size, bytes.Equal(got, want), err)
	}
	if err := <-sent; err != nil {
		t.Fatalf("send: %v", err)
	}
}

// echoBytes sends size bytes from dialer, has accepter send them back on the
// same stream, and checks the reply.
func echoBytes(ctx context.Context, t *testing.T, dialer, accepter *engine.Conn, size int) {
	t.Helper()
	want := netBytes(size)
	echoed := make(chan error, 1)
	go func() {
		s, err := netStream(ctx, accepter.AcceptStream)
		if err == nil {
			_, err = io.Copy(s, s)
		}
		if err == nil {
			err = s.Close()
		}
		echoed <- err
	}()
	s, err := netStream(ctx, dialer.OpenStream)
	if err != nil {
		t.Fatalf("open a stream: %v", err)
	}
	if err := writeAll(s, want); err != nil {
		t.Fatalf("send: %v", err)
	}
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("echo of %d bytes returned %d, intact=%t: %v", size, len(got), bytes.Equal(got, want), err)
	}
	if err := <-echoed; err != nil {
		t.Fatalf("echo: %v", err)
	}
}

// pollNet checks ok every 5 ms of virtual time until it holds, up to limit.
func pollNet(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > limit {
			t.Fatalf("no %s after %v of virtual time", what, limit)
		}
	}
}

// netFlow is a transfer on one stream that runs until finish. It is paced at
// 25 KiB each 10 ms, about 20 Mbit/s, as the network has no bandwidth limit.
type netFlow struct {
	stop chan struct{}
	got  atomic.Int64 // bytes read and checked
	sent chan netSent
	read chan error
}

type netSent struct {
	n   int64
	err error
}

func startFlow(ctx context.Context, t *testing.T, from, to *engine.Conn) *netFlow {
	t.Helper()
	s, err := netStream(ctx, from.OpenStream)
	if err != nil {
		t.Fatalf("open the transfer's stream: %v", err)
	}
	f := &netFlow{stop: make(chan struct{}), sent: make(chan netSent, 1), read: make(chan error, 1)}
	go func() {
		src, b := netPayload(), make([]byte, 25<<10)
		var n int64
		for {
			select {
			case <-f.stop:
				f.sent <- netSent{n, s.Close()}
				return
			default:
			}
			_, _ = src.Read(b)
			if _, err := s.Write(b); err != nil {
				f.sent <- netSent{n, err}
				return
			}
			n += int64(len(b))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() { f.read <- f.receive(ctx, to) }()
	return f
}

func (f *netFlow) receive(ctx context.Context, to *engine.Conn) error {
	s, err := netStream(ctx, to.AcceptStream)
	if err != nil {
		return err
	}
	src, got, want := netPayload(), make([]byte, 32<<10), make([]byte, 32<<10)
	for {
		n, err := s.Read(got)
		_, _ = src.Read(want[:n])
		if !bytes.Equal(got[:n], want[:n]) {
			return fmt.Errorf("wrong bytes after %d", f.got.Load())
		}
		f.got.Add(int64(n))
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// finish ends the transfer and checks that every byte sent arrived intact.
func (f *netFlow) finish(t *testing.T) {
	t.Helper()
	close(f.stop)
	sent := <-f.sent
	if sent.err != nil {
		t.Errorf("send: %v", sent.err)
	}
	if err := <-f.read; err != nil {
		t.Errorf("receive: %v", err)
	}
	if got := f.got.Load(); got != sent.n {
		t.Errorf("received %d of %d bytes sent", got, sent.n)
	}
}

// netEnd is one end of a transfer: an engine and the machine it runs on.
type netEnd struct {
	e *engine.Engine
	h *vhost
}

func (x netEnd) direct(peer netEnd) bool {
	return x.e.Path(peer.e.PublicKey()).Class == engine.PathDirect
}

type outageRow struct {
	name           string
	rtt, outage    time.Duration
	dialerReceives bool
	receiverLast   bool
	limit          time.Duration // for 20 kB to arrive once both ends are direct
}

// TestNetOutageRecovery cuts a live transfer long enough for both ends to lose
// their direct path, then lets one end's path return after the other's: the late
// end hears no disco pong until 400 ms after the early end reads a direct path.
//
// The receiver-last row fails when the late receiver does not acknowledge at once
// what it has: the sender then waits out its probe timeout. The sender-last rows
// fail when the early receiver acknowledges packets from before the outage: the
// sender takes the outage as a round trip and backs off.
func TestNetOutageRecovery(t *testing.T) {
	for _, row := range []outageRow{
		{name: "350ms_dialer_receives_receiver_last", rtt: 350 * time.Millisecond, outage: 6200 * time.Millisecond, dialerReceives: true, receiverLast: true, limit: 3 * time.Second},
		{name: "40ms_dialer_receives_sender_last", rtt: 40 * time.Millisecond, outage: 7 * time.Second, dialerReceives: true, limit: time.Second},
		{name: "40ms_accepter_receives_sender_last", rtt: 40 * time.Millisecond, outage: 7 * time.Second, limit: time.Second},
	} {
		t.Run(row.name, func(t *testing.T) {
			virtualTime(t, func(t *testing.T) { outageRecovery(t, row) })
		})
	}
}

func outageRecovery(t *testing.T, row outageRow) {
	p := newNetPair(t, row.rtt)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	dc, ac := p.dial(ctx, t, engine.DefaultDialPolicy())

	from, to := ac, dc
	sender, receiver := netEnd{p.a, p.ha}, netEnd{p.b, p.hb}
	if !row.dialerReceives {
		from, to = dc, ac
		sender, receiver = receiver, sender
	}
	early, late := sender, receiver
	if !row.receiverLast {
		early, late = receiver, sender
	}

	// cut loses everything both machines send; holdPongs loses the disco pongs
	// sent to the late end.
	var cut, holdPongs atomic.Bool
	lateIP := late.h.ip
	hook := func(_, dst netip.AddrPort, data []byte) bool {
		return cut.Load() || holdPongs.Load() && dst.Addr().Unmap() == lateIP && len(data) == discoPongLen && disco.LooksLikeDiscoWrapper(data)
	}
	for _, d := range []vdirection{{p.ha.ip, p.hb.ip}, {p.hb.ip, p.ha.ip}, {p.ha.ip, p.v.stun.Addr()}, {p.hb.ip, p.v.stun.Addr()}} {
		p.v.f.shape(d.from, d.to, vshape{dropHook: hook})
	}

	flow := startFlow(ctx, t, from, to)
	time.Sleep(max(time.Second, 10*row.rtt))
	if flow.got.Load() == 0 {
		t.Fatal("nothing arrived before the outage")
	}

	cut.Store(true)
	time.Sleep(row.outage)
	if sender.direct(receiver) || receiver.direct(sender) {
		t.Fatalf("the %v outage did not withdraw both direct paths: sender direct=%t, receiver direct=%t", row.outage, sender.direct(receiver), receiver.direct(sender))
	}
	holdPongs.Store(true)
	cut.Store(false)
	pollNet(t, netWait, "direct path at the early end", func() bool { return early.direct(late) })
	time.Sleep(400 * time.Millisecond)
	if late.direct(early) {
		t.Fatal("the late end read a direct path while its pongs were held, so the row forces no order")
	}
	holdPongs.Store(false)
	pollNet(t, netWait, "direct path at both ends", func() bool { return early.direct(late) && late.direct(early) })

	base, start := flow.got.Load(), time.Now()
	pollNet(t, netWait, "20 kB of new payload", func() bool { return flow.got.Load() >= base+20_000 })
	gap := time.Since(start)
	t.Logf("20 kB arrived %v after both ends read a direct path", gap)
	if gap > row.limit {
		t.Errorf("20 kB arrived %v after both ends read a direct path, limit %v", gap, row.limit)
	}
	flow.finish(t)
	if dc.Context().Err() != nil || ac.Context().Err() != nil {
		t.Errorf("the connection ended: dialer %v, accepter %v", context.Cause(dc.Context()), context.Cause(ac.Context()))
	}
}

// TestNetBurstDelivery holds the data direction for 30 ms of every 60 ms, so
// packets arrive in batches larger than quic-go's queue of 256 unprocessed
// packets. A dialer's receive path waits for room, so none is lost. The 350 ms
// row sends more, because a shorter transfer there can pass even with a queue
// that drops.
func TestNetBurstDelivery(t *testing.T) {
	for _, row := range []struct {
		rtt  time.Duration
		size int
	}{
		{40 * time.Millisecond, 8 << 20},
		{150 * time.Millisecond, 8 << 20},
		{350 * time.Millisecond, 32 << 20},
	} {
		t.Run(row.rtt.String(), func(t *testing.T) {
			virtualTime(t, func(t *testing.T) { burstDelivery(t, row.rtt, row.size) })
		})
	}
}

func burstDelivery(t *testing.T, rtt time.Duration, size int) {
	p := newNetPair(t, rtt)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	policy := engine.DefaultDialPolicy()
	policy.BlockReceiveQueue = true // the default, set here because it is what this case guards
	dc, ac := p.dial(ctx, t, policy)
	p.v.f.shape(p.ha.ip, p.hb.ip, vshape{freezeEvery: 60 * time.Millisecond, freezeFor: 30 * time.Millisecond})
	accepterSocket, dialerSocket := p.ha.only(t), p.hb.only(t)

	sendBytes(ctx, t, ac, dc, size)

	batch, lost := p.v.f.counts(p.ha.ip, p.hb.ip).maxBatch, ac.Stats().PacketsLost
	t.Logf("largest batch %d packets, %d lost", batch, lost)
	if batch <= 256 {
		t.Errorf("the largest batch a freeze released was %d packets, want more than 256", batch)
	}
	if a, b := accepterSocket.drops.Load(), dialerSocket.drops.Load(); a != 0 || b != 0 {
		t.Errorf("the sockets dropped %d and %d packets, want none", a, b)
	}
	if lost != 0 {
		t.Errorf("the sender counts %d packets lost, want none", lost)
	}
}

// TestNetSilentPortMoves moves one machine's NAT mapping eight times in a row
// while the coordination service gives neither engine the other's new address.
// Signaling stays up. After each move the peer must read the new address and
// the connection must carry a fresh numbered request and reply.
func TestNetSilentPortMoves(t *testing.T) {
	for _, rtt := range []time.Duration{40 * time.Millisecond, 150 * time.Millisecond, 350 * time.Millisecond} {
		for _, mover := range []string{"dialer", "accepter"} {
			t.Run(fmt.Sprintf("%v_%s_moves", rtt, mover), func(t *testing.T) {
				virtualTime(t, func(t *testing.T) { silentPortMoves(t, rtt, mover == "dialer") })
			})
		}
	}
}

func silentPortMoves(t *testing.T, rtt time.Duration, dialerMoves bool) {
	v := newVNet(t, rtt/2)
	vc := newVCoord(v.ctx, t)
	tc, pin := hostTLS(t)
	p := &netPair{pin: pin, vpair: &vpair{v: v, ha: v.f.host("198.51.100.10"), hb: v.f.host("198.51.100.20")}}
	p.a = v.engine(t, p.ha, func(c *engine.Config) {
		c.Signaling = vc.hostSignaling()
		c.Serve = &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()}
	})
	p.accepted = handOver(t, p.a)
	// The service holds both engines without endpoints, so that signaling admits
	// them; only linkEngines tells them where the other is.
	entry := server.HostEntry{Label: "host", NodeKey: p.a.PublicKey(), DiscoKey: p.a.DiscoKey()}
	owner := server.NewHostOwner()
	if err := vc.srv.ClaimHost(v.ctx, entry, "", owner); err != nil {
		t.Fatal(err)
	}
	close(vc.ready)
	ref := server.DeviceRef{Account: "account", Device: "peer"}
	p.b = v.engine(t, p.hb, func(c *engine.Config) { c.Signaling = vc.deviceSignaling(ref, c.PrivateKey.Public()) })
	expires := time.Now().Add(time.Hour)
	key := p.b.PublicKey()
	if _, err := vc.srv.Enroll(v.ctx, ref, key, nil, nil, expires); err != nil {
		t.Fatal(err)
	}
	principal := server.Principal{Ref: ref, NodeKey: key, Expires: expires}
	if err := vc.srv.Register(v.ctx, principal, protocol.Registration{NodeKey: key, DiscoKey: p.b.DiscoKey()}); err != nil {
		t.Fatal(err)
	}
	unlink := linkEngines(v.ctx, p.a, p.b)
	t.Cleanup(unlink)
	p.waitDirect(t, netWait)
	pollNet(t, netWait, "signaling connection from both engines", func() bool { return vc.region.Stats().Connections == 2 })
	unlink()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	dc, ac := p.dial(ctx, t, engine.DefaultDialPolicy())
	const size = 64
	go func() {
		s, err := netStream(ctx, ac.AcceptStream)
		if err != nil {
			return
		}
		for b := make([]byte, size); ; {
			if _, err := io.ReadFull(s, b); err != nil {
				return
			}
			if _, err := s.Write(b); err != nil {
				return
			}
		}
	}()
	s, err := netStream(ctx, dc.OpenStream)
	if err != nil {
		t.Fatal(err)
	}

	moving, watching := netEnd{p.b, p.hb}, netEnd{p.a, p.ha}
	if !dialerMoves {
		moving, watching = watching, moving
	}
	port := moving.h.only(t).port
	for seq := 1; seq <= 8; seq++ {
		if err := vc.srv.PutHost(v.ctx, entry, owner); err != nil { // the host's presence lapses unrenewed
			t.Fatal(err)
		}
		moving.h.remap(100)
		moved, start := netip.AddrPortFrom(moving.h.ip, port+uint16(100*seq)), time.Now()
		if err := s.SetDeadline(start.Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		request, reply := make([]byte, size), make([]byte, size)
		request[0] = byte(seq)
		if _, err := s.Write(request); err != nil {
			t.Fatalf("move %d: send the request: %v", seq, err)
		}
		if _, err := io.ReadFull(s, reply); err != nil {
			t.Fatalf("move %d: no reply within 15 s: %v (peer reads %+v, the new address is %v)", seq, err, watching.e.Path(moving.e.PublicKey()), moved)
		}
		if !bytes.Equal(reply, request) {
			t.Fatalf("move %d: reply numbered %d, want %d", seq, reply[0], seq)
		}
		pollNet(t, 15*time.Second-time.Since(start), fmt.Sprintf("path to %v at the peer after move %d", moved, seq), func() bool {
			got := watching.e.Path(moving.e.PublicKey())
			return got.Class == engine.PathDirect && got.Endpoint == moved
		})
		t.Logf("move %d: %v", seq, time.Since(start))
	}
}

// TestNetDamagedLink sends 2 MiB across a data direction with one fault each.
// The network's random choices are seeded, and each case checks that its fault
// happened.
func TestNetDamagedLink(t *testing.T) {
	faults := []struct {
		name  string
		shape vshape
		count func(vcounts) int
		exact int // 0: any count above 0
	}{
		{name: "reorder_5ms", shape: vshape{reorderPct: 5, reorderDelay: 5 * time.Millisecond}, count: func(c vcounts) int { return c.reordered }},
		{name: "reorder_60ms", shape: vshape{reorderPct: 5, reorderDelay: 60 * time.Millisecond}, count: func(c vcounts) int { return c.reordered }},
		{name: "duplicate", shape: vshape{dupPct: 20}, count: func(c vcounts) int { return c.duplicated }},
		{name: "corrupt", shape: vshape{corruptPct: 2}, count: func(c vcounts) int { return c.corrupted }},
		{name: "loss_burst", shape: vshape{burstStart: 400, burstLen: 60}, count: func(c vcounts) int { return c.burstDropped }, exact: 60},
		{name: "jitter", shape: vshape{jitter: 30 * time.Millisecond}, count: func(c vcounts) int { return c.jittered }},
	}
	for _, rtt := range []time.Duration{40 * time.Millisecond, 150 * time.Millisecond} {
		for _, fault := range faults {
			t.Run(fmt.Sprintf("%v_%s", rtt, fault.name), func(t *testing.T) {
				virtualTime(t, func(t *testing.T) {
					p := newNetPair(t, rtt)
					ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
					defer cancel()
					dc, ac := p.dial(ctx, t, engine.DefaultDialPolicy())
					p.v.f.shape(p.ha.ip, p.hb.ip, fault.shape)
					accepterSocket, dialerSocket := p.ha.only(t), p.hb.only(t)

					sendBytes(ctx, t, ac, dc, 2<<20)

					n := fault.count(p.v.f.counts(p.ha.ip, p.hb.ip))
					t.Logf("fault happened %d times, network seed PCG(1, 2)", n)
					switch {
					case fault.exact == 0 && n == 0:
						t.Error("the fault happened 0 times, want at least one")
					case fault.exact != 0 && n != fault.exact:
						t.Errorf("the fault happened %d times, want %d", n, fault.exact)
					}
					if a, b := accepterSocket.drops.Load(), dialerSocket.drops.Load(); a != 0 || b != 0 {
						t.Errorf("the sockets dropped %d and %d packets, want none", a, b)
					}
				})
			})
		}
	}
}

// firstFlightDrop loses one end's QUIC packets numbered first to last, counted
// from 1 at the dial.
type firstFlightDrop struct {
	name         string
	fromAccepter bool
	first, last  int64
}

// TestNetFirstFlightDrops loses the first packets of a handshake from either
// end, and the second packet of the dialer's first flight, which carries the
// rest of its ClientHello.
func TestNetFirstFlightDrops(t *testing.T) {
	drops := []firstFlightDrop{{name: "dialer_second", first: 2, last: 2}}
	for _, n := range []int64{1, 2, 3, 5, 8} {
		drops = append(drops,
			firstFlightDrop{name: fmt.Sprintf("dialer_first_%d", n), first: 1, last: n},
			firstFlightDrop{name: fmt.Sprintf("accepter_first_%d", n), fromAccepter: true, first: 1, last: n})
	}
	for _, rtt := range []time.Duration{40 * time.Millisecond, 150 * time.Millisecond, 350 * time.Millisecond} {
		for _, drop := range drops {
			t.Run(fmt.Sprintf("%v_%s", rtt, drop.name), func(t *testing.T) {
				virtualTime(t, func(t *testing.T) { firstFlight(t, rtt, drop) })
			})
		}
	}
}

func firstFlight(t *testing.T, rtt time.Duration, drop firstFlightDrop) {
	p := newNetPair(t, rtt)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	from, to := p.hb, p.ha
	if drop.fromAccepter {
		from, to = to, from
	}
	var quicPackets atomic.Int64
	p.v.f.shape(from.ip, to.ip, vshape{dropHook: func(_, _ netip.AddrPort, data []byte) bool {
		if disco.LooksLikeDiscoWrapper(data) || stun.Is(data) {
			return false
		}
		n := quicPackets.Add(1)
		return n >= drop.first && n <= drop.last
	}})

	dc, ac := p.dial(ctx, t, engine.DefaultDialPolicy())
	echoBytes(ctx, t, dc, ac, 64<<10)

	want := int(drop.last - drop.first + 1)
	if got := p.v.f.counts(from.ip, to.ip).hookDropped; got != want {
		t.Errorf("lost %d packets, want %d", got, want)
	}
}

// TestNetMinimumMTU checks the smallest datagram a path must carry. QUIC's first
// packets fill 1200 bytes, so a path that carries 1199 fails the dial, and one
// that carries 1200 works.
func TestNetMinimumMTU(t *testing.T) {
	for _, rtt := range []time.Duration{40 * time.Millisecond, 150 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			virtualTime(t, func(t *testing.T) { minimumMTU(t, rtt) })
		})
	}
}

func minimumMTU(t *testing.T, rtt time.Duration) {
	p := newNetPair(t, rtt)
	setMTU := func(mtu int) {
		p.v.f.shape(p.ha.ip, p.hb.ip, vshape{mtu: mtu})
		p.v.f.shape(p.hb.ip, p.ha.ip, vshape{mtu: mtu})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	setMTU(1199)
	start := time.Now()
	_, err := p.b.Dial(ctx, p.a.PublicKey(), engine.DialConfig{Protocol: netProto, Pin: p.pin, Policy: engine.DefaultDialPolicy()})
	if !errors.Is(err, engine.ErrHandshakeTimeout) {
		t.Fatalf("Dial across a path that carries 1199 bytes = %v, want %v", err, engine.ErrHandshakeTimeout)
	}
	if took := time.Since(start); took > netWait {
		t.Errorf("Dial failed after %v, want within %v", took, netWait)
	}
	if p.v.f.counts(p.hb.ip, p.ha.ip).mtuDropped == 0 {
		t.Error("the network dropped no packet for its size")
	}

	setMTU(1200)
	dc, ac := p.dial(ctx, t, engine.DefaultDialPolicy())
	echoBytes(ctx, t, dc, ac, 64<<10)
}
