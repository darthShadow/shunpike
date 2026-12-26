package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/disco"
	"tailscale.com/health"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/net/wsconn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

func testEngine(t *testing.T, c Config) *Engine {
	t.Helper()
	c.StaticNetwork = true
	if c.PrivateKey.scalar.IsZero() {
		c.PrivateKey = NodePrivateFromBytes(key.NewNode().Raw32())
	}
	e, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func pair(t *testing.T, a, b *Engine) {
	t.Helper()
	for _, p := range [][2]*Engine{{a, b}, {b, a}} {
		if err := p[0].SetPeers([]Peer{{NodeKey: p[1].PublicKey(), DiscoKey: p[1].DiscoKey(), Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p[1].LocalPort())}, Expires: time.Now().Add(30 * time.Second)}}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, p := range [][2]*Engine{{a, b}, {b, a}} {
		poll(t, ctx, func() bool {
			_, _ = p[0].ping(ctx, nodePublic(p[1].PublicKey()))
			return p[0].Path(p[1].PublicKey()).Class == "direct"
		})
	}
}

func poll(t *testing.T, ctx context.Context, predicate func() bool) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !predicate() {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}

func engines(t *testing.T) (*Engine, *Engine, *tls.Config) {
	t.Helper()
	a := testEngine(t, Config{})
	b := testEngine(t, Config{})
	pair(t, a, b)
	return a, b, testTLS(t)
}

// collectPackets attaches a test subscriber to p, which must have none, and
// returns a channel of copies of the packets it delivers and the function that
// detaches it. The subscriber never blocks the receive worker: a packet past the
// channel's 64 is dropped.
func collectPackets(t *testing.T, p *packetConn) (<-chan []byte, func()) {
	t.Helper()
	got := make(chan []byte, 64)
	unsubscribe, ok := p.SubscribePackets(func(data []byte, _ net.Addr) {
		select {
		case got <- bytes.Clone(data):
		default:
		}
	}, func(error) {})
	if !ok {
		t.Fatal("the packet adapter already has a subscriber")
	}
	return got, unsubscribe
}

func testTLS(t *testing.T) *tls.Config {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

func TestEngineStartExposesDFBind(t *testing.T) {
	e := testEngine(t, Config{})
	if e.packets == nil || !e.packets.SupportsDF() {
		t.Fatal("engine does not expose DF-capable bind")
	}
}

// This assertion is separate from the scalar test so the Mac's Key filter
// remains free of sockets.
func TestEngineStartsClampedPrivate(t *testing.T) {
	k := NodePrivateFromBytes([32]byte{0: 255, 31: 255})
	e := testEngine(t, Config{PrivateKey: k})
	if e.PublicKey() != k.Public() {
		t.Fatal("engine did not use the clamped key")
	}
}

func TestFixedPortRefusesFallback(t *testing.T) {
	busy, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(busy.LocalAddr().(*net.UDPAddr).Port)
	e, err := New(t.Context(), Config{PrivateKey: NodePrivateFromBytes(key.NewNode().Raw32()), Port: port, StaticNetwork: true})
	if e != nil {
		_ = e.Close()
	}
	if !errors.Is(err, ErrPortUnavailable) {
		t.Fatalf("New error=%v, want ErrPortUnavailable", err)
	}
	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	bound := testEngine(t, Config{Port: port})
	if bound.LocalPort() != port {
		t.Fatalf("port=%d, want %d", bound.LocalPort(), port)
	}
}

// Another socket holds the fixed port on IPv6 alone, so the engine's IPv4
// socket gets that port and its IPv6 socket another one. Once the port is free,
// Rebind moves the IPv6 socket to it.
func TestLocalPort6IsTheIPv6SocketPort(t *testing.T) {
	loopback, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = loopback.Close()
	// The port the holder gets on IPv6 can be busy on IPv4. New then refuses
	// it, and the next attempt holds another one.
	var holder net.PacketConn
	var port uint16
	var e *Engine
	for attempt := 1; e == nil; attempt++ {
		holder, err = net.ListenPacket("udp6", "[::]:0")
		if err != nil {
			t.Fatal(err)
		}
		port = uint16(holder.LocalAddr().(*net.UDPAddr).Port)
		e, err = New(t.Context(), Config{PrivateKey: NodePrivateFromBytes(key.NewNode().Raw32()), Port: port, StaticNetwork: true})
		if err != nil {
			_ = holder.Close()
			if !errors.Is(err, ErrPortUnavailable) || attempt == 10 {
				t.Fatalf("attempt %d, port %d: %v", attempt, port, err)
			}
		}
	}
	t.Cleanup(func() {
		_ = holder.Close()
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	arrives := func(to uint16) {
		t.Helper()
		before := e.Counters().UDP6
		c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.IPv6loopback, Port: int(to)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if _, err := c.Write(bytes.Repeat([]byte{0xc0}, 1200)); err != nil {
			t.Fatal(err)
		}
		if !holdsWithin(5*time.Second, func() bool { return e.Counters().UDP6 > before }) {
			t.Fatalf("a datagram to [::1]:%d did not arrive on the engine's IPv6 socket", to)
		}
	}
	got := e.LocalPort6()
	if got == 0 || got == e.LocalPort() {
		t.Fatalf("LocalPort6=%d LocalPort=%d, want a port of its own", got, e.LocalPort())
	}
	arrives(got)
	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	e.Rebind()
	if got := e.LocalPort6(); got != port {
		t.Fatalf("LocalPort6 after Rebind=%d, want %d", got, port)
	}
	arrives(port)
}

func TestNetnsBindingOff(t *testing.T) {
	e := testEngine(t, Config{})
	if netns.Listener(logger.Discard, e.monitor).Control != nil {
		t.Fatal("network namespace binding remains enabled")
	}
}

func TestPeerDiscoveryStateSurvivesSetPeers(t *testing.T) {
	a, b, _ := engines(t)
	k := nodePublic(b.PublicKey())
	a.packets.mu.Lock()
	handle := a.packets.peers[k]
	a.packets.mu.Unlock()
	first := a.peer(k)
	for i := range 3 {
		endpoints := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), b.LocalPort()), netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:41641", i+1))}
		if err := a.SetPeers([]Peer{{NodeKey: b.PublicKey(), DiscoKey: b.DiscoKey(), Endpoints: endpoints, Expires: time.Now().Add(time.Minute)}}); err != nil {
			t.Fatal(err)
		}
		a.packets.mu.Lock()
		current := a.packets.peers[k]
		a.packets.mu.Unlock()
		if current != handle || a.peer(k).ID() != first.ID() {
			t.Fatal("endpoint update replaced magicsock discovery state")
		}
	}
}

func TestBindReceiveFunctionOrder(t *testing.T) {
	netns.SetEnabled(false)
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	monitor := netmon.NewStatic()
	t.Cleanup(func() { _ = monitor.Close() })
	metrics := new(usermetric.Registry)
	h := health.NewTracker(bus)
	h.SetMetricsRegistry(metrics)
	magic, err := magicsock.NewConn(magicsock.Options{
		EventBus:          bus,
		NetMon:            monitor,
		HealthTracker:     h,
		Metrics:           metrics,
		Logf:              logger.Discard,
		DisablePortMapper: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := magic.Close(); err != nil {
			t.Error(err)
		}
	})
	magic.SetPreferredPort(magic.LocalPort())
	if err := magic.SetPrivateKey(key.NewNode()); err != nil {
		t.Fatal(err)
	}
	fns, _, err := magic.Bind().Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = magic.Bind().Close() }()
	named, ok := magic.Bind().(interface{ ReceiveNames() []string })
	if !ok {
		t.Fatal("bind does not name its receive functions")
	}
	names := named.ReceiveNames()
	if want := []string{"ReceiveDERP", "ReceiveIPv4", "ReceiveIPv6"}; len(fns) != len(names) || !slices.Equal(slices.Sorted(slices.Values(names)), want) {
		t.Fatalf("receive functions=%d, names=%q, want one function for each of %q", len(fns), names, want)
	}
	for i, name := range names {
		var network string
		var address net.IP
		switch name {
		case "ReceiveIPv4":
			network, address = "udp4", net.IPv4(127, 0, 0, 1)
		case "ReceiveIPv6":
			network, address = "udp6", net.IPv6loopback
		default:
			continue
		}
		c, err := net.DialUDP(network, nil, &net.UDPAddr{IP: address, Port: int(magic.LocalPort())})
		if err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte{0xc0}, 1200)
		if _, err := c.Write(payload); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		_ = c.Close()
		timer := time.AfterFunc(time.Second, func() { _ = magic.Bind().Close() })
		slab := make([]byte, 2*(1<<16-1))
		packets := make([]conn.ReceivedPacket, magic.Bind().BatchSize())
		n, err := fns[i](slab, packets)
		timer.Stop()
		if err != nil || n != 1 || !bytes.Equal(packets[0].Bytes(slab), payload) {
			t.Fatalf("receive function %s at index %d (%s): n=%d err=%v", name, i, network, n, err)
		}
	}
}

// holdsWithin reports whether cond becomes true within d, polling each
// millisecond. Unlike poll, it leaves the failure message to the caller.
func holdsWithin(d time.Duration, cond func() bool) bool {
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline.C:
			return cond()
		case <-tick.C:
		}
	}
	return true
}

func TestStaticEndpointsReachRegistration(t *testing.T) {
	e := testEngine(t, Config{})
	registered := func(ep netip.AddrPort) bool {
		r, err := e.Registration()
		if err != nil {
			t.Error(err)
			return false
		}
		return slices.Contains(r.Endpoints, ep)
	}
	static := netip.MustParseAddrPort("203.0.113.9:50000")
	if err := e.SetAdvertisedEndpoints([]netip.AddrPort{static}); err != nil {
		t.Fatal(err)
	}
	if !holdsWithin(5*time.Second, func() bool { return registered(static) }) {
		t.Fatalf("Registration endpoints never held %v", static)
	}
	other := netip.MustParseAddrPort("203.0.113.10:50000")
	for _, refused := range [][]netip.AddrPort{
		{netip.MustParseAddrPort("0.0.0.0:5")},
		{netip.MustParseAddrPort("[ff02::1]:5")},
		{netip.MustParseAddrPort("203.0.113.9:0")},
		// One bad entry refuses the whole list, valid entries included.
		{other, netip.MustParseAddrPort("0.0.0.0:5")},
	} {
		if err := e.SetAdvertisedEndpoints(refused); !errors.Is(err, protocol.ErrInvalid) {
			t.Fatalf("SetAdvertisedEndpoints(%v) error=%v, want protocol.ErrInvalid", refused, err)
		}
		if !registered(static) {
			t.Fatalf("refused list %v removed %v from Registration", refused, static)
		}
		for _, ep := range refused {
			if registered(ep) {
				t.Fatalf("refused entry %v reached Registration", ep)
			}
		}
	}
	if err := e.SetAdvertisedEndpoints(nil); err != nil {
		t.Fatal(err)
	}
	if !holdsWithin(5*time.Second, func() bool { return !registered(static) }) {
		t.Fatalf("Registration endpoints still held %v after the list was cleared", static)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.SetAdvertisedEndpoints([]netip.AddrPort{static}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetAdvertisedEndpoints after Close error=%v, want net.ErrClosed", err)
	}
	// A closed engine answers net.ErrClosed for an invalid list too.
	if err := e.SetAdvertisedEndpoints([]netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:5")}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetAdvertisedEndpoints with an invalid entry after Close error=%v, want net.ErrClosed", err)
	}
}

func TestSTUNEndpointsReadsTheLastNetcheck(t *testing.T) {
	e := testEngine(t, Config{})
	if got := e.STUNEndpoints(); len(got) != 0 {
		t.Fatalf("STUNEndpoints before the first report = %v, want none", got)
	}
	best := netip.MustParseAddrPort("203.0.113.5:41641")
	report := &netcheck.Report{
		GlobalV4: best,
		GlobalV4Counters: map[netip.AddrPort]int{
			best: 2,
			netip.MustParseAddrPort("203.0.113.8:41641"): 2,
			netip.MustParseAddrPort("203.0.113.6:41641"): 2,
		},
		MappingVariesByDestIP: opt.NewBool(true),
	}
	want := []netip.AddrPort{best, netip.MustParseAddrPort("203.0.113.6:41641"), netip.MustParseAddrPort("203.0.113.8:41641")}
	var got []netip.AddrPort
	// A netcheck the engine runs itself can replace the stored report, so
	// record this one again until it is the one STUNEndpoints reads. The helper
	// stamps the report with its last argument, so that is an hour ahead: the
	// engine's own reports are older.
	holdsWithin(5*time.Second, func() bool {
		e.magic.AddNetcheckReportForTest(&tailcfg.DERPMap{}, report, time.Now().Add(time.Hour))
		got = e.STUNEndpoints()
		return slices.Equal(got, want)
	})
	if !slices.Equal(got, want) {
		t.Fatalf("STUNEndpoints() = %v, want %v", got, want)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if got := e.STUNEndpoints(); len(got) != 0 {
		t.Fatalf("STUNEndpoints after Close = %v, want none", got)
	}
}

func signalingFixture(t *testing.T) (*derpserver.Server, func(context.Context, string) (net.Conn, error)) {
	t.Helper()
	s := derpserver.New(key.NewNode(), t.Logf)
	t.Cleanup(func() { _ = s.Close() })
	return s, func(ctx context.Context, _ string) (net.Conn, error) {
		// DERP writes server info and the preferred-region frame concurrently.
		client, server := memnet.NewConn("signaling", 256<<10)
		go s.Accept(t.Context(), server, bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server)), "127.0.0.1:1")
		return client, nil
	}
}

func TestSignalingRegionSynthesized(t *testing.T) {
	srv, dial := signalingFixture(t)
	urls := make(chan string, 32)
	a := testEngine(t, Config{Signaling: &Signaling{RegionID: 0, Dial: func(ctx context.Context, url string) (net.Conn, error) { urls <- url; return dial(ctx, url) }}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case url := <-urls:
		if url != "" {
			t.Fatalf("synthesized URL=%q, want empty", url)
		}
	case <-ctx.Done():
		t.Fatal("synthesized region did not dial without a peer")
	}
	b := testEngine(t, Config{Signaling: &Signaling{RegionID: 0, Dial: dial}})
	for _, p := range [][2]*Engine{{a, b}, {b, a}} {
		if err := p[0].SetPeers([]Peer{{NodeKey: p[1].PublicKey(), DiscoKey: p[1].DiscoKey(), HomeRegion: 0, Expires: time.Now().Add(time.Minute)}}); err != nil {
			t.Fatal(err)
		}
	}
	// The signaling server drops a packet for a peer that has not registered,
	// and a disco ping is sent once. Ping only after both engines are present.
	poll(t, ctx, func() bool {
		return srv.IsClientConnectedForTest(nodePublic(a.PublicKey())) && srv.IsClientConnectedForTest(nodePublic(b.PublicKey()))
	})
	if pong, err := a.ping(ctx, nodePublic(b.PublicKey())); err != nil || pong.DERPRegionID == 0 {
		t.Fatalf("region-zero disco pong=%+v err=%v", pong, err)
	}
	listed := "https://listed.invalid/signal"
	if err := a.SetRegions([]protocol.Region{{ID: 0, Code: "listed", URL: listed}}); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case url := <-urls:
			if url == listed {
				return
			}
		case <-ctx.Done():
			t.Fatal("listed region did not replace synthesized region")
		}
	}
}

// A signaling region answers no STUN. Probed with fewer than three STUN
// servers, it would hold the first network report for netcheck's 3 s timeout.
// The test needs a non-loopback IPv4 interface for that probe to be planned.
func TestSignalingRegionDoesNotDelayNetworkReport(t *testing.T) {
	for _, servers := range []int{0, 2} {
		t.Run(fmt.Sprintf("%d STUN servers", servers), func(t *testing.T) {
			var stun []string
			for range servers {
				addr, closeSTUN := stuntest.Serve(t)
				t.Cleanup(closeSTUN)
				stun = append(stun, addr.String())
			}
			srv, dial := signalingFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			e := testEngine(t, Config{STUNServers: stun, Signaling: &Signaling{Dial: dial}})
			poll(t, ctx, func() bool { return e.magic.GetLastNetcheckReport(ctx) != nil })
			if report := e.magic.GetLastNetcheckReport(ctx); report.UDP != (servers > 0) {
				t.Fatalf("report.UDP = %v with %d STUN servers", report.UDP, servers)
			}
			poll(t, ctx, func() bool { return srv.IsClientConnectedForTest(nodePublic(e.PublicKey())) })
		})
	}
}

func TestRelayedDataGatePerPeer(t *testing.T) {
	srv, dial := signalingFixture(t)
	allowedKey := NodePrivateFromBytes(key.NewNode().Raw32())
	deniedKey := NodePrivateFromBytes(key.NewNode().Raw32())
	a := testEngine(t, Config{Signaling: &Signaling{Dial: dial}, RelayedDataAllowed: func(k protocol.NodeKey) bool { return k == allowedKey.Public() }})
	allowed := testEngine(t, Config{PrivateKey: allowedKey, Signaling: &Signaling{Dial: dial}, RelayedDataAllowed: func(protocol.NodeKey) bool { return true }})
	denied := testEngine(t, Config{PrivateKey: deniedKey, Signaling: &Signaling{Dial: dial}, RelayedDataAllowed: func(protocol.NodeKey) bool { return true }})
	for _, e := range []*Engine{a, allowed, denied} {
		var ps []Peer
		for _, other := range []*Engine{a, allowed, denied} {
			if other != e {
				ps = append(ps, Peer{NodeKey: other.PublicKey(), DiscoKey: other.DiscoKey(), HomeRegion: 0, Expires: time.Now().Add(time.Minute)})
			}
		}
		if err := e.SetPeers(ps); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// The signaling server drops a packet for a peer that has not registered,
	// and each disco ping below is sent once. Ping only after all three engines
	// are present.
	poll(t, ctx, func() bool {
		for _, e := range []*Engine{a, allowed, denied} {
			if !srv.IsClientConnectedForTest(nodePublic(e.PublicKey())) {
				return false
			}
		}
		return true
	})
	for _, peer := range []*Engine{allowed, denied} {
		if pong, err := a.ping(ctx, nodePublic(peer.PublicKey())); err != nil || pong.DERPRegionID == 0 {
			t.Fatalf("relay disco=%+v err=%v", pong, err)
		}
	}
	// Every engine has a subscriber before the first send, so a packet the gate
	// lets through reaches one. a subscribes too: an admitted packet from denied
	// would show in its received packets.
	atA, stopA := collectPackets(t, a.packets)
	defer stopA()
	atAllowed, stopAllowed := collectPackets(t, allowed.packets)
	defer stopAllowed()
	atDenied, stopDenied := collectPackets(t, denied.packets)
	defer stopDenied()
	const sends = 3
	sentBefore := a.Counters().RelayedSent
	linkSentBefore := a.Link(allowed.PublicKey()).RelayedSent
	linkReceivedBefore := allowed.Link(a.PublicKey()).RelayedReceived
	for range sends {
		if _, err := a.packets.WriteTo(make([]byte, 1200), Addr{Key: allowed.PublicKey()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.packets.WriteTo(make([]byte, 1200), Addr{Key: denied.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	for i := range sends {
		select {
		case got := <-atAllowed:
			if len(got) != 1200 {
				t.Fatalf("allowed packet %d has %d bytes, want 1200", i, len(got))
			}
		case <-ctx.Done():
			t.Fatalf("allowed received %d of %d packets: %v", i, sends, ctx.Err())
		}
	}
	// A disco reply fences the denied data send on the same ordered stream.
	if _, err := a.ping(ctx, nodePublic(denied.PublicKey())); err != nil {
		t.Fatal(err)
	}
	if a.RelayedDataSuppressed() != 1 {
		t.Fatalf("suppressed=%d, want 1", a.RelayedDataSuppressed())
	}
	// The fence ran after the suppressed send, so a packet that had been sent
	// would already have reached denied.
	select {
	case <-atDenied:
		t.Fatal("denied received relayed data")
	default:
	}
	// Relayed counts cover a's sends to allowed and allowed's receipts, and
	// neither a's send to denied nor anything of denied.
	if got := a.Counters().RelayedSent - sentBefore; got != sends {
		t.Fatalf("a.Counters().RelayedSent rose by %d, want %d", got, sends)
	}
	if got := a.Link(allowed.PublicKey()).RelayedSent - linkSentBefore; got != sends {
		t.Fatalf("a.Link(allowed).RelayedSent rose by %d, want %d", got, sends)
	}
	if got := allowed.Link(a.PublicKey()).RelayedReceived - linkReceivedBefore; got != sends {
		t.Fatalf("allowed.Link(a).RelayedReceived rose by %d, want %d", got, sends)
	}
	if l := a.Link(denied.PublicKey()); l.RelayedSent != 0 || l.NoPath != NoPathRelayNotAllowed {
		t.Fatalf("a.Link(denied) has RelayedSent=%d NoPath=%q, want 0 and %q", l.RelayedSent, l.NoPath, NoPathRelayNotAllowed)
	}
	if _, err := denied.packets.WriteTo(make([]byte, 1200), Addr{Key: a.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	poll(t, ctx, func() bool { return a.Counters().RelayedDrops == 1 })
	if a.Counters().ReceiveBatches != 0 || len(atA) != 0 {
		t.Fatal("denied inbound DERP data was admitted")
	}
	if got := a.Link(denied.PublicKey()).RelayedReceived; got != 0 {
		t.Fatalf("a.Link(denied).RelayedReceived=%d, want 0", got)
	}
	// Both peers' disco still works after data suppression.
	for _, peer := range []*Engine{allowed, denied} {
		if _, err := a.ping(ctx, nodePublic(peer.PublicKey())); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWebSocketDialerSendsHeadersEveryConnect(t *testing.T) {
	s := derpserver.New(key.NewNode(), t.Logf)
	defer func() { _ = s.Close() }()
	requests := make(chan http.Header, 4)
	var handlers sync.WaitGroup
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		requests <- r.Header.Clone()
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"derp"}})
		if err != nil {
			t.Error(err)
			return
		}
		stream := wsconn.NetConn(t.Context(), c, websocket.MessageBinary, r.URL.String())
		s.Accept(t.Context(), stream, bufio.NewReadWriter(bufio.NewReader(stream), bufio.NewWriter(stream)), "127.0.0.1:1")
	}))
	defer hs.Close()
	defer handlers.Wait()
	digest := sha256.Sum256(hs.Certificate().RawSubjectPublicKeyInfo)
	pin := base64.StdEncoding.EncodeToString(digest[:])
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		actual := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if base64.StdEncoding.EncodeToString(actual[:]) != pin {
			return errors.New("SPKI mismatch")
		}
		return nil
	}}
	calls := 0
	dial := WebSocketDialer(tlsConfig, func(context.Context) (http.Header, error) {
		calls++
		return http.Header{"X-Session": {fmt.Sprintf("credential-%d", calls)}, "X-Device": {"device"}}, nil
	})
	mon := netmon.NewStatic()
	defer func() { _ = mon.Close() }()
	for i := 1; i <= 2; i++ {
		client, err := derphttp.NewClient(key.NewNode(), hs.URL+"/signal", t.Logf, mon)
		if err != nil {
			t.Fatal(err)
		}
		client.StreamDial = dial
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		err = client.Connect(ctx)
		cancel()
		if err != nil {
			_ = client.Close()
			t.Fatal(err)
		}
		h := <-requests
		if h.Get("X-Session") != fmt.Sprintf("credential-%d", i) || h.Get("X-Device") != "device" {
			t.Fatalf("connect %d headers=%v", i, h)
		}
		for name := range h {
			switch name {
			case "X-Session", "X-Device", "Connection", "Upgrade", "Sec-Websocket-Key", "Sec-Websocket-Version", "Sec-Websocket-Protocol", "Sec-Websocket-Extensions", "User-Agent", "Accept-Encoding":
			default:
				t.Fatalf("unexpected header %q", name)
			}
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("headers called %d times, want 2", calls)
	}
	if _, err := dial(t.Context(), "http://region.invalid/signal"); err == nil {
		t.Fatal("HTTP signaling accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dial(ctx, hs.URL); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial=%v", err)
	}
}

// Retain a concrete disco message reference in the relay fixture's package.
var _ disco.Message = (*disco.Ping)(nil)

// The progress lookup reads every open connection to a peer, and drops those
// whose pair is not past the floor before it picks the newest receipt. A closed
// connection, a removed peer and a closed engine have no pair.
func TestDirectPathProgressReadsLiveConnections(t *testing.T) {
	// The host acknowledges every second packet at once throughout, and a lone
	// one after its ACK delay. The dialer sends no keep-alive, so only this
	// test's datagrams draw acknowledgments once the connections settle.
	rig := newRig(t, rigOpts{host: func(c *Config) { c.Serve.Policy.ACKDecimation = false }})
	proto := Protocol{Name: "test", CloseCode: 0x201}
	mustHandle(t, rig.host, proto, holdHandler)
	ctx := routerCtx(t)
	dial := routerDial(rig.pin, proto)
	dial.Policy.KeepAlive = 0
	var conns [2]*Conn
	for i := range conns {
		c, err := rig.dialer.Dial(ctx, rig.host.PublicKey(), dial)
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	x, y := conns[0], conns[1]
	peer := nodePublic(rig.host.PublicKey())
	type ackPair struct {
		sent, recv time.Time
		ok         bool
	}
	read := func(c *Conn) ackPair {
		st := c.raw.ConnectionStats()
		return ackPair{st.LastAcked1RTTSentAt, st.LastAcked1RTTRecvAt, !st.LastAcked1RTTSentAt.IsZero()}
	}
	lookup := func(floor time.Time) ackPair {
		sent, recv, ok := rig.dialer.directPathProgress(peer, floor)
		return ackPair{sent, recv, ok}
	}
	send := func(c *Conn, size int) {
		if err := c.SendDatagram(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	// One small datagram is one packet, which the host acknowledges late. Two
	// large ones are two packets, which it acknowledges at once. So x sends first
	// and hears back last. A round in which the acknowledgments came in another
	// order, or one landed during the lookups, is run again.
	var older, newer, newest, floored ackPair
	for {
		if err := ctx.Err(); err != nil {
			t.Fatalf("no round left the older send with the newer receipt: x=%+v y=%+v", older, newer)
		}
		x0, y0 := read(x), read(y)
		send(x, 1)
		send(y, 1000)
		send(y, 1000)
		poll(t, ctx, func() bool { return read(x).sent.After(x0.sent) && read(y).sent.After(y0.sent) })
		older, newer = read(x), read(y)
		if !older.sent.Before(newer.sent) || !older.recv.After(newer.recv) {
			continue
		}
		newest, floored = lookup(time.Time{}), lookup(older.sent)
		if read(x) == older && read(y) == newer {
			break
		}
	}
	if newest != older {
		t.Fatalf("no floor: got %+v, want the newest receipt %+v", newest, older)
	}
	if floored != newer {
		t.Fatalf("floor at the older send: got %+v, want the eligible connection's %+v", floored, newer)
	}
	if got := lookup(time.Now()); got.ok {
		t.Fatalf("floor past every send: got %+v, want none", got)
	}

	if err := x.Close(0x201, "done"); err != nil {
		t.Fatal(err)
	}
	if got := lookup(time.Time{}); !got.ok || !got.sent.After(older.sent) {
		t.Fatalf("after the close: got %+v, want the open connection's pair, not %+v", got, older)
	}
	if err := rig.dialer.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	if got := lookup(time.Time{}); got.ok {
		t.Fatalf("after the peer's removal: got %+v, want none", got)
	}
	// magicsock can ask after Close has returned.
	if err := rig.dialer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := lookup(time.Time{}); got.ok {
		t.Fatalf("after Close: got %+v, want none", got)
	}
}

// A removed peer's client must receive the application close, not wait for its
// idle timeout.
func TestRemovedPeerClientSeesLeaseRemoved(t *testing.T) {
	rig := newRig(t, rigOpts{})
	proto := Protocol{Name: "test", CloseCode: 0x201}
	accepted := make(chan struct{})
	mustHandle(t, rig.host, proto, func(c *Conn) {
		close(accepted)
		holdHandler(c)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn := rig.mustDial(t, ctx, proto)
	select {
	case <-accepted:
	case <-ctx.Done():
		t.Fatal("the host did not run its handler")
	}
	if err := rig.host.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	// The client sees the close, not an idle timeout, within 5 s of the removal.
	wantCloseCause(t, ctx, conn, 0x201, "lease removed", true)
}
