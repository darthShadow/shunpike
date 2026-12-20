package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/curve25519"
	"tailscale.com/disco"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

func TestConfigValidate(t *testing.T) {
	valid := Config{PrivateKey: NodePrivateFromBytes([32]byte{})}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"zero-private", func(c *Config) { c.PrivateKey = NodePrivate{} }},
		{"missing-dial", func(c *Config) { c.Signaling = &Signaling{} }},
		{"malformed-stun", func(c *Config) { c.STUNServers = []string{"invalid"} }},
		{"insecure-region", func(c *Config) { c.Regions = []protocol.Region{{URL: "http://region.invalid/signal"}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid
			tc.change(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
}

func TestNodePrivateFromBytesClamps(t *testing.T) {
	for _, raw := range [][32]byte{{0: 255, 31: 255}, {}} {
		k := NodePrivateFromBytes(raw)
		want := raw
		want[0] &= 248
		want[31] &= 127
		want[31] |= 64
		if key.NodePrivateAs[[32]byte](k.scalar) != want {
			t.Fatalf("stored scalar=%x, want %x", key.NodePrivateAs[[32]byte](k.scalar), want)
		}
		pub, err := curve25519.X25519(want[:], curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		got := k.Public()
		if !slices.Equal(got[:], pub) {
			t.Fatalf("public=%x, want %x", got, pub)
		}
		if got != NodePrivateFromBytes(raw).Public() || got.IsZero() {
			t.Fatal("public identity unstable or zero")
		}
	}
}

func TestWebSocketDialerNoCredential(t *testing.T) {
	dial := WebSocketDialer(nil, func(context.Context) (http.Header, error) { return nil, ErrNoCredential })
	if _, err := dial(t.Context(), "https://region.invalid/signal"); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("dial error=%v, want ErrNoCredential", err)
	}
}

func TestConfirmationRefreshSendsNoChange(t *testing.T) {
	e, keys := confirmationEngine(1)
	k := keys[0]
	changes := 0
	for i := range 20 {
		pushDirect(e, k, "192.0.2.1:41641")
		e.recordPong(k, e.peer(k).DiscoKey(), &ipnstate.PingResult{Endpoint: "192.0.2.1:41641", LatencySeconds: float64(i)}, 0)
		select {
		case <-e.RegistrationChanged():
			changes++
		default:
		}
	}
	if changes != 1 {
		t.Fatalf("identity changes=%d, want 1", changes)
	}
}

func TestConfirmationEndpointChangeSignals(t *testing.T) {
	e, keys := confirmationEngine(1)
	k := keys[0]
	for _, endpoint := range []string{"192.0.2.1:41641", "192.0.2.2:41641"} {
		pushDirect(e, k, endpoint)
		select {
		case <-e.RegistrationChanged():
		default:
			t.Fatal("new endpoint did not signal")
		}
		reg, err := e.Registration()
		if err != nil {
			t.Fatal(err)
		}
		if len(reg.Confirmations) != 1 || reg.Confirmations[0].Endpoint.String() != endpoint {
			t.Fatalf("confirmations=%v, want %s", reg.Confirmations, endpoint)
		}
	}
}

func TestEngineChangedCoalesces(t *testing.T) {
	e, keys := confirmationEngine(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, ep := range []string{"192.0.2.1:41641", "192.0.2.2:41641"} {
			pushDirect(e, keys[0], ep)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("identity sender blocked")
	}
	if cap(e.RegistrationChanged()) != 1 {
		t.Fatalf("Changed capacity=%d, want 1", cap(e.RegistrationChanged()))
	}
	select {
	case <-e.RegistrationChanged():
	default:
		t.Fatal("missing identity change")
	}
	select {
	case <-e.RegistrationChanged():
		t.Fatal("changes did not coalesce")
	default:
	}
}

func TestPeerIdentityStableAcrossSetPeers(t *testing.T) {
	e, keys := confirmationEngine(2)
	k := keys[0]
	other := e.peerConfig[keys[1]]
	p := e.peerConfig[k]
	var first tailcfg.NodeView
	for i := range 3 {
		p.Endpoints = []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:41641", i+1))}
		ps := []Peer{p, other}
		if i == 1 {
			slices.Reverse(ps)
		}
		if err := e.SetPeers(ps); err != nil {
			t.Fatal(err)
		}
		n := e.peer(k)
		if i == 0 {
			first = n
		} else if n.ID() != first.ID() || !slices.Equal(n.Addresses().AsSlice(), first.Addresses().AsSlice()) {
			t.Fatal("same key changed its synthetic identity")
		}
		if e.discovery[k].first.IsZero() {
			t.Fatal("discovery start lost")
		}
	}
	if e.peer(keys[1]).ID() == first.ID() {
		t.Fatal("different key reused synthetic ID")
	}
}

func TestPeerExpiresAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(2)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.ctx = ctx
		p := e.peerConfig[keys[0]]
		p.Expires = time.Now().Add(200 * time.Millisecond)
		other := e.peerConfig[keys[1]]
		if err := e.SetPeers([]Peer{p, other}); err != nil {
			t.Fatal(err)
		}
		var wakes atomic.Int64
		e.timerWake = func() { wakes.Add(1) }
		done := make(chan struct{})
		go func() { defer close(done); e.expiryLoop() }()
		time.Sleep(199 * time.Millisecond)
		synctest.Wait()
		if !e.IsPeer(p.NodeKey) || wakes.Load() != 0 {
			t.Fatalf("early expiry or timer polling: wakes=%d", wakes.Load())
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if e.IsPeer(p.NodeKey) || !e.IsPeer(other.NodeKey) || wakes.Load() != 1 {
			t.Fatalf("expiry did not isolate deadline peer, wakes=%d", wakes.Load())
		}
		if _, ok := e.peers[keys[0]]; ok {
			t.Fatal("expired peer remains in graph")
		}
		cancel()
		<-done
	})
}

func TestTimeToDirectStampedAtPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(1)
		k := keys[0]
		time.Sleep(123 * time.Millisecond)
		pushDirect(e, k, "192.0.2.1:41641")
		if got := e.discovery[k].direct.Sub(e.discovery[k].first); got != 123*time.Millisecond {
			t.Fatalf("push stamp=%s, want 123ms before any Path call", got)
		}
		time.Sleep(300 * time.Millisecond)
		if got := e.Path(nodeKey(k)).TimeToDirect; got != 123*time.Millisecond {
			t.Fatalf("TimeToDirect=%s, want 123ms", got)
		}
	})
}

// Path classifies from the engine's record and, when relayed data is allowed, the
// status's relay fields. It never reads the status's current address.
func TestPathClasses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  ipnstate.PeerStatus
		allowed bool
		push    bool
		want    PathClass
	}{
		{"nothing", ipnstate.PeerStatus{}, true, false, PathNone},
		{"configured relay, idle", ipnstate.PeerStatus{Relay: "configured"}, true, false, PathNone},
		{"active relay, allowed", ipnstate.PeerStatus{Relay: "configured", Active: true}, true, false, PathRelayed},
		{"active relay, denied", ipnstate.PeerStatus{Relay: "configured", Active: true}, false, false, PathNone},
		{"active peer relay", ipnstate.PeerStatus{Relay: "configured", Active: true, PeerRelay: "relay"}, true, false, PathNone},
		{"a direct current address alone", ipnstate.PeerStatus{CurAddr: "192.0.2.20:41641", Active: true}, true, false, PathNone},
		{"published direct path", ipnstate.PeerStatus{Relay: "configured", Active: true}, true, true, PathDirect},
		{"published direct path, denied", ipnstate.PeerStatus{}, false, true, PathDirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, keys := confirmationEngine(1)
			k := keys[0]
			e.config.RelayedDataAllowed = func(protocol.NodeKey) bool { return tc.allowed }
			e.disco.(*confirmationDisco).status = func(sb *ipnstate.StatusBuilder) {
				ps := tc.status
				sb.AddPeer(k, &ps)
			}
			if tc.push {
				pushDirect(e, k, "192.0.2.20:41641")
			}
			if got := e.Path(nodeKey(k)).Class; got != tc.want {
				t.Fatalf("path=%q, want %q", got, tc.want)
			}
		})
	}
}

// A peer that re-registers with a new endpoint list keeps its published direct
// path; a peer that comes back with a new disco key does not.
func TestSetPeersKeepsPongOnlyForEndpointChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Peer)
		want   PathClass
	}{
		{"endpoint only", func(p *Peer) { p.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.30:48188")} }, PathDirect},
		{"disco key", func(p *Peer) { p.DiscoKey = discoKey(key.NewDisco().Public()) }, PathNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, keys := confirmationEngine(1)
			k := keys[0]
			pushDirect(e, k, "192.0.2.20:41641")
			if got := e.Path(nodeKey(k)).Class; got != PathDirect {
				t.Fatalf("path before the update=%q, want direct", got)
			}
			p := e.peerConfig[k]
			tc.change(&p)
			if err := e.SetPeers([]Peer{p}); err != nil {
				t.Fatal(err)
			}
			if got := e.Path(nodeKey(k)).Class; got != tc.want {
				t.Fatalf("path after the update=%q, want %q", got, tc.want)
			}
			select {
			case <-e.probeChanged:
			default:
				t.Fatal("update did not trigger an immediate probe")
			}
		})
	}
}

func TestCallMeMaybeFitsEnvelope(t *testing.T) {
	e, _ := confirmationEngine(0)
	opts := magicsock.Options{Logf: logger.Discard}
	e.configurePolicy(&opts)
	var eps []tailcfg.Endpoint
	for i := range 100 {
		eps = append(eps, tailcfg.Endpoint{Addr: netip.MustParseAddrPort(fmt.Sprintf("[2001:db8::%x]:41641", i+1))})
	}
	selected := eps
	if opts.MaxCallMeMaybeEndpoints > 0 {
		selected = magicsock.CapEndpoints(eps, opts.MaxCallMeMaybeEndpoints)
	}
	msg := new(disco.CallMeMaybe)
	for _, ep := range selected {
		msg.MyNumber = append(msg.MyNumber, ep.Addr)
	}
	priv := key.NewDisco()
	shared := priv.Shared(key.NewDisco().Public())
	sealed := append([]byte(disco.Magic), priv.Public().AppendTo(nil)...)
	sealed = append(sealed, shared.Seal(msg.AppendMarshal(nil))...)
	if opts.MaxCallMeMaybeEndpoints != 64 || len(selected) != 64 || len(sealed) > 1280 {
		t.Fatalf("CallMeMaybe endpoints=%d sealed bytes=%d, want 64 and <=1280", len(selected), len(sealed))
	}
}

func TestRegistrationCapsEndpoints(t *testing.T) {
	e, _ := confirmationEngine(0)
	for i := range 100 {
		typ := tailcfg.EndpointLocal
		addr := fmt.Sprintf("[2001:db8::%x]:41641", i+1)
		if i >= 80 {
			typ = tailcfg.EndpointSTUN
		} else if i >= 50 {
			addr = fmt.Sprintf("192.0.2.%d:41641", i+1)
		}
		e.endpoints = append(e.endpoints, tailcfg.Endpoint{Addr: netip.MustParseAddrPort(addr), Type: typ})
	}
	r, err := e.Registration()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Endpoints) != 64 {
		t.Fatalf("endpoints=%d, want 64", len(r.Endpoints))
	}
	for i, ep := range r.Endpoints {
		var want netip.AddrPort
		switch {
		case i < 20:
			want = e.endpoints[i+80].Addr
		case i < 50:
			want = e.endpoints[i+30].Addr
		default:
			want = e.endpoints[i-50].Addr
		}
		if ep != want {
			t.Fatalf("endpoint %d=%s, want %s", i, ep, want)
		}
	}
	assertEndpointsMatchRegistration(t, e)
}

// assertEndpointsMatchRegistration checks that Endpoints returns the addresses
// Registration registers, in the same order, and returns them.
func assertEndpointsMatchRegistration(t *testing.T, e *Engine) []Endpoint {
	t.Helper()
	r, err := e.Registration()
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Endpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(r.Endpoints) {
		t.Fatalf("Endpoints returned %d entries, want %d", len(got), len(r.Endpoints))
	}
	for i, ep := range got {
		if ep.Addr != r.Endpoints[i] {
			t.Fatalf("Endpoints entry %d=%s, want %s", i, ep.Addr, r.Endpoints[i])
		}
	}
	return got
}

func TestEndpointsTypesTheRegisteredList(t *testing.T) {
	e, _ := confirmationEngine(0)
	// The expected source of each address is a literal, so a wrong mapping
	// cannot hide behind the code that computes it. The list's order is the
	// fork's and is not restated here.
	want := map[netip.AddrPort]EndpointSource{}
	for _, tc := range []struct {
		typ  tailcfg.EndpointType
		addr string
		want EndpointSource
	}{
		{tailcfg.EndpointUnknownType, "192.0.2.1:41641", SourceUnknown},
		{tailcfg.EndpointLocal, "192.0.2.2:41641", SourceLocal},
		{tailcfg.EndpointSTUN, "192.0.2.3:41641", SourceSTUN},
		{tailcfg.EndpointPortmapped, "192.0.2.4:41641", SourcePortMapped},
		{tailcfg.EndpointSTUN4LocalPort, "192.0.2.5:41641", SourceSTUNLocalPort},
		{tailcfg.EndpointExplicitConf, "192.0.2.6:41641", SourceAdvertised},
		{tailcfg.EndpointType(99), "192.0.2.7:41641", SourceUnknown},
	} {
		ap := netip.MustParseAddrPort(tc.addr)
		e.endpoints = append(e.endpoints, tailcfg.Endpoint{Addr: ap, Type: tc.typ})
		want[ap] = tc.want
	}
	got := assertEndpointsMatchRegistration(t, e)
	if len(got) != len(want) {
		t.Fatalf("Endpoints returned %d entries, want %d", len(got), len(want))
	}
	for _, ep := range got {
		if ep.Source != want[ep.Addr] {
			t.Errorf("source of %s=%d, want %d", ep.Addr, ep.Source, want[ep.Addr])
		}
	}
}

func TestEndpointsAfterClose(t *testing.T) {
	e, _ := confirmationEngine(0)
	e.closed = true
	if _, err := e.Endpoints(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Endpoints after close: error=%v, want net.ErrClosed", err)
	}
}

// TestUsableEndpointMagicAddresses pins how usableEndpoint treats the two magic
// addresses: each is refused by exact address equality, so the same address in
// IPv4-mapped IPv6 form is not refused.
func TestUsableEndpointMagicAddresses(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		want     bool
	}{
		{"127.3.3.40:1", false},
		{"127.3.3.41:1", false},
		{"[::ffff:127.3.3.40]:1", true},
		{"192.0.2.1:1", true},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			if got := usableEndpoint(netip.MustParseAddrPort(tc.endpoint)); got != tc.want {
				t.Fatalf("usableEndpoint(%s) = %v, want %v", tc.endpoint, got, tc.want)
			}
		})
	}
}

func TestRecoveryProbesTrackedConnections(t *testing.T) {
	// The engine leases the peer under its Disco key, so a push for that key is stored.
	e, keys := confirmationEngine(1)
	opts := magicsock.Options{Logf: logger.Discard}
	e.configurePolicy(&opts)
	if !opts.DirectPathRecovery || opts.DirectPathFunc == nil {
		t.Fatal("direct path recovery not installed")
	}
	peer := keys[0]
	disco := e.peers[peer].DiscoKey()
	e.peerConns = map[key.NodePublic]map[ConnID]*Conn{peer: {1: {raw: new(quic.Conn)}, 2: {raw: new(quic.Conn)}}, key.NewNode().Public(): {3: {raw: new(quic.Conn)}}}
	var lines []string
	opts.Logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	addr := netip.MustParseAddrPort("192.0.2.1:41641")
	// A push under a Disco key the peer is not leased under is refused: no record, no probe.
	if n := e.directPathPublished(peer, magicsock.DirectPath{Addr: addr, Disco: key.NewDisco().Public(), ValidUntil: mono.Now().Add(trustWindow), Changed: true}); n != 0 {
		t.Fatalf("a refused push probed %d connections, want 0", n)
	}
	if _, ok := e.paths[peer]; ok {
		t.Fatal("a refused push stored a record")
	}
	opts.DirectPathFunc(peer, magicsock.DirectPath{Addr: addr, Disco: disco, ValidUntil: mono.Now().Add(trustWindow), Changed: true})
	want := "engine: path validated peer=" + peer.ShortString() + " probe_now=2"
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("callback logs=%q, want %q", lines, want)
	}
	opts.DirectPathFunc(peer, magicsock.DirectPath{Addr: addr, Disco: disco, ValidUntil: mono.Now().Add(trustWindow)})
	if len(lines) != 1 {
		t.Fatalf("a refresh logged %q, want nothing more", lines[1:])
	}
}

var _ net.PacketConn = (*packetConn)(nil)
