package engine

import (
	"net/netip"
	"testing"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"
)

// validatedFixture is one peer whose fake magicsock reports cur as its current
// address, with the engine's validated-path callback installed.
type validatedFixture struct {
	e      *Engine
	k      key.NodePublic
	cur    string
	status int // calls of the fake's UpdateStatus
	opts   magicsock.Options
}

func newValidatedFixture() *validatedFixture {
	f := &validatedFixture{cur: "192.0.2.1:41641"}
	e, keys := confirmationEngine(1)
	f.e, f.k = e, keys[0]
	e.disco.(*confirmationDisco).status = func(sb *ipnstate.StatusBuilder) {
		f.status++
		sb.AddPeer(f.k, &ipnstate.PeerStatus{CurAddr: f.cur})
	}
	f.opts = magicsock.Options{Logf: logger.Discard}
	e.configurePolicy(&f.opts)
	return f
}

func (f *validatedFixture) disco() key.DiscoPublic { return f.e.peer(f.k).DiscoKey() }

// validated is magicsock calling the callback for addr under disco.
func (f *validatedFixture) validated(addr string, disco key.DiscoPublic) {
	f.opts.DirectPathValidatedFunc(f.k, netip.MustParseAddrPort(addr), disco)
}

// When the peer's NAT changes its outside port, magicsock switches the peer's
// current address on a fresh direct pong and calls DirectPathValidatedFunc,
// inside the pong handler and before any status reader sees the address. The
// callback must confirm the address it is given and read no status: a read is
// the unsynchronized pairing of an address with a key that the arguments avoid.
func TestValidatedPathIsConfirmedFromTheCallbackArguments(t *testing.T) {
	const after = "192.0.2.1:55527"
	f := newValidatedFixture()
	f.e.recordPong(f.k, f.disco(), &ipnstate.PingResult{Endpoint: f.cur}, 0)

	// The state the callback runs in: the status shows the new port and the
	// confirmation still names the old one.
	f.cur = after
	if got := f.e.Path(nodeKey(f.k)).Class; got != PathNone {
		t.Fatalf("Path class before the callback=%q, want %q", got, PathNone)
	}
	reads := f.status
	f.validated(after, f.disco())
	if f.status != reads {
		t.Errorf("the callback read magicsock status %d times, want none", f.status-reads)
	}
	if got := f.e.Path(nodeKey(f.k)); got.Class != PathDirect || got.Endpoint != netip.MustParseAddrPort(after) {
		t.Fatalf("Path after the callback=%+v, want direct on %s", got, after)
	}
}

// A callback that carries a disco key the engine no longer holds, as one does
// when a peer update installs a new key between magicsock's validation and the
// engine's record, confirms nothing: the address was validated for the old key.
func TestValidatedPathUnderAReplacedDiscoKeyConfirmsNothing(t *testing.T) {
	const addr = "192.0.2.1:41641"
	f := newValidatedFixture()
	old := f.disco()
	p := f.e.peerConfig[f.k]
	p.DiscoKey = discoKey(key.NewDisco().Public())
	if err := f.e.SetPeers([]Peer{p}); err != nil {
		t.Fatal(err)
	}

	f.validated(addr, old)
	if got := confirmationStatus(f.e, f.k); got.Pong != nil || got.class != string(PathNone) {
		t.Fatalf("after the old key's callback: pong=%v class=%q, want none", got.Pong, got.class)
	}
	f.validated(addr, f.disco())
	if got := confirmationStatus(f.e, f.k); got.Pong == nil || got.class != string(PathDirect) {
		t.Fatalf("after the new key's callback: pong=%v class=%q, want a direct confirmation", got.Pong, got.class)
	}
}
