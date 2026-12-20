package engine

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

const validatedAddr = "192.0.2.1:41641"

// validatedFixture is one peer whose fake magicsock reports peer as its status,
// counts the calls of its UpdateStatus, and publishes paths through the engine's
// DirectPathFunc handler.
type validatedFixture struct {
	e        *Engine
	k        key.NodePublic
	status   int                 // calls of the fake's UpdateStatus
	peer     ipnstate.PeerStatus // what the fake reports for the peer
	inStatus func()              // runs inside the fake's UpdateStatus, while Path holds no lock
}

func newValidatedFixture() *validatedFixture {
	f := &validatedFixture{}
	e, keys := confirmationEngine(1)
	f.e, f.k = e, keys[0]
	e.disco.(*confirmationDisco).status = func(sb *ipnstate.StatusBuilder) {
		f.status++
		if f.inStatus != nil {
			f.inStatus()
		}
		ps := f.peer
		sb.AddPeer(f.k, &ps)
	}
	return f
}

func (f *validatedFixture) allowRelayed() {
	f.e.config.RelayedDataAllowed = func(protocol.NodeKey) bool { return true }
}

func (f *validatedFixture) disco() key.DiscoPublic { return f.e.peer(f.k).DiscoKey() }

// direct is a trusted direct push of addr, valid for valid from now.
func (f *validatedFixture) direct(addr string, valid time.Duration, changed bool) magicsock.DirectPath {
	return magicsock.DirectPath{Addr: netip.MustParseAddrPort(addr), Disco: f.disco(), ValidUntil: mono.Now().Add(valid), Changed: changed}
}

// hold is a hold push of addr, held for valid from now.
func (f *validatedFixture) hold(addr string, valid time.Duration) magicsock.DirectPath {
	p := f.direct(addr, valid, false)
	p.Hold = true
	return p
}

// push is magicsock calling the engine's DirectPathFunc handler for the peer. It
// returns the number of connections the engine probed.
func (f *validatedFixture) push(p magicsock.DirectPath) int { return f.e.directPathPublished(f.k, p) }

func (f *validatedFixture) path() PathStatus { return f.e.Path(nodeKey(f.k)) }

func (f *validatedFixture) record() (directPath, bool) {
	f.e.mu.RLock()
	defer f.e.mu.RUnlock()
	r, ok := f.e.paths[f.k]
	return r, ok
}

// assertNotVisible checks every reader: Path, LiveConfirmations and Registration.
func (f *validatedFixture) assertNotVisible(t *testing.T) {
	t.Helper()
	if got := f.path(); got.Class != PathNone || got.Endpoint.IsValid() {
		t.Fatalf("Path=%+v, want none", got)
	}
	if got := f.e.LiveConfirmations(); len(got) != 0 {
		t.Fatalf("LiveConfirmations=%v, want none", got)
	}
	if r, err := f.e.Registration(); err != nil || len(r.Confirmations) != 0 {
		t.Fatalf("Registration confirmations=%v err=%v, want none", r.Confirmations, err)
	}
}

func (f *validatedFixture) assertDirect(t *testing.T, addr string) {
	t.Helper()
	if got := f.path(); got.Class != PathDirect || got.Endpoint != netip.MustParseAddrPort(addr) {
		t.Fatalf("Path=%+v, want direct on %s", got, addr)
	}
}

// 1. An idle validated path, with no sends and no pushes, stays direct until the
// earlier of its two bounds and no longer.
func TestIdleValidatedPathStaysDirectUntilItsEarlierBound(t *testing.T) {
	for _, tc := range []struct {
		name  string
		valid time.Duration // ValidUntil, from the push
		until time.Duration // the earlier bound
	}{
		{"ValidUntil earlier", time.Second, time.Second},
		{"pushedAt plus the lifetime earlier", trustWindow, confirmationLifetime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newValidatedFixture()
				f.push(f.direct(validatedAddr, tc.valid, true))
				time.Sleep(tc.until - time.Millisecond)
				f.assertDirect(t, validatedAddr)
				time.Sleep(time.Millisecond)
				f.assertNotVisible(t)
				if f.status != 0 {
					t.Fatalf("Path read magicsock status %d times, want none", f.status)
				}
			})
		})
	}
}

// 2. When the peer's NAT changes its outside port, magicsock switches the peer's
// address and publishes it before any status reader sees it. Each read after the
// switch shows the new address: none is never the answer in between, and no read
// asks magicsock's status for the address, which lags the push.
func TestSwitchNeverYieldsNoneFromOneRead(t *testing.T) {
	f := newValidatedFixture()
	addrs := [2]string{validatedAddr, "192.0.2.1:55527"}
	f.peer.CurAddr = addrs[0]
	f.push(f.direct(addrs[0], trustWindow, true))
	f.assertDirect(t, addrs[0])
	for i := range 20 {
		next := addrs[(i+1)%2]
		f.push(f.direct(next, trustWindow, true))
		f.assertDirect(t, next)
		f.peer.CurAddr = next // the status catches up after the read
	}
	if f.status != 0 {
		t.Fatalf("Path read magicsock status %d times, want none", f.status)
	}
}

// 3. A push under a disco key the engine no longer holds, or for a peer that was
// removed, is never stored and never visible; a record whose key was replaced
// after the push is not visible either.
func TestPushUnderAnOldDiscoKeyOrAfterRemovalIsNeverVisible(t *testing.T) {
	t.Run("old disco key", func(t *testing.T) {
		f := newValidatedFixture()
		old := f.disco()
		p := f.e.peerConfig[f.k]
		p.DiscoKey = discoKey(key.NewDisco().Public())
		if err := f.e.SetPeers([]Peer{p}); err != nil {
			t.Fatal(err)
		}
		stale := f.direct(validatedAddr, trustWindow, true)
		stale.Disco = old
		f.push(stale)
		if _, ok := f.record(); ok {
			t.Fatal("a push under the old disco key was stored")
		}
		f.assertNotVisible(t)
		f.push(f.direct(validatedAddr, trustWindow, true)) // control: the new key's push shows
		f.assertDirect(t, validatedAddr)
	})
	t.Run("after removal", func(t *testing.T) {
		f := newValidatedFixture()
		f.push(f.direct(validatedAddr, trustWindow, true))
		disco := f.disco()
		if err := f.e.SetPeers(nil); err != nil {
			t.Fatal(err)
		}
		f.assertNotVisible(t)
		f.push(magicsock.DirectPath{Addr: netip.MustParseAddrPort(validatedAddr), Disco: disco, ValidUntil: mono.Now().Add(trustWindow), Changed: true})
		if _, ok := f.record(); ok {
			t.Fatal("a push after the peer's removal was stored")
		}
		f.assertNotVisible(t)
	})
	t.Run("key replaced after the push", func(t *testing.T) {
		f := newValidatedFixture()
		f.push(f.direct(validatedAddr, trustWindow, true))
		f.assertDirect(t, validatedAddr)
		n := f.e.peer(f.k).AsStruct()
		n.DiscoKey = key.NewDisco().Public()
		f.e.peers[f.k] = n.View()
		f.assertNotVisible(t)
	})
}

// 4. A hold is no fresh evidence. It revives no lapsed record and creates none; on
// a live record with the same address and disco key it only lowers ValidUntil.
func TestAHoldNeverWidensWhatTheEngineShows(t *testing.T) {
	t.Run("lapsed record", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newValidatedFixture()
			f.push(f.direct(validatedAddr, trustWindow, true))
			time.Sleep(confirmationLifetime) // the engine's bound lapses; magicsock's has 5 s left
			before, _ := f.record()
			f.push(f.hold(validatedAddr, trustWindow))
			f.assertNotVisible(t)
			if got, ok := f.record(); !ok || got != before {
				t.Fatalf("a hold changed the lapsed record: %+v, want %+v", got, before)
			}
		})
	})
	t.Run("no record", func(t *testing.T) {
		f := newValidatedFixture()
		f.push(f.hold(validatedAddr, trustWindow))
		if _, ok := f.record(); ok {
			t.Fatal("a hold created a record")
		}
		f.assertNotVisible(t)
		if got := f.e.discovery[f.k].direct; !got.IsZero() {
			t.Fatalf("a hold stamped TimeToDirect at %v", got)
		}
	})
	t.Run("live record", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newValidatedFixture()
			start := time.Now()
			f.push(f.direct(validatedAddr, trustWindow, true))
			time.Sleep(500 * time.Millisecond)
			f.push(f.hold(validatedAddr, 500*time.Millisecond)) // held until start + 1 s
			got := f.e.LiveConfirmations()
			if len(got) != 1 || !got[0].LastPong.Equal(start) {
				t.Fatalf("LiveConfirmations after a hold=%v, want one with LastPong %v", got, start)
			}
			time.Sleep(499 * time.Millisecond)
			f.assertDirect(t, validatedAddr)
			time.Sleep(time.Millisecond)
			f.assertNotVisible(t)
		})
	})
	t.Run("later hold does not raise ValidUntil", func(t *testing.T) {
		f := newValidatedFixture()
		f.push(f.direct(validatedAddr, time.Second, true))
		before, _ := f.record()
		f.push(f.hold(validatedAddr, trustWindow))
		if got, _ := f.record(); got != before {
			t.Fatalf("a later hold changed the record: %+v, want %+v", got, before)
		}
	})
	for _, tc := range []struct {
		name   string
		change func(*magicsock.DirectPath)
	}{
		{"another address", func(p *magicsock.DirectPath) { p.Addr = netip.MustParseAddrPort("192.0.2.1:55527") }},
		{"another disco key", func(p *magicsock.DirectPath) { p.Disco = key.NewDisco().Public() }},
	} {
		t.Run("hold for "+tc.name, func(t *testing.T) {
			f := newValidatedFixture()
			f.push(f.direct(validatedAddr, trustWindow, true))
			before, _ := f.record()
			h := f.hold(validatedAddr, time.Second)
			tc.change(&h)
			f.push(h)
			if got, _ := f.record(); got != before {
				t.Fatalf("a hold for %s changed the record: %+v, want %+v", tc.name, got, before)
			}
			f.assertDirect(t, validatedAddr)
		})
	}
}

// 5. Only a direct push that brings fresh trust or switches the address probes the
// peer's connections; a refresh, a hold and a clear do not.
func TestRefreshHoldAndClearRunNoProbeNow(t *testing.T) {
	f := newValidatedFixture()
	f.e.peerConns = map[key.NodePublic]map[ConnID]*Conn{f.k: {1: {raw: new(quic.Conn)}, 2: {raw: new(quic.Conn)}}, key.NewNode().Public(): {3: {raw: new(quic.Conn)}}}
	if n := f.push(f.direct(validatedAddr, trustWindow, true)); n != 2 {
		t.Fatalf("a changed direct push probed %d connections, want the peer's 2", n)
	}
	for name, p := range map[string]magicsock.DirectPath{
		"refresh": f.direct(validatedAddr, trustWindow, false),
		"hold":    f.hold(validatedAddr, trustWindow),
		"clear":   {},
	} {
		if n := f.push(p); n != 0 {
			t.Errorf("a %s probed %d connections, want none", name, n)
		}
	}
}

// 6. A permit that closes, or a peer removed, while Path reads magicsock status
// yields none; a record that arrives meanwhile is returned.
func TestPermitClosedOrPeerRemovedInsideTheStatusReadYieldsNone(t *testing.T) {
	relayed := ipnstate.PeerStatus{Relay: "configured", Active: true}
	for _, tc := range []struct {
		name   string
		during func(f *validatedFixture, w *permitAt)
		want   PathClass
	}{
		{"nothing changes", func(*validatedFixture, *permitAt) {}, PathRelayed},
		{"the permit closes", func(_ *validatedFixture, w *permitAt) { w.set(time.Time{}) }, PathNone},
		{"the peer is removed", func(f *validatedFixture, _ *permitAt) {
			if err := f.e.SetPeers(nil); err != nil {
				panic(err)
			}
		}, PathNone},
		{"a direct path arrives", func(f *validatedFixture, _ *permitAt) { f.push(f.direct(validatedAddr, trustWindow, true)) }, PathDirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newValidatedFixture()
			f.allowRelayed()
			f.peer = relayed
			w := &permitAt{end: time.Now().Add(time.Hour)}
			f.e.config.PacketPermitDeadline = w.until
			f.inStatus = func() { tc.during(f, w) }
			if got := f.path().Class; got != tc.want {
				t.Fatalf("Path class=%q, want %q", got, tc.want)
			}
			if f.status != 1 {
				t.Fatalf("Path read magicsock status %d times, want 1", f.status)
			}
		})
	}
}

// 7. With relayed data denied for the peer, Path has nothing to classify from the
// status, so it never asks for it.
func TestRelayedDataDeniedMakesNoStatusRead(t *testing.T) {
	f := newValidatedFixture()
	f.peer = ipnstate.PeerStatus{Relay: "configured", Active: true}
	if got := f.path(); got.Class != PathNone {
		t.Fatalf("Path=%+v with no record and relayed data denied, want none", got)
	}
	f.push(f.direct(validatedAddr, trustWindow, true))
	f.assertDirect(t, validatedAddr)
	if f.status != 0 {
		t.Fatalf("Path read magicsock status %d times with relayed data denied, want none", f.status)
	}
	// Control: with relayed data allowed and no record, the same peer reads as
	// relayed, from one status read.
	f.allowRelayed()
	f.push(magicsock.DirectPath{})
	if got := f.path(); got.Class != PathRelayed || f.status != 1 {
		t.Fatalf("Path=%+v after %d status reads with relayed data allowed, want relayed after 1", got, f.status)
	}
}

// 8. Registration hears a lapse at the record's effective deadline with no reader
// asking: the expiry loop arms its timer on the earlier of ValidUntil and
// pushedAt plus the lifetime.
func TestRegistrationWakesAtTheEffectiveDeadlineWithNoReader(t *testing.T) {
	for _, tc := range []struct {
		name  string
		valid time.Duration
		until time.Duration
	}{
		{"ValidUntil earlier", time.Second, time.Second},
		{"pushedAt plus the lifetime earlier", trustWindow, confirmationLifetime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newValidatedFixture()
				ctx, cancel := context.WithCancel(t.Context())
				f.e.ctx = ctx
				done := make(chan struct{})
				go func() { defer close(done); f.e.expiryLoop() }()
				defer func() { cancel(); <-done }()
				f.push(f.direct(validatedAddr, tc.valid, true))
				<-f.e.endpointChanged // the push's own wake
				synctest.Wait()
				time.Sleep(tc.until - time.Millisecond)
				synctest.Wait()
				select {
				case <-f.e.endpointChanged:
					t.Fatal("registration woke before the deadline")
				default:
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				select {
				case <-f.e.endpointChanged:
				default:
					t.Fatalf("registration did not wake at %v", tc.until)
				}
			})
		})
	}
}

// 9. A push the engine cannot use as a direct address is not direct, and it ends
// the path the engine held.
func TestAnUnusablePushIsNotDirect(t *testing.T) {
	for _, addr := range []string{"127.3.3.41:41641", "127.3.3.40:41641", "192.0.2.1:0", "0.0.0.0:41641", "224.0.0.1:41641"} {
		t.Run(addr, func(t *testing.T) {
			f := newValidatedFixture()
			f.push(f.direct(addr, trustWindow, true))
			if _, ok := f.record(); ok {
				t.Fatal("an unusable push was stored")
			}
			f.assertNotVisible(t)

			f.push(f.direct(validatedAddr, trustWindow, true))
			f.assertDirect(t, validatedAddr)
			f.push(f.direct(addr, trustWindow, true))
			f.assertNotVisible(t)
		})
	}
}

// A clear deletes the peer's record and wakes registration once; the engine shows
// nothing until the next direct push.
func TestAClearDeletesTheRecordAndWakesRegistration(t *testing.T) {
	f := newValidatedFixture()
	f.push(f.direct(validatedAddr, trustWindow, true))
	<-f.e.endpointChanged
	f.push(magicsock.DirectPath{})
	if _, ok := f.record(); ok {
		t.Fatal("a clear left the record")
	}
	f.assertNotVisible(t)
	select {
	case <-f.e.endpointChanged:
	default:
		t.Fatal("a clear did not wake registration")
	}
	f.push(magicsock.DirectPath{})
	select {
	case <-f.e.endpointChanged:
		t.Fatal("a clear with no record woke registration")
	default:
	}
}
