package engine

import (
	"context"
	"math"
	"net/netip"
	"strings"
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

const (
	linkAddrA = "192.0.2.1:41641"
	linkAddrB = "192.0.2.1:55527"
)

// linkEngine is a one-peer engine with no sockets and a context, which
// WatchLinks reads. Only the disco boundary is replaced.
func linkEngine(t *testing.T) (*Engine, key.NodePublic) {
	t.Helper()
	e, keys := linkEngineN(t, 1)
	return e, keys[0]
}

// linkEngineN is linkEngine with n peers.
func linkEngineN(t *testing.T, n int) (*Engine, []key.NodePublic) {
	t.Helper()
	e, keys := confirmationEngine(n)
	var cancel context.CancelFunc
	e.ctx, cancel = context.WithCancel(context.Background())
	e.cancel = cancel
	t.Cleanup(cancel)
	return e, keys
}

// linkPush is magicsock publishing addr for k, held or stored, valid for valid.
// An empty addr is a clear.
func linkPush(e *Engine, k key.NodePublic, addr string, valid time.Duration, hold bool) {
	var p magicsock.DirectPath
	if addr != "" {
		p = magicsock.DirectPath{Addr: netip.MustParseAddrPort(addr), Disco: e.peer(k).DiscoKey(), ValidUntil: mono.Now().Add(valid), Changed: true, Hold: hold}
	}
	e.directPathPublished(k, p)
}

// rejoin gives k a lease under disco, as the coordination layer would.
func rejoin(t *testing.T, e *Engine, k key.NodePublic, disco key.DiscoPublic) {
	t.Helper()
	if err := e.SetPeers([]Peer{{NodeKey: nodeKey(k), DiscoKey: discoKey(disco), Expires: time.Now().Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
}

// The epoch changes whenever the direct path changes and only then: each
// publication entry point of the engine is driven in turn, and an epoch that
// advanced is one the engine never issued before.
func TestEpochAdvancesOnEveryPublicationEntryPoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, k := linkEngine(t)
		peer := nodeKey(k)
		seen := map[uint64]string{0: "start"}
		epoch := func() uint64 { return e.Link(peer).Epoch }
		step := func(name string, advance bool, do func()) {
			t.Helper()
			before := epoch()
			do()
			after := epoch()
			switch {
			case advance && after == before:
				t.Fatalf("%s: epoch stayed %d, want it to advance", name, before)
			case advance && seen[after] != "":
				t.Fatalf("%s: epoch %d was already issued at %q", name, after, seen[after])
			case !advance && after != before:
				t.Fatalf("%s: epoch went %d to %d, want it to stay", name, before, after)
			}
			seen[after] = name
		}
		lapse := func() { time.Sleep(2 * time.Second) }

		step("store A", true, func() { linkPush(e, k, linkAddrA, trustWindow, false) })
		if l := e.Link(peer); l.EpochStart.IsZero() || l.Path.Class != PathDirect {
			t.Fatalf("after store A: Link=%+v, want a direct path with an epoch start", l)
		}
		step("store A again", false, func() { linkPush(e, k, linkAddrA, trustWindow, false) })
		step("hold A", false, func() { linkPush(e, k, linkAddrA, time.Second, true) })
		step("store B", true, func() { linkPush(e, k, linkAddrB, trustWindow, false) })
		step("clear", true, func() { linkPush(e, k, "", 0, false) })
		step("clear again", false, func() { linkPush(e, k, "", 0, false) })
		step("store A after clear", true, func() { linkPush(e, k, linkAddrA, time.Second, false) })
		lapse()
		step("store A after a lapse", true, func() { linkPush(e, k, linkAddrA, trustWindow, false) })
		step("rebind", true, func() {
			e.mu.Lock()
			e.dropConfirmationsLocked()
			e.mu.Unlock()
		})
		step("rebind with no record", false, func() {
			e.mu.Lock()
			e.dropConfirmationsLocked()
			e.mu.Unlock()
		})
		step("store A before a key change", true, func() { linkPush(e, k, linkAddrA, trustWindow, false) })
		step("SetPeers key change", true, func() { rejoin(t, e, k, key.NewDisco().Public()) })
		step("store A before the prune", true, func() { linkPush(e, k, linkAddrA, time.Second, false) })
		lapse()
		step("prune", true, func() {
			e.mu.Lock()
			e.pruneLapsedLocked()
			e.mu.Unlock()
		})
		step("store A before leaving", true, func() { linkPush(e, k, linkAddrA, trustWindow, false) })
		// A peer that leaves loses its link state: it reads epoch 0, which the
		// engine never issues, until its next direct path.
		before := epoch()
		if err := e.SetPeers(nil); err != nil {
			t.Fatal(err)
		}
		if got := e.Link(peer).Epoch; got != 0 || before == 0 {
			t.Fatalf("epoch %d after the peer left (%d before), want 0 after a nonzero epoch", got, before)
		}
	})
}

// A peer that leaves and returns never gets an epoch it held before.
func TestEpochNeverRepeatsAfterLeaveAndRejoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, k := linkEngine(t)
		peer := nodeKey(k)
		disco := e.peer(k).DiscoKey()
		seen := map[uint64]bool{}
		for i := range 3 {
			linkPush(e, k, linkAddrA, trustWindow, false)
			got := e.Link(peer).Epoch
			if got == 0 || seen[got] {
				t.Fatalf("round %d: epoch %d, want a new nonzero value (seen %v)", i, got, seen)
			}
			seen[got] = true
			if err := e.SetPeers(nil); err != nil {
				t.Fatal(err)
			}
			rejoin(t, e, k, disco)
		}
	})
}

// Link.NoPath names the first reason that applies, in order.
func TestNoPathPrecedence(t *testing.T) {
	relayed := ipnstate.PeerStatus{Relay: "configured", Active: true}
	allowRelay := func(e *Engine) {
		e.config.RelayedDataAllowed = func(protocol.NodeKey) bool { return true }
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, e *Engine, k key.NodePublic)
		class PathClass
		want  NoPathReason
	}{
		{"no_direct_pong_yet", func(*testing.T, *Engine, key.NodePublic) {}, PathNone, NoPathNoDirectPong},
		{"direct_path", func(_ *testing.T, e *Engine, k key.NodePublic) { linkPush(e, k, linkAddrA, trustWindow, false) }, PathDirect, ""},
		{"path_cleared", func(_ *testing.T, e *Engine, k key.NodePublic) {
			linkPush(e, k, linkAddrA, trustWindow, false)
			linkPush(e, k, "", 0, false)
		}, PathNone, NoPathNoDirectPong},
		{"lease_removed", func(t *testing.T, e *Engine, _ key.NodePublic) {
			if err := e.SetPeers(nil); err != nil {
				t.Fatal(err)
			}
		}, PathNone, NoPathNoLease},
		{"engine_closed", func(_ *testing.T, e *Engine, _ key.NodePublic) {
			e.mu.Lock()
			e.closed = true
			e.mu.Unlock()
		}, PathNone, NoPathNoLease},
		{"permit_ended_with_leases_expired", func(_ *testing.T, e *Engine, _ key.NodePublic) {
			w := &permitAt{}
			w.set(time.Now().Add(-time.Second))
			e.config.PacketPermitDeadline = w.until
			e.Expire()
		}, PathNone, NoPathPermitEnded},
		{"disco_key_changed_after_a_direct_path", func(t *testing.T, e *Engine, k key.NodePublic) {
			linkPush(e, k, linkAddrA, trustWindow, false)
			rejoin(t, e, k, key.NewDisco().Public())
		}, PathNone, NoPathDiscoChanged},
		{"relay_refused_with_no_direct_path", func(_ *testing.T, e *Engine, k key.NodePublic) { e.noteRelayRefusal(k) }, PathNone, NoPathRelayNotAllowed},
		{"refusal_older_than_the_epoch", func(_ *testing.T, e *Engine, k key.NodePublic) {
			e.noteRelayRefusal(k)
			linkPush(e, k, linkAddrA, trustWindow, false)
			linkPush(e, k, "", 0, false)
		}, PathNone, NoPathNoDirectPong},
		{"relayed_after_a_refusal", func(_ *testing.T, e *Engine, k key.NodePublic) {
			e.noteRelayRefusal(k)
			allowRelay(e)
		}, PathRelayed, NoPathNoDirectPong},
		{"refusal_on_a_direct_path", func(_ *testing.T, e *Engine, k key.NodePublic) {
			linkPush(e, k, linkAddrA, trustWindow, false)
			e.noteRelayRefusal(k)
		}, PathDirect, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, k := linkEngine(t)
			e.disco.(*confirmationDisco).status = func(sb *ipnstate.StatusBuilder) {
				ps := relayed
				sb.AddPeer(k, &ps)
			}
			tc.setup(t, e, k)
			got := e.Link(nodeKey(k))
			if got.Path.Class != tc.class || got.NoPath != tc.want {
				t.Fatalf("Link path class %q, NoPath %q; want %q and %q", got.Path.Class, got.NoPath, tc.class, tc.want)
			}
		})
	}
}

// A refusal for a peer the engine does not know is not recorded.
func TestRelayRefusalForUnknownPeerIsIgnored(t *testing.T) {
	e, _ := linkEngine(t)
	stranger := key.NewNode().Public()
	e.noteRelayRefusal(stranger)
	e.mu.RLock()
	defer e.mu.RUnlock()
	if len(e.links.peers) != 0 {
		t.Fatalf("link state for %d peers after a refusal for a stranger, want none", len(e.links.peers))
	}
}

// WatchLinks delivers each change of reason once, and a run of refusals once.
func TestWatchLinksDeliversEachReasonChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, k := linkEngine(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ch := e.WatchLinks(ctx)
		next := func(name string) LinkEvent {
			t.Helper()
			synctest.Wait()
			select {
			case ev, ok := <-ch:
				if !ok {
					t.Fatalf("%s: channel closed", name)
				}
				return ev
			default:
				t.Fatalf("%s: no event", name)
			}
			return LinkEvent{}
		}
		quiet := func(name string) {
			t.Helper()
			synctest.Wait()
			select {
			case ev, ok := <-ch:
				t.Fatalf("%s: unexpected event %+v (open %v)", name, ev, ok)
			default:
			}
		}
		quiet("at the start")

		linkPush(e, k, linkAddrA, trustWindow, false)
		ev := next("store A")
		if ev.Peer != nodeKey(k) || ev.Epoch == 0 || ev.Path.Class != PathDirect || ev.NoPath != "" || !ev.Leased {
			t.Fatalf("store A: %+v, want a leased direct path with an epoch", ev)
		}
		linkPush(e, k, linkAddrA, trustWindow, false)
		quiet("refresh of the same address")

		linkPush(e, k, "", 0, false)
		ev = next("clear")
		if ev.Path.Class != PathNone || ev.NoPath != NoPathNoDirectPong || !ev.Leased {
			t.Fatalf("clear: %+v, want none with no_direct_pong", ev)
		}

		for range 5 {
			e.noteRelayRefusal(k)
		}
		ev = next("first refusal")
		if ev.NoPath != NoPathRelayNotAllowed {
			t.Fatalf("first refusal: %+v, want relay_not_allowed", ev)
		}
		// Refusals that arrive after the event was delivered, in the same epoch.
		for range 5 {
			e.noteRelayRefusal(k)
		}
		quiet("repeated refusals")

		if err := e.SetPeers(nil); err != nil {
			t.Fatal(err)
		}
		ev = next("lease removed")
		if ev.Leased || ev.NoPath != NoPathNoLease {
			t.Fatalf("lease removed: %+v, want unleased with no_lease", ev)
		}
		quiet("after the last change")

		e.cancel()
		synctest.Wait()
		if ev, ok := <-ch; ok {
			t.Fatalf("event %+v after the engine closed, want a closed channel", ev)
		}
	})
}

// A reader that never reads cannot hold up publication or registration, and
// the watcher's channel closes with the engine.
func TestWatchLinksStalledReaderDoesNotBlockEngine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, k := linkEngine(t)
		ch := e.WatchLinks(context.Background())
		for i := range 500 {
			addr := linkAddrA
			if i%2 == 1 {
				addr = linkAddrB
			}
			linkPush(e, k, addr, trustWindow, false)
		}
		select {
		case <-e.RegistrationChanged():
		default:
			t.Fatal("registration heard none of 500 path changes")
		}
		if got := e.Link(nodeKey(k)).Path.Class; got != PathDirect {
			t.Fatalf("path class %q after the pushes, want direct", got)
		}
		e.cancel()
		synctest.Wait()
		if ev, ok := <-ch; ok {
			t.Fatalf("event %+v after the engine closed, want a closed channel", ev)
		}
	})
}

// A reader that falls behind gets the latest state of each changed peer, once.
// The watcher holds the first peer's event while the reader is away; that peer
// changes again, so the held state is superseded and never delivered, and the
// other peer, whose event was not sent yet, is not lost.
func TestWatchLinksSlowReaderGetsOnlyLatestState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := linkEngineN(t, 2)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ch := e.WatchLinks(ctx)
		for _, k := range keys {
			linkPush(e, k, linkAddrA, trustWindow, false)
		}
		// The watcher sends in key order: it now waits to send the first key's event.
		first := keys[0]
		if keys[1].Less(keys[0]) {
			first = keys[1]
		}
		synctest.Wait()
		linkPush(e, first, linkAddrB, trustWindow, false)
		synctest.Wait()

		delivered := map[protocol.NodeKey]LinkEvent{}
		for {
			synctest.Wait()
			select {
			case ev := <-ch:
				if want := e.Link(ev.Peer).Epoch; ev.Epoch != want {
					t.Fatalf("event for %x carries epoch %d, but the peer is at epoch %d: a superseded state was delivered", ev.Peer[:4], ev.Epoch, want)
				}
				if _, again := delivered[ev.Peer]; again {
					t.Fatalf("peer %x delivered twice", ev.Peer[:4])
				}
				delivered[ev.Peer] = ev
				continue
			default:
			}
			break
		}
		if len(delivered) != len(keys) {
			t.Fatalf("%d of %d peers delivered, want each once", len(delivered), len(keys))
		}
	})
}

// A watch started on a closed engine, and one whose context ended, are closed.
func TestWatchLinksClosedChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _ := linkEngine(t)
		ctx, cancel := context.WithCancel(context.Background())
		ch := e.WatchLinks(ctx)
		cancel()
		synctest.Wait()
		if _, ok := <-ch; ok {
			t.Fatal("channel open after its context ended")
		}
		e.mu.RLock()
		n := len(e.links.watchers)
		e.mu.RUnlock()
		if n != 0 {
			t.Fatalf("%d watchers registered after the context ended, want none", n)
		}
		e.cancel()
		if _, ok := <-e.WatchLinks(context.Background()); ok {
			t.Fatal("watch on a closed engine delivered an event")
		}
	})
}

// Link lists each open connection of the peer with its statistics: a dialer
// measures its handshake, a server does not.
func TestConnStatsOnLink(t *testing.T) {
	rig := newRig(t, rigOpts{})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	first := rig.mustDial(t, ctx, echoProto)
	second := rig.mustDial(t, ctx, echoProto)
	for _, c := range []*Conn{first, second} {
		if err := echoStream(ctx, c, "stats"); err != nil {
			t.Fatal(err)
		}
	}

	l := rig.dialer.Link(rig.host.PublicKey())
	if l.Path.Class != PathDirect || l.NoPath != "" || l.Epoch == 0 || l.EpochStart.IsZero() {
		t.Fatalf("dialer Link path %+v, NoPath %q, epoch %d at %v; want a direct path with an epoch", l.Path, l.NoPath, l.Epoch, l.EpochStart)
	}
	if len(l.Conns) != 2 || l.Conns[0].ID != first.ID() || l.Conns[1].ID != second.ID() {
		t.Fatalf("dialer Link conns %+v, want the two dialed connections in ID order", l.Conns)
	}
	for _, cs := range l.Conns {
		if cs.Protocol != echoProto.Name || !cs.Dialed || cs.Handshake <= 0 || cs.Opened.IsZero() || !cs.Datagrams {
			t.Errorf("dialer conn %+v, want protocol %q, dialed, a handshake time, an open time and datagrams", cs, echoProto.Name)
		}
		if cs.BytesSent == 0 || cs.BytesReceived == 0 || cs.PacketsSent == 0 || cs.PacketsReceived == 0 || cs.SmoothedRTT <= 0 || cs.CongestionWindow == 0 {
			t.Errorf("dialer conn %+v, want nonzero traffic counts, RTT and window after an echo", cs)
		}
	}

	var hl Link
	poll(t, ctx, func() bool {
		hl = rig.host.Link(rig.dialer.PublicKey())
		return len(hl.Conns) == 2
	})
	for _, cs := range hl.Conns {
		if cs.Dialed || cs.Handshake != 0 || cs.Protocol != echoProto.Name || cs.BytesReceived == 0 {
			t.Errorf("host conn %+v, want accepted, no handshake time, protocol %q and received bytes", cs, echoProto.Name)
		}
	}
	if other := rig.host.Link(nodeKey(key.NewNode().Public())); len(other.Conns) != 0 {
		t.Fatalf("a stranger's Link lists %d connections, want none", len(other.Conns))
	}
}

// On a real engine the epoch holds still while the path does, advances when the
// engine rebinds, and never returns to a value after the peer leaves and
// rejoins.
func TestEpochSequenceOnRealEngine(t *testing.T) {
	rig := newRig(t, rigOpts{})
	ctx := routerCtx(t)
	d, h := rig.dialer, rig.host
	hostKey := h.PublicKey()
	direct := func() bool {
		_, _ = d.ping(ctx, nodePublic(hostKey))
		return d.Link(hostKey).Path.Class == PathDirect
	}

	first := d.Link(hostKey)
	if first.Epoch == 0 || first.Path.Class != PathDirect {
		t.Fatalf("Link after pairing %+v, want a direct path with an epoch", first)
	}
	if again := d.Link(hostKey); again.Epoch != first.Epoch || !again.EpochStart.Equal(first.EpochStart) {
		t.Fatalf("two reads of an unchanged path gave epoch %d at %v then %d at %v", first.Epoch, first.EpochStart, again.Epoch, again.EpochStart)
	}

	seen := map[uint64]bool{first.Epoch: true}
	d.Rebind()
	var rebound Link
	poll(t, ctx, func() bool {
		rebound = d.Link(hostKey)
		return rebound.Epoch != first.Epoch && direct()
	})
	rebound = d.Link(hostKey)
	if seen[rebound.Epoch] {
		t.Fatalf("epoch %d repeated after a rebind", rebound.Epoch)
	}
	seen[rebound.Epoch] = true

	if err := d.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	if got := d.Link(hostKey); got.NoPath != NoPathNoLease || got.Path.Class != PathNone {
		t.Fatalf("Link after the lease left %+v, want none with no_lease", got)
	}
	pairAll(t, h, d)
	poll(t, ctx, direct)
	if back := d.Link(hostKey); back.Epoch == 0 || seen[back.Epoch] {
		t.Fatalf("epoch %d after rejoining, want a value the engine never issued (seen %v)", back.Epoch, seen)
	}
}

// A SendRate carries quic-go's three delivery-rate fields in bits per second
// and is stale only when its sample is from before the epoch: a connection with
// no estimate is never stale, and a rate too large for a uint64 saturates.
func TestNewSendRate(t *testing.T) {
	epochStart := time.Now()
	before, after := epochStart.Add(-time.Second), epochStart.Add(time.Second)
	for _, tc := range []struct {
		name string
		in   quic.ConnectionStats
		want SendRate
	}{
		{"no estimate", quic.ConnectionStats{}, SendRate{}},
		{"sampled this epoch", quic.ConnectionStats{DeliveryRate: 1_000, DeliveryRateAppLimited: true, DeliveryRateTime: after}, SendRate{BitsPerSecond: 8_000, AppLimited: true, SampledAt: after}},
		{"sampled before the epoch", quic.ConnectionStats{DeliveryRate: 1_000, DeliveryRateTime: before}, SendRate{BitsPerSecond: 8_000, SampledAt: before, Stale: true}},
		{"sampled when the epoch began", quic.ConnectionStats{DeliveryRate: 1_000, DeliveryRateTime: epochStart}, SendRate{BitsPerSecond: 8_000, SampledAt: epochStart}},
		{"largest rate that fits", quic.ConnectionStats{DeliveryRate: math.MaxUint64 / 8, DeliveryRateTime: after}, SendRate{BitsPerSecond: math.MaxUint64 &^ 7, SampledAt: after}},
		{"rate too large saturates", quic.ConnectionStats{DeliveryRate: math.MaxUint64/8 + 1, DeliveryRateTime: after}, SendRate{BitsPerSecond: math.MaxUint64, SampledAt: after}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := newSendRate(tc.in, epochStart); got != tc.want {
				t.Errorf("newSendRate(%+v) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}

// dialedWithSendRate dials the rig's host, echoes 256 KiB and returns the
// connection once it reports a send rate, which waits for the transfer's ACKs.
func dialedWithSendRate(t *testing.T, ctx context.Context, rig *routerRig) *Conn {
	t.Helper()
	mustHandle(t, rig.host, echoProto, echoHandler)
	c := rig.mustDial(t, ctx, echoProto)
	if err := echoStream(ctx, c, strings.Repeat("x", 256<<10)); err != nil {
		t.Fatal(err)
	}
	rateCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for c.Stats().SendRate.BitsPerSecond == 0 {
		select {
		case <-rateCtx.Done():
			t.Fatalf("no send rate 5 s after a 256 KiB echo: %+v", c.Stats())
		case <-tick.C:
		}
	}
	return c
}

// After a transfer over a direct connection, the connection reports a send rate
// and an MTU at least the QUIC minimum, from Conn.Stats and from Link.Conns
// alike, and the rate is not stale. A new epoch that begins after the sample
// makes the rate stale in both.
func TestSendRateOnLink(t *testing.T) {
	rig := newRig(t, rigOpts{})
	ctx := routerCtx(t)
	c := dialedWithSendRate(t, ctx, rig)

	hostKey := rig.host.PublicKey()
	fromLink := func() ConnStats {
		t.Helper()
		l := rig.dialer.Link(hostKey)
		if len(l.Conns) != 1 || l.Conns[0].ID != c.ID() {
			t.Fatalf("Link conns %+v, want the one dialed connection", l.Conns)
		}
		return l.Conns[0]
	}
	for name, got := range map[string]ConnStats{"Conn.Stats": c.Stats(), "Link.Conns": fromLink()} {
		if got.SendRate.BitsPerSecond == 0 || got.SendRate.SampledAt.IsZero() || got.SendRate.Stale || got.MTU < 1200 {
			t.Errorf("%s send rate %+v, MTU %d; want a rate, a sample time, not stale, and an MTU of at least 1200", name, got.SendRate, got.MTU)
		}
	}

	// An epoch that began after any sample the connection can still take.
	k := nodePublic(hostKey)
	rig.dialer.mu.Lock()
	rig.dialer.links.advance(k)
	rig.dialer.links.peers[k].epochStart = time.Now().Add(time.Hour)
	rig.dialer.mu.Unlock()
	for name, got := range map[string]ConnStats{"Conn.Stats": c.Stats(), "Link.Conns": fromLink()} {
		if !got.SendRate.Stale || got.SendRate.BitsPerSecond == 0 {
			t.Errorf("%s send rate %+v after a new epoch, want the same rate marked stale", name, got.SendRate)
		}
	}
}

// Link judges each connection's rate against the EpochStart it returns, even
// while the peer's epoch changes under it: a reader that took the epoch twice
// would mark a rate stale or fresh against an epoch it did not return. The
// epoch start flips between the zero time and an hour ahead as fast as the
// engine lock allows, so no connection is stale at the one and every sampled
// connection at the other.
func TestLinkStaleMatchesItsEpochStart(t *testing.T) {
	rig := newRig(t, rigOpts{})
	ctx := routerCtx(t)
	c := dialedWithSendRate(t, ctx, rig)
	hostKey := rig.host.PublicKey()
	k := nodePublic(hostKey)
	d := rig.dialer

	ahead := time.Now().Add(time.Hour)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			at := ahead
			if i%2 == 0 {
				at = time.Time{}
			}
			d.mu.Lock()
			d.links.peer(k).epochStart = at
			d.mu.Unlock()
		}
	}()
	defer func() { close(stop); <-done }()

	for i := range 2000 {
		l := d.Link(hostKey)
		if len(l.Conns) != 1 || l.Conns[0].ID != c.ID() {
			t.Fatalf("Link conns %+v, want the one dialed connection", l.Conns)
		}
		sr := l.Conns[0].SendRate
		if want := !sr.SampledAt.IsZero() && sr.SampledAt.Before(l.EpochStart); sr.Stale != want {
			t.Fatalf("Link call %d: Stale = %v for a sample at %v and EpochStart %v, want %v", i, sr.Stale, sr.SampledAt, l.EpochStart, want)
		}
	}
}
