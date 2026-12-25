package device

import (
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"tailscale.com/net/netmon"
)

// swapHooks replaces the process-wide network hooks with recorders, so the
// Android path runs on any platform. It restores them after the test. snapshot
// reads the registered getter, as the engine's monitor does; registrations
// counts how often the getter was registered.
func swapHooks(t *testing.T, r *rig) (snapshot func() []netmon.Interface, registrations func() int) {
	t.Helper()
	old, wasRegistered := netHooks, interfaceGetterRegistered
	var get func() ([]netmon.Interface, error)
	n := 0
	interfaceGetterRegistered = false
	netHooks.registerInterfaces = func(g func() ([]netmon.Interface, error)) {
		get = g
		n++
		r.note("interfaces")
	}
	netHooks.setDefaultRoute = func(name string) { r.note("default-route:" + name) }
	t.Cleanup(func() { netHooks, interfaceGetterRegistered = old, wasRegistered })
	return func() []netmon.Interface {
		ifs, _ := get()
		return ifs
	}, func() int { return n }
}

func TestSnapshotReachesEveryLiveEngineOnceAndAnEpochDropsEvidence(t *testing.T) {
	r1, r2 := newRig(t, nil), newRig(t, nil)
	snap, _ := swapHooks(t, r1)
	r1.ready()
	r2.ready()
	r1.c.mu.Lock()
	r1.c.state.Note(r1.c.state.Epoch(), policy.UDPSlow, r1.c.now())
	r1.c.mu.Unlock()
	if !hasFact(r1.c.Status(), "udp_slow") {
		t.Fatal("setup: no fact")
	}

	p := Platform{
		Foreground: true, RouteEpoch: 1, DefaultRouteInterface: "wlan0",
		Interfaces: []Interface{{Name: "wlan0", Index: 3, MTU: 1500, Up: true, Addrs: []string{"10.0.0.2/24", "fd00::2/64"}}},
	}
	SetPlatform(p)
	if r1.session(1).changes() != 1 || r2.session(1).changes() != 1 {
		t.Fatalf("network changes = %d and %d, want one each", r1.session(1).changes(), r2.session(1).changes())
	}
	want := []string{"interfaces", "default-route:wlan0", "network-changed"}
	if got := r1.noted(); len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("order = %v, want %v (snapshot and name before the engines)", got, want)
	}
	if hasFact(r1.c.Status(), "udp_slow") {
		t.Fatal("the new epoch kept the old epoch's fact")
	}
	ifs := snap()
	if len(ifs) != 1 || ifs[0].Name != "wlan0" || ifs[0].Flags&net.FlagUp == 0 || len(ifs[0].AltAddrs) != 2 || ifs[0].AltAddrs[0].String() != "10.0.0.2/24" {
		t.Fatalf("snapshot = %+v", ifs)
	}

	SetPlatform(p) // nothing changed: nothing to tell the engines
	if r1.session(1).changes() != 1 {
		t.Fatalf("an unchanged platform state told the engine again")
	}
	p.DefaultRouteInterface = "rmnet0"
	SetPlatform(p)
	if r1.session(1).changes() != 2 {
		t.Fatalf("a new default route told the engine %d times, want 2 in all", r1.session(1).changes())
	}
}

// The engine's monitors read the registered getter with no lock, so a link
// change swaps what it returns and never registers a new one.
func TestLinkChangeSwapsTheSnapshotWithoutRegisteringAgain(t *testing.T) {
	r := newRig(t, nil)
	snap, registrations := swapHooks(t, r)
	wlan := Interface{Name: "wlan0", Index: 3, MTU: 1500, Up: true, Addrs: []string{"10.0.0.2/24"}}
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1, DefaultRouteInterface: "wlan0", Interfaces: []Interface{wlan}})
	rmnet := Interface{Name: "rmnet0", Index: 7, MTU: 1400, Up: true, Addrs: []string{"100.64.0.2/10"}}
	SetPlatform(Platform{Foreground: true, RouteEpoch: 2, DefaultRouteInterface: "rmnet0", Interfaces: []Interface{rmnet}})
	if n := registrations(); n != 1 {
		t.Fatalf("the getter was registered %d times, want once", n)
	}
	if ifs := snap(); len(ifs) != 1 || ifs[0].Name != "rmnet0" {
		t.Fatalf("the getter returns %+v after the link change, want rmnet0", ifs)
	}
}

// Apple's glue pushes the default route's name with no interface list. The
// engine keeps reading the OS's own list.
func TestPlatformWithoutInterfacesKeepsTheEnginesOwnList(t *testing.T) {
	r := newRig(t, nil)
	_, registrations := swapHooks(t, r)
	netHooks.setDefaultRoute = nil // Apple installs none
	if err := SetPlatformJSON(`{"route_epoch":1,"network_cost":"unmetered","default_route_interface":"en0"}`); err != nil {
		t.Fatal(err)
	}
	if n := registrations(); n != 0 {
		t.Fatalf("a state with no interface list registered the interface getter %d times", n)
	}
}

func TestPlatformJSONKeepsDefaultsAndRefusesGarbage(t *testing.T) {
	t.Cleanup(resetPlatform)
	if err := SetPlatformJSON(`{"low_power":true}`); err != nil {
		t.Fatal(err)
	}
	if got := currentPlatform(); !got.Foreground || !got.LowPower {
		t.Fatalf("platform = %+v", got)
	}
	if err := SetPlatformJSON(`{"low_power":`); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if got := currentPlatform(); !got.LowPower {
		t.Fatalf("a malformed state replaced the previous one: %+v", got)
	}
}

// The OS's visibility is process-wide, but the background claim is each Client's:
// one Client's background work does not keep another Client of the process alive.
func TestBackgroundClaim(t *testing.T) {
	away := func(r *rig) (suspended bool) {
		return r.session(1).isClosed() && r.c.gw.Addr() == ""
	}
	t.Run("only the claiming client stays up", func(t *testing.T) {
		one, two := newRig(t, nil), newRig(t, nil)
		one.ready()
		two.ready()
		u := one.open("a", 0)
		two.open("b", 0)
		one.c.SetBackgroundActive(true)
		SetPlatform(Platform{})
		if away(one) {
			t.Fatal("the client that claims to be active in the background was suspended")
		}
		one.expectServing(u, "the claiming client's route")
		if !away(two) {
			t.Fatalf("the client with no claim stayed up: engine closed %v, listener %q", two.session(1).isClosed(), two.c.gw.Addr())
		}
		one.c.SetBackgroundActive(false)
		if !away(one) {
			t.Fatal("dropping the claim did not suspend the client")
		}
	})
	t.Run("a claim ends with its client", func(t *testing.T) {
		one, two := newRig(t, nil), newRig(t, nil)
		one.ready()
		two.ready()
		two.open("b", 0)
		one.c.SetBackgroundActive(true)
		SetPlatform(Platform{})
		if err := one.c.Close(); err != nil {
			t.Fatal(err)
		}
		one.c.mu.Lock()
		held := one.c.backgroundActive
		one.c.mu.Unlock()
		if held {
			t.Fatal("Close kept the claim")
		}
		if !away(two) {
			t.Fatal("a closed client's claim kept the other client up")
		}
	})
	t.Run("a claim made while the app is in the foreground changes nothing until it leaves", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		u := r.open("a", 0)
		r.c.SetBackgroundActive(true)
		r.expectServing(u, "the route while the app is in the foreground")
		SetPlatform(Platform{})
		r.expectServing(u, "the route after the app left")
		SetPlatform(Platform{Foreground: true})
		r.c.SetBackgroundActive(false)
		r.expectServing(u, "the route after the claim dropped in the foreground")
	})
}

func TestBackgroundClosesTheGatewayAndEngineAndReturnAsksToReopen(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)

	r.c.SetBackgroundActive(true)
	SetPlatform(Platform{}) // the app is away and its work goes on: the client stays up
	if rec := r.get(u); rec.Code != http.StatusOK {
		t.Fatalf("a route of the client active in the background answered %d", rec.Code)
	}

	r.c.SetBackgroundActive(false)
	if closed, listening := r.session(1).isClosed(), r.c.gw.Addr() != ""; !closed || listening {
		t.Fatalf("engine closed = %v, gateway listening = %v", closed, listening)
	}
	if rec := r.get(u); rec.Code != http.StatusNotFound {
		t.Fatalf("the old token answered %d", rec.Code)
	}
	if len(r.find(ActionReopen)) != 0 {
		t.Fatal("reopen was asked for while the app is away")
	}

	SetPlatform(Platform{Foreground: true})
	acts := r.find(ActionReopen)
	if len(acts) != 1 || len(acts[0].RouteIDs) != 1 || acts[0].RouteIDs[0] != "a" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	waitFor(t, func() bool { return r.sessionCount() == 2 })
	r.open("a", 0)
	if len(r.find(ActionReopen)) != 0 {
		t.Fatalf("OpenRoute left the reopen request: %+v", r.c.Status().Actions)
	}
}

// SetPlatform hands each client the state it installed, and a client can apply it
// after a newer one. The current state decides, so a late call with an old
// foreground flag does not wake a client that the app has left.
func TestVisibilityFollowsTheCurrentPlatform(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	SetPlatform(Platform{})
	if !r.session(1).isClosed() || r.c.gw.Addr() != "" {
		t.Fatal("setup: the client did not suspend")
	}

	r.c.platformChanged(Platform{}, Platform{Foreground: true}, false, 0) // the older state, applied late
	if r.c.gw.Addr() != "" {
		t.Fatal("a stale foreground state resumed the gateway")
	}
	if n := r.sessionCount(); n != 1 {
		t.Fatalf("a stale foreground state started the engine: %d sessions", n)
	}
	if len(r.find(ActionReopen)) != 0 {
		t.Fatal("a stale foreground state asked to reopen while the app is away")
	}
}

// A close of the open that the suspension ended reaches no route and leaves the
// reopen list alone; the app declines a plan on that list with DismissAction.
func TestDismissDropsAPlanFromTheReopenRequest(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	r.open("b", 0)
	ref := r.liveRef("a")
	SetPlatform(Platform{})
	r.c.CloseRoute(ref)
	SetPlatform(Platform{Foreground: true})
	acts := r.find(ActionReopen)
	if len(acts) != 1 || !slices.Equal(acts[0].RouteIDs, []string{"a", "b"}) {
		t.Fatalf("reopen = %+v, want both routes", r.c.Status().Actions)
	}
	if err := r.c.DismissAction(acts[0].ID, "a"); err != nil {
		t.Fatal(err)
	}
	acts = r.find(ActionReopen)
	if len(acts) != 1 || len(acts[0].RouteIDs) != 1 || acts[0].RouteIDs[0] != "b" {
		t.Fatalf("reopen = %+v, want route b only", r.c.Status().Actions)
	}
}

// A one-shot probe is not worth reopening: it ended with the gateway.
func TestProbeIsNotListedForReopen(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	if _, err := r.c.openRoute(probeRoute("p")); err != nil {
		t.Fatal(err)
	}
	SetPlatform(Platform{})
	SetPlatform(Platform{Foreground: true})
	acts := r.find(ActionReopen)
	if len(acts) != 1 || len(acts[0].RouteIDs) != 1 || acts[0].RouteIDs[0] != "a" {
		t.Fatalf("reopen = %+v, want route a only", r.c.Status().Actions)
	}
}

// The app opens each listed plan as soon as it sees the reopen action, while a
// slow engine start is still running. Each open waits for the engine and keeps
// its demand.
func TestReopenedRoutesWaitForTheEngineThatIsStillStarting(t *testing.T) {
	r := newRig(t, func(o *clientOptions) { o.inline = false })
	r.ready()
	r.open("a", 0)
	r.open("b", 0)
	SetPlatform(Platform{})
	gate := make(chan struct{})
	r.mu.Lock()
	r.gate = gate
	r.mu.Unlock()
	SetPlatform(Platform{Foreground: true})
	acts := r.find(ActionReopen)
	if len(acts) != 1 || !slices.Equal(acts[0].RouteIDs, []string{"a", "b"}) {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}

	type result struct {
		urls []string
		err  error
	}
	results := make(chan result, 2)
	for _, id := range acts[0].RouteIDs {
		go func() {
			urls, err := r.c.openRoute(Route{ID: id, Resources: []Resource{{Path: "/files/a.bin"}}})
			results <- result{urls, err}
		}()
	}
	close(gate)
	for range 2 {
		select {
		case res := <-results:
			if res.err != nil || len(res.urls) != 1 {
				t.Fatalf("OpenRoute = %v, %v", res.urls, res.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("OpenRoute did not return")
		}
	}
	if left := append(r.find(ActionReopen), append(r.find(ActionFallback), r.find(ActionStop)...)...); len(left) != 0 {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	r.advance(warm.CommittedTTL + warm.LikelyTTL + warm.Grace)
	if r.session(2).isClosed() {
		t.Fatal("the reopened routes' demand ended: the engine was released")
	}
}

// A reopened route that gets no path is a failure of that plan, not a route that
// was merely not ready: it raises its action.
func TestReopenedRouteThatGetsNoPathRaisesItsFallback(t *testing.T) {
	r := newRig(t, func(o *clientOptions) { o.inline = false })
	r.ready()
	r.open("a", 0)
	SetPlatform(Platform{})
	r.mu.Lock()
	r.startReady = false
	r.mu.Unlock()
	SetPlatform(Platform{Foreground: true})
	done := make(chan error, 1)
	go func() {
		_, err := r.c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/files/a.bin"}}})
		done <- err
	}()
	waitFor(t, func() bool { return r.sessionCount() == 2 && len(r.session(2).entered) >= 2 })
	r.expireBudgets()
	if err := <-done; !errors.Is(err, ErrNotRunnable) {
		t.Fatalf("err = %v, want ErrNotRunnable", err)
	}
	if acts := r.find(ActionFallback); len(acts) != 1 || acts[0].RouteID != "a" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if acts := r.find(ActionReopen); len(acts) != 0 {
		t.Fatalf("the failed plan stayed in the reopen request: %+v", acts)
	}
}

// The app can close a listed plan while its open still waits for the engine. The
// open then ends with nothing bound and nothing raised, whether the engine comes
// up or the wait runs out.
func TestPlanClosedWhileItsReopenWaitsEndsTheOpenQuietly(t *testing.T) {
	for _, outcome := range []string{"engine ready", "wait runs out"} {
		t.Run(outcome, func(t *testing.T) {
			r := newRig(t, func(o *clientOptions) { o.inline = false })
			r.ready()
			r.open("a", 0)
			SetPlatform(Platform{})
			r.mu.Lock()
			r.startReady = false
			r.mu.Unlock()
			SetPlatform(Platform{Foreground: true})
			done := make(chan error, 1)
			go func() {
				_, err := r.c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/files/a.bin"}}})
				done <- err
			}()
			waitFor(t, func() bool { return r.sessionCount() == 2 && len(r.session(2).entered) >= 2 })
			if err := r.c.DismissAction(r.find(ActionReopen)[0].ID, "a"); err != nil {
				t.Fatal(err)
			}
			if outcome == "engine ready" {
				r.session(2).makeReady()
			} else {
				r.expireBudgets()
			}
			if err := <-done; !errors.Is(err, ErrNotReady) {
				t.Fatalf("err = %v, want ErrNotReady", err)
			}
			if r.c.gw.Has("a") {
				t.Fatal("the open published a token after the plan was closed")
			}
			if acts := r.c.Status().Actions; len(acts) != 0 {
				t.Fatalf("actions = %+v", acts)
			}
		})
	}
}
