package device

import (
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/darthShadow/shunpike/device/internal/policy"
	"tailscale.com/net/netmon"
)

// swapHooks replaces the process-wide network hooks with recorders, so the
// Android path runs on any platform. It restores them after the test.
func swapHooks(t *testing.T, r *rig) (snapshot func() []netmon.Interface) {
	t.Helper()
	old := netHooks
	var snap []netmon.Interface
	netHooks.registerInterfaces = func(get func() ([]netmon.Interface, error)) {
		snap, _ = get()
		r.note("interfaces")
	}
	netHooks.setDefaultRoute = func(name string) { r.note("default-route:" + name) }
	t.Cleanup(func() { netHooks = old })
	return func() []netmon.Interface { return snap }
}

func TestSnapshotReachesEveryLiveEngineOnceAndAnEpochDropsEvidence(t *testing.T) {
	r1, r2 := newRig(t, nil), newRig(t, nil)
	snap := swapHooks(t, r1)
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

func TestBackgroundClosesTheGatewayAndEngineAndReturnAsksToReopen(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)

	SetPlatform(Platform{BackgroundMedia: true}) // playing audio: stays up
	if rec := r.get(u); rec.Code != http.StatusOK {
		t.Fatalf("a background media route answered %d", rec.Code)
	}

	SetPlatform(Platform{})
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

// A route the app closes while the gateway is shut is not listed when it returns.
func TestRouteClosedWhileSuspendedIsNotReopened(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	r.open("b", 0)
	SetPlatform(Platform{})
	r.c.CloseRoute("a")
	SetPlatform(Platform{Foreground: true})
	acts := r.find(ActionReopen)
	if len(acts) != 1 || len(acts[0].RouteIDs) != 1 || acts[0].RouteIDs[0] != "b" {
		t.Fatalf("reopen = %+v, want route b only", r.c.Status().Actions)
	}
}

// A one-shot probe is not worth reopening: it ended with the gateway.
func TestProbeIsNotListedForReopen(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	if _, err := r.c.OpenRoute(probeRoute("p")); err != nil {
		t.Fatal(err)
	}
	SetPlatform(Platform{})
	SetPlatform(Platform{Foreground: true})
	acts := r.find(ActionReopen)
	if len(acts) != 1 || len(acts[0].RouteIDs) != 1 || acts[0].RouteIDs[0] != "a" {
		t.Fatalf("reopen = %+v, want route a only", r.c.Status().Actions)
	}
}
