package device

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
)

func TestRegularRouteReleasesAColdCommittedEngine(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if st := r.c.Status(); st.Engine != "active" {
		t.Fatalf("engine = %q", st.Engine)
	}
	if urls, err := r.c.OpenRoute(Route{ID: "r", NeedKbps: 4000, Regular: true}); urls != nil || err != nil {
		t.Fatalf("regular route: %v, %v", urls, err)
	}
	s := r.session(1)
	if !s.isClosed() {
		t.Fatal("a regular plan left the engine running")
	}
	s.mu.Lock()
	idle := s.idle
	s.mu.Unlock()
	if idle != 1 {
		t.Fatalf("idle connections were closed %d times before the release, want once", idle)
	}
	if st := r.c.Status(); st.Engine != "off" {
		t.Fatalf("engine = %q", st.Engine)
	}
}

func TestLikelyIntentWarmsOnceAndAsksForACredential(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentLikely)
	if r.sessionCount() != 1 {
		t.Fatalf("engine generations = %d, want 1", r.sessionCount())
	}
	if acts := r.find(ActionCredential); len(acts) != 1 || acts[0].Reason != "missing" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	r.advance(30 * time.Second)
	r.c.NoteIntent(IntentLikely) // a repeat does not extend the warm
	r.advance(warm.LikelyTTL - 29*time.Second)
	if !r.session(1).isClosed() {
		t.Fatal("a repeated likely intent extended the warm")
	}
}

func TestColdFitsColumnDoesNothingOnALikelyIntent(t *testing.T) {
	r := newRig(t, func(o *clientOptions) { o.column = warm.ColdFits })
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentLikely)
	if r.sessionCount() != 0 || len(r.find(ActionCredential)) != 0 {
		t.Fatalf("engines = %d, actions = %+v", r.sessionCount(), r.c.Status().Actions)
	}
}

func TestLowPowerEndsALikelyWarmAndBlocksANewOne(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentLikely)
	SetPlatform(Platform{Foreground: true, LowPower: true})
	if !r.session(1).isClosed() {
		t.Fatal("low power left a likely warm running")
	}
	r.c.NoteIntent(IntentLikely)
	if r.sessionCount() != 1 {
		t.Fatalf("a likely intent under low power started an engine")
	}
}

func TestBlockedNetworkIsProbedOnceAndKeepsTheEngineOff(t *testing.T) {
	r := newRig(t, nil)
	r.startReady = false
	r.blocked = true
	h := testHost()
	h.STUNServers = []string{"stun.test:3478"}
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(t, func() bool {
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		return r.c.coord.ok
	})
	r.expireBudgets()
	waitFor(t, func() bool { return hasFact(r.c.Status(), "udp_blocked") })
	if !r.session(1).isClosed() {
		t.Fatal("the engine kept running on a network that blocks UDP")
	}
	if a := r.c.Advise(context.Background()); a.Direct || !a.RequireHTTP11 || a.Reason != "udp_blocked" {
		t.Fatalf("advice = %+v", a)
	}
	// A new network lifts the block and the demand starts the engine again.
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
	waitFor(t, func() bool { return r.sessionCount() == 2 })
	if hasFact(r.c.Status(), "udp_blocked") {
		t.Fatal("the fact outlived its network")
	}
}

// A STUN probe that finds no reply writes udp_blocked only while the engine it
// began on still runs without a direct path.
func TestProbeAnswerAfterTheDirectPathIsConfirmedWritesNoBlock(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	r := newRig(t, func(o *clientOptions) {
		o.probe = func(context.Context, *slog.Logger, []string) bool {
			entered <- struct{}{}
			<-gate
			return true
		}
	})
	r.startReady = false
	h := testHost()
	h.STUNServers = []string{"stun.test:3478"}
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(t, func() bool {
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		return r.c.coord.ok
	})
	r.expireBudgets()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the STUN probe never ran")
	}
	r.session(1).setClass(engine.PathDirect)
	close(gate)
	// The write, if it happens, follows the probe at once; watch for it briefly.
	for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if hasFact(r.c.Status(), "udp_blocked") {
			t.Fatal("a probe answered after the direct path was confirmed wrote udp_blocked")
		}
	}
	if r.session(1).isClosed() {
		t.Fatal("the engine was closed on a confirmed direct path")
	}
}
