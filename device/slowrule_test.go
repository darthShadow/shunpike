package device

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
)

// These tests drive the slow-UDP rule with reads that go through the route's
// gateway meter, so the totals each window and each judgment sees are the
// meter's own. Routes need 8000 kbps. stream(u, kbps, d) reads at kbps for d of
// read time; at 1000 kbps a 1.5 s window closes with a low reading, and two of
// them start a check of the regular route.

// ref returns the gateway name of the open route id.
func (r *rig) ref(id string) gateway.RouteRef {
	r.t.Helper()
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	rt := r.c.routes[id]
	if rt == nil {
		r.t.Fatalf("route %s is not open", id)
	}
	return rt.ref()
}

// routeWindow returns the goodput window the Client holds for the open route id.
func (r *rig) routeWindow(id string) time.Duration {
	r.t.Helper()
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	rt := r.c.routes[id]
	if rt == nil {
		r.t.Fatalf("route %s is not open", id)
	}
	return rt.window
}

// low reports whether the open route id holds a low window.
func (r *rig) low(id string) bool {
	r.t.Helper()
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	rt := r.c.routes[id]
	if rt == nil {
		r.t.Fatalf("route %s is not open", id)
	}
	return rt.low != nil
}

// Direct reads after the low window count as evidence once they add up to
// MinSinceRead, and a window that meets the need clears the low reading, so a
// check that answers after either leaves the route direct. So does a check that
// started before such a window, when the route has slowed down again since.
func TestReadsDuringTheCheckAreEvidence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kbps    int64
		d       time.Duration // read time at kbps while the check runs
		slow    time.Duration // read time at 1000 kbps after that
		demoted bool
	}{
		{"recovery reads inside one window", 16000, 1200 * time.Millisecond, 0, false},
		{"healthy windows", 16000, 5 * time.Second, 0, false},
		{"reads still under the need", 4000, 1200 * time.Millisecond, 0, true},
		{"reads too short to count", 16000, 500 * time.Millisecond, 0, true},
		{"one low window after a healthy one", 16000, 1500 * time.Millisecond, 1500 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, s := newWatchRig(t)
				r.c.SetSpeedWatch(true, false)
				u := r.open("a", 8000)
				release := s.hold(t, 0)
				r.slow(u)
				s.awaitHeld(t)
				r.stream(u, tc.kbps, tc.d)
				if tc.slow > 0 {
					r.stream(u, 1000, tc.slow)
				}
				release()
				settle(3 * time.Second)
				if got := r.demoted(); got != tc.demoted {
					t.Fatalf("demoted = %v, want %v: %+v", got, tc.demoted, r.c.Status().Actions)
				}
			})
		})
	}
}

// A hook runs on its request goroutine, so a low window can arrive after the
// healthy window that followed it. It reads totals from before that window and
// is dropped.
func TestWindowThatArrivesLateIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		r.c.SetSpeedWatch(true, false)
		r.open("a", 8000)
		ref := r.ref("a")
		r.c.onWindow(ref, 9000, gateway.Totals{Read: 6 * time.Second})
		r.c.onWindow(ref, 1000, gateway.Totals{Read: 3 * time.Second})
		r.c.onWindow(ref, 1000, gateway.Totals{Read: 4500 * time.Millisecond})
		settle(3 * time.Second)
		if n := s.requests.Load(); n != 0 || r.low("a") {
			t.Fatalf("windows older than the last made %d requests, low = %v", n, r.low("a"))
		}
	})
}

// A window of 0 kbps is no evidence of the path's rate: the two low windows that
// start a check have none between them.
func TestZeroKbpsWindowStartsTheCountAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		r.c.SetSpeedWatch(true, false)
		r.open("a", 8000)
		for _, kbps := range []int64{1000, 0, 1000} {
			r.window("a", kbps)
		}
		settle(3 * time.Second)
		if n := s.requests.Load(); n != 0 {
			t.Fatalf("%d requests after low windows around an empty one", n)
		}
		r.window("a", 1000)
		settle(3 * time.Second)
		if n := s.downloads.Load(); n != 1 {
			t.Fatalf("downloads = %d after two low windows in a row, want 1", n)
		}
	})
}

// The goodput window is SlowWindowRTTs round trips of the direct path, set when
// the route opens and followed while it stays open.
func TestRouteWindowFollowsTheDirectPathRoundTrip(t *testing.T) {
	t.Run("a long round trip opens a longer window", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.session(1).setMinRTT(350 * time.Millisecond)
		u := r.open("a", 8000)
		if w := r.routeWindow("a"); w != 2800*time.Millisecond {
			t.Fatalf("window = %s, want 2.8 s", w)
		}
		r.stream(u, 1000, 1600*time.Millisecond) // a 1.5 s window would have closed low here
		if r.low("a") {
			t.Fatal("the gateway closed a window early")
		}
		r.stream(u, 1000, 1600*time.Millisecond)
		if !r.low("a") {
			t.Fatal("the 2.8 s window did not close low")
		}
	})
	t.Run("a tick follows the round trip", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.session(1).setMinRTT(350 * time.Millisecond)
		u := r.open("a", 8000)
		r.session(1).setMinRTT(0) // a rebind forgot it
		r.advance(time.Second)
		if w := r.routeWindow("a"); w != policy.SlowWindow {
			t.Fatalf("window = %s, want %s", w, policy.SlowWindow)
		}
		r.stream(u, 1000, 1600*time.Millisecond)
		if !r.low("a") {
			t.Fatal("the 1.5 s window did not close low")
		}
	})
}
