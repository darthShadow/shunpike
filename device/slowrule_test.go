package device

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
)

// These tests drive the slow-UDP rule with reads that go through the route's
// gateway meter, so the totals the Client sees are the meter's own. Routes need
// 8000 kbps. stream(u, kbps, d) reads at kbps for d of read time; at 1000 kbps a
// route falls behind by 7/8 of d. The first second of a watched route is its
// ramp, and the count of the time behind stops at 1.5 s.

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

// A check that answers a route still a second behind moves it. One that has
// caught up by then stays, and moves at the next slowdown with no second check.
func TestReadsDuringTheCheckAreEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kbps  int64
		d     time.Duration // read time at kbps while the check runs
		slow  time.Duration // read time at 1000 kbps after that
		moved bool          // on the check's answer
	}{
		{"healthy reads", 16000, 5 * time.Second, 0, false},
		{"reads that catch up in part", 16000, 1200 * time.Millisecond, 0, false},
		{"reads that end just within a second", 16000, 500 * time.Millisecond, 0, false},
		{"reads too short to get within a second", 16000, 400 * time.Millisecond, 0, true},
		{"reads still under the need", 4000, 1200 * time.Millisecond, 0, true},
		{"slow again after catching up", 16000, 1500 * time.Millisecond, 1500 * time.Millisecond, true},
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
				if got := r.demoted(); got != tc.moved {
					t.Fatalf("demoted = %v, want %v: %+v", got, tc.moved, r.c.Status().Actions)
				}
				if tc.moved {
					return
				}
				r.slow(u)
				settle(3 * time.Second)
				if n := s.downloads.Load(); !r.demoted() || n != 1 {
					t.Fatalf("after the next slowdown: downloads = %d, actions %+v", n, r.c.Status().Actions)
				}
			})
		})
	}
}

// A check that answers after strict mode came on stops the Client, which plays
// no regular route.
func TestSpeedWatchStopsAClientThatTurnedStrict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		r.c.SetSpeedWatch(true, false)
		u := r.open("a", 8000)
		release := s.hold(t, 0)
		r.slow(u)
		s.awaitHeld(t)
		r.c.SetStrict(true)
		release()
		settle(3 * time.Second)
		if len(r.find(ActionStop)) != 1 || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
}

// A hook runs on its request goroutine, so a report can arrive after a newer
// one, whose totals hold its reads already.
func TestReportThatArrivesLateIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		r.c.SetSpeedWatch(true, false)
		r.open("a", 8000)
		ref := r.ref("a")
		r.c.onRead(ref, gateway.Totals{Bytes: 4_000_000, Read: time.Second}) // the ramp
		r.c.onRead(ref, gateway.Totals{Bytes: 1000, Read: 500 * time.Millisecond})
		// 10 kB in 1.5 s since the newest report: far behind. Counted from the
		// late one instead, it would be 4 MB, and far ahead.
		r.c.onRead(ref, gateway.Totals{Bytes: 4_010_000, Read: 2500 * time.Millisecond})
		settle(3 * time.Second)
		if n := s.downloads.Load(); n != 1 {
			t.Fatalf("downloads = %d, want 1", n)
		}
	})
}
