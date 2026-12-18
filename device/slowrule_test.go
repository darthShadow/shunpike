package device

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
)

// These tests drive the slow-UDP rule with reads that go through the route's
// gateway meter, so the totals each window and each judgment sees are the
// meter's own. Routes need 8000 kbps. stream(u, kbps, d) reads at kbps for d of
// read time; at 1000 kbps a 3 s window closes with a low reading.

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

// openLow opens route "a" and reads one low window on it, which raises its
// sample action.
func openLow(t *testing.T) (r *rig, u string, sample Action) {
	t.Helper()
	r = newRig(t, nil)
	r.ready()
	u = r.open("a", 8000)
	r.stream(u, 1000, 3*time.Second)
	acts := r.find(ActionSample)
	if len(acts) != 1 {
		t.Fatalf("sample actions after a low window = %+v", r.c.Status().Actions)
	}
	return r, u, acts[0]
}

func (r *rig) regularReading(kbps int64, sample Action) {
	r.t.Helper()
	if err := r.c.RecordReading(r.reading(false, kbps, "h2", "sample", sample.SampleID)); err != nil {
		r.t.Fatal(err)
	}
}

// A window that met the need clears the low reading, so a sample that comes back
// after it has nothing to judge: the route stays direct and its rule ends.
func TestRecoveredRouteIsNotDemotedByItsOldLowWindow(t *testing.T) {
	r, s := sampled(t)
	r.window("a", 9000)
	r.regularReading(20000, s)
	if fb := r.find(ActionFallback); len(fb) != 0 {
		t.Fatalf("a recovered route fell back: %+v", fb)
	}
	// The rule ended: a later low window meets the cached sample and is not judged.
	r.window("a", 800)
	if fb := r.find(ActionFallback); len(fb) != 0 || hasFact(r.c.Status(), "udp_slow") {
		t.Fatalf("the rule did not end: %+v, facts %v", r.c.Status().Actions, r.c.Status().Facts)
	}
}

// Direct reads after the low window count as evidence once they add up to
// MinSinceRead, whether the sample arrives before the next window closes or after.
func TestRecoveryReadsSinceTheLowWindowStopTheDemotion(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    time.Duration // read time at twice the need after the low window
	}{
		{"sample before the next window", 2 * time.Second},
		{"sample after a healthy window", 5 * time.Second}, // the window closes at 3 s
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, u, s := openLow(t)
			r.stream(u, 16000, tc.d)
			r.regularReading(20000, s)
			if fb := r.find(ActionFallback); len(fb) != 0 {
				t.Fatalf("a path that read at twice the need fell back: %+v", fb)
			}
		})
	}
}

// The reads since the low window do not excuse a path that stays slow: the
// evidence stays below the need and a regular reading that beats it demotes.
func TestSlowReadsSinceTheLowWindowStillDemote(t *testing.T) {
	r, u, s := openLow(t)
	r.stream(u, 4000, 2*time.Second) // half the need
	r.regularReading(20000, s)
	fb := r.find(ActionFallback)
	if len(fb) != 1 || fb[0].Reason != "udp_slow" || fb[0].RouteID != "a" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
}

// Fewer than MinSinceRead of direct reads say little about the path, so the low
// window alone is the evidence.
func TestShortRecoveryReadsAreNotEvidence(t *testing.T) {
	r, u, s := openLow(t)
	r.stream(u, 16000, 500*time.Millisecond)
	r.regularReading(20000, s)
	if fb := r.find(ActionFallback); len(fb) != 1 || fb[0].Reason != "udp_slow" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
}

// A hook runs on its request goroutine, so a low window can arrive after the
// healthy window that followed it. It reads totals from before that window and
// is dropped: it raises no sample and judges nothing.
func TestWindowThatArrivesLateIsDropped(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	ref := r.ref("a")
	r.c.onWindow(ref, 9000, gateway.Totals{Read: 6 * time.Second})
	r.c.onWindow(ref, 1000, gateway.Totals{Read: 3 * time.Second})
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("a window older than the last raised %+v", acts)
	}
}

// A window of 0 kbps is not judged when its sample returns, and the rule stays
// armed: the next window of 0 kbps meets the cached sample and demotes.
func TestZeroKbpsWindowDemotesOnTheNextWindowNotOnItsSample(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	r.window("a", 0)
	acts := r.find(ActionSample)
	if len(acts) != 1 {
		t.Fatalf("sample actions = %+v", r.c.Status().Actions)
	}
	r.regularReading(20000, acts[0])
	if fb := r.find(ActionFallback); len(fb) != 0 {
		t.Fatalf("the sample judged a 0 kbps window: %+v", fb)
	}
	r.window("a", 0)
	if fb := r.find(ActionFallback); len(fb) != 1 || fb[0].Reason != "udp_slow" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
}

// A sample the app cannot take is retired with no reading: the comparison and the
// advice stay as they were, the route never asks for another sample, and the
// sample's ID is stale from then on.
func TestFailSampleRetiresTheSampleAndTheRouteNeverAsksAgain(t *testing.T) {
	r, s := sampled(t)
	cmp, advice := r.c.Comparison(), r.c.Advise(context.Background())
	if err := r.c.FailSample(s.SampleID); err != nil {
		t.Fatal(err)
	}
	if left := r.find(ActionSample); len(left) != 0 {
		t.Fatalf("the failed sample stayed: %+v", left)
	}
	if got := r.c.Comparison(); !reflect.DeepEqual(got, cmp) {
		t.Fatalf("comparison = %+v, want %+v", got, cmp)
	}
	if got := r.c.Advise(context.Background()); got != advice {
		t.Fatalf("advice = %+v, want %+v", got, advice)
	}
	r.window("a", 800)
	if left := r.find(ActionSample); len(left) != 0 {
		t.Fatalf("the next slow window asked again: %+v", left)
	}
	if err := r.c.FailSample(s.SampleID); !errors.Is(err, ErrStale) {
		t.Fatalf("a second FailSample gave %v, want ErrStale", err)
	}
	if err := r.c.RecordReading(r.reading(false, 20000, "h2", "sample", s.SampleID)); !errors.Is(err, ErrStale) {
		t.Fatalf("a reading for the failed sample gave %v, want ErrStale", err)
	}
}

// A regular sample under policy.SampleMinBytes is retired as a failed one: it
// writes no reading, judges nothing, and the route never asks again. The same
// sample at the floor counts and demotes the slow route. The route's low window
// reads 1500 kbps; 240 KiB in a second is 1966 kbps, past the 125 percent margin.
func TestASmallRegularSampleDoesNotCount(t *testing.T) {
	sampledAt1500 := func() (*rig, Action) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 8000)
		r.window("a", 1500)
		acts := r.find(ActionSample)
		if len(acts) != 1 {
			t.Fatalf("sample actions = %+v", r.c.Status().Actions)
		}
		return r, acts[0]
	}

	r, s := sampledAt1500()
	cmp, advice := r.c.Comparison(), r.c.Advise(context.Background())
	small := r.reading(false, 1966, "h2", "sample", s.SampleID)
	small.Bytes = 240 << 10
	if err := r.c.RecordReading(small); err != nil {
		t.Fatal(err)
	}
	if left := r.find(ActionSample); len(left) != 0 {
		t.Fatalf("the small sample stayed: %+v", left)
	}
	if fb := r.find(ActionFallback); len(fb) != 0 {
		t.Fatalf("a small sample demoted the route: %+v", fb)
	}
	if got := r.c.Comparison(); !reflect.DeepEqual(got, cmp) {
		t.Fatalf("comparison = %+v, want %+v", got, cmp)
	}
	if got := r.c.Advise(context.Background()); got != advice {
		t.Fatalf("advice = %+v, want %+v", got, advice)
	}
	if err := r.c.RecordReading(small); !errors.Is(err, ErrStale) {
		t.Fatalf("a second reading for the retired sample gave %v, want ErrStale", err)
	}

	r, s = sampledAt1500()
	whole := r.reading(false, 1966, "h2", "sample", s.SampleID)
	whole.Bytes = 256 << 10
	if err := r.c.RecordReading(whole); err != nil {
		t.Fatal(err)
	}
	if fb := r.find(ActionFallback); len(fb) != 1 || fb[0].Reason != "udp_slow" || fb[0].RouteID != "a" {
		t.Fatalf("actions = %+v, want the slow route demoted by a sample at the floor", r.c.Status().Actions)
	}
}

// A failed sample leaves the rule open to a later one-lane regular reading.
func TestFailSampleLeavesTheRuleOpenToALaterReading(t *testing.T) {
	r, s := sampled(t)
	if err := r.c.FailSample(s.SampleID); err != nil {
		t.Fatal(err)
	}
	if err := r.c.RecordReading(r.reading(false, 20000, "h2", "manual", "")); err != nil {
		t.Fatal(err)
	}
	if fb := r.find(ActionFallback); len(fb) != 1 || fb[0].Reason != "udp_slow" || fb[0].RouteID != "a" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
}

// The goodput window is SlowWindowRTTs round trips of the direct path, set when
// the route opens and followed while it stays open.
func TestRouteWindowFollowsTheDirectPathRoundTrip(t *testing.T) {
	t.Run("a long round trip opens a longer window", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.session(1).setMinRTT(350 * time.Millisecond)
		u := r.open("a", 8000)
		if w := r.routeWindow("a"); w != 5600*time.Millisecond {
			t.Fatalf("window = %s, want 5.6 s", w)
		}
		r.stream(u, 1000, 3*time.Second) // a 3 s window would have closed low here
		if acts := r.find(ActionSample); len(acts) != 0 {
			t.Fatalf("the gateway closed a window early: %+v", acts)
		}
		r.stream(u, 1000, 3*time.Second)
		if acts := r.find(ActionSample); len(acts) != 1 {
			t.Fatalf("actions = %+v, want the 5.6 s window to close low", r.c.Status().Actions)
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
		r.stream(u, 1000, 3*time.Second)
		if acts := r.find(ActionSample); len(acts) != 1 {
			t.Fatalf("actions = %+v, want the 3 s window to close low", r.c.Status().Actions)
		}
	})
}
