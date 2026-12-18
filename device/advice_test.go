package device

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func adviseWithin(t *testing.T, c *Client) Advice {
	t.Helper()
	done := make(chan Advice, 1)
	go func() { done <- c.Advise(context.Background()) }()
	select {
	case a := <-done:
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("Advise did not return")
		return Advice{}
	}
}

func TestAdviceFollowsTheRulesInOrder(t *testing.T) {
	t.Run("no host", func(t *testing.T) {
		r := newRig(t, nil)
		if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "host_unavailable" {
			t.Fatalf("advice = %+v", a)
		}
	})
	t.Run("no credential", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "no_credential" {
			t.Fatalf("advice = %+v", a)
		}
	})
	t.Run("refused credential keeps its reason until the host is set again", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		id := r.find(ActionCredential)[0].RequestID
		if err := r.c.RefuseCredential(id, "not_entitled"); err != nil {
			t.Fatal(err)
		}
		if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "not_entitled" {
			t.Fatalf("advice = %+v", a)
		}
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		if a := r.c.Advise(context.Background()); a.Reason != "no_credential" {
			t.Fatalf("advice after SetHost = %+v", a)
		}
	})
	t.Run("local route wins", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.c.SetLocalRoute(true)
		if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "local_route" {
			t.Fatalf("advice = %+v", a)
		}
		if st := r.c.Status(); st.Path != "local" {
			t.Fatalf("path = %q", st.Path)
		}
	})
	t.Run("confirmed path", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		if a := r.c.Advise(context.Background()); !a.Direct || a.RequireHTTP11 || a.Reason != "" {
			t.Fatalf("advice = %+v", a)
		}
		if st := r.c.Status(); st.Path != "direct" || st.Advice != "direct" {
			t.Fatalf("status = %+v", st)
		}
	})
}

func TestNonStrictAdviseNeverWaits(t *testing.T) {
	r := newRig(t, nil)
	r.startReady = false
	r.ready()
	// The UDP watch takes its budget when coordination succeeds, so wait for that
	// before counting.
	waitFor(t, func() bool {
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		return r.c.coord.ok
	})
	r.mu.Lock()
	before := len(r.budgets)
	r.mu.Unlock()
	a := adviseWithin(t, r.c)
	if a.Direct || a.Reason != "path_unconfirmed" {
		t.Fatalf("advice = %+v", a)
	}
	r.mu.Lock()
	after := len(r.budgets)
	r.mu.Unlock()
	if after != before {
		t.Fatalf("Advise started %d readiness waits, want none", after-before)
	}
}

func strictRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, nil)
	r.startReady = false
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.SetStrict(true)
	r.credential()
	return r
}

// awaitReadyCalls waits until n Ready waits of engine generation 1 have begun.
func awaitReadyCalls(t *testing.T, r *rig, n int) {
	t.Helper()
	waitFor(t, func() bool { return r.sessionCount() > 0 })
	for range n {
		select {
		case <-r.session(1).entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the engine's Ready was never awaited")
		}
	}
}

func TestStrictAdviseWaitsForReadyOrTheBudget(t *testing.T) {
	t.Run("returns after Ready", func(t *testing.T) {
		r := strictRig(t)
		done := make(chan Advice, 1)
		go func() { done <- r.c.Advise(context.Background()) }()
		awaitReadyCalls(t, r, 2) // the readiness watch and Advise's own wait
		select {
		case a := <-done:
			t.Fatalf("Advise returned %+v before Ready", a)
		default:
		}
		r.session(1).makeReady()
		select {
		case a := <-done:
			if !a.Direct || a.RequireHTTP11 {
				t.Fatalf("advice = %+v", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Advise did not return after Ready")
		}
	})
	t.Run("returns at the budget with a stop", func(t *testing.T) {
		r := strictRig(t)
		done := make(chan Advice, 1)
		go func() { done <- r.c.Advise(context.Background()) }()
		awaitReadyCalls(t, r, 2)
		select {
		case a := <-done:
			t.Fatalf("Advise returned %+v before the budget", a)
		default:
		}
		r.expireBudgets()
		select {
		case a := <-done:
			if a.Direct || !a.Stop || a.RequireHTTP11 || a.Reason != "path_unconfirmed" {
				t.Fatalf("a strict client with no path must stop, got %+v", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Advise did not return at the budget")
		}
	})
}

// awaitBudgets waits until n wait budgets exist: the engine's UDP watch, once
// coordination has succeeded, and a strict Advise each take one.
func awaitBudgets(t *testing.T, r *rig, n int) {
	t.Helper()
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.budgets) >= n
	})
}

// A strict start that finds neither Direct nor a Local route answers Stop, with
// the reason it is not Direct; a Local route answers Local and no Stop.
func TestStrictAdviceStop(t *testing.T) {
	t.Run("no credential and no path for the budget", func(t *testing.T) {
		r := newRig(t, nil)
		r.startReady = false
		r.c.SetStrict(true)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		done := make(chan Advice, 1)
		go func() { done <- r.c.Advise(context.Background()) }()
		waitFor(t, func() bool { return len(r.find(ActionCredential)) == 1 })
		awaitBudgets(t, r, 1)
		r.expireBudgets()
		select {
		case a := <-done:
			if a.Direct || !a.Stop || a.Reason != "no_credential" {
				t.Fatalf("advice = %+v, want a stop for the missing credential", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Advise did not return at the budget")
		}
	})
	t.Run("a Local route answers Local", func(t *testing.T) {
		r := strictRig(t)
		r.c.SetLocalRoute(true)
		if a := adviseWithin(t, r.c); a.Direct || a.Stop || a.Reason != "local_route" {
			t.Fatalf("advice = %+v, want local_route with no stop", a)
		}
	})
	t.Run("a Local route that began during the wait wins", func(t *testing.T) {
		r := strictRig(t)
		done := make(chan Advice, 1)
		go func() { done <- r.c.Advise(context.Background()) }()
		awaitReadyCalls(t, r, 2)
		r.c.SetLocalRoute(true)
		r.expireBudgets()
		select {
		case a := <-done:
			if a.Direct || a.Stop || a.Reason != "local_route" {
				t.Fatalf("advice = %+v, want local_route with no stop", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Advise did not return at the budget")
		}
	})
	t.Run("a lost host and a refusal stop a strict client at once", func(t *testing.T) {
		r := newRig(t, nil)
		r.c.SetStrict(true)
		if a := adviseWithin(t, r.c); a.Direct || !a.Stop || a.Reason != "host_unavailable" {
			t.Fatalf("no host: advice = %+v", a)
		}
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.SetStrict(false)
		r.c.SetStrict(true)
		acts := r.find(ActionCredential)
		if len(acts) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
			t.Fatal(err)
		}
		if a := adviseWithin(t, r.c); a.Direct || !a.Stop || a.Reason != "device_limit" {
			t.Fatalf("refused: advice = %+v", a)
		}
	})
	t.Run("a client that is not strict never stops", func(t *testing.T) {
		r := newRig(t, nil)
		if a := r.c.Advise(context.Background()); a.Direct || a.Stop || a.Reason != "host_unavailable" {
			t.Fatalf("advice = %+v", a)
		}
	})
}

// A strict client that holds no credential asks for one at once and waits for it
// and for a path, instead of answering regular for its missing enrollment.
func TestStrictAdviceWaitsForEnrollmentAndAPath(t *testing.T) {
	r := newRig(t, nil)
	r.startReady = false
	r.c.SetStrict(true)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	if acts := r.find(ActionCredential); len(acts) != 0 {
		t.Fatalf("setup raised %+v", acts)
	}
	done := make(chan Advice, 1)
	go func() { done <- r.c.Advise(context.Background()) }()
	waitFor(t, func() bool { return len(r.find(ActionCredential)) == 1 })
	select {
	case a := <-done:
		t.Fatalf("Advise returned %+v before enrollment", a)
	default:
	}
	r.credential()
	awaitReadyCalls(t, r, 2) // the readiness watch and Advise's own wait
	select {
	case a := <-done:
		t.Fatalf("Advise returned %+v before a path", a)
	default:
	}
	r.session(1).makeReady()
	select {
	case a := <-done:
		if !a.Direct || a.RequireHTTP11 || a.Reason != "" {
			t.Fatalf("advice = %+v, want direct", a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Advise did not return after enrollment and Ready")
	}
}

func TestOldNetworkFailureWritesNothingForTheNewNetwork(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	old := r.open("old", 0)
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
	r.setUpstream(func(_ int, req *http.Request) (*http.Response, error) {
		return statusResponse(http.StatusMisdirectedRequest, req), nil
	})

	if rec := r.get(old); rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("a 421 must reach the player, got %d", rec.Code)
	}
	if st := r.c.Status(); len(st.Facts) != 0 {
		t.Fatalf("an old-network failure wrote %v for the new network", st.Facts)
	}

	fresh := r.open("fresh", 0)
	if rec := r.get(fresh); rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("a 421 must reach the player, got %d", rec.Code)
	}
	if st := r.c.Status(); !hasFact(st, "direct_unavailable") {
		t.Fatalf("a failure on the current network wrote no fact: %v", st.Facts)
	}
	if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "direct_unavailable" {
		t.Fatalf("advice = %+v", a)
	}
}

// Low power skips only the detail-page pre-warm: a play that commits still
// follows the path, so a confirmed path advises Direct.
func TestLowPowerAdviceStaysDirectOnAConfirmedPath(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	SetPlatform(Platform{Foreground: true, LowPower: true})
	if a := r.c.Advise(context.Background()); !a.Direct || a.RequireHTTP11 || a.Reason != "" {
		t.Fatalf("advice in low power = %+v, want direct", a)
	}
	if st := r.c.Status(); !st.LowPower || st.Advice != "direct" || st.AdviceReason != "" {
		t.Fatalf("status in low power = %+v", st)
	}
}

// The slow-UDP rule runs in low power: a slow direct window raises the one
// regular sample the rule needs.
func TestLowPowerRaisesTheRegularSampleOnASlowWindow(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	SetPlatform(Platform{Foreground: true, LowPower: true})
	r.window("a", 1000)
	if acts := r.find(ActionSample); len(acts) != 1 || acts[0].RouteID != "a" {
		t.Fatalf("sample actions in low power = %+v", r.c.Status().Actions)
	}
}

// A switch into low power keeps the samples in flight, so the rule still judges
// the sample that comes back.
func TestLowPowerSwitchKeepsASampleInFlight(t *testing.T) {
	r, s := sampled(t)
	SetPlatform(Platform{Foreground: true, LowPower: true})
	if acts := r.find(ActionSample); len(acts) != 1 || acts[0].SampleID != s.SampleID {
		t.Fatalf("the switch dropped the sample: %+v", r.c.Status().Actions)
	}
	if err := r.c.RecordReading(r.reading(false, 1250, "h2", "sample", s.SampleID)); err != nil {
		t.Fatal(err)
	}
	fb := r.find(ActionFallback)
	if len(fb) != 1 || fb[0].Reason != "udp_slow" || fb[0].RouteID != "a" {
		t.Fatalf("actions = %+v, want the slow route demoted", r.c.Status().Actions)
	}
}

func TestStrictChangeIsOneTransitionThatStopsTheCredentialCounting(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("advice = %+v", a)
	}

	for _, strict := range []bool{true, false} {
		r.c.SetStrict(strict)
		acts := r.find(ActionCredential)
		if len(acts) != 1 || acts[0].Reason != "policy_changed" {
			t.Fatalf("SetStrict(%v) actions = %+v", strict, acts)
		}
		// A strict start waits for the new credential, so only the lenient client
		// answers at once.
		if !strict {
			if a := adviseWithin(t, r.c); a.Direct || a.Reason != "no_credential" {
				t.Fatalf("advice before the new credential = %+v", a)
			}
		}
		if err := r.c.SetCredential("not-the-request", http.Header{}, r.now().Add(time.Hour)); !errors.Is(err, ErrStale) {
			t.Fatalf("an unknown request ID gave %v, want ErrStale", err)
		}
		r.credential()
		if a := adviseWithin(t, r.c); !a.Direct {
			t.Fatalf("advice after the new credential = %+v", a)
		}
	}
	// Coordination kept the first credential through both transitions.
	if n := r.session(1).coordinated(); n != 1 {
		t.Fatalf("coordination started %d times, want 1", n)
	}
}
