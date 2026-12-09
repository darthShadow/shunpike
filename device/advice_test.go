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
	t.Run("returns at the budget, still direct", func(t *testing.T) {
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
			if !a.Direct {
				t.Fatalf("a strict client never advises regular, got %+v", a)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Advise did not return at the budget")
		}
	})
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

func TestLowPowerAdviceReadsTheLastRoutesNeed(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)

	SetPlatform(Platform{Foreground: true, LowPower: true})
	if a := r.c.Advise(context.Background()); a.Direct || !a.RequireHTTP11 || a.Reason != "low_power" {
		t.Fatalf("a flipped low-power switch must change the advice: %+v", a)
	}

	// A Regular route's need counts: the regular path is too slow for 8000 kbps.
	if urls, err := r.c.OpenRoute(Route{ID: "r", NeedKbps: 8000, Regular: true}); err != nil || urls != nil {
		t.Fatalf("regular route: %v, %v", urls, err)
	}
	if err := r.c.RecordReading(r.reading(false, 1000, "h2", "manual", "")); err != nil {
		t.Fatal(err)
	}
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("regular is known too slow for the last route, advice = %+v", a)
	}

	if _, err := r.c.OpenRoute(Route{ID: "r2", NeedKbps: 500, Regular: true}); err != nil {
		t.Fatal(err)
	}
	if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "low_power" {
		t.Fatalf("regular is fast enough for 500 kbps, advice = %+v", a)
	}

	SetPlatform(Platform{Foreground: true})
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("advice after low power ended = %+v", a)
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
		if a := adviseWithin(t, r.c); a.Direct || a.Reason != "no_credential" {
			t.Fatalf("advice before the new credential = %+v", a)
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

// A probe is not a plan: it leaves the last plan's need for the low-power rule.
func TestProbeKeepsTheLastPlansNeed(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	SetPlatform(Platform{Foreground: true, LowPower: true})
	if err := r.c.RecordReading(r.reading(false, 1000, "h2", "manual", "")); err != nil {
		t.Fatal(err)
	}
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("regular is known too slow for 8000 kbps, advice = %+v", a)
	}
	if _, err := r.c.OpenRoute(probeRoute("p")); err != nil {
		t.Fatal(err)
	}
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("a probe changed the last plan's need: advice = %+v", a)
	}
}
