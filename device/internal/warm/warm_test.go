package warm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

var t0 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

type fakeSession struct {
	h         *harness
	id        int
	confirmed bool
}

func (f *fakeSession) CloseIdle()      { f.h.log("idle%d", f.id) }
func (f *fakeSession) Rebind()         { f.h.log("rebind%d", f.id) }
func (f *fakeSession) Confirmed() bool { return f.confirmed }
func (f *fakeSession) Close() error    { f.h.log("close%d", f.id); return nil }

type harness struct {
	c        *Controller[*fakeSession]
	now      time.Time
	events   []string
	sessions []*fakeSession
	failNext error
	errs     []error
}

func (h *harness) log(format string, args ...any) {
	h.events = append(h.events, fmt.Sprintf(format, args...))
}

func newHarness(col Column) *harness {
	h := &harness{now: t0}
	h.c = New(Config[*fakeSession]{
		Start: func(context.Context) (*fakeSession, error) {
			if h.failNext != nil {
				err := h.failNext
				h.failNext = nil
				return nil, err
			}
			s := &fakeSession{h: h, id: len(h.sessions) + 1}
			h.sessions = append(h.sessions, s)
			h.log("start%d", s.id)
			return s, nil
		},
		OnError: func(err error) { h.errs = append(h.errs, err) },
		Now:     func() time.Time { return h.now },
		Column:  col,
		Inline:  true,
	})
	return h
}

// advance moves the clock by d in one-second ticks, so no tick looks like a suspend.
func (h *harness) advance(d time.Duration) {
	for d > 0 {
		step := min(d, time.Second)
		h.now = h.now.Add(step)
		h.c.Tick(h.now)
		d -= step
	}
}

func (h *harness) want(t *testing.T, events ...string) {
	t.Helper()
	if !slices.Equal(h.events, events) {
		t.Fatalf("events = %v, want %v", h.events, events)
	}
}

func TestCommittedStartsAndARegularRouteReleasesIdleFirst(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Committed()
	h.want(t, "start1")
	if h.c.State() != "active" {
		t.Fatalf("state %q, want active", h.c.State())
	}
	h.c.Regular()
	h.want(t, "start1", "idle1", "close1")
	if h.c.State() != "off" {
		t.Fatalf("state %q, want off", h.c.State())
	}
}

func TestCommittedEndsAtItsLimit(t *testing.T) {
	h := newHarness(ColdMisses)
	if _, ok := h.c.HoldRunning("test"); ok {
		t.Fatal("held an engine that does not run")
	}
	h.want(t) // a hold starts nothing
	h.c.Committed()
	// A hold that comes and goes leaves the committed intent its whole time.
	if s, ok := h.c.HoldRunning("test"); !ok || s != h.sessions[0] {
		t.Fatalf("hold on a running engine = %v, %v, want its session", s, ok)
	}
	h.c.Closed("test")
	h.advance(CommittedTTL - time.Second)
	h.want(t, "start1")
	h.advance(2 * time.Second)
	h.want(t, "start1", "idle1", "close1")
}

// A committed intent counts only while the client is eligible: it starts nothing
// while the mark is false, starts the engine when the mark turns true inside the
// intent's time limit, and parks it when the mark turns false again.
func TestCommittedIntentObeysTheGate(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.MarkEligible(false)
	h.c.Committed()
	h.want(t)
	h.advance(time.Second)
	h.want(t)
	h.c.MarkEligible(true)
	h.advance(time.Second)
	h.want(t, "start1")
	h.c.MarkEligible(false)
	h.advance(time.Second)
	h.want(t, "start1", "idle1", "close1")
	h.c.MarkEligible(true)
	h.advance(CommittedTTL)
	h.want(t, "start1", "idle1", "close1", "start2", "idle2", "close2")
}

// A likely intent counts only while the client is passive: the engine parks on the
// tick after the mark turns false, and a likely intent made under a false mark
// starts nothing.
func TestLikelyIntentObeysTheGate(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Likely(true)
	h.want(t, "start1")
	h.c.MarkPassive(false)
	h.advance(time.Second)
	h.want(t, "start1", "idle1", "close1")
	h.c.Likely(true)
	h.advance(time.Second)
	h.want(t, "start1", "idle1", "close1")
}

// The hold keeps the engine through a regular plan and past both intents' lives,
// parks when the passive gate turns false and returns with it.
func TestKeepWarm(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Committed()
	h.c.Likely(true)
	h.c.MarkHeld(true)
	h.c.Regular()
	h.advance(CommittedTTL + LikelyTTL + time.Second)
	h.want(t, "start1")
	h.c.MarkPassive(false)
	h.advance(time.Second)
	h.want(t, "start1", "idle1", "close1")
	h.c.MarkPassive(true)
	h.advance(time.Second)
	h.want(t, "start1", "idle1", "close1", "start2")
}

// A route's demand takes over from the committed intent with no release between
// them, and ends a grace period after the last route closes.
func TestRouteDemandIsContinuousAndEndsWithGrace(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Committed()
	h.c.Open("probe") // a waiting route registers before its wait
	h.advance(CommittedTTL + 5*time.Second)
	h.want(t, "start1")
	h.c.Closed("probe")
	h.advance(Grace - time.Second)
	h.want(t, "start1")
	h.advance(2 * time.Second)
	h.want(t, "start1", "idle1", "close1")
}

func TestARouteClosingBeforeAnotherOpensKeepsTheEngineThroughGrace(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Open("a")
	h.c.Closed("a")
	h.advance(Grace / 2)
	h.c.Open("b")
	h.advance(Grace * 2)
	h.want(t, "start1")
}

func TestLikelyWarmsOnceAndRepeatsDoNotRenewIt(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Likely(false)
	h.want(t)
	h.c.Likely(true)
	h.want(t, "start1")
	h.advance(LikelyTTL / 2)
	h.c.Likely(true) // scrolling past another item
	h.advance(LikelyTTL/2 + time.Second)
	h.want(t, "start1", "idle1", "close1")
}

func TestColdFitsIgnoresLikely(t *testing.T) {
	h := newHarness(ColdFits)
	h.c.Likely(true)
	h.want(t)
}

func TestCancelLikelyReleases(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Likely(true)
	h.c.CancelLikely()
	h.want(t, "start1", "idle1", "close1")
}

func TestHiddenReleasesAndTheForegroundStartsAgain(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Committed()
	h.c.SetVisible(false)
	h.want(t, "start1", "idle1", "close1")
	h.c.SetVisible(true)
	h.want(t, "start1", "idle1", "close1", "start2")
}

func TestBlockKeepsTheEngineOffUntilItEnds(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.MarkBlocked(t0.Add(time.Minute))
	h.c.Open("a")
	h.want(t)
	h.advance(time.Minute + time.Second)
	h.want(t, "start1")
}

func TestFailedStartRetriesAfterTheWait(t *testing.T) {
	h := newHarness(ColdMisses)
	h.failNext = errors.New("no sockets")
	h.c.Open("a")
	if len(h.errs) != 1 {
		t.Fatalf("errors = %v, want one", h.errs)
	}
	h.advance(StartRetry - time.Second)
	h.want(t)
	h.advance(2 * time.Second)
	h.want(t, "start1")
}

// After a wall-clock gap the engine rebinds; with no confirmation inside the
// bound it restarts in a new generation, and with one it stays.
func TestSuspendRebindsAndRestartsOnlyWithoutConfirmation(t *testing.T) {
	for _, confirms := range []bool{false, true} {
		t.Run(fmt.Sprintf("confirms=%v", confirms), func(t *testing.T) {
			h := newHarness(ColdMisses)
			h.c.Open("a")
			h.want(t, "start1")
			h.c.Tick(h.now)                // the Client ticks from its creation: the baseline
			h.now = h.now.Add(time.Minute) // the process slept
			h.c.Tick(h.now)
			h.want(t, "start1", "rebind1")
			h.sessions[0].confirmed = confirms
			h.advance(RebindBound + 2*time.Second)
			if confirms {
				h.want(t, "start1", "rebind1")
				return
			}
			h.want(t, "start1", "rebind1", "idle1", "close1", "start2")
		})
	}
}

// Tick reports a wall-clock gap longer than SuspendGap, with an engine running
// or not, and nothing for a gap of exactly SuspendGap: the Client begins a new
// path search on it.
func TestPathSearchTickReportsASuspendGap(t *testing.T) {
	for _, running := range []bool{false, true} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			h := newHarness(ColdMisses)
			if running {
				h.c.Open("a")
			}
			if h.c.Tick(h.now) {
				t.Fatal("the first tick reported a gap")
			}
			h.now = h.now.Add(SuspendGap)
			if h.c.Tick(h.now) {
				t.Fatalf("a gap of exactly %v reported a suspend", SuspendGap)
			}
			h.now = h.now.Add(SuspendGap + time.Millisecond)
			if !h.c.Tick(h.now) {
				t.Fatalf("a gap of %v reported no suspend", SuspendGap+time.Millisecond)
			}
		})
	}
}

func TestNoRebindWithoutAGap(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Open("a")
	h.advance(time.Minute)
	h.want(t, "start1")
}

func TestRestartStartsANewGenerationWhileDemandRemains(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Open("a")
	h.c.Restart()
	h.want(t, "start1", "idle1", "close1", "start2")
}

func TestCloseReleasesForGood(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.Open("a")
	h.c.Close()
	h.c.Open("b")
	h.want(t, "start1", "idle1", "close1")
}

func TestDisabledHostHasNoEngine(t *testing.T) {
	h := newHarness(ColdMisses)
	h.c.MarkEnabled(false)
	h.c.Open("a")
	h.want(t)
	h.c.MarkEnabled(true)
	h.c.Reconcile()
	h.want(t, "start1")
	h.c.MarkEnabled(false)
	h.c.Reconcile()
	h.want(t, "start1", "idle1", "close1")
}

// gatedSession is an engine whose Close waits for the test.
type gatedSession struct {
	gate   <-chan struct{}
	closed atomic.Bool
}

func (*gatedSession) CloseIdle()      {}
func (*gatedSession) Rebind()         {}
func (*gatedSession) Confirmed() bool { return true }
func (s *gatedSession) Close() error {
	<-s.gate
	s.closed.Store(true)
	return nil
}

// The engine's Close can take long, so the call that retires the last demand
// returns before it finishes, and the controller's own Close still waits for it.
func TestReleaseOffCaller(t *testing.T) {
	gate := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(finish)
	sess := &gatedSession{gate: gate}
	c := New(Config[*gatedSession]{Start: func(context.Context) (*gatedSession, error) { return sess, nil }})

	c.Open("a")
	for deadline := time.Now().Add(5 * time.Second); c.State() != "active"; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the engine never started")
		}
	}
	hidden := make(chan struct{})
	go func() {
		c.SetVisible(false)
		close(hidden)
	}()
	select {
	case <-hidden:
	case <-time.After(2 * time.Second):
		t.Fatal("SetVisible waited for the engine's Close")
	}
	if c.State() != "off" || sess.closed.Load() {
		t.Fatalf("state %q, engine closed %v; want off with the release still running", c.State(), sess.closed.Load())
	}

	done := make(chan struct{})
	go func() {
		c.Close()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("Close returned before the release finished")
	case <-time.After(50 * time.Millisecond):
	}
	finish()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the release finished")
	}
	if !sess.closed.Load() {
		t.Fatal("Close returned with the engine still open")
	}
}

// Every close that a caller waits for holds the next start back until it has
// finished, and then the successor starts with no further call.
func TestNoEngineStartsBeforeTheOldOneHasClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		// retire ends the first engine, or its start, while demand remains;
		// started lets that start return.
		retire func(c *Controller[*gatedSession], started func())
	}{
		{"restart", func(c *Controller[*gatedSession], started func()) {
			started()
			synctest.Wait()
			go c.Restart()
		}},
		{"stale release", func(c *Controller[*gatedSession], started func()) {
			started()
			synctest.Wait()
			go func() {
				c.MarkStale()
				c.Reconcile()
			}()
		}},
		{"discarded start", func(c *Controller[*gatedSession], started func()) {
			c.Restart() // replaces the generation whose start is under way
			started()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				proceed, closing, open := make(chan struct{}), make(chan struct{}), make(chan struct{})
				close(open)
				started := sync.OnceFunc(func() { close(proceed) })
				closed := sync.OnceFunc(func() { close(closing) })
				first := &gatedSession{gate: closing}
				var starts atomic.Int32
				c := New(Config[*gatedSession]{Start: func(context.Context) (*gatedSession, error) {
					if starts.Add(1) > 1 {
						return &gatedSession{gate: open}, nil
					}
					<-proceed
					return first, nil
				}})
				defer c.Close()
				defer closed()
				defer started()

				c.Open("a")
				synctest.Wait()
				tc.retire(c, started)
				synctest.Wait() // the first engine's Close now waits
				c.Reconcile()   // another caller arrives meanwhile
				synctest.Wait()
				if n := starts.Load(); n != 1 {
					t.Fatalf("%s: %d starts while the first engine was closing, want 1", tc.name, n)
				}
				closed()
				synctest.Wait()
				if n := starts.Load(); !first.closed.Load() || n != 2 || c.State() != "active" {
					t.Fatalf("%s: first engine closed %v, %d starts, state %q; want its successor active",
						tc.name, first.closed.Load(), n, c.State())
				}
			})
		})
	}
}

// A start that is under way when the host goes away and comes back was begun for
// the old host: its engine is closed and a new one starts.
func TestAStartThatStraddlesADisableIsDiscarded(t *testing.T) {
	proceed := make(chan struct{})
	open := make(chan struct{})
	close(open)
	var starts atomic.Int32
	sessions := make(chan *gatedSession, 4)
	c := New(Config[*gatedSession]{Start: func(context.Context) (*gatedSession, error) {
		if starts.Add(1) == 1 {
			<-proceed
		}
		s := &gatedSession{gate: open}
		sessions <- s
		return s, nil
	}})
	t.Cleanup(c.Close)
	until := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}

	c.Open("a")
	until("the first start", func() bool { return starts.Load() == 1 })
	c.MarkEnabled(false)
	c.MarkEnabled(true)
	c.Reconcile()
	close(proceed)

	first := <-sessions
	until("the old engine to close", first.closed.Load)
	until("a new engine", func() bool { return starts.Load() == 2 && c.State() == "active" })
}

// A failed start is forgotten with the demand it served, whichever way demand
// ends and comes back, also when no tick saw it gone.
func TestAFailedStartDoesNotOutliveItsDemand(t *testing.T) {
	held := func(h *harness) { h.c.MarkHeld(true); h.c.Reconcile() }
	committed := func(h *harness) { h.c.Committed() }
	lapse := func(h *harness) { h.now = h.now.Add(CommittedTTL + time.Second) } // no tick
	for _, tc := range []struct {
		name             string
		begin, end, back func(h *harness)
	}{
		{"visibility", held, func(h *harness) { h.c.MarkVisible(false) }, func(h *harness) { h.c.MarkVisible(true) }},
		{"eligibility", committed, func(h *harness) { h.c.MarkEligible(false) }, func(h *harness) { h.c.MarkEligible(true) }},
		{"passivity", held, func(h *harness) { h.c.MarkPassive(false) }, func(h *harness) { h.c.MarkPassive(true) }},
		{"hold", held, func(h *harness) { h.c.MarkHeld(false) }, func(h *harness) { h.c.MarkHeld(true) }},
		{"block", held, func(h *harness) { h.c.MarkBlocked(h.now.Add(time.Minute)) }, func(h *harness) { h.c.MarkBlocked(time.Time{}) }},
		{"a later committed intent", committed, lapse, committed},
		{"a later likely intent", committed, lapse, func(h *harness) { h.c.Likely(true) }},
		{"a later route", committed, lapse, func(h *harness) { h.c.Open("a") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(ColdMisses)
			h.failNext = errors.New("no sockets")
			tc.begin(h)
			if !h.c.StartFailed() {
				t.Fatal("no failed start to forget")
			}
			// A start that demand's return begins must not show the old failure.
			start, shown := h.c.cfg.Start, false
			h.c.cfg.Start = func(ctx context.Context) (*fakeSession, error) {
				shown = h.c.StartFailed()
				return start(ctx)
			}
			tc.end(h)
			if h.c.StartFailed() {
				t.Fatal("the failure shows without demand")
			}
			tc.back(h)
			if !h.c.Wants() {
				t.Fatal("demand did not come back")
			}
			if shown || h.c.StartFailed() {
				t.Fatal("demand that came back inherited the failure")
			}
		})
	}
}
