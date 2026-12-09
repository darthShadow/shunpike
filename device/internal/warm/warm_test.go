package warm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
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
	h.c.Committed()
	h.advance(CommittedTTL - time.Second)
	h.want(t, "start1")
	h.advance(2 * time.Second)
	h.want(t, "start1", "idle1", "close1")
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
	h.c.Block(t0.Add(time.Minute))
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
	h.c.Enable(false)
	h.c.Open("a")
	h.want(t)
	h.c.Enable(true)
	h.want(t, "start1")
	h.c.Enable(false)
	h.want(t, "start1", "idle1", "close1")
}
