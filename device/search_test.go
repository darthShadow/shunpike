package device

// These tests run the real Client over the rig's fake engines in a
// testing/synctest bubble. The rig's clock and the bubble's clock move together
// (step), so the search clock and the wait budgets, which are real timeouts on
// the bubble's clock, agree. The tests share process-wide state (the gateway's
// listener hook, the platform), so none runs in parallel.

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/memnet"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine"
)

// newSearchRig is a Client in a bubble over an engine that finds no path and
// coordination that has not answered. The host is set.
func newSearchRig(t *testing.T) *rig {
	t.Helper()
	restore := gateway.SetListenerForTest(func() (net.Listener, error) { return memnet.Listen("127.0.0.1:8080"), nil })
	t.Cleanup(restore)
	r := newRig(t, func(o *clientOptions) { o.budget = bubbleBudget })
	r.startReady = false
	r.holdCoord = true
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	return r
}

// stepWith moves the rig's clock and the bubble's clock together by d, one tick
// of at most tick at a time, and calls after, when set, at the end of each tick.
func (r *rig) stepWith(d, tick time.Duration, after func()) {
	for d > 0 {
		s := min(d, tick)
		r.nowNs.Add(int64(s))
		time.Sleep(s)
		synctest.Wait()
		r.c.tick(r.now())
		synctest.Wait()
		if after != nil {
			after()
		}
		d -= s
	}
}

// step is stepWith in ticks of tickEvery, as the Client's own loop runs them.
func (r *rig) step(d time.Duration) { r.stepWith(d, tickEvery, nil) }

// wantReason fails the test unless the advice reason is want.
func (r *rig) wantReason(want string) {
	r.t.Helper()
	if got := r.c.Status().AdviceReason; got != want {
		r.t.Fatalf("%v in, the advice reason is %q, want %q", r.now().Sub(rigStart), got, want)
	}
}

// newMissedRig is a Client whose search has had PathSearchBound of credential and
// coordination without a direct path, so the memo holds. Keep-warm keeps the
// engine running through the memo's life.
func newMissedRig(t *testing.T) *rig {
	t.Helper()
	r := newSearchRig(t)
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	r.c.SetKeepWarm(true)
	r.session(1).answerCoordination()
	synctest.Wait()
	r.step(policy.PathSearchBound)
	r.wantReason(policy.ReasonPathNotFound)
	return r
}

// The search's evidence is a counting credential and working coordination
// together: a credential at 2 s and coordination at 5 s write the memo 8 s after
// 5 s, not 8 s after the engine started.
func TestPathNotFoundNeedsAFullBoundOfEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSearchRig(t)
		r.c.NoteIntent(IntentCommitted)
		r.step(2 * time.Second)
		r.wantReason(policy.ReasonNoCredential)
		r.credential()
		r.step(3 * time.Second)
		r.session(1).answerCoordination()
		synctest.Wait()
		r.step(policy.PathSearchBound - time.Second)
		r.wantReason(policy.ReasonPathUnconfirmed)
		r.step(time.Second)
		r.wantReason(policy.ReasonPathNotFound)
	})
}

// A coordination or signaling status outside 2xx breaks the evidence: the next
// full bound counts from the status.
func TestPathNotFoundRestartsAfterAFailedStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSearchRig(t)
		r.c.NoteIntent(IntentCommitted)
		r.credential()
		r.session(1).answerCoordination()
		synctest.Wait()
		r.step(6 * time.Second)
		r.c.mu.Lock()
		gen := r.c.coord.gen
		r.c.mu.Unlock()
		r.c.onCoordStatus(gen, "netmap", http.StatusServiceUnavailable, 0)
		r.step(policy.PathSearchBound - time.Second)
		r.wantReason(policy.ReasonPathUnconfirmed)
		r.step(time.Second)
		r.wantReason(policy.ReasonPathNotFound)
	})
}

// The memo ends at a confirmed direct path, a new route epoch and a changed host
// identity or availability; a host description that changes neither keeps it.
func TestPathNotFoundEndsOnItsConditions(t *testing.T) {
	away := func(t *testing.T, r *rig) {
		t.Helper()
		if err := r.c.SetHost(Host{}); err != nil {
			t.Fatal(err)
		}
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		act  func(*testing.T, *rig)
		want string
	}{
		{"a confirmed direct path", func(_ *testing.T, r *rig) {
			s := r.session(1)
			s.setClass(engine.PathDirect)
			r.c.settleNow()
			s.setClass(engine.PathNone)
		}, policy.ReasonPathUnconfirmed},
		{"a new route epoch", func(*testing.T, *rig) {
			SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
		}, policy.ReasonPathUnconfirmed},
		{"a new host identity", func(t *testing.T, r *rig) {
			h := testHost()
			h.NodeKey[0] = 2
			if err := r.c.SetHost(h); err != nil {
				t.Fatal(err)
			}
		}, policy.ReasonPathUnconfirmed},
		{"the host going away and back", away, policy.ReasonPathUnconfirmed},
		{"a host refresh that changes nothing", func(t *testing.T, r *rig) {
			if err := r.c.RefreshHost(testHost()); err != nil {
				t.Fatal(err)
			}
		}, policy.ReasonPathNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newMissedRig(t)
				c.act(t, r)
				r.wantReason(c.want)
			})
		})
	}
}

// The memo lasts PathMissExpiry, and keep-warm keeps the engine running through
// it; at the end the search runs again by itself.
func TestPathNotFoundExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newMissedRig(t)
		r.stepWith(policy.PathMissExpiry-time.Second, 4*time.Second, nil)
		r.wantReason(policy.ReasonPathNotFound)
		if got := r.c.Status().Engine; got != "active" {
			t.Fatalf("under path_not_found the engine is %q, want active: keep-warm holds it", got)
		}
		r.step(time.Second)
		r.wantReason(policy.ReasonPathUnconfirmed)
		r.step(policy.PathSearchBound)
		r.wantReason(policy.ReasonPathNotFound)
	})
}

type probeResult struct {
	st  *Staged
	err error
}

// startProbe stages a probe that waits for a path, as an app's speed test does.
func (r *rig) startProbe(id string) <-chan probeResult {
	rt := probeRoute(id)
	rt.Wait = true
	done := make(chan probeResult, 1)
	go func() {
		st, err := r.c.StageRoute(context.Background(), rt)
		done <- probeResult{st, err}
	}()
	return done
}

// wantStaged fails the test unless the probe has staged.
func (r *rig) wantStaged(done <-chan probeResult) {
	r.t.Helper()
	synctest.Wait() // a path that just became ready wakes the wait on its own goroutine
	select {
	case got := <-done:
		if got.err != nil {
			r.t.Fatalf("the probe was refused: %v", got.err)
		}
		got.st.Discard()
	default:
		r.t.Fatal("the probe was still waiting after the path was ready")
	}
}

// A probe is an explicit act: the memo does not shorten or refuse its wait, and
// a search's bound that passes while it waits does not end it.
func TestExplicitActsIgnoreTheMemo(t *testing.T) {
	t.Run("a probe while the memo holds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newMissedRig(t)
			done := r.startProbe("p")
			r.step(policy.PathWaitBudget - 2*time.Second)
			r.session(1).makeReady()
			synctest.Wait()
			r.wantStaged(done)
		})
	})
	t.Run("a probe that the bound passes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			r.c.NoteIntent(IntentCommitted)
			r.credential()
			r.session(1).answerCoordination()
			synctest.Wait()
			r.step(policy.PathSearchBound - 100*time.Millisecond)
			done := r.startProbe("p")
			r.step(policy.PathWaitBudget - 2*time.Second)
			r.wantReason(policy.ReasonPathNotFound)
			r.session(1).makeReady()
			synctest.Wait()
			r.wantStaged(done)
		})
	})
}

// awaiting is one AwaitPath call of a walk. No call outlives its context, Close
// or PathSearchBound after the call: its deadline counts from a search that
// began at or before the call, or from the call.
type awaiting struct {
	called    time.Time
	deadline  time.Time
	cancel    context.CancelFunc
	cancelled bool
	finished  bool
	done      chan error
}

// searchWalk drives one Client through random events and checks the search clock
// and the memo against an oracle after every event and every tick. The oracle
// keeps its own start of the evidence run from what a caller can see: a counting
// credential, working coordination, a Client that can search and an engine that
// runs. It restarts the run on a new engine generation, a new route epoch, a
// failed status and a suspend, and it holds the memo to the rules: written only
// after a full bound of evidence and always after one, ended only by a path, an
// epoch, a host identity or availability change, or its expiry. It also holds
// every AwaitPath call to its deadline, its context and Close.
type searchWalk struct {
	t     *testing.T
	r     *rig
	rng   *rand.Rand
	seed  uint64
	log   []string
	calls []*awaiting

	epoch  int64
	fg     bool
	host   Host // what the walk last set
	away   Host // the host to bring back
	node   byte // makes each new host identity differ
	strict bool
	local  bool

	run      time.Time // when the oracle's evidence run began; zero when none
	gen, ep  int64     // the engine generation and route epoch the oracle last saw
	missed   bool      // the memo held at the last look
	missedAt time.Time // when the oracle saw it written
}

func newSearchWalk(t *testing.T, seed uint64) *searchWalk {
	return &searchWalk{t: t, r: newSearchRig(t), rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), seed: seed, fg: true, host: testHost()}
}

func (w *searchWalk) failf(format string, args ...any) {
	w.t.Helper()
	w.t.Fatalf("seed %d, event %d, last events %v: %s", w.seed, len(w.log), w.log[max(0, len(w.log)-6):], fmt.Sprintf(format, args...))
}

// live returns the latest engine the rig started, when it still runs.
func (w *searchWalk) live() *fakeSession {
	n := w.r.sessionCount()
	if n == 0 {
		return nil
	}
	if s := w.r.session(n); !s.isClosed() {
		return s
	}
	return nil
}

// observe compares the Client with the oracle. restart says the event began the
// evidence run again whatever the Client's state; ended says it is one of the
// events that end the memo.
func (w *searchWalk) observe(restart, ended bool) {
	w.t.Helper()
	c, now := w.r.c, w.r.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	gen, epoch := c.warm.Generation(), c.state.Epoch()
	searching := c.searchableLocked(now) && c.warm.State() != "off"
	counting := searching && c.credOKLocked(now) && c.coord.ok
	missed := c.state.Missed(now)

	carried := w.run
	if restart || gen != w.gen || epoch != w.ep {
		carried = time.Time{}
	}
	if missed && !w.missed {
		if carried.IsZero() || now.Sub(carried) < policy.PathSearchBound {
			w.failf("the memo was written after %v of evidence, want at least %v", now.Sub(carried), policy.PathSearchBound)
		}
		w.missedAt = now
	}
	if w.missed && !missed && !ended && now.Before(w.missedAt.Add(policy.PathMissExpiry)) {
		w.failf("the memo ended %v after it was written, with nothing to end it", now.Sub(w.missedAt))
	}
	if missed && (ended || c.pathDirectLocked()) {
		w.failf("the memo holds after a path, an epoch or a host identity or availability change")
	}
	w.run = time.Time{}
	if counting {
		w.run = carried
		if w.run.IsZero() {
			w.run = now
		}
		if now.Sub(w.run) >= policy.PathSearchBound {
			w.failf("no memo after %v of evidence", now.Sub(w.run))
		}
	}
	if searching == c.search.since.IsZero() {
		w.failf("searching = %v with a search record started at %v", searching, c.search.since)
	}
	w.gen, w.ep, w.missed = gen, epoch, missed
	for _, a := range w.calls {
		if a.finished {
			continue
		}
		select {
		case err := <-a.done:
			a.finished = true
			if err != nil && (!a.cancelled || !errors.Is(err, context.Canceled)) {
				w.failf("AwaitPath returned %v", err)
			}
		default:
			if !now.Before(a.deadline) {
				w.failf("AwaitPath is still waiting %v after its call", now.Sub(a.called))
			}
			if a.cancelled {
				w.failf("AwaitPath is still waiting after its context ended")
			}
		}
	}
}

// finish closes the Client: every call still waiting returns, with ErrClosed.
func (w *searchWalk) finish() {
	w.t.Helper()
	_ = w.r.c.Close()
	synctest.Wait()
	for _, a := range w.calls {
		a.cancel()
		if a.finished {
			continue
		}
		select {
		case err := <-a.done:
			if err != nil && !errors.Is(err, ErrClosed) && (!a.cancelled || !errors.Is(err, context.Canceled)) {
				w.failf("AwaitPath returned %v after Close", err)
			}
		default:
			w.failf("AwaitPath is still waiting after Close")
		}
	}
}

// event applies one random event and observes the Client after it.
func (w *searchWalk) event() {
	w.t.Helper()
	r := w.r
	c := r.c
	restart, ended, stepped := false, false, false
	name := ""
	switch k := w.rng.IntN(29); {
	case k < 4:
		d := time.Duration(1+w.rng.IntN(12)) * tickEvery
		name = fmt.Sprintf("advance %v", d)
		r.stepWith(d, tickEvery, func() { w.observe(false, false) })
		stepped = true
	case k == 4:
		name = "intent"
		c.NoteIntent(IntentCommitted)
	case k == 5:
		name = "keep-warm"
		c.SetKeepWarm(w.rng.IntN(2) == 0)
	case k < 9:
		name = "credential"
		if acts := r.find(ActionCredential); len(acts) == 1 {
			id := acts[0].RequestID
			switch w.rng.IntN(10) {
			case 0:
				name = "refuse"
				_ = c.RefuseCredential(id, "device_limit")
			case 1:
				name = "defer"
				_ = c.DeferCredential(id)
			default:
				// Short lives expire between events, before the next demand.
				lives := []time.Duration{500 * time.Millisecond, time.Second, 3 * time.Second, 20 * time.Second, 90 * time.Second}
				life := lives[w.rng.IntN(len(lives))]
				name = fmt.Sprintf("credential for %v", life)
				_ = c.SetCredential(id, http.Header{"X-Token": {"t"}}, r.now().Add(life))
			}
		}
	case k == 9:
		name = "retry enrollment"
		c.RetryEnrollment()
	case k < 13:
		name = "coordination answers"
		if s := w.live(); s != nil {
			s.answerCoordination()
		}
	case k < 15:
		code := http.StatusServiceUnavailable
		if k == 14 {
			code = http.StatusUnauthorized
		}
		name = fmt.Sprintf("status %d", code)
		c.mu.Lock()
		gen := c.coord.gen
		c.mu.Unlock()
		c.onCoordStatus(gen, "netmap", code, 0)
		restart = true
	case k < 17:
		name = "path"
		if s := w.live(); s != nil {
			if w.rng.IntN(2) == 0 {
				name = "path up"
				s.setClass(engine.PathDirect)
			} else {
				name = "path down"
				s.setClass(engine.PathNone)
			}
			c.settleNow()
		}
		c.mu.Lock()
		ended = c.pathDirectLocked()
		c.mu.Unlock()
	case k == 17:
		name = "new route epoch"
		w.epoch++
		SetPlatform(Platform{Foreground: w.fg, RouteEpoch: w.epoch})
		ended = true
	case k == 18:
		name = "new host identity"
		w.node++
		h := testHost()
		h.NodeKey[0] = 2 + w.node
		if err := c.SetHost(h); err != nil {
			w.failf("SetHost: %v", err)
		}
		w.host, restart, ended = h, true, true
	case k == 19:
		name = "host refresh"
		if err := c.RefreshHost(w.host); err != nil {
			w.failf("RefreshHost: %v", err)
		}
	case k == 20:
		name = "host away or back"
		if w.host.Available {
			w.away, w.host = w.host, Host{}
		} else {
			w.host = w.away
		}
		if err := c.SetHost(w.host); err != nil {
			w.failf("SetHost: %v", err)
		}
		ended = true
	case k == 21:
		name = "foreground"
		w.fg = !w.fg
		SetPlatform(Platform{Foreground: w.fg, RouteEpoch: w.epoch})
	case k == 22:
		name = "udp_slow fact"
		c.mu.Lock()
		c.state.Note(c.state.Epoch(), policy.UDPSlow, r.now())
		c.settleLocked()
		c.mu.Unlock()
	case k == 23:
		name = "suspend"
		r.nowNs.Add(int64(7 * time.Second))
		time.Sleep(7 * time.Second)
		synctest.Wait()
		_ = c.Status() // a caller settles before the first tick of the resumed Client
		c.tick(r.now())
		synctest.Wait()
		restart = true
	case k == 24:
		d := time.Duration(1+w.rng.IntN(11)) * time.Minute
		name = fmt.Sprintf("advance %v", d)
		r.stepWith(d, 4*time.Second, func() { w.observe(false, false) })
		stepped = true
	case k == 25:
		name = "local route"
		w.local = !w.local
		c.SetLocalRoute(w.local)
	case k == 26:
		name = "await path"
		ctx, cancel := context.WithCancel(context.Background())
		a := &awaiting{called: r.now(), cancel: cancel, done: make(chan error, 1)}
		a.deadline = a.called.Add(policy.PathSearchBound)
		w.calls = append(w.calls, a)
		go func() { a.done <- c.AwaitPath(ctx) }()
	case k == 27:
		name = "cancel await"
		if len(w.calls) > 0 {
			a := w.calls[w.rng.IntN(len(w.calls))]
			a.cancel()
			a.cancelled = true
		}
	default:
		name = "strict"
		w.strict = !w.strict
		c.SetStrict(w.strict)
	}
	w.log = append(w.log, name)
	synctest.Wait()
	if !stepped {
		w.observe(restart, ended)
	}
}

// lateTicket is the walk's first events, the same in every seed: a search begins,
// its credential and coordination come 3 s late, and the Client is watched until
// 6 s after that. The memo needs PathSearchBound of evidence, so it must not
// appear yet; a search that counted time before its ticket would write it at 8 s.
func (w *searchWalk) lateTicket() {
	w.t.Helper()
	r, c := w.r, w.r.c
	w.log = append(w.log, "intent")
	c.NoteIntent(IntentCommitted)
	synctest.Wait()
	w.observe(false, false)
	w.log = append(w.log, "advance 3s")
	r.stepWith(3*time.Second, tickEvery, func() { w.observe(false, false) })
	acts := r.find(ActionCredential)
	if len(acts) != 1 {
		w.failf("credential requests = %+v, want one", r.c.Status().Actions)
	}
	w.log = append(w.log, "credential")
	if err := c.SetCredential(acts[0].RequestID, http.Header{"X-Token": {"t"}}, r.now().Add(time.Hour)); err != nil {
		w.failf("SetCredential: %v", err)
	}
	synctest.Wait()
	w.observe(false, false)
	w.log = append(w.log, "coordination answers")
	r.session(1).answerCoordination()
	synctest.Wait()
	w.observe(false, false)
	w.log = append(w.log, "advance 6s")
	r.stepWith(policy.PathSearchBound-2*time.Second, tickEvery, func() { w.observe(false, false) })
}

// Over random sequences of events the memo is written only after a full bound of
// evidence, always after one, and ends only on a path, an epoch, a host identity
// or availability change, or its expiry. Each seed is a fixed sequence.
func TestPathSearchProperty(t *testing.T) {
	for seed := uint64(1); seed <= 16; seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newSearchWalk(t, seed)
				w.lateTicket()
				for range 150 {
					w.event()
				}
				w.finish()
			})
		})
	}
}
