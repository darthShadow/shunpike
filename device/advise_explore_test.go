//go:build !race

// One fixed order of events per history gives the race detector next to nothing, at ten times the cost.

package device

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
	"github.com/darthShadow/shunpike/engine/speedtest"
)

// adviceStep is the advice explorer's step of the clock. It outlasts the
// direct_unavailable and udp_blocked facts, and is half of the udp_slow fact and
// of the path_not_found memo.
const adviceStep = 5 * time.Minute

// adviceWorld is a history of what the network showed, and the reference's view
// of it. The app's own inputs to advice are not events: the probes try every
// combination of them on every state reached.
type adviceWorld struct {
	exploreBase
	epoch         int64
	demand, other bool

	// The reference. A fact and the memo are the time they end.
	lost, blocked, slow, missed time.Time
	engineOn, pending           bool
	strict, local, refused      bool
	enrolled, background        bool
}

func newAdviceWorld() *adviceWorld {
	resetPlatform()
	w := &adviceWorld{}
	w.class = engine.PathNone
	w.exploreStart(true)
	return w
}

func (w *adviceWorld) env() string { return fmt.Sprint(w.demand, w.class) }

func (w *adviceWorld) ref() string {
	return fmt.Sprint(w.demand, w.left(w.lost), w.left(w.blocked), w.left(w.slow), w.left(w.missed),
		w.engineOn, w.pending, w.strict, w.local, w.refused, w.enrolled, w.background)
}

func (w *adviceWorld) live(t time.Time) bool { return w.now.Before(t) }

func (w *adviceWorld) eligible() bool { return !w.local && !w.refused }

func (w *adviceWorld) direct() bool { return w.engineOn && w.class == engine.PathDirect }

// observe is what every settle does with a confirmed path: it ends the memo.
func (w *adviceWorld) observe() {
	if w.direct() {
		w.missed = time.Time{}
	}
}

// reconcile starts or releases the reference's engine, for a committed intent or
// the demand the history holds. A start asks for a credential when none counts.
func (w *adviceWorld) reconcile(committed bool) {
	on := !w.background && !w.live(w.blocked) && w.eligible() && (committed || w.demand)
	if on && !w.engineOn && !w.enrolled {
		w.pending = true
	}
	w.engineOn = on
}

// check compares what the history wrote: the engine, the request, the facts and
// the memo.
func (w *adviceWorld) check() string {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	var facts []string
	for _, f := range []struct {
		fact  policy.Fact
		until time.Time
	}{{policy.DirectUnavailable, w.lost}, {policy.UDPBlocked, w.blocked}, {policy.UDPSlow, w.slow}} {
		if w.live(f.until) {
			facts = append(facts, string(f.fact))
		}
	}
	st := w.c.statusLocked()
	if running := st.Engine == "active"; running != w.engineOn || (w.c.pending != nil) != w.pending {
		return fmt.Sprintf("engine runs, request out = %v %v, want %v %v", running, w.c.pending != nil, w.engineOn, w.pending)
	}
	if !slices.Equal(st.Facts, facts) {
		return fmt.Sprintf("facts = %v, want %v", st.Facts, facts)
	}
	if got := w.c.state.Missed(w.now); got != w.live(w.missed) {
		return fmt.Sprintf("path_not_found memo = %v, want %v", got, w.live(w.missed))
	}
	return ""
}

// fail reports a route failure at site, as its hooks and the speed check do. No
// route is open, so the action it raises has nothing to ask for.
func (w *adviceWorld) fail(site policy.Site) {
	w.c.mu.Lock()
	w.c.failLocked(gateway.RouteRef{}, site, "")
	w.c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionFallback })
	w.c.settleLocked()
	w.c.mu.Unlock()
	w.observe()
}

func advicePath(class engine.PathClass) func(*adviceWorld) string {
	return func(w *adviceWorld) string {
		w.class = class
		w.settle()
		w.observe()
		return ""
	}
}

var adviceEvents = []exploreEvent[*adviceWorld]{
	{name: "demandFlips", do: func(w *adviceWorld) string {
		w.demand = !w.demand
		w.c.mu.Lock()
		w.c.warm.MarkHeld(w.demand)
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.c.warm.Reconcile()
		w.observe()
		w.reconcile(false)
		w.observe()
		return ""
	}},
	{name: "pathNone", do: advicePath(engine.PathNone)},
	{name: "pathRelayed", do: advicePath(engine.PathRelayed)},
	{name: "pathDirect", do: advicePath(engine.PathDirect)},
	{name: "slowVerdict", do: func(w *adviceWorld) string {
		w.slow = w.now.Add(policy.UDPSlowExpiry)
		w.fail(policy.SiteSlow)
		return ""
	}},
	{name: "misdirected", do: func(w *adviceWorld) string {
		w.lost = w.now.Add(policy.DirectUnavailableCooldown)
		w.fail(policy.SiteMisdirected)
		return ""
	}},
	{name: "udpBlocked", do: func(w *adviceWorld) string {
		// As the watch for blocked UDP writes it.
		w.c.mu.Lock()
		w.c.state.Note(w.c.state.Epoch(), policy.UDPBlocked, w.now)
		w.c.warm.MarkBlocked(w.now.Add(policy.UDPBlockedExpiry))
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.c.warm.Reconcile()
		w.blocked = w.now.Add(policy.UDPBlockedExpiry)
		w.observe()
		w.reconcile(false)
		return ""
	}},
	{name: "searchMissed", do: func(w *adviceWorld) string {
		w.c.mu.Lock()
		w.c.state.NoteMiss(w.now)
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.missed = w.now.Add(policy.PathMissExpiry)
		w.observe()
		return ""
	}},
	{name: "hostChanges", do: func(w *adviceWorld) string {
		w.other = !w.other
		if err := w.c.SetHost(exploreHost(w.other)); err != nil {
			return err.Error()
		}
		w.slow, w.missed = time.Time{}, time.Time{}
		w.observe()
		return ""
	}},
	{name: "newEpoch", do: func(w *adviceWorld) string {
		w.epoch++
		SetPlatform(Platform{Foreground: true, RouteEpoch: w.epoch})
		w.lost, w.blocked, w.slow, w.missed = time.Time{}, time.Time{}, time.Time{}, time.Time{}
		w.reconcile(false)
		w.observe()
		return ""
	}},
	{name: "advance", do: func(w *adviceWorld) string {
		w.now = w.now.Add(adviceStep)
		w.settle()
		w.c.warm.Reconcile()
		w.observe()
		w.reconcile(false)
		w.observe()
		return ""
	}},
}

// adviceInputs are what the app says, as against what the network shows.
type adviceInputs struct {
	strict, local, background, metered bool
	// credential is none, counts, lapsed or refused.
	credential string
}

// decide is the advice order: a Local route, the refusal, strict mode's wait,
// the credential, a UDP fact, the lost path, the confirmed path, the memo.
func (w *adviceWorld) decide() (a Advice, wait bool) {
	switch {
	case w.local:
		return Advice{Reason: "local_route"}, false
	case w.refused:
		return Advice{Reason: "refused"}, false
	case w.strict:
		return Advice{Direct: true}, true
	case !w.enrolled:
		return Advice{Reason: "no_credential"}, false
	case w.live(w.blocked):
		return Advice{RequireHTTP11: true, Reason: "udp_blocked"}, false
	case w.live(w.slow):
		return Advice{RequireHTTP11: true, Reason: "udp_slow"}, false
	case w.live(w.lost):
		return Advice{Reason: "direct_unavailable"}, false
	case w.direct():
		return Advice{Direct: true}, false
	case w.live(w.missed):
		return Advice{Reason: "path_not_found"}, false
	}
	return Advice{Reason: "path_unconfirmed"}, false
}

// strictStart is a strict client's answer once its wait has ended.
func (w *adviceWorld) strictStart() Advice {
	switch {
	case w.enrolled && w.direct():
		return Advice{Direct: true}
	case !w.enrolled:
		return Advice{Reason: "no_credential", Stop: true}
	case w.live(w.blocked):
		return Advice{Reason: "udp_blocked", Stop: true}
	case w.live(w.slow):
		return Advice{Reason: "udp_slow", Stop: true}
	case w.live(w.lost):
		return Advice{Reason: "direct_unavailable", Stop: true}
	}
	return Advice{Reason: "path_unconfirmed", Stop: true}
}

// searchable says whether a start could still find a path.
func (w *adviceWorld) searchable() bool {
	return w.eligible() && !w.strict && !w.background &&
		!w.live(w.blocked) && !w.live(w.slow) && !w.live(w.lost) && !w.live(w.missed) &&
		(!w.enrolled || !w.direct()) && (w.enrolled || w.pending)
}

// apply gives the Client and the reference the app's inputs.
func (w *adviceWorld) apply(in adviceInputs) string {
	cost := NetworkCostUnmetered
	if in.metered {
		cost = NetworkCostMetered
	}
	SetPlatform(Platform{Foreground: !in.background, NetworkCost: cost, RouteEpoch: w.epoch})
	w.observe()
	w.background = in.background
	w.reconcile(false)
	w.observe()
	w.c.SetLocalRoute(in.local)
	w.local = in.local
	w.c.SetStrict(in.strict)
	if in.strict {
		w.strict, w.enrolled, w.pending = true, false, true
	}
	w.observe()
	if in.credential == "none" {
		return ""
	}
	w.c.mu.Lock()
	w.c.requestCredentialLocked("missing")
	id := w.c.pending.id
	w.c.mu.Unlock()
	w.pending = false
	var err error
	switch in.credential {
	case "counts":
		err = w.c.SetCredential(id, exploreHeaders(), w.now.Add(time.Hour))
		w.enrolled = true
	case "lapsed":
		err = w.c.SetCredential(id, exploreHeaders(), w.now.Add(time.Second))
		w.now = w.now.Add(time.Second)
		w.settle()
	case "refused":
		err = w.c.RefuseCredential(id, "refused")
		w.refused = true
	}
	if err != nil {
		return fmt.Sprintf("answering a request = %v", err)
	}
	w.observe()
	return ""
}

// probe asks everything that reports or waits on advice, and compares. It runs
// in a synctest bubble.
func (w *adviceWorld) probe(in adviceInputs) string {
	if msg := w.apply(in); msg != "" {
		return msg
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	want, wait := w.decide()
	w.note("advice " + cmp.Or(want.Reason, "direct"))
	status := w.c.Status()
	advice, reason := "regular", want.Reason
	if want.Direct {
		advice, reason = "direct", ""
	}
	path := "regular"
	switch {
	case w.local:
		path = "local"
	case w.direct():
		path = "direct"
	}
	refusal := ""
	if w.refused {
		refusal = "refused"
	}
	if status.Advice != advice || status.AdviceReason != reason || status.Path != path || status.Enrolled != w.enrolled || status.Refusal != refusal || !status.Offered {
		return fmt.Sprintf("Status = %+v, want advice %s %q, path %s, enrolled %v, refusal %q, offered",
			status, advice, reason, path, w.enrolled, refusal)
	}
	w.c.mu.Lock()
	searchable := w.c.searchableLocked(w.now)
	w.c.mu.Unlock()
	if searchable != w.searchable() {
		return fmt.Sprintf("searchable = %v, want %v", searchable, w.searchable())
	}

	// An Advise that does not wait answers from the state as it is, and
	// registers nothing. A context that has ended lets one that wrongly waits
	// return, with the budget it asked for.
	if !wait {
		want.Stop = w.strict && !want.Direct && !w.local
		w.budget = 0
		if got := w.c.Advise(cancelled); got != want || w.budget != 0 {
			return fmt.Sprintf("Advise = %+v with budget %s, want %+v with none", got, w.budget, want)
		}
		if msg := w.check(); msg != "" {
			return msg
		}
	}

	// A context that has ended tells a wait that would block, which returns its
	// error, from one that returns at once.
	w.budget = 0
	err := w.c.AwaitPath(cancelled)
	var wantErr error
	var wantBudget time.Duration
	outcome := "AwaitPath returns at once"
	if !w.strict && !w.background {
		if w.eligible() && !w.enrolled {
			w.pending = true
		}
		w.reconcile(true)
		w.observe()
		wantBudget = policy.PathSearchBound
		if w.searchable() {
			wantErr, outcome = context.Canceled, "AwaitPath waits"
		}
	}
	w.note(outcome)
	if !errors.Is(err, wantErr) || w.budget != wantBudget {
		return fmt.Sprintf("AwaitPath = %v with budget %s, want %v with %s", err, w.budget, wantErr, wantBudget)
	}
	if wait {
		return w.strictWait()
	}

	got := w.c.Advise(cancelled)
	want, _ = w.decide()
	want.Stop = w.strict && !want.Direct && !w.local
	if got != want {
		return fmt.Sprintf("Advise = %+v, want %+v", got, want)
	}
	return w.check()
}

// strictWait calls a strict Advise that waits, under a context that does not
// end. It must give the wait policy.StrictStartBudget, and leave at once where
// waiting cannot help.
func (w *adviceWorld) strictWait() string {
	if !w.enrolled {
		w.pending = true
	}
	w.reconcile(true)
	w.observe()
	atOnce := ""
	switch {
	case w.background:
		atOnce = "suspended"
	case w.live(w.blocked):
		atOnce = "udp_blocked"
	case w.enrolled && w.direct():
		atOnce = "direct"
	}
	done := make(chan Advice, 1)
	w.budget = 0
	go func() { done <- w.c.Advise(context.Background()) }()
	synctest.Wait()
	var got Advice
	select {
	case got = <-done:
		if atOnce == "" {
			return fmt.Sprintf("a strict Advise = %+v without waiting, want it to wait", got)
		}
		w.note("strict wait left at once: " + atOnce)
	default:
		w.expire()
		got = <-done
		if atOnce != "" {
			return "a strict Advise waits although it cannot help: " + atOnce
		}
		w.note("strict wait held for its budget")
	}
	if w.budget != policy.StrictStartBudget {
		return fmt.Sprintf("a strict Advise waits with budget %s, want %s", w.budget, policy.StrictStartBudget)
	}
	want := w.strictStart()
	w.note("strict answer " + cmp.Or(want.Reason, "direct"))
	if got != want {
		return fmt.Sprintf("Advise = %+v, want %+v", got, want)
	}
	return w.check()
}

// TestAdviceExplore reaches every state of the facts, the memo, the path and the
// engine, then on each state tries every combination of strict mode, a Local
// route, visibility, network cost and the credential against the reference's
// decision table.
func TestAdviceExplore(t *testing.T) {
	t.Cleanup(resetPlatform)
	paths := exploreAll(t, exploreWalk[*adviceWorld]{
		start: newAdviceWorld, events: adviceEvents, workers: 1,
		unchanged: []string{
			"active", "auto", "backgroundActive", "closed", "coord.cancel", "coord.netmapFailed", "coord.ok",
			"coord.registerFailed", "coord.retryAfter", "coord.running", "coord.stopped", "coord.up", "cred.counts",
			"cred.expires", "cred.headers", "cred.renewAt", "cred.set", "cred.valid", "enroll.defers", "enroll.last", "host",
			"enroll.retry", "enroll.until", "keepWarm", "last", "local", "playback", "refused", "regular", "reopen", "routes",
			"search.evidence", "speedWatch", "stages", "state.epoch", "strict", "suspended", "watchMetered", "watches",
			"warm.busy", "warm.cancelStart", "warm.closed", "warm.committedUntil", "warm.disabled", "warm.eligible",
			"warm.graceUntil", "warm.hidden", "warm.lastTick", "warm.likelyUntil", "warm.rebindBy", "warm.retryAt",
			"warm.routes", "warm.stale", "warm.startFailed", "warm.starting", "warm.syncReleasing",
		},
	})
	var inputs []adviceInputs
	for _, credential := range []string{"none", "counts", "lapsed", "refused"} {
		for bits := range 16 {
			inputs = append(inputs, adviceInputs{bits&1 != 0, bits&2 != 0, bits&4 != 0, bits&8 != 0, credential})
		}
	}
	noted := map[string]bool{}
	for _, path := range paths {
		for _, in := range inputs {
			var msg string
			synctest.Test(t, func(*testing.T) {
				var w *adviceWorld
				w, msg = exploreReplay(newAdviceWorld, adviceEvents, path)
				defer w.end()
				if msg == "" {
					msg = w.probe(in)
				}
				for _, s := range w.saw {
					noted[s] = true
				}
			})
			if msg != "" {
				t.Fatalf("%s\n  inputs: %+v\n  after: %s", msg, in, exploreHistory(adviceEvents, path))
			}
		}
	}
	for _, want := range []string{
		"advice local_route", "advice refused", "advice direct", "advice no_credential", "advice udp_blocked",
		"advice udp_slow", "advice direct_unavailable", "advice path_not_found", "advice path_unconfirmed",
		"strict answer direct", "strict answer no_credential", "strict answer udp_blocked", "strict answer udp_slow",
		"strict answer direct_unavailable", "strict answer path_unconfirmed",
		"strict wait left at once: suspended", "strict wait left at once: udp_blocked", "strict wait left at once: direct",
		"strict wait held for its budget", "AwaitPath waits", "AwaitPath returns at once",
	} {
		if !noted[want] {
			t.Errorf("no probe noted %q", want)
		}
	}
	t.Logf("decision table: states=%d inputs=%d", len(paths), len(inputs))
}

// searchFar is the life of the search explorer's credential: no history reaches
// its end.
const searchFar = 100 * 365 * 24 * time.Hour

// searchWorld is a history of one search for a direct path, and the reference's
// view of it.
type searchWorld struct {
	exploreBase
	epoch                  int64
	demand, other, metered bool

	// The reference. slowTo and missedTo are when the udp_slow fact and the memo
	// end.
	engineOn, enrolled, pending     bool
	coordOK, failed, restarted      bool
	since, evidence, seen, missedTo time.Time
	slowTo                          time.Time

	// The call to AwaitPath under way, if one is, with the reference's deadline
	// for it.
	waiting, cancelled bool
	deadline           time.Time
	cancel             context.CancelFunc
	done               chan error
}

func newSearchWorld() *searchWorld {
	resetPlatform()
	w := &searchWorld{}
	w.class = engine.PathNone
	w.exploreStart(true)
	return w
}

func (w *searchWorld) env() string {
	var deadline string
	if w.waiting {
		deadline = w.left(w.deadline)
	}
	return fmt.Sprint(w.demand, w.class, w.metered, w.waiting, deadline)
}

func (w *searchWorld) ref() string {
	return fmt.Sprint(w.env(), w.engineOn, w.enrolled, w.pending, w.coordOK, w.failed, w.age(w.since, policy.PathSearchBound),
		w.age(w.evidence, policy.PathSearchBound), w.age(w.seen, warm.SuspendGap+time.Second), w.left(w.missedTo), w.left(w.slowTo))
}

// end ends the wait under way, which answers into a buffer, before the Client closes.
func (w *searchWorld) end() {
	if w.done != nil {
		w.cancel()
		synctest.Wait()
	}
	w.exploreBase.end()
}

func (w *searchWorld) direct() bool { return w.engineOn && w.class == engine.PathDirect }

// running says whether a coordination run exists.
func (w *searchWorld) running() bool { return w.engineOn && w.enrolled }

func (w *searchWorld) searchable() bool {
	return (w.enrolled || w.pending) && !w.now.Before(w.missedTo) && !w.now.Before(w.slowTo) && (!w.enrolled || !w.direct())
}

// observe is the search rule. A confirmed path ends the memo. A search runs
// while a path can still be found and the engine runs; a suspend gap, a new
// engine or a new network begins a new one. Its evidence runs while a credential
// counts and coordination works, and PathSearchBound of it writes the memo.
func (w *searchWorld) observe() {
	if w.direct() {
		w.missedTo = time.Time{}
	}
	restarted := w.restarted
	w.restarted = false
	if !w.searchable() || !w.engineOn {
		w.since, w.evidence, w.seen = time.Time{}, time.Time{}, time.Time{}
		return
	}
	if w.since.IsZero() || restarted || w.now.Sub(w.seen) > warm.SuspendGap {
		w.since, w.evidence = w.now, time.Time{}
	}
	w.seen = w.now
	switch {
	case !w.enrolled || !w.coordOK || w.failed:
		w.evidence = time.Time{}
	case w.evidence.IsZero():
		w.evidence = w.now
	}
	if !w.evidence.IsZero() && !w.now.Before(w.evidence.Add(policy.PathSearchBound)) {
		w.missedTo = w.now.Add(policy.PathMissExpiry)
		w.since, w.evidence, w.seen = time.Time{}, time.Time{}, time.Time{}
		w.note("memo written")
	}
}

// start is the reference's engine start: a new coordination run, and a request
// when no credential counts.
func (w *searchWorld) start() {
	w.engineOn, w.coordOK, w.failed = true, false, false
	w.pending = w.pending || !w.enrolled
}

func (w *searchWorld) check() string {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	c := w.c
	if !c.search.since.Equal(w.since) || !c.search.evidence.Equal(w.evidence) {
		return fmt.Sprintf("search since, evidence = %q %q, want %q %q",
			w.age(c.search.since, time.Hour), w.age(c.search.evidence, time.Hour), w.age(w.since, time.Hour), w.age(w.evidence, time.Hour))
	}
	if got, want := c.state.Missed(w.now), w.now.Before(w.missedTo); got != want {
		return fmt.Sprintf("path_not_found memo = %v, want %v", got, want)
	}
	if got := c.searchableLocked(w.now); got != w.searchable() || c.canSearch != got {
		return fmt.Sprintf("searchable, canSearch = %v %v, want %v", got, c.canSearch, w.searchable())
	}
	if c.coord.running != w.running() || c.coord.ok != w.coordOK || c.credOKLocked(w.now) != w.enrolled || (c.pending != nil) != w.pending {
		return fmt.Sprintf("coordination runs, works, credential counts, request out = %v %v %v %v, want %v %v %v %v",
			c.coord.running, c.coord.ok, c.credOKLocked(w.now), c.pending != nil, w.running(), w.coordOK, w.enrolled, w.pending)
	}
	return ""
}

// woken wraps an event: one that ends the search's chance must close a channel
// that a wait for a path holds.
func woken(do func(*searchWorld) string) func(*searchWorld) string {
	return func(w *searchWorld) string {
		w.c.mu.Lock()
		before, changed, wake := w.c.searchableLocked(w.now), w.c.changed, w.c.wake
		w.c.mu.Unlock()
		if msg := do(w); msg != "" {
			return msg
		}
		w.c.mu.Lock()
		after := w.c.searchableLocked(w.now)
		w.c.mu.Unlock()
		if !before || after {
			return ""
		}
		select {
		case <-changed:
		case <-wake:
		default:
			return "the search lost its chance and no waiter was woken"
		}
		return ""
	}
}

// searchTime moves the clock and settles.
func searchTime(d time.Duration) func(*searchWorld) string {
	return func(w *searchWorld) string {
		w.now = w.now.Add(d)
		w.settle()
		w.observe()
		return ""
	}
}

// coordResult reports a netmap request of the current run.
func (w *searchWorld) coordResult(err error) string {
	w.c.mu.Lock()
	gen := w.c.coord.gen
	w.c.mu.Unlock()
	w.c.onCoordResult(gen, coordclient.Result{Op: "netmap", Err: err})
	w.failed = err != nil
	w.observe()
	return ""
}

func searching(w *searchWorld) bool { return !w.since.IsZero() }

var searchDemandFlips = exploreEvent[*searchWorld]{name: "demandFlips", do: woken(func(w *searchWorld) string {
	w.demand = !w.demand
	w.c.mu.Lock()
	w.c.warm.MarkHeld(w.demand)
	w.c.settleLocked()
	w.c.mu.Unlock()
	w.c.warm.Reconcile()
	w.observe()
	switch {
	case !w.demand:
		w.engineOn, w.coordOK, w.failed = false, false, false
	case !w.engineOn:
		w.start()
	}
	w.observe()
	return ""
})}

// networkEvents are what can happen to a search besides the app's demand.
var networkEvents = []exploreEvent[*searchWorld]{
	{name: "pathFlips", do: woken(func(w *searchWorld) string {
		if w.class == engine.PathDirect {
			w.class = engine.PathNone
		} else {
			w.class = engine.PathDirect
		}
		w.settle()
		w.observe()
		return ""
	})},
	{name: "answer", can: func(w *searchWorld) bool { return w.pending }, do: woken(func(w *searchWorld) string {
		w.c.mu.Lock()
		id := w.c.pending.id
		w.c.mu.Unlock()
		if err := w.c.SetCredential(id, exploreHeaders(), w.now.Add(searchFar)); err != nil {
			return err.Error()
		}
		w.enrolled, w.pending, w.coordOK, w.failed = true, false, false, false
		w.observe()
		return ""
	})},
	{name: "unauthorized", can: (*searchWorld).running, do: woken(func(w *searchWorld) string {
		w.c.mu.Lock()
		gen := w.c.coord.gen
		w.c.mu.Unlock()
		w.c.onCoordStatus(gen, "signal", http.StatusUnauthorized, 0)
		w.enrolled, w.pending, w.coordOK, w.failed = false, true, false, false
		w.evidence = time.Time{}
		w.observe()
		return ""
	})},
	{name: "coordinationWorks", can: func(w *searchWorld) bool { return w.running() && !w.coordOK }, do: woken(func(w *searchWorld) string {
		// What a run's first success records.
		w.c.mu.Lock()
		w.c.coord.ok = true
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.coordOK = true
		w.observe()
		return ""
	})},
	{name: "netmapFails", can: (*searchWorld).running, do: woken(func(w *searchWorld) string { return w.coordResult(errors.New("no answer")) })},
	{name: "netmapWorks", can: (*searchWorld).running, do: woken(func(w *searchWorld) string { return w.coordResult(nil) })},
	{name: "wait", can: searching, do: woken(searchTime(policy.PathSearchBound / 2))},
	{name: "sleep", can: searching, do: woken(searchTime(warm.SuspendGap + time.Second))},
	{name: "memoEnds", can: func(w *searchWorld) bool { return w.now.Before(w.missedTo) }, do: woken(searchTime(policy.PathMissExpiry))},
	{name: "newEpoch", do: woken(func(w *searchWorld) string {
		w.epoch++
		w.setPlatform()
		w.missedTo, w.slowTo, w.restarted = time.Time{}, time.Time{}, true
		w.observe()
		return ""
	})},
	{name: "hostChanges", do: woken(func(w *searchWorld) string {
		w.other = !w.other
		if err := w.c.SetHost(exploreHost(w.other)); err != nil {
			return err.Error()
		}
		w.missedTo, w.slowTo, w.since = time.Time{}, time.Time{}, time.Time{}
		if w.engineOn {
			w.start()
		}
		w.observe()
		return ""
	})},
	// The network's cost changes, and with it nothing a search depends on.
	{name: "costFlips", do: woken(func(w *searchWorld) string {
		w.metered = !w.metered
		w.setPlatform()
		w.observe()
		return ""
	})},
	// The speed check's verdict tells a route to leave: what onSpeedResult then
	// does.
	{name: "slowLeave", do: woken(func(w *searchWorld) string {
		w.c.mu.Lock()
		w.c.failLocked(gateway.RouteRef{}, policy.SiteSlow, "")
		w.c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionFallback })
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.slowTo = w.now.Add(policy.UDPSlowExpiry)
		w.observe()
		return ""
	})},
	// A verdict of a watcher that has ended changes nothing, whatever it says.
	{name: "endedVerdict", inert: true, do: woken(func(w *searchWorld) string {
		w.c.onSpeedResult(&routeWatch{}, speedtest.WatchResult{Leave: true})
		return ""
	})},
}

var searchEvents = append([]exploreEvent[*searchWorld]{searchDemandFlips}, networkEvents...)

func (w *searchWorld) setPlatform() {
	p := Platform{Foreground: true, RouteEpoch: w.epoch}
	if w.metered {
		p.NetworkCost = NetworkCostMetered
	}
	SetPlatform(p)
}

// waiter holds the call to AwaitPath under way to the reference: it has returned
// exactly when the search can no longer find a path, the deadline has come or
// its context has ended, and it returns an error only for the last.
func (w *searchWorld) waiter() string {
	if !w.waiting {
		return ""
	}
	synctest.Wait()
	if !w.now.Before(w.deadline) {
		w.expire()
		synctest.Wait()
	}
	var ends string
	var want error
	switch {
	case w.cancelled:
		ends, want = "cancel", context.Canceled
	case w.now.Before(w.missedTo):
		ends = "path_not_found"
	case w.now.Before(w.slowTo):
		ends = "udp_slow"
	case !w.searchable():
		ends = "direct path"
	case !w.now.Before(w.deadline):
		ends = "deadline"
	}
	select {
	case err := <-w.done:
		w.done = nil
		if ends == "" {
			return fmt.Sprintf("AwaitPath = %v with the search still able to find a path and %s to its deadline", err, w.left(w.deadline))
		}
		if !errors.Is(err, want) {
			return fmt.Sprintf("AwaitPath = %v at %s, want %v", err, ends, want)
		}
		w.waiting, w.cancelled = false, false
		w.note("wait ended: " + ends)
	default:
		if ends != "" {
			return "AwaitPath still waits after its " + ends
		}
	}
	return ""
}

var waitStarts = exploreEvent[*searchWorld]{name: "waitStarts", can: func(w *searchWorld) bool { return !w.waiting }, do: func(w *searchWorld) string {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	w.cancel, w.done, w.waiting = cancel, done, true
	go func() { done <- w.c.AwaitPath(ctx) }()
	synctest.Wait()
	// The call is a committed intent, so it asks for a credential when none
	// counts, and it fixes its deadline once.
	w.pending = w.pending || !w.enrolled
	w.observe()
	w.deadline = w.now.Add(policy.PathSearchBound)
	if !w.since.IsZero() {
		w.deadline = w.since.Add(policy.PathSearchBound)
	}
	if want := w.deadline.Sub(w.now); w.budget != want {
		return fmt.Sprintf("AwaitPath waits with budget %s, want %s", w.budget, want)
	}
	msg := w.waiter()
	if msg == "" && !w.waiting {
		w.note("wait returned at once")
	}
	return msg
}}

var waitCancels = exploreEvent[*searchWorld]{name: "waitCancels", can: func(w *searchWorld) bool { return w.waiting }, do: func(w *searchWorld) string {
	w.cancel()
	w.cancelled = true
	return w.waiter()
}}

// waitEvents are the events of the walk with a wait under way.
func waitEvents() []exploreEvent[*searchWorld] {
	events := []exploreEvent[*searchWorld]{waitStarts, waitCancels}
	for _, e := range networkEvents {
		do := e.do
		e.do = func(w *searchWorld) string {
			if msg := do(w); msg != "" {
				return msg
			}
			return w.waiter()
		}
		events = append(events, e)
	}
	return events
}

// newWaitWorld is a search world whose demand holds the engine from the start
// and throughout: a wait's own committed intent, which outlasts the wait, then
// changes nothing.
func newWaitWorld() *searchWorld {
	w := newSearchWorld()
	w.held = true
	if msg := searchDemandFlips.do(w); msg != "" {
		panic(msg)
	}
	return w
}

// TestPathSearchExplore reaches every state of the search for a direct path, and
// on each one checks what AwaitPath would do: whether it waits, and to which
// deadline.
func TestPathSearchExplore(t *testing.T) {
	t.Cleanup(resetPlatform)
	paths := exploreAll(t, exploreWalk[*searchWorld]{
		start: newSearchWorld, events: searchEvents, workers: 1,
		unchanged: []string{
			"active", "auto", "backgroundActive", "closed", "coord.registerFailed", "coord.retryAfter", "coord.stopped",
			"coord.up", "enroll.defers", "enroll.last", "enroll.retry", "enroll.until", "host", "keepWarm", "last", "local",
			"playback", "refused", "regular", "reopen", "routes", "speedWatch", "stages", "state.epoch", "strict", "suspended",
			"watchMetered", "watches",
			"warm.blockedUntil", "warm.busy", "warm.cancelStart", "warm.closed", "warm.committedUntil", "warm.disabled",
			"warm.eligible", "warm.graceUntil", "warm.hidden", "warm.lastTick", "warm.likelyUntil", "warm.passive",
			"warm.rebindBy", "warm.retryAt", "warm.routes", "warm.stale", "warm.startFailed", "warm.starting",
			"warm.syncReleasing",
		},
		outcomes: []string{"memo written"},
	})
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	outcomes := map[error]int{}
	for _, path := range paths {
		w, msg := exploreReplay(newSearchWorld, searchEvents, path)
		if msg == "" {
			w.budget = -1
			err := w.c.AwaitPath(cancelled)
			if !w.engineOn {
				w.start()
			}
			w.pending = w.pending || !w.enrolled
			w.observe()
			var want error
			if w.searchable() {
				want = context.Canceled
			}
			outcomes[want]++
			budget := policy.PathSearchBound
			if !w.since.IsZero() {
				budget = w.since.Add(policy.PathSearchBound).Sub(w.now)
			}
			if !errors.Is(err, want) || max(w.budget, 0) != max(budget, 0) {
				msg = fmt.Sprintf("AwaitPath = %v with budget %s, want %v with %s", err, w.budget, want, budget)
			} else {
				msg = w.check()
			}
		}
		w.end()
		if msg != "" {
			t.Fatalf("%s\n  after: %s", msg, exploreHistory(searchEvents, path))
		}
	}
	if outcomes[nil] == 0 || outcomes[context.Canceled] == 0 {
		t.Fatalf("states where AwaitPath returns at once, waits = %d %d, want some of each", outcomes[nil], outcomes[context.Canceled])
	}
}

// TestAwaitPathExplore reaches every state of a search with a call to AwaitPath
// under way: the path, coordination, the network's cost, the speed check's
// verdict, the clock, and the caller's cancellation, each against a wait that is
// really blocked.
func TestAwaitPathExplore(t *testing.T) {
	t.Cleanup(resetPlatform)
	exploreAll(t, exploreWalk[*searchWorld]{
		start: newWaitWorld, events: waitEvents(), workers: 1, bubble: true,
		unchanged: []string{
			"active", "auto", "backgroundActive", "closed", "coord.registerFailed", "coord.retryAfter", "coord.sess",
			"coord.stopped", "coord.up", "enroll.defers", "enroll.last", "enroll.retry", "enroll.until", "host", "keepWarm",
			"last", "local", "playback", "refused", "regular", "reopen", "routes", "speedWatch", "stages", "state.epoch",
			"strict", "suspended", "watchMetered", "watches",
			"warm.blockedUntil", "warm.busy", "warm.cancelStart", "warm.closed", "warm.committedUntil", "warm.disabled",
			"warm.eligible", "warm.graceUntil", "warm.has", "warm.held", "warm.hidden", "warm.lastTick", "warm.likelyUntil",
			"warm.passive", "warm.rebindBy", "warm.retryAt", "warm.routes", "warm.stale", "warm.startFailed",
			"warm.starting", "warm.syncReleasing",
		},
		outcomes: []string{
			"memo written", "wait returned at once", "wait ended: cancel", "wait ended: deadline",
			"wait ended: direct path", "wait ended: udp_slow", "wait ended: path_not_found",
		},
	})
}
