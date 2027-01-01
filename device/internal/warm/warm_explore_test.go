//go:build !race

// Each walk runs on one goroutine, and the race detector would slow them far past what a test may take, so this file
// stays out of race builds.

package warm

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The explorer drives a real inline Controller through every event from every state it reaches and checks each step
// against a reference automaton. A state is reached again by replaying its events on a new Controller, so nothing of the
// struct is copied. Histories that give one key count as one state, and each of them is then extended by every step of
// that state: it must return, cause and reach what the first one did.
//
// The reference keeps the demand as the time each source has left, and the engine as (has, stale, retryAt). Each Close
// call records the syncReleasing it saw, and every step must end with that count at zero.
//
// The clock moves only by the sleeps among a walk's events. Whether a step's start fails, and whether its engine reports
// a confirmed path, are choices of the step: each is taken both ways where it is asked.
//
// exploreWalks gives each walk its column, its sleeps and its end. Two walks run until no new state appears, one for
// each column, with one length of sleep. Two take every sleep, for every history of up to a number of steps: 7 where a
// cold engine fits, 8 where it misses.
//
// Not explored: an event that arrives while a start or a release runs (every step ends before the next), a call made
// from inside Start, Close or Changed, more than two route IDs, and sleeps of other lengths than the events'. Nor, in
// histories longer than those of the walks that take every sleep:
//   - where a cold engine misses, a sleep of 5s, so no two deadlines there end 5s apart;
//   - in both columns, a sleep of 2s, the wait before a failed start is tried again, or of 6s, just over the gap that
//     counts as a suspend.

type exploreController = Controller[*exploreSession]

const (
	exploreStartFails uint8 = 1 << iota // the step's start fails
	exploreConfirmed                    // the step's engine reports a confirmed path
	exploreChoices    uint8 = 4         // the combinations of the two
)

const (
	// exploreAged is the oldest age of a tick that the state tells apart: every older one is a suspend too.
	exploreAged = SuspendGap + time.Second

	// exploreMaxStates fails a walk that grows past what a run can hold.
	exploreMaxStates = 1_000_000

	// exploreReplaced names the outcome in which a rebound engine hears nothing back and gives way to a new one.
	exploreReplaced = "an unconfirmed engine is replaced"
)

var (
	exploreRoutes = [2]string{"a", "b"}
	errExplore    = errors.New("explore: start failed")
)

type exploreSession struct {
	env    *exploreEnv
	serial int  // tells one engine from another
	old    bool // started before the host or the key changed
}

func (s *exploreSession) CloseIdle()      { s.env.log("idle") }
func (s *exploreSession) Rebind()         { s.env.log("rebind") }
func (s *exploreSession) Confirmed() bool { return s.env.pick(exploreConfirmed) }

func (s *exploreSession) Close() error {
	s.env.live--
	s.env.log("close rel=" + strconv.Itoa(s.env.k.syncReleasing))
	return nil
}

// exploreEnv is what the fakes and the reference see of the step under way. One part has one.
type exploreEnv struct {
	k            *exploreController
	column       Column
	now          time.Time
	choice, used uint8
	live         int // engines started and not closed
	serial       int
	out, want    []byte // the calls of the code and of the reference
	broke        string // a promise a fake saw broken
}

func (e *exploreEnv) log(call string)    { e.out = append(append(e.out, call...), ';') }
func (e *exploreEnv) expect(call string) { e.want = append(append(e.want, call...), ';') }

func (e *exploreEnv) pick(bit uint8) bool {
	e.used |= bit
	return e.choice&bit != 0
}

func (e *exploreEnv) config() Config[*exploreSession] {
	return Config[*exploreSession]{
		Column:  e.column,
		Inline:  true,
		Now:     func() time.Time { return e.now },
		Changed: func() { e.log("changed") },
		OnError: func(error) { e.log("onerror") },
		Start: func(context.Context) (*exploreSession, error) {
			if e.live != 0 || e.k.syncReleasing != 0 {
				e.broke = fmt.Sprintf("a start with %d engines open and syncReleasing=%d", e.live, e.k.syncReleasing)
			}
			if e.pick(exploreStartFails) {
				e.log("start-fails")
				return nil, errExplore
			}
			e.log("start")
			e.live++
			e.serial++
			return &exploreSession{env: e, serial: e.serial}, nil
		},
	}
}

// exploreRef is the reference. Each duration is what is left of one deadline.
type exploreRef struct {
	committed, likely, grace, blocked, retry time.Duration
	rebind, ticked                           time.Duration // below zero: unset, never
	routes                                   [2]bool
	hidden, disabled, eligible, passive      bool
	held, closed                             bool
	has, stale, failed                       bool
}

func (r *exploreRef) want() bool {
	if r.closed || r.hidden || r.disabled || r.blocked > 0 {
		return false
	}
	return r.eligible && r.committed > 0 || r.routes != [2]bool{} || r.passive && (r.held || r.likely > 0) || r.grace > 0
}

// forget drops a failed start whose demand has ended.
func (r *exploreRef) forget() bool {
	if !r.failed || r.want() {
		return false
	}
	r.failed = false
	return true
}

func (r *exploreRef) release(e *exploreEnv, closing string) {
	e.expect("idle")
	e.expect(closing)
	e.expect("changed")
	r.has, r.stale, r.rebind = false, false, -1
}

// settle starts or releases the engine to match the demand.
func (r *exploreRef) settle(e *exploreEnv) {
	if r.forget() && !r.closed {
		e.expect("changed")
	}
	switch {
	case r.has && (!r.want() || r.stale):
		r.release(e, "close rel=1")
		r.settle(e)
	case r.want() && !r.has && r.retry == 0:
		if e.pick(exploreStartFails) {
			e.expect("start-fails")
			e.expect("onerror")
			r.retry, r.failed = StartRetry, true
		} else {
			e.expect("start")
			r.has, r.failed = true, false
		}
		e.expect("changed")
	}
}

func (r *exploreRef) restart(e *exploreEnv) {
	r.retry = 0
	if r.has {
		r.release(e, "close rel=1")
	}
	r.settle(e)
}

func (r *exploreRef) tick(e *exploreEnv) {
	gap := r.ticked > SuspendGap
	r.ticked = 0
	restart := false
	switch {
	case gap && r.has:
		e.expect("rebind")
		r.rebind = RebindBound
	case r.has && r.rebind >= 0:
		if e.pick(exploreConfirmed) {
			r.rebind = -1
		} else if r.rebind == 0 {
			r.rebind, restart = -1, true
		}
	}
	if restart {
		r.restart(e)
	} else {
		r.settle(e)
	}
	e.expect("gap=" + strconv.FormatBool(gap))
}

func (r *exploreRef) sleep(d time.Duration) {
	for _, left := range []*time.Duration{&r.committed, &r.likely, &r.grace, &r.blocked, &r.retry} {
		*left = max(*left-d, 0)
	}
	if r.rebind >= 0 {
		r.rebind = max(r.rebind-d, 0)
	}
	if r.ticked >= 0 {
		r.ticked += d
	}
}

// canonical drops what no later step can tell apart, as exploration.key does for the Controller.
func (r exploreRef) canonical() exploreRef {
	r.ticked = min(r.ticked, exploreAged)
	if r.closed {
		return exploreRef{closed: true, ticked: r.ticked, rebind: -1}
	}
	if r.routes != [2]bool{} {
		r.grace = 0
	}
	return r
}

type exploreEvent struct {
	name  string
	sleep time.Duration // zero: a call
	// looks marks a call after which the Controller has matched its engine to the demand.
	looks bool
	code  func(e *exploreEnv, k *exploreController)
	ref   func(e *exploreEnv, r *exploreRef)
}

func exploreSleep(d time.Duration) exploreEvent {
	return exploreEvent{
		name:  "sleep " + d.String(),
		sleep: d,
		code:  func(e *exploreEnv, _ *exploreController) { e.now = e.now.Add(d) },
		ref:   func(_ *exploreEnv, r *exploreRef) { r.sleep(d) },
	}
}

// exploreCalls is the event of a call that matches the engine to the demand.
func exploreCalls(name string, code func(k *exploreController), ref func(e *exploreEnv, r *exploreRef)) exploreEvent {
	return exploreEvent{name: name, looks: true, code: func(_ *exploreEnv, k *exploreController) { code(k) }, ref: ref}
}

// exploreMarks is the event of a call that only records a fact.
func exploreMarks(name string, code func(e *exploreEnv, k *exploreController), ref func(r *exploreRef)) exploreEvent {
	return exploreEvent{name: name, code: code, ref: func(_ *exploreEnv, r *exploreRef) { ref(r) }}
}

// exploreOld marks the engine there is as one from before the host or the key changed.
func exploreOld(k *exploreController) {
	if k.sess != nil {
		k.sess.old = true
	}
}

func exploreClosed(route int) exploreEvent {
	return exploreCalls("closed "+exploreRoutes[route],
		func(k *exploreController) { k.Closed(exploreRoutes[route]) },
		func(e *exploreEnv, r *exploreRef) {
			if r.routes[route] {
				r.routes[route] = false
				if r.routes == [2]bool{} {
					r.grace = Grace
				}
			}
			r.settle(e)
		})
}

func exploreLikely(name string, allow bool) exploreEvent {
	return exploreCalls(name,
		func(k *exploreController) { k.Likely(allow) },
		func(e *exploreEnv, r *exploreRef) {
			r.forget()
			if allow && e.column == ColdMisses && r.likely == 0 {
				r.likely = LikelyTTL
			}
			r.settle(e)
		})
}

func exploreVisible(name string, visible bool) exploreEvent {
	return exploreCalls(name,
		func(k *exploreController) { k.SetVisible(visible) },
		func(e *exploreEnv, r *exploreRef) {
			r.forget()
			r.hidden = !visible
			r.settle(e)
		})
}

// exploreFact is a Mark method that forgets an ended failure and records one fact.
func exploreFact(name string, code func(e *exploreEnv, k *exploreController), ref func(r *exploreRef)) exploreEvent {
	return exploreMarks(name, code, func(r *exploreRef) {
		r.forget()
		ref(r)
	})
}

func exploreEvents() []exploreEvent {
	return []exploreEvent{
		exploreCalls("committed", (*exploreController).Committed, func(e *exploreEnv, r *exploreRef) {
			r.forget()
			r.committed = CommittedTTL
			r.settle(e)
		}),
		exploreCalls("regular", (*exploreController).Regular, func(e *exploreEnv, r *exploreRef) {
			r.committed = 0
			r.settle(e)
		}),
		exploreLikely("likely", true),
		exploreLikely("likely refused", false),
		exploreCalls("cancel likely", (*exploreController).CancelLikely, func(e *exploreEnv, r *exploreRef) {
			r.likely = 0
			r.settle(e)
		}),
		exploreCalls("open a", func(k *exploreController) { k.Open(exploreRoutes[0]) }, func(e *exploreEnv, r *exploreRef) {
			r.forget()
			r.routes[0], r.committed = true, 0
			r.settle(e)
		}),
		{
			name: "hold running b",
			code: func(e *exploreEnv, k *exploreController) {
				_, ok := k.HoldRunning(exploreRoutes[1])
				e.log("held=" + strconv.FormatBool(ok))
			},
			ref: func(e *exploreEnv, r *exploreRef) {
				ok := r.has && !r.stale
				if ok {
					r.routes[1] = true
				}
				e.expect("held=" + strconv.FormatBool(ok))
			},
		},
		exploreClosed(0),
		exploreClosed(1),
		// A walk stops at its first difference and takes a state's events in this order. "show" stands before "hide" so
		// that demand which inherits a failed start fails on StartFailed, not on which later call reports to Changed.
		exploreVisible("show", true),
		exploreVisible("hide", false),
		exploreFact("mark hidden",
			func(_ *exploreEnv, k *exploreController) { k.MarkVisible(false) },
			func(r *exploreRef) { r.hidden = true }),
		exploreFact("mark visible",
			func(_ *exploreEnv, k *exploreController) { k.MarkVisible(true) },
			func(r *exploreRef) { r.hidden = false }),
		exploreFact("ineligible",
			func(_ *exploreEnv, k *exploreController) { k.MarkEligible(false) },
			func(r *exploreRef) { r.eligible = false }),
		exploreFact("eligible",
			func(_ *exploreEnv, k *exploreController) { k.MarkEligible(true) },
			func(r *exploreRef) { r.eligible = true }),
		exploreFact("not passive",
			func(_ *exploreEnv, k *exploreController) { k.MarkPassive(false) },
			func(r *exploreRef) { r.passive = false }),
		exploreFact("passive",
			func(_ *exploreEnv, k *exploreController) { k.MarkPassive(true) },
			func(r *exploreRef) { r.passive = true }),
		exploreFact("held",
			func(_ *exploreEnv, k *exploreController) { k.MarkHeld(true) },
			func(r *exploreRef) { r.held = true }),
		exploreFact("not held",
			func(_ *exploreEnv, k *exploreController) { k.MarkHeld(false) },
			func(r *exploreRef) { r.held = false }),
		exploreFact("block",
			func(e *exploreEnv, k *exploreController) { k.MarkBlocked(e.now.Add(Grace)) },
			func(r *exploreRef) { r.blocked = Grace }),
		exploreFact("unblock",
			func(_ *exploreEnv, k *exploreController) { k.MarkBlocked(time.Time{}) },
			func(r *exploreRef) { r.blocked = 0 }),
		exploreMarks("disable",
			func(_ *exploreEnv, k *exploreController) {
				k.MarkEnabled(false)
				exploreOld(k)
			},
			func(r *exploreRef) { r.disabled, r.stale, r.failed = true, r.has, false }),
		exploreMarks("enable",
			func(_ *exploreEnv, k *exploreController) { k.MarkEnabled(true) },
			func(r *exploreRef) { r.disabled = false }),
		exploreMarks("stale",
			func(_ *exploreEnv, k *exploreController) {
				k.MarkStale()
				exploreOld(k)
			},
			func(r *exploreRef) { r.stale, r.failed, r.retry = r.has, false, 0 }),
		exploreCalls("reconcile", (*exploreController).Reconcile, func(e *exploreEnv, r *exploreRef) { r.settle(e) }),
		exploreCalls("restart", (*exploreController).Restart, func(e *exploreEnv, r *exploreRef) { r.restart(e) }),
		exploreCalls("close", (*exploreController).Close, func(e *exploreEnv, r *exploreRef) {
			r.closed = true
			if r.has {
				r.release(e, "close rel=0")
			}
		}),
		{
			name:  "tick",
			looks: true,
			code: func(e *exploreEnv, k *exploreController) {
				gap := k.Tick(e.now)
				e.log("gap=" + strconv.FormatBool(gap))
			},
			ref: func(e *exploreEnv, r *exploreRef) { r.tick(e) },
		},
		exploreSleep(StartRetry),
		exploreSleep(SuspendGap),
		exploreSleep(SuspendGap + time.Second),
		exploreSleep(Grace),
		exploreSleep(LikelyTTL / 2),
		exploreSleep(LikelyTTL),
	}
}

type exploreWalk struct {
	name   string
	column Column
	sleeps []time.Duration // nil: every sleep among the events
	steps  int             // zero: until no new state appears
	own    string          // an outcome that this walk has to see by itself; empty: none
}

// A sleep only moves the clock, so a walk to the end that takes one length of sleep covers every multiple of it too.
// With shorter sleeps such a walk takes far longer than a test may, so the walks that take every sleep stop at a number
// of steps. Where a cold engine misses it is 8, the fewest in which an engine that hears nothing back after a wake is
// replaced.
var exploreWalks = []exploreWalk{
	{"a cold engine fits, sleeps of 5s", ColdFits, []time.Duration{SuspendGap}, 0, ""},
	{"a cold engine misses, sleeps of 10s", ColdMisses, []time.Duration{Grace}, 0, ""},
	{"a cold engine fits, every sleep, 7 steps", ColdFits, nil, 7, ""},
	{"a cold engine misses, every sleep, 8 steps", ColdMisses, nil, 8, exploreReplaced},
}

// exploreNode is a Controller after a history, with what the history leaves outside it.
type exploreNode struct {
	k    *exploreController
	now  time.Time
	live int
}

// exploreUnchanged are the fields of the key that no event changes: they count or flag a start or release
// under way, and every step ends with none.
var exploreUnchanged = []string{"starting", "busy", "syncReleasing"}

// exploreKey holds one number for each field that the key reads.
type exploreKey [24]int32

type exploreField func(n exploreNode) int32

func exploreFlag(b bool) int32 {
	if b {
		return 1
	}
	return 0
}

func (n exploreNode) left(t time.Time) time.Duration { return max(t.Sub(n.now), 0) }

func (n exploreNode) leftMs(t time.Time) int32 { return int32(n.left(t).Milliseconds()) }

// exploreFields classifies every field of Controller: its function gives the field's part of a state's key, and a nil
// one leaves the field out. The merge check tests that histories with one key have one future.
func exploreFields() map[string]exploreField {
	return map[string]exploreField{
		// Ignored: one configuration and clock for a walk, and locks.
		"cfg": nil, "now": nil, "mu": nil, "idle": nil,
		// Ignored: nil between steps, which each step checks.
		"cancelStart": nil,
		// Ignored: compared only with the generation a running start holds, and no start outlives a step. Each step
		// checks what Generation promises.
		"gen": nil,

		// Exact.
		"has":           func(n exploreNode) int32 { return exploreFlag(n.k.has) },
		"stale":         func(n exploreNode) int32 { return exploreFlag(n.k.stale) },
		"starting":      func(n exploreNode) int32 { return exploreFlag(n.k.starting) },
		"startFailed":   func(n exploreNode) int32 { return exploreFlag(n.k.startFailed) },
		"closed":        func(n exploreNode) int32 { return exploreFlag(n.k.closed) },
		"hidden":        func(n exploreNode) int32 { return exploreFlag(n.k.hidden) },
		"disabled":      func(n exploreNode) int32 { return exploreFlag(n.k.disabled) },
		"eligible":      func(n exploreNode) int32 { return exploreFlag(n.k.eligible) },
		"passive":       func(n exploreNode) int32 { return exploreFlag(n.k.passive) },
		"held":          func(n exploreNode) int32 { return exploreFlag(n.k.held) },
		"busy":          func(n exploreNode) int32 { return int32(n.k.busy) },
		"syncReleasing": func(n exploreNode) int32 { return int32(n.k.syncReleasing) },

		// Canonical: whether there is an engine. Its number only tells engines apart.
		"sess": func(n exploreNode) int32 { return exploreFlag(n.k.sess != nil) },
		// Canonical: the set, one bit for each ID.
		"routes": func(n exploreNode) int32 {
			var set int32
			for i, id := range exploreRoutes {
				if _, ok := n.k.routes[id]; ok {
					set |= 1 << i
				}
			}
			return set
		},
		// Canonical: the time left, zero once passed. The Controller only asks whether now is before these, and only a
		// sleep, of a fixed length, moves the clock.
		"blockedUntil":   func(n exploreNode) int32 { return n.leftMs(n.k.blockedUntil) },
		"retryAt":        func(n exploreNode) int32 { return n.leftMs(n.k.retryAt) },
		"committedUntil": func(n exploreNode) int32 { return n.leftMs(n.k.committedUntil) },
		"likelyUntil":    func(n exploreNode) int32 { return n.leftMs(n.k.likelyUntil) },
		// Canonical: the same, and zero while a route is open: Controller reads it only in an or with len(routes) > 0, and
		// the Closed that empties routes sets it anew.
		"graceUntil": func(n exploreNode) int32 {
			if len(n.k.routes) > 0 {
				return 0
			}
			return n.leftMs(n.k.graceUntil)
		},
		// Canonical: the same, but an unset deadline is not a passed one.
		"rebindBy": func(n exploreNode) int32 {
			if n.k.rebindBy.IsZero() {
				return -1
			}
			return n.leftMs(n.k.rebindBy)
		},
		// Canonical: the age, capped where every older tick is a suspend. Only the next tick reads it.
		"lastTick": func(n exploreNode) int32 {
			if n.k.lastTick.IsZero() {
				return -1
			}
			return int32(min(n.now.Sub(n.k.lastTick), exploreAged).Milliseconds())
		},
	}
}

// exploreAudit returns the name and key function of each field that the key reads, in the order of the struct's fields.
func exploreAudit(t *testing.T) (names []string, fields []exploreField) {
	t.Helper()
	classified := exploreFields()
	typ := reflect.TypeFor[exploreController]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		field, ok := classified[name]
		if !ok {
			t.Fatalf("field audit: Controller.%s is not classified", name)
		}
		if field != nil {
			names, fields = append(names, name), append(fields, field)
		}
	}
	if len(classified) != typ.NumField() || len(fields) > len(exploreKey{}) {
		t.Fatalf("field audit: %d fields classified, Controller has %d; the key reads %d and holds %d",
			len(classified), typ.NumField(), len(fields), len(exploreKey{}))
	}
	return names, fields
}

type exploreStep struct{ event, choice uint8 }

// exploreEngine is what a step is compared against to say what it did to the engine.
type exploreEngine struct {
	serial    int // zero: none
	usable    bool
	rebinding bool
	gen       int64
}

func exploreEngineOf(k *exploreController) exploreEngine {
	engine := exploreEngine{usable: k.has && !k.stale, rebinding: !k.rebindBy.IsZero(), gen: k.Generation()}
	if k.sess != nil {
		engine.serial = k.sess.serial
	}
	return engine
}

// What a step did to the engine, told by relation to the one before it.
const (
	exploreNone     uint8 = iota // none before and none after
	exploreKept                  // the one from before
	exploreNew                   // one that the step started
	exploreReleased              // none, and there was one
)

// exploreSeen is what one step returned and caused, apart from the state it reached.
type exploreSeen struct {
	calls                  string // what the step called, and what HoldRunning and Tick returned
	used                   uint8  // the choices it asked for
	engine                 uint8
	moved                  bool // Generation changed
	session, wants, failed bool
	state                  string
}

// exploreOutcomes are the ends of a step that the walks together must have seen: without one, a branch was left untried.
// A walk may also have to see one by itself.
var exploreOutcomes = []struct {
	name string
	met  func(before exploreEngine, seen exploreSeen, choice uint8) bool
}{
	{"a start succeeds", exploreCalled("start;")},
	{"a start fails", exploreCalled("start-fails;")},
	{"a failed start stays reported", func(_ exploreEngine, s exploreSeen, _ uint8) bool { return s.failed }},
	{"a hold is taken", exploreCalled("held=true;")},
	{"a hold is refused", exploreCalled("held=false;")},
	{"a tick finds a suspend", exploreCalled("gap=true;")},
	{"a tick finds none", exploreCalled("gap=false;")},
	{"an engine rebinds", exploreCalled("rebind;")},
	{"a caller waits for a release", exploreCalled("close rel=1;")},
	{"Close releases the engine", exploreCalled("close rel=0;")},
	{"a rebound engine confirms", func(_ exploreEngine, s exploreSeen, choice uint8) bool {
		return s.used&choice&exploreConfirmed != 0
	}},
	// The engine has to be usable before the step: a stale one gives way for being stale, not for hearing nothing.
	{exploreReplaced, func(before exploreEngine, s exploreSeen, choice uint8) bool {
		return before.usable && before.rebinding && s.used&exploreConfirmed != 0 && choice&exploreConfirmed == 0 &&
			s.engine == exploreNew
	}},
}

func exploreCalled(call string) func(exploreEngine, exploreSeen, uint8) bool {
	return func(_ exploreEngine, s exploreSeen, _ uint8) bool { return strings.Contains(s.calls, call) }
}

type exploreEdge struct {
	by   exploreStep
	seen uint16
	to   int32
}

// exploreState keeps the first history that reached it: its parent's and one step more.
type exploreState struct {
	ref    exploreRef
	parent int32
	by     exploreStep
	edges  []exploreEdge
}

// exploreArrival is a further history that reached a known state.
type exploreArrival struct {
	parent int32
	by     exploreStep
}

type exploration struct {
	t       *testing.T
	env     *exploreEnv
	cfg     Config[*exploreSession]
	events  []exploreEvent
	fields  []exploreField
	closed  int // the key's index of the field
	ticked  int
	states  []exploreState
	index   map[exploreKey]int32
	seen    map[exploreSeen]uint16
	changed []bool // by field: some state differs from the first in it
	ran     []bool // by event
	met     []bool // by outcome
	// refDiffers is the first arrival whose reference differs from its state's. It is reported after the merge check,
	// which judges the key on the code alone.
	refDiffers          string
	waiting             map[int32][]exploreArrival // by state that is still to be expanded
	transitions, merged int
	first, again        []exploreStep // the histories being extended
}

// call makes one step's call on the Controller of the env.
func (x *exploration) call(by exploreStep) {
	e := x.env
	e.choice, e.used = by.choice, 0
	e.out, e.want, e.broke = e.out[:0], e.want[:0], ""
	x.events[by.event].code(e, e.k)
}

// replay puts into the env a new Controller that has had a history's calls.
func (x *exploration) replay(history []exploreStep) {
	e := x.env
	e.now, e.live, e.serial = time.Unix(1_000_000, 0), 0, 0
	e.k = New(x.cfg)
	for _, by := range history {
		x.call(by)
	}
}

// history appends to into the steps that first led to a state.
func (x *exploration) history(state int32, into []exploreStep) []exploreStep {
	for ; state != 0; state = x.states[state].parent {
		into = append(into, x.states[state].by)
	}
	slices.Reverse(into)
	return into
}

// key names the state of the env's Controller. A closed Controller never starts again, so no demand, gate or deadline
// changes what a later call does; only the answer of Tick still reads lastTick.
func (x *exploration) key() exploreKey {
	e := x.env
	n := exploreNode{e.k, e.now, e.live}
	var key exploreKey
	if n.k.closed {
		key[x.closed] = 1
		key[x.ticked] = x.fields[x.ticked](n)
		return key
	}
	for i, field := range x.fields {
		key[i] = field(n)
	}
	return key
}

// observe says what the step just made returned and caused.
func (x *exploration) observe(before exploreEngine) exploreSeen {
	e, k := x.env, x.env.k
	_, session := k.Session()
	after := exploreEngineOf(k)
	engine := exploreNew
	switch {
	case after.serial == 0 && before.serial == 0:
		engine = exploreNone
	case after.serial == 0:
		engine = exploreReleased
	case after.serial == before.serial:
		engine = exploreKept
	}
	return exploreSeen{
		calls: string(e.out), used: e.used, engine: engine, moved: after.gen != before.gen,
		session: session, wants: k.Wants(), failed: k.StartFailed(), state: k.State(),
	}
}

func (x *exploration) label(by exploreStep) string {
	name := x.events[by.event].name
	if by.choice&exploreStartFails != 0 {
		name += " (start fails)"
	}
	if by.choice&exploreConfirmed != 0 {
		name += " (confirmed)"
	}
	return name
}

func (x *exploration) labels(history []exploreStep) string {
	if len(history) == 0 {
		return "no event"
	}
	steps := make([]string, len(history))
	for i, by := range history {
		steps[i] = x.label(by)
	}
	return strings.Join(steps, ", ")
}

// path names the events up to a step that starts at state from.
func (x *exploration) path(from int32, by exploreStep) string {
	return x.labels(append(x.history(from, nil), by))
}

// differs says which promise the step broke or where the code and the reference part.
func (x *exploration) differs(r *exploreRef, before exploreEngine, looks bool) string {
	e, k := x.env, x.env.k
	n := exploreNode{k, e.now, e.live}
	s, ok := k.Session()
	after := exploreEngineOf(k)
	wants := k.Wants()
	switch {
	case e.broke != "":
		return e.broke
	case k.has && n.live != 1 || !k.has && n.live != 0:
		return fmt.Sprintf("%d engines open while has=%v", n.live, k.has)
	case ok && s.old:
		return "Session returns an engine from before the host or the key changed"
	case looks && k.has && !wants:
		return "an engine runs that nothing wants"
	case looks && !k.has && wants && n.left(k.retryAt) == 0:
		return "a wanted engine neither runs nor waits out a failed start"
	case before.serial != after.serial && before.gen == after.gen:
		return "the engine changed and Generation did not"
	case before.serial == after.serial && before.usable && after.usable && before.gen != after.gen:
		return "Generation changed while one engine ran"
	case k.starting || k.busy != 0 || k.cancelStart != nil:
		return "a start or a release is still counted after the step"
	case string(e.out) != string(e.want):
		return fmt.Sprintf("calls %q, the reference %q", e.out, e.want)
	// After Close no start is left to wait for, so the reference keeps no retry.
	case k.has != r.has || k.stale != r.stale || !r.closed && n.left(k.retryAt) != r.retry || k.syncReleasing != 0:
		return fmt.Sprintf("(has, stale, retryAt, syncReleasing) = (%v, %v, %v, %d), the reference (%v, %v, %v, 0)",
			k.has, k.stale, n.left(k.retryAt), k.syncReleasing, r.has, r.stale, r.retry)
	case ok != (r.has && !r.stale) || ok && s != k.sess:
		return fmt.Sprintf("Session = %v, the reference %v", ok, r.has && !r.stale)
	case (k.State() == "active") != r.has || !r.has && k.State() != "off":
		return fmt.Sprintf("State = %q while the reference has=%v", k.State(), r.has)
	case wants != r.want():
		return fmt.Sprintf("Wants = %v, the reference %v", wants, r.want())
	case k.StartFailed() != (r.failed && r.want()):
		return fmt.Sprintf("StartFailed = %v, the reference %v", k.StartFailed(), r.failed && r.want())
	}
	return ""
}

// merge extends a further history of a state by every step of that state.
func (x *exploration) merge(a exploreArrival, state int32) {
	x.again = append(x.history(a.parent, x.again[:0]), a.by)
	for _, edge := range x.states[state].edges {
		x.replay(x.again)
		before := exploreEngineOf(x.env.k)
		x.call(edge.by)
		seen, known := x.seen[x.observe(before)]
		to, reached := x.index[x.key()]
		if x.env.broke != "" || !known || seen != edge.seen || !reached || to != edge.to || x.env.k.has != (x.env.live == 1) {
			x.t.Fatalf("merge check: two histories with one key differ after %s\n  first: %s\n  other: %s",
				x.events[edge.by.event].name, x.labels(x.history(state, nil)), x.labels(x.again))
		}
		x.merged++
	}
}

// expand takes every step of a state.
func (x *exploration) expand(i int32, initial exploreKey) {
	t := x.t
	x.first = x.history(i, x.first[:0])
	for event := range x.events {
		ev := &x.events[event]
		var taken uint8 = 1 // a bit for each combination of choices that some step asked for
		for choice := range exploreChoices {
			if taken&(1<<choice) == 0 {
				continue
			}
			by := exploreStep{uint8(event), choice}
			x.replay(x.first)
			before := exploreEngineOf(x.env.k)
			x.call(by)
			seen := x.observe(before)
			r := x.states[i].ref
			ev.ref(x.env, &r)
			for _, bit := range [2]uint8{exploreStartFails, exploreConfirmed} {
				if x.env.used&bit != 0 {
					taken |= 1 << (choice | bit)
				}
			}
			if msg := x.differs(&r, before, ev.looks); msg != "" {
				t.Fatalf("%s\n  after: %s", msg, x.path(i, by))
			}
			r = r.canonical()
			x.ran[event] = true
			for o, outcome := range exploreOutcomes {
				x.met[o] = x.met[o] || outcome.met(before, seen, choice)
			}
			id, ok := x.seen[seen]
			if !ok {
				if len(x.seen) > math.MaxUint16 {
					t.Fatalf("more than %d kinds of step", math.MaxUint16)
				}
				id = uint16(len(x.seen))
				x.seen[seen] = id
			}

			key := x.key()
			to, known := x.index[key]
			switch {
			case !known:
				to = int32(len(x.states))
				x.index[key] = to
				x.states = append(x.states, exploreState{ref: r, parent: i, by: by})
				for f := range x.fields {
					x.changed[f] = x.changed[f] || key[f] != initial[f] && (!x.env.k.closed || f == x.closed)
				}
			default:
				if r != x.states[to].ref && x.refDiffers == "" {
					x.refDiffers = fmt.Sprintf("the reference differs between two histories with one key\n  first: %s\n  other: %s",
						x.labels(x.history(to, nil)), x.path(i, by))
				}
				if a := (exploreArrival{i, by}); to < i {
					x.merge(a, to)
				} else {
					x.waiting[to] = append(x.waiting[to], a)
				}
			}
			x.states[i].edges = append(x.states[i].edges, exploreEdge{by, id, to})
			x.transitions++
		}
	}
}

// run explores in the order of the histories' length, until no new state appears or, for a walk of a number of steps,
// until every history of that many steps is taken. A further history that ends in a state first reached by that many
// steps is not extended: it is as long as the walk goes.
func (x *exploration) run(steps int) {
	t := x.t
	t.Helper()
	began := time.Now()
	x.replay(nil)
	initial := x.key()
	x.index = map[exploreKey]int32{initial: 0}
	x.states = []exploreState{{ref: exploreRef{eligible: true, passive: true, rebind: -1, ticked: -1}}}
	x.seen = map[exploreSeen]uint16{}
	x.waiting = map[int32][]exploreArrival{}

	// depth is the length of the first histories of the states being expanded; the next length starts at deeper.
	depth, deeper, i := 0, int32(1), int32(0)
	for ; int(i) < len(x.states); i++ {
		if i == deeper {
			depth, deeper = depth+1, int32(len(x.states))
			if depth == steps {
				break
			}
		}
		if len(x.states) > exploreMaxStates {
			t.Fatalf("no end within %d states", exploreMaxStates)
		}
		x.expand(i, initial)
		for _, a := range x.waiting[i] {
			x.merge(a, i)
		}
		delete(x.waiting, i)
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	t.Logf("expanded=%d states=%d transitions=%d merge-checked=%d deepest=%d process-sys=%dMB took %s",
		i, len(x.states), x.transitions, x.merged, depth, mem.Sys>>20, time.Since(began).Round(time.Millisecond))
	if x.refDiffers != "" {
		t.Fatal(x.refDiffers)
	}
}

// floor fails a walk that passed without doing its work: own is the outcome that it has to see by itself.
func (x *exploration) floor(own string) {
	t := x.t
	t.Helper()
	for o, outcome := range exploreOutcomes {
		if outcome.name == own && !x.met[o] {
			t.Errorf("never happened in this walk: %s", own)
		}
	}
	for i, ran := range x.ran {
		if !ran {
			t.Errorf("event %q never ran", x.events[i].name)
		}
	}
	if len(x.events) == 0 || x.merged == 0 {
		t.Errorf("%d events and %d merged steps compared", len(x.events), x.merged)
	}
}

func TestExploreInlineController(t *testing.T) {
	names, fields := exploreAudit(t)
	// What each walk saw, filled by the walk that passed.
	met := make([][]bool, len(exploreWalks))
	changed := make([][]bool, len(exploreWalks))
	// The group returns once all its walks have.
	t.Run("walk", func(t *testing.T) {
		for i, w := range exploreWalks {
			t.Run(w.name, func(t *testing.T) {
				t.Parallel()
				events := slices.DeleteFunc(exploreEvents(), func(ev exploreEvent) bool {
					return ev.sleep != 0 && w.sleeps != nil && !slices.Contains(w.sleeps, ev.sleep)
				})
				env := &exploreEnv{column: w.column}
				x := &exploration{
					t: t, env: env, cfg: env.config(), events: events, fields: fields, changed: make([]bool, len(fields)),
					closed: slices.Index(names, "closed"), ticked: slices.Index(names, "lastTick"),
					ran: make([]bool, len(events)), met: make([]bool, len(exploreOutcomes)),
				}
				x.run(w.steps)
				x.floor(w.own)
				met[i], changed[i] = x.met, x.changed
			})
		}
	})
	if t.Failed() || slices.ContainsFunc(met, func(m []bool) bool { return m == nil }) {
		return // a -run filter left a walk out
	}
	for o, outcome := range exploreOutcomes {
		if !slices.ContainsFunc(met, func(m []bool) bool { return m[o] }) {
			t.Errorf("never happened: %s", outcome.name)
		}
	}
	var unchanged []string
	for i, name := range names {
		if !slices.ContainsFunc(changed, func(c []bool) bool { return c[i] }) {
			unchanged = append(unchanged, name)
		}
	}
	if !slices.Equal(unchanged, exploreUnchanged) {
		t.Fatalf("fields that no event changes: %q, want %q", unchanged, exploreUnchanged)
	}
}
