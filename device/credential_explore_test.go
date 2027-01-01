//go:build !race

// One fixed order of events per history gives the race detector next to nothing, at ten times the cost.

package device

// The explorers in this file and in advise_explore_test.go drive a real Client
// through every event of a small set from every state those events reach, and
// compare it with a reference written from the documented rules. This file also
// holds what they share: the search for states, the field audit that decides what
// a state is, and the engine that stands in for the real one.
//
// Every history that reaches a state already known is extended by every event the
// state allows, and must agree with the first history of that state on which
// events can happen, on what each one returns and causes, on the reference's
// state and on the state that follows.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

// exploreBase is the real Client of one replayed history, the clock it reads and
// the path its engine reports.
type exploreBase struct {
	c     *Client
	now   time.Time
	class engine.PathClass
	// budget is the latest wait budget the Client asked for, and expire ends it.
	budget time.Duration
	expire context.CancelFunc
	// engines says whether an engine start succeeds, and held that the walk
	// keeps demand on the engine throughout.
	engines, held bool
	// saw is what the latest step returned and caused, in order.
	saw []string
}

// exploreStart makes b's Client, with host set. Without engines every engine
// start fails, so no coordination runs and the histories have no goroutine.
func (b *exploreBase) exploreStart(engines bool) {
	b.now, b.engines = rigStart, engines
	c, err := newClient(Config{NodeKey: make([]byte, 32)}, clientOptions{
		launch: func(context.Context, launchArgs) (session, error) {
			b.note("engine launch")
			if !engines {
				return nil, errors.New("no engine")
			}
			return exploreSession{b}, nil
		},
		now:   func() time.Time { return b.now },
		sleep: func(ctx context.Context, _ time.Duration) bool { <-ctx.Done(); return false },
		budget: func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
			b.budget = d
			if d <= 0 {
				b.note("budget already spent")
			}
			ctx, cancel := context.WithCancel(ctx)
			b.expire = cancel
			return ctx, cancel
		},
		probe:  func(context.Context, *slog.Logger, []string) bool { return false },
		noTick: true,
		inline: true,
		column: warm.ColdMisses,
	})
	if err != nil {
		panic(err)
	}
	b.c = c
	if err := c.SetHost(exploreHost(false)); err != nil {
		panic(err)
	}
}

func (b *exploreBase) base() *exploreBase { return b }

func (b *exploreBase) replaying() {}

func (b *exploreBase) replayed() {}

func (b *exploreBase) end() { _ = b.c.Close() }

func (b *exploreBase) note(what string) { b.saw = append(b.saw, what) }

// settle settles the Client's status, as the end of a tick does.
func (b *exploreBase) settle() { b.c.settleNow() }

// exploreHost is one of two hosts that differ only in their node key.
func exploreHost(other bool) Host {
	h := testHost()
	if other {
		h.NodeKey[0] = 2
	}
	return h
}

func exploreRequest(n int) string { return "r" + strconv.Itoa(n) }

func exploreHeaders() http.Header { return exploreHeader("t") }

func exploreHeader(token string) http.Header { return http.Header{"X-Token": {token}} }

// exploreResult names what an answering call returned.
func exploreResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrStale):
		return "ErrStale"
	case errors.Is(err, ErrInvalid):
		return "ErrInvalid"
	}
	return err.Error()
}

// exploreSession is an engine whose path the history sets and whose coordination
// never answers by itself. It notes what the Client tells it to do.
type exploreSession struct{ b *exploreBase }

func (s exploreSession) CloseIdle()                    { s.b.note("engine close idle") }
func (s exploreSession) Rebind()                       { s.b.note("engine rebind") }
func (s exploreSession) Confirmed() bool               { return s.b.class == engine.PathDirect }
func (s exploreSession) Close() error                  { s.b.note("engine close"); return nil }
func (s exploreSession) NetworkChanged()               { s.b.note("engine network changed") }
func (exploreSession) LocalNetworkDenied() bool        { return false }
func (exploreSession) ReceiveBufferBytes() int         { return 0 }
func (exploreSession) RoundTripper() http.RoundTripper { return nil }
func (exploreSession) Engine() *engine.Engine          { return nil }
func (exploreSession) SetPolicy(engine.Policy) error   { return nil }

func (s exploreSession) Path(protocol.NodeKey) engine.PathStatus {
	return engine.PathStatus{Class: s.b.class}
}

func (s exploreSession) Ready(ctx context.Context, _ protocol.NodeKey) error {
	if s.b.class == engine.PathDirect {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (exploreSession) Coordinate(ctx context.Context, _ coordclient.Options) error {
	<-ctx.Done()
	return ctx.Err()
}

// exploreWorld is one replayed history with its reference.
type exploreWorld interface {
	base() *exploreBase
	// env is what the history holds outside the Client that changes a future.
	env() string
	// ref is the reference's state, which the histories of one state must share.
	ref() string
	// check says how the Client differs from the reference, or returns "".
	check() string
	// replaying comes before the steps that bring a history back to where its
	// last step starts, and replayed before that last step. A world may run the
	// steps between them more cheaply: each of them is also the last step of a
	// shorter history that the walk runs and checks.
	replaying()
	replayed()
	// end stops everything the history started.
	end()
}

// exploreEvent is one step from the outside.
type exploreEvent[W exploreWorld] struct {
	name string
	// can says whether the event can happen now, as the reference sees it; nil
	// means always.
	can func(W) bool
	// inert says the step must change nothing and move nothing.
	inert bool
	// do acts on the Client and on the reference, notes what the call returned,
	// and says which promise it broke, if any.
	do func(W) string
}

// exploreWalk is one search for states.
type exploreWalk[W exploreWorld] struct {
	start  func() W
	events []exploreEvent[W]
	// workers is 1 when an event touches the process-wide platform state.
	workers int
	// bubble runs each history in its own synctest bubble, as a walk whose
	// calls block needs.
	bubble bool
	// unchanged lists the fields no event changes.
	unchanged []string
	// outcomes lists what some step must have noted.
	outcomes []string
}

// exploreMark is where the counters and channels that a state's key leaves out
// stood before a step.
type exploreMark struct {
	gen, coordGen, warmGen int64
	requests               int
	priv                   [32]byte
	changed, wake          <-chan struct{}
}

// exploreMoves is how a step moved them: the histories of one state must move
// them alike. The zero value is a step that moved nothing.
type exploreMoves struct {
	gen, coordGen, warmGen int64
	requests               int
	key, changed, wake     bool
}

func (b *exploreBase) mark() exploreMark {
	c := b.c
	c.mu.Lock()
	defer c.mu.Unlock()
	return exploreMark{c.gen, c.coord.gen, c.warm.Generation(), c.nextReq, c.priv, c.changed, c.wake}
}

// moves is what moved since m. A channel that was closed has been replaced.
func (b *exploreBase) moves(m exploreMark) exploreMoves {
	n := b.mark()
	return exploreMoves{n.gen - m.gen, n.coordGen - m.coordGen, n.warmGen - m.warmGen, n.requests - m.requests,
		n.priv != m.priv, n.changed != m.changed, n.wake != m.wake}
}

// shape prints st with every name that only tells things apart replaced by what
// it relates to. Call it under c.mu.
func (b *exploreBase) shape(st Status) string {
	st.Generation = 0
	st.Actions = slices.Clone(st.Actions)
	for i := range st.Actions {
		a := &st.Actions[i]
		a.ID, a.Generation, a.serial = "", 0, 0
		if a.RequestID != "" {
			a.RequestID = strconv.FormatBool(a.RequestID == exploreRequest(b.c.nextReq))
		}
		// The key is random after a rotation; the credential explorer's check
		// compares it with the current one.
		if a.NodeKey != "" {
			a.NodeKey = "set"
		}
	}
	return fmt.Sprintf("%+v", st)
}

// shows is what the Client would answer now: its Status, its advice, whether a
// path can still be found and what coordination would present.
func (b *exploreBase) shows() string {
	c := b.c
	c.mu.Lock()
	defer c.mu.Unlock()
	h, _, err := c.headersLocked()
	return fmt.Sprint(b.shape(c.statusLocked()), c.decideLocked(), c.searchableLocked(b.now), h.Get("X-Token"), err == nil)
}

// left is what remains until the deadline t. One that has passed and one never
// set compare with now alike. One more than an hour ahead is far: no history
// runs such a deadline down.
func (b *exploreBase) left(t time.Time) string {
	switch d := t.Sub(b.now); {
	case d > time.Hour:
		return "far"
	case d > 0:
		return d.String()
	}
	return "0"
}

// age is how long ago t was, with every age from top up as one, and empty when t
// is zero.
func (b *exploreBase) age(t time.Time, top time.Duration) string {
	if t.IsZero() {
		return ""
	}
	return min(b.now.Sub(t), top).String()
}

// exploreWarm reads a field of the engine's controller, which its package keeps
// to itself. No other goroutine uses the controller while a key is taken.
func exploreWarm[T any](b *exploreBase, name string) T {
	f := reflect.ValueOf(b.c.warm).Elem().FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface().(T)
}

func exploreFlag(name string) func(*exploreBase) string {
	return func(b *exploreBase) string { return strconv.FormatBool(exploreWarm[bool](b, name)) }
}

func exploreDeadline(name string) func(*exploreBase) string {
	return func(b *exploreBase) string { return b.left(exploreWarm[time.Time](b, name)) }
}

// exploreNested are the fields that are audited field by field.
var exploreNested = map[string]reflect.Type{
	"cred":    reflect.TypeFor[credential](),
	"pending": reflect.TypeFor[credRequest](),
	"enroll":  reflect.TypeFor[enrollBackoff](),
	"state":   reflect.TypeFor[policy.State](),
	"coord":   reflect.TypeFor[coordState](),
	"search":  reflect.TypeFor[pathSearch](),
	"warm":    reflect.TypeFor[warm.Controller[session]](),
}

// exploreFields says how every field of the Client enters a state's key. A field
// with a nil entry is ignored, for the reason above it. Encoders run under c.mu.
var exploreFields = map[string]func(b *exploreBase) string{
	// Set by New: configuration, clocks and seams.
	"log": nil, "now": nil, "launch": nil, "tlsBase": nil, "regularTransport": nil, "regularAuth": nil,
	"sleep": nil, "budget": nil, "probe": nil, "openHook": nil,
	// Locks and lifetimes.
	"stop": nil, "wg": nil, "done": nil, "mu": nil,
	// Without a route or a stage the gateway serves nothing, and both are encoded.
	"gw": nil,
	// The generation and the two channels tell waiters of a change. A waiter
	// compares the generation only with the one it was given, and every step
	// records how far each one moved.
	"gen": nil, "changed": nil, "wake": nil,
	// Each settle compares what it finds with these two, to decide what to move.
	"last": func(b *exploreBase) string {
		if reflect.DeepEqual(b.c.statusLocked(), b.c.last) {
			return ""
		}
		return b.shape(b.c.last)
	},
	"canSearch": func(b *exploreBase) string { return fmt.Sprint(b.c.canSearch) },
	// Counters that only name new things.
	"nextAct": nil, "routeSerial": nil, "nextActive": nil, "suspensions": nil, "coord.gen": nil, "coord.since": nil,
	// The request counter names the outstanding request, which pending.id encodes.
	"nextReq": nil,
	// The key is random bytes; no rule reads more of it than whether it is the
	// one a request or an engine carries.
	"priv": nil, "key": nil,
	// Compared only with later SetPlatform calls, running tests and requests.
	"platSeq": nil, "costGen": nil, "playbackFloor": nil,
	// Only its knobs are read, and every host here has the same.
	"launched": nil,
	"strict":   func(b *exploreBase) string { return fmt.Sprint(b.c.strict) },

	// Set by New, and the lock and condition it makes.
	"warm.cfg": nil, "warm.now": nil, "warm.mu": nil, "warm.idle": nil,
	// Which session runs shows in coord.sess, and has says whether one does.
	"warm.sess": nil,
	// A count of generations, of which every step records the change.
	"warm.gen": nil,

	"warm.has":         exploreFlag("has"),
	"warm.stale":       exploreFlag("stale"),
	"warm.starting":    exploreFlag("starting"),
	"warm.startFailed": exploreFlag("startFailed"),
	"warm.cancelStart": func(b *exploreBase) string {
		return fmt.Sprint(exploreWarm[context.CancelFunc](b, "cancelStart") != nil)
	},
	"warm.closed":       exploreFlag("closed"),
	"warm.hidden":       exploreFlag("hidden"),
	"warm.disabled":     exploreFlag("disabled"),
	"warm.eligible":     exploreFlag("eligible"),
	"warm.passive":      exploreFlag("passive"),
	"warm.held":         exploreFlag("held"),
	"warm.blockedUntil": exploreDeadline("blockedUntil"),
	"warm.retryAt":      exploreDeadline("retryAt"),
	// Demand that the walk holds keeps the engine wanted whether or not a
	// committed intent is live.
	"warm.committedUntil": func(b *exploreBase) string {
		if b.held {
			return ""
		}
		return b.left(exploreWarm[time.Time](b, "committedUntil"))
	},
	"warm.likelyUntil": exploreDeadline("likelyUntil"),
	"warm.graceUntil":  exploreDeadline("graceUntil"),
	"warm.routes":      func(b *exploreBase) string { return fmt.Sprint(len(exploreWarm[map[string]struct{}](b, "routes"))) },
	// Only Tick reads it, to rebind an engine or end a search after a gap, and
	// without engines there is neither.
	"warm.lastTick": func(b *exploreBase) string {
		if !b.engines {
			return ""
		}
		return b.age(exploreWarm[time.Time](b, "lastTick"), warm.SuspendGap+time.Second)
	},
	"warm.rebindBy": func(b *exploreBase) string {
		if t := exploreWarm[time.Time](b, "rebindBy"); !t.IsZero() {
			return b.left(t)
		}
		return ""
	},
	"warm.busy":          func(b *exploreBase) string { return fmt.Sprint(exploreWarm[int](b, "busy")) },
	"warm.syncReleasing": func(b *exploreBase) string { return fmt.Sprint(exploreWarm[int](b, "syncReleasing")) },

	"closed": func(b *exploreBase) string { return fmt.Sprint(b.c.closed) },
	// The two hosts differ only in name, and the rules compare hosts for equality.
	"host":  func(b *exploreBase) string { return fmt.Sprint(b.c.host.Available) },
	"local": func(b *exploreBase) string { return fmt.Sprint(b.c.local) },

	"cred.set":     func(b *exploreBase) string { return fmt.Sprint(b.c.cred.set) },
	"cred.headers": func(b *exploreBase) string { return b.c.cred.headers.Get("X-Token") },
	"cred.expires": func(b *exploreBase) string { return b.left(b.c.cred.expires) },
	"cred.renewAt": func(b *exploreBase) string { return b.left(b.c.cred.renewAt) },
	"cred.valid":   func(b *exploreBase) string { return fmt.Sprint(b.c.cred.valid) },
	// Every read of counts also asks for an unexpired credential.
	"cred.counts": func(b *exploreBase) string { return fmt.Sprint(b.c.cred.counts && b.now.Before(b.c.cred.expires)) },

	// An ID is compared only for equality, and only the latest one issued can be
	// outstanding.
	"pending.id": func(b *exploreBase) string {
		if b.c.pending == nil {
			return ""
		}
		return fmt.Sprint(b.c.pending.id == exploreRequest(b.c.nextReq))
	},
	"pending.reason": func(b *exploreBase) string {
		if b.c.pending == nil {
			return ""
		}
		return b.c.pending.reason
	},
	"refused": func(b *exploreBase) string { return b.c.refused },

	"enroll.until": func(b *exploreBase) string { return b.left(b.c.enroll.until) },
	// last is read only by reset, which makes it the deadline EnrollRetryMin later.
	"enroll.last": func(b *exploreBase) string {
		if b.c.enroll.last.IsZero() {
			return "0"
		}
		return b.left(b.c.enroll.last.Add(policy.EnrollRetryMin))
	},
	// Only enrollWait reads the count, and it answers EnrollRetryMax from the fifth
	// deferral on, which TestCredentialExplore checks.
	"enroll.defers": func(b *exploreBase) string { return fmt.Sprint(min(b.c.enroll.defers, 5)) },
	"enroll.retry":  func(b *exploreBase) string { return fmt.Sprint(b.c.enroll.retry) },

	"speedWatch":   func(b *exploreBase) string { return fmt.Sprint(b.c.speedWatch) },
	"watchMetered": func(b *exploreBase) string { return fmt.Sprint(b.c.watchMetered) },
	"auto":         func(b *exploreBase) string { return fmt.Sprint(b.c.auto != nil) },
	"watches":      func(b *exploreBase) string { return fmt.Sprint(len(b.c.watches)) },
	// An action's ID and generation only name it, and its key is compared with the
	// Client's by the credential check.
	"actions": func(b *exploreBase) string {
		var s strings.Builder
		for _, a := range b.c.actions {
			fmt.Fprint(&s, a.Kind, a.Reason, a.RequestID == exploreRequest(b.c.nextReq), a.RouteID, len(a.RouteIDs), a.Op, a.Status, a.RequireHTTP11, ";")
		}
		return s.String()
	},

	// Epochs are compared only for equality.
	"state.epoch": func(b *exploreBase) string { return fmt.Sprint(b.c.state.Epoch() == currentPlatform().RouteEpoch) },
	// Deadlines here lie a minute, five or ten minutes ahead, or have passed.
	"state.facts": func(b *exploreBase) string {
		var s strings.Builder
		for _, f := range []policy.Fact{policy.UDPBlocked, policy.UDPSlow, policy.DirectUnavailable} {
			fmt.Fprint(&s, b.c.state.Has(f, b.now), b.c.state.Has(f, b.now.Add(time.Minute)), b.c.state.Has(f, b.now.Add(5*time.Minute)), ";")
		}
		return s.String()
	},
	"state.missUntil": func(b *exploreBase) string {
		return fmt.Sprint(b.c.state.Missed(b.now), b.c.state.Missed(b.now.Add(5*time.Minute)))
	},

	"routes":           func(b *exploreBase) string { return fmt.Sprint(len(b.c.routes)) },
	"stages":           func(b *exploreBase) string { return fmt.Sprint(len(b.c.stages)) },
	"regular":          func(b *exploreBase) string { return fmt.Sprint(len(b.c.regular)) },
	"reopen":           func(b *exploreBase) string { return fmt.Sprint(len(b.c.reopen)) },
	"suspended":        func(b *exploreBase) string { return fmt.Sprint(b.c.suspended) },
	"backgroundActive": func(b *exploreBase) string { return fmt.Sprint(b.c.backgroundActive) },
	"keepWarm":         func(b *exploreBase) string { return fmt.Sprint(b.c.keepWarm) },
	"playback":         func(b *exploreBase) string { return fmt.Sprint(b.c.playback != playbackSample{}) },
	"active":           func(b *exploreBase) string { return fmt.Sprint(len(b.c.active)) },

	"coord.cancel":  func(b *exploreBase) string { return fmt.Sprint(b.c.coord.cancel != nil) },
	"coord.running": func(b *exploreBase) string { return fmt.Sprint(b.c.coord.running) },
	"coord.ok":      func(b *exploreBase) string { return fmt.Sprint(b.c.coord.ok) },
	"coord.sess":    func(b *exploreBase) string { return fmt.Sprint(b.c.coord.sess != nil) },
	"coord.up":      func(b *exploreBase) string { return fmt.Sprint(b.c.coord.up != nil) },
	"coord.stopped": func(b *exploreBase) string { return fmt.Sprint(b.c.coord.stopped) },
	"coord.retryAfter": func(b *exploreBase) string {
		return b.c.coord.retryAfter.String()
	},
	"coord.registerFailed": func(b *exploreBase) string { return fmt.Sprint(b.c.coord.registerFailed) },
	"coord.netmapFailed":   func(b *exploreBase) string { return fmt.Sprint(b.c.coord.netmapFailed) },

	// A search older than PathSearchBound has no budget left, however much older.
	"search.since":    func(b *exploreBase) string { return b.age(b.c.search.since, policy.PathSearchBound) },
	"search.evidence": func(b *exploreBase) string { return b.age(b.c.search.evidence, policy.PathSearchBound) },
	// The next four fields are read only while a search runs.
	"search.gen": func(b *exploreBase) string {
		if b.c.search.since.IsZero() {
			return ""
		}
		return fmt.Sprint(b.c.search.gen == b.c.warm.Generation())
	},
	"search.epoch": func(b *exploreBase) string {
		if b.c.search.since.IsZero() {
			return ""
		}
		return fmt.Sprint(b.c.search.epoch == b.c.state.Epoch())
	},
	// Only whether the next look finds a gap longer than SuspendGap.
	"search.seen": func(b *exploreBase) string {
		if b.c.search.since.IsZero() {
			return ""
		}
		return b.age(b.c.search.seen, warm.SuspendGap+time.Second)
	},
}

// exploreAudit fails on a field that nobody has classified, and on an entry whose
// field is gone. It returns the names in the order the Client declares them.
func exploreAudit(t *testing.T) []string {
	t.Helper()
	var names []string
	client := reflect.TypeFor[Client]()
	for i := range client.NumField() {
		name := client.Field(i).Name
		inner, ok := exploreNested[name]
		if !ok {
			names = append(names, name)
			continue
		}
		for j := range inner.NumField() {
			names = append(names, name+"."+inner.Field(j).Name)
		}
	}
	for _, name := range names {
		if _, ok := exploreFields[name]; !ok {
			t.Fatalf("field audit: Client.%s is not classified", name)
		}
	}
	if len(names) != len(exploreFields) {
		t.Fatalf("field audit: %d fields classified, Client has %d", len(exploreFields), len(names))
	}
	return names
}

// exploreReplay reaches a state again: it runs the events of path on a new
// world, then compares it with the reference. The caller ends the world.
func exploreReplay[W exploreWorld](start func() W, events []exploreEvent[W], path string) (W, string) {
	w := start()
	for i := range len(path) {
		if msg := events[path[i]].do(w); msg != "" {
			return w, msg
		}
	}
	return w, w.check()
}

func exploreHistory[W exploreWorld](events []exploreEvent[W], path string) string {
	out := make([]string, len(path))
	for i := range len(path) {
		out[i] = events[path[i]].name
	}
	return strings.Join(out, " ")
}

// exploreEach runs fn(0) to fn(n-1) on workers goroutines.
func exploreEach(workers, n int, fn func(i int)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				fn(i)
			}
		})
	}
	wg.Wait()
}

// exploreVisit is what one history gives.
type exploreVisit struct {
	msg string // the promise that broke, if one did
	key []string
	ref string
	// enabled has a '1' for each event that can happen next.
	enabled string
	// did is what the last step returned and caused, noted what it noted, and
	// moved says it moved a counter or a channel.
	did   string
	noted []string
	moved bool
}

func (k *exploreWalk[W]) visit(t *testing.T, names []string, path string) (v exploreVisit) {
	run := func() {
		w := k.start()
		defer w.end()
		b := w.base()
		if n := len(path) - 1; n >= 0 {
			w.replaying()
			for i := range n {
				if v.msg = k.events[path[i]].do(w); v.msg != "" {
					return
				}
			}
			w.replayed()
			before := b.mark()
			b.saw, b.budget = nil, 0
			if v.msg = k.events[path[n]].do(w); v.msg != "" {
				return
			}
			moves := b.moves(before)
			v.moved, v.noted = moves != exploreMoves{}, b.saw
			// A spent budget ends its wait at once, however far below zero it is.
			v.did = fmt.Sprintf("%+v budget=%s saw=%q shows=%s", moves, max(b.budget, 0), b.saw, b.shows())
		}
		if v.msg = w.check(); v.msg != "" {
			return
		}
		enabled := make([]byte, len(k.events))
		for i, e := range k.events {
			enabled[i] = '0'
			if e.can == nil || e.can(w) {
				enabled[i] = '1'
			}
		}
		v.enabled, v.ref = string(enabled), w.ref()
		key := make([]string, len(names), len(names)+1)
		b.c.mu.Lock()
		defer b.c.mu.Unlock()
		for i, name := range names {
			if encode := exploreFields[name]; encode != nil {
				key[i] = encode(b)
			}
		}
		v.key = append(key, w.env())
	}
	if k.bubble {
		synctest.Test(t, func(*testing.T) { run() })
	} else {
		run()
	}
	return v
}

// exploreAll runs every event a state allows, from every state, until no new
// state appears, and then from every other history of each state. It returns one
// history for each state.
func exploreAll[W exploreWorld](t *testing.T, walk exploreWalk[W]) []string {
	t.Helper()
	began := time.Now()
	events := walk.events
	names := exploreAudit(t)
	join := func(key []string) string { return strings.Join(key, "|") }

	first := walk.visit(t, names, "")
	if first.msg != "" {
		t.Fatal(first.msg)
	}
	changed := make([]bool, len(names))
	ran := make([]bool, len(events))
	noted := map[string]bool{}
	paths := []string{""}
	index := map[string]int{join(first.key): 0}
	refs, enabled := []string{first.ref}, []string{first.enabled}
	// did and next hold, for each state and event, what the first history of the
	// state saw the event do and where it led.
	did, next := [][]string{make([]string, len(events))}, [][]int{make([]int, len(events))}
	type step struct{ state, event int }
	type arrival struct {
		state int
		path  string
	}
	var others []arrival // every further history that reached a state already known
	longest, transitions := 0, 0
	for lo := 0; lo < len(paths); {
		hi := len(paths)
		if hi > 100_000 {
			t.Fatalf("no fixpoint within %d states", hi)
		}
		var steps []step
		for i := lo; i < hi; i++ {
			for e := range events {
				if enabled[i][e] == '1' {
					steps = append(steps, step{i, e})
				}
			}
		}
		got := make([]exploreVisit, len(steps))
		exploreEach(walk.workers, len(steps), func(n int) {
			got[n] = walk.visit(t, names, paths[steps[n].state]+string([]byte{byte(steps[n].event)}))
		})
		transitions += len(steps)
		for n, v := range got {
			i, e := steps[n].state, steps[n].event
			path := paths[i] + string([]byte{byte(e)})
			if v.msg != "" {
				t.Fatalf("%s\n  after: %s", v.msg, exploreHistory(events, path))
			}
			key := join(v.key)
			j, seen := index[key]
			if events[e].inert && (v.moved || !seen || j != i) {
				t.Fatalf("%s changed something, and must change nothing\n  after: %s", events[e].name, exploreHistory(events, path))
			}
			ran[e] = true
			for _, s := range v.noted {
				noted[s] = true
			}
			for f := range names {
				changed[f] = changed[f] || v.key[f] != first.key[f]
			}
			if !seen {
				j = len(paths)
				index[key] = j
				paths = append(paths, path)
				refs, enabled = append(refs, v.ref), append(enabled, v.enabled)
				did, next = append(did, make([]string, len(events))), append(next, make([]int, len(events)))
				longest = max(longest, len(path))
			} else {
				if v.ref != refs[j] || v.enabled != enabled[j] {
					t.Fatalf("merge check: two histories with one key differ in the reference's state or in what can happen next\n  first: %s\n  other: %s\n  %s %s\n  %s %s",
						exploreHistory(events, paths[j]), exploreHistory(events, path), refs[j], enabled[j], v.ref, v.enabled)
				}
				others = append(others, arrival{j, path})
			}
			did[i][e], next[i][e] = v.did, j
		}
		lo = hi
	}

	var again []step // state holds the number of the arrival
	for a := range others {
		for e := range events {
			if enabled[others[a].state][e] == '1' {
				again = append(again, step{a, e})
			}
		}
	}
	// In batches, so that a difference stops the walk soon after it is found.
	for batch := range slices.Chunk(again, 4096) {
		failed := make([]string, len(batch))
		exploreEach(walk.workers, len(batch), func(n int) {
			a, e := others[batch[n].state], batch[n].event
			path := a.path + string([]byte{byte(e)})
			v := walk.visit(t, names, path)
			differ := func(in string) string {
				return fmt.Sprintf("merge check: two histories with one key differ %s %s\n  first: %s\n  other: %s",
					in, events[e].name, exploreHistory(events, paths[a.state]), exploreHistory(events, a.path))
			}
			j, seen := index[join(v.key)]
			switch {
			case v.msg != "":
				failed[n] = v.msg + "\n  after: " + exploreHistory(events, path)
			case v.did != did[a.state][e]:
				failed[n] = differ("in what was returned and caused by") + "\n  " + did[a.state][e] + "\n  " + v.did
			case !seen || j != next[a.state][e]:
				failed[n] = differ("in the state after")
			case v.ref != refs[j] || v.enabled != enabled[j]:
				failed[n] = differ("in the reference's state after") + "\n  " + refs[j] + "\n  " + v.ref
			}
		})
		if i := slices.IndexFunc(failed, func(s string) bool { return s != "" }); i >= 0 {
			t.Fatal(failed[i])
		}
	}

	for e, ok := range ran {
		if !ok {
			t.Fatalf("event %s never ran", events[e].name)
		}
	}
	for _, want := range walk.outcomes {
		if !noted[want] {
			t.Fatalf("no step noted %q", want)
		}
	}
	if len(others) == 0 || len(again) == 0 {
		t.Fatal("no two histories were merged and compared")
	}
	var unchanged []string
	for i, name := range names {
		if exploreFields[name] != nil && !changed[i] {
			unchanged = append(unchanged, name)
		}
	}
	slices.Sort(unchanged)
	want := slices.Clone(walk.unchanged)
	slices.Sort(want)
	if !slices.Equal(unchanged, want) {
		t.Fatalf("fields that no event changes = %q, want %q", unchanged, want)
	}
	t.Logf("fixpoint: states=%d transitions=%d longest-path=%d merge-checked=%d compared=%d workers=%d in %s",
		len(paths), transitions, longest, len(others), len(again), walk.workers, time.Since(began).Round(time.Millisecond))
	return paths
}

// exploreLife is how long a credential of the credential explorer lasts: two
// steps of its clock, so that renewal is due while it still counts.
const exploreLife = 10 * time.Second

// credentialRef restates what the credential calls promise. The outstanding
// request is the latest one issued; reason is empty when none is out.
type credentialRef struct {
	issued                    int
	reason                    string
	refused                   bool
	set, valid, counts, retry bool
	expires, renewAt          time.Time
	// until is when the back-off ends, and floor the earliest end a reset may
	// leave: EnrollRetryMin after the last deferral.
	until, floor time.Time
	defers       int
}

// exploreWait is EnrollRetryMin doubled for each deferral after the first, and
// never more than EnrollRetryMax.
func exploreWait(n int) time.Duration {
	d := policy.EnrollRetryMin
	for i := 1; i < n && d < policy.EnrollRetryMax; i++ {
		d *= 2
	}
	return min(d, policy.EnrollRetryMax)
}

func (r *credentialRef) waiting(now time.Time) bool { return now.Before(r.until) }

func (r *credentialRef) credOK(now time.Time) bool {
	return r.set && r.counts && now.Before(r.expires)
}

func (r *credentialRef) request(reason string) { r.issued, r.reason = r.issued+1, reason }

func (r *credentialRef) demand(now time.Time) {
	switch {
	case r.credOK(now) || r.reason != "" || r.refused || r.waiting(now):
	case r.set:
		r.request("renew")
	default:
		r.request("missing")
	}
}

func (r *credentialRef) reset() { r.defers, r.until = 0, r.floor }

// unauthorized is a 401 for the credential in use.
func (r *credentialRef) unauthorized(now time.Time) {
	r.valid, r.counts = false, false
	if (r.reason == "" || r.reason == "renew") && !r.waiting(now) {
		r.request("invalid_token")
	}
}

// answered checks what a call answering the latest issued request returned: nil
// while that request is out, ErrStale once it is not.
func (r *credentialRef) answered(call string, err error) string {
	var want error
	if r.reason == "" {
		want = ErrStale
	}
	if !errors.Is(err, want) {
		return fmt.Sprintf("%s = %v, want %v", call, err, want)
	}
	return ""
}

type credentialWorld struct {
	exploreBase
	// demand says a use holds the engine wanted, as an open route does.
	demand bool
	strict bool
	want   credentialRef
	// flight is what the request in flight read with its headers, and zero when
	// none is in flight; flightRun is the run it belongs to, and fresh says its
	// status still counts: it carried the credential in use and its run has not
	// ended.
	flight, flightRun int64
	fresh             bool
	// replay says the steps that run now only bring a history back.
	replay bool
}

// setKey installs the key the Client raises its requests with.
func (w *credentialWorld) setKey(k engine.NodePrivate) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	w.c.key = k
}

// replaying makes the Client's key the unconfigured one, whose public form costs
// nothing. The real one costs a scalar multiplication in every request for a
// credential, which over the replayed steps is most of the walk's time.
func (w *credentialWorld) replaying() {
	w.replay = true
	w.setKey(engine.NodePrivate{})
}

// replayed puts the real key back and writes its public form into the actions
// that were raised without it, which leaves the Client as the real key would.
func (w *credentialWorld) replayed() {
	w.replay = false
	c := w.c
	c.mu.Lock()
	defer c.mu.Unlock()
	c.key = engine.NodePrivateFromBytes(c.priv)
	without := engine.NodePrivate{}.Public().String()
	for _, actions := range [][]Action{c.actions, c.last.Actions} {
		for i := range actions {
			if actions[i].NodeKey == without {
				actions[i].NodeKey = w.publicKey()
			}
		}
	}
}

// exploreStartKey is the public form of the key every history starts with.
var exploreStartKey = sync.OnceValue(func() string { return engine.NodePrivateFromBytes([32]byte{}).Public().String() })

// publicKey is the public form of the current key. Deriving it is a scalar
// multiplication, so the starting key, which only RotateKey replaces, is derived
// once for all histories. Call it under c.mu.
func (w *credentialWorld) publicKey() string {
	if w.c.priv == ([32]byte{}) {
		return exploreStartKey()
	}
	return w.c.pubKeyLocked()
}

func newCredentialWorld() *credentialWorld {
	w := &credentialWorld{}
	w.exploreStart(false)
	// Coordination runs with the engine and ends with it. No engine starts here,
	// so every change the controller reports leaves none: a failed start, and the
	// forgetting of one.
	f := reflect.ValueOf(w.c.warm).Elem().FieldByName("cfg")
	cfg := (*warm.Config[session])(unsafe.Pointer(f.UnsafeAddr()))
	report := cfg.Changed
	cfg.Changed = func() {
		report()
		w.fresh = false
	}
	return w
}

func (w *credentialWorld) env() string { return fmt.Sprint(w.demand, w.strict, w.flight != 0, w.fresh) }

// ref counts requests and deferrals as a state does: only whether one is out,
// and every run of five or more deferrals as one.
func (w *credentialWorld) ref() string {
	r := &w.want
	var expires, renewAt string
	if r.set {
		expires, renewAt = w.left(r.expires), w.left(r.renewAt)
	}
	return fmt.Sprint(w.demand, w.strict, r.reason, r.refused, r.set, r.valid, r.counts && w.now.Before(r.expires), r.retry,
		expires, renewAt, w.left(r.until), w.left(r.floor), min(r.defers, 5))
}

func (w *credentialWorld) check() string {
	c, want := w.c, &w.want
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nextReq != want.issued {
		return fmt.Sprintf("requests issued = %d, want %d", c.nextReq, want.issued)
	}
	var id, reason string
	if c.pending != nil {
		id, reason = c.pending.id, c.pending.reason
	}
	if reason != want.reason || reason != "" && id != exploreRequest(want.issued) {
		return fmt.Sprintf("outstanding request = %s %q, want %s %q", id, reason, exploreRequest(want.issued), want.reason)
	}
	st := c.statusLocked()
	var asked []Action
	for _, a := range st.Actions {
		if a.Kind == ActionCredential {
			asked = append(asked, a)
		}
	}
	switch {
	case want.reason == "" && len(asked) != 0:
		return fmt.Sprintf("credential actions = %d with no request out", len(asked))
	case want.reason != "" && (len(asked) != 1 || asked[0].RequestID != id || asked[0].Reason != reason || asked[0].NodeKey != w.publicKey()):
		return fmt.Sprintf("credential actions = %+v, want one for %s %q with the current key", asked, id, reason)
	}
	if got, left := w.left(c.enroll.until), w.left(want.until); got != left {
		return fmt.Sprintf("back-off: %s left, want %s", got, left)
	}
	if c.pending != nil && c.enroll.waiting(w.now) {
		return "a request is out during the back-off"
	}
	refusal := ""
	if want.refused {
		refusal = "refused"
	}
	if st.Enrolled != want.credOK(w.now) || st.Refusal != refusal {
		return fmt.Sprintf("enrolled, refusal = %v %q, want %v %q", st.Enrolled, st.Refusal, want.credOK(w.now), refusal)
	}
	h, _, err := c.headersLocked()
	if presents := want.set && want.valid; (err == nil) != presents || presents && h.Get("X-Token") != "t" {
		return fmt.Sprintf("headers = %v, %v, want presented %v", h, err, presents)
	}
	return ""
}

// stale answers a request that is not out: the one before the latest issued, or
// the one that is yet to be. Each call presents its own header, so that one which
// kept it would show.
func stale(name string, offset int, answer func(w *credentialWorld, id string) error) exploreEvent[*credentialWorld] {
	return exploreEvent[*credentialWorld]{name: name, inert: true, do: func(w *credentialWorld) string {
		id := exploreRequest(w.want.issued + offset)
		if err := answer(w, id); !errors.Is(err, ErrStale) {
			return fmt.Sprintf("%s to request %s = %v, want %v", name, id, err, ErrStale)
		}
		w.note(name + " ErrStale")
		return ""
	}}
}

func staleSet(token string) func(*credentialWorld, string) error {
	return func(w *credentialWorld, id string) error {
		return w.c.SetCredential(id, exploreHeader(token), w.now.Add(exploreLife))
	}
}

func staleRefuse(w *credentialWorld, id string) error { return w.c.RefuseCredential(id, "stale") }

func staleDefer(w *credentialWorld, id string) error { return w.c.DeferCredential(id) }

func staleRotate(w *credentialWorld, id string) error { return w.c.RotateKey(id) }

func (w *credentialWorld) inFlight() bool { return w.flight != 0 }

// answeredLate is the 401 of the request in flight, as the reference takes it.
func (w *credentialWorld) answeredLate() string {
	if w.fresh {
		w.want.unauthorized(w.now)
		w.note("late 401 for the credential in use")
	} else {
		w.note("late 401 that no longer counts")
	}
	w.flight, w.flightRun, w.fresh = 0, 0, false
	return ""
}

var credentialEvents = []exploreEvent[*credentialWorld]{
	{name: "demand", do: func(w *credentialWorld) string {
		w.c.mu.Lock()
		w.c.demandCredentialLocked()
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.want.demand(w.now)
		return ""
	}},
	{name: "demandFlips", do: func(w *credentialWorld) string {
		w.demand = !w.demand
		w.c.mu.Lock()
		w.c.warm.MarkHeld(w.demand)
		w.c.settleLocked()
		w.c.mu.Unlock()
		w.c.warm.Reconcile()
		return ""
	}},
	{name: "answer", do: func(w *credentialWorld) string {
		err := w.c.SetCredential(exploreRequest(w.want.issued), exploreHeaders(), w.now.Add(exploreLife))
		w.note("SetCredential " + exploreResult(err))
		msg := w.want.answered("SetCredential", err)
		if msg == "" && err == nil {
			r := &w.want
			r.set, r.valid, r.counts, r.refused = true, true, true, false
			r.expires, r.renewAt = w.now.Add(exploreLife), w.now.Add(exploreLife/2)
			r.defers, r.reason = 0, ""
			w.fresh = false
		}
		return msg
	}},
	{name: "refuse", do: func(w *credentialWorld) string {
		err := w.c.RefuseCredential(exploreRequest(w.want.issued), "")
		w.note("RefuseCredential " + exploreResult(err))
		msg := w.want.answered("RefuseCredential", err)
		if msg == "" && err == nil {
			w.want.refused, w.want.counts, w.want.reason = true, false, ""
		}
		return msg
	}},
	{name: "defer", do: func(w *credentialWorld) string {
		err := w.c.DeferCredential(exploreRequest(w.want.issued))
		w.note("DeferCredential " + exploreResult(err))
		msg := w.want.answered("DeferCredential", err)
		if msg == "" && err == nil {
			r := &w.want
			r.defers++
			r.floor, r.until = w.now.Add(policy.EnrollRetryMin), w.now.Add(exploreWait(r.defers))
			r.retry, r.reason = true, ""
			w.note("back-off " + w.left(w.c.enroll.until))
		}
		return msg
	}},
	{name: "rotate", do: func(w *credentialWorld) string {
		before := w.c.NodeKey()
		err := w.c.RotateKey(exploreRequest(w.want.issued))
		w.note("RotateKey " + exploreResult(err))
		msg := w.want.answered("RotateKey", err)
		if msg == "" && err == nil {
			if slices.Equal(before, w.c.NodeKey()) {
				return "RotateKey kept the node key"
			}
			w.want.valid, w.want.counts, w.want.refused = false, false, false
			w.want.request("key_rotated")
			w.fresh = false
			if w.replay {
				w.setKey(engine.NodePrivate{})
			}
		}
		return msg
	}},
	{name: "retryEnrollment", do: func(w *credentialWorld) string {
		w.c.RetryEnrollment()
		w.want.refused = false
		w.want.reset()
		return ""
	}},
	{name: "strictFlips", do: func(w *credentialWorld) string {
		w.strict = !w.strict
		w.c.SetStrict(w.strict)
		r := &w.want
		r.counts, r.refused = false, false
		r.reset()
		if r.waiting(w.now) {
			r.reason = ""
		} else {
			r.request("policy_changed")
		}
		return ""
	}},
	{name: "unauthorized", do: func(w *credentialWorld) string {
		w.c.mu.Lock()
		gen := w.c.coord.gen
		w.c.mu.Unlock()
		w.c.onCoordStatus(gen, "signal", http.StatusUnauthorized, 0)
		w.want.unauthorized(w.now)
		w.fresh = false
		return ""
	}},
	// A request reads its headers, and its 401 arrives at a later step, after
	// whatever happens between them.
	{name: "send", can: func(w *credentialWorld) bool { return w.flight == 0 && w.want.set && w.want.valid }, do: func(w *credentialWorld) string {
		_, gen, err := w.c.headersGen(context.Background())
		if err != nil {
			return fmt.Sprintf("headersGen = %v with a credential to present", err)
		}
		w.c.mu.Lock()
		w.flight, w.flightRun, w.fresh = gen, w.c.coord.since, true
		w.c.mu.Unlock()
		return ""
	}},
	{name: "lateSignal", can: (*credentialWorld).inFlight, do: func(w *credentialWorld) string {
		w.c.onCoordStatus(w.flight, "signal", http.StatusUnauthorized, 0)
		return w.answeredLate()
	}},
	{name: "lateResult", can: (*credentialWorld).inFlight, do: func(w *credentialWorld) string {
		w.c.onCoordResult(w.flightRun, coordclient.Result{Op: "netmap", Code: http.StatusUnauthorized, Err: errRefused, Tag: w.flight})
		return w.answeredLate()
	}},
	{name: "tick", do: func(w *credentialWorld) string {
		w.c.tick(w.now)
		r := &w.want
		if r.retry && !r.waiting(w.now) {
			r.retry = false
			if w.demand && !r.refused {
				r.demand(w.now)
			}
		}
		if r.set && r.valid && r.reason == "" && !r.refused && !r.waiting(w.now) && !w.now.Before(r.renewAt) {
			r.request("renew")
		}
		return ""
	}},
	{name: "advance", do: func(w *credentialWorld) string {
		w.now = w.now.Add(policy.EnrollRetryMin)
		return ""
	}},
	stale("previousAnswer", -1, staleSet("previous")),
	stale("previousRefusal", -1, staleRefuse),
	stale("previousDeferral", -1, staleDefer),
	stale("previousRotation", -1, staleRotate),
	stale("futureAnswer", 1, staleSet("future")),
	stale("futureRefusal", 1, staleRefuse),
	stale("futureDeferral", 1, staleDefer),
	stale("futureRotation", 1, staleRotate),
	// A credential that expires as it arrives answers the request that is out.
	{name: "expiredAnswer", inert: true, can: func(w *credentialWorld) bool { return w.want.reason != "" }, do: func(w *credentialWorld) string {
		err := w.c.SetCredential(exploreRequest(w.want.issued), exploreHeader("expired"), w.now)
		if !errors.Is(err, ErrInvalid) {
			return fmt.Sprintf("an expired credential = %v, want %v", err, ErrInvalid)
		}
		w.note("SetCredential ErrInvalid")
		return ""
	}},
}

// TestCredentialExplore reaches every state of the credential, its outstanding
// request and the enrollment back-off under demand, every answer including the
// ones that must change nothing, a refused status that arrives at once or later,
// also after the credential it answers was replaced or its run ended, a strict
// change, ticks and a clock that moves in steps of EnrollRetryMin.
func TestCredentialExplore(t *testing.T) {
	resetPlatform()
	t.Cleanup(resetPlatform)
	exploreAll(t, exploreWalk[*credentialWorld]{
		start: newCredentialWorld, events: credentialEvents, workers: runtime.GOMAXPROCS(0),
		unchanged: []string{
			"active", "auto", "backgroundActive", "closed", "coord.cancel", "coord.netmapFailed", "coord.ok",
			"coord.registerFailed", "coord.retryAfter", "coord.running", "coord.sess", "coord.stopped", "coord.up",
			"host", "keepWarm", "local", "playback", "regular", "reopen", "routes", "search.epoch", "search.evidence",
			"search.gen", "search.seen", "search.since", "speedWatch", "stages", "state.epoch", "state.facts",
			"state.missUntil", "suspended", "watchMetered", "watches",
			"warm.blockedUntil", "warm.busy", "warm.cancelStart", "warm.closed", "warm.committedUntil", "warm.disabled",
			"warm.graceUntil", "warm.has", "warm.hidden", "warm.lastTick", "warm.likelyUntil", "warm.rebindBy",
			"warm.routes", "warm.stale", "warm.starting", "warm.syncReleasing",
		},
		outcomes: []string{
			"SetCredential ok", "SetCredential ErrStale", "SetCredential ErrInvalid",
			"RefuseCredential ok", "RefuseCredential ErrStale", "DeferCredential ok", "DeferCredential ErrStale",
			"RotateKey ok", "RotateKey ErrStale", "back-off " + policy.EnrollRetryMax.String(),
			"late 401 for the credential in use", "late 401 that no longer counts",
		},
	})
	// The key saturates the deferral count at five.
	for n := 1; n <= 100; n++ {
		if got, want := enrollWait(n), exploreWait(n); got != want {
			t.Fatalf("enrollWait(%d) = %s, want %s", n, got, want)
		}
	}
}
