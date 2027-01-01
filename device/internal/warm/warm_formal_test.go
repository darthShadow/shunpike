package warm

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The replay of the engine edges of formal/device_lifecycle/DeviceLifecycleEdges.tla on the controller: every
// controller call from every state that such calls reach is made on the code, which must show the model's next state
// and outcome. The other calls of the model are the Client's, and its replay makes them.

// lifecycleMaxEngines is the bound of formal/device_lifecycle/EdgeEnum.cfg.
const lifecycleMaxEngines = 2

var (
	lifecycleBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	lifecycleEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	lifecycleDone  = regexp.MustCompile(`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`)
)

// lifecycleSplit returns the elements of a TLA+ tuple or record written without spaces.
func lifecycleSplit(value string) []string {
	bracket := 1
	if strings.HasPrefix(value, "<<") {
		bracket = 2
	}
	inner := value[bracket : len(value)-bracket]
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(inner); i++ {
		if strings.HasPrefix(inner[i:], "|->") {
			i += 2
			continue
		}
		switch inner[i] {
		case '<', '[', '{':
			depth++
		case '>', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out, from = append(out, inner[from:i]), i+1
			}
		}
	}
	return append(out, inner[from:])
}

// lifecycleKey names a state whatever order TLC prints its fields in.
func lifecycleKey(state map[string]string) string {
	fields := make([]string, 0, len(state))
	for k, v := range state {
		fields = append(fields, k+"="+v)
	}
	slices.Sort(fields)
	return strings.Join(fields, " ")
}

type lifecycleEdge struct{ outcome, to string }

type lifecycleGraph struct {
	edges  map[string]map[string]lifecycleEdge // by state, then by call "name parameter"
	states map[string]map[string]string        // the fields of each state
}

// lifecycleClientCalls are the calls of the engine part that the controller does not take.
var lifecycleClientCalls = []string{"Credential", "Send", "Reply401", "ReplyStop"}

// lifecycleShown names what a controller can show of a state: every field but the Client's own.
func lifecycleShown(state map[string]string) string {
	shown := maps.Clone(state)
	for _, name := range []string{"coord", "cred", "stopped", "req", "cur", "old"} {
		delete(shown, name)
	}
	return lifecycleKey(shown)
}

// lifecycleRead reads the edges of one part of the model. TLC lays a long edge out over several lines. Every state it
// generates but the three initial ones is an edge, so a skipped one is counted.
func lifecycleRead(t *testing.T, part string) lifecycleGraph {
	t.Helper()
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	g := lifecycleGraph{edges: map[string]map[string]lifecycleEdge{}, states: map[string]map[string]string{}}
	state := func(record string) (string, map[string]string) {
		fields := map[string]string{}
		for _, f := range lifecycleSplit(record) {
			name, value, _ := strings.Cut(f, "|->")
			fields[name] = value
		}
		return lifecycleKey(fields), fields
	}
	chunks := lifecycleBegin.Split(string(data), -1)[1:]
	for _, chunk := range chunks {
		stop := lifecycleEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := lifecycleSplit("<<" + strings.Join(strings.Fields(chunk[:stop[0]]), "") + ">>")
		if len(parts) != 3 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		from, fields := state(parts[0])
		if fields["part"] != strconv.Quote(part) {
			continue
		}
		call := lifecycleSplit(parts[1])
		for i := range call {
			call[i] = strings.Trim(call[i], `"`)
		}
		if slices.Contains(lifecycleClientCalls, call[0]) {
			continue
		}
		to, toFields := state(parts[2])
		g.states[from], g.states[to] = fields, toFields
		key := call[0] + " " + call[1]
		if g.edges[from] == nil {
			g.edges[from] = map[string]lifecycleEdge{}
		}
		if _, ok := g.edges[from][key]; ok {
			t.Fatalf("state %s has two edges for %s", from, key)
		}
		g.edges[from][key] = lifecycleEdge{outcome: call[2], to: to}
	}
	total := lifecycleDone.FindStringSubmatch(string(data))
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-3 {
		t.Fatalf("printed edges read: %d, TLC generated %s states, 3 of them initial", len(chunks), total[1])
	}
	return g
}

// lifecycleWorld is one fresh instance of the code that a part of the model describes.
type lifecycleWorld interface {
	// full reports that the model's bound, not the code, refuses call here; the call is then not made.
	full(call string) bool
	// do makes call, lets every goroutine block and returns the outcome.
	do(call string) string
	// see is what the code shows of the model's state.
	see() map[string]string
	// terminal reports that the instance has closed and every call of it has returned.
	terminal() bool
}

// lifecycleReplay makes every call from every state, each on a fresh world that its shortest path led there.
func lifecycleReplay(t *testing.T, g lifecycleGraph, initial map[string]string, calls []string, start func(*testing.T) lifecycleWorld) {
	t.Helper()
	root := lifecycleKey(initial)
	prefix := map[string][]string{root: nil}
	order := []string{root}
	for i := 0; i < len(order); i++ {
		from := order[i]
		for _, call := range calls {
			want, ok := g.edges[from][call]
			if !ok {
				t.Fatalf("state %s has no edge for %s", from, call)
			}
			synctest.Test(t, func(t *testing.T) {
				w := start(t)
				for _, c := range prefix[from] {
					w.do(c)
				}
				outcome := "full"
				switch {
				case want.outcome != "full":
					outcome = w.do(call)
				case !w.full(call):
					t.Fatalf("after %q, the code is below the model's bound at %s", prefix[from], call)
				}
				got := w.see()
				for field, value := range got {
					if model := g.states[want.to][field]; model != value {
						t.Fatalf("the code differs from the model: after %q, %s gives %s=%s, the model %s (code %v)",
							prefix[from], call, field, value, model, got)
					}
				}
				if outcome != want.outcome {
					t.Fatalf("the code differs from the model: after %q, %s gives %q, the model %q", prefix[from], call, outcome, want.outcome)
				}
				if _, end := g.edges[want.to]["Terminal -"]; end != w.terminal() {
					t.Fatalf("after %q then %s: terminal in the model: %v, in the code: %v", prefix[from], call, end, w.terminal())
				}
			})
			if t.Failed() {
				t.FailNow()
			}
			if _, ok := prefix[want.to]; !ok {
				prefix[want.to] = append(slices.Clone(prefix[from]), call)
				order = append(order, want.to)
			}
		}
		driven := len(calls)
		if _, ok := g.edges[from]["Terminal -"]; ok {
			driven++
		}
		if len(g.edges[from]) != driven {
			t.Fatalf("state %s has %d edges, the test drives %d: it cannot drive an edge", from, len(g.edges[from]), driven)
		}
	}
	// A state that only the Client's calls reach shows the controller one that its own calls reach, unless a status
	// stopped the Client: that changes what the controller is told of demand, which the Client's replay drives.
	reached := map[string]bool{}
	for _, state := range order {
		reached[lifecycleShown(g.states[state])] = true
	}
	for state, fields := range g.states {
		if fields["stopped"] == "FALSE" && !reached[lifecycleShown(fields)] {
			t.Fatalf("the calls reach no state that shows the controller %s", state)
		}
	}
	t.Logf("replay: states=%d calls-per-state=%d", len(order), len(calls))
}

func lifecycleBool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }

// lifecycleControllerFields says how the replay accounts for each field of Controller: "modeled" is a variable of the
// model, "derived" follows from those, "ignored" holds no state, and "fixed" never changes under the calls the model
// makes.
var lifecycleControllerFields = map[string]string{
	"closed": "modeled", "has": "modeled", "held": "modeled", "retryAt": "modeled", "stale": "modeled",
	"startFailed": "modeled", "starting": "modeled", "syncReleasing": "modeled",
	"busy": "derived", "cancelStart": "derived", "gen": "derived", "sess": "derived",
	"cfg": "ignored", "idle": "ignored", "mu": "ignored", "now": "ignored",
	"blockedUntil": "fixed", "committedUntil": "fixed", "disabled": "fixed", "eligible": "fixed", "graceUntil": "fixed",
	"hidden": "fixed", "lastTick": "fixed", "likelyUntil": "fixed", "passive": "fixed", "rebindBy": "fixed", "routes": "fixed",
}

// lifecycleFixed returns the values of the fields of the struct at v that classes calls fixed. A field that classes
// does not list fails the test: it can carry history that the model lacks.
func lifecycleFixed(t *testing.T, v any, classes map[string]string) string {
	t.Helper()
	s := reflect.ValueOf(v).Elem()
	var out strings.Builder
	for i := range s.NumField() {
		name := s.Type().Field(i).Name
		switch classes[name] {
		case "fixed":
			fmt.Fprintf(&out, "%s=%v;", name, s.Field(i))
		case "modeled", "derived", "ignored":
		default:
			t.Fatalf("field %s of %s is not classified for the replay", name, s.Type())
		}
	}
	if s.NumField() != len(classes) {
		t.Fatalf("%s has %d fields, the replay classifies %d", s.Type(), s.NumField(), len(classes))
	}
	return out.String()
}

type lifecycleEngine struct{ w *lifecycleWarm }

func (lifecycleEngine) CloseIdle()      {}
func (lifecycleEngine) Rebind()         {}
func (lifecycleEngine) Confirmed() bool { return true }

// Close returns when the test lets it.
func (e lifecycleEngine) Close() error {
	c := &lifecycleClose{release: make(chan struct{})}
	e.w.mu.Lock()
	e.w.closes = append(e.w.closes, c)
	e.w.mu.Unlock()
	<-c.release
	return nil
}

// lifecycleClose is one Close that has not returned. awaited says that a caller waits for it.
type lifecycleClose struct {
	release chan struct{}
	awaited bool
}

// lifecycleWarm is one Controller whose starts and closes return when the test lets them.
type lifecycleWarm struct {
	t        *testing.T
	c        *Controller[lifecycleEngine]
	clock    atomic.Int64 // nanoseconds after t0
	fixed    string
	returned atomic.Bool // a Close of the controller has returned

	mu     sync.Mutex
	start  chan bool // takes the result of the start under way; nil with none
	gen    int64     // the generation that start began on
	closes []*lifecycleClose
}

func newLifecycleWarm(t *testing.T) lifecycleWorld {
	w := &lifecycleWarm{t: t}
	w.c = New(Config[lifecycleEngine]{
		// The start does not watch its context, as an engine start may not.
		Start: func(context.Context) (lifecycleEngine, error) {
			result := make(chan bool)
			gen := w.c.Generation()
			w.mu.Lock()
			w.start, w.gen = result, gen
			w.mu.Unlock()
			if !<-result {
				return lifecycleEngine{}, errors.New("no engine")
			}
			return lifecycleEngine{w: w}, nil
		},
		Now: func() time.Time { return t0.Add(time.Duration(w.clock.Load())) },
	})
	w.fixed = lifecycleFixed(t, w.c, lifecycleControllerFields)
	t.Cleanup(func() {
		go w.c.Close()
		synctest.Wait()
		for w.finish(true, false) || w.release(true) || w.release(false) {
		}
	})
	return w
}

// finish ends the start under way, and reports whether there was one.
func (w *lifecycleWarm) finish(wait, ok bool) bool {
	w.mu.Lock()
	start := w.start
	w.start = nil
	w.mu.Unlock()
	if start == nil {
		return false
	}
	start <- ok
	if wait {
		synctest.Wait()
	}
	return true
}

// release lets the oldest Close of that kind return, and reports whether there was one.
func (w *lifecycleWarm) release(awaited bool) bool {
	w.mu.Lock()
	i := slices.IndexFunc(w.closes, func(c *lifecycleClose) bool { return c.awaited == awaited })
	if i < 0 {
		w.mu.Unlock()
		return false
	}
	c := w.closes[i]
	w.closes = slices.Delete(w.closes, i, i+1)
	w.mu.Unlock()
	close(c.release)
	synctest.Wait()
	return true
}

// pending reports whether a start is under way, and how many closes of each kind have not returned.
func (w *lifecycleWarm) pending() (start bool, awaited, alone int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.closes {
		if c.awaited {
			awaited++
		} else {
			alone++
		}
	}
	return w.start != nil, awaited, alone
}

func (w *lifecycleWarm) engine() string {
	w.mu.Lock()
	gen := w.gen
	w.mu.Unlock()
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	switch {
	case w.c.has && w.c.stale:
		return "stale"
	case w.c.has:
		return "running"
	case w.c.starting && w.c.gen == gen:
		return "starting"
	case w.c.starting:
		return "replaced"
	}
	return "none"
}

// made runs f on its own goroutine and reports whether it returned once every goroutine blocked. The closes it
// entered are marked as awaited, or not, by kind.
func (w *lifecycleWarm) made(f func(), awaited func(returned bool) bool) (entered int) {
	w.mu.Lock()
	before := slices.Clone(w.closes)
	w.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	synctest.Wait()
	returned := false
	select {
	case <-done:
		returned = true
	default:
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.closes {
		if !slices.Contains(before, c) {
			c.awaited = awaited(returned)
			entered++
		}
	}
	return entered
}

func (w *lifecycleWarm) full(string) bool {
	start, awaited, alone := w.pending()
	return !start && w.engine() == "none" && awaited+alone == lifecycleMaxEngines
}

func (w *lifecycleWarm) do(call string) string {
	name, _, _ := strings.Cut(call, " ")
	starting, awaited, alone := w.pending()
	blocked := func(returned bool) bool { return !returned }
	always := func(bool) bool { return true }
	switch name {
	case "Hold":
		w.c.MarkHeld(true)
	case "Unhold":
		w.c.MarkHeld(false)
	case "MarkStale":
		w.c.MarkStale()
	case "RetryDue":
		w.clock.Add(int64(StartRetry))
	case "Reconcile", "Restart":
		f := w.c.Reconcile
		if name == "Restart" {
			f = w.c.Restart
		}
		entered := w.made(f, blocked)
		started, nowAwaited, _ := w.pending()
		switch {
		case name == "Restart" && starting:
			return "replaced"
		case entered > 0 && nowAwaited > awaited:
			return "sync"
		case entered > 0:
			return "async"
		case started && !starting:
			return "start"
		}
		return "idle"
	case "StartOk":
		if !starting {
			return "none"
		}
		if w.made(func() { w.finish(false, true) }, always) > 0 {
			return "discard"
		}
		return "kept"
	case "StartErr":
		if !starting {
			return "none"
		}
		current := w.engine() == "starting"
		w.made(func() { w.finish(false, false) }, always)
		switch started, _, _ := w.pending(); {
		case current:
			return "failed"
		case started:
			return "start"
		}
		return "idle"
	case "CloseSync":
		if !w.release(true) {
			return "none"
		}
		if started, _, _ := w.pending(); started && !starting {
			return "start"
		}
		return "idle"
	case "CloseAsync":
		if alone == 0 {
			return "none"
		}
		w.release(false)
	case "Close":
		w.c.mu.Lock()
		closed := w.c.closed
		w.c.mu.Unlock()
		// Nobody counts the release that Close makes, though Close runs it itself.
		w.made(func() {
			w.c.Close()
			w.returned.Store(true)
		}, func(bool) bool { return false })
		if closed {
			return "again"
		}
		return "closed"
	default:
		w.t.Fatalf("the model has a call that the replay does not know: %s", call)
	}
	return "-"
}

func (w *lifecycleWarm) see() map[string]string {
	if now := lifecycleFixed(w.t, w.c, lifecycleControllerFields); now != w.fixed {
		w.t.Fatalf("a fixed field changed: %s, was %s", now, w.fixed)
	}
	eng := w.engine()
	_, awaited, alone := w.pending()
	now := t0.Add(time.Duration(w.clock.Load()))
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	return map[string]string{
		"held":   lifecycleBool(w.c.held),
		"closed": lifecycleBool(w.c.closed),
		"eng":    strconv.Quote(eng),
		"sync":   strconv.Itoa(awaited),
		"async":  strconv.Itoa(alone),
		"rel":    strconv.Itoa(w.c.syncReleasing),
		"retry":  lifecycleBool(now.Before(w.c.retryAt)),
		"failed": lifecycleBool(w.c.startFailed),
	}
}

func (w *lifecycleWarm) terminal() bool { return w.returned.Load() }

func TestLifecycleReplayWarm(t *testing.T) {
	g := lifecycleRead(t, "engine")
	calls := []string{"Hold -", "Unhold -", "MarkStale -", "Reconcile -", "Restart -", "StartOk -", "StartErr -",
		"CloseSync -", "CloseAsync -", "Close -", "RetryDue -"}
	initial := map[string]string{"part": `"engine"`, "held": "FALSE", "closed": "FALSE", "eng": `"none"`, "sync": "0",
		"async": "0", "rel": "0", "retry": "FALSE", "failed": "FALSE", "coord": `"none"`, "cred": "TRUE",
		"stopped": "FALSE", "req": `"none"`, "cur": "FALSE", "old": "FALSE"}
	lifecycleReplay(t, g, initial, calls, newLifecycleWarm)
}
