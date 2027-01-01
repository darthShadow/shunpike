package device

// The ties of formal/coordclient to coordLoop: a replay of the model's steps on the loops of a Client, and a recorded
// run. A test holds each run's loop at each of the model's places: "call" in Coordinate, "failed" as it is about to
// read its context, "checked" after it read it live and before it takes the lock, "sleep" in its back-off and "gone".

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/engine/coordclient"
)

// coordGenRuns is the model's Runs.
const coordGenRuns = 2

// coordGenWait is the Retry-After the service asks of run g: longer than any back-off, and its own.
func coordGenWait(g int) time.Duration { return time.Duration(35+10*g) * time.Second }

// coordGenBackoff is the wait before attempt n+1 of a run without a Retry-After: 1, 2, 4, 8, 16 and from then on 30 s.
func coordGenBackoff(n int) time.Duration {
	waits := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second}
	return waits[min(n, len(waits))-1]
}

// coordGenRun is one coordination run with the loop the test drives.
type coordGenRun struct {
	gen      int64  // the Client's generation
	at       string // the model's name for where the loop is
	asked    time.Duration
	backoffs int // the back-offs the loop has started
	parked   chan string
	release  chan struct{}
	closed   chan struct{}
	done     chan struct{}
	stop     context.CancelFunc
}

func (run *coordGenRun) park(at string) {
	select {
	case run.parked <- at:
	case <-run.closed:
		return
	}
	select {
	case <-run.release:
	case <-run.closed:
	}
}

// coordGenContext holds the loop around the read of its context that follows a failed registration.
type coordGenContext struct {
	context.Context
	run    *coordGenRun
	failed bool
}

func (c *coordGenContext) Err() error {
	if !c.failed {
		return c.Context.Err()
	}
	c.failed = false
	c.run.park("failed")
	err := c.Context.Err()
	if err == nil {
		c.run.park("checked")
	}
	return err
}

// coordGenSession fails every registration when the test lets it.
type coordGenSession struct{ *fakeSession }

func (s coordGenSession) Coordinate(ctx context.Context, _ coordclient.Options) error {
	c, ok := ctx.(*coordGenContext)
	if !ok {
		return errors.New("an unexpected coordination run")
	}
	c.run.park("call")
	c.failed = true
	return errors.New("registration refused")
}

// coordGenWorld is one Client with its coordination runs.
type coordGenWorld struct {
	t    *testing.T
	r    *rig
	runs map[int]*coordGenRun
	gen  int // the model's current run
}

// newCoordGenWorld is a Client with run 1 at its first registration. It runs in a synctest bubble.
func newCoordGenWorld(t *testing.T) *coordGenWorld {
	t.Helper()
	r := newRig(t, nil)
	r.holdCoord = true
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	synctest.Wait()
	r.c.sleep = func(ctx context.Context, d time.Duration) bool {
		if c, ok := ctx.(*coordGenContext); ok {
			c.run.asked = d
			c.run.park("sleep")
		} else {
			<-ctx.Done()
		}
		return ctx.Err() == nil
	}
	w := &coordGenWorld{t: t, r: r, runs: map[int]*coordGenRun{}}
	w.startRun()
	return w
}

// startRun replaces the current run as a new host or credential does. The Client's own loop of the new generation
// stays in a registration that is never answered; the test's loop runs beside it under the same generation and ends
// with it.
func (w *coordGenWorld) startRun() {
	w.t.Helper()
	c := w.r.c
	idle := &fakeSession{r: w.r, coordHold: make(chan struct{})}
	ctx, stop := context.WithCancel(context.Background())
	c.mu.Lock()
	c.startCoordLocked(idle)
	gen, cancel := c.coord.gen, c.coord.cancel
	if cancel == nil {
		c.mu.Unlock()
		stop()
		w.t.Fatal("the Client started no coordination run")
	}
	c.coord.cancel = func() { cancel(); stop() }
	c.mu.Unlock()
	w.gen++
	run := &coordGenRun{gen: gen, parked: make(chan string), release: make(chan struct{}), closed: make(chan struct{}), done: make(chan struct{}), stop: stop}
	w.runs[w.gen] = run
	go func() {
		defer close(run.done)
		c.coordLoop(&coordGenContext{Context: ctx, run: run}, gen, coordGenSession{idle}, coordclient.Options{})
	}()
	w.next(run)
}

func (w *coordGenWorld) close() {
	for _, run := range w.runs {
		run.stop()
		close(run.closed)
		<-run.done
	}
}

// next waits until run's loop is at its next place.
func (w *coordGenWorld) next(run *coordGenRun) {
	w.t.Helper()
	select {
	case run.at = <-run.parked:
	case <-run.done:
		run.at = "gone"
	case <-time.After(10 * time.Second):
		w.t.Fatalf("the loop of generation %d did not move on from %q", run.gen, run.at)
	}
}

func (w *coordGenWorld) at(g int) string {
	if run := w.runs[g]; run != nil {
		return run.at
	}
	return "none"
}

func (w *coordGenWorld) slot() string {
	w.r.c.mu.Lock()
	defer w.r.c.mu.Unlock()
	if w.r.c.coord.retryAfter != 0 {
		return "set"
	}
	return "none"
}

// do makes one call of the model on the Client and returns its outcome.
func (w *coordGenWorld) do(call coordGenCall) string {
	w.t.Helper()
	if call.name == "DevReplace" {
		w.startRun()
		return "ok"
	}
	run := w.runs[call.run]
	if run == nil {
		w.t.Fatalf("%v: run %d has not started", call, call.run)
	}
	switch call.name {
	case "DevStatus", "DevStatusNoWait":
		var asked time.Duration
		if call.name == "DevStatus" {
			asked = coordGenWait(call.run)
		}
		w.r.c.onCoordResult(run.gen, coordclient.Result{Op: "register", Code: 429, Err: errors.New("registration: HTTP 429"), RetryAfter: asked})
		return "ok"
	case "DevFail", "DevCheck", "DevWake", "DevTake":
		run.release <- struct{}{}
		w.next(run)
	default:
		w.t.Fatalf("unknown call %v", call)
	}
	if call.name != "DevTake" {
		return "ok"
	}
	if run.at != "sleep" {
		return "exit"
	}
	run.backoffs++
	switch run.asked {
	case coordGenWait(call.run):
		return "asked"
	case coordGenBackoff(run.backoffs):
		return "backoff"
	}
	return "waits " + run.asked.String()
}

// coordGenCall is one call of the model: an event without its outcome.
type coordGenCall struct {
	name string
	run  int // 1 or 2, or 0 for DevReplace
}

type coordGenEdge struct {
	call    coordGenCall
	outcome string
	to      int
}

type coordGenGraph struct {
	states []string
	ids    map[string]int
	edges  [][]coordGenEdge
}

var (
	coordGenBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	coordGenEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	coordGenDone  = regexp.MustCompile(`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`)
)

// coordGenInit is the device part's initial state as TLC prints it.
const coordGenInit = `<<"device","top","x","-",FALSE,FALSE,"-","-",FALSE,"x",FALSE,"x",FALSE,0,1,<<"call","none">>,"none",FALSE>>`

// coordGenVars is the number of variables in a state.
const coordGenVars = 18

// coordGenSplit returns the elements of a TLA+ tuple written without spaces.
func coordGenSplit(tuple string) []string {
	inner := strings.TrimSuffix(strings.TrimPrefix(tuple, "<<"), ">>")
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(inner); i++ {
		switch {
		case strings.HasPrefix(inner[i:], "<<"):
			depth, i = depth+1, i+1
		case strings.HasPrefix(inner[i:], ">>"):
			depth, i = depth-1, i+1
		case inner[i] == ',' && depth == 0:
			out, from = append(out, inner[from:i]), i+1
		}
	}
	return append(out, inner[from:])
}

func coordGenTuple(elements []string) string { return "<<" + strings.Join(elements, ",") + ">>" }

func (g *coordGenGraph) id(state string) int {
	if id, ok := g.ids[state]; ok {
		return id
	}
	g.ids[state] = len(g.states)
	g.states = append(g.states, state)
	g.edges = append(g.edges, nil)
	return len(g.states) - 1
}

// readCoordGenGraph reads TLC's printed edges: the variables, the event and the variables after it. TLC lays a long
// tuple out over several lines. Every state it generates but the two initial ones is an edge, so a skipped one is
// counted.
func readCoordGenGraph(t *testing.T, path string) *coordGenGraph {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	g := &coordGenGraph{ids: map[string]int{}}
	chunks := coordGenBegin.Split(text, -1)[1:]
	for _, chunk := range chunks {
		stop := coordGenEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := coordGenSplit("<<" + strings.Join(strings.Fields(chunk[:stop[0]]), "") + ">>")
		if len(parts) != 2*coordGenVars+1 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		from, to := g.id(coordGenTuple(parts[:coordGenVars])), g.id(coordGenTuple(parts[coordGenVars+1:]))
		event := coordGenSplit(parts[coordGenVars])
		if len(event) != 3 {
			t.Fatalf("cannot read the event %q", parts[coordGenVars])
		}
		call := coordGenCall{name: strings.Trim(event[0], `"`)}
		if strings.HasPrefix(call.name, "Dev") && call.name != "DevReplace" {
			if call.run, err = strconv.Atoi(event[1]); err != nil {
				t.Fatalf("cannot read the event %q: %v", parts[coordGenVars], err)
			}
		}
		// The client part's calls are not read here, and its ListingChanges differ only in their argument.
		if strings.HasPrefix(call.name, "Dev") && slices.ContainsFunc(g.edges[from], func(e coordGenEdge) bool { return e.call == call }) {
			t.Fatalf("state %s has two edges for %v", g.states[from], call)
		}
		g.edges[from] = append(g.edges[from], coordGenEdge{call: call, outcome: strings.Trim(event[2], `"`), to: to})
	}
	total := coordGenDone.FindStringSubmatch(text)
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-2 {
		t.Fatalf("printed edges read: %d, TLC generated %s states, two of them initial", len(chunks), total[1])
	}
	return g
}

// prefixes returns the states reachable from start, nearest first, and a shortest way to each.
func (g *coordGenGraph) prefixes(start int) ([]int, map[int][]coordGenEdge) {
	order, ways := []int{start}, map[int][]coordGenEdge{start: nil}
	for i := 0; i < len(order); i++ {
		for _, e := range g.edges[order[i]] {
			if _, ok := ways[e.to]; !ok {
				ways[e.to] = append(slices.Clone(ways[order[i]]), e)
				order = append(order, e.to)
			}
		}
	}
	return order, ways
}

// coordGenCalls returns every call the test can make from a state of the device part. It is the test's own account of
// what can happen, so that a step missing from the edges shows.
func coordGenCalls(v []string) []coordGenCall {
	gen, run := v[14], coordGenSplit(v[15])
	var calls []coordGenCall
	for i, at := range run {
		g := i + 1
		if at == `"none"` {
			continue
		}
		calls = append(calls, coordGenCall{"DevStatus", g}, coordGenCall{"DevStatusNoWait", g})
		if name := map[string]string{`"call"`: "DevFail", `"failed"`: "DevCheck", `"checked"`: "DevTake", `"sleep"`: "DevWake"}[at]; name != "" {
			calls = append(calls, coordGenCall{name, g})
		}
	}
	if gen != strconv.Itoa(coordGenRuns) {
		calls = append(calls, coordGenCall{name: "DevReplace"})
	}
	return calls
}

// matches reports whether the Client shows state, with the rest of what it shows.
func (w *coordGenWorld) matches(state string) (string, bool) {
	v := coordGenSplit(state)
	run := make([]string, coordGenRuns)
	for i := range run {
		run[i] = strconv.Quote(w.at(i + 1))
	}
	gen, at, slot := strconv.Itoa(w.gen), coordGenTuple(run), strconv.Quote(w.slot())
	// foreign says that a replaced run touched the slot, which the Client shows only as the slot it left.
	return fmt.Sprintf("gen %s, run %s, slot %s", gen, at, slot), v[14] == gen && v[15] == at && v[16] == slot && v[17] == "FALSE"
}

// coordGenEdgeRun drives a new Client along way and makes the edge e from the state way leads to. It must show the
// model's outcome and state after every step. It returns the number of steps, and runs in a synctest bubble.
func coordGenEdgeRun(t *testing.T, g *coordGenGraph, way []coordGenEdge, e coordGenEdge) int {
	t.Helper()
	w := newCoordGenWorld(t)
	defer w.close()
	if got, ok := w.matches(coordGenInit); !ok {
		t.Fatalf("a new Client shows %s, which is not the model's initial state", got)
	}
	var made []coordGenCall
	for _, step := range append(slices.Clone(way), e) {
		made = append(made, step.call)
		if got := w.do(step.call); got != step.outcome {
			t.Fatalf("after %v: outcome %s, the model has %s", made, got, step.outcome)
		}
		if got, ok := w.matches(g.states[step.to]); !ok {
			t.Fatalf("after %v:\nthe Client shows %s\nthe model has    %s", made, got, g.states[step.to])
		}
	}
	return len(made)
}

// coordStateFields says how the replay sees each field of coordState. A field added to coordState must be added here,
// after deciding whether coordLoop's back-off needs it.
var coordStateFields = map[string]string{
	"gen": "gen", "since": "gen: a run keeps the generation it started at", "cancel": "DevReplace", "retryAfter": "slot",
	"running": "read by onEngineChanged and ensureCoordination", "sess": "the same", "ok": "a run that succeeded",
	"up": "a run that succeeded", "stopped": "a refusal", "registerFailed": "the search's evidence",
	"netmapFailed": "the search's evidence",
}

// TestCoordinationReplay makes every call from every state of the model's device part on a Client's coordination
// loops, each on a new Client that a shortest way led there. It must show the model's outcome and next state.
func TestCoordinationReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	typ, names := reflect.TypeFor[coordState](), map[string]bool{}
	for i := range typ.NumField() {
		names[typ.Field(i).Name] = true
		if coordStateFields[typ.Field(i).Name] == "" {
			t.Fatalf("coordState.%s is not classified: decide whether coordLoop's back-off reads it, and see it in the model if so", typ.Field(i).Name)
		}
	}
	for name := range coordStateFields {
		if !names[name] {
			t.Fatalf("coordState has no field %s", name)
		}
	}

	g := readCoordGenGraph(t, path)
	total := 0
	for id, state := range g.states {
		v := coordGenSplit(state)
		if v[0] != `"device"` {
			continue
		}
		calls := coordGenCalls(v)
		for _, c := range calls {
			if !slices.ContainsFunc(g.edges[id], func(e coordGenEdge) bool { return e.call == c }) {
				t.Fatalf("state %s has no edge for %v", state, c)
			}
		}
		if len(g.edges[id]) != len(calls) {
			t.Fatalf("state %s has edges for %d calls and the test knows %d", state, len(g.edges[id]), len(calls))
		}
		total += len(calls)
	}

	start, ok := g.ids[coordGenInit]
	if !ok {
		t.Fatalf("the edges do not start at %s", coordGenInit)
	}
	order, ways := g.prefixes(start)
	edges, steps := 0, 0
	for _, from := range order {
		for _, e := range g.edges[from] {
			synctest.Test(t, func(t *testing.T) { steps += coordGenEdgeRun(t, g, ways[from], e) })
			if t.Failed() {
				return
			}
			edges++
		}
	}
	if edges != total {
		t.Fatalf("%d edges cannot be reached from a new Client", total-edges)
	}
	t.Logf("%d edges of the device part, each made on a new Client after a shortest way to its state: %d steps", edges, steps)
}

// TestCoordinationTraces records one run of a Client's coordination for formal/coordclient: a run replaced between
// reading its context and taking the lock, and its successor's back-off.
func TestCoordinationTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: scripts/verify-formal.sh runs this test")
	}
	const planned = 10 // TraceRetryAfter.cfg has the same number
	var events []string
	synctest.Test(t, func(t *testing.T) {
		w := newCoordGenWorld(t)
		defer w.close()
		for _, c := range []coordGenCall{
			{"DevFail", 1}, {"DevCheck", 1}, {name: "DevReplace"}, {"DevStatus", 2}, {"DevStatus", 1}, {"DevTake", 1},
			{"DevFail", 2}, {"DevCheck", 2}, {"DevTake", 2}, {"DevWake", 2},
		} {
			w.do(c)
			run := c.run
			if run == 0 {
				run = w.gen
			}
			events = append(events, fmt.Sprintf("<<%q, %d, %q, %q>>", c.name, run, w.slot(), w.at(run)))
		}
	})
	if len(events) != planned {
		t.Fatalf("the run showed %d events, want %d: %v", len(events), planned, events)
	}
	out := filepath.Join(dir, "TraceRetryAfter")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n" + strings.Join(events, ",\n") + "\n>>\n====\n"
	if err := os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded %v", events)
}
