// Package wakeuptest replays the edges of formal/wakeups/WakeupsEdges.tla on a package's waits: every call from every
// state of the model is made on the code, which must show the model's next state and outcome. Only tests import it.
package wakeuptest

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
)

var (
	edgeBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	edgeEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	done      = regexp.MustCompile(`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`)
	// mechanisms are the values of the model's mech, each replayed by one package's test.
	mechanisms = []string{`"netmap"`, `"change"`, `"store"`, `"link"`, `"expiry"`, `"sweep"`, `"accept"`}
)

type edge struct{ outcome, to string }

// World is one fresh instance of the code a mechanism of the model describes.
type World interface {
	// Do makes call, lets every goroutine block and returns the outcome.
	Do(call string) string
	// See is what the code shows of the model's state: the elements that follow mech, as far as the code shows them.
	See() []string
}

// Seq returns the TLA+ tuple of elements, written without spaces.
func Seq(elements ...string) string { return "<<" + strings.Join(elements, ",") + ">>" }

// Bool returns b as TLA+ writes it.
func Bool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }

// Fields fails when typ has a field that names does not list: a field the replay does not know can carry history that
// the model lacks.
func Fields(t *testing.T, typ reflect.Type, names ...string) {
	t.Helper()
	for i := range typ.NumField() {
		if name := typ.Field(i).Name; !slices.Contains(names, name) {
			t.Fatalf("field audit: %s.%s is not classified", typ.Name(), name)
		}
	}
}

// split returns the elements of a TLA+ tuple written without spaces.
func split(tuple string) []string {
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

// read returns the edges of mech, by state and then by call. TLC lays a long tuple out over several lines. Every state
// it generates but the initial one of each mechanism is an edge, so a skipped one is counted.
func read(t *testing.T, mech string) map[string]map[string]edge {
	t.Helper()
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	graph := map[string]map[string]edge{}
	seen := map[string]bool{}
	chunks := edgeBegin.Split(string(data), -1)[1:]
	for _, chunk := range chunks {
		stop := edgeEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := split(Seq(strings.Join(strings.Fields(chunk[:stop[0]]), "")))
		if len(parts) != 3 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		from, call, to := parts[0], split(parts[1]), parts[2]
		owner := split(from)[0]
		if !slices.Contains(mechanisms, owner) {
			t.Fatalf("no replay test owns the mechanism %s", owner)
		}
		seen[owner] = true
		if owner != strconv.Quote(mech) {
			continue
		}
		key := strings.Join(call[:len(call)-1], ",")
		if graph[from] == nil {
			graph[from] = map[string]edge{}
		}
		if _, ok := graph[from][key]; ok {
			t.Fatalf("state %s has two edges for %s", from, key)
		}
		graph[from][key] = edge{outcome: call[len(call)-1], to: to}
	}
	total := done.FindStringSubmatch(string(data))
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-len(seen) {
		t.Fatalf("printed edges read: %d, TLC generated %s states, %d of them initial", len(chunks), total[1], len(seen))
	}
	return graph
}

// step makes call on w, which the calls of before led to its state, and requires the model's edge of the code. It
// returns the outcome.
func step(t *testing.T, w World, before []string, call string, want edge) string {
	t.Helper()
	outcome, got := w.Do(call), w.See()
	if model := split(want.to)[1 : 1+len(got)]; strconv.Quote(outcome) != want.outcome || !slices.Equal(got, model) {
		t.Fatalf("the code differs from the model: after %q, %s gives %q %v, the model %s %v",
			before, call, outcome, got, want.outcome, model)
	}
	return outcome
}

// Replay makes every call from every state of mech, each on a fresh world that its shortest path led there.
func Replay(t *testing.T, mech, initial string, calls []string, start func(*testing.T) World) {
	t.Helper()
	graph := read(t, mech)
	prefix := map[string][]string{initial: nil}
	order := []string{initial}
	for i := 0; i < len(order); i++ {
		from := order[i]
		for _, call := range calls {
			want, ok := graph[from][call]
			if !ok {
				t.Fatalf("state %s has no edge for %s", from, call)
			}
			synctest.Test(t, func(t *testing.T) {
				w := start(t)
				for _, c := range prefix[from] {
					w.Do(c)
				}
				step(t, w, prefix[from], call, want)
			})
			if t.Failed() {
				t.FailNow()
			}
			if _, ok := prefix[want.to]; !ok {
				prefix[want.to] = append(slices.Clone(prefix[from]), call)
				order = append(order, want.to)
			}
		}
		if len(graph[from]) != len(calls) {
			t.Fatalf("state %s has %d edges, the test drives %d calls: it cannot drive an edge", from, len(graph[from]), len(calls))
		}
	}
	if len(order) != len(graph) {
		t.Fatalf("the model has %d states of %s, the calls reach %d", len(graph), mech, len(order))
	}
	t.Logf("replay: %s states=%d calls-per-state=%d", mech, len(order), len(calls))
}

// Walk makes calls in order on one world, each compared with the model's edge, and returns their outcomes and what the
// code shows at the end. [Replay] tries a call only after the shortest path to a state, so a walk is how a history of
// its own reaches the code.
func Walk(t *testing.T, mech, initial string, start func(*testing.T) World, calls ...string) (outcomes, last []string) {
	t.Helper()
	graph := read(t, mech)
	synctest.Test(t, func(t *testing.T) {
		w := start(t)
		from := initial
		for i, call := range calls {
			want, ok := graph[from][call]
			if !ok {
				t.Fatalf("state %s has no edge for %s", from, call)
			}
			outcomes = append(outcomes, step(t, w, calls[:i], call, want))
			from = want.to
		}
		last = w.See()
	})
	if t.Failed() {
		t.FailNow()
	}
	return outcomes, last
}
