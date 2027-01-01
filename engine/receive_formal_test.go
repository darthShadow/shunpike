package engine

// The engine part of formal/receive_lifecycle on this package: the packet conn's receive workers against its
// subscription, Close and the packet permission. TestReceiveReplay takes every edge of the model on the real code, and
// TestReceiveTraces records random runs of the code for the model to accept. scripts/verify-formal.sh runs both.

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"
)

const (
	// receiveWorkers and receiveBatch are the model's NW and MaxBatch.
	receiveWorkers = 2
	receiveBatch   = 2
	// receiveInitial is the number of initial states of the model: one for the bind, one for the engine and two for
	// the queue.
	receiveInitial = 4
	receiveStart   = `<<<<<<"read",0>>,<<"read",0>>>>,"none","open","open",FALSE,FALSE>>`
)

// The goroutines of one world that run the code under test.
const (
	actorSubscribe = receiveWorkers + iota
	actorUnsubscribe
	actorClose
	receiveActors
)

var errReceive = errors.New("receive failed")

type receiveActor struct {
	goroutine int      // 0 until it starts
	at        string   // where the test holds it: "read", "deliver", "onerr", "bind", or "" when it does not
	left      int      // datagrams left of the batch being delivered
	batch     int      // the size of the last batch a worker read, 0 after an error
	resume    chan int // what a held goroutine goes on with
}

// receiveWorld is one packet conn on a fake bind. Every point where the code waits for the outside is held by the test:
// a receive function, a delivery, an error callback and the bind's Close.
type receiveWorld struct {
	t           *testing.T
	pc          *packetConn
	endpoint    *receiveEndpoint
	free        chan struct{} // closed by stop: nothing is held afterwards
	running     sync.WaitGroup
	permitEnded atomic.Bool
	late        atomic.Bool

	mu          sync.Mutex
	actors      [receiveActors]receiveActor
	unsubscribe func()
	subscribed  bool

	states map[int]string // every goroutine's wait reason, as of the last settle
}

type receiveEndpoint struct{ conn.Endpoint }

type receiveBind struct {
	conn.Bind
	w *receiveWorld
}

func (b receiveBind) BatchSize() int { return receiveBatch }

func (b receiveBind) Close() error {
	b.w.hold(actorClose, "bind", 0)
	return nil
}

func newReceiveWorld(t *testing.T) *receiveWorld {
	w := &receiveWorld{t: t, endpoint: &receiveEndpoint{}, free: make(chan struct{})}
	for i := range w.actors {
		w.actors[i].resume = make(chan int, 1)
	}
	fns := make([]conn.ReceiveFunc, receiveWorkers)
	kinds := make([]receiveKind, receiveWorkers)
	for i := range fns {
		fns[i], kinds[i] = w.receiveFunc(i), receiveUDP4
	}
	permit := func() bool { return !w.permitEnded.Load() }
	w.pc = startPacketConn(receiveBind{w: w}, fns, kinds, nil, nil, permit)
	w.pc.setPeers(map[key.NodePublic]conn.Endpoint{key.NewNode().Public(): w.endpoint})
	w.settle()
	return w
}

// stop lets every goroutine of the world run to its end.
func (w *receiveWorld) stop() {
	close(w.free)
	_ = w.pc.Close()
	w.running.Wait()
}

// hold parks the calling goroutine of actor i until the test resumes it, and returns what it resumes with.
func (w *receiveWorld) hold(i int, at string, left int) (int, bool) {
	a := &w.actors[i]
	w.mu.Lock()
	if a.goroutine == 0 {
		a.goroutine = receiveGoroutine()
	}
	a.at, a.left = at, left
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		a.at = ""
		w.mu.Unlock()
	}()
	select {
	case v := <-a.resume:
		return v, true
	case <-w.free:
		return 0, false
	}
}

// receiveFunc is worker i's receive function. Each datagram of a batch carries the worker and the number of datagrams
// left in the batch, itself included.
func (w *receiveWorld) receiveFunc(i int) conn.ReceiveFunc {
	return func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		n, ok := w.hold(i, "read", 0)
		if !ok || n < 0 {
			return 0, errReceive
		}
		for j := range n {
			slab[2*j], slab[2*j+1] = byte(i), byte(n-j)
			packets[j] = conn.ReceivedPacket{Offset: 2 * j, Size: 2, Endpoint: w.endpoint}
		}
		return n, nil
	}
}

func (w *receiveWorld) deliver(data []byte, _ net.Addr) {
	if w.permitEnded.Load() {
		w.late.Store(true)
	}
	w.hold(int(data[0]), "deliver", int(data[1]))
}

// onErr holds whichever goroutine of the world called it.
func (w *receiveWorld) onErr(error) {
	select {
	case <-w.free:
		return
	default:
	}
	id := receiveGoroutine()
	w.mu.Lock()
	actor := slices.IndexFunc(w.actors[:], func(a receiveActor) bool { return a.goroutine == id })
	w.mu.Unlock()
	if actor < 0 {
		w.t.Error("onErr ran on a goroutine the test does not know")
		return
	}
	w.hold(actor, "onerr", 0)
}

// start runs call on a new goroutine of actor i, which is known before call runs.
func (w *receiveWorld) start(i int, call func()) {
	known := make(chan struct{})
	w.running.Go(func() {
		w.mu.Lock()
		w.actors[i].goroutine = receiveGoroutine()
		w.mu.Unlock()
		close(known)
		call()
	})
	<-known
}

func receiveGoroutine() int {
	var buf [64]byte
	id, err := strconv.Atoi(strings.Fields(string(buf[:runtime.Stack(buf[:], false)]))[1])
	if err != nil {
		panic(err)
	}
	return id
}

var receiveHeader = regexp.MustCompile(`(?m)^goroutine (\d+)[^\[\n]*\[([^\],]+)`)

// receiveStacks returns every goroutine's wait reason, taken at one instant.
func receiveStacks() map[int]string {
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
	states := map[int]string{}
	for _, m := range receiveHeader.FindAllSubmatch(buf[:n], -1) {
		id, _ := strconv.Atoi(string(m[1]))
		states[id] = string(m[2])
	}
	return states
}

// settle waits until every goroutine of the world has exited or waits for another one: the code then does nothing more
// until the test acts. testing/synctest cannot tell this, because a goroutine that waits for a mutex is not durably
// blocked there.
func (w *receiveWorld) settle() {
	w.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		states := receiveStacks()
		quiet := true
		w.mu.Lock()
		for i, a := range w.actors {
			state, alive := states[a.goroutine]
			switch {
			case a.goroutine == 0:
				quiet = quiet && i >= receiveWorkers
			case alive:
				quiet = quiet && (strings.HasPrefix(state, "chan receive") || strings.HasPrefix(state, "select") ||
					strings.HasPrefix(state, "sync.RWMutex.") || strings.HasPrefix(state, "sync.WaitGroup."))
			}
		}
		w.mu.Unlock()
		if quiet {
			w.states = states
			return
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("the packet conn did not settle: %v", states)
		}
		runtime.Gosched()
	}
}

// actor returns what actor i does: whether it started, whether it has exited, whether it waits for the subscription or
// the workers, and where the test holds it.
func (w *receiveWorld) actor(i int) (a receiveActor, started, exited bool, blocked string) {
	w.mu.Lock()
	a = w.actors[i]
	w.mu.Unlock()
	if a.goroutine == 0 {
		return a, false, false, ""
	}
	state, alive := w.states[a.goroutine]
	if strings.HasPrefix(state, "sync.") {
		blocked = state
	}
	return a, true, !alive, blocked
}

// see returns the model's EngKey as TLC prints it, without spaces.
func (w *receiveWorld) see() string {
	var workers [receiveWorkers]string
	for i := range workers {
		a, _, exited, blocked := w.actor(i)
		st, n := a.at, 0
		switch {
		case exited:
			st = "done"
		case blocked != "" && a.batch > 0:
			st, n = "want", a.batch
		case blocked != "":
			st = "errwant"
		case a.at == "deliver":
			n = a.left
		}
		workers[i] = fmt.Sprintf("<<%q,%d>>", st, n)
	}
	sub := "none"
	w.mu.Lock()
	subscribed := w.subscribed
	w.mu.Unlock()
	if a, _, _, _ := w.actor(actorSubscribe); a.at == "onerr" {
		sub = "onerr"
	} else if _, started, exited, _ := w.actor(actorUnsubscribe); started {
		sub = "leaving"
		if exited {
			sub = "gone"
		}
	} else if subscribed {
		sub = "on"
	}
	a, started, exited, blocked := w.actor(actorClose)
	closing := a.at
	switch {
	case !started:
		closing = "open"
	case exited:
		closing = "done"
	case strings.HasPrefix(blocked, "sync.RWMutex."):
		closing = "want"
	case strings.HasPrefix(blocked, "sync.WaitGroup."):
		closing = "wait"
	}
	permit := "open"
	if w.permitEnded.Load() {
		permit = "ended"
	}
	return fmt.Sprintf("<<<<%s>>,%q,%q,%q,%s,%s>>", strings.Join(workers[:], ","), sub, closing, permit,
		strings.ToUpper(strconv.FormatBool(len(w.pc.readErrors) > 0)), strings.ToUpper(strconv.FormatBool(w.late.Load())))
}

// enabled returns the calls the code can take now, each under its name in the model.
func (w *receiveWorld) enabled() map[string]func() {
	calls := map[string]func(){}
	resume := func(i, v int) { w.actors[i].resume <- v }
	for i := range receiveWorkers {
		a, _, exited, blocked := w.actor(i)
		if exited || blocked != "" {
			continue
		}
		switch a.at {
		case "read":
			read := func(batch, v int) {
				w.mu.Lock()
				w.actors[i].batch = batch
				w.mu.Unlock()
				resume(i, v)
			}
			for n := 1; n <= receiveBatch; n++ {
				calls[fmt.Sprintf(`<<"Recv",%d,%d>>`, i+1, n)] = func() { read(n, n) }
			}
			calls[fmt.Sprintf(`<<"RecvErr",%d>>`, i+1)] = func() { read(0, -1) }
		case "deliver":
			calls[fmt.Sprintf(`<<"DeliverReturn",%d>>`, i+1)] = func() { resume(i, 0) }
		case "onerr":
			calls[fmt.Sprintf(`<<"OnErrReturn",%d>>`, i+1)] = func() { resume(i, 0) }
		}
	}
	w.mu.Lock()
	subscribed, unsubscribe := w.subscribed, w.unsubscribe
	w.mu.Unlock()
	sub, _, _, _ := w.actor(actorSubscribe)
	_, unsubscribing, unsubscribed, _ := w.actor(actorUnsubscribe)
	switch {
	case sub.at == "onerr":
		calls[`<<"SubscribeReturn">>`] = func() { resume(actorSubscribe, 0) }
	case !subscribed:
		calls[`<<"Subscribe">>`] = func() {
			w.start(actorSubscribe, func() {
				unsubscribe, ok := w.pc.SubscribePackets(w.deliver, w.onErr)
				w.mu.Lock()
				w.unsubscribe, w.subscribed = unsubscribe, ok
				w.mu.Unlock()
			})
		}
	case !unsubscribing:
		calls[`<<"Unsubscribe">>`] = func() { w.start(actorUnsubscribe, unsubscribe) }
	}
	closer, closing, closed, _ := w.actor(actorClose)
	switch {
	case !closing:
		calls[`<<"Close">>`] = func() { w.start(actorClose, func() { _ = w.pc.Close() }) }
	case closer.at == "onerr":
		calls[`<<"CloseOnErrReturn">>`] = func() { resume(actorClose, 0) }
	case closer.at == "bind":
		calls[`<<"BindCloseReturn">>`] = func() { resume(actorClose, 0) }
	}
	if !w.permitEnded.Load() {
		calls[`<<"PermitEnd">>`] = func() { w.permitEnded.Store(true) }
	}
	if closed && unsubscribed {
		calls[`<<"EngineDone">>`] = func() {}
	}
	return calls
}

// do makes one enabled call, waits for the code to settle and returns the model's outcome and state.
func (w *receiveWorld) do(call string) (outcome, state string) {
	w.t.Helper()
	act := w.enabled()[call]
	if act == nil {
		w.t.Fatalf("the code cannot take %s in %s", call, w.see())
	}
	before := w.pc.Counters()
	act()
	w.settle()
	after := w.pc.Counters()
	switch call {
	case `<<"Subscribe">>`:
		outcome = `"refused"`
		if a, _, _, _ := w.actor(actorSubscribe); a.at == "onerr" {
			outcome = `"ok"`
		}
		w.mu.Lock()
		if w.subscribed {
			outcome = `"ok"`
		}
		w.mu.Unlock()
	case `<<"EngineDone">>`:
		outcome = `"ok"`
	default:
		outcome = fmt.Sprintf("<<%d,%d>>", after.NoEndpointDrops-before.NoEndpointDrops, after.PermitDrops-before.PermitDrops)
	}
	return outcome, w.see()
}

var (
	receiveEdgeBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	receiveEdgeEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	receiveSearched  = regexp.MustCompile(`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`)
)

type receiveEdge struct{ outcome, to string }

// receiveSplit returns the elements of a TLA+ tuple written without spaces.
func receiveSplit(tuple string) []string {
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

// receiveGraph reads the edges of one part, by state and then by call. Every state TLC generates but the initial ones
// is an edge, so a step that prints none is counted.
func receiveGraph(t *testing.T, part string) map[string]map[string]receiveEdge {
	t.Helper()
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	total := receiveSearched.FindSubmatch(data)
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	chunks := receiveEdgeBegin.Split(string(data), -1)[1:]
	if n, err := strconv.Atoi(string(total[1])); err != nil || len(chunks) != n-receiveInitial {
		t.Fatalf("printed edges read: %d, TLC generated %s states, %d of them initial", len(chunks), total[1], receiveInitial)
	}
	graph := map[string]map[string]receiveEdge{}
	for _, chunk := range chunks {
		stop := receiveEdgeEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		edge := receiveSplit("<<" + strings.Join(strings.Fields(chunk[:stop[0]]), "") + ">>")
		if len(edge) != 4 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		if edge[0] != strconv.Quote(part) {
			continue
		}
		from, step, to := edge[1], receiveSplit(edge[2]), edge[3]
		if graph[from] == nil {
			graph[from] = map[string]receiveEdge{}
		}
		if _, ok := graph[from][step[0]]; ok {
			t.Fatalf("state %s has two edges for %s", from, step[0])
		}
		graph[from][step[0]] = receiveEdge{outcome: step[1], to: to}
	}
	return graph
}

// receiveAudit fails on a field of the packet conn that the model and this file have not classified: it could carry
// state that the model lacks.
func receiveAudit(t *testing.T) {
	t.Helper()
	for _, audit := range []struct {
		of     reflect.Type
		fields []string
	}{
		{reflect.TypeFor[packetConn](), []string{
			// The model's state: the subscription, its lock, the stored read error, Close and the workers.
			"subscriber", "subscribing", "readErrors", "closed", "isClosed", "once", "workers", "bind", "permit", "counts",
			// Read or written under mu without deciding which call may run.
			"mu", "peers", "reverse", "relayed", "receiveDatagrams",
			// The relayed-data gate, which drops datagrams before the subscription, and the send path.
			"relayedDataAllowed", "onRelayRefusal", "gso", "writeDeadline", "pool",
		}},
		{reflect.TypeFor[packetSubscription](), []string{"deliver", "onErr"}},
	} {
		for i := range audit.of.NumField() {
			if name := audit.of.Field(i).Name; !slices.Contains(audit.fields, name) {
				t.Fatalf("field audit: %s.%s is not classified", audit.of.Name(), name)
			}
		}
	}
}

// TestReceiveReplay takes every call from every state of the engine part, each on a fresh packet conn that the shortest
// path led there. The code must offer the model's calls and no other, and show its outcome and next state.
func TestReceiveReplay(t *testing.T) {
	receiveAudit(t)
	graph := receiveGraph(t, "engine")
	prefix := map[string][]string{receiveStart: nil}
	order := []string{receiveStart}
	edges := 0
	for i := 0; i < len(order); i++ {
		from := order[i]
		calls := slices.Sorted(maps.Keys(graph[from]))
		if len(calls) == 0 {
			t.Fatalf("the code reached %s by %q, a state the model does not have", from, prefix[from])
		}
		for j, call := range calls {
			want := graph[from][call]
			func() {
				w := newReceiveWorld(t)
				defer w.stop()
				for _, c := range prefix[from] {
					w.do(c)
				}
				if j == 0 {
					enabled := w.enabled()
					for _, c := range calls {
						if enabled[c] == nil {
							t.Fatalf("cannot drive the edge %s of %s, reached by %q", c, from, prefix[from])
						}
					}
					for c := range enabled {
						if _, ok := graph[from][c]; !ok {
							t.Fatalf("missing edge: the code can take %s in %s, reached by %q", c, from, prefix[from])
						}
					}
				}
				if outcome, got := w.do(call); outcome != want.outcome || got != want.to {
					t.Fatalf("the code differs from the model: after %q, %s gives %s %s, the model %s %s",
						prefix[from], call, outcome, got, want.outcome, want.to)
				}
			}()
			if t.Failed() {
				t.FailNow()
			}
			edges++
			if _, ok := prefix[want.to]; !ok {
				prefix[want.to] = append(slices.Clone(prefix[from]), call)
				order = append(order, want.to)
			}
		}
	}
	if len(order) != len(graph) {
		t.Fatalf("the model has %d states of the engine, the calls reach %d", len(graph), len(order))
	}
	t.Logf("replay: engine states=%d edges=%d", len(order), edges)
}

// TestReceiveTraces records seeded random runs of the packet conn as the module that
// formal/receive_lifecycle/TraceEngine.cfg has TLC accept.
func TestReceiveTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: scripts/verify-formal.sh runs this test")
	}
	const planned = 2000 // TraceEngine.cfg has the same number
	rng := rand.New(rand.NewPCG(1, 2))
	entries := make([]string, 0, planned)
	w := newReceiveWorld(t)
	defer func() { w.stop() }()
	for len(entries) < planned {
		calls := slices.Sorted(maps.Keys(w.enabled()))
		call := calls[rng.IntN(len(calls))]
		if call == `<<"EngineDone">>` || rng.IntN(40) == 0 {
			w.stop()
			w = newReceiveWorld(t)
			entries = append(entries, fmt.Sprintf(`<<<<"Reset">>,"ok",%s>>`, w.see()))
			continue
		}
		outcome, state := w.do(call)
		entries = append(entries, fmt.Sprintf("<<%s,%s,%s>>", call, outcome, state))
	}
	out := filepath.Join(dir, "TraceEngine")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n" + strings.Join(entries, ",\n") + "\n>>\n====\n"
	if err := os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), 0o644); err != nil {
		t.Fatal(err)
	}
}
