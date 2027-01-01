package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/memnet"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
	"github.com/darthShadow/shunpike/engine/speedtest"
)

// The replay of the edges of formal/device_lifecycle/DeviceLifecycleEdges.tla on the Client: every call from every
// state of the model's engine, speed test and route parts is made on the code, which must show the model's next
// state and outcome.

const (
	// lifecycleMaxEngines and lifecycleMaxFlight are the bounds of formal/device_lifecycle/EdgeEnum.cfg.
	lifecycleMaxEngines = 2
	lifecycleMaxFlight  = 2
	lifecycleRouteID    = "r1"
)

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

// lifecycleCanon writes a value with the fields of every record in order, whatever order TLC prints them in.
func lifecycleCanon(value string) string {
	if !strings.HasPrefix(value, "[") {
		return value
	}
	fields := lifecycleSplit(value)
	for i, f := range fields {
		name, v, _ := strings.Cut(f, "|->")
		fields[i] = name + "|->" + lifecycleCanon(v)
	}
	slices.Sort(fields)
	return "[" + strings.Join(fields, ",") + "]"
}

// lifecycleFlatten adds the fields of record to into, those of a record inside it as "outer.inner".
func lifecycleFlatten(into map[string]string, prefix, record string) {
	for _, f := range lifecycleSplit(record) {
		name, v, _ := strings.Cut(f, "|->")
		if strings.HasPrefix(v, "[") {
			lifecycleFlatten(into, prefix+name+".", v)
			continue
		}
		into[prefix+name] = v
	}
}

func lifecycleBool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }

// lifecycleState returns the fields of a state, with what the code shows in another form than the model's.
func lifecycleState(record string) map[string]string {
	s := map[string]string{}
	lifecycleFlatten(s, "", record)
	switch s["part"] {
	case `"engine"`:
		wants := s["closed"] == "FALSE" && s["held"] == "TRUE" && s["stopped"] == "FALSE"
		s["wants"] = lifecycleBool(wants)
		s["startFailed"] = lifecycleBool(wants && s["failed"] == "TRUE")
	case `"speed"`:
		registered := 0
		for _, slot := range []string{"s1", "s2"} {
			if s["t."+slot+".phase"] == `"running"` && s["t."+slot+".cancelled"] == "FALSE" {
				registered++
			}
		}
		s["registered"] = strconv.Itoa(registered)
	}
	return s
}

type lifecycleEdge struct{ outcome, to string }

type lifecycleGraph struct {
	edges  map[string]map[string]lifecycleEdge // by state, then by call "name parameter"
	states map[string]map[string]string        // the fields of each state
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
		from, to := lifecycleCanon(parts[0]), lifecycleCanon(parts[2])
		fields := lifecycleState(from)
		if fields["part"] != strconv.Quote(part) {
			continue
		}
		g.states[from], g.states[to] = fields, lifecycleState(to)
		call := lifecycleSplit(parts[1])
		for i := range call {
			call[i] = strings.Trim(call[i], `"`)
		}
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
func lifecycleReplay(t *testing.T, part, initial string, calls []string, start func(*testing.T) lifecycleWorld) {
	t.Helper()
	g := lifecycleRead(t, part)
	root := lifecycleCanon(initial)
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
	if len(order) != len(g.edges) {
		t.Fatalf("the model has %d states of %s, the calls reach %d", len(g.edges), part, len(order))
	}
	t.Logf("replay: %s states=%d calls-per-state=%d", part, len(order), len(calls))
}

// lifecycleClientFields says how the replay accounts for each field of Client: "modeled" is a variable of the model,
// "derived" follows from those or from the calls that set the replay up, "ignored" holds what no property of the
// model reads, and "fixed" never changes under the calls the model makes. costGen and platSeq follow the SetPlatform
// calls that the replay's Deliver hands on: the model's cost generation is the process's, which each test records as
// it starts.
var lifecycleClientFields = map[string]string{
	"active": "modeled", "closed": "modeled", "coord": "modeled", "cred": "modeled", "gw": "modeled",
	"routes": "modeled", "stages": "modeled", "warm": "modeled",
	"costGen": "derived", "host": "derived", "launched": "derived", "nextActive": "derived", "platSeq": "derived", "routeSerial": "derived",
	"actions": "ignored", "budget": "ignored", "canSearch": "ignored", "changed": "ignored",
	"done": "ignored", "enroll": "ignored", "gen": "ignored", "key": "ignored", "last": "ignored", "launch": "ignored",
	"log": "ignored", "mu": "ignored", "nextAct": "ignored", "nextReq": "ignored", "now": "ignored", "pending": "ignored",
	"playback": "ignored", "playbackFloor": "ignored", "priv": "ignored", "probe": "ignored",
	"search": "ignored", "sleep": "ignored", "state": "ignored", "stop": "ignored", "wake": "ignored", "wg": "ignored",
	"auto": "fixed", "backgroundActive": "fixed", "keepWarm": "fixed", "local": "fixed", "openHook": "fixed",
	"refused": "fixed", "regular": "fixed", "regularAuth": "fixed", "regularTransport": "fixed", "reopen": "fixed",
	"speedWatch": "fixed", "strict": "fixed", "suspended": "fixed", "suspensions": "fixed", "tlsBase": "fixed",
	"watchMetered": "fixed", "watches": "fixed",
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

// lifecycleClient is what the three worlds share: a rig and its audit.
type lifecycleClient struct {
	t     *testing.T
	r     *rig
	fixed string
}

func (w *lifecycleClient) audit() {
	if now := lifecycleFixed(w.t, w.r.c, lifecycleClientFields); now != w.fixed {
		w.t.Fatalf("a fixed field changed: %s, was %s", now, w.fixed)
	}
}

func (w *lifecycleClient) closed() bool {
	w.r.c.mu.Lock()
	defer w.r.c.mu.Unlock()
	return w.r.c.closed
}

// lifecycleClose is one engine Close that has not returned. awaited says that a caller waits for it.
type lifecycleClose struct {
	release chan struct{}
	awaited bool
}

// lifecycleSession is a fake engine whose Close returns when the test lets it.
type lifecycleSession struct {
	*fakeSession
	w *lifecycleEngine
}

func (s lifecycleSession) Close() error {
	c := &lifecycleClose{release: make(chan struct{})}
	s.w.mu.Lock()
	s.w.closes = append(s.w.closes, c)
	s.w.mu.Unlock()
	<-c.release
	return s.fakeSession.Close()
}

// lifecycleEngine is one Client whose engine starts and closes return when the test lets them.
type lifecycleEngine struct {
	lifecycleClient
	returned chan struct{} // closed once a Close of the Client has returned
	once     sync.Once

	mu      sync.Mutex
	start   chan bool // takes the result of the start under way; nil with none
	gen     int64     // the generation that start began on
	args    launchArgs
	started int
	closes  []*lifecycleClose

	// reply brings back the status of the request in flight; nil with none.
	reply func(code int)
}

func newLifecycleEngine(t *testing.T) lifecycleWorld {
	w := &lifecycleEngine{lifecycleClient: lifecycleClient{t: t}, returned: make(chan struct{})}
	SetPlatform(Platform{Foreground: true, NetworkCost: NetworkCostUnmetered})
	w.r = newRig(t, func(o *clientOptions) { o.inline, o.launch = false, w.launch })
	host := testHost()
	host.StopOn = []int{http.StatusForbidden}
	if err := w.r.c.SetHost(host); err != nil {
		t.Fatal(err)
	}
	w.r.c.mu.Lock()
	w.r.c.demandCredentialLocked()
	w.r.c.mu.Unlock()
	w.r.credential()
	synctest.Wait()
	w.fixed = lifecycleFixed(t, w.r.c, lifecycleClientFields)
	t.Cleanup(func() {
		go w.close()
		synctest.Wait()
		for w.finish(true, false) || w.release(true) || w.release(false) {
		}
	})
	return w
}

// launch starts an engine, and does not watch its context, as an engine start may not.
func (w *lifecycleEngine) launch(_ context.Context, a launchArgs) (session, error) {
	result := make(chan bool)
	gen := w.r.c.warm.Generation()
	w.mu.Lock()
	w.start, w.gen, w.args = result, gen, a
	w.mu.Unlock()
	if !<-result {
		return nil, errors.New("no engine")
	}
	w.mu.Lock()
	w.started++
	id := w.started
	w.mu.Unlock()
	ready := make(chan struct{})
	close(ready)
	return lifecycleSession{fakeSession: &fakeSession{r: w.r, id: id, class: engine.PathDirect, readyCh: ready,
		closeCh: make(chan struct{}), entered: make(chan struct{}, 16)}, w: w}, nil
}

func (w *lifecycleEngine) close() {
	_ = w.r.c.Close()
	w.once.Do(func() { close(w.returned) })
}

// finish ends the start under way, and reports whether there was one.
func (w *lifecycleEngine) finish(wait, ok bool) bool {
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
func (w *lifecycleEngine) release(awaited bool) bool {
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
func (w *lifecycleEngine) pending() (start bool, awaited, alone int) {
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

func (w *lifecycleEngine) engine() string {
	w.mu.Lock()
	gen := w.gen
	w.mu.Unlock()
	k := w.r.c.warm
	switch k.State() {
	case "active":
		if _, ok := k.Session(); ok {
			return "running"
		}
		return "stale"
	case "starting":
		if k.Generation() == gen {
			return "starting"
		}
		return "replaced"
	}
	return "none"
}

// made runs f on its own goroutine and reports how many closes it entered once every goroutine blocked. It marks
// them as awaited, or not, by whether f had returned.
func (w *lifecycleEngine) made(f func(), awaited func(returned bool) bool) (entered int) {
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

// credential answers a credential request, raising a renewal first when none is out.
func (w *lifecycleEngine) credential() string {
	c := w.r.c
	if w.closed() {
		if err := c.SetCredential("r0", http.Header{}, w.r.now().Add(time.Hour)); !errors.Is(err, ErrClosed) {
			w.t.Fatalf("SetCredential after Close: %v", err)
		}
		return "closed"
	}
	c.mu.Lock()
	if c.pending == nil {
		c.requestCredentialLocked("renew")
	}
	c.mu.Unlock()
	w.r.credential()
	synctest.Wait()
	return "-"
}

// send makes one request of the coordination run that has not ended, as the engine's signaling does or as the run's
// own requests do, and keeps the arrival of its status.
func (w *lifecycleEngine) send(path string) string {
	c := w.r.c
	c.mu.Lock()
	running, sess := c.coord.running, c.coord.sess
	c.mu.Unlock()
	if w.reply != nil || !running {
		return "none"
	}
	if path == "signal" {
		w.mu.Lock()
		a := w.args
		w.mu.Unlock()
		_, tag, err := a.headers(context.Background())
		if err != nil {
			w.t.Fatalf("a signaling request of a run that has not ended: %v", err)
		}
		w.reply = func(code int) { a.status(tag, "signal", code, 0) }
		return "-"
	}
	o := sess.(lifecycleSession).lastOpts()
	_, tag, err := o.TaggedHeaders(context.Background())
	if err != nil {
		w.t.Fatalf("a request of a run that has not ended: %v", err)
	}
	w.reply = func(code int) { o.Result(coordclient.Result{Op: "netmap", Code: code, Err: errRefused, Tag: tag}) }
	return "-"
}

// answer brings the status of the request in flight back.
func (w *lifecycleEngine) answer(code int) string {
	if w.reply == nil {
		return "none"
	}
	w.reply(code)
	w.reply = nil
	synctest.Wait()
	return "-"
}

func (w *lifecycleEngine) full(string) bool {
	start, awaited, alone := w.pending()
	return !start && w.engine() == "none" && awaited+alone == lifecycleMaxEngines
}

func (w *lifecycleEngine) do(call string) string {
	name, param, _ := strings.Cut(call, " ")
	starting, awaited, alone := w.pending()
	always := func(bool) bool { return true }
	k := w.r.c.warm
	switch name {
	case "Hold":
		k.MarkHeld(true)
	case "Unhold":
		k.MarkHeld(false)
	case "MarkStale":
		k.MarkStale()
	case "RetryDue":
		w.r.nowNs.Add(int64(warm.StartRetry))
	case "Credential":
		return w.credential()
	case "Send":
		return w.send(param)
	case "Reply401":
		return w.answer(http.StatusUnauthorized)
	case "ReplyStop":
		return w.answer(http.StatusForbidden)
	case "Reconcile", "Restart":
		f := k.Reconcile
		if name == "Restart" {
			f = k.Restart
		}
		entered := w.made(f, func(returned bool) bool { return !returned })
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
		closed := w.closed()
		// Nobody counts the release that Close makes, though Close runs it itself.
		w.made(w.close, func(bool) bool { return false })
		if closed {
			return "again"
		}
		return "closed"
	default:
		w.t.Fatalf("the model has a call that the replay does not know: %s", call)
	}
	synctest.Wait()
	return "-"
}

func (w *lifecycleEngine) see() map[string]string {
	w.audit()
	eng := w.engine()
	_, awaited, alone := w.pending()
	current, running := w.r.c.warm.Session()
	c := w.r.c
	c.mu.Lock()
	defer c.mu.Unlock()
	coord := "none"
	switch {
	case c.coord.running && running && c.coord.sess == current:
		coord = "current"
	case c.coord.running:
		coord = "retired"
	}
	return map[string]string{
		"closed":      lifecycleBool(c.closed),
		"eng":         strconv.Quote(eng),
		"sync":        strconv.Itoa(awaited),
		"async":       strconv.Itoa(alone),
		"coord":       strconv.Quote(coord),
		"wants":       lifecycleBool(c.warm.Wants()),
		"startFailed": lifecycleBool(c.warm.StartFailed()),
		"cred":        lifecycleBool(c.cred.valid),
		"stopped":     lifecycleBool(c.coord.stopped),
	}
}

func (w *lifecycleEngine) terminal() bool {
	select {
	case <-w.returned:
		return true
	default:
		return false
	}
}

// lifecycleTest is one speed test whose run returns when the test lets it.
type lifecycleTest struct {
	id     uint64
	allow  bool
	ctx    context.Context // ends when the Client cancels the test
	finish chan struct{}
	result chan error
}

// lifecycleSpeed is one Client that hears of a SetPlatform only when the replay delivers it.
type lifecycleSpeed struct {
	lifecycleClient
	slots map[string]*lifecycleTest
}

func newLifecycleSpeed(t *testing.T) lifecycleWorld {
	w := &lifecycleSpeed{lifecycleClient: lifecycleClient{t: t}, slots: map[string]*lifecycleTest{}}
	SetPlatform(Platform{Foreground: true, NetworkCost: NetworkCostUnmetered})
	w.r = newRig(t, nil)
	if err := w.r.c.SetHost(speedHost()); err != nil {
		t.Fatal(err)
	}
	unregisterClient(w.r.c)
	w.fixed = lifecycleFixed(t, w.r.c, lifecycleClientFields)
	t.Cleanup(func() {
		for _, x := range w.slots {
			close(x.finish)
		}
		synctest.Wait()
	})
	return w
}

// refusal names the error that runSpeed returned.
func (w *lifecycleSpeed) refusal(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrClosed):
		return "closed"
	case errors.Is(err, ErrMetered):
		return "metered"
	}
	w.t.Fatalf("speed test ended with %v", err)
	return ""
}

func (w *lifecycleSpeed) begin(slot string, allow bool) string {
	if w.slots[slot] != nil {
		return "busy"
	}
	x := &lifecycleTest{allow: allow, finish: make(chan struct{}), result: make(chan error, 1)}
	running := make(chan context.Context, 1)
	go func() {
		_, err := runSpeed(context.Background(), w.r.c, speedtest.RouteRegular, allow,
			func(ctx context.Context, _ *speedtest.Tester) (struct{}, error) {
				running <- ctx
				<-x.finish
				return struct{}{}, nil
			})
		x.result <- err
	}()
	synctest.Wait()
	select {
	case err := <-x.result:
		return w.refusal(err)
	case x.ctx = <-running:
	}
	w.r.c.mu.Lock()
	x.id = w.r.c.nextActive
	w.r.c.mu.Unlock()
	w.slots[slot] = x
	return "ok"
}

func (w *lifecycleSpeed) full(string) bool { return false }

func (w *lifecycleSpeed) do(call string) string {
	name, param, _ := strings.Cut(call, " ")
	switch name {
	case "Cost":
		p := currentPlatform()
		p.NetworkCost = NetworkCost(param)
		SetPlatform(p)
	case "Deliver":
		plat.mu.Lock()
		p, seq := plat.cur, plat.seq
		plat.mu.Unlock()
		cancelled := w.cancelled()
		w.r.c.platformChanged(p, p, false, seq)
		synctest.Wait()
		if w.cancelled() > cancelled {
			return "cancel"
		}
	case "Start", "StartPaid":
		return w.begin(param, name == "StartPaid")
	case "Finish":
		x := w.slots[param]
		if x == nil {
			return "none"
		}
		delete(w.slots, param)
		close(x.finish)
		synctest.Wait()
		return w.refusal(<-x.result)
	case "Close":
		closed := w.closed()
		if err := w.r.c.Close(); err != nil {
			w.t.Fatal(err)
		}
		synctest.Wait()
		if closed {
			return "again"
		}
		return "closed"
	default:
		w.t.Fatalf("the model has a call that the replay does not know: %s", call)
	}
	return "-"
}

func (w *lifecycleSpeed) cancelled() (n int) {
	for _, x := range w.slots {
		if x.ctx.Err() != nil {
			n++
		}
	}
	return n
}

func (w *lifecycleSpeed) see() map[string]string {
	w.audit()
	cost, gen := currentCost()
	c := w.r.c
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{
		"closed":     lifecycleBool(c.closed),
		"metered":    lifecycleBool(cost != NetworkCostUnmetered),
		"registered": strconv.Itoa(len(c.active)),
	}
	for _, slot := range []string{"s1", "s2"} {
		phase, allow, stale, cancelled := "idle", false, false, false
		if x := w.slots[slot]; x != nil {
			a, registered := c.active[x.id]
			phase, allow, cancelled = "running", x.allow, x.ctx.Err() != nil
			stale = registered && a.costGen != gen
		}
		out["t."+slot+".phase"] = strconv.Quote(phase)
		out["t."+slot+".allow"] = lifecycleBool(allow)
		out["t."+slot+".stale"] = lifecycleBool(stale)
		out["t."+slot+".cancelled"] = lifecycleBool(cancelled)
	}
	return out
}

func (w *lifecycleSpeed) terminal() bool { return len(w.slots) == 0 && w.closed() }

// lifecycleRequest is one request whose upstream answers when the test lets it.
type lifecycleRequest struct {
	release chan struct{}
	code    chan int
}

// lifecycleRoutes is one Client with the opens of one route ID.
type lifecycleRoutes struct {
	lifecycleClient
	entered chan chan struct{} // the release of each request that reached upstream
	pending *Staged            // staged, and neither activated nor ended
	live    *Staged            // the open that Client.routes records
	retired []*Staged          // opens whose token is gone for good
	open    []lifecycleRequest
	served  map[string]int // by URL
}

func newLifecycleRoutes(t *testing.T) lifecycleWorld {
	w := &lifecycleRoutes{lifecycleClient: lifecycleClient{t: t}, entered: make(chan chan struct{}, 1), served: map[string]int{}}
	t.Cleanup(gateway.SetListenerForTest(func() (net.Listener, error) { return memnet.Listen("127.0.0.1:8080"), nil }))
	SetPlatform(Platform{Foreground: true, NetworkCost: NetworkCostUnmetered})
	w.r = newRig(t, nil)
	if err := w.r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	w.r.setUpstream(func(_ int, req *http.Request) (*http.Response, error) {
		release := make(chan struct{})
		w.entered <- release
		select {
		case <-release:
			return okResponse(0, req), nil
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	})
	w.fixed = lifecycleFixed(t, w.r.c, lifecycleClientFields)
	t.Cleanup(func() {
		for _, q := range w.open {
			close(q.release)
		}
		synctest.Wait()
	})
	return w
}

// follow moves the opens that the Client no longer records to retired, and drops the requests that ended.
func (w *lifecycleRoutes) follow() {
	synctest.Wait()
	c := w.r.c
	c.mu.Lock()
	if w.pending != nil && c.stages[w.pending.s.ref.Serial] == nil {
		w.retired, w.pending = append(w.retired, w.pending), nil
	}
	if w.live != nil && c.routeLocked(w.live.s.ref) == nil {
		w.retired, w.live = append(w.retired, w.live), nil
	}
	c.mu.Unlock()
	w.open = slices.DeleteFunc(w.open, func(q lifecycleRequest) bool {
		select {
		case <-q.code:
			return true
		default:
			return false
		}
	})
}

// dead returns the URLs whose token is gone.
func (w *lifecycleRoutes) dead() []string {
	var urls []string
	for _, s := range w.retired {
		urls = append(urls, s.URLs()[0])
	}
	if w.live != nil && !w.r.c.gw.Has(lifecycleRouteID) {
		urls = append(urls, w.live.URLs()[0])
	}
	return urls
}

// request sends one GET for target and reports whether it reached upstream or was refused.
func (w *lifecycleRoutes) request(target string) string {
	code := make(chan int, 1)
	go func() { code <- w.r.get(target).Code }()
	synctest.Wait()
	select {
	case release := <-w.entered:
		w.open = append(w.open, lifecycleRequest{release: release, code: code})
		w.served[target]++
		return "ok"
	case got := <-code:
		if got != http.StatusNotFound {
			w.t.Fatalf("a request outside the upstream got status %d", got)
		}
		return "refused"
	}
}

func (w *lifecycleRoutes) full(call string) bool {
	name, _, _ := strings.Cut(call, " ")
	if name == "Stage" {
		return w.pending != nil
	}
	return name == "Serve" && len(w.open) == lifecycleMaxFlight
}

func (w *lifecycleRoutes) do(call string) string {
	defer w.follow()
	name, param, _ := strings.Cut(call, " ")
	c := w.r.c
	closed := w.closed()
	switch name {
	case "Stage":
		st, err := c.StageRoute(context.Background(), Route{ID: lifecycleRouteID,
			Resources: []Resource{{Path: "/media/a.bin", OneShot: param == "one"}}})
		switch {
		case err == nil:
			w.pending = st
			return "ok"
		case errors.Is(err, ErrClosed):
			return "closed"
		}
		w.t.Fatalf("StageRoute: %v", err)
	case "Activate":
		return w.activate(closed)
	case "CloseRoute":
		if w.live != nil {
			c.CloseRoute(w.live.Ref())
		}
		switch {
		case closed:
			return "closed"
		case w.live == nil:
			return "none"
		}
		return "ok"
	case "CloseRetired":
		for _, s := range w.retired {
			c.CloseRoute(s.Ref())
		}
	case "Serve":
		return w.serve(param)
	case "ServeEnd":
		if len(w.open) == 0 {
			return "none"
		}
		q := w.open[0]
		w.open = w.open[1:]
		close(q.release)
		if got := <-q.code; got != http.StatusOK {
			w.t.Fatalf("an answered request got status %d", got)
		}
		return "ok"
	case "Advance":
		w.r.nowNs.Add(int64(gateway.OneShotLife))
	case "Tick":
		c.tick(w.r.now())
	case "Close":
		if err := c.Close(); err != nil {
			w.t.Fatal(err)
		}
		if closed {
			return "again"
		}
		return "closed"
	default:
		w.t.Fatalf("the model has a call that the replay does not know: %s", call)
	}
	return "-"
}

// activate activates the pending stage. With none, it activates the last retired open, which must be refused.
func (w *lifecycleRoutes) activate(closed bool) string {
	s := w.pending
	if s == nil && len(w.retired) > 0 {
		s = w.retired[len(w.retired)-1]
		err := s.Activate()
		if refused := errors.Is(err, ErrNotReady) || closed && errors.Is(err, ErrClosed); !refused {
			w.t.Fatalf("Activate of a retired open: %v", err)
		}
		s = nil
	}
	if s == nil {
		if closed {
			return "closed"
		}
		return "none"
	}
	switch err := s.Activate(); {
	case err == nil:
		if w.live != nil {
			w.retired = append(w.retired, w.live)
		}
		w.live, w.pending = s, nil
		return "ok"
	case errors.Is(err, ErrNotReady):
		return "expired"
	case errors.Is(err, ErrClosed):
		return "closed"
	default:
		w.t.Fatalf("Activate: %v", err)
		return ""
	}
}

// serve sends a request with the token of kind: the live route's, the stage's, or every one that is gone.
func (w *lifecycleRoutes) serve(kind string) string {
	var urls []string
	switch {
	case kind == "live" && w.live != nil:
		urls = w.live.URLs()[:1]
	case kind == "staged" && w.pending != nil:
		urls = w.pending.URLs()[:1]
	case kind == "old":
		urls = w.dead()
	}
	if len(urls) == 0 {
		return "none"
	}
	outcome := ""
	for _, u := range urls {
		outcome = w.request(u)
		if outcome != "refused" {
			break
		}
	}
	return outcome
}

func (w *lifecycleRoutes) see() map[string]string {
	w.audit()
	gw := w.r.c.gw.Has(lifecycleRouteID)
	old := len(w.dead()) > 0
	served := 0
	if gw && w.live != nil {
		served = min(w.served[w.live.URLs()[0]], 2)
	}
	kind := func(oneShot bool) string {
		if oneShot {
			return "one"
		}
		return "re"
	}
	c := w.r.c
	c.mu.Lock()
	defer c.mu.Unlock()
	stage, live := "none", "none"
	for _, s := range c.stages {
		stage = kind(s.oneShot)
	}
	if len(c.stages) > 1 {
		stage = "several"
	}
	if rt := c.routes[lifecycleRouteID]; rt != nil {
		live = kind(rt.oneShot)
	}
	return map[string]string{
		"closed": lifecycleBool(c.closed),
		"stage":  strconv.Quote(stage),
		"live":   strconv.Quote(live),
		"gw":     lifecycleBool(gw),
		"flight": strconv.Itoa(len(w.open)),
		"served": strconv.Itoa(served),
		"old":    lifecycleBool(old),
	}
}

func (w *lifecycleRoutes) terminal() bool { return len(w.open) == 0 && w.closed() }

func TestLifecycleReplayClient(t *testing.T) {
	t.Run("engine", func(t *testing.T) {
		lifecycleReplay(t, "engine", `[part|->"engine",held|->FALSE,closed|->FALSE,eng|->"none",sync|->0,async|->0,`+
			`rel|->0,retry|->FALSE,failed|->FALSE,coord|->"none",cred|->TRUE,stopped|->FALSE,req|->"none",`+
			`cur|->FALSE,old|->FALSE]`,
			[]string{"Hold -", "Unhold -", "MarkStale -", "Reconcile -", "Restart -", "StartOk -", "StartErr -",
				"CloseSync -", "CloseAsync -", "Close -", "RetryDue -", "Credential -", "Send signal", "Send result",
				"Reply401 -", "ReplyStop -"}, newLifecycleEngine)
	})
	t.Run("speed", func(t *testing.T) {
		const idle = `[phase|->"idle",allow|->FALSE,stale|->FALSE,cancelled|->FALSE]`
		lifecycleReplay(t, "speed", `[part|->"speed",metered|->FALSE,undelivered|->FALSE,closed|->FALSE,bad|->FALSE,`+
			`t|->[s1|->`+idle+`,s2|->`+idle+`]]`,
			[]string{"Cost metered", "Cost unmetered", "Deliver -", "Start s1", "Start s2", "StartPaid s1", "StartPaid s2",
				"Finish s1", "Finish s2", "Close -"}, newLifecycleSpeed)
	})
	t.Run("route", func(t *testing.T) {
		lifecycleReplay(t, "route", `[part|->"route",closed|->FALSE,stage|->"none",age|->0,live|->"none",gw|->FALSE,`+
			`claimed|->FALSE,dead|->FALSE,flight|->0,served|->0,old|->FALSE]`,
			[]string{"Stage one", "Stage re", "Activate -", "CloseRoute -", "CloseRetired -", "Serve live", "Serve staged",
				"Serve old", "ServeEnd -", "Advance -", "Tick -", "Close -"}, newLifecycleRoutes)
	})
}
