package coordclient

// The ties of formal/coordclient to the client: the table of one netmap request's effects, a replay of the model's
// steps on a client, and a recorded run over a real connection. A test holds the netmap worker at each of the model's
// steps: "top" as it is about to ask, "sent" as the service has the request, "body" as it has read half of the answer
// and "wait".

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

var updateCoordClientTable = flag.Bool("update-coordclient-table", false, "write "+coordClientTable+" from what the client and the server do")

const (
	coordClientTable = "testdata/coordclient_table.tla"
	// coordStepTimeout bounds each wait for the code to reach its next step.
	coordStepTimeout = 10 * time.Second
	// coordAsked is the Retry-After of every answer of the world that has a status other than 2xx.
	coordAsked = 7 * time.Second
)

// coordFixture is what every client of a test shares: the engine and the netmaps the service can have, by the model's
// names for them.
type coordFixture struct {
	e       *engine.Engine
	netmaps map[string]protocol.Netmap
	hosts   map[string]protocol.NodeKey // the host of each netmap that lists one
	faults  int                         // picks the form of the next fault that has two
}

func newCoordKey() protocol.NodeKey {
	return engine.NodePrivateFromBytes(key.NewNode().Raw32()).Public()
}

func newCoordFixture(t *testing.T) *coordFixture {
	t.Helper()
	f := &coordFixture{e: newIdleEngine(t), netmaps: map[string]protocol.Netmap{}, hosts: map[string]protocol.NodeKey{}}
	for _, name := range []string{"none", "x", "y"} {
		m := protocol.Netmap{LeaseSeconds: 600, RefreshSeconds: 200, Hosts: []protocol.Host{}}
		if name != "none" {
			f.hosts[name] = newCoordKey()
			m.Hosts = append(m.Hosts, protocol.Host{
				Label:     name,
				NodeKey:   f.hosts[name],
				DiscoKey:  protocol.DiscoKey(newCoordKey()),
				Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")},
			})
		}
		m.Version = protocol.NetmapVersion(m)
		f.netmaps[name] = m
	}
	return f
}

// version returns what a request names for the netmap name, "-" being no version.
func (f *coordFixture) version(name string) string { return f.netmaps[name].Version }

// name is the reverse of version.
func (f *coordFixture) name(version string) string {
	if version == "" {
		return "-"
	}
	for name, m := range f.netmaps {
		if m.Version == version {
			return name
		}
	}
	return version
}

// peers names the netmap whose hosts the engine has as peers.
func (f *coordFixture) peers() string {
	var names []string
	for _, name := range []string{"x", "y"} {
		if f.e.IsPeer(f.hosts[name]) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "+")
}

// coordPark is a step at which the code waits for the test.
type coordPark struct {
	at      string        // "top", "sent", "body" or "wait"
	req     *http.Request // at "sent"
	wait    time.Duration // at "wait"
	release chan coordReply
}

// coordReply is what the test lets a waiting step do. The zero value lets it go on.
type coordReply struct {
	code     int    // the status that answers a request at "sent"
	netmap   string // the netmap a 200 brings
	canceled bool   // the request ends once the client has canceled it
	err      error
}

// coordWorld is one client with its netmap worker.
type coordWorld struct {
	t       *testing.T
	f       *coordFixture
	c       *client
	parks   chan *coordPark
	closed  chan struct{}
	done    chan struct{}
	stop    context.CancelFunc
	started atomic.Bool  // the netmap worker runs; before that the service answers at once
	status  atomic.Int32 // what a registration is answered
	at      *coordPark   // where the netmap worker waits
	req     *http.Request
	listed  string // the netmap the service has
	// failures counts the netmap requests that failed in a row, as the test made them fail.
	failures int
}

// coordTopContext holds the netmap worker where exchange derives a request's context, before the request reads the
// refusal state.
type coordTopContext struct {
	context.Context
	w *coordWorld
}

func (c coordTopContext) Deadline() (time.Time, bool) {
	c.w.park(&coordPark{at: "top"})
	return c.Context.Deadline()
}

func newCoordWorld(t *testing.T, f *coordFixture, o Options) *coordWorld {
	t.Helper()
	w := &coordWorld{t: t, f: f, parks: make(chan *coordPark), closed: make(chan struct{}), done: make(chan struct{}), listed: "x"}
	c, err := newClient(o, f.e)
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(ctx context.Context, d time.Duration) bool {
		w.park(&coordPark{at: "wait", wait: d})
		return ctx.Err() == nil
	}
	w.c = c
	return w
}

// newCoordFakeWorld is a client whose requests the world answers itself.
func newCoordFakeWorld(t *testing.T, f *coordFixture) *coordWorld {
	t.Helper()
	w := newCoordWorld(t, f, Options{BaseURL: "https://coord.test"})
	w.install()
	return w
}

// install gives the client's current HTTP client the world's transport. The client builds another one after the engine
// leaves the network.
func (w *coordWorld) install() {
	hc, _ := w.c.current()
	hc.Transport = w
}

// start applies the netmap "x", as a run does before its netmap worker starts, and starts the worker on version.
func (w *coordWorld) start(version string) {
	w.t.Helper()
	if _, err := w.c.netmap(context.Background(), ""); err != nil {
		w.t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	w.stop = stop
	w.started.Store(true)
	go func() {
		defer close(w.done)
		w.c.netmapLoop(coordTopContext{Context: ctx, w: w}, version)
	}()
	w.next()
}

func (w *coordWorld) close() {
	if w.stop != nil {
		w.stop()
	}
	close(w.closed)
	if w.stop != nil {
		select {
		case <-w.done:
		case <-time.After(coordStepTimeout):
			w.t.Error("the netmap worker did not end")
		}
	}
	w.c.closeIdle()
}

func (w *coordWorld) park(p *coordPark) coordReply {
	p.release = make(chan coordReply)
	select {
	case w.parks <- p:
	case <-w.closed:
		return coordReply{err: net.ErrClosed}
	}
	select {
	case r := <-p.release:
		return r
	case <-w.closed:
		return coordReply{err: net.ErrClosed}
	}
}

// next waits until the code waits at its next step.
func (w *coordWorld) next() {
	w.t.Helper()
	select {
	case w.at = <-w.parks:
		if w.at.req != nil {
			w.req = w.at.req
		}
	case <-time.After(coordStepTimeout):
		w.t.Fatal("the netmap worker did not reach its next step")
	}
}

func (w *coordWorld) release(r coordReply) {
	w.t.Helper()
	w.at.release <- r
	w.next()
}

func coordResponse(req *http.Request, code int, body io.ReadCloser) *http.Response {
	h := http.Header{}
	if code/100 != 2 {
		h.Set("Retry-After", "7")
	}
	return &http.Response{StatusCode: code, Header: h, Body: body, Request: req}
}

// coordBody is an answer whose first half arrives at once and whose rest arrives when the test lets it. It ignores the
// end of its request, so an answer that a refusal overtook still arrives.
type coordBody struct {
	w     *coordWorld
	rest  []byte
	first int // the bytes of rest handed out before the body waits
	held  bool
}

func (b *coordBody) Read(p []byte) (int, error) {
	n := b.first
	if n == 0 {
		if !b.held {
			if r := b.w.park(&coordPark{at: "body"}); r.err != nil {
				return 0, r.err
			}
			b.held = true
		}
		if n = len(b.rest); n == 0 {
			return 0, io.EOF
		}
	}
	n = copy(p, b.rest[:n])
	b.rest, b.first = b.rest[n:], max(b.first-n, 0)
	return n, nil
}

func (b *coordBody) Close() error { return nil }

// RoundTrip is the world's transport.
func (w *coordWorld) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost {
		return coordResponse(req, int(w.status.Load()), http.NoBody), nil
	}
	reply := coordReply{code: http.StatusOK, netmap: w.listed}
	if w.started.Load() {
		reply = w.park(&coordPark{at: "sent", req: req})
	}
	switch {
	case reply.canceled:
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(coordStepTimeout):
			return nil, errors.New("the request was not canceled")
		}
	case reply.err != nil:
		return nil, reply.err
	case reply.code != http.StatusOK:
		return coordResponse(req, reply.code, http.NoBody), nil
	}
	data, err := json.Marshal(w.f.netmaps[reply.netmap])
	if err != nil {
		return nil, err
	}
	body := io.NopCloser(bytes.NewReader(data))
	if w.started.Load() {
		body = &coordBody{w: w, rest: data, first: len(data) / 2}
	}
	return coordResponse(req, http.StatusOK, body), nil
}

// ServeHTTP is the world's service over a real connection. It answers as RoundTrip does.
func (w *coordWorld) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if status := int(w.status.Load()); status != 0 {
			rw.Header().Set("Retry-After", "7")
			rw.WriteHeader(status)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
		return
	}
	if !w.started.Load() {
		_ = json.NewEncoder(rw).Encode(w.f.netmaps[w.listed])
		return
	}
	reply := w.park(&coordPark{at: "sent", req: r})
	switch {
	case reply.err != nil:
	case reply.code != http.StatusOK:
		rw.Header().Set("Retry-After", "7")
		rw.WriteHeader(reply.code)
	default:
		rw.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(rw).Flush(); err != nil {
			return
		}
		if w.park(&coordPark{at: "body"}).err == nil {
			_ = json.NewEncoder(rw).Encode(w.f.netmaps[reply.netmap])
		}
	}
}

func (w *coordWorld) inFlight() bool { return w.at.at == "sent" || w.at.at == "body" }

func (w *coordWorld) expired() bool {
	_, expired := w.c.untilRefusal()
	return expired
}

// named returns the version the latest request named.
func (w *coordWorld) named() string { return w.f.name(w.req.URL.Query().Get("version")) }

// refuseRegistration has a registration answered with status, a 401 or 403, and waits for the client to cancel a
// netmap request in flight. A request it leaves alone shows in the next observation.
func (w *coordWorld) refuseRegistration(status int) {
	w.t.Helper()
	w.status.Store(int32(status))
	reg := protocol.Registration{NodeKey: w.f.e.PublicKey(), DiscoKey: w.f.e.DiscoKey()}
	var refused *statusError
	if err := w.c.register(context.Background(), reg); !errors.As(err, &refused) || refused.code != status {
		w.t.Fatalf("a registration answered %d returned %v", status, err)
	}
	if w.inFlight() {
		select {
		case <-w.req.Context().Done():
		case <-time.After(coordStepTimeout):
		}
	}
}

func coordBool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }

// coordRow makes one netmap request with the loop's version, the refusal mark and the answer given, and returns its
// row of the table.
func coordRow(t *testing.T, f *coordFixture, version string, expired bool, answer string) string {
	t.Helper()
	w := newCoordFakeWorld(t, f)
	defer w.close()
	w.start(f.version(version))
	// start applies a netmap, which lifts the mark, so the mark is set afterwards: the worker waits at its first step
	// and has not read it.
	if expired {
		w.c.expire(context.Background())
	}
	if w.at.at == "wait" { // the wait before a first request without a version
		w.release(coordReply{})
	}
	w.release(coordReply{})
	named := w.named()
	switch answer {
	case "429", "500", "401", "403":
		code, err := strconv.Atoi(answer)
		if err != nil {
			t.Fatal(err)
		}
		w.release(coordReply{code: code})
	case "broken":
		w.release(coordReply{code: http.StatusOK, netmap: "y"})
		w.release(coordReply{err: io.ErrUnexpectedEOF})
	case "cut":
		w.refuseRegistration(http.StatusUnauthorized)
		w.release(coordReply{canceled: true})
	case "late":
		w.release(coordReply{code: http.StatusOK, netmap: "y"})
		w.refuseRegistration(http.StatusForbidden)
		w.release(coordReply{})
	default:
		w.release(coordReply{code: http.StatusOK, netmap: answer})
		w.release(coordReply{})
	}
	peers, mark := f.peers(), w.expired()
	var wait time.Duration
	if w.at.at == "wait" {
		wait = w.at.wait
		w.release(coordReply{})
	}
	// With the mark lifted, the next request names whatever version the loop kept.
	w.c.refusalMu.Lock()
	w.c.expired = false
	w.c.refusalMu.Unlock()
	w.release(coordReply{})
	return fmt.Sprintf("  <<<<%q, %s, %q>>, <<%q, %q, %s, %q, %d>>>>",
		version, coordBool(expired), answer, named, peers, coordBool(mark), w.named(), int(wait/time.Second))
}

// coordHoldRows asks the coordination service for a netmap three ways and returns whether it held each request.
func coordHoldRows(t *testing.T) []string {
	t.Helper()
	var rows []string
	synctest.Test(t, func(t *testing.T) {
		const hold = 25 * time.Second
		srv, err := server.New(server.Options{Store: server.NewMemoryStore(), HoldTimeout: hold})
		if err != nil {
			t.Fatal(err)
		}
		ref := server.DeviceRef{Account: "account", Device: "device"}
		k, expires := newCoordKey(), time.Now().Add(time.Hour)
		if _, err := srv.Enroll(t.Context(), ref, k, nil, nil, expires); err != nil {
			t.Fatal(err)
		}
		p := server.Principal{Ref: ref, NodeKey: k, Expires: expires}
		current, err := srv.Netmap(t.Context(), p, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct{ name, since string }{{"-", ""}, {"current", current.Version}, {"other", "other"}} {
			start := time.Now()
			if _, err := srv.Netmap(t.Context(), p, row.since); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, fmt.Sprintf("  <<%q, %s>>", row.name, coordBool(time.Since(start) >= hold)))
		}
	})
	return rows
}

const coordTableHead = `---- MODULE coordclient_table ----
\* Written by TestCoordClientTable from what the client and the server do; do not edit.
\* A row of Rows is one netmap request: <<<<version, refused, answer>>, <<named, peers, refused, version, wait>>>>.
\* The first three are the loop's version, the refusal mark and the answer. The rest are the version the request named,
\* the netmap of the peers afterwards, the mark, the loop's next version and the seconds it waited.
\* A row of HoldRows is <<version the request names, whether the server held it>>.
`

// TestCoordClientTable makes every kind of netmap request on a client, asks the service whether it holds each kind of
// version, and compares what they did with the table the model assumes.
func TestCoordClientTable(t *testing.T) {
	f := newCoordFixture(t)
	var rows []string
	for _, version := range []string{"-", "none", "x", "y"} {
		for _, expired := range []bool{false, true} {
			for _, answer := range []string{"none", "x", "y", "429", "500", "broken", "401", "403", "cut", "late"} {
				rows = append(rows, coordRow(t, f, version, expired, answer))
			}
		}
	}
	got := coordTableHead + "Rows == {\n" + strings.Join(rows, ",\n") + "\n}\nHoldRows == {\n" +
		strings.Join(coordHoldRows(t), ",\n") + "\n}\n====\n"
	if *updateCoordClientTable {
		if err := os.WriteFile(coordClientTable, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(coordClientTable)
	if err != nil {
		t.Fatalf("%v: write it with -update-coordclient-table", err)
	}
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i, line := range gotLines {
		if i >= len(wantLines) || line != wantLines[i] {
			t.Fatalf("%s line %d does not say what the code does:\n%s", coordClientTable, i+1, line)
		}
	}
	if len(wantLines) != len(gotLines) {
		t.Fatalf("%s has %d lines and the code gives %d", coordClientTable, len(wantLines), len(gotLines))
	}
}

// coordClientFields says how the replay sees each field of client. A field added to client must be added here, after
// deciding whether the model needs it.
var coordClientFields = map[string]string{
	"o": "fixed", "base": "fixed", "log": "fixed",
	"mu": "lock", "refusalMu": "lock",
	"http": "replaced by NetworkChange", "network": "ended by NetworkChange",
	"engine": "peers", "refresh": "read by registerLoop alone", "regions": "the same in every netmap",
	"sleep": "IdleWake and RetryWake", "refusal": "cut", "refuse": "cut", "expired": "expired",
	"number": "one run on an engine", "installed": "one run on an engine",
}

// coordCall is one call of the model: an event without its outcome.
type coordCall struct{ name, arg string }

type coordEdge struct {
	call coordCall
	to   int
}

type coordGraph struct {
	states []string
	ids    map[string]int
	edges  [][]coordEdge
}

var (
	coordBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	coordEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	coordDone  = regexp.MustCompile(`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`)
)

// coordInit is the client part's initial state as TLC prints it.
const coordInit = `<<"client","top","x","-",FALSE,FALSE,"-","-",FALSE,"x",FALSE,"x",FALSE,0,1,<<"call","none">>,"none",FALSE>>`

// coordVars is the number of variables in a state.
const coordVars = 18

// coordSplit returns the elements of a TLA+ tuple written without spaces.
func coordSplit(tuple string) []string {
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

func coordTuple(elements []string) string { return "<<" + strings.Join(elements, ",") + ">>" }

func (g *coordGraph) id(state string) int {
	if id, ok := g.ids[state]; ok {
		return id
	}
	g.ids[state] = len(g.states)
	g.states = append(g.states, state)
	g.edges = append(g.edges, nil)
	return len(g.states) - 1
}

// readCoordGraph reads TLC's printed edges: the variables, the event and the variables after it. TLC lays a long tuple
// out over several lines. Every state it generates but the two initial ones is an edge, so a skipped one is counted.
func readCoordGraph(t *testing.T, path string) *coordGraph {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	g := &coordGraph{ids: map[string]int{}}
	chunks := coordBegin.Split(text, -1)[1:]
	for _, chunk := range chunks {
		stop := coordEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := coordSplit("<<" + strings.Join(strings.Fields(chunk[:stop[0]]), "") + ">>")
		if len(parts) != 2*coordVars+1 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		from, to := g.id(coordTuple(parts[:coordVars])), g.id(coordTuple(parts[coordVars+1:]))
		event := coordSplit(parts[coordVars])
		if len(event) != 3 {
			t.Fatalf("cannot read the event %q", parts[coordVars])
		}
		call := coordCall{name: strings.Trim(event[0], `"`), arg: strings.Trim(event[1], `"`)}
		if slices.ContainsFunc(g.edges[from], func(e coordEdge) bool { return e.call == call }) {
			t.Fatalf("state %s has two edges for %v", g.states[from], call)
		}
		g.edges[from] = append(g.edges[from], coordEdge{call: call, to: to})
	}
	total := coordDone.FindStringSubmatch(text)
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-2 {
		t.Fatalf("printed edges read: %d, TLC generated %s states, two of them initial", len(chunks), total[1])
	}
	return g
}

// prefixes returns the states reachable from start, nearest first, and a shortest way to each.
func (g *coordGraph) prefixes(start int) ([]int, map[int][]coordEdge) {
	order, ways := []int{start}, map[int][]coordEdge{start: nil}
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

// coordClientCalls returns every call the test can make from a state of the client part. It is the test's own account
// of what can happen, so that a step missing from the edges shows.
func coordClientCalls(v []string) []coordCall {
	pc, named, cut := strings.Trim(v[1], `"`), strings.Trim(v[3], `"`), v[5] == "TRUE"
	why, listed, healed := strings.Trim(v[7], `"`), strings.Trim(v[11], `"`), v[12] == "TRUE"
	var calls []coordCall
	add := func(name string) { calls = append(calls, coordCall{name, "-"}) }
	switch pc {
	case "top":
		add("Send")
	case "sent":
		if named != listed {
			add("RecvOK")
		} else if !cut {
			add("RecvHeld")
		}
		if cut {
			add("RecvCanceled")
		}
		if !healed {
			add("Recv429")
			add("RecvError")
			add("RecvRefused")
			add("NetworkChange")
		}
	case "body":
		add("Apply")
		if !healed || cut {
			add("ReadBroken")
		}
		if !healed {
			add("NetworkChange")
		}
	case "wait":
		if why == "idle" {
			add("IdleWake")
		} else {
			add("RetryWake")
		}
	}
	if !healed {
		add("RegisterRefused")
		add("Heal")
		for _, n := range []string{"none", "x", "y"} {
			if n != listed {
				calls = append(calls, coordCall{"ListingChanges", n})
			}
		}
	}
	return calls
}

// coordSeen is what the test sees of a state of the client part.
type coordSeen struct {
	pc, named    string
	cut, expired bool
	peers        string
}

func coordStateSeen(state string) coordSeen {
	v := coordSplit(state)
	return coordSeen{pc: strings.Trim(v[1], `"`), named: strings.Trim(v[3], `"`), cut: v[5] == "TRUE", expired: v[8] == "TRUE", peers: strings.Trim(v[9], `"`)}
}

func (w *coordWorld) observe() coordSeen {
	s := coordSeen{pc: w.at.at, named: "-", expired: w.expired(), peers: w.f.peers()}
	if w.inFlight() {
		s.named, s.cut = w.named(), w.req.Context().Err() != nil
	}
	return s
}

// coordWait is the wait that follows a netmap request: one second after an answer, and after the nth failure in a row
// 1, 2, 4, 8, 16 and from then on 30 seconds, never less than the Retry-After that the failed request brought.
func coordWait(failures int, asked time.Duration) time.Duration {
	if failures == 0 {
		return time.Second
	}
	waits := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second}
	return max(waits[min(failures, len(waits))-1], asked)
}

// do makes one call of the model on the client. A wait that the call starts must have the length that the failures
// before it ask for.
func (w *coordWorld) do(call coordCall) {
	w.t.Helper()
	before := w.at
	failed, asked := false, time.Duration(0)
	refusal := func() int {
		if w.f.faults++; w.f.faults%2 == 0 {
			return http.StatusUnauthorized
		}
		return http.StatusForbidden
	}
	switch call.name {
	case "Send", "IdleWake", "RetryWake":
		w.release(coordReply{})
	case "Apply":
		if failed = w.req.Context().Err() != nil; !failed {
			w.failures = 0
		}
		w.release(coordReply{})
	case "ReadBroken":
		failed = true
		err := w.req.Context().Err()
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		w.release(coordReply{err: err})
	case "RecvOK", "RecvHeld":
		w.release(coordReply{code: http.StatusOK, netmap: w.listed})
	case "Recv429":
		failed, asked = true, coordAsked
		w.release(coordReply{code: http.StatusTooManyRequests})
	case "RecvError":
		failed = true
		if w.f.faults++; w.f.faults%2 == 0 {
			asked = coordAsked
			w.release(coordReply{code: http.StatusInternalServerError})
		} else {
			w.release(coordReply{err: errors.New("connection reset")})
		}
	case "RecvRefused":
		failed, asked = true, coordAsked
		w.release(coordReply{code: refusal()})
	case "RecvCanceled":
		failed = true
		w.release(coordReply{canceled: true})
	case "NetworkChange":
		w.f.e.Rebind()
		w.install()
		w.release(coordReply{err: errors.New("connection lost")})
	case "RegisterRefused":
		w.refuseRegistration(refusal())
	case "ListingChanges":
		w.listed = call.arg
	case "Heal":
	default:
		w.t.Fatalf("unknown call %v", call)
	}
	if failed {
		w.failures++
	}
	if w.at != before && w.at.at == "wait" {
		if want := coordWait(w.failures, asked); w.at.wait != want {
			w.t.Fatalf("after %v, with %d failures in a row, the worker waits %v, want %v", call, w.failures, w.at.wait, want)
		}
	}
}

// coordEdgeRun drives a new client along way, makes the edge e from the state way leads to, and follows the worker to
// its next request, since only a request shows the version the worker holds. The client must show the model's state
// after every step. It returns the number of steps.
func coordEdgeRun(t *testing.T, f *coordFixture, g *coordGraph, way []coordEdge, e coordEdge) int {
	t.Helper()
	w := newCoordFakeWorld(t, f)
	defer w.close()
	w.start(f.version("x"))
	if got, want := w.observe(), coordStateSeen(coordInit); got != want {
		t.Fatalf("a new client shows %+v, the model has %+v", got, want)
	}
	var made []coordCall
	step := func(e coordEdge) {
		t.Helper()
		made = append(made, e.call)
		w.do(e.call)
		if got, want := w.observe(), coordStateSeen(g.states[e.to]); got != want {
			t.Fatalf("after %v:\nthe client shows %+v\nthe model has    %+v", made, got, want)
		}
	}
	for _, before := range way {
		step(before)
	}
	step(e)
	for at := e.to; ; {
		v := coordSplit(g.states[at])
		name := map[string]string{`"top"`: "Send", `"body"`: "Apply"}[v[1]]
		if v[1] == `"wait"` {
			name = "RetryWake"
			if v[7] == `"idle"` {
				name = "IdleWake"
			}
		}
		if name == "" { // the request is under way
			return len(made)
		}
		i := slices.IndexFunc(g.edges[at], func(e coordEdge) bool { return e.call.name == name })
		step(g.edges[at][i])
		at = g.edges[at][i].to
	}
}

// TestCoordClientReplay makes every call from every state of the model's client part, each on a new client that a
// shortest way led there. The client must show the model's next state.
func TestCoordClientReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	typ, names := reflect.TypeFor[client](), map[string]bool{}
	for i := range typ.NumField() {
		names[typ.Field(i).Name] = true
		if coordClientFields[typ.Field(i).Name] == "" {
			t.Fatalf("client.%s is not classified: decide whether the netmap worker reads it, and see it in the model if so", typ.Field(i).Name)
		}
	}
	for name := range coordClientFields {
		if !names[name] {
			t.Fatalf("client has no field %s", name)
		}
	}

	g := readCoordGraph(t, path)
	total := 0
	for id, state := range g.states {
		v := coordSplit(state)
		if v[0] != `"client"` {
			continue
		}
		calls := coordClientCalls(v)
		for _, c := range calls {
			if !slices.ContainsFunc(g.edges[id], func(e coordEdge) bool { return e.call == c }) {
				t.Fatalf("state %s has no edge for %v", state, c)
			}
		}
		if len(g.edges[id]) != len(calls) {
			t.Fatalf("state %s has edges for %d calls and the test knows %d", state, len(g.edges[id]), len(calls))
		}
		total += len(calls)
	}

	start, ok := g.ids[coordInit]
	if !ok {
		t.Fatalf("the edges do not start at %s", coordInit)
	}
	f := newCoordFixture(t)
	order, ways := g.prefixes(start)
	edges, steps := 0, 0
	for _, from := range order {
		for _, e := range g.edges[from] {
			steps += coordEdgeRun(t, f, g, ways[from], e)
			edges++
		}
	}
	if edges != total {
		t.Fatalf("%d edges cannot be reached from a new client", total-edges)
	}
	t.Logf("%d edges of the client part, each made on a new client after a shortest way to its state: %d steps", edges, steps)
}

// TestCoordClientWaits fails netmap requests in a row in every way, answers one and fails two more. The waits double up
// to 30 s, are never less than a Retry-After, and start again at 1 s after an answer.
func TestCoordClientWaits(t *testing.T) {
	f := newCoordFixture(t)
	w := newCoordFakeWorld(t, f)
	defer w.close()
	w.start(f.version("x"))
	status := func(code int) func() { return func() { w.release(coordReply{code: code}) } }
	reset := func() { w.release(coordReply{err: errors.New("connection reset")}) }
	broken := func() {
		w.release(coordReply{code: http.StatusOK, netmap: "y"})
		w.release(coordReply{err: io.ErrUnexpectedEOF})
	}
	canceled := func() {
		w.refuseRegistration(http.StatusUnauthorized)
		w.release(coordReply{canceled: true})
	}
	answered := func() {
		w.release(coordReply{code: http.StatusOK, netmap: "x"})
		w.release(coordReply{})
	}
	var got []time.Duration
	for _, request := range []func(){
		reset, status(http.StatusInternalServerError), broken, status(http.StatusTooManyRequests), canceled,
		status(http.StatusForbidden), reset, answered, reset, reset,
	} {
		w.release(coordReply{}) // the worker sends its request
		request()
		var wait time.Duration // zero when the next request follows at once
		if w.at.at == "wait" {
			wait = w.at.wait
			w.release(coordReply{})
		}
		got = append(got, wait)
	}
	s := time.Second
	// The Retry-After of 7 s outlasts the 2 s of the second failure; the answer that brings a netmap has no wait.
	if want := []time.Duration{s, 7 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s, 0, s, 2 * s}; !slices.Equal(got, want) {
		t.Fatalf("the worker waited %v, want %v", got, want)
	}
}

// TestEndedRunAppliesNothing gives a run that has ended an answer after a later run applied its netmap to the same
// engine, and again after that run was refused. The model has one run on an engine, so no replay reaches these orders.
func TestEndedRunAppliesNothing(t *testing.T) {
	f := newCoordFixture(t)
	old, later := newCoordFakeWorld(t, f), newCoordFakeWorld(t, f)
	defer old.close()
	defer later.close()
	apply := func(run context.Context, w *coordWorld, netmap string) error {
		refusal, _ := w.c.untilRefusal()
		return w.c.apply(run, refusal, f.netmaps[netmap], time.Now())
	}
	run, end := context.WithCancel(context.Background())
	defer end()
	if err := apply(run, old, "x"); err != nil {
		t.Fatal(err)
	}
	if err := apply(context.Background(), later, "y"); err != nil {
		t.Fatal(err)
	}
	end()
	// The ended run's answer must change neither the later run's peers nor its refusal.
	for _, want := range []string{"y", "none"} {
		if want == "none" {
			later.c.expire(context.Background())
		}
		if err := apply(run, old, "x"); !errors.Is(err, context.Canceled) {
			t.Errorf("the ended run's answer returned %v, want context.Canceled", err)
		}
		if got := f.peers(); got != want {
			t.Fatalf("the peers are those of %q after the ended run's answer, want those of %q", got, want)
		}
	}
}

// TestCoordClientTraces records one run of a client against a service over a real connection for
// formal/coordclient: refusals before, during and between netmap requests, a 429 answer and a changed netmap.
func TestCoordClientTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: scripts/verify-formal.sh runs this test")
	}
	const planned = 21 // TraceRefusal.cfg has the same number
	f := newCoordFixture(t)
	var w *coordWorld
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.ServeHTTP(rw, r) }))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	w = newCoordWorld(t, f, Options{BaseURL: srv.URL, TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}})
	defer w.close()

	var events []string
	record := func(call, arg string) {
		events = append(events, fmt.Sprintf("<<%q, %q, %q, %s>>", call, arg, f.peers(), coordBool(w.expired())))
	}
	step := func(call string, reply coordReply) {
		w.release(reply)
		record(call, "-")
	}
	send := func() {
		w.release(coordReply{})
		record("Send", w.named())
	}
	answer := func(netmap string) {
		w.release(coordReply{code: http.StatusOK, netmap: netmap})
		record("RecvOK", netmap)
	}
	refuse := func(status int) {
		w.refuseRegistration(status)
		record("RegisterRefused", "-")
	}

	w.start(f.version("x"))
	send()
	refuse(http.StatusUnauthorized)
	w.next() // the canceled request is over
	record("RecvCanceled", "-")
	step("RetryWake", coordReply{})
	send()
	answer("x")
	step("Apply", coordReply{})
	send()
	step("Recv429", coordReply{code: http.StatusTooManyRequests})
	refuse(http.StatusForbidden)
	step("RetryWake", coordReply{})
	send()
	answer("x")
	step("Apply", coordReply{})
	step("IdleWake", coordReply{})
	send()
	record("ListingChanges", "y")
	answer("y")
	step("Apply", coordReply{})
	refuse(http.StatusUnauthorized)
	send()

	if len(events) != planned {
		t.Fatalf("the run showed %d events, want %d: %v", len(events), planned, events)
	}
	out := filepath.Join(dir, "TraceRefusal")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n" + strings.Join(events, ",\n") + "\n>>\n====\n"
	if err := os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded %v", events)
}
