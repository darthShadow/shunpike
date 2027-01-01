//go:build !race

// Left out of race builds: one ordered history runs at a time, so the detector has next to nothing to find and multiplies the run time.

package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The explorer drives a real Gateway through every event from every state it
// reaches, until no new state appears, and checks each step against a reference
// map of one-shot and reusable routes. A state is reached again by replaying its
// events on a new Gateway.
//
// Several histories can reach one state. Each must agree with the first one on
// which events can happen, on what each event returns and causes, on the
// reference's state and on the state it leads to.
//
// Two explorations share the two route handles and the clock, which moves by
// OneShotLife. In "routes", staging and activating are separate events, the two
// handles can name one route ID or two, and each request runs to its end within
// its event. In "requests", a handle goes live at once, both name one ID, and up
// to two requests are held open before they register and while upstream has not
// answered.
//
// Not explored: route headers, metering, playback readings, a player that
// leaves, and a request held while its body is copied.

const (
	explorePlain = "/plain"
	exploreOnce  = "/once" // the one-shot resource of a one-shot route

	// exploreMaxStates stops a state key that grows without bound.
	exploreMaxStates = 20000
)

var (
	errExploreUpstream = errors.New("explore: upstream failed")
	exploreIDs         = []string{"a", "b"} // the route IDs the handles stage under
)

// The outcomes the walk must have met, beside every op. The reference names
// each one where it expects it.
const (
	sawReusableGet    = "a reusable route served a GET"
	sawOnceGet        = "a one-shot resource served its GET"
	sawHead           = "a HEAD served"
	sawPost           = "a POST to a live route refused"
	sawSecondOnce     = "a second one-shot GET refused while the first is open"
	sawNotLive        = "a request of a route that is not live refused"
	sawLifeOver       = "a request after a one-shot route's life refused"
	sawRouteEnded     = "a request refused because its route ended under it"
	sawStageSuspended = "Stage refused while suspended"
	sawStageStopped   = "Stage refused after Stop"
	sawActSuspended   = "Activate refused while suspended"
	sawActStopped     = "Activate refused after Stop"
	sawActNotStaged   = "Activate refused a stage that is gone or live"
	sawActExpired     = "Activate refused an expired stage"
	sawReplaced       = "Activate replaced a live route"
	sawClosed         = "Close revoked a route"
	sawStaleClose     = "Close of an ended route left its successor"
	sawCanceled       = "Cancel canceled a request"
	sawSweptRoute     = "Sweep revoked a one-shot route"
	sawSweptStage     = "Sweep ended a stage"
	sawReported       = "an upstream failure reported"
	sawUnreported     = "a canceled request failed unreported"
	sawUnbound        = "the listener let go"
)

var exploreOutcomes = []string{
	sawReusableGet, sawOnceGet, sawHead, sawPost, sawSecondOnce, sawNotLive, sawLifeOver, sawRouteEnded,
	sawStageSuspended, sawStageStopped, sawActSuspended, sawActStopped, sawActNotStaged, sawActExpired, sawReplaced,
	sawClosed, sawStaleClose, sawCanceled, sawSweptRoute, sawSweptStage, sawReported, sawUnreported, sawUnbound,
}

type exploreOp uint8

const (
	exploreStage exploreOp = iota
	exploreActivate
	exploreDiscard
	exploreOpen // Stage and Activate
	exploreClose
	exploreCancel
	exploreServe // a request from start to end
	exploreStart // a GET up to its call for a transport
	exploreSend  // from there to the upstream round trip
	exploreFinish
	exploreSweep
	exploreTick
	exploreShutdown
	exploreResume
	exploreStop
)

var exploreOpNames = [...]string{"stage", "activate", "discard", "open", "close", "cancel", "serve", "start", "send", "finish", "sweep", "tick", "shutdown", "resume", "stop"}

type exploreEvent struct {
	op      exploreOp
	n       int // the handle, or for send and finish the held request
	id      string
	oneShot bool
	path    string
	method  string
	fail    bool // the upstream step fails
}

func (e exploreEvent) String() string {
	s := exploreOpNames[e.op]
	switch e.op {
	case exploreSweep, exploreTick, exploreShutdown, exploreResume, exploreStop:
		return s
	}
	s += " " + strconv.Itoa(e.n)
	if e.id != "" {
		s += " " + e.id
		if e.oneShot {
			s += " one-shot"
		}
	}
	if e.path != "" {
		s += " " + e.method + " " + e.path
	}
	if e.fail {
		s += " fails"
	}
	return s
}

type exploreBounds struct {
	name string
	ids  [2][]string // the route IDs each handle stages under
	held int         // most requests open at once; 0 runs each within its event
}

func (b exploreBounds) events() []exploreEvent {
	var out []exploreEvent
	for n, ids := range b.ids {
		for _, id := range ids {
			for _, oneShot := range []bool{false, true} {
				op := exploreStage
				if b.held > 0 {
					op = exploreOpen
				}
				out = append(out, exploreEvent{op: op, n: n, id: id, oneShot: oneShot})
			}
		}
		out = append(out, exploreEvent{op: exploreClose, n: n}, exploreEvent{op: exploreCancel, n: n})
		if b.held > 0 {
			for _, path := range []string{explorePlain, exploreOnce} {
				out = append(out, exploreEvent{op: exploreStart, n: n, path: path, method: http.MethodGet})
			}
			continue
		}
		out = append(out, exploreEvent{op: exploreActivate, n: n}, exploreEvent{op: exploreDiscard, n: n})
		for _, path := range []string{explorePlain, exploreOnce} {
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
				out = append(out, exploreEvent{op: exploreServe, n: n, path: path, method: method})
			}
			out = append(out, exploreEvent{op: exploreServe, n: n, path: path, method: http.MethodGet, fail: true})
		}
	}
	for i := range b.held {
		for _, fail := range []bool{false, true} {
			out = append(out, exploreEvent{op: exploreSend, n: i, fail: fail}, exploreEvent{op: exploreFinish, n: i, fail: fail})
		}
	}
	for _, op := range []exploreOp{exploreSweep, exploreTick, exploreShutdown, exploreResume, exploreStop} {
		out = append(out, exploreEvent{op: op})
	}
	return out
}

type exploreStatus uint8

const (
	exploreGone exploreStatus = iota
	exploreStaged
	exploreLive
)

// exploreRoute is one handle: what the reference says of its route, and the
// gateway's own route for the state key.
type exploreRoute struct {
	ref     RouteRef
	host    string
	oneShot bool
	at      exploreStatus
	left    time.Duration // of the stage while staged, of a one-shot route while live
	spent   bool          // the one-shot request was accepted
	staged  *Staged
	own     *route
}

// accepts is the reference's answer to whether a request reaches upstream.
func (h *exploreRoute) accepts(method, path string) bool {
	if h.at != exploreLive || h.oneShot && h.left == 0 {
		return false
	}
	switch path {
	case explorePlain:
		return method == http.MethodGet || method == http.MethodHead
	case exploreOnce:
		return h.oneShot && method == http.MethodGet && !h.spent
	}
	return false
}

// exploreRequest is one request and the upstream it reaches.
type exploreRequest struct {
	slot      int
	route     *exploreRoute
	path      string
	sent      bool // registered, and waiting for upstream to answer
	cancelled bool

	hold bool // it waits for the explorer at each upstream step
	down bool // no engine runs
	// at receives when a held request reaches an upstream step, answer says
	// whether the step succeeds, and done closes when the handler returns.
	at     chan struct{}
	answer chan bool
	done   chan struct{}

	asked    bool // it called Config.Transport
	upstream *http.Request
	rec      *httptest.ResponseRecorder
}

func (q *exploreRequest) step() bool {
	if !q.hold {
		return !q.down
	}
	q.at <- struct{}{}
	return <-q.answer
}

// next reports whether a held request reached an upstream step rather than
// its end.
func (q *exploreRequest) next() bool {
	select {
	case <-q.at:
		return true
	case <-q.done:
		return false
	}
}

func (q *exploreRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	q.upstream = r
	if !q.step() {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		return nil, errExploreUpstream
	}
	return reply(r, http.StatusOK, "x")
}

type exploreListener struct {
	closed chan struct{}
	once   sync.Once
}

func (l *exploreListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *exploreListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *exploreListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func (l *exploreListener) isClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

// exploreRun is one history replayed: a real gateway beside the reference.
type exploreRun struct {
	t     *testing.T
	e     *explorer
	g     *Gateway
	trail []exploreEvent
	now   time.Time

	slots     [2]*exploreRoute
	held      []*exploreRequest
	newest    *exploreRequest // the one whose handler calls Config.Transport next
	suspended bool
	closed    bool

	listeners []*exploreListener
	listening bool
	opened    int

	failed     []RouteRef // what Hooks.Failed received in the last event
	wantFailed []RouteRef

	returned strings.Builder // what the calls of the last event returned
	moved    *exploreRequest // the request the last event drove
	record   bool            // observe the next event
	out      string          // what an observed event returned and caused
}

func (r *exploreRun) saw(outcome string) {
	if !r.e.merging {
		r.e.seen[outcome] = true
	}
}

func (r *exploreRun) fatalf(format string, args ...any) {
	r.t.Helper()
	r.t.Fatalf("%s: %s\nafter: %v", r.e.bounds.name, fmt.Sprintf(format, args...), r.trail)
}

func (r *exploreRun) transport() (http.RoundTripper, error) {
	q := r.newest
	q.asked = true
	if !q.step() {
		return nil, errExploreUpstream
	}
	return q, nil
}

// refusal is what Stage and Activate return while the gateway is not serving.
func (r *exploreRun) refusal() error {
	switch {
	case r.closed:
		return net.ErrClosed
	case r.suspended:
		return ErrSuspended
	}
	return nil
}

func (r *exploreRun) live(id string) *exploreRoute {
	for _, h := range r.slots {
		if h != nil && h.at == exploreLive && h.ref.ID == id {
			return h
		}
	}
	return nil
}

// revoke ends h and cancels the requests it has registered.
func (r *exploreRun) revoke(h *exploreRoute) {
	h.at, h.left = exploreGone, 0
	for _, q := range r.held {
		if q.route == h && q.sent {
			q.cancelled = true
		}
	}
}

// end drops a held request whose handler returned. A one-shot request takes its
// route with it.
func (r *exploreRun) end(q *exploreRequest) {
	r.held = slices.DeleteFunc(r.held, func(o *exploreRequest) bool { return o == q })
	if q.path == exploreOnce && q.route.at == exploreLive {
		r.revoke(q.route)
	}
}

func (r *exploreRun) enabled(ev exploreEvent) bool {
	switch ev.op {
	case exploreStage, exploreOpen:
		// A handle is reused once its route ended and its requests returned.
		h := r.slots[ev.n]
		return h == nil || h.at == exploreGone && !slices.ContainsFunc(r.held, func(q *exploreRequest) bool { return q.route == h })
	case exploreActivate, exploreDiscard, exploreClose, exploreCancel, exploreServe:
		return r.slots[ev.n] != nil
	case exploreStart:
		return r.slots[ev.n] != nil && len(r.held) < r.e.bounds.held
	case exploreSend, exploreFinish:
		return ev.n < len(r.held) && r.held[ev.n].sent == (ev.op == exploreFinish)
	}
	return true
}

func (r *exploreRun) apply(ev exploreEvent) {
	r.trail = append(r.trail, ev)
	r.failed, r.wantFailed, r.moved = nil, nil, nil
	r.returned.Reset()
	r.saw(exploreOpNames[ev.op])
	opened, closed := len(r.listeners), r.closedListeners()
	switch ev.op {
	case exploreStage:
		r.stage(ev)
	case exploreActivate:
		r.activate(r.slots[ev.n])
	case exploreOpen:
		if h := r.stage(ev); h != nil {
			r.activate(h)
		}
	case exploreDiscard:
		h := r.slots[ev.n]
		r.g.Discard(h.staged)
		if h.at == exploreStaged {
			r.revoke(h)
		}
	case exploreClose:
		h := r.slots[ev.n]
		r.g.Close(h.ref)
		switch {
		case h.at == exploreLive:
			r.saw(sawClosed)
			r.revoke(h)
		case r.live(h.ref.ID) != nil:
			r.saw(sawStaleClose)
		}
	case exploreCancel:
		h := r.slots[ev.n]
		want := 0
		for _, q := range r.held {
			if h.at == exploreLive && q.route == h && q.sent {
				q.cancelled = true
				want++
			}
		}
		got := r.g.Cancel(h.ref)
		if got != want {
			r.fatalf("Cancel(%v) = %d, want %d", h.ref, got, want)
		}
		if want > 0 {
			r.saw(sawCanceled)
		}
		fmt.Fprintf(&r.returned, "canceled=%d;", got)
	case exploreServe:
		r.serve(ev)
	case exploreStart:
		r.start(ev)
	case exploreSend:
		r.send(r.held[ev.n], ev.fail)
	case exploreFinish:
		r.finish(r.held[ev.n], ev.fail)
	case exploreSweep:
		r.g.Sweep()
		for _, h := range r.slots {
			if h == nil || h.left != 0 {
				continue
			}
			switch {
			case h.at == exploreStaged:
				r.saw(sawSweptStage)
				r.revoke(h)
			case h.at == exploreLive && h.oneShot:
				r.saw(sawSweptRoute)
				r.revoke(h)
			}
		}
	case exploreTick:
		r.now = r.now.Add(OneShotLife)
		for _, h := range r.slots {
			if h != nil {
				h.left = max(0, h.left-OneShotLife)
			}
		}
	case exploreShutdown:
		r.g.Shutdown()
		r.shutdown()
	case exploreResume:
		r.g.Resume()
		r.suspended = false
	case exploreStop:
		r.g.Stop()
		r.closed = true
		r.shutdown()
	}
	// Held requests that compare equal are interchangeable, so events name them
	// by their place in this order.
	slices.SortStableFunc(r.held, func(a, b *exploreRequest) int {
		return strings.Compare(a.describe(), b.describe())
	})
	r.check()
	if r.record {
		r.out = r.observe(len(r.listeners)-opened, r.closedListeners()-closed)
	}
}

func (r *exploreRun) closedListeners() int {
	n := 0
	for _, l := range r.listeners {
		if l.isClosed() {
			n++
		}
	}
	return n
}

// observe renders what the last event returned and caused, for the merge check.
// It holds nothing that differs between two histories by chance: a token is not
// named, and a listener is named by what happened to it.
func (r *exploreRun) observe(opened, closed int) string {
	var b strings.Builder
	b.WriteString(r.returned.String())
	if q := r.moved; q != nil {
		fmt.Fprintf(&b, "asked=%t;", q.asked)
		if u := q.upstream; u != nil {
			fmt.Fprintf(&b, "upstream=%s %s host=%s header=%v;", u.Method, u.URL, u.Host, u.Header)
		}
		if !slices.Contains(r.held, q) {
			fmt.Fprintf(&b, "reply=%d header=%v body=%q;", q.rec.Code, q.rec.Header(), q.rec.Body.String())
		}
	}
	fmt.Fprintf(&b, "failed=%v;opened=%d;closed=%d;addr=%s;", r.failed, opened, closed, r.g.Addr())
	for _, id := range exploreIDs {
		fmt.Fprintf(&b, "has=%t;stalled=%t;", r.g.Has(id), r.g.Stalled(id, r.now, 0))
	}
	for _, q := range r.held {
		if q.sent {
			fmt.Fprintf(&b, "%s upstream canceled=%t;", q.describe(), q.upstream.Context().Err() != nil)
		}
	}
	// What is left of the deadlines the gateway holds.
	for n, h := range r.slots {
		switch {
		case h == nil:
		case r.g.stages[h.own.token] == h.own:
			fmt.Fprintf(&b, "%d stage=%v;", n, max(0, h.own.stagedAt.Add(StageLife).Sub(r.now)))
		case r.g.routes[h.own.id] == h.own && h.own.oneShot():
			fmt.Fprintf(&b, "%d life=%v;", n, max(0, h.own.deadline.Sub(r.now)))
		}
	}
	return b.String()
}

// reference renders the reference's state.
func (r *exploreRun) reference() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%t,%t,%t", r.suspended, r.closed, r.listening)
	for _, h := range r.slots {
		if h == nil {
			b.WriteString("|-")
			continue
		}
		fmt.Fprintf(&b, "|%s,%d,%s,%t,%d,%v,%t", h.ref.ID, h.ref.Serial, h.host, h.oneShot, h.at, h.left, h.spent)
	}
	for _, q := range r.held {
		b.WriteByte('|')
		b.WriteString(q.describe())
	}
	return b.String()
}

func (q *exploreRequest) describe() string {
	return fmt.Sprintf("%d%s,%t,%t", q.slot, q.path, q.sent, q.cancelled)
}

func (r *exploreRun) shutdown() {
	r.suspended = true
	for _, h := range r.slots {
		if h != nil {
			r.revoke(h)
		}
	}
}

func (r *exploreRun) stage(ev exploreEvent) *exploreRoute {
	resources := []Resource{{Path: explorePlain}}
	if ev.oneShot {
		resources = append(resources, Resource{Path: exploreOnce, OneShot: true})
	}
	// The gateway only compares serials, so a handle's number serves as one.
	h := &exploreRoute{
		ref:     RouteRef{ID: ev.id, Serial: uint64(ev.n + 1)},
		host:    "host" + strconv.Itoa(ev.n) + ".test",
		oneShot: ev.oneShot,
		at:      exploreStaged,
		left:    StageLife,
	}
	st, err := r.g.Stage(Spec{ID: h.ref.ID, Serial: h.ref.Serial, Host: h.host, Resources: resources})
	want := r.refusal()
	if !errors.Is(err, want) {
		r.fatalf("Stage: err = %v, want %v", err, want)
	}
	fmt.Fprintf(&r.returned, "stage=%v;", err)
	switch want {
	case net.ErrClosed:
		r.saw(sawStageStopped)
	case ErrSuspended:
		r.saw(sawStageSuspended)
	}
	if err != nil {
		return nil
	}
	for _, u := range st.URLs {
		fmt.Fprintf(&r.returned, "%s;", strings.Replace(u, st.token, "<token>", 1))
	}
	if l, ok := r.g.ln.(*exploreListener); ok && !slices.Contains(r.listeners, l) {
		r.listeners = append(r.listeners, l)
		r.e.used.Add(1)
	}
	h.staged, h.own = st, r.g.stages[st.token]
	if h.own == nil {
		r.fatalf("Stage filed no stage under its token")
	}
	r.slots[ev.n] = h
	return h
}

func (r *exploreRun) activate(h *exploreRoute) {
	err := r.g.Activate(h.staged)
	want := r.refusal()
	switch {
	case want == net.ErrClosed:
		r.saw(sawActStopped)
	case want == ErrSuspended:
		r.saw(sawActSuspended)
	case h.at != exploreStaged:
		want = ErrNotStaged
		r.saw(sawActNotStaged)
	case h.left == 0:
		want = ErrNotStaged
		r.saw(sawActExpired)
		r.revoke(h)
	default:
		if old := r.live(h.ref.ID); old != nil {
			r.saw(sawReplaced)
			r.revoke(old)
		}
		h.at, h.left = exploreLive, 0
		if h.oneShot {
			h.left = OneShotLife
		}
	}
	if !errors.Is(err, want) {
		r.fatalf("Activate: err = %v, want %v", err, want)
	}
	fmt.Fprintf(&r.returned, "activate=%v;", err)
}

// request prepares a request for the handle's token and says whether the
// reference lets it reach upstream.
func (r *exploreRun) request(ev exploreEvent) (q *exploreRequest, req *http.Request, accepted bool) {
	h := r.slots[ev.n]
	q = &exploreRequest{slot: ev.n, route: h, path: ev.path, rec: httptest.NewRecorder()}
	r.newest, r.moved = q, q
	accepted = h.accepts(ev.method, ev.path)
	switch {
	case accepted && ev.method == http.MethodHead:
		r.saw(sawHead)
	case accepted && ev.path == exploreOnce:
		r.saw(sawOnceGet)
	case accepted && !h.oneShot:
		r.saw(sawReusableGet)
	case accepted:
	case h.at != exploreLive:
		r.saw(sawNotLive)
	case h.oneShot && h.left == 0:
		r.saw(sawLifeOver)
	case ev.method == http.MethodPost:
		r.saw(sawPost)
	case ev.path == exploreOnce && h.spent:
		r.saw(sawSecondOnce)
	}
	return q, &http.Request{Method: ev.method, URL: &url.URL{Path: "/d/" + h.staged.token + ev.path}, Header: http.Header{}}, accepted
}

func (r *exploreRun) status(q *exploreRequest, want int) {
	if q.rec.Code != want {
		r.fatalf("%s: status %d, want %d", q.path, q.rec.Code, want)
	}
}

func (r *exploreRun) checkUpstream(q *exploreRequest) {
	if q.upstream == nil {
		r.fatalf("an accepted request did not reach upstream")
	}
	if u := q.upstream.URL; u.Host != q.route.host || u.Path != q.path {
		r.fatalf("upstream got %s%s, want %s%s", u.Host, u.Path, q.route.host, q.path)
	}
}

func (r *exploreRun) serve(ev exploreEvent) {
	q, req, accepted := r.request(ev)
	q.down = ev.fail
	r.g.ServeHTTP(q.rec, req)
	switch {
	case !accepted:
		r.status(q, http.StatusNotFound)
		if q.asked {
			r.fatalf("a refused request asked for the transport")
		}
		return
	case ev.fail:
		r.status(q, http.StatusBadGateway)
		r.saw(sawReported)
		r.wantFailed = []RouteRef{q.route.ref}
	default:
		r.status(q, http.StatusOK)
		r.checkUpstream(q)
	}
	if ev.path == exploreOnce {
		q.route.spent = true
		r.revoke(q.route)
	}
}

func (r *exploreRun) start(ev exploreEvent) {
	q, req, accepted := r.request(ev)
	q.hold = true
	q.at, q.answer, q.done = make(chan struct{}), make(chan bool), make(chan struct{})
	g := r.g
	go func() {
		defer close(q.done)
		g.ServeHTTP(q.rec, req)
	}()
	reached := q.next()
	switch {
	case accepted && !reached:
		r.fatalf("an accepted request ended with status %d", q.rec.Code)
	case !accepted && reached:
		r.fatalf("a refused request asked for the transport")
	case accepted:
		if ev.path == exploreOnce {
			q.route.spent = true
		}
		r.held = append(r.held, q)
	default:
		r.status(q, http.StatusNotFound)
	}
}

func (r *exploreRun) send(q *exploreRequest, fail bool) {
	r.moved = q
	q.answer <- !fail
	reached := q.next()
	// A route that ended while its request asked for the transport refuses it.
	registers := !fail && q.route.at == exploreLive
	if reached != registers {
		r.fatalf("a request reached upstream: %t, want %t", reached, registers)
	}
	switch {
	case registers:
		q.sent = true
		r.checkUpstream(q)
		return
	case fail:
		// Nothing has canceled it, even when its route ended meanwhile; the ref
		// tells the caller which route that was.
		r.status(q, http.StatusBadGateway)
		r.saw(sawReported)
		r.wantFailed = []RouteRef{q.route.ref}
	default:
		r.status(q, http.StatusNotFound)
		r.saw(sawRouteEnded)
	}
	r.end(q)
}

func (r *exploreRun) finish(q *exploreRequest, fail bool) {
	r.moved = q
	q.answer <- !fail
	if q.next() {
		r.fatalf("an answered request called upstream again")
	}
	if fail {
		r.status(q, http.StatusBadGateway)
		if q.cancelled {
			r.saw(sawUnreported)
		} else {
			r.saw(sawReported)
			r.wantFailed = []RouteRef{q.route.ref}
		}
	} else {
		r.status(q, http.StatusOK)
	}
	r.end(q)
}

// check compares what the gateway reports with the reference after an event.
func (r *exploreRun) check() {
	staged, live := 0, 0
	for _, h := range r.slots {
		switch {
		case h == nil:
		case h.at == exploreStaged:
			staged++
		case h.at == exploreLive:
			live++
		}
	}
	for _, id := range exploreIDs {
		h := r.live(id)
		if got := r.g.Has(id); got != (h != nil) {
			r.fatalf("Has(%s) = %t, want %t", id, got, h != nil)
		}
		waiting := h != nil && slices.ContainsFunc(r.held, func(q *exploreRequest) bool { return q.route == h && q.sent })
		if got := r.g.Stalled(id, r.now, 0); got != waiting {
			r.fatalf("Stalled(%s) = %t, want %t", id, got, waiting)
		}
	}
	for _, q := range r.held {
		if q.sent && (q.upstream.Context().Err() != nil) != q.cancelled {
			r.fatalf("%s: upstream request canceled: %t, want %t", q.path, !q.cancelled, q.cancelled)
		}
	}
	if !slices.Equal(r.failed, r.wantFailed) {
		r.fatalf("Hooks.Failed got %v, want %v", r.failed, r.wantFailed)
	}
	if len(r.g.routes) != live || len(r.g.tokens) != live || len(r.g.stages) != staged {
		r.fatalf("the gateway files %d routes, %d tokens and %d stages, want %d, %d and %d",
			len(r.g.routes), len(r.g.tokens), len(r.g.stages), live, live, staged)
	}
	listening := staged+live > 0
	if got := r.g.Addr() != ""; got != listening {
		r.fatalf("listening: %t, want %t", got, listening)
	}
	switch {
	case listening && !r.listening:
		r.opened++
	case !listening && r.listening:
		r.saw(sawUnbound)
	}
	r.listening = listening
	if len(r.listeners) != r.opened {
		r.fatalf("%d listeners opened, want %d", len(r.listeners), r.opened)
	}
	for i, l := range r.listeners {
		if listening && i == len(r.listeners)-1 {
			if l.isClosed() {
				r.fatalf("the listener in use is closed")
			}
			continue
		}
		r.awaitClosed(l)
	}
}

// awaitClosed waits for a listener the gateway let go of; a server can close it
// from its own goroutine.
func (r *exploreRun) awaitClosed(l *exploreListener) {
	if l.isClosed() {
		return
	}
	select {
	case <-l.closed:
	case <-time.After(5 * time.Second):
		r.fatalf("a listener with no route or stage is still open")
	}
}

// close ends every held request and the gateway, so a replay leaves nothing
// running.
func (r *exploreRun) close() {
	for _, q := range r.held {
		q.answer <- false
		<-q.done
	}
	r.g.Stop()
	for _, l := range r.listeners {
		r.awaitClosed(l)
	}
}

// The field audit. Every field of Gateway, route and request has an entry: an
// encoder, or nil for a field that is no part of the state. The test fails on a
// field without an entry. The merge check tests that histories with equal keys
// have equal futures, which is what a canonical or missing value claims.

type exploreFields[T any] map[string]func(*exploreRun, *T) string

var exploreGatewayFields = exploreFields[Gateway]{
	"cfg":  nil, // set by New, never written
	"log":  nil,
	"now":  nil, // the explorer's clock; its effect shows in the routes' ages
	"pool": nil, // copy buffers
	"mu":   nil,
	// Which listener is bound is checked against the ones that were opened.
	"ln":  func(_ *exploreRun, g *Gateway) string { return strconv.FormatBool(g.ln != nil) },
	"srv": func(_ *exploreRun, g *Gateway) string { return strconv.FormatBool(g.srv != nil) },
	// The maps hold the handles' routes, under random tokens.
	"routes": func(r *exploreRun, g *Gateway) string {
		return r.filed(func(rt *route) bool { return g.routes[rt.id] == rt })
	},
	"tokens": func(r *exploreRun, g *Gateway) string {
		return r.filed(func(rt *route) bool { return g.tokens[rt.token] == rt })
	},
	"stages": func(r *exploreRun, g *Gateway) string {
		return r.filed(func(rt *route) bool { return g.stages[rt.token] == rt })
	},
	"closed":    func(_ *exploreRun, g *Gateway) string { return strconv.FormatBool(g.closed) },
	"suspended": func(_ *exploreRun, g *Gateway) string { return strconv.FormatBool(g.suspended) },
	"drains":    nil, // servers without connections end their drains on their own
	"drainCtx":  func(_ *exploreRun, g *Gateway) string { return strconv.FormatBool(g.drainCtx.Err() != nil) },
	"cutDrains": nil,
}

var exploreRouteFields = exploreFields[route]{
	"id":     func(_ *exploreRun, rt *route) string { return rt.id },
	"serial": func(_ *exploreRun, rt *route) string { return strconv.FormatUint(rt.serial, 10) },
	"host":   func(_ *exploreRun, rt *route) string { return rt.host },
	// A token is random and only compared, so where it is filed stands for it.
	"token": func(r *exploreRun, rt *route) string {
		switch {
		case r.g.stages[rt.token] == rt:
			return "staged"
		case r.g.tokens[rt.token] == rt:
			return "live"
		}
		return "gone"
	},
	"headers":   func(_ *exploreRun, rt *route) string { return fmt.Sprint(rt.headers) },
	"resources": func(_ *exploreRun, rt *route) string { return fmt.Sprintf("%+v", rt.resources) },
	"meter":     func(_ *exploreRun, rt *route) string { return strconv.FormatBool(rt.meter != nil) },
	// A time is only compared with the clock, so what is left of it stands for
	// it, and every passed instant is alike. Only a live one-shot route reads
	// its deadline, and only a stage reads stagedAt.
	"deadline": func(r *exploreRun, rt *route) string {
		if r.g.routes[rt.id] != rt || !rt.oneShot() {
			return "-"
		}
		return max(0, rt.deadline.Sub(r.now)).String()
	},
	"stagedAt": func(r *exploreRun, rt *route) string {
		if r.g.stages[rt.token] != rt {
			return "-"
		}
		return max(0, rt.stagedAt.Add(StageLife).Sub(r.now)).String()
	},
	"claimed": func(_ *exploreRun, rt *route) string { return strconv.FormatBool(rt.claimed) },
	"requests": func(r *exploreRun, rt *route) string {
		all := make([]string, 0, len(rt.requests))
		for rq := range rt.requests {
			var b strings.Builder
			exploreEncode(r, &b, r.e.request, rq)
			all = append(all, b.String())
		}
		slices.Sort(all)
		return strings.Join(all, ",")
	},
}

var exploreRequestFields = exploreFields[request]{
	"cancel": nil, // its effect is the held request's canceled upstream context
	// Only Stalled reads the age, and the explorer asks it with no window.
	"waitingSince": func(_ *exploreRun, rq *request) string { return strconv.FormatBool(rq.waitingSince.Load() != 0) },
}

// filed lists the handles whose route in accepts.
func (r *exploreRun) filed(in func(*route) bool) string {
	var b strings.Builder
	for n, h := range r.slots {
		if h != nil && in(h.own) {
			b.WriteString(strconv.Itoa(n))
		}
	}
	return b.String()
}

type exploreField[T any] struct {
	name   string
	encode func(*exploreRun, *T) string
}

// exploreAudit returns T's encoded fields in order, and fails on a field with no
// entry or an entry with no field.
func exploreAudit[T any](t *testing.T, entries exploreFields[T]) []exploreField[T] {
	t.Helper()
	typ := reflect.TypeFor[T]()
	var out []exploreField[T]
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		encode, ok := entries[name]
		if !ok {
			t.Fatalf("field audit: %s.%s is not classified", typ.Name(), name)
		}
		if encode != nil {
			out = append(out, exploreField[T]{typ.Name() + "." + name, encode})
		}
	}
	if len(entries) != typ.NumField() {
		t.Fatalf("field audit: %s has %d fields and %d entries", typ.Name(), typ.NumField(), len(entries))
	}
	return out
}

func exploreEncode[T any](r *exploreRun, b *strings.Builder, fields []exploreField[T], x *T) {
	for _, f := range fields {
		v := f.encode(r, x)
		// The merge check reaches only states the search has recorded.
		if !r.e.merging {
			if first, ok := r.e.first[f.name]; !ok {
				r.e.first[f.name] = v
			} else if first != v {
				r.e.varies[f.name] = true
			}
		}
		b.WriteString(v)
		b.WriteByte(';')
	}
}

// key is the state: the audited fields, and the requests the explorer holds.
func (r *exploreRun) key() string {
	var b strings.Builder
	exploreEncode(r, &b, r.e.gateway, r.g)
	for _, h := range r.slots {
		b.WriteByte('|')
		if h != nil {
			exploreEncode(r, &b, r.e.route, h.own)
		}
	}
	for _, q := range r.held {
		b.WriteByte('|')
		b.WriteString(q.describe())
	}
	return b.String()
}

type explorer struct {
	t       *testing.T
	bounds  exploreBounds
	events  []exploreEvent
	gateway []exploreField[Gateway]
	route   []exploreField[route]
	request []exploreField[request]
	used    *atomic.Int64 // listeners some run's gateway used

	first   map[string]string // each field's first value
	varies  map[string]bool   // the fields that had another
	seen    map[string]bool   // the ops and outcomes the search met
	merging bool              // the search is over, and runs share only what they read
}

// replay runs a history on a new gateway. The caller closes the run.
func (e *explorer) replay(t *testing.T, path []uint8) *exploreRun {
	r := &exploreRun{t: t, e: e, now: time.Unix(1000, 0)}
	r.g = New(Config{
		Transport: r.transport,
		Now:       func() time.Time { return r.now },
		Hooks:     Hooks{Failed: func(ref RouteRef) { r.failed = append(r.failed, ref) }},
	})
	for n, i := range path {
		if !r.enabled(e.events[i]) {
			r.fatalf("merge check: a replayed history cannot take %v", e.events[i])
		}
		r.record = n == len(path)-1
		r.apply(e.events[i])
	}
	return r
}

// exploreEnd is where a history ends.
type exploreEnd struct {
	key  string // the state
	ref  string // the reference's state
	out  string // what the last event returned and caused
	open []bool // the events that can happen next
}

func (e *explorer) reach(t *testing.T, path []uint8) exploreEnd {
	r := e.replay(t, path)
	defer r.close()
	end := exploreEnd{key: r.key(), ref: r.reference(), out: r.out, open: make([]bool, len(e.events))}
	for i, ev := range e.events {
		end.open[i] = r.enabled(ev)
	}
	return end
}

func (e *explorer) history(path []uint8) []exploreEvent {
	out := make([]exploreEvent, len(path))
	for i, n := range path {
		out[i] = e.events[n]
	}
	return out
}

// exploreNode is a state as the first history to reach it found it.
type exploreNode struct {
	path []uint8
	ref  string
	open []bool
	next []int    // the state each open event leads to
	out  []string // what each open event returns and causes
}

// exploreArrival is another history that reached a known state.
type exploreArrival struct {
	path []uint8
	to   int
}

func (e *explorer) explore() {
	t := e.t
	start := e.reach(t, nil)
	states := map[string]int{start.key: 0}
	nodes := []*exploreNode{{ref: start.ref, open: start.open}}
	var others []exploreArrival
	used := make([]bool, len(e.events))
	transitions, longest := 0, 0
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		n.next, n.out = make([]int, len(e.events)), make([]string, len(e.events))
		for ev := range e.events {
			if !n.open[ev] {
				continue
			}
			used[ev] = true
			transitions++
			path := append(slices.Clip(n.path), uint8(ev))
			end := e.reach(t, path)
			to, known := states[end.key]
			switch {
			case !known:
				to = len(nodes)
				states[end.key] = to
				nodes = append(nodes, &exploreNode{path: path, ref: end.ref, open: end.open})
				longest = max(longest, len(path))
				if len(nodes) > exploreMaxStates {
					t.Fatalf("%s: more than %d states", e.bounds.name, exploreMaxStates)
				}
			case !slices.Equal(end.open, nodes[to].open):
				t.Fatalf("%s: merge check: two histories with one key allow different events\nfirst: %v\nother: %v",
					e.bounds.name, e.history(nodes[to].path), e.history(path))
			case end.ref != nodes[to].ref:
				t.Fatalf("%s: merge check: two histories with one key have different reference states\nfirst: %v %s\nother: %v %s",
					e.bounds.name, e.history(nodes[to].path), nodes[to].ref, e.history(path), end.ref)
			default:
				others = append(others, exploreArrival{path, to})
			}
			n.next[ev], n.out[ev] = to, end.out
		}
	}
	for i, ev := range e.events {
		if !used[i] {
			t.Fatalf("%s: no state allows %v", e.bounds.name, ev)
		}
	}
	checked := e.merge(states, nodes, others)
	t.Logf("%s: fixpoint: states=%d transitions=%d longest-path=%d merge-checked=%d", e.bounds.name, len(nodes), transitions, longest, checked)
}

// merge is the merge check: every other history that reached a known state is
// extended by every event it allows. Each extension must return and cause what
// the first history's did and end in the same state, for the gateway and for the
// reference. The histories are shared out among parallel subtests.
func (e *explorer) merge(states map[string]int, nodes []*exploreNode, others []exploreArrival) int64 {
	e.merging = true
	want := int64(0)
	for _, a := range others {
		for _, open := range nodes[a.to].open {
			if open {
				want++
			}
		}
	}
	var checked atomic.Int64
	workers := runtime.GOMAXPROCS(0)
	e.t.Run("merge-"+e.bounds.name, func(t *testing.T) {
		for w := range workers {
			t.Run(strconv.Itoa(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(others); i += workers {
					a, n := others[i], nodes[others[i].to]
					for ev := range e.events {
						if !n.open[ev] {
							continue
						}
						end := e.reach(t, append(slices.Clip(a.path), uint8(ev)))
						to, known := states[end.key]
						differ := ""
						switch {
						case end.out != n.out[ev]:
							differ = fmt.Sprintf("return or cause something else\nfirst: %s\nother: %s", n.out[ev], end.out)
						case !known || to != n.next[ev]:
							differ = "reach different states"
						case end.ref != nodes[to].ref:
							differ = fmt.Sprintf("leave different reference states\nfirst: %s\nother: %s", nodes[to].ref, end.ref)
						}
						if differ != "" {
							t.Fatalf("%s: merge check: after %v, two histories with one key %s\nfirst: %v\nother: %v",
								e.bounds.name, e.events[ev], differ, e.history(n.path), e.history(a.path))
						}
						checked.Add(1)
					}
				}
			})
		}
	})
	if e.t.Failed() {
		e.t.FailNow()
	}
	// A subtest filter can leave workers out, and a walk can have nothing to merge.
	got := checked.Load()
	if want == 0 || got != want {
		e.t.Fatalf("%s: merge check compared %d of %d extensions", e.bounds.name, got, want)
	}
	return got
}

func TestGatewayExplore(t *testing.T) {
	gatewayFields := exploreAudit(t, exploreGatewayFields)
	routeFields := exploreAudit(t, exploreRouteFields)
	requestFields := exploreAudit(t, exploreRequestFields)

	// The hook is one for the process, so it only counts: each run records the
	// listener its own gateway uses, and the two counts must agree.
	var bound, used atomic.Int64
	t.Cleanup(SetListenerForTest(func() (net.Listener, error) {
		bound.Add(1)
		return &exploreListener{closed: make(chan struct{})}, nil
	}))

	first, varies, seen := map[string]string{}, map[string]bool{}, map[string]bool{}
	for _, bounds := range []exploreBounds{
		{name: "routes", ids: [2][]string{{"a"}, {"a", "b"}}},
		{name: "requests", ids: [2][]string{{"a"}, {"a"}}, held: 2},
	} {
		e := &explorer{t: t, bounds: bounds, events: bounds.events(), gateway: gatewayFields, route: routeFields, request: requestFields, used: &used, first: first, varies: varies, seen: seen}
		e.explore()
	}
	if bound.Load() != used.Load() {
		t.Fatalf("%d listeners bound, %d used", bound.Load(), used.Load())
	}

	for _, want := range slices.Concat(exploreOpNames[:], exploreOutcomes) {
		if !seen[want] {
			t.Errorf("never happened: %s", want)
		}
	}

	// Fields that no event of either exploration changes.
	fixed := []string{"request.waitingSince", "route.headers", "route.meter"}
	var got []string
	for name := range first {
		if !varies[name] {
			got = append(got, name)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, fixed) {
		t.Fatalf("fields no event changes: %v, want %v", got, fixed)
	}
}
