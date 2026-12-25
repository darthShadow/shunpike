package device

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

// The tests share process-wide platform state, so none of them runs in parallel.

var rigStart = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeSession is an engine generation that a test steers.
type fakeSession struct {
	r  *rig
	id int

	mu         sync.Mutex
	class      engine.PathClass
	minRTT     time.Duration // what Path reports as the direct path's lowest round trip
	readyCh    chan struct{}
	readyOnce  sync.Once
	entered    chan struct{} // one value per Ready call, up to its capacity
	coordCalls int
	coordOpts  []coordclient.Options
	coordErr   error
	netChanges int
	policies   []engine.Policy
	idle       int
	rebinds    int
	closed     bool
	// closeCh closes with the session, for a Ready wait that ends with its engine
	// (the rig's readyClosed).
	closeCh   chan struct{}
	closeOnce sync.Once
	// localDenied is what LocalNetworkDenied answers.
	localDenied bool
	// coordHold, when set when the engine starts, holds every Coordinate call until
	// answerCoordination closes it: coordination that has not answered yet.
	coordHold chan struct{}
	coordOnce sync.Once
	// onSetPolicy, when set, runs before SetPolicy records its policy.
	onSetPolicy func()
}

func (s *fakeSession) CloseIdle() { s.mu.Lock(); s.idle++; s.mu.Unlock() }
func (s *fakeSession) Rebind()    { s.mu.Lock(); s.rebinds++; s.mu.Unlock() }
func (s *fakeSession) Confirmed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.class == engine.PathDirect
}
func (s *fakeSession) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.closeOnce.Do(func() { close(s.closeCh) })
	return nil
}
func (s *fakeSession) Path(protocol.NodeKey) engine.PathStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return engine.PathStatus{Class: s.class, MinRTT: s.minRTT}
}
func (s *fakeSession) Ready(ctx context.Context, _ protocol.NodeKey) error {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	// The real engine's Ready returns net.ErrClosed when its engine closes; the rig
	// does so only when a test asks (readyClosed), and a nil channel never fires.
	var closed <-chan struct{}
	if s.r.readyClosed {
		closed = s.closeCh
	}
	select {
	case <-s.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-closed:
		return net.ErrClosed
	}
}
func (s *fakeSession) Coordinate(ctx context.Context, o coordclient.Options) error {
	if hold := s.coordHold; hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if d := s.r.coordDelay; d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coordCalls++
	s.coordOpts = append(s.coordOpts, o)
	return s.coordErr
}
func (s *fakeSession) NetworkChanged() {
	s.r.note("network-changed")
	s.mu.Lock()
	s.netChanges++
	s.mu.Unlock()
}
func (s *fakeSession) LocalNetworkDenied() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.localDenied
}
func (s *fakeSession) denyLocalNetwork() { s.mu.Lock(); s.localDenied = true; s.mu.Unlock() }
func (s *fakeSession) RoundTripper() http.RoundTripper {
	return roundTripFunc(func(req *http.Request) (*http.Response, error) { return s.r.upstream(s.id, req) })
}
func (s *fakeSession) SetPolicy(p engine.Policy) error {
	if s.onSetPolicy != nil {
		s.onSetPolicy()
	}
	s.mu.Lock()
	s.policies = append(s.policies, p)
	s.mu.Unlock()
	return nil
}

// makeReady gives the session a confirmed direct path and ends every Ready wait.
func (s *fakeSession) makeReady() {
	s.mu.Lock()
	s.class = engine.PathDirect
	s.mu.Unlock()
	s.readyOnce.Do(func() { close(s.readyCh) })
}

// answerCoordination lets the session's held Coordinate calls, and every later
// one, succeed. It does nothing for a session that holds none.
func (s *fakeSession) answerCoordination() {
	if s.coordHold != nil {
		s.coordOnce.Do(func() { close(s.coordHold) })
	}
}

func (s *fakeSession) setClass(c engine.PathClass) { s.mu.Lock(); s.class = c; s.mu.Unlock() }
func (s *fakeSession) setMinRTT(d time.Duration)   { s.mu.Lock(); s.minRTT = d; s.mu.Unlock() }
func (s *fakeSession) isClosed() bool              { s.mu.Lock(); defer s.mu.Unlock(); return s.closed }
func (s *fakeSession) coordinated() int            { s.mu.Lock(); defer s.mu.Unlock(); return s.coordCalls }
func (s *fakeSession) changes() int                { s.mu.Lock(); defer s.mu.Unlock(); return s.netChanges }
func (s *fakeSession) lastOpts() coordclient.Options {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.coordOpts[len(s.coordOpts)-1]
}

// Engine returns the rig's engine, which is nil unless a test gives it one: a
// direct speed test and the automatic check dial and watch it.
func (s *fakeSession) Engine() *engine.Engine { return s.r.eng }

// rig is one Client over fake engines, a fake clock and budgets a test expires.
type rig struct {
	t *testing.T
	c *Client
	// eng is what every fake session's Engine returns. A test sets it before it
	// starts a session.
	eng *engine.Engine

	nowNs atomic.Int64
	// startReady makes every new engine ready with a direct path at once.
	startReady bool

	mu        sync.Mutex
	sessions  []*fakeSession
	launches  []launchArgs
	launchErr error
	// coordErr is what every new engine's Coordinate returns.
	coordErr error
	// coordDelay is how long every Coordinate call takes before it answers; a test
	// that sets it runs in a synctest bubble, where the wait is virtual time.
	coordDelay time.Duration
	// holdCoord makes every new engine hold its Coordinate calls until the test
	// calls answerCoordination on it.
	holdCoord bool
	// readyClosed makes a Ready wait return net.ErrClosed when its engine closes,
	// as the real engine's does. A test sets it before it starts a wait.
	readyClosed bool
	// gate, when set, holds every engine start until it closes: a slow start.
	gate chan struct{}
	// gateDeaf keeps the start held after its context ends, as a start that does
	// not watch it does; startCtx is the latest start's context.
	gateDeaf bool
	startCtx context.Context
	budgets  []context.CancelFunc
	sleeps   []time.Duration
	probes   int
	blocked  bool
	order    []string
	up       func(id int, req *http.Request) (*http.Response, error)
}

func (r *rig) now() time.Time { return time.Unix(0, r.nowNs.Load()).UTC() }

func (r *rig) note(s string) { r.mu.Lock(); r.order = append(r.order, s); r.mu.Unlock() }

func (r *rig) noted() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.order...)
}

func (r *rig) launch(ctx context.Context, a launchArgs) (session, error) {
	r.mu.Lock()
	gate := r.gate
	r.startCtx = ctx
	cancelled := ctx.Done()
	if r.gateDeaf {
		cancelled = nil
	}
	r.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-cancelled:
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.launchErr != nil {
		return nil, r.launchErr
	}
	s := &fakeSession{r: r, id: len(r.sessions) + 1, class: engine.PathNone, readyCh: make(chan struct{}), closeCh: make(chan struct{}), entered: make(chan struct{}, 16), coordErr: r.coordErr}
	if r.startReady {
		s.class = engine.PathDirect
		s.readyOnce.Do(func() { close(s.readyCh) })
	}
	if r.holdCoord {
		s.coordHold = make(chan struct{})
	}
	r.sessions = append(r.sessions, s)
	r.launches = append(r.launches, a)
	return s, nil
}

func (r *rig) upstream(id int, req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	f := r.up
	r.mu.Unlock()
	if f != nil {
		return f(id, req)
	}
	return okResponse(id, req), nil
}

func okResponse(id int, req *http.Request) *http.Response {
	h := http.Header{"X-Engine": {strconv.Itoa(id)}}
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader("ok")), Request: req}
}

func statusResponse(code int, req *http.Request) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}
}

func (r *rig) setUpstream(f func(id int, req *http.Request) (*http.Response, error)) {
	r.mu.Lock()
	r.up = f
	r.mu.Unlock()
}

func (r *rig) session(n int) *fakeSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > len(r.sessions) {
		r.t.Fatalf("engine generation %d never started (%d did)", n, len(r.sessions))
	}
	return r.sessions[n-1]
}

func (r *rig) sessionCount() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.sessions) }

// expireBudgets ends every wait budget now running.
func (r *rig) expireBudgets() {
	r.mu.Lock()
	bs := r.budgets
	r.budgets = nil
	r.mu.Unlock()
	for _, cancel := range bs {
		cancel()
	}
}

func (r *rig) sleepCount() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.sleeps) }

// advance moves the clock by d in steps of at most a second, ticking each.
func (r *rig) advance(d time.Duration) {
	for d > 0 {
		step := min(d, time.Second)
		r.nowNs.Add(int64(step))
		r.c.tick(r.now())
		d -= step
	}
}

// resetPlatform returns the process-wide platform state to its default. A test
// that installs an interface snapshot swaps netHooks first (see swapHooks).
func resetPlatform() { SetPlatform(Platform{Foreground: true}) }

func newRig(t *testing.T, mod func(*clientOptions)) *rig {
	t.Helper()
	return newRigConfig(t, Config{}, mod)
}

// newRigConfig is newRig for a Client with cfg, which logs nothing.
func newRigConfig(t *testing.T, cfg Config, mod func(*clientOptions)) *rig {
	t.Helper()
	t.Cleanup(resetPlatform)
	r := &rig{t: t, startReady: true}
	r.nowNs.Store(rigStart.UnixNano())
	o := clientOptions{
		launch: r.launch,
		now:    r.now,
		sleep: func(ctx context.Context, d time.Duration) bool {
			r.mu.Lock()
			r.sleeps = append(r.sleeps, d)
			r.mu.Unlock()
			<-ctx.Done()
			return false
		},
		budget: func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
			c, cancel := context.WithCancel(ctx)
			r.mu.Lock()
			r.budgets = append(r.budgets, cancel)
			r.mu.Unlock()
			return c, cancel
		},
		probe: func(context.Context, *slog.Logger, []string) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.probes++
			return r.blocked
		},
		noTick: true,
		inline: true,
		column: warm.ColdMisses,
	}
	if mod != nil {
		mod(&o)
	}
	cfg.Logger = slog.New(slog.DiscardHandler)
	c, err := newClient(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	t.Cleanup(func() { _ = c.Close() })
	return r
}

func testHost() Host {
	var k protocol.NodeKey
	k[0] = 1
	return Host{
		Available:       true,
		Origin:          "https://host.test",
		CoordinationURL: "https://coord.test/c",
		NodeKey:         k,
		TLSPin:          base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
}

// credential answers the pending credential request.
func (r *rig) credential() {
	r.t.Helper()
	acts := r.find(ActionCredential)
	if len(acts) != 1 {
		r.t.Fatalf("credential requests = %d, want 1: %+v", len(acts), r.c.Status().Actions)
	}
	if err := r.c.SetCredential(acts[0].RequestID, http.Header{"X-Token": {"t"}}, r.now().Add(time.Hour)); err != nil {
		r.t.Fatal(err)
	}
}

// speedHost is testHost naming a speed test URL.
func speedHost() Host {
	h := testHost()
	h.SpeedTestURL = "https://host.test/speed"
	return h
}

// ready brings the Client to a running engine, a credential and coordination, on
// an unmetered network and a host with a speed test URL.
func (r *rig) ready() {
	r.t.Helper()
	p := currentPlatform()
	p.NetworkCost = NetworkCostUnmetered
	SetPlatform(p)
	if err := r.c.SetHost(speedHost()); err != nil {
		r.t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(r.t, func() bool { return r.sessionCount() > 0 && r.session(1).coordinated() > 0 })
}

// window delivers a completed goodput window of the open route id, as the
// gateway's hook does for that generation of the route. Each window closes one
// second of read time after the last one, in totals no real read backs: a test
// that needs the reads since a window drives them with stream instead.
func (r *rig) window(id string, kbps int64) {
	r.c.mu.Lock()
	rt := r.c.routes[id]
	var serial uint64
	var at gateway.Totals
	if rt != nil {
		serial, at = rt.serial, gateway.Totals{Read: rt.lastRead + time.Second}
	}
	r.c.mu.Unlock()
	if rt == nil {
		r.t.Fatalf("window: route %s is not open", id)
	}
	r.c.onWindow(gateway.RouteRef{ID: id, Serial: serial}, kbps, at)
}

// clockBody is an upstream body that delivers chunkBytes per read at kbps, each
// read advancing the rig's clock by the time that takes, until d has passed.
type clockBody struct {
	r    *rig
	kbps int64
	left time.Duration
}

const chunkBytes = 32000

func (b *clockBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	cost := time.Duration(chunkBytes * 8 * int64(time.Millisecond) / b.kbps) // chunkBytes*8 bits at kbps
	b.left -= cost
	b.r.nowNs.Add(int64(cost))
	return min(len(p), chunkBytes), nil
}

func (b *clockBody) Close() error { return nil }

// stream serves a GET of u whose upstream body reads at kbps for d of read time.
// Every window the gateway's meter closes on the way reaches the Client through
// the real hook, with the meter's real totals.
func (r *rig) stream(u string, kbps int64, d time.Duration) {
	r.t.Helper()
	r.setUpstream(func(id int, req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: &clockBody{r: r, kbps: kbps, left: d}, Request: req}, nil
	})
	if rec := r.get(u); rec.Code != http.StatusOK {
		r.t.Fatalf("stream: status %d", rec.Code)
	}
}

func (r *rig) find(k ActionKind) []Action {
	var out []Action
	for _, a := range r.c.Status().Actions {
		if a.Kind == k {
			out = append(out, a)
		}
	}
	return out
}

// openRoute stages r and activates it at once, as an app with nothing to check
// between the two does, and returns the route's URLs.
func (c *Client) openRoute(r Route) ([]string, error) {
	st, err := c.StageRoute(context.Background(), r)
	if err != nil {
		return nil, err
	}
	if err := st.Activate(); err != nil {
		return nil, err
	}
	return st.URLs(), nil
}

func (r *rig) open(id string, need int64) string {
	r.t.Helper()
	urls, err := r.c.openRoute(Route{ID: id, NeedKbps: need, Resources: []Resource{{Path: "/media/a.bin"}}})
	if err != nil {
		r.t.Fatalf("OpenRoute(%s): %v", id, err)
	}
	if len(urls) != 1 {
		r.t.Fatalf("OpenRoute(%s) urls = %v", id, urls)
	}
	return urls[0]
}

// get serves a GET for a URL OpenRoute returned, at the gateway's handler seam.
func (r *rig) get(target string) *httptest.ResponseRecorder {
	u, err := url.Parse(target)
	if err != nil {
		r.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	r.c.gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil))
	return rec
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5s")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func hasFact(st Status, f string) bool {
	for _, x := range st.Facts {
		if x == f {
			return true
		}
	}
	return false
}
