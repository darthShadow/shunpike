package peersvc

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// Options configure a Responder.
type Options struct {
	// Authorize returns the principal a request charges, or false to refuse
	// it with 403. Nil charges the requesting peer's node key on engine
	// mounts and refuses every request that arrived without an engine
	// connection, such as on the host's TCP listener. On a listener that
	// authenticates by cookie or HTTP auth, the host must not approve the
	// Shunpike-Test header in a cross-site CORS preflight.
	Authorize func(r *http.Request) (principal string, ok bool)
	// Budget limits active tests. The zero Budget refuses them all.
	Budget Budget
}

// Budget limits the download and upload tests of each principal. Each
// principal runs one test at a time. A test is charged in full at its
// start to the Window it starts in; unsent bytes are refunded at its end. A
// charge leaves the window at the first Window/64 boundary at or after its
// start plus Window, so it stays at most Window/64 longer than Window, and a
// principal holds at most about 65 charges.
type Budget struct {
	// Bytes is the most each principal may start, both directions together,
	// within any Window.
	Bytes  int64
	Window time.Duration
	// MaxBytes and MaxTime bound one test. MaxBytes is at most Bytes and
	// MaxTime is shorter than Window.
	MaxBytes int64
	MaxTime  time.Duration
	// MaxConcurrent bounds tests running at once across all principals.
	MaxConcurrent int
}

// validate refuses a Budget that is neither zero nor complete and consistent.
func (b Budget) validate() error {
	switch {
	case b.Bytes <= 0:
		return fmt.Errorf("peersvc: budget bytes %d must be positive", b.Bytes)
	case b.Window <= 0:
		return fmt.Errorf("peersvc: budget window %v must be positive", b.Window)
	case b.MaxBytes <= 0:
		return fmt.Errorf("peersvc: budget max bytes %d must be positive", b.MaxBytes)
	case b.MaxBytes > b.Bytes:
		return fmt.Errorf("peersvc: budget max bytes %d exceeds budget bytes %d", b.MaxBytes, b.Bytes)
	case b.MaxTime < time.Millisecond:
		return fmt.Errorf("peersvc: budget max time %v must be at least 1ms", b.MaxTime)
	case b.MaxTime >= b.Window:
		return fmt.Errorf("peersvc: budget max time %v must be shorter than the window %v", b.MaxTime, b.Window)
	case b.MaxConcurrent <= 0:
		return fmt.Errorf("peersvc: budget max concurrent %d must be positive", b.MaxConcurrent)
	}
	return nil
}

// Responder serves the services. Every mount of one Responder shares its
// budget.
type Responder struct {
	e         *engine.Engine
	authorize func(*http.Request) (string, bool)
	cfg       Budget
	budget    *budget // nil when the zero Budget disables active tests
	block     []byte  // the random payload a download repeats; nil without a budget
	now       func() time.Time
}

// NewResponder validates o and returns a Responder. A nil e serves only
// through Handler, and stats then reports no link.
func NewResponder(e *engine.Engine, o Options) (*Responder, error) {
	return newResponder(e, o, time.Now)
}

// newResponder is NewResponder with the clock a test replaces.
func newResponder(e *engine.Engine, o Options, now func() time.Time) (*Responder, error) {
	r := &Responder{e: e, authorize: o.Authorize, cfg: o.Budget, now: now}
	if o.Budget == (Budget{}) {
		return r, nil
	}
	if err := o.Budget.validate(); err != nil {
		return nil, err
	}
	r.block = make([]byte, payloadBlock)
	if _, err := rand.Read(r.block); err != nil {
		return nil, fmt.Errorf("peersvc: payload block: %w", err)
	}
	r.budget = newBudget(o.Budget, now)
	return r, nil
}

// Serve mounts the services on their own protocol of the Responder's
// engine. It returns engine.ErrNotServing without an engine that serves.
func (r *Responder) Serve() (*peerhttp3.Server, error) {
	if r.e == nil {
		return nil, engine.ErrNotServing
	}
	return peerhttp3.NewServer(r.e, Protocol(), r.Handler())
}

// Handler returns the services as one handler, for a prefix of the app's
// HTTP/3 handler (under http.StripPrefix) or the host's HTTPS listener.
// Middleware around it must implement Unwrap() http.ResponseWriter.
func (r *Responder) Handler() http.Handler {
	return http.HandlerFunc(r.serveHTTP)
}

// call is one authorized request.
type call struct {
	w         http.ResponseWriter
	r         *http.Request
	conn      *engine.Conn // the carrying connection on an engine mount, else nil
	principal string
}

// route is one path of the services.
type route struct {
	method string
	active bool // a test: needs the Shunpike-Test header
	serve  func(*Responder, *call)
}

// routeOf returns the route of path, matched exactly.
func routeOf(path string) (route, bool) {
	switch path {
	case "", "/":
		return route{method: http.MethodGet, serve: (*Responder).index}, true
	case "/ping":
		return route{method: http.MethodGet, serve: (*Responder).ping}, true
	case "/stats":
		return route{method: http.MethodGet, serve: (*Responder).stats}, true
	case "/down":
		return route{method: http.MethodGet, active: true, serve: (*Responder).down}, true
	case "/up":
		return route{method: http.MethodPut, active: true, serve: (*Responder).up}, true
	}
	return route{}, false
}

// serveHTTP matches the route by exact path and method, then runs the checks
// every request shares, in order: the Shunpike-Test header of an active route
// called with its own method, Authorize and the lease. A path outside the
// services is then a 404 and a wrong method a 405, so a caller that Authorize
// refuses learns nothing of the routes.
func (r *Responder) serveHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", cacheControl)
	conn, onEngine := peerhttp3.ConnFromContext(req.Context())
	if onEngine {
		w.Header().Set(headerConn, strconv.FormatUint(uint64(conn.ID()), 10))
	}
	rt, found := routeOf(req.URL.Path)
	if found && req.Method == rt.method && rt.active && !hasTestHeader(req) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	principal, ok := r.principal(req, conn, onEngine)
	if !ok {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	// The lease is checked after Authorize, which may have run long enough for
	// it to end.
	if onEngine && (r.e == nil || !r.e.IsPeer(conn.Peer())) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	switch {
	case !found:
		writeError(w, http.StatusNotFound, "not_found")
		return
	case req.Method != rt.method:
		w.Header().Set("Allow", rt.method)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	rt.serve(r, &call{w: w, r: req, conn: conn, principal: principal})
}

// hasTestHeader reports whether req carries exactly one Shunpike-Test header,
// with the value 1.
func hasTestHeader(req *http.Request) bool {
	v := req.Header.Values(headerTest)
	return len(v) == 1 && v[0] == "1"
}

// principal returns the budget principal of req and whether to serve it.
func (r *Responder) principal(req *http.Request, conn *engine.Conn, onEngine bool) (string, bool) {
	if r.authorize != nil {
		return r.authorize(req)
	}
	if onEngine {
		return conn.Peer().String(), true
	}
	return "", false
}

func (r *Responder) index(c *call) {
	b := Index{Version: wireVersion, Services: []string{"index", "ping", "stats"}}
	if r.budget != nil {
		b.Services = append(b.Services, "down", "up")
		b.MaxBytes = r.cfg.MaxBytes
		b.MaxTime = r.cfg.MaxTime
		b.RemainingBytes = r.budget.remaining(c.principal)
	}
	writeJSON(c.w, http.StatusOK, b)
}

func (r *Responder) ping(c *call) {
	c.w.WriteHeader(http.StatusNoContent)
}

// stats is unbudgeted. Its cost is one Engine.Link read, which the
// connection's per-peer cap and the host's Authorize bound. Both fields of the
// reply are null without an engine connection.
func (r *Responder) stats(c *call) {
	var b RemoteStats
	if c.conn != nil {
		cs := c.conn.Stats()
		l := r.e.Link(c.conn.Peer())
		b.Conn, b.Link = &cs, &l
	}
	writeJSON(c.w, http.StatusOK, b)
}

// downSlice is the most one Write of a download carries. A write that fails
// leaves unknown how much of it reached the reader, so a slice bounds both
// what a reset charges beyond what was sent and how long a Write holds the
// time check on a slow link.
const downSlice = 64 << 10

// down streams the payload block for at most t, or until n bytes are sent,
// and charges what it sent plus, when a Write fails, the whole slice that
// failed. Go's servers do not say how much of a failed slice went out, and
// refunding it would let repeated resets download past the budget. Its write
// deadline outlasts t by deadlineGrace, so a reader that stalls frees both
// slots.
func (r *Responder) down(c *call) {
	if r.budget == nil {
		writeError(c.w, http.StatusNotImplemented, "unsupported")
		return
	}
	if hasBody(c.r) {
		writeError(c.w, http.StatusBadRequest, "bad_request")
		return
	}
	n, t, ok := r.parseTest(c.r)
	if !ok {
		writeError(c.w, http.StatusBadRequest, "bad_request")
		return
	}
	res, why, retry := r.budget.reserve(c.principal, n)
	if res == nil {
		refuse(c.w, why, retry)
		return
	}
	// A panic below leaves the pre-charge in place and still frees the slots.
	charged := n
	defer func() { res.settle(charged) }()

	start := r.now()
	if err := http.NewResponseController(c.w).SetWriteDeadline(start.Add(t + deadlineGrace)); err != nil {
		charged = 0
		writeError(c.w, http.StatusInternalServerError, "no_deadline")
		return
	}
	c.w.Header().Set("Content-Type", "application/octet-stream")
	c.w.WriteHeader(http.StatusOK)
	end := start.Add(t)
	var sent int64
	for sent < n && r.now().Before(end) && c.r.Context().Err() == nil {
		slice := r.block[:min(int64(downSlice), n-sent)]
		k, err := c.w.Write(slice)
		if err != nil {
			sent += int64(len(slice))
			break
		}
		sent += int64(k)
	}
	charged = sent
}

// hasBody reports whether a GET request carries a body that nothing will read.
// Go's HTTP/1.1 and HTTP/2 servers report ContentLength 0 for a request
// without a body and -1 for one of unknown length, such as a chunked body. The
// HTTP/3 server reports -1 for every request without a Content-Length header,
// which is the normal bodyless request there, so it counts only a positive
// length; an unread HTTP/3 body costs the server nothing.
func hasBody(req *http.Request) bool {
	if req.ContentLength > 0 {
		return true
	}
	return req.ContentLength < 0 && req.ProtoMajor < 3
}

// uploadBody is the wire form of the PUT /up reply.
type uploadBody struct {
	Bytes           int64          `json:"bytes"`
	ElapsedNS       int64          `json:"elapsed_ns"`
	FirstByteNS     int64          `json:"first_byte_ns"`
	Windows         []uploadWindow `json:"windows"`
	EOF             bool           `json:"eof"`
	RelayedReceived *uint64        `json:"relayed_received"`
}

type uploadWindow struct {
	EndNS int64 `json:"end_ns"`
	Bytes int64 `json:"bytes"`
}

// up reads the request body for at most t plus deadlineGrace and charges what
// it read. A body longer than n is refused after the byte n+1 and charged n.
// It frees both slots before it writes the reply, which a reader that stalls
// can hold up until the write deadline, one grace after the read deadline.
func (r *Responder) up(c *call) {
	if r.budget == nil {
		writeError(c.w, http.StatusNotImplemented, "unsupported")
		return
	}
	n, t, ok := r.parseTest(c.r)
	if !ok {
		writeError(c.w, http.StatusBadRequest, "bad_request")
		return
	}
	if c.r.ContentLength > n {
		writeError(c.w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	res, why, retry := r.budget.reserve(c.principal, n)
	if res == nil {
		refuse(c.w, why, retry)
		return
	}
	// A panic below leaves the pre-charge in place and still frees the slots.
	charged := n
	defer func() { res.settle(charged) }()

	start := r.now()
	rc := http.NewResponseController(c.w)
	if err := rc.SetReadDeadline(start.Add(t + deadlineGrace)); err != nil {
		charged = 0
		writeError(c.w, http.StatusInternalServerError, "no_deadline")
		return
	}
	if err := rc.SetWriteDeadline(start.Add(t + 2*deadlineGrace)); err != nil {
		charged = 0
		writeError(c.w, http.StatusInternalServerError, "no_deadline")
		return
	}
	var relayedStart uint64
	if c.conn != nil {
		relayedStart = r.e.Link(c.conn.Peer()).RelayedReceived
	}
	rep, over := r.readUpload(c.r.Body, n, start)
	if over {
		// The byte n+1 arrived. The charge stays n, so Budget.Bytes holds even
		// when MaxBytes equals it.
		res.settle(n)
		writeError(c.w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	charged = rep.Bytes
	if c.conn != nil {
		var delta uint64
		if end := r.e.Link(c.conn.Peer()).RelayedReceived; end > relayedStart {
			delta = end - relayedStart
		}
		rep.RelayedReceived = &delta
	}
	res.settle(charged)
	writeJSON(c.w, http.StatusOK, rep)
}

// readUpload reads body until EOF, an error or the byte n+1, counting bytes in
// windows of windowSize from the first byte. over reports that the byte n+1
// arrived. start is when the test began.
func (r *Responder) readUpload(body io.Reader, n int64, start time.Time) (rep uploadBody, over bool) {
	m := meter{start: start}
	buf := make([]byte, 32<<10)
	for {
		// Read one byte past n, to see a sender that sends more. n+1 would
		// overflow at the largest n, so count from the room left.
		want := int64(len(buf))
		if room := n - m.bytes; room < want {
			want = room + 1
		}
		k, err := body.Read(buf[:want])
		if k > 0 {
			m.add(r.now(), k)
			if m.bytes > n {
				return uploadBody{}, true
			}
		}
		if err != nil {
			rep.EOF = errors.Is(err, io.EOF)
			break
		}
	}
	elapsed, first, windows := m.report()
	rep.Bytes, rep.ElapsedNS, rep.FirstByteNS = m.bytes, int64(elapsed), int64(first)
	rep.Windows = make([]uploadWindow, len(windows))
	for i, w := range windows {
		rep.Windows[i] = uploadWindow{EndNS: int64(w.End), Bytes: w.Bytes}
	}
	return rep, false
}

// parseTest reads the bytes and ms query parameters of an active route. Each
// must appear once as a decimal integer from 1 to its limit.
func (r *Responder) parseTest(req *http.Request) (n int64, t time.Duration, ok bool) {
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return 0, 0, false
	}
	n, ok = decimal(q["bytes"], r.cfg.MaxBytes)
	if !ok {
		return 0, 0, false
	}
	ms, ok := decimal(q["ms"], int64(r.cfg.MaxTime/time.Millisecond))
	if !ok {
		return 0, 0, false
	}
	return n, time.Duration(ms) * time.Millisecond, true
}

// decimal parses the one value in v as a decimal integer in [1, limit].
func decimal(v []string, limit int64) (int64, bool) {
	if len(v) != 1 || len(v[0]) == 0 || len(v[0]) > 19 {
		return 0, false
	}
	for _, c := range []byte(v[0]) {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	x, err := strconv.ParseInt(v[0], 10, 64)
	if err != nil || x < 1 || x > limit {
		return 0, false
	}
	return x, true
}

// refuse answers a test that reserve refused.
func refuse(w http.ResponseWriter, why refusal, retry time.Duration) {
	if why != refusedBudget {
		writeError(w, http.StatusTooManyRequests, codeBusy)
		return
	}
	ms := int64((retry + time.Millisecond - 1) / time.Millisecond)
	w.Header().Set("Retry-After", strconv.FormatInt((ms+999)/1000, 10))
	writeJSON(w, http.StatusTooManyRequests, errorBody{Error: codeBudget, RetryAfterMS: &ms})
}

// writeError replies with {"error":code}.
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorBody{Error: code})
}

// writeJSON replies with v as JSON.
func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	writeBody(w, status, string(b))
}

func writeBody(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
