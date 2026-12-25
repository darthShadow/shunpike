// Package gateway serves token-scoped loopback requests and forwards each one
// to a logical host over a caller-supplied upstream transport.
//
// A route holds a random token and a list of resources. A request is served
// only when its path starts with /d/<token>/, the path is canonical, and the
// rest of the path, the method and the query fall inside one of the route's
// resources; anything else gets a local 404 and no upstream request. The
// gateway forwards exactly the path it checked, to the route's host, with the
// request's end-to-end headers. It never follows a redirect.
package gateway

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// OneShotLife is how long after Activate a route with a one-shot resource stays
// valid, whether or not its request has started. A request that begins after it
// is refused. The next Sweep revokes the route and cancels a request still
// reading.
const OneShotLife = 10 * time.Second

// StageLife is how long a staged route stays valid when nothing activates it.
// It is a starting value for the lab to set: a stage waits for its caller to
// decode the plan and check for a cancel, so it is a wide margin beyond the
// readiness wait that precedes it.
const StageLife = 30 * time.Second

const bufferSize = 32 << 10

// drainTime is how long a listener that closed idle waits for a response that is
// still being written before its connection is cut.
const drainTime = 5 * time.Second

// A playback reading is one request's bytes over the time since it left. The
// time is at most playbackSpan, so that a long stream never hides a fresh
// slowdown behind its average, and the bytes at least playbackMinBytes.
const (
	playbackSpan     = 5 * time.Second
	playbackMinBytes = 64 << 10
)

// ErrSuspended is returned by Stage between Shutdown and Resume: nothing may bind
// a listener while the app is suspended.
var ErrSuspended = errors.New("gateway: suspended")

// ErrNotStaged is returned by Activate for a stage that was already activated or
// discarded, that expired, or that a shutdown swept away.
var ErrNotStaged = errors.New("gateway: not staged")

// ErrNoRoute is returned by SetHeaders when ref is not the live route: it never
// opened, ended, or a newer route of the same ID replaced it.
var ErrNoRoute = errors.New("gateway: no such route")

// The refusals of route headers name the field and never hold a value, because
// the caller passes the text on to an app.
var (
	errHeaderName  = errors.New("gateway: a route header name is not allowed")
	errHeaderValue = errors.New("gateway: a route header value is not allowed")
	errHeaderCount = errors.New("gateway: route headers need one set per resource")
)

// Hooks receive upstream events. They run on request goroutines, outside the
// gateway's locks, and return promptly. A nil hook is skipped.
type Hooks struct {
	// Misdirected is called when upstream answers a route's request with 421.
	Misdirected func(ref RouteRef)
	// Window is called when a metered route completes a goodput window. at is
	// the route's totals as the window closed, so a caller can order windows
	// and tell reads that came after one from the window itself.
	Window func(ref RouteRef, kbps int64, at Totals)
	// Failed is called when an upstream request of a route fails with nobody
	// having canceled it: no engine runs, the round trip fails, or the body read
	// fails after the response began. A player that cancels, a Cancel and a
	// refused redirect do not call it.
	Failed func(ref RouteRef)
	// Playback is called with the speed, in bits per second, that one request has
	// read from upstream between reqStart, just before it left, and at. The
	// request is a GET that upstream answered with 200 or 206, for a resource
	// that is not one-shot. It is called as each second of the request's first
	// five passes and when its body ends within them, once the request has read
	// 64 KiB. A request that was canceled does not call it.
	Playback func(ref RouteRef, bps int64, reqStart, at time.Time)
}

// RouteRef names the route generation that raised a hook. A route opened again
// under the same ID has a new Serial, so a hook that a retired route raised
// late can be told from the route that replaced it.
type RouteRef struct {
	ID     string
	Serial uint64
}

// Config creates a Gateway.
type Config struct {
	// Transport returns the upstream round tripper, or an error when no engine
	// is running. It is read for every request.
	Transport func() (http.RoundTripper, error)
	Logger    *slog.Logger // nil discards
	Now       func() time.Time
	// Window is the read time of one goodput window; zero turns metering off.
	Window time.Duration
	Hooks  Hooks
}

// Spec describes one route.
type Spec struct {
	ID        string
	Host      string // the logical host: its authority becomes Host and :authority upstream
	Resources []Resource
	Meter     bool   // count goodput for this route
	Serial    uint64 // the caller's name for this generation of the route; hooks carry it
	// Window is the read time of the route's goodput window; zero means
	// Config.Window.
	Window time.Duration
	// Headers are sent upstream on every request of the route, in memory only; a
	// resource's own Headers win over them. The player's Authorization, Cookie and
	// any header of a name that the route or the matched resource injects are
	// dropped from its request first, so the player can neither read nor replace
	// them.
	Headers http.Header
}

type route struct {
	id        string
	serial    uint64
	host      string
	token     string
	headers   http.Header // injected on every request; canonical names; guarded by Gateway.mu once live
	resources []Resource
	meter     *routeMeter // nil when the route is not metered
	deadline  time.Time   // set at activation when a resource is one-shot
	stagedAt  time.Time   // when Stage minted the route
	claimed   bool        // a one-shot request has started
	requests  map[*request]struct{}
}

// Staged is a route that Stage minted and Activate has not made live. Its token
// is not served until then. It holds the token and nothing of the gateway's own
// state: Activate and Discard look the stage up, so a caller's copy reaches no
// route.
type Staged struct {
	// URLs are the loopback URLs, one per resource, that the route serves once
	// it is active.
	URLs  []string
	token string
}

func (r *route) ref() RouteRef { return RouteRef{ID: r.id, Serial: r.serial} }

func (r *route) oneShot() bool {
	for _, res := range r.resources {
		if res.OneShot {
			return true
		}
	}
	return false
}

// request is one open request of a route.
type request struct {
	cancel context.CancelFunc
	// waitingSince is the unix nanosecond time the gateway began waiting for
	// upstream, or zero while it is writing to the player.
	waitingSince atomic.Int64
}

// Gateway serves loopback requests for its routes.
type Gateway struct {
	cfg    Config
	log    *slog.Logger
	now    func() time.Time
	pool   sync.Pool
	mu     sync.Mutex
	ln     net.Listener
	srv    *http.Server
	routes map[string]*route
	tokens map[string]*route
	// stages holds the staged routes by token. A stage is not served, but it holds
	// the listener open, because its URLs name the port.
	stages map[string]*route
	closed bool
	// suspended is set by Shutdown and cleared by Resume; Stage binds nothing
	// while it is set.
	suspended bool
	// drains counts the servers detached when idle that have not finished
	// draining. cutDrains ends drainCtx, which closes their connections at once.
	drains    sync.WaitGroup
	drainCtx  context.Context
	cutDrains context.CancelFunc
}

// New returns a Gateway that listens on loopback when its first route is staged.
func New(c Config) *Gateway {
	g := &Gateway{cfg: c, log: c.Logger, now: c.Now, routes: map[string]*route{}, tokens: map[string]*route{}, stages: map[string]*route{}}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	if g.now == nil {
		g.now = time.Now
	}
	g.pool.New = func() any { b := make([]byte, bufferSize); return &b }
	g.drainCtx, g.cutDrains = context.WithCancel(context.Background())
	return g
}

// Stage mints a token for s and returns the route as a stage with one loopback
// URL per resource. A stage serves nothing and replaces nothing until Activate
// makes it live; it holds the listener open, so its URLs keep their port. A
// stage that nothing activates ends after StageLife.
func (g *Gateway) Stage(s Spec) (*Staged, error) {
	if s.ID == "" || s.Host == "" || len(s.Resources) == 0 {
		return nil, errors.New("gateway: a route needs an ID, a host and a resource")
	}
	for _, res := range s.Resources {
		if !strings.HasPrefix(res.Path, "/") || path.Clean(res.Path) != res.Path || strings.ContainsAny(res.Path, "?#") {
			return nil, errors.New("gateway: a resource path must be canonical and start at the root")
		}
		if res.Query == QueryExact || res.Query == QueryIdentity {
			if _, err := url.ParseQuery(res.RawQuery); err != nil {
				return nil, errors.New("gateway: a resource query does not parse")
			}
		}
	}
	hdr, err := copyHeaders(s.Headers)
	if err != nil {
		return nil, err
	}
	resources := slices.Clone(s.Resources)
	for i := range resources {
		if resources[i].Headers, err = copyHeaders(resources[i].Headers); err != nil {
			return nil, err
		}
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	rt := &route{id: s.ID, serial: s.Serial, host: s.Host, token: hex.EncodeToString(b[:]), headers: hdr, resources: resources, requests: map[*request]struct{}{}}
	window := cmp.Or(s.Window, g.cfg.Window)
	if s.Meter && g.cfg.Window > 0 {
		rt.meter = newRouteMeter(window)
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, net.ErrClosed
	}
	if g.suspended {
		g.mu.Unlock()
		return nil, ErrSuspended
	}
	if err := g.listenLocked(); err != nil {
		g.mu.Unlock()
		return nil, err
	}
	rt.stagedAt = g.now()
	g.stages[rt.token] = rt
	addr := g.ln.Addr().String()
	g.mu.Unlock()
	urls := make([]string, len(rt.resources))
	for i, res := range rt.resources {
		u := url.URL{Path: res.Path}
		urls[i] = "http://" + addr + "/d/" + rt.token + u.EscapedPath()
		if res.RawQuery != "" {
			urls[i] += "?" + res.RawQuery
		}
	}
	return &Staged{URLs: urls, token: rt.token}, nil
}

// copyHeaders returns a deep copy of h with canonical names, or the refusal of a
// name or value the gateway will not send. It returns nil for a nil or empty h.
func copyHeaders(h http.Header) (http.Header, error) {
	if len(h) == 0 {
		return nil, nil
	}
	out := make(http.Header, len(h))
	for k, vs := range h {
		if !validHeaderName(k) {
			return nil, errHeaderName
		}
		for _, v := range vs {
			// Every control byte but HTAB: a line break splits the header, and the
			// others are no part of a value.
			if strings.IndexFunc(v, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) >= 0 {
				return nil, errHeaderValue
			}
		}
		ck := http.CanonicalHeaderKey(k)
		out[ck] = append(out[ck], vs...)
	}
	return out, nil
}

// validHeaderName reports whether name is an RFC 9110 token that the gateway may
// inject: the request's Host and framing, and the hop-by-hop headers, are the
// gateway's own.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	ck := http.CanonicalHeaderKey(name)
	return ck != "Host" && ck != "Content-Length" && !slices.Contains(hopByHop, ck)
}

// SetHeaders replaces the route's injected headers and, when resources is not nil,
// each resource's, for requests that start after the call; a request in flight
// keeps what it started with. h replaces the route's set. resources has one
// element per resource: a nil element keeps that resource's headers, any other
// element, an empty one too, replaces them. It returns ErrNoRoute when ref is not
// the live route, so a call about a retired route reaches nothing of its
// successor, and changes nothing when it refuses a header.
func (g *Gateway) SetHeaders(ref RouteRef, h http.Header, resources []http.Header) error {
	hdr, err := copyHeaders(h)
	if err != nil {
		return err
	}
	set := make([]http.Header, len(resources))
	for i, rh := range resources {
		if rh == nil {
			continue
		}
		if set[i], err = copyHeaders(rh); err != nil {
			return err
		}
		if set[i] == nil {
			set[i] = http.Header{}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rt := g.routes[ref.ID]
	if rt == nil || rt.serial != ref.Serial {
		return ErrNoRoute
	}
	if resources != nil && len(resources) != len(rt.resources) {
		return errHeaderCount
	}
	rt.headers = hdr
	for i, rh := range set {
		if rh != nil {
			rt.resources[i].Headers = rh
		}
	}
	return nil
}

// Activate makes a stage live: its token is served from now on, and a live route
// of the same ID is replaced and its old token revoked. A one-shot route's life
// starts here. It fails with ErrNotStaged for a stage that was activated,
// discarded, swept or lost to a shutdown, and with ErrSuspended or net.ErrClosed
// while the gateway is not serving.
func (g *Gateway) Activate(st *Staged) error {
	if st == nil {
		return ErrNotStaged
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return net.ErrClosed
	}
	if g.suspended {
		g.mu.Unlock()
		return ErrSuspended
	}
	rt := g.stages[st.token]
	if rt == nil {
		g.mu.Unlock()
		return ErrNotStaged
	}
	delete(g.stages, rt.token)
	if !g.now().Before(rt.stagedAt.Add(StageLife)) {
		closeIdle := g.detachIdleLocked()
		g.mu.Unlock()
		if closeIdle != nil {
			closeIdle()
		}
		return ErrNotStaged
	}
	if rt.oneShot() {
		rt.deadline = g.now().Add(OneShotLife)
	}
	g.revokeLocked(g.routes[rt.id])
	g.routes[rt.id], g.tokens[rt.token] = rt, rt
	g.mu.Unlock()
	return nil
}

// Discard ends a stage that was not activated. It does nothing for a stage that
// is live or gone. When nothing else holds the listener it closes.
func (g *Gateway) Discard(st *Staged) {
	if st == nil {
		return
	}
	g.mu.Lock()
	delete(g.stages, st.token)
	closeIdle := g.detachIdleLocked()
	g.mu.Unlock()
	if closeIdle != nil {
		closeIdle()
	}
}

// testListener, when set, opens the listener every gateway in the process uses
// instead of loopback TCP. Only tests set it.
var testListener atomic.Pointer[func() (net.Listener, error)]

// SetListenerForTest makes every gateway listen through open until the returned
// function runs, so a test can serve its routes over an in-memory network. It
// changes process-wide state: tests that use it do not run in parallel.
func SetListenerForTest(open func() (net.Listener, error)) (restore func()) {
	prev := testListener.Swap(&open)
	return func() { testListener.Store(prev) }
}

func (g *Gateway) listenLocked() error {
	if g.ln != nil {
		return nil
	}
	var ln net.Listener
	var err error
	if open := testListener.Load(); open != nil {
		ln, err = (*open)()
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return fmt.Errorf("gateway listen: %w", err)
	}
	g.ln = ln
	g.srv = &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
	go func(srv *http.Server, ln net.Listener) { _ = srv.Serve(ln) }(g.srv, ln)
	return nil
}

// revokeLocked removes rt and cancels its open requests. It accepts nil. The ID
// stays when a newer route has replaced rt under it.
func (g *Gateway) revokeLocked(rt *route) {
	if rt == nil {
		return
	}
	if g.routes[rt.id] == rt {
		delete(g.routes, rt.id)
	}
	delete(g.tokens, rt.token)
	for rq := range rt.requests {
		rq.cancel()
	}
}

// Addr returns the listener's address, or "" when the gateway is not listening.
func (g *Gateway) Addr() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ln == nil {
		return ""
	}
	return g.ln.Addr().String()
}

// Close revokes the route ref names at once. It does nothing when the route
// under that ID is a newer generation, so a close that a retired route raised
// late cannot revoke the route that replaced it. When no route or stage is left
// the listener closes.
func (g *Gateway) Close(ref RouteRef) {
	g.mu.Lock()
	if rt := g.routes[ref.ID]; rt != nil && rt.serial == ref.Serial {
		g.revokeLocked(rt)
	}
	closeIdle := g.detachIdleLocked()
	g.mu.Unlock()
	if closeIdle != nil {
		closeIdle()
	}
}

// detachIdleLocked detaches the server when no route is open and no stage waits,
// and returns the function that closes it, for the caller to run after it
// releases g.mu. The listener stops accepting at once; a response still being
// written finishes first, because the caller may be that response's own handler.
func (g *Gateway) detachIdleLocked() func() {
	if len(g.routes) > 0 || len(g.stages) > 0 || g.srv == nil {
		return nil
	}
	srv, ln := g.srv, g.ln
	g.srv, g.ln = nil, nil
	// Counted here, under g.mu, so that a Stop that follows waits for this drain.
	g.drains.Add(1)
	return func() {
		_ = ln.Close()
		go func() {
			defer g.drains.Done()
			ctx, cancel := context.WithTimeout(g.drainCtx, drainTime)
			defer cancel()
			if srv.Shutdown(ctx) != nil {
				_ = srv.Close()
			}
		}()
	}
}

// Sweep revokes every one-shot route whose life has ended, whether or not its
// request came, ends every stage older than StageLife, and closes the listener
// when no route or stage is left.
func (g *Gateway) Sweep() {
	now := g.now()
	g.mu.Lock()
	for _, rt := range g.routes {
		if rt.oneShot() && !now.Before(rt.deadline) {
			g.revokeLocked(rt)
		}
	}
	for tok, rt := range g.stages {
		if !now.Before(rt.stagedAt.Add(StageLife)) {
			delete(g.stages, tok)
		}
	}
	closeIdle := g.detachIdleLocked()
	g.mu.Unlock()
	if closeIdle != nil {
		closeIdle()
	}
}

// Shutdown closes the listener, revokes every token and ends every stage. Stage
// and Activate fail with ErrSuspended until Resume.
func (g *Gateway) Shutdown() {
	g.mu.Lock()
	g.suspended = true
	for _, rt := range g.routes {
		g.revokeLocked(rt)
	}
	clear(g.stages)
	srv := g.srv
	g.srv, g.ln = nil, nil
	g.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// Resume lets Stage bind a listener again after Shutdown.
func (g *Gateway) Resume() {
	g.mu.Lock()
	g.suspended = false
	g.mu.Unlock()
}

// Stop shuts the gateway down for good: a later Stage fails. It also closes the
// connections of every server still draining and returns once their drains have
// ended. It waits for no request handler, so a request that a drain still serves
// may call it.
func (g *Gateway) Stop() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.Shutdown()
	g.cutDrains()
	g.drains.Wait()
}

// Cancel cancels the open requests of the route ref names and reports how many it
// canceled. The route stays open. A ref of another open of the same ID, one that a
// later open replaced, cancels nothing.
func (g *Gateway) Cancel(ref RouteRef) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	rt := g.routes[ref.ID]
	if rt == nil || rt.serial != ref.Serial {
		return 0
	}
	for rq := range rt.requests {
		rq.cancel()
	}
	return len(rt.requests)
}

// Stalled reports whether route id has an open request that has waited for
// upstream for at least window at now. A request the player is not reading is
// not waiting for upstream, so it never counts.
func (g *Gateway) Stalled(id string, now time.Time, window time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	rt := g.routes[id]
	if rt == nil {
		return false
	}
	for rq := range rt.requests {
		if since := rq.waitingSince.Load(); since != 0 && now.Sub(time.Unix(0, since)) >= window {
			return true
		}
	}
	return false
}

// Totals returns the bytes and read time that route ref has metered, and false
// when that generation of the route is not open or is not metered.
func (g *Gateway) Totals(ref RouteRef) (Totals, bool) {
	rt := g.meteredRoute(ref)
	if rt == nil {
		return Totals{}, false
	}
	return rt.meter.totals(), true
}

// SetWindow changes the goodput window of route ref. It does nothing when that
// generation of the route is not open or is not metered.
func (g *Gateway) SetWindow(ref RouteRef, d time.Duration) {
	if rt := g.meteredRoute(ref); rt != nil {
		rt.meter.setWindow(d)
	}
}

// meteredRoute returns the open metered route that ref names, or nil. A route
// opened again under the same ID has a new serial, so a stale ref reaches nothing.
func (g *Gateway) meteredRoute(ref RouteRef) *route {
	g.mu.Lock()
	defer g.mu.Unlock()
	if rt := g.routes[ref.ID]; rt != nil && rt.serial == ref.Serial && rt.meter != nil {
		return rt
	}
	return nil
}

// Has reports whether route id is open.
func (g *Gateway) Has(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.routes[id] != nil
}

// lookup finds the route and resource a request is allowed to reach, the path to
// forward, and the headers to inject: one snapshot of the route's and the
// resource's sets, taken as the request starts, the resource's name winning. It
// reports false for every request outside every scope.
func (g *Gateway) lookup(r *http.Request) (rt *route, res Resource, rest string, inject http.Header, ok bool) {
	u := r.URL
	if u == nil || u.RawPath != "" || u.Path == "" || path.Clean(u.Path) != u.Path {
		return nil, Resource{}, "", nil, false
	}
	p, found := strings.CutPrefix(u.Path, "/d/")
	if !found {
		return nil, Resource{}, "", nil, false
	}
	i := strings.IndexByte(p, '/')
	if i <= 0 {
		return nil, Resource{}, "", nil, false
	}
	token, rest := p[:i], p[i:]
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, Resource{}, "", nil, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rt = g.tokens[token]
	if rt == nil {
		return nil, Resource{}, "", nil, false
	}
	// A request after the life ended is refused; revoking, and so cancelling a
	// request that is already open, belongs to Sweep.
	if rt.oneShot() && !g.now().Before(rt.deadline) {
		return nil, Resource{}, "", nil, false
	}
	for _, c := range rt.resources {
		if !c.match(rest, u.RawQuery) {
			continue
		}
		if c.OneShot {
			if r.Method != http.MethodGet || rt.claimed {
				return nil, Resource{}, "", nil, false
			}
			rt.claimed = true
		}
		inject = make(http.Header, len(rt.headers)+len(c.Headers))
		for k, vs := range rt.headers {
			inject[k] = slices.Clone(vs)
		}
		for k, vs := range c.Headers {
			inject[k] = slices.Clone(vs)
		}
		return rt, c, rest, inject, true
	}
	return nil, Resource{}, "", nil, false
}

// dropHeaders removes every header of h whose canonical name is in names.
func dropHeaders(h http.Header, names http.Header) {
	for k := range h {
		ck := http.CanonicalHeaderKey(k)
		if _, ok := names[ck]; ok || ck == "Authorization" || ck == "Cookie" {
			delete(h, k)
		}
	}
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// copyEndToEnd copies the headers of src that are not hop-by-hop.
func copyEndToEnd(dst, src http.Header) {
	drop := map[string]bool{}
	for _, h := range hopByHop {
		drop[h] = true
	}
	for _, v := range src.Values("Connection") {
		for f := range strings.SplitSeq(v, ",") {
			drop[http.CanonicalHeaderKey(strings.TrimSpace(f))] = true
		}
	}
	for k, vs := range src {
		if !drop[http.CanonicalHeaderKey(k)] {
			dst[k] = slices.Clone(vs)
		}
	}
}

func isRedirect(code int) bool {
	return code >= 300 && code < 400 && code != http.StatusNotModified
}

// ServeHTTP implements http.Handler.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt, res, rest, inject, ok := g.lookup(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if res.OneShot {
		defer func() {
			g.mu.Lock()
			g.revokeLocked(rt)
			closeIdle := g.detachIdleLocked()
			g.mu.Unlock()
			if closeIdle != nil {
				closeIdle()
			}
		}()
	}
	tr, err := g.cfg.Transport()
	if err != nil {
		g.log.Warn("gateway has no upstream", "route", rt.id)
		if r.Context().Err() == nil {
			g.failed(rt)
		}
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	rq := &request{cancel: cancel}
	rq.waitingSince.Store(g.now().UnixNano())
	g.mu.Lock()
	if g.routes[rt.id] != rt {
		g.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	rt.requests[rq] = struct{}{}
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(rt.requests, rq)
		g.mu.Unlock()
	}()

	target := url.URL{Scheme: "https", Host: rt.host, Path: rest, RawQuery: r.URL.RawQuery}
	req, err := http.NewRequestWithContext(ctx, r.Method, target.String(), nil)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	copyEndToEnd(req.Header, r.Header)
	// The player's own credentials never reach upstream, and neither does a header
	// of a name the route injects: what upstream sees of those names is the
	// route's, or nothing.
	dropHeaders(req.Header, inject)
	for k, vs := range inject {
		req.Header[k] = slices.Clone(vs)
	}
	req.Host = rt.host
	// The start of a playback reading, or zero for a request that gives none. It
	// is taken before the request leaves, so that no byte of the response can
	// have waited in a buffer since before it.
	var reqStart time.Time
	if g.cfg.Hooks.Playback != nil && r.Method == http.MethodGet && !res.OneShot {
		reqStart = g.now()
	}
	resp, err := tr.RoundTrip(req)
	// Upstream has answered; what the gateway waits on from here is the player.
	rq.waitingSince.Store(0)
	if err != nil {
		if ctx.Err() == nil {
			g.logUpstreamError(rt.id, err, r, inject)
			g.failed(rt)
		}
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if isRedirect(resp.StatusCode) {
		g.log.Warn("upstream redirect refused", "route", rt.id, "status", resp.StatusCode)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	if resp.StatusCode == http.StatusMisdirectedRequest && g.cfg.Hooks.Misdirected != nil {
		g.cfg.Hooks.Misdirected(rt.ref())
	}
	copyEndToEnd(w.Header(), resp.Header)
	trailers := announceTrailers(w.Header(), resp)
	if len(trailers) > 0 && r.Method != http.MethodHead && statusHasBody(resp.StatusCode) {
		// The server writes trailers only to a chunked response, and a length
		// turns chunking off.
		w.Header().Del("Content-Length")
	}
	if resp.StatusCode == http.StatusNotModified {
		w.Header().Del("Location")
	}
	w.WriteHeader(resp.StatusCode)
	// The server has the headers now, and it writes each announced name's value
	// in the header map as a trailer too. A field that upstream sent as a header
	// and as a trailer, or as a header only, would repeat its header value there.
	for _, name := range trailers {
		w.Header().Del(name)
	}
	if r.Method == http.MethodHead {
		return
	}
	rc := http.NewResponseController(w)
	defer interruptWrites(ctx, rc)()
	// A response that has no length, or that is an event stream, gives the player
	// its headers before the first body byte, which may be far off. A response
	// with a length keeps its headers until the first chunk.
	if resp.ContentLength < 0 || isEventStream(resp.Header) {
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		reqStart = time.Time{}
	}
	g.stream(ctx, w, rc, resp, rt, rq, reqStart)
}

// isEventStream reports whether h declares a server-sent event stream.
func isEventStream(h http.Header) bool {
	mt, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(mt), "text/event-stream")
}

// interruptWrites makes a Write or Flush to the player that a cancel of ctx finds
// blocked fail at once, by setting the connection's write deadline to now: a
// player that stopped reading would otherwise hold the handler, and the route's
// close or cancel with it, until the player read again or the connection broke.
// The returned function ends the guard and must run before the handler returns,
// because rc is not valid after that.
func interruptWrites(ctx context.Context, rc *http.ResponseController) (end func()) {
	ran := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(ran)
		// A writer without deadlines has nothing to interrupt.
		_ = rc.SetWriteDeadline(time.Now())
	})
	return func() {
		if !stop() {
			<-ran
		}
	}
}

// announceTrailers sets dst's Trailer field to the trailer fields that upstream
// announced: the keys of resp.Trailer for a transport that fills them with the
// headers, and the tokens of the response's own Trailer field for one that fills
// resp.Trailer only when the body ends. A player gets the names before the body
// and the values after it. A blank name is skipped. It returns the names it
// announced, sorted and without repeats.
func announceTrailers(dst http.Header, resp *http.Response) []string {
	var names []string
	add := func(name string) {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, http.CanonicalHeaderKey(name))
		}
	}
	for k := range resp.Trailer {
		add(k)
	}
	for _, v := range resp.Header.Values("Trailer") {
		for f := range strings.SplitSeq(v, ",") {
			add(f)
		}
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	names = slices.Compact(names)
	dst.Set("Trailer", strings.Join(names, ", "))
	return names
}

// statusHasBody reports whether a response with the status code carries a body.
func statusHasBody(code int) bool {
	return (code < 100 || code >= 200) && code != http.StatusNoContent && code != http.StatusNotModified
}

// copyTrailers sets the trailers that upstream sent after the body on dst, for the
// server to write after the last chunk. The prefix marks a trailer that the
// response header did not announce as well as one that it did.
func copyTrailers(dst http.Header, trailer http.Header) {
	end := http.Header{}
	copyEndToEnd(end, trailer)
	for k, vs := range end {
		dst[http.TrailerPrefix+k] = vs
	}
}

// failed reports an upstream failure of rt to the hook.
func (g *Gateway) failed(rt *route) {
	if g.cfg.Hooks.Failed != nil {
		g.cfg.Hooks.Failed(rt.ref())
	}
}

// reportPlayback gives the Playback hook the reading of a request of rt that
// left at reqStart and has read n bytes by at, if they make one.
func (g *Gateway) reportPlayback(rt *route, n int64, reqStart, at time.Time) {
	d := at.Sub(reqStart)
	if n < playbackMinBytes || d <= 0 || d > playbackSpan {
		return
	}
	g.cfg.Hooks.Playback(rt.ref(), int64(float64(n)*8/d.Seconds()), reqStart, at)
}

// stream copies resp's body to w through one bounded buffer and meters the
// upstream read time into the route's meter, which spans every request of the
// route. A reqStart other than zero also gives the request's playback readings.
// A failed write or flush ends the copy. An upstream read failure aborts
// the player's connection, so the player sees a failure and not a truncated
// success. When the body ends, the trailers upstream sent follow it.
func (g *Gateway) stream(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, resp *http.Response, rt *route, rq *request, reqStart time.Time) {
	bp := g.pool.Get().(*[]byte)
	defer g.pool.Put(bp)
	buf := *bp
	body := resp.Body
	var got int64
	mark := time.Second // the next second of the request that reports a reading
	for {
		start := g.now()
		rq.waitingSince.Store(start.UnixNano())
		if rt.meter != nil {
			rt.meter.begin(start)
		}
		n, rerr := body.Read(buf)
		rq.waitingSince.Store(0)
		var readAt time.Time
		if rt.meter != nil || !reqStart.IsZero() {
			readAt = g.now()
		}
		if rt.meter != nil {
			if kbps, done, at := rt.meter.end(readAt, int64(n)); done && g.cfg.Hooks.Window != nil {
				g.cfg.Hooks.Window(rt.ref(), kbps, at)
			}
		}
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if ferr := rc.Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
				return
			}
		}
		// After the write, and only while the request lives, so that a player that
		// left reports nothing. A read of no bytes writes nothing that could fail.
		if !reqStart.IsZero() {
			got += int64(n)
			if d := readAt.Sub(reqStart); ctx.Err() == nil && (rerr == io.EOF || rerr == nil && d >= mark) {
				g.reportPlayback(rt, got, reqStart, readAt)
				mark = d.Truncate(time.Second) + time.Second
			}
		}
		if rerr == io.EOF {
			// The transport has filled resp.Trailer by now.
			copyTrailers(w.Header(), resp.Trailer)
			return
		}
		if rerr != nil {
			g.log.Warn("upstream body failed", "route", rt.id)
			if ctx.Err() == nil {
				g.failed(rt)
			}
			panic(http.ErrAbortHandler)
		}
	}
}

// logUpstreamError logs err without the request's query, token or header
// values, which an error text from a transport can carry. The injected values are
// not in the request the player sent, so they are listed too: each value as sent
// and, for a bearer, the token alone. A value the player sent is redacted from four
// bytes up, so a short header such as a range does not blank the text; an injected
// value is redacted at any length, because the gateway cannot tell which header
// holds a secret. The longest value goes first, so a short one never splits a
// longer one that holds it and leaves part of it in the text.
func (g *Gateway) logUpstreamError(id string, err error, r *http.Request, inject http.Header) {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
	}
	msg := err.Error()
	var secrets []string
	fromPlayer := func(s string) {
		if len(s) >= 4 {
			secrets = append(secrets, s)
		}
	}
	fromPlayer(r.URL.RawQuery)
	if p, ok := strings.CutPrefix(r.URL.Path, "/d/"); ok {
		token, _, _ := strings.Cut(p, "/")
		fromPlayer(token)
	}
	for _, vs := range r.Header {
		for _, v := range vs {
			fromPlayer(v)
		}
	}
	injected := func(s string) {
		if s != "" {
			secrets = append(secrets, s)
		}
	}
	for _, vs := range inject {
		for _, v := range vs {
			injected(v)
			if scheme, token, ok := strings.Cut(v, " "); ok && strings.EqualFold(scheme, "Bearer") {
				injected(token)
			}
		}
	}
	slices.SortFunc(secrets, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, s := range secrets {
		msg = strings.ReplaceAll(msg, s, "[redacted]")
	}
	g.log.Warn("upstream request failed", "route", id, "error", msg)
}
