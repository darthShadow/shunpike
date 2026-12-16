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

// OneShotLife is how long after Open a route with a one-shot resource stays
// valid when its request never arrives.
const OneShotLife = 10 * time.Second

const bufferSize = 32 << 10

// drainTime is how long a listener that closed idle waits for a response that is
// still being written before its connection is cut.
const drainTime = 5 * time.Second

// ErrSuspended is returned by Open between Shutdown and Resume: nothing may bind
// a listener while the app is suspended.
var ErrSuspended = errors.New("gateway: suspended")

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
}

type route struct {
	id        string
	serial    uint64
	host      string
	token     string
	resources []Resource
	meter     *routeMeter // nil when the route is not metered
	deadline  time.Time   // set when a resource is one-shot
	claimed   bool        // a one-shot request has started
	requests  map[*request]struct{}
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
	closed bool
	// suspended is set by Shutdown and cleared by Resume; Open binds nothing
	// while it is set.
	suspended bool
}

// New returns a Gateway that listens on loopback when its first route opens.
func New(c Config) *Gateway {
	g := &Gateway{cfg: c, log: c.Logger, now: c.Now, routes: map[string]*route{}, tokens: map[string]*route{}}
	if g.log == nil {
		g.log = slog.New(slog.DiscardHandler)
	}
	if g.now == nil {
		g.now = time.Now
	}
	g.pool.New = func() any { b := make([]byte, bufferSize); return &b }
	return g
}

// Open mints a token for s and returns one loopback URL per resource. Opening
// an ID that is open replaces the route and revokes its old token.
func (g *Gateway) Open(s Spec) ([]string, error) {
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
	var b [16]byte
	_, _ = rand.Read(b[:])
	rt := &route{id: s.ID, serial: s.Serial, host: s.Host, token: hex.EncodeToString(b[:]), resources: slices.Clone(s.Resources), requests: map[*request]struct{}{}}
	window := cmp.Or(s.Window, g.cfg.Window)
	if s.Meter && g.cfg.Window > 0 {
		rt.meter = newRouteMeter(window)
	}
	if rt.oneShot() {
		rt.deadline = g.now().Add(OneShotLife)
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
	g.revokeLocked(g.routes[s.ID])
	g.routes[rt.id], g.tokens[rt.token] = rt, rt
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
	return urls, nil
}

func (g *Gateway) listenLocked() error {
	if g.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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

// Close revokes route id at once. When no route is left the listener closes.
func (g *Gateway) Close(id string) {
	g.mu.Lock()
	g.revokeLocked(g.routes[id])
	closeIdle := g.detachIdleLocked()
	g.mu.Unlock()
	if closeIdle != nil {
		closeIdle()
	}
}

// detachIdleLocked detaches the server when no route is open and returns the
// function that closes it, for the caller to run after it releases g.mu. The
// listener stops accepting at once; a response still being written finishes
// first, because the caller may be that response's own handler.
func (g *Gateway) detachIdleLocked() func() {
	if len(g.routes) > 0 || g.srv == nil {
		return nil
	}
	srv, ln := g.srv, g.ln
	g.srv, g.ln = nil, nil
	return func() {
		_ = ln.Close()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), drainTime)
			defer cancel()
			if srv.Shutdown(ctx) != nil {
				_ = srv.Close()
			}
		}()
	}
}

// Sweep revokes every one-shot route whose life has ended, whether or not its
// request came, and closes the listener when no route is left.
func (g *Gateway) Sweep() {
	now := g.now()
	g.mu.Lock()
	for _, rt := range g.routes {
		if rt.oneShot() && !now.Before(rt.deadline) {
			g.revokeLocked(rt)
		}
	}
	closeIdle := g.detachIdleLocked()
	g.mu.Unlock()
	if closeIdle != nil {
		closeIdle()
	}
}

// Shutdown closes the listener and revokes every token. Open fails with
// ErrSuspended until Resume.
func (g *Gateway) Shutdown() {
	g.mu.Lock()
	g.suspended = true
	for _, rt := range g.routes {
		g.revokeLocked(rt)
	}
	srv := g.srv
	g.srv, g.ln = nil, nil
	g.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// Resume lets Open bind a listener again after Shutdown.
func (g *Gateway) Resume() {
	g.mu.Lock()
	g.suspended = false
	g.mu.Unlock()
}

// Stop shuts the gateway down for good: a later Open fails.
func (g *Gateway) Stop() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.Shutdown()
}

// Cancel cancels the open requests of route id and reports how many it
// canceled. The route stays open.
func (g *Gateway) Cancel(id string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	rt := g.routes[id]
	if rt == nil {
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

// lookup finds the route and resource a request is allowed to reach, and the
// path to forward. It reports false for every request outside every scope.
func (g *Gateway) lookup(r *http.Request) (rt *route, res Resource, rest string, ok bool) {
	u := r.URL
	if u == nil || u.RawPath != "" || u.Path == "" || path.Clean(u.Path) != u.Path {
		return nil, Resource{}, "", false
	}
	p, found := strings.CutPrefix(u.Path, "/d/")
	if !found {
		return nil, Resource{}, "", false
	}
	i := strings.IndexByte(p, '/')
	if i <= 0 {
		return nil, Resource{}, "", false
	}
	token, rest := p[:i], p[i:]
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, Resource{}, "", false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rt = g.tokens[token]
	if rt == nil {
		return nil, Resource{}, "", false
	}
	// A request after the life ended is refused; revoking, and so cancelling a
	// request that is already open, belongs to Sweep.
	if rt.oneShot() && !g.now().Before(rt.deadline) {
		return nil, Resource{}, "", false
	}
	for _, c := range rt.resources {
		if !c.match(rest, u.RawQuery) {
			continue
		}
		if c.OneShot {
			if r.Method != http.MethodGet || rt.claimed {
				return nil, Resource{}, "", false
			}
			rt.claimed = true
		}
		return rt, c, rest, true
	}
	return nil, Resource{}, "", false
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
	rt, res, rest, ok := g.lookup(r)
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
	req.Host = rt.host
	resp, err := tr.RoundTrip(req)
	if err != nil {
		if ctx.Err() == nil {
			g.logUpstreamError(rt.id, err, r)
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
	if resp.StatusCode == http.StatusNotModified {
		w.Header().Del("Location")
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	g.stream(ctx, w, resp.Body, rt, rq)
}

// failed reports an upstream failure of rt to the hook.
func (g *Gateway) failed(rt *route) {
	if g.cfg.Hooks.Failed != nil {
		g.cfg.Hooks.Failed(rt.ref())
	}
}

// stream copies body to w through one bounded buffer and meters the upstream
// read time into the route's meter, which spans every request of the route. An
// upstream read failure aborts the player's connection, so the player sees a
// failure and not a truncated success.
func (g *Gateway) stream(ctx context.Context, w http.ResponseWriter, body io.Reader, rt *route, rq *request) {
	bp := g.pool.Get().(*[]byte)
	defer g.pool.Put(bp)
	buf := *bp
	rc := http.NewResponseController(w)
	for {
		start := g.now()
		rq.waitingSince.Store(start.UnixNano())
		if rt.meter != nil {
			rt.meter.begin(start)
		}
		n, rerr := body.Read(buf)
		rq.waitingSince.Store(0)
		if rt.meter != nil {
			if kbps, done, at := rt.meter.end(g.now(), int64(n)); done && g.cfg.Hooks.Window != nil {
				g.cfg.Hooks.Window(rt.ref(), kbps, at)
			}
		}
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if rerr == io.EOF {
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
// values, which an error text from a transport can carry.
func (g *Gateway) logUpstreamError(id string, err error, r *http.Request) {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
	}
	msg := err.Error()
	secrets := []string{r.URL.RawQuery}
	if p, ok := strings.CutPrefix(r.URL.Path, "/d/"); ok {
		token, _, _ := strings.Cut(p, "/")
		secrets = append(secrets, token)
	}
	for _, vs := range r.Header {
		secrets = append(secrets, vs...)
	}
	for _, s := range secrets {
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	g.log.Warn("upstream request failed", "route", id, "error", msg)
}
