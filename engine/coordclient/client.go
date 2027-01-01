// Package coordclient keeps an engine's registration and peer set current
// against a coordination service.
package coordclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
	"github.com/darthShadow/shunpike/engine/internal/retryafter"
)

const (
	// registrationTimeout bounds one registration request. Netmap requests use
	// protocol.NetmapRequestTimeout, which exceeds the server's longest hold.
	registrationTimeout = 15 * time.Second
	// retryDelay is the wait after the first failed netmap request, and after an
	// answer that brings nothing new. Each further consecutive failure doubles
	// it, up to maxRetryDelay.
	retryDelay    = time.Second
	maxRetryDelay = 30 * time.Second
	// maxRetryAfter caps the wait a Retry-After header can ask for.
	maxRetryAfter = time.Minute
	// drainLimit caps the response bytes read from a request whose body the
	// client does not use.
	drainLimit = 4096
)

// Options configures Run.
//
// BaseURL is the HTTPS base of the coordination service. The client appends
// "/registration" and "/netmap" to it; a trailing slash is ignored. It must not
// carry user information, a query or a fragment. When a netmap lists no
// regions, the client gives the engine one region named BaseURL + "/signal"
// with ID 0.
//
// TLSConfig verifies the service; nil selects the platform defaults. The
// client speaks HTTP/1.1 only, so a request that times out closes its
// connection and the next request dials a new one.
//
// Headers supplies every header of every request, and the client sends no
// other header of its own: it sends no User-Agent and asks for no compression,
// and the only header it adds is the Content-Length of the registration body.
// It is called once per request. Its error fails the
// request and stays wrapped, so an ErrNoCredential result can be matched with
// errors.Is. A nil Headers sends none.
//
// TaggedHeaders is Headers with a tag: the tag it returns beside the header
// comes back as Result.Tag of the request that carried that header. A caller
// that replaces its credential while Run runs tells by it which credential a
// finished request carried. It is called as Headers is, and takes the place of
// Headers when set. The tag changes nothing Run does: a 401 or 403 expires the
// peers also when the caller has replaced that request's credential since.
//
// DialContext, when set, opens every connection to the service in place of the
// transport's default dialer. TLS verification, the header policy and the
// redirect refusal do not change; a nil DialContext keeps the default dialer.
//
// Logger receives warnings about failed requests; nil discards them.
//
// Result, when set, receives every finished registration and netmap request,
// once each, before the client backs off; those of the first attempt arrive
// before Run returns. For a status outside 2xx it runs before the client expires
// the engine's peers. A dropped request is not reported: one that ctx ended, one
// that a 401 or 403 cut short, and one sent again because the engine left its
// network. The register and netmap workers run side by side, so Result can be
// called from two goroutines at once, and it must return promptly. A nil Result
// changes nothing.
type Options struct {
	BaseURL       string
	TLSConfig     *tls.Config
	Headers       func(context.Context) (http.Header, error)
	TaggedHeaders func(context.Context) (http.Header, int64, error)
	DialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger        *slog.Logger
	Result        func(Result)
}

// Result reports one finished coordination request.
type Result struct {
	Op         string        // "register" or "netmap"
	Code       int           // the HTTP status; zero when no response arrived
	Err        error         // nil when the request succeeded and its answer was applied
	RetryAfter time.Duration // the service's Retry-After; zero when absent
	Tag        int64         // what Options.TaggedHeaders returned with this request's header; zero without it
}

type client struct {
	o    Options
	base string
	// mu guards http and network.
	mu      sync.Mutex
	http    *http.Client    // its connections were opened while network was live
	network context.Context // ends when the engine leaves those connections
	engine  *engine.Engine
	log     *slog.Logger
	refresh atomic.Int64 // nanoseconds; the latest netmap's refresh_seconds
	regions []protocol.Region
	// sleep waits d or until ctx ends, and reports whether the full wait passed.
	sleep func(ctx context.Context, d time.Duration) bool

	// refusalMu guards refusal, refuse and expired, and is held while a netmap is
	// applied and while a refusal removes the peers, so neither lands inside the
	// other.
	refusalMu sync.Mutex
	refusal   context.Context // ends at the next 401 or 403
	refuse    context.CancelFunc
	expired   bool // a refusal removed the peers and no netmap was applied since

	// number orders the clients by when they were made, and installed is the
	// engine's record of which of them installed its peers.
	number    uint64
	installed *quicconn.InstallRecord
}

// clientNumber counts the clients made.
var clientNumber atomic.Uint64

// statusError is a request answered with an unacceptable HTTP status.
type statusError struct {
	op   string
	code int
	// retryAfter is the wait the service asked for; zero when it sent none.
	retryAfter time.Duration
}

func (e *statusError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.op, e.code) }

// sleepFor waits d or until ctx ends, and reports whether the full wait passed.
func sleepFor(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// retryWait returns how long to wait after the failures-th consecutive failure
// (counting from one) when the service asked for retryAfter.
func retryWait(failures int, retryAfter time.Duration) time.Duration {
	wait := maxRetryDelay
	if failures < 6 { // retryDelay<<5 already exceeds maxRetryDelay
		wait = min(retryDelay<<(failures-1), maxRetryDelay)
	}
	return max(wait, min(retryAfter, maxRetryAfter))
}

// Run registers e with the coordination service, applies the first netmap to
// it, and returns. It then keeps running until ctx ends: it registers again
// whenever the engine's registration changes and every refresh_seconds that the
// latest netmap announces, and it long-polls the netmap, applying each one to
// the engine. After an answer that brings the version it already has, or none,
// it waits one second before it asks again. A netmap's hosts, without the
// engine's own node key, become the engine's peers with a lease that ends
// lease_seconds after the request started, and its regions, or the default
// region, become the engine's signaling regions.
//
// Run fails, without starting workers, when BaseURL is not an acceptable HTTPS
// URL, when the engine is closed, or when the first registration or netmap
// fails. A 401 or 403 answer to any request expires the engine's peers at once,
// and a netmap request that began before it is dropped: no answer older than a
// refusal brings peers back. Until a netmap is applied again, every netmap
// request asks without a version, so the service does not hold it.
//
// A caller replaces a run by ending its ctx and calling Run again, on the same
// engine or another, without waiting for the old one. An ended run applies no
// netmap, and once a later run has applied one to the engine, a refusal that
// the ended run still receives leaves those peers in place.
//
// After a failed background netmap request the client waits before it asks again:
// one second, doubling with each consecutive failure up to thirty seconds, and
// never less than the service's Retry-After (capped at one minute). After a 429
// answer it keeps the netmap version, so the next request can hold instead of
// returning at once, unless a refusal has removed the peers. A failed
// registration is tried again on the next change or refresh. When the engine
// rebinds its sockets (Engine.Rebind), or a network change makes it replace its
// connections (see Engine.NetworkChanged), a request in flight is dropped and
// sent again, and no connection opened before is used again.
func Run(ctx context.Context, o Options, e *engine.Engine) error {
	c, err := newClient(o, e)
	if err != nil {
		return err
	}
	reg, err := e.Registration()
	if err != nil {
		return fmt.Errorf("read registration: %w", err)
	}
	if err := c.register(ctx, reg); err != nil {
		c.closeIdle()
		return err
	}
	version, err := c.netmap(ctx, "")
	if err != nil {
		c.closeIdle()
		return err
	}
	var workers sync.WaitGroup
	workers.Go(func() { c.registerLoop(ctx, reg) })
	workers.Go(func() { c.netmapLoop(ctx, version) })
	go func() {
		workers.Wait()
		c.closeIdle()
	}()
	return nil
}

func newClient(o Options, e *engine.Engine) (*client, error) {
	if e == nil {
		return nil, errors.New("coordclient: engine required")
	}
	u, err := url.Parse(o.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("coordclient: BaseURL must be an HTTPS URL without user information, query or fragment")
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	refusal, refuse := context.WithCancel(context.Background())
	return &client{
		refusal:   refusal,
		refuse:    refuse,
		o:         o,
		base:      strings.TrimRight(o.BaseURL, "/"),
		http:      newHTTPClient(o),
		network:   quicconn.Network(e),
		engine:    e,
		log:       log,
		sleep:     sleepFor,
		number:    clientNumber.Add(1),
		installed: quicconn.Installed(e),
	}, nil
}

// newHTTPClient returns a client with its own connection pool. It has no cookie
// jar, no proxy and follows no redirects: a redirect would carry the credential
// headers to another place. An idle connection closes after a while, so a pool
// that was replaced keeps none for good.
//
// It speaks HTTP/1.1 only. A request that times out then closes its connection,
// where HTTP/2 would keep a connection that died in silence for the next one.
func newHTTPClient(o Options) *http.Client {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	// The idle timeout is the one of net/http's default transport.
	transport := &http.Transport{DisableCompression: true, DialContext: o.DialContext, IdleConnTimeout: 90 * time.Second, Protocols: &protocols}
	if o.TLSConfig != nil {
		transport.TLSClientConfig = o.TLSConfig.Clone()
		// A configuration that offers h2 must not negotiate what the transport
		// does not speak.
		transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// current returns the HTTP client for the network the engine is on and a context
// that ends when the engine leaves it. The pool is then replaced: a connection
// opened before may be dead with nothing to say so.
func (c *client) current() (*http.Client, context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network.Err() != nil {
		c.http.CloseIdleConnections()
		c.http, c.network = newHTTPClient(c.o), quicconn.Network(c.engine)
	}
	return c.http, c.network
}

func (c *client) closeIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.http.CloseIdleConnections()
}

// exchange runs send, which sends one request and reads its answer, within
// timeout. The engine leaving the network ends it, and send runs again over a new
// connection, unless the service had answered with a refusal. The finished
// request, of kind op, goes to the Result hook; a canceled one was dropped, not
// finished.
func (c *client) exchange(ctx context.Context, op string, timeout time.Duration, send func(context.Context, *http.Client, *Result) error) error {
	for {
		hc, network := c.current()
		attempt, cancel := context.WithTimeout(ctx, timeout)
		stop := context.AfterFunc(network, cancel)
		result := Result{Op: op}
		err := send(attempt, hc, &result)
		stop()
		cancel()
		var refused *statusError
		if errors.As(err, &refused) {
			return err // check reported it
		}
		if err == nil || network.Err() == nil || ctx.Err() != nil {
			if err == nil || ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				c.report(result, err)
			}
			return err
		}
	}
}

// report gives the Result hook a finished request and its error.
func (c *client) report(r Result, err error) {
	if c.o.Result != nil {
		r.Err = err
		c.o.Result(r)
	}
}

// newRequest builds a request carrying the headers function's headers only, and
// records in r the tag that came with them.
func (c *client) newRequest(ctx context.Context, r *Result, method, target string, body io.Reader) (*http.Request, error) {
	var h http.Header
	var tag int64
	var err error
	switch {
	case c.o.TaggedHeaders != nil:
		h, tag, err = c.o.TaggedHeaders(ctx)
	case c.o.Headers != nil:
		h, err = c.o.Headers(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("request headers: %w", err)
	}
	r.Tag = tag
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if h != nil {
		req.Header = h.Clone()
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header["User-Agent"] = []string{""} // An empty value stops the transport adding its own.
	}
	return req, nil
}

// untilRefusal returns a context that ends at the next 401 or 403, and reports
// whether an earlier one removed the peers and no netmap has been applied since.
func (c *client) untilRefusal() (context.Context, bool) {
	c.refusalMu.Lock()
	defer c.refusalMu.Unlock()
	return c.refusal, c.expired
}

// expire ends the netmap requests that began before now and removes the
// engine's peers, unless the run of ctx has ended and they come from a later
// run's netmap. An ended run removes any other peers: its caller may have ended
// it because of this very refusal, which the Result hook learns of first.
func (c *client) expire(ctx context.Context) {
	c.refusalMu.Lock()
	defer c.refusalMu.Unlock()
	c.refuse()
	c.refusal, c.refuse = context.WithCancel(context.Background())
	c.expired = true
	c.installed.Mu.Lock()
	defer c.installed.Mu.Unlock()
	if ctx.Err() == nil || c.installed.Number <= c.number {
		c.engine.Expire()
	}
}

// check records the answer's status and Retry-After in r, and returns a
// *statusError for a status that ok refuses. Such a request is finished, so check
// reports it, before it expires the engine's peers on 401 and 403. run is the
// context of the run, not of the request, and op names the request in errors.
func (c *client) check(run context.Context, op string, r *Result, res *http.Response, ok func(int) bool) error {
	r.Code, r.RetryAfter = res.StatusCode, retryafter.Parse(res.Header.Get("Retry-After"), time.Now())
	var err error
	if !ok(res.StatusCode) {
		err = &statusError{op: op, code: res.StatusCode, retryAfter: r.RetryAfter}
		c.report(*r, err)
	}
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		c.expire(run)
	}
	return err
}

func (c *client) register(ctx context.Context, reg protocol.Registration) error {
	body, err := json.Marshal(reg)
	if err != nil {
		return fmt.Errorf("registration: %w", err)
	}
	run := ctx
	return c.exchange(ctx, "register", registrationTimeout, func(ctx context.Context, hc *http.Client, r *Result) error {
		req, err := c.newRequest(ctx, r, http.MethodPost, c.base+"/registration", bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("registration: %w", err)
		}
		res, err := hc.Do(req)
		if err != nil {
			return fmt.Errorf("registration: %w", err)
		}
		defer func() { _ = res.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, drainLimit))
		return c.check(run, "registration", r, res, func(code int) bool { return code >= 200 && code < 300 })
	})
}

// netmap requests the netmap, applies it to the engine and returns its version.
// The request holds until the netmap differs from version when version is not
// empty and no refusal has left the engine without peers. When exchange sends
// the request again, it asks for the current netmap at once.
func (c *client) netmap(ctx context.Context, version string) (string, error) {
	var applied string
	run := ctx
	err := c.exchange(ctx, "netmap", protocol.NetmapRequestTimeout, func(ctx context.Context, hc *http.Client, r *Result) error {
		start := time.Now()
		// Both are read here, so no refusal slips by: an earlier one drops the
		// version and a later one cancels the request.
		refusal, expired := c.untilRefusal()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(refusal, cancel)()
		target := c.base + "/netmap"
		if version != "" && !expired {
			target += "?version=" + url.QueryEscape(version)
		}
		version = ""
		req, err := c.newRequest(ctx, r, http.MethodGet, target, nil)
		if err != nil {
			return fmt.Errorf("netmap: %w", err)
		}
		res, err := hc.Do(req)
		if err != nil {
			return fmt.Errorf("netmap: %w", err)
		}
		defer func() { _ = res.Body.Close() }()
		if err := c.check(run, "netmap", r, res, func(code int) bool { return code == http.StatusOK }); err != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, drainLimit))
			return err
		}
		nm, err := protocol.DecodeNetmap(res.Body)
		if err != nil {
			return fmt.Errorf("netmap: %w", err)
		}
		if err := c.apply(run, refusal, nm, start); err != nil {
			return err
		}
		c.refresh.Store(int64(time.Duration(nm.RefreshSeconds) * time.Second))
		applied = nm.Version
		return nil
	})
	return applied, err
}

// apply gives the engine the netmap's regions and hosts, unless refusal, taken
// when the request began, or run, the context of the run, has ended. The lease
// runs from start, the moment the request began, so response latency cannot
// extend it. Regions are set only when they change, since a new region set
// reconnects.
func (c *client) apply(run, refusal context.Context, nm protocol.Netmap, start time.Time) error {
	c.refusalMu.Lock()
	defer c.refusalMu.Unlock()
	if refusal.Err() != nil {
		return fmt.Errorf("netmap: answers a request older than a refusal: %w", refusal.Err())
	}
	c.installed.Mu.Lock()
	defer c.installed.Mu.Unlock()
	// Under installed.Mu, so a later run's netmap lands after this one or finds
	// this run ended.
	if run.Err() != nil {
		return fmt.Errorf("netmap: the run has ended: %w", run.Err())
	}
	regions := nm.Regions
	if len(regions) == 0 {
		regions = []protocol.Region{{ID: 0, Code: "default", URL: c.base + "/signal"}}
	}
	if !slices.Equal(regions, c.regions) {
		if err := c.engine.SetRegions(regions); err != nil {
			return fmt.Errorf("apply netmap regions: %w", err)
		}
		c.regions = slices.Clone(regions)
	}
	expires := start.Add(time.Duration(nm.LeaseSeconds) * time.Second)
	peers := make([]engine.Peer, 0, len(nm.Hosts))
	self := c.engine.PublicKey()
	for _, h := range nm.Hosts {
		// The engine refuses itself as a peer, and with it the whole set.
		if h.NodeKey == self {
			continue
		}
		peers = append(peers, engine.Peer{NodeKey: h.NodeKey, DiscoKey: h.DiscoKey, Endpoints: h.Endpoints, HomeRegion: h.HomeRegion, Expires: expires, Confirmation: h.Confirmation})
	}
	if err := c.engine.SetPeers(peers); err != nil {
		return fmt.Errorf("apply netmap peers: %w", err)
	}
	c.installed.Number = c.number
	c.expired = false
	return nil
}

// registerLoop registers when the engine reports a change that alters the
// registration, and every refresh interval whether or not it changed. last is
// the registration the service holds.
func (c *client) registerLoop(ctx context.Context, last protocol.Registration) {
	interval := time.Duration(c.refresh.Load())
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		due := false
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			due = true
		case <-c.engine.RegistrationChanged():
		}
		if d := time.Duration(c.refresh.Load()); d != interval {
			interval = d
			tick.Reset(d)
		}
		reg, err := c.engine.Registration()
		if err != nil {
			return // the engine is closed
		}
		if !due && sameRegistration(reg, last) {
			continue
		}
		if err := c.register(ctx, reg); err != nil {
			if ctx.Err() == nil {
				c.log.Warn("coordination registration failed", "error", err)
			}
			continue
		}
		last = reg
	}
}

func sameRegistration(a, b protocol.Registration) bool {
	return a.NodeKey == b.NodeKey && a.DiscoKey == b.DiscoKey && slices.Equal(a.Endpoints, b.Endpoints) && slices.Equal(a.Confirmations, b.Confirmations)
}

// netmapLoop long-polls the netmap, starting from the version of the answer
// before it. After an answer that brings nothing new, that first one included
// when it had no version, it waits retryDelay, so a service that answers at once
// is not asked at full speed. After a failure it waits retryWait. After
// a 429 answer it keeps the version, so the next request holds until the view
// changes, unless a refusal has removed the peers. After any other failure it
// forgets the version, so the next request returns the current netmap at once.
func (c *client) netmapLoop(ctx context.Context, version string) {
	if version == "" && !c.sleep(ctx, retryDelay) {
		return
	}
	failures := 0
	for ctx.Err() == nil {
		v, err := c.netmap(ctx, version)
		if err == nil {
			idle := v == "" || v == version
			version, failures = v, 0
			if idle && !c.sleep(ctx, retryDelay) {
				return
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		var status *statusError
		if !errors.As(err, &status) || status.code != http.StatusTooManyRequests {
			version = ""
		}
		failures++
		var retryAfter time.Duration
		if status != nil {
			retryAfter = status.retryAfter
		}
		c.log.Warn("coordination netmap failed", "error", err)
		if !c.sleep(ctx, retryWait(failures, retryAfter)) {
			return
		}
	}
}
