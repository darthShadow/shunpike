package speedtest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

const (
	// A test measures its unloaded round trip as the least of unloadedPings,
	// after one ping that opens the connection.
	unloadedPings = 3
	// The loaded round trip is sampled while the data moves.
	loadedPingDelay   = 150 * time.Millisecond
	loadedPingEvery   = 250 * time.Millisecond
	loadedPingTimeout = 2 * time.Second
	// uploadSlack is how long after its decision, past one round trip, a server
	// still reads an upload.
	uploadSlack = drainTime
	// defaultWatchRTT is the round trip a check that sends no ping is judged by
	// until its download's reply gives one.
	defaultWatchRTT = 250 * time.Millisecond

	// A whole test, set-up included, ends within its ceiling.
	checkCeiling = 10 * time.Second
	fullCeiling  = 15 * time.Second

	// leaseRemoved is the reason an engine gives when it closes a connection
	// because the peer's lease ended.
	leaseRemoved = "lease removed"
)

var (
	errCeiling = fmt.Errorf("speedtest: the test took too long: %w", context.DeadlineExceeded)
	errTimeUp  = errors.New("speedtest: the test's time is up")
	errIdle    = errors.New("speedtest: nothing arrived")
)

// Tester runs tests against one server. It is safe for concurrent use, and the
// server runs one test at a time for one caller.
type Tester struct {
	cfg             Config
	direct, regular *url.URL
	transport       *http.Transport // Config.RegularTransport, pinned to HTTP/1.1
	maxBytes        int64           // maxTestBytes

	ctx  context.Context // ends when Close runs
	stop context.CancelCauseFunc

	mu       sync.Mutex
	watchers map[*Watcher]struct{}
	probing  bool      // a watcher's check is running
	quiet    time.Time // no watcher starts a check before this
}

// NewTester makes a Tester from cfg. It reads no network.
func NewTester(cfg Config) (*Tester, error) {
	direct, err := parseBase("DirectURL", cfg.DirectURL)
	if err != nil {
		return nil, err
	}
	regular, err := parseBase("RegularURL", cfg.RegularURL)
	if err != nil {
		return nil, err
	}
	// A transport that dials TLS itself chooses its own protocol, so it cannot
	// be held to HTTP/1.1.
	if rt := cfg.RegularTransport; rt != nil && (rt.DialTLSContext != nil || rt.DialTLS != nil) { //nolint:staticcheck // refusing the deprecated field needs reading it
		return nil, errors.New("speedtest: RegularTransport must not set DialTLSContext or DialTLS")
	}
	if cfg.DirectPolicy == (engine.Policy{}) {
		cfg.DirectPolicy = engine.DefaultDialPolicy()
	}
	ctx, stop := context.WithCancelCause(context.Background())
	return &Tester{
		cfg: cfg, direct: direct, regular: regular, transport: pinned(cfg.RegularTransport), maxBytes: maxTestBytes,
		ctx: ctx, stop: stop, watchers: map[*Watcher]struct{}{},
	}, nil
}

// parseBase reads a Config URL, or returns nil for an empty one. Its error does
// not repeat the URL, which may hold a secret.
func parseBase(name, raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("speedtest: %s must be an https URL without user information, a query or a fragment", name)
	}
	return u, nil
}

// pinned is a copy of base that speaks HTTP/1.1 only. It keeps base's dialer,
// proxy and TLS trust.
func pinned(base *http.Transport) *http.Transport {
	var t *http.Transport
	if base == nil {
		t = &http.Transport{Proxy: http.ProxyFromEnvironment}
	} else {
		t = base.Clone()
	}
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	}
	t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	t.DisableCompression = true
	return t
}

// Close ends the running tests with net.ErrClosed and closes every Watcher.
func (t *Tester) Close() error {
	t.mu.Lock()
	t.stop(net.ErrClosed)
	watchers := slices.Collect(maps.Keys(t.watchers))
	t.mu.Unlock()
	for _, w := range watchers {
		w.Close()
	}
	return nil
}

func validate(route Route, dir Direction) error {
	if route != RouteDirect && route != RouteRegular {
		return fmt.Errorf("speedtest: unknown route %d", route)
	}
	return validDirection(dir)
}

func validDirection(dir Direction) error {
	if dir != Download && dir != Upload {
		return fmt.Errorf("speedtest: unknown direction %d", dir)
	}
	return nil
}

func validNeed(bps int64) error {
	if bps < minNeedBps || bps > maxNeedBps {
		return fmt.Errorf("speedtest: a need of %d bit/s is outside %d to %d", bps, int64(minNeedBps), int64(maxNeedBps))
	}
	return nil
}

// Check reports whether route carries neededBps in direction dir. A test that
// cannot decide, or that a busy server, a changed or refused path, an ended
// lease, an unsupported route or its time limit stops, returns VerdictUnknown
// with the Reason and no error. A canceled ctx returns its error. A wrong
// argument, a refused credential or a failed transfer returns an error.
//
// VerdictYes means the route carried the rate while the test ran; a link that
// later slows down is FullSpeed's to measure. A check ends as soon as the rate
// it sees has settled, and one whose link stopped for 2 seconds is unknown.
// WithProgress on ctx reports the rate while it runs.
func (t *Tester) Check(ctx context.Context, route Route, dir Direction, neededBps int64) (CheckResult, error) {
	return t.runCheck(ctx, route, dir, neededBps, false)
}

// checkLegacy is the Check of a Watcher: judged by evaluator, which is slower to
// answer no, and without a live number.
func (t *Tester) checkLegacy(ctx context.Context, route Route, dir Direction, neededBps int64) (CheckResult, error) {
	return t.runCheck(ctx, route, dir, neededBps, true)
}

func (t *Tester) runCheck(ctx context.Context, route Route, dir Direction, neededBps int64, legacy bool) (CheckResult, error) {
	unknown := CheckResult{Verdict: VerdictUnknown}
	if err := errors.Join(validate(route, dir), validNeed(neededBps)); err != nil {
		return unknown, err
	}
	s := t.newSession(ctx, route, checkCeiling)
	defer s.close()
	res, err := s.check(dir, neededBps, legacy)
	if err = s.settle(err); err != nil {
		return stopped(err)
	}
	res.PathEpoch = s.epoch
	return res, nil
}

// stopped is the answer of a check that err ended.
func stopped(err error) (CheckResult, error) {
	res := CheckResult{Verdict: VerdictUnknown}
	if busy, ok := errors.AsType[*BusyError](err); ok {
		res.Reason, res.RetryAfter = ReasonBusy, busy.RetryAfter
		return res, nil
	}
	switch {
	case errors.Is(err, ErrPathChanged):
		res.Reason = ReasonPathChanged
	case errors.Is(err, ErrLeaseEnded):
		res.Reason = ReasonLeaseEnded
	case errors.Is(err, ErrRelayedRefused):
		res.Reason = ReasonRelayedRefused
	case errors.Is(err, ErrUnsupportedProto):
		res.Reason = ReasonUnsupportedProto
	case errors.Is(err, ErrUnsupported):
		res.Reason = ReasonUnsupported
	case errors.Is(err, errCeiling):
		res.Reason = ReasonTimeout
	default:
		return res, err
	}
	return res, nil
}

// FullSpeed measures the speed route keeps in direction dir, in a test of about
// 8 seconds and at most 200 MB. A run that does not finish returns an error and
// no speed: one wrapping ErrBusy, ErrPathChanged, ErrLeaseEnded,
// ErrRelayedRefused, ErrUnsupportedProto, ErrUnsupported, ErrStalled,
// ErrProxyBuffered, io.ErrUnexpectedEOF or the context's error, or the
// transfer's own. Over HTTP/1.1 a transfer moving at under about 65 kbit/s can
// end as ErrStalled. WithProgress on ctx reports the rate while it runs.
func (t *Tester) FullSpeed(ctx context.Context, route Route, dir Direction) (FullResult, error) {
	if err := validate(route, dir); err != nil {
		return FullResult{}, err
	}
	s := t.newSession(ctx, route, fullCeiling)
	defer s.close()
	res, err := s.full(dir)
	if err = s.settle(err); err != nil {
		return FullResult{}, err
	}
	res.PathEpoch = s.epoch
	return res, nil
}

// session is one test: its context, its connections and, on the direct route,
// the path it started on.
type session struct {
	t      *Tester
	route  Route
	parent context.Context
	ctx    context.Context // ends with parent, the ceiling, Close or a path change
	cancel context.CancelCauseFunc

	base       *url.URL
	ping, bulk http.RoundTripper
	epoch      uint64   // the direct path's, 0 on the regular route
	cleanup    []func() // run newest first
}

func (t *Tester) newSession(parent context.Context, route Route, ceiling time.Duration) *session {
	ctx, cancel := context.WithCancelCause(parent)
	bounded, unbound := context.WithTimeoutCause(ctx, ceiling, errCeiling)
	s := &session{t: t, route: route, parent: parent, ctx: bounded, cancel: cancel}
	detach := context.AfterFunc(t.ctx, func() { cancel(net.ErrClosed) })
	if t.ctx.Err() != nil {
		cancel(net.ErrClosed)
	}
	s.cleanup = append(s.cleanup, func() {
		detach()
		unbound()
	})
	return s
}

// close ends the requests in flight and then every connection the test made, so
// that no later test reuses a socket from an earlier network.
func (s *session) close() {
	s.cancel(nil)
	for _, f := range slices.Backward(s.cleanup) {
		f()
	}
}

// connect makes the test's transports, one of them for pings unless withPings is
// false. The direct route needs a direct path.
func (s *session) connect(withPings bool) error {
	t := s.t
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.route == RouteRegular {
		if t.regular == nil {
			return ErrUnsupported
		}
		bulk := t.transport.Clone()
		bulk.DisableKeepAlives = true
		s.base, s.bulk = t.regular, bulk
		s.cleanup = append(s.cleanup, bulk.CloseIdleConnections)
		if withPings {
			ping := t.transport.Clone()
			ping.MaxIdleConnsPerHost, ping.DisableKeepAlives = 1, false
			s.ping = ping
			s.cleanup = append(s.cleanup, ping.CloseIdleConnections)
		}
		return nil
	}

	e, peer, pin := t.cfg.Engine, t.cfg.Peer, t.cfg.TLSPin
	if e == nil || t.direct == nil || peer.IsZero() || pin == "" {
		return ErrUnsupported
	}
	// The watch starts before the link is read, so no change falls between.
	watching, unwatch := context.WithCancel(context.Background())
	events := e.WatchLinks(watching)
	s.cleanup = append(s.cleanup, unwatch)
	link := e.Link(peer)
	if link.Path.Class != engine.PathDirect {
		if link.NoPath == engine.NoPathNoLease || link.NoPath == engine.NoPathPermitEnded {
			return ErrLeaseEnded
		}
		return ErrRelayedRefused
	}
	s.epoch = link.Epoch
	go s.watch(events)

	host := t.direct.Hostname()
	tr := &peerhttp3.Transport{Engine: e, Policy: t.cfg.DirectPolicy, Resolve: func(h string) (protocol.NodeKey, string, bool) {
		return peer, pin, h == host
	}}
	s.base, s.ping, s.bulk = t.direct, tr, tr
	s.cleanup = append(s.cleanup, func() { _ = tr.Close() })
	return nil
}

// pathEnd says why a test that started on the direct path of epoch cannot go on,
// or returns nil.
func pathEnd(epoch uint64, leased bool, class engine.PathClass, why engine.NoPathReason, now uint64) error {
	switch {
	case !leased:
		return ErrLeaseEnded
	case class == engine.PathRelayed || why == engine.NoPathRelayNotAllowed:
		return ErrRelayedRefused
	case class != engine.PathDirect || now != epoch:
		return ErrPathChanged
	}
	return nil
}

// watch cancels the test as soon as its path changes, so it stops spending data.
func (s *session) watch(events <-chan engine.LinkEvent) {
	for ev := range events {
		if ev.Peer != s.t.cfg.Peer {
			continue
		}
		if err := pathEnd(s.epoch, ev.Leased, ev.Path.Class, ev.NoPath, ev.Epoch); err != nil {
			s.cancel(err)
			return
		}
	}
}

// settle returns what ended the test, err being what the transfer returned. The
// caller's context comes first, then a change of path or Close, which void even
// a finished result.
func (s *session) settle(err error) error {
	if ended := s.parent.Err(); ended != nil {
		return ended
	}
	if s.epoch != 0 {
		e, peer := s.t.cfg.Engine, s.t.cfg.Peer
		link := e.Link(peer)
		if moved := pathEnd(s.epoch, e.IsPeer(peer), link.Path.Class, link.NoPath, link.Epoch); moved != nil {
			s.cancel(moved) // a cause the watch set first stands
		}
	}
	cause := context.Cause(s.ctx)
	for _, end := range []error{ErrPathChanged, ErrLeaseEnded, ErrRelayedRefused, net.ErrClosed} {
		if errors.Is(cause, end) {
			return end
		}
	}
	if err == nil {
		return nil
	}
	if errors.Is(cause, errCeiling) {
		return errCeiling
	}
	if closed, ok := errors.AsType[*engine.CloseError](err); errors.Is(err, engine.ErrNoLease) || ok && closed.Remote && closed.Reason == leaseRemoved {
		return ErrLeaseEnded
	}
	if errors.Is(err, engine.ErrProtocolRefused) {
		return ErrUnsupported
	}
	return err
}

// request is the one builder of every request a test sends.
func (s *session) request(ctx context.Context, method, path string, q url.Values, body io.Reader) (*http.Request, error) {
	u := s.base.JoinPath(path)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("speedtest: %w", err)
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set(testHeader, "1")
	if auth := s.t.cfg.Auth; auth != nil {
		if err := auth(req); err != nil {
			return nil, fmt.Errorf("speedtest: auth: %w", err)
		}
	}
	return req, nil
}

// do sends req through the transport's own RoundTrip, which follows no
// redirect, and returns the reply only when its status is want.
func (s *session) do(rt http.RoundTripper, req *http.Request, want int) (*http.Response, error) {
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("speedtest: %w", err)
	}
	switch code := resp.StatusCode; {
	case s.route == RouteRegular && (resp.ProtoMajor != 1 || resp.ProtoMinor != 1), code == http.StatusHTTPVersionNotSupported:
		err = ErrUnsupportedProto
	case code == want:
		return resp, nil
	case code == http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		err = &BusyError{RetryAfter: time.Duration(max(seconds, 0)) * time.Second}
	case code == http.StatusRequestTimeout:
		err = ErrStalled
	default:
		err = fmt.Errorf("speedtest: server replied %d %s", code, http.StatusText(code))
	}
	_ = resp.Body.Close()
	return nil, err
}

// pingOnce times one ping. A ping that names an upload by id also returns the
// upload's progressHeader, if the server sent one.
func (s *session) pingOnce(ctx context.Context, id string) (rtt time.Duration, progress string, err error) {
	var q url.Values
	if id != "" {
		q = url.Values{"id": {id}}
	}
	req, err := s.request(ctx, http.MethodGet, pathPing, q, nil)
	if err != nil {
		return 0, "", err
	}
	start := time.Now()
	resp, err := s.do(s.ping, req, http.StatusNoContent)
	if err != nil {
		return 0, "", err
	}
	rtt = time.Since(start)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return rtt, resp.Header.Get(progressHeader), nil
}

func (s *session) unloadedRTT() (time.Duration, error) {
	var least time.Duration
	for i := range 1 + unloadedPings {
		rtt, _, err := s.pingOnce(s.ctx, "")
		if err != nil {
			return 0, err
		}
		if i == 1 || i > 1 && rtt < least {
			least = rtt
		}
	}
	return least, nil
}

// loadedPings pings until the returned function runs, which reports the median,
// or 0 when no ping finished. For an upload named by id it also gives report
// each newer live number; none after the returned function has returned.
func (s *session) loadedPings(id string, report func(Progress)) (median func() time.Duration) {
	ctx, cancel := context.WithCancel(s.ctx)
	var rtts []time.Duration
	var wg sync.WaitGroup
	wg.Go(func() {
		var reported time.Duration // the newest live number's Duration
		for wait := loadedPingDelay; ; wait = loadedPingEvery {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			one, done := context.WithTimeout(ctx, loadedPingTimeout)
			if rtt, header, err := s.pingOnce(one, id); err == nil {
				rtts = append(rtts, rtt)
				if live, ok := parseProgress(header); ok && id != "" && report != nil && live.Duration > reported {
					reported = live.Duration
					report(live)
				}
			}
			done()
		}
	})
	return func() time.Duration {
		cancel()
		wg.Wait()
		if len(rtts) == 0 {
			return 0
		}
		slices.Sort(rtts)
		return rtts[len(rtts)/2]
	}
}

// How a download ended.
type ending int

const (
	endDecided ending = iota + 1
	endBytes
	endTime
	endIdle
)

// traceRTT returns req with a trace of the time between the request leaving and
// its reply starting. measured, called once the reply is in, gives that time to
// found. It gives nothing when the transport traced neither end.
func traceRTT(req *http.Request, found func(time.Duration)) (traced *http.Request, measured func()) {
	base := time.Now()
	// The two hooks run on the transport's own goroutines.
	var wrote, first atomic.Int64
	wrote.Store(-1)
	first.Store(-1)
	trace := &httptrace.ClientTrace{
		WroteRequest:         func(httptrace.WroteRequestInfo) { wrote.CompareAndSwap(-1, int64(time.Since(base))) },
		GotFirstResponseByte: func() { first.CompareAndSwap(-1, int64(time.Since(base))) },
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), func() {
		if w, f := wrote.Load(), first.Load(); w >= 0 && f >= 0 {
			found(time.Duration(max(f-w, 0)))
		}
	}
}

// receive downloads until decided reports true, the byte cap, horizon from the
// first byte or, when idle is above zero, idle without a byte. An onRTT that is
// not nil gets the round trip of the reply before decided first runs.
func (s *session) receive(q url.Values, horizon, idle time.Duration, decided func(*meter) bool, onRTT func(time.Duration)) (*meter, ending, error) {
	m := new(meter)
	ctx, cancel := context.WithCancelCause(s.ctx)
	defer cancel(nil)
	// Until the first byte, the wait for it is bounded too.
	limit := time.AfterFunc(horizon+grace, func() { cancel(errTimeUp) })
	defer limit.Stop()
	req, err := s.request(ctx, http.MethodGet, pathDown, q, nil)
	if err != nil {
		return m, 0, err
	}
	var measured func()
	if onRTT != nil {
		req, measured = traceRTT(req, onRTT)
	}
	sent := time.Now()
	resp, err := s.do(s.bulk, req, http.StatusOK)
	if err != nil {
		if errors.Is(context.Cause(ctx), errTimeUp) {
			return m, endTime, nil
		}
		return m, 0, err
	}
	defer func() {
		cancel(nil)
		_ = resp.Body.Close()
	}()
	if measured != nil {
		measured()
	}
	var quiet *time.Timer
	defer func() {
		if quiet != nil {
			quiet.Stop()
		}
	}()
	buf := make([]byte, stallRead)
	for {
		n, err := resp.Body.Read(buf)
		now := time.Now()
		// A test that has ended, or one that heard nothing for stallAfter,
		// credits nothing more: the bytes may have waited out a suspension.
		if s.ctx.Err() != nil {
			return m, 0, context.Cause(s.ctx)
		}
		if m.total > 0 && now.Sub(m.last) >= stallAfter {
			return m, endIdle, nil
		}
		if n > 0 {
			switch {
			case m.total == 0:
				limit.Reset(horizon)
				if idle > 0 {
					quiet = time.AfterFunc(idle, func() { cancel(errIdle) })
				}
			case quiet != nil:
				quiet.Reset(idle)
			}
			m.add(now, n)
			if m.total >= s.t.maxBytes {
				return m, endBytes, nil
			}
			if decided != nil && decided(m) {
				return m, endDecided, nil
			}
		}
		switch cause := context.Cause(ctx); {
		case errors.Is(cause, errIdle):
			return m, endIdle, nil
		case errors.Is(cause, errTimeUp), m.total > 0 && now.Sub(m.first) >= horizon:
			return m, endTime, nil
		case err == nil:
		case cause != nil:
			return m, 0, cause
		// The server ends a download at its own limit, horizon after it got
		// the request. An end before that cut the test short.
		case errors.Is(err, io.EOF) && now.Sub(sent) >= horizon:
			return m, endTime, nil
		case errors.Is(err, io.EOF):
			return m, 0, fmt.Errorf("speedtest: %w", io.ErrUnexpectedEOF)
		default:
			return m, 0, fmt.Errorf("speedtest: %w", err)
		}
	}
}

// send uploads for at most horizon, or until the server answers. rtt is the
// route's unloaded round trip.
func (s *session) send(q url.Values, full bool, pace float64, horizon, rtt time.Duration) (reply, error) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	// The server ends the test horizon after the first byte it receives, so the
	// body outlasts that by grace.
	src := newSource(ctx, s.t.maxBytes, horizon+grace, pace)
	defer func() { _ = src.Close() }()
	req, err := s.request(ctx, http.MethodPut, pathUp, q, src)
	if err != nil {
		return reply{}, err
	}
	req.ContentLength = -1
	resp, err := s.do(s.bulk, req, http.StatusOK)
	_ = src.Close() // the server has answered
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return reply{}, fmt.Errorf("speedtest: reading the reply: %w", err)
	}
	r, err := parseReply(b, full, s.t.maxBytes)
	if err != nil {
		return reply{}, err
	}
	// A proxy that holds an upload back and then releases it shows the server a
	// far shorter transfer than the one sent. This times the handing out of the
	// payload, not the request. A reply that is late while the writes still drain
	// lengthens that time, so, less the round trip and uploadSlack, it has to
	// reach 1.5 s before a check blames a proxy, and 1 s before a full test does.
	// A check whose reply counts no byte says nothing of a proxy.
	sent := src.writeSpan() - rtt - uploadSlack
	least := 1500 * time.Millisecond
	if full {
		least = time.Second
	}
	if sent >= least && (full || r.Bytes > 0) && r.Duration < sent/2 {
		if full {
			return reply{}, ErrProxyBuffered
		}
		return reply{Verdict: VerdictUnknown, Reason: ReasonProxyBuffered, Bytes: r.Bytes, Duration: r.Duration}, nil
	}
	return r, nil
}

// uploadID names an upload in q, for its loaded pings to ask after, when the
// caller wants live numbers.
func uploadID(q url.Values, report func(Progress)) string {
	if report == nil {
		return ""
	}
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24
	id := hex.EncodeToString(b[:])
	q.Set("id", id)
	return id
}

func rttQuery(rtt time.Duration) string {
	return strconv.FormatFloat(float64(rtt)/float64(time.Millisecond), 'f', 3, 64)
}

func (s *session) check(dir Direction, need int64, legacy bool) (CheckResult, error) {
	// A Watcher's download check sends no ping, so that a slow direct route is
	// answered sooner. It takes its round trip from the download's own reply.
	withPings := !legacy || dir != Download
	if err := s.connect(withPings); err != nil {
		return CheckResult{}, err
	}
	q := url.Values{"mode": {modeCheck}, "need": {strconv.FormatInt(need, 10)}}
	if !withPings {
		out, err := s.checkDown(q, nil, need)
		return out.named(need).check(), err
	}
	rtt, err := s.unloadedRTT()
	if err != nil {
		return CheckResult{}, err
	}
	var j judge = legacyRule{newEvaluator(need, rtt)}
	var report func(Progress)
	if !legacy {
		report = progressOf(s.ctx)
		rule := newEventRule(need, rtt)
		if dir == Download {
			rule.report = report
		}
		j = rule
	}
	var id string
	if dir == Upload {
		q.Set("rtt_ms", rttQuery(rtt))
		if !legacy {
			q.Set("settle", "1")
		}
		id = uploadID(q, report)
	}
	loaded := s.loadedPings(id, report)
	var out reply
	if dir == Download {
		out, err = s.checkDown(q, j, 0)
	} else {
		out, err = s.send(q, false, float64(need)*paceFactor, checkHorizon, rtt)
	}
	res := out.named(need).check()
	res.LoadedRTT, res.UnloadedRTT = loaded(), rtt
	return res, err
}

// checkDown downloads until j decides. A nil j is a Watcher's check of
// watchNeed bit/s: it is judged as legacyRule judges, by the round trip of the
// download's reply.
func (s *session) checkDown(q url.Values, j judge, watchNeed int64) (reply, error) {
	var onRTT func(time.Duration)
	if j == nil {
		// Set before the request leaves: a check can end with no reply to measure.
		j = legacyRule{newEvaluator(watchNeed, defaultWatchRTT)}
		onRTT = func(rtt time.Duration) { j = legacyRule{newEvaluator(watchNeed, rtt)} }
	}
	var out reply
	m, why, err := s.receive(q, checkHorizon, 0, func(m *meter) (ok bool) {
		out, ok = j.step(m)
		return ok
	}, onRTT)
	if err != nil {
		return reply{}, err
	}
	switch why {
	case endBytes:
		out = j.capped(m, ReasonBytesCap)
	case endTime:
		out = j.capped(m, ReasonTimeout)
	case endIdle:
		out = silent(m, time.Now())
	}
	return out, nil
}

func (s *session) full(dir Direction) (FullResult, error) {
	if err := s.connect(true); err != nil {
		return FullResult{}, err
	}
	rtt, err := s.unloadedRTT()
	if err != nil {
		return FullResult{}, err
	}
	q := url.Values{"mode": {modeFull}}
	report := progressOf(s.ctx)
	var id string
	if dir == Upload {
		q.Set("rtt_ms", rttQuery(rtt))
		id = uploadID(q, report)
	}
	loaded := s.loadedPings(id, report)
	var res FullResult
	if dir == Download {
		rule := newEventRule(0, rtt)
		rule.report = report
		res, err = s.fullDown(q, rule)
	} else {
		var r reply
		r, err = s.send(q, true, 0, fullHorizon, rtt)
		if err == nil && r.Stop == stopEOF {
			err = fmt.Errorf("speedtest: %w", io.ErrUnexpectedEOF)
		}
		res = r.fullResult()
	}
	res.LoadedRTT, res.UnloadedRTT = loaded(), rtt
	return res, err
}

func (s *session) fullDown(q url.Values, rule *eventRule) (FullResult, error) {
	m, why, err := s.receive(q, fullHorizon, stallAfter, func(m *meter) bool {
		_, ok := rule.step(m)
		return ok // never true for a full test
	}, nil)
	if err != nil {
		return FullResult{}, err
	}
	stop, at := StopTime, time.Now()
	switch why {
	case endIdle:
		return FullResult{}, ErrStalled
	case endBytes:
		stop, at = StopBytes, m.last
	}
	out, err := rule.keep(m, at, stop)
	return out.fullResult(), err
}
