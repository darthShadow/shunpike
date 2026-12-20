package peersvc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	// serviceHost names the peer in the URLs of a Dial client. Its Transport
	// resolves it to the peer.
	serviceHost = "peer.invalid"
	// callTimeout bounds each request that is not a test, whatever the
	// caller's context allows.
	callTimeout = 30 * time.Second
	// maxReply bounds the JSON a client reads from a responder. An upload
	// reply grows by one window of about 45 bytes per 250 ms, so a test longer
	// than about 95 minutes has a reply this client refuses.
	maxReply = 1 << 20
	// maxRefusal bounds the body a client reads from a refusal.
	maxRefusal = 4 << 10
	// readChunk is the size of one body read.
	readChunk = 32 << 10
	// leaseRemoved is the reason a host gives when it closes a connection
	// because the peer's lease ended.
	leaseRemoved = "lease removed"
)

// The routes of the services, relative to the mount base.
const (
	routeIndex = "/"
	routePing  = "/ping"
	routeStats = "/stats"
	routeDown  = "/down"
	routeUp    = "/up"
)

// Client calls one responder. A Client is safe for concurrent use.
type Client struct {
	rt     http.RoundTripper
	base   *url.URL
	target Target
	peer   protocol.NodeKey
	// watch and link read the peer's link on an engine target. Both are nil for
	// TargetRegular.
	watch func(context.Context) <-chan engine.LinkEvent
	link  func(protocol.NodeKey) engine.Link
	// closer is the Transport that Dial built and Close closes.
	closer io.Closer
	// now is the monotonic clock of every measurement.
	now func() time.Time
	// block is the random payload an upload repeats, made on first use.
	block func() []byte
}

// Dial returns a Client for the peer's own services protocol over e. Its
// tests run on a separate QUIC connection. A zero Policy means
// engine.DefaultDialPolicy with KeepAlive 0.
func Dial(e *engine.Engine, peer protocol.NodeKey, pin string, p engine.Policy) (*Client, error) {
	switch {
	case e == nil:
		return nil, errors.New("peersvc: Dial needs an engine")
	case peer.IsZero():
		return nil, errors.New("peersvc: Dial needs a peer")
	case !validPin(pin):
		return nil, errors.New("peersvc: Dial needs the peer's SPKI pin, a base64 SHA-256")
	}
	if p == (engine.Policy{}) {
		p = engine.DefaultDialPolicy()
		p.KeepAlive = 0
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("peersvc: dial policy: %w", err)
	}
	tr := &peerhttp3.Transport{Engine: e, Policy: p, Protocol: Protocol(), Resolve: func(host string) (protocol.NodeKey, string, bool) {
		return peer, pin, host == serviceHost
	}}
	c := newClient(tr, &url.URL{Scheme: "https", Host: serviceHost}, e, peer, TargetOwn)
	c.closer = tr
	return c, nil
}

// Over returns a Client that sends through rt to base: the app's
// peerhttp3.Transport for its live connection, or any HTTPS client for the
// regular path. With a non-nil e, results carry the peer's path epochs and
// the target is TargetShared; with a nil e the target is TargetRegular. Close
// leaves rt to its owner.
func Over(rt http.RoundTripper, base *url.URL, e *engine.Engine, peer protocol.NodeKey) (*Client, error) {
	switch {
	case rt == nil:
		return nil, errors.New("peersvc: Over needs a round tripper")
	case base == nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "":
		return nil, errors.New("peersvc: Over needs an http or https base URL with a host")
	case base.User != nil || base.Opaque != "" || base.RawQuery != "" || base.ForceQuery || base.Fragment != "":
		return nil, errors.New("peersvc: Over needs a base URL with a path only")
	}
	target := TargetRegular
	if e != nil {
		if peer.IsZero() {
			return nil, errors.New("peersvc: Over needs the peer when it has an engine")
		}
		target = TargetShared
	}
	b := *base
	return newClient(rt, &b, e, peer, target), nil
}

func newClient(rt http.RoundTripper, base *url.URL, e *engine.Engine, peer protocol.NodeKey, target Target) *Client {
	c := &Client{rt: rt, base: base, target: target, peer: peer, now: time.Now}
	c.block = sync.OnceValue(func() []byte {
		b := make([]byte, payloadBlock)
		_, _ = rand.Read(b) // never fails since Go 1.24
		return b
	})
	if e != nil {
		c.watch, c.link = e.WatchLinks, e.Link
	}
	return c
}

// validPin reports whether pin is a base64 SHA-256, the form of a trusted SPKI
// pin.
func validPin(pin string) bool {
	d, err := base64.StdEncoding.DecodeString(pin)
	return err == nil && len(d) == sha256.Size
}

// Close ends the connections of a client made by Dial. A client made by Over
// leaves its round tripper to its owner.
func (c *Client) Close() error {
	if c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

// newRequest is the one builder of every request the client sends. It sets
// Accept-Encoding: identity so no transport adds gzip and no middleware
// compresses a test's bytes, and Shunpike-Test: 1 on the active routes.
func (c *Client) newRequest(ctx context.Context, method, route string, q url.Values, body io.Reader) (*http.Request, error) {
	u := *c.base
	u.Path = strings.TrimSuffix(c.base.Path, "/") + route
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("peersvc: %w", err)
	}
	req.Header.Set("Accept-Encoding", "identity")
	if route == routeDown || route == routeUp {
		req.Header.Set(headerTest, "1")
	}
	return req, nil
}

// roundTrip sends req. A peer that does not serve the protocol is
// ErrUnsupported.
func (c *Client) roundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		if errors.Is(err, engine.ErrProtocolRefused) {
			err = fmt.Errorf("%w: %w", ErrUnsupported, err)
		}
		return nil, err
	}
	return resp, nil
}

// refusalError maps a reply that is not the route's success to an error. A
// plain 404 is never ErrUnsupported: it does not say the responder lacks the
// services (RFC 9110 section 15.5.5).
func refusalError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusal))
	body := parseRefusal(b)
	switch resp.StatusCode {
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotImplemented:
		return ErrUnsupported
	case http.StatusTooManyRequests:
		switch body.Error {
		case codeBudget:
			if body.RetryAfterMS != nil {
				return fmt.Errorf("%w: retry in %v", ErrBudget, time.Duration(*body.RetryAfterMS)*time.Millisecond)
			}
			return ErrBudget
		case codeBusy:
			return ErrBusy
		}
	}
	if body.Error != "" {
		return fmt.Errorf("peersvc: responder replied %s: %s", resp.Status, body.Error)
	}
	return fmt.Errorf("peersvc: responder replied %s", resp.Status)
}

// parseRefusal reads a refusal document. A body that is not one reads as empty,
// and a negative wait is dropped.
func parseRefusal(b []byte) errorBody {
	var e errorBody
	if len(b) > maxRefusal || json.Unmarshal(b, &e) != nil {
		return errorBody{}
	}
	if e.RetryAfterMS != nil && *e.RetryAfterMS < 0 {
		e.RetryAfterMS = nil
	}
	return e
}

// readReply reads a whole reply, at most one byte past maxReply, which the
// decoders refuse.
func readReply(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxReply+1))
	if err != nil {
		return nil, fmt.Errorf("peersvc: reading the reply: %w", err)
	}
	return b, nil
}

// decodeReply decodes one JSON value in b into v, refusing malformed JSON,
// trailing data and a reply above maxReply.
func decodeReply(b []byte, v any) error {
	if len(b) > maxReply {
		return fmt.Errorf("peersvc: reply is larger than %d bytes", maxReply)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("peersvc: malformed reply: %w", err)
	}
	return nil
}

var errNegative = errors.New("peersvc: reply carries a negative count or duration")

// parseIndex decodes GET /. A document of another version is not one this
// client reads.
func parseIndex(b []byte) (Index, error) {
	var x Index
	if err := decodeReply(b, &x); err != nil {
		return Index{}, err
	}
	switch {
	case x.Version != wireVersion:
		return Index{}, fmt.Errorf("%w: index version %d", ErrUnsupported, x.Version)
	case x.MaxBytes < 0 || x.MaxTime < 0 || x.RemainingBytes < 0:
		return Index{}, errNegative
	}
	return x, nil
}

// requireFields refuses a reply that is not a JSON object holding every field
// in names. Decoding alone reads null, and a missing field, as zero, which
// would make a reply that is no report a confirmed empty one.
func requireFields(b []byte, names ...string) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("peersvc: malformed reply: %w", err)
	}
	if doc == nil {
		return errors.New("peersvc: reply is null, not an object")
	}
	for _, name := range names {
		if _, ok := doc[name]; !ok {
			return fmt.Errorf("peersvc: reply lacks the field %q", name)
		}
	}
	return nil
}

// parseStats decodes GET /stats.
func parseStats(b []byte) (RemoteStats, error) {
	var s RemoteStats
	if err := decodeReply(b, &s); err != nil {
		return RemoteStats{}, err
	}
	if err := requireFields(b); err != nil {
		return RemoteStats{}, err
	}
	if s.Conn != nil && !validConn(*s.Conn) {
		return RemoteStats{}, errNegative
	}
	if l := s.Link; l != nil {
		if l.Path.TimeToDirect < 0 || l.Path.MinRTT < 0 || slices.ContainsFunc(l.Conns, func(c engine.ConnStats) bool { return !validConn(c) }) {
			return RemoteStats{}, errNegative
		}
	}
	return s, nil
}

// validConn reports whether none of c's durations is negative. Its counts are
// unsigned, so decoding already refuses a negative one.
func validConn(c engine.ConnStats) bool {
	return c.Handshake >= 0 && c.MinRTT >= 0 && c.LatestRTT >= 0 && c.SmoothedRTT >= 0 && c.RTTVariation >= 0
}

// parseUpload decodes the reply to PUT /up. limit is the bytes the client
// asked to send, which no honest receiver counts more of.
func parseUpload(b []byte, limit int64) (uploadBody, error) {
	var u uploadBody
	if err := decodeReply(b, &u); err != nil {
		return uploadBody{}, err
	}
	if err := requireFields(b, "bytes", "elapsed_ns", "first_byte_ns", "windows", "eof"); err != nil {
		return uploadBody{}, err
	}
	if u.Bytes < 0 || u.ElapsedNS < 0 || u.FirstByteNS < 0 || slices.ContainsFunc(u.Windows, func(w uploadWindow) bool { return w.EndNS < 0 || w.Bytes < 0 }) {
		return uploadBody{}, errNegative
	}
	if u.Bytes > limit {
		return uploadBody{}, fmt.Errorf("peersvc: receiver counted %d bytes of the %d sent", u.Bytes, limit)
	}
	return u, nil
}

// get sends GET route and returns the body of its 200 reply and its headers.
func (c *Client) get(ctx context.Context, route string) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodGet, route, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.roundTrip(req)
	if err != nil {
		return nil, nil, fmt.Errorf("GET %s: %w", route, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("GET %s: %w", route, refusalError(resp))
	}
	b, err := readReply(resp.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("GET %s: %w", route, err)
	}
	return b, resp.Header, nil
}

// Index returns what the responder serves to this principal.
func (c *Client) Index(ctx context.Context) (Index, error) {
	b, _, err := c.get(ctx, routeIndex)
	if err != nil {
		return Index{}, err
	}
	x, err := parseIndex(b)
	if err != nil {
		return Index{}, fmt.Errorf("GET %s: %w", routeIndex, err)
	}
	return x, nil
}

// RemoteStats returns the responder's view of the connection that carried the
// request and of this peer's link.
func (c *Client) RemoteStats(ctx context.Context) (RemoteStats, error) {
	b, _, err := c.get(ctx, routeStats)
	if err != nil {
		return RemoteStats{}, err
	}
	s, err := parseStats(b)
	if err != nil {
		return RemoteStats{}, fmt.Errorf("GET %s: %w", routeStats, err)
	}
	return s, nil
}

// Ping sends n sequential ping requests and reports their round trips, each
// from the request's start to its reply's headers.
func (c *Client) Ping(ctx context.Context, n int) (PingResult, error) {
	if n <= 0 {
		return PingResult{}, fmt.Errorf("peersvc: ping count %d must be positive", n)
	}
	var res PingResult
	var conn string
	for i := range n {
		rtt, id, err := c.pingOnce(ctx)
		if err != nil {
			return PingResult{}, err
		}
		if i == 0 {
			conn = id
		} else if id != conn {
			res.ConnChanged = true
		}
		res.Samples = append(res.Samples, rtt)
	}
	sorted := slices.Sorted(slices.Values(res.Samples))
	res.Min, res.Max = sorted[0], sorted[len(sorted)-1]
	if mid := len(sorted) / 2; len(sorted)%2 == 1 {
		res.Median = sorted[mid]
	} else {
		res.Median = (sorted[mid-1] + sorted[mid]) / 2
	}
	return res, nil
}

// pingOnce sends one ping and returns its round trip and the responder's
// connection ID.
func (c *Client) pingOnce(ctx context.Context) (time.Duration, string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodGet, routePing, nil, nil)
	if err != nil {
		return 0, "", err
	}
	begin := c.now()
	resp, err := c.roundTrip(req)
	rtt := c.now().Sub(begin)
	if err != nil {
		return 0, "", fmt.Errorf("GET %s: %w", routePing, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return 0, "", fmt.Errorf("GET %s: %w", routePing, refusalError(resp))
	}
	return rtt, resp.Header.Get(headerConn), nil
}

// transfer is what the data phase of one test observed, before it is
// checked against the peer's path.
type transfer struct {
	// stop is the normal end, StopBytes or StopTime, of a transfer without err.
	// test sets it for one with err.
	stop Stop
	err  error
	// lease: err is a lease the responder ended, confirmed by its close.
	lease              bool
	bytes              int64
	confirmed          bool
	elapsed, firstByte time.Duration
	windows            []Window
	// relayed is an upload's receiver count of relayed packets.
	relayed uint64
	// conn is the responder's ID of the connection that carried a download.
	conn   string
	sender *engine.ConnStats
}

// Download receives from the responder for at most r.Time or r.Bytes, and
// returns what the client counted. The client ends its own receive r.Time after
// the response headers, so a slow start at the responder does not stretch the
// test and a responder that stalls after the headers is an error only when
// nothing arrived.
func (c *Client) Download(ctx context.Context, r TestRequest) (TestResult, error) {
	return c.test(ctx, Down, r, c.download)
}

// Upload sends to the responder for at most r.Time or r.Bytes, and returns what
// the responder counted. After the body ends it waits for the reply for the
// responder's grace plus twice the peer's smoothed RTT (a flat allowance where
// the client has no RTT), so a deep queue between the two does not cost the
// count. A responder that cannot reply, as when its lease ended, leaves the
// result unconfirmed.
func (c *Client) Upload(ctx context.Context, r TestRequest) (TestResult, error) {
	return c.test(ctx, Up, r, c.upload)
}

// test runs one test: it refuses a request without bounds, watches the peer's
// link for the length of the transfer, and builds the result from the link
// at its start and its end. The watch starts before the first link read, so
// a path switch between the two cannot be missed, and it cancels the transfer
// at once, so a result that would be discarded stops spending budget. The
// watch ends with the transfer: the end reading settles whether the path
// changed, and the responder's statistics call that follows a download cannot
// change it, or outlast the responder's grace after the download's end.
func (c *Client) test(ctx context.Context, dir Direction, r TestRequest, run func(context.Context, TestRequest) transfer) (TestResult, error) {
	if r.Bytes <= 0 || r.Time <= 0 {
		return c.build(dir, transfer{stop: StopError, err: fmt.Errorf("peersvc: a test needs positive bytes and time, got %d bytes and %v", r.Bytes, r.Time)}, engine.Link{}, engine.Link{}, false)
	}
	var start, end engine.Link
	var changed atomic.Bool
	testCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.watch != nil {
		events := c.watch(testCtx)
		start = c.link(c.peer)
		go func() {
			for ev := range events {
				if ev.Peer == c.peer && ev.Epoch != start.Epoch {
					changed.Store(true)
					cancel()
					return
				}
			}
		}()
	}
	t := run(testCtx, r)
	if c.link != nil {
		end = c.link(c.peer)
	}
	moved := changed.Load() || start.Epoch != end.Epoch
	cancel()
	if t.err != nil && !t.lease {
		t.stop = StopError
		if ctx.Err() != nil {
			t.stop = StopCanceled
		}
	}
	if dir == Down && t.err == nil && t.conn != "" && !moved {
		t.sender = c.senderStats(ctx, t.conn)
	}
	return c.build(dir, t, start, end, moved)
}

// build makes every TestResult this package returns. start and end are the
// peer's link before and after the transfer, zero for TargetRegular, and
// watched says the link watch saw the epoch change. A confirmed lease loss
// outranks a path change, and a path change outranks every other early stop.
func (c *Client) build(dir Direction, t transfer, start, end engine.Link, watched bool) (TestResult, error) {
	res := TestResult{
		Direction: dir, Target: c.target, Stop: t.stop,
		Bytes: t.bytes, Confirmed: t.confirmed,
		Elapsed: t.elapsed, FirstByte: t.firstByte, Windows: t.windows,
		StartEpoch: start.Epoch, EndEpoch: end.Epoch, StartPath: start.Path, EndPath: end.Path,
		Sender: t.sender,
	}
	if dir == Up {
		// The responder is the receiver, and its count stands.
		res.RelayedReceived = t.relayed
	} else if end.RelayedReceived >= start.RelayedReceived {
		res.RelayedReceived = end.RelayedReceived - start.RelayedReceived
	}
	switch {
	case t.lease:
		res.Stop = StopLeaseEnded
		return res, t.err
	case watched || start.Epoch != end.Epoch:
		res.Stop, res.Sender = StopPathChanged, nil
		return res, ErrPathChanged
	}
	return res, t.err
}

// testQuery is the query of a test request. The responder counts whole
// milliseconds, so a time between two rounds up.
func testQuery(r TestRequest) url.Values {
	ms := int64(r.Time / time.Millisecond)
	if r.Time%time.Millisecond != 0 {
		ms++
	}
	return url.Values{"bytes": {strconv.FormatInt(r.Bytes, 10)}, "ms": {strconv.FormatInt(ms, 10)}}
}

// leaseEnded reports whether err is a lease the responder confirmed ended: the
// host's close of the connection with its lease-removed reason, or a refusal
// for the lack of a lease. A clean close or any other error is not.
func leaseEnded(err error) bool {
	if errors.Is(err, engine.ErrNoLease) {
		return true
	}
	ce, ok := errors.AsType[*engine.CloseError](err)
	return ok && ce.Remote && ce.Reason == leaseRemoved
}

// errTimeUp is the cause of the end a download gives itself, r.Time after the
// response headers.
var errTimeUp = errors.New("peersvc: the download's time is up")

// endedBy returns err with the cause of ctx's end joined to it when a transport
// reported only context.Canceled, as net/http does, so a setup that ran out of
// time matches context.DeadlineExceeded whatever the transport.
func endedBy(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil && errors.Is(err, context.Canceled) && !errors.Is(err, cause) {
		return fmt.Errorf("%w: %w", err, cause)
	}
	return err
}

// download is the data phase of Download. Before the response headers, the call
// ends at r.Time plus the responder's grace from the request's start, which
// covers the handshake, the round trip and the responder's queue, so a
// responder that never answers cannot hold the client. Once the headers arrive
// the client counts for r.Time and then ends the download itself, as a client
// does that owns its measurement window: a late tail from the responder's queue
// or a loss recovery is not waited for, and a responder that stalls or trickles
// cannot hold the client past r.Time. A download that ends so, with bytes
// counted, is a normal end, StopTime. One that counted none is an error.
func (c *Client) download(ctx context.Context, r TestRequest) (t transfer) {
	t.confirmed = true // the client is the receiver and counts the bytes
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(context.Canceled)
	setup := time.AfterFunc(r.Time+deadlineGrace, func() { cancel(context.DeadlineExceeded) })
	defer setup.Stop()
	req, err := c.newRequest(ctx, http.MethodGet, routeDown, testQuery(r), nil)
	if err != nil {
		t.err = err
		return t
	}
	begin := c.now()
	resp, err := c.roundTrip(req)
	if err != nil {
		t.err, t.lease = fmt.Errorf("GET %s: %w", routeDown, endedBy(ctx, err)), leaseEnded(err)
		return t
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.err = fmt.Errorf("GET %s: %w", routeDown, refusalError(resp))
		return t
	}
	setup.Stop()
	timeUp := time.AfterFunc(r.Time, func() { cancel(errTimeUp) })
	defer timeUp.Stop()
	t.conn = resp.Header.Get(headerConn)
	m := meter{start: begin}
	buf := make([]byte, readChunk)
	for {
		// Read one byte past the request, to see a responder that sends more.
		want := int64(len(buf))
		if room := r.Bytes - m.bytes; room < want {
			want = room + 1
		}
		k, err := resp.Body.Read(buf[:want])
		if k > 0 {
			m.add(c.now(), k)
			if m.bytes > r.Bytes {
				t.err = fmt.Errorf("GET %s: responder sent more than the %d bytes asked for", routeDown, r.Bytes)
				break
			}
		}
		if err != nil {
			switch {
			case errors.Is(err, io.EOF):
			case errors.Is(context.Cause(ctx), errTimeUp):
				// The client's own end. A responder that counted nothing in all that
				// time is a failure, not a measurement of zero.
				if m.bytes == 0 {
					t.err = fmt.Errorf("GET %s: no data within %v of the response headers: %w", routeDown, r.Time, context.DeadlineExceeded)
				}
			default:
				t.err, t.lease = fmt.Errorf("GET %s: reading the reply: %w", routeDown, endedBy(ctx, err)), leaseEnded(err)
			}
			break
		}
	}
	t.bytes = m.bytes
	t.elapsed, t.firstByte, t.windows = m.report()
	t.stop = StopTime
	if t.bytes >= r.Bytes {
		t.stop = StopBytes
	}
	return t
}

// replyWait is how long after the body ends an upload waits for the responder's
// reply: the responder's grace plus twice the peer's smoothed RTT, or a flat
// allowance where the client has no RTT (a regular HTTPS target, or no
// connection to the peer yet). It never exceeds replyWaitMax.
func (c *Client) replyWait() time.Duration {
	allowance := replyAllowance
	if rtt := c.smoothedRTT(); rtt > 0 {
		allowance = 2 * rtt
	}
	return min(deadlineGrace+allowance, replyWaitMax)
}

// smoothedRTT is the largest smoothed RTT of the engine's dialed connections to
// the peer, which includes the one that carries the test, or 0 when the client
// has no engine link or no such connection.
func (c *Client) smoothedRTT() time.Duration {
	if c.link == nil {
		return 0
	}
	var rtt time.Duration
	for _, cs := range c.link(c.peer).Conns {
		if cs.Dialed {
			rtt = max(rtt, cs.SmoothedRTT)
		}
	}
	return rtt
}

// senderStats returns the responder's statistics of the connection that
// carried a download, or nil unless the stats reply names the same connection.
// The call ends the responder's grace after it starts, which is after the
// download's end. A failed stats call leaves the test's result as it is.
func (c *Client) senderStats(ctx context.Context, conn string) *engine.ConnStats {
	ctx, cancel := context.WithTimeout(ctx, deadlineGrace)
	defer cancel()
	b, h, err := c.get(ctx, routeStats)
	if err != nil || h.Get(headerConn) != conn {
		return nil
	}
	s, err := parseStats(b)
	if err != nil {
		return nil
	}
	return s.Conn
}

// payload is an upload's body: the client's random block, repeated until the
// byte bound or until span has passed since the first Read.
type payload struct {
	block []byte
	left  int64
	span  time.Duration
	now   func() time.Time
	// started runs once, at the first Read.
	started func()
	end     time.Time // zero before the first Read
	written atomic.Int64
}

func (p *payload) Read(b []byte) (int, error) {
	if p.end.IsZero() {
		p.end = p.now().Add(p.span)
		p.started()
	}
	if p.left <= 0 || !p.now().Before(p.end) {
		return 0, io.EOF
	}
	n := copy(b[:min(int64(len(b)), p.left)], p.block)
	p.left -= int64(n)
	p.written.Add(int64(n))
	return n, nil
}

// upload is the data phase of Upload. It sends a body without a length, so the
// responder reads to EOF and replies with its totals. The test's time starts
// when the transport first reads the body, which is after the connection is up
// and the request is out, so a cold handshake does not shorten it. Until then
// callTimeout bounds the setup. The body ends r.Time after that first read,
// and the client then waits for the reply for replyWait. The responder replies
// when its read ends, at EOF or one grace after its own start, so the reply
// reaches the client late by the request's forward delay plus the trip back,
// and behind a deep queue that exceeds the responder's own grace. The call
// ends with context.DeadlineExceeded when the wait runs out, so a responder
// that stalls cannot hold the client past it.
func (c *Client) upload(ctx context.Context, r TestRequest) (t transfer) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(context.Canceled)
	var (
		mu     sync.Mutex
		timer  *time.Timer
		closed bool
	)
	// arm replaces the bound's timer with one that runs f after d, unless the
	// call has returned.
	arm := func(d time.Duration, f func()) {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return
		}
		if timer != nil {
			timer.Stop()
		}
		timer = time.AfterFunc(d, f)
	}
	expire := func() { cancel(context.DeadlineExceeded) }
	arm(callTimeout, expire)
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		closed = true
		if timer != nil {
			timer.Stop()
		}
	}()
	body := &payload{block: c.block(), left: r.Bytes, span: r.Time, now: c.now, started: func() {
		// The wait reads the RTT when the body ends, not when it starts.
		arm(r.Time, func() {
			arm(c.replyWait(), expire)
		})
	}}
	// Whatever the reply, the client wrote what the body handed on.
	defer func() {
		if !t.confirmed {
			t.bytes = body.written.Load()
		}
	}()
	req, err := c.newRequest(ctx, http.MethodPut, routeUp, testQuery(r), body)
	if err != nil {
		t.err = err
		return t
	}
	req.ContentLength = -1
	resp, err := c.roundTrip(req)
	if err != nil {
		t.err, t.lease = fmt.Errorf("PUT %s: %w", routeUp, endedBy(ctx, err)), leaseEnded(err)
		return t
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.err = fmt.Errorf("PUT %s: %w", routeUp, refusalError(resp))
		return t
	}
	b, err := readReply(resp.Body)
	if err != nil {
		t.err, t.lease = fmt.Errorf("PUT %s: %w", routeUp, endedBy(ctx, err)), leaseEnded(err)
		return t
	}
	rep, err := parseUpload(b, r.Bytes)
	if err != nil {
		t.err = fmt.Errorf("PUT %s: %w", routeUp, err)
		return t
	}
	t.confirmed = true
	t.bytes, t.elapsed, t.firstByte = rep.Bytes, time.Duration(rep.ElapsedNS), time.Duration(rep.FirstByteNS)
	t.windows = make([]Window, len(rep.Windows))
	for i, w := range rep.Windows {
		t.windows[i] = Window{End: time.Duration(w.EndNS), Bytes: w.Bytes}
	}
	if rep.RelayedReceived != nil {
		t.relayed = *rep.RelayedReceived
	}
	t.stop = StopTime
	if t.bytes >= r.Bytes {
		t.stop = StopBytes
	}
	return t
}
