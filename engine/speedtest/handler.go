package speedtest

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// The server's limits.
const (
	checkSlots = 4 // checks running at once, over all principals
	fullSlots  = 1 // full tests running at once, over all principals
	// A principal's pings come from a bucket of pingBurst that refills at
	// pingRate a second.
	pingBurst = 16
	pingRate  = 8

	pingDeadline = 2 * time.Second
	// After the reply to an upload over HTTP/1.1, the server reads what the
	// client still sends, so that closing the connection does not reset it and
	// lose the reply.
	drainTime  = 500 * time.Millisecond
	drainBytes = 4 << 20

	// The Retry-After of a refusal, in seconds.
	retryPing  = "1"
	retryCheck = "5"
	retryFull  = "8"
)

// server is the handler NewHandler returns.
type server struct {
	authorize func(*http.Request) (string, bool)
	maxBytes  int64 // maxTestBytes

	mu     sync.Mutex
	active map[string]*activeSlot // principals with a test running
	checks int
	fulls  int
	pings  map[string]*bucket
	swept  time.Time // when idle buckets were last dropped
}

// activeSlot is one principal's running test.
type activeSlot struct {
	id   string                   // what its upload calls itself, or empty
	snap atomic.Pointer[Progress] // the upload's newest live number
}

// bucket holds the pings a principal has left.
type bucket struct {
	tokens float64
	at     time.Time
}

// NewHandler serves /ping, /down and /up. Mount it under one prefix, with
// http.StripPrefix, on both the peerhttp3 server and the regular HTTPS server.
// It answers over HTTP/3 on an engine connection and over HTTP/1.1 otherwise,
// and refuses every other protocol.
//
// authorize identifies the caller and says whether to serve it. It decides on
// both routes: a direct request is one whose context peerhttp3.ConnFromContext
// finds a connection in. A direct speed test carries no credential; the
// connection's peer key is attributed by source address and does not prove who
// called, so direct requests use it for slot accounting only. A host that needs
// verified caller identity must refuse direct tests or authorize them
// separately. authorize must return the same principal for one caller on both
// routes, or that caller gets two slots. A refusal and an empty principal are
// both refused. If authorize is nil, only leased direct peers are served, each
// under its attributed node key, and every other request gets 403.
//
// One principal runs one test at a time; the server runs at most 4 checks and 1
// full test at once. It caps no principal's bytes over time, so a host that
// needs such a cap adds its own rate limit.
//
// Every request needs the Shunpike-Test header. A browser sends it across origins
// only after the server's answer to a preflight allows it, and the handler
// answers no OPTIONS and sets no CORS header. A host whose authorize relies on
// something a browser sends by itself (a cookie, HTTP authentication, a client
// certificate or the source address) must not allow the header cross-site, or
// another site's page can start a test as its user.
//
// The handler cannot see a regular HTTPS server stop. A host answers 503 in
// front of its HTTPS mount from the moment it starts to stop, or a test that
// starts then holds up the shutdown. Middleware in front of the handler must
// keep its ResponseWriter's Unwrap, or every request gets 500: each test is
// bounded by read and write deadlines.
func NewHandler(authorize func(*http.Request) (principal string, ok bool)) http.Handler {
	return &server{
		authorize: authorize, maxBytes: maxTestBytes,
		active: map[string]*activeSlot{}, pings: map[string]*bucket{},
	}
}

// ServeHTTP runs every check before a request takes a slot, and tells a caller
// it refuses nothing about the paths.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")

	conn, direct := peerhttp3.ConnFromContext(r.Context())
	if direct && r.ProtoMajor != 3 || !direct && (r.ProtoMajor != 1 || r.ProtoMinor != 1) {
		refuse(w, r, http.StatusHTTPVersionNotSupported)
		return
	}
	if v := r.Header.Values(testHeader); len(v) != 1 || v[0] != "1" {
		refuse(w, r, http.StatusForbidden)
		return
	}
	principal, ok := s.principal(r, conn)
	if !ok {
		refuse(w, r, http.StatusForbidden)
		return
	}
	if direct {
		// The lease is checked again after authorize, which may have been slow.
		if !quicconn.LeaseHeld(conn) {
			refuse(w, r, http.StatusForbidden)
			return
		}
		select {
		case <-conn.Draining():
			refuse(w, r, http.StatusServiceUnavailable)
			return
		default:
		}
	}

	method, limit := http.MethodGet, pingDeadline
	switch r.URL.Path {
	case pathPing, pathDown:
	case pathUp:
		method = http.MethodPut
	default:
		refuse(w, r, http.StatusNotFound)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		refuse(w, r, http.StatusMethodNotAllowed)
		return
	}
	var p params
	var err error
	if r.URL.Path == pathPing {
		p.id, err = parsePing(r.URL.RawQuery)
	} else {
		p, err = parseParams(r.URL.Path == pathUp, r.URL.RawQuery)
		limit = checkHorizon + grace
		if p.full {
			limit = fullHorizon + grace
		}
	}
	if err != nil {
		refuse(w, r, http.StatusBadRequest)
		return
	}
	rc := http.NewResponseController(w)
	start := time.Now()
	deadline := start.Add(limit)
	if rc.SetReadDeadline(deadline) != nil || rc.SetWriteDeadline(deadline) != nil {
		refuse(w, r, http.StatusInternalServerError)
		return
	}

	if r.URL.Path == pathPing {
		if !s.allowPing(principal, start) {
			w.Header().Set("Retry-After", retryPing)
			refuse(w, r, http.StatusTooManyRequests)
			return
		}
		if live := s.progress(principal, p.id); live != nil {
			w.Header().Set(progressHeader, formatProgress(*live))
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	slot, release, ok := s.acquire(principal, p.id, p.full)
	if !ok {
		retry := retryCheck
		if p.full {
			retry = retryFull
		}
		w.Header().Set("Retry-After", retry)
		refuse(w, r, http.StatusTooManyRequests)
		return
	}
	defer release()
	if r.URL.Path == pathDown {
		s.down(w, r, rc, p)
		return
	}
	s.up(w, r, rc, p, deadline, slot)
}

// principal names the caller and says whether to serve it.
func (s *server) principal(r *http.Request, conn *engine.Conn) (string, bool) {
	if s.authorize != nil {
		principal, ok := s.authorize(r)
		return principal, ok && principal != ""
	}
	if conn == nil {
		return "", false
	}
	return conn.Peer().String(), true
}

// refuse answers a request the server does not serve. An upload over HTTP/1.x
// also loses its connection, since net/http would otherwise read the body before
// it writes the refusal.
func refuse(w http.ResponseWriter, r *http.Request, code int) {
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		w.Header().Set("Connection", "close")
	}
	http.Error(w, http.StatusText(code), code)
}

// acquire takes the principal's slot and the class's, both or neither.
func (s *server) acquire(principal, id string, full bool) (slot *activeSlot, release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	used, limit := &s.checks, checkSlots
	if full {
		used, limit = &s.fulls, fullSlots
	}
	if s.active[principal] != nil || *used >= limit {
		return nil, nil, false
	}
	slot = &activeSlot{id: id}
	s.active[principal] = slot
	*used++
	return slot, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.active, principal)
		*used--
	}, true
}

// progress is the live number of principal's own upload that calls itself id,
// or nil.
func (s *server) progress(principal, id string) *Progress {
	if id == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := s.active[principal]
	if slot == nil || slot.id != id {
		return nil
	}
	return slot.snap.Load()
}

// allowPing takes one ping from the principal's bucket. A bucket that has
// refilled holds nothing to remember, so it leaves the map.
func (s *server) allowPing(principal string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.swept) >= time.Second {
		for name, b := range s.pings {
			if b.tokens+now.Sub(b.at).Seconds()*pingRate >= pingBurst {
				delete(s.pings, name)
			}
		}
		s.swept = now
	}
	b := s.pings[principal]
	if b == nil {
		b = &bucket{tokens: pingBurst, at: now}
		s.pings[principal] = b
	}
	b.tokens = min(pingBurst, b.tokens+now.Sub(b.at).Seconds()*pingRate)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// down sends the payload: paced for a check, unpaced for a full test. The client
// decides and ends the request.
func (s *server) down(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, p params) {
	span, pace := checkHorizon, float64(p.need)*paceFactor
	if p.full {
		span, pace = fullHorizon, 0
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	src := newSource(r.Context(), s.maxBytes, span, pace)
	buf := make([]byte, src.chunk)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		if _, err := w.Write(buf[:n]); err != nil {
			return
		}
		// A paced chunk is on the wire when it is due, not when a buffer fills.
		if pace > 0 && rc.Flush() != nil {
			return
		}
	}
}

// up receives an upload and replies with what it measured. It reads at most
// maxBytes and one more, and answers 413 to the byte past the cap and 408 to a
// full test that stalls.
func (s *server) up(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, p params, deadline time.Time, slot *activeSlot) {
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	// The reply gets grace to be written even when the test used up its deadline.
	replyBy := func() {
		if by := time.Now().Add(grace); by.After(deadline) {
			_ = rc.SetWriteDeadline(by)
		}
	}

	var (
		m    meter
		rule *eventRule // nil for a check that asks for evaluator
		j    judge
		out  reply
		stop StopReason
	)
	if p.full || p.settle {
		rule = newEventRule(p.need, p.rtt) // a full test declares no need
		if p.id != "" {
			rule.report = func(live Progress) { slot.snap.Store(&live) }
		}
		j = rule
	} else {
		j = legacyRule{newEvaluator(p.need, p.rtt)}
	}
	horizon := checkHorizon
	if p.full {
		horizon = fullHorizon
	}
	buf := make([]byte, stallRead)
	for stop == "" {
		if p.full && m.total > 0 {
			// The read ends when the upload has moved nothing for stallAfter, or
			// at the test's deadline. Every pass sets it, or an earlier pass's
			// deadline would stay in force.
			by := m.last.Add(stallAfter)
			if deadline.Before(by) {
				by = deadline
			}
			_ = rc.SetReadDeadline(by)
		}
		n, err := r.Body.Read(buf[:min(int64(len(buf)), s.maxBytes-m.total+1)])
		now := time.Now()
		// An HTTP/1.1 read that the deadline ends still returns the bytes it was
		// holding. They arrived earlier, so the silence is judged without them.
		quiet := m.total == 0 || now.Sub(m.last) >= stallAfter
		// A test that heard nothing for stallAfter credits nothing more, whatever
		// the read returned: a check ends on what it had, and a full test fails.
		if m.total > 0 && quiet {
			if p.full {
				replyBy()
				refuse(w, r, http.StatusRequestTimeout)
				return
			}
			out = silent(&m, now)
			break
		}
		m.add(now, n)
		if m.total > s.maxBytes {
			replyBy()
			refuse(w, r, http.StatusRequestEntityTooLarge)
			return
		}
		if n > 0 {
			// Only a check can be decided before its limit.
			if res, ok := j.step(&m); ok {
				out = res
				break
			}
		}
		expired := m.total > 0 && now.Sub(m.first) >= horizon
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			if p.full && quiet {
				replyBy()
				refuse(w, r, http.StatusRequestTimeout)
				return
			}
			stop = StopTime
		case errors.Is(err, io.EOF):
			switch {
			case m.total >= s.maxBytes:
				stop = StopBytes
			case expired:
				stop = StopTime
			default:
				stop = stopEOF
			}
		case err != nil:
			return // the client is gone
		case expired:
			stop = StopTime
		}
	}

	if p.full {
		at := time.Now()
		if stop == StopBytes {
			at = m.last
		}
		var err error
		if out, err = rule.keep(&m, at, stop); err != nil {
			replyBy()
			refuse(w, r, http.StatusRequestTimeout)
			return
		}
	} else if stop != "" {
		reason := ReasonTimeout
		if m.total >= s.maxBytes {
			reason = ReasonBytesCap
		}
		out = j.capped(&m, reason)
	}
	body, err := json.Marshal(out)
	if err != nil {
		return
	}
	replyBy()
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(body); err != nil || r.ProtoMajor != 1 || rc.Flush() != nil {
		return
	}
	if rc.SetReadDeadline(time.Now().Add(drainTime)) == nil {
		// What it reads counts toward the upload's cap and one byte.
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, min(drainBytes, s.maxBytes-m.total+1)))
	}
}
