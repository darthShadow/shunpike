package peerhttp3

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
)

type hostTransport struct {
	key  protocol.NodeKey
	pin  string
	http *http3.Transport
}

// Transport dials resolved node identities through its engine's one QUIC
// endpoint. Configure fields before use and keep them unchanged, except that
// SetPolicy is the one way to change Policy after use; a caller that reads
// Policy directly while another goroutine calls SetPolicy must synchronize the
// two. Protocol names the protocol to dial; its zero value is H3(). Resolve is
// concurrent and supplies an already trusted SPKI pin; identity is the node key
// and pin. A Transport must not be copied after use. Close leaves its engine
// owned by the caller. Requests carry their original headers without added
// credentials.
//
// Once its engine's Shutdown starts, the Transport refuses new requests with
// engine.ErrShutdown and lets the requests in flight finish. A request is in
// flight from its RoundTrip until RoundTrip returns an error or its response
// body closes. Once none is, the Transport closes every pooled connection, so
// the engine's Shutdown can finish. That includes a connection whose request
// body is still sending: closing the response ends the upload.
type Transport struct {
	Engine   *engine.Engine
	Policy   engine.Policy
	Protocol engine.Protocol
	Resolve  func(host string) (k protocol.NodeKey, spkiSHA256Base64 string, ok bool)

	mu       sync.Mutex
	hosts    map[string]*hostTransport
	inflight int // requests between their admission and their error or response close
	closed   bool
	done     chan struct{} // closed by Close; ends the drain watcher

	// policyMu guards Policy once the Transport is in use. It is separate from
	// mu because a dial reads the policy while Close, holding mu, waits for
	// that dial to finish.
	policyMu sync.Mutex
	// dialed, when set, sees the QUIC configuration of every dial. Tests use it.
	dialed func(host string, c *quic.Config)
}

// SetPolicy validates p and makes it the policy of every connection dialed
// after the call. Open connections keep their policy until they close.
func (t *Transport) SetPolicy(p engine.Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	t.policyMu.Lock()
	t.Policy = p
	t.policyMu.Unlock()
	return nil
}

// policy returns the policy the next dial uses.
func (t *Transport) policy() engine.Policy {
	t.policyMu.Lock()
	defer t.policyMu.Unlock()
	return t.Policy
}

// protocol returns the protocol the Transport dials.
func (t *Transport) protocol() engine.Protocol {
	if t.Protocol.Name == "" {
		return H3()
	}
	return t.Protocol
}

// draining reports whether the engine's Shutdown has started.
func (t *Transport) draining() bool {
	select {
	case <-quicconn.Draining(t.Engine):
		return true
	default:
		return false
	}
}

// RoundTrip sends an HTTPS request to a resolved peer. Unresolved hosts fail
// before socket access. A bodyless GET or HEAD whose dial or handshake fails
// retries once only after Resolve supplies a different node key or SPKI pin,
// within the handshake timeout. That includes the re-dial that follows a cached
// connection found dead. A dial the peer refuses (engine.ErrProtocolRefused),
// one without a lease (engine.ErrNoLease) and one after the engine's Shutdown
// started (engine.ErrShutdown) return at once, since a new identity cannot
// change them. The wait for a new identity ends with engine.ErrShutdown once
// the engine's Shutdown starts. A request that fails on an established
// connection returns its error at once. Other requests are never replayed by
// this transport.
//
// Every error it returns, and every error from the response body, is an engine
// error: none unwraps to a quic-go or Tailscale type. A RoundTrip, body read or
// body close that fails because the request's own context ended returns that
// context's cause, as net/http does, so errors.Is matches
// context.DeadlineExceeded, context.Canceled or the cause the caller set.
//
// Like every http.RoundTripper, it closes the request body on every path,
// including the errors that return before a connection is tried.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil || r.URL.Scheme != "https" || r.URL.Host == "" || r.URL.User != nil {
		closeRequestBody(r)
		return nil, errors.New("HTTPS peer origin required")
	}
	policy := t.policy()
	if err := policy.Validate(); err != nil {
		closeRequestBody(r)
		return nil, err
	}
	if t.Resolve == nil {
		closeRequestBody(r)
		return nil, errors.New("peer resolver required")
	}
	host := r.URL.Hostname()
	k, pin, ok := t.Resolve(host)
	if !ok || k.IsZero() {
		closeRequestBody(r)
		return nil, fmt.Errorf("unresolved peer host %q", host)
	}
	if !validPin(pin) {
		closeRequestBody(r)
		return nil, errors.New("invalid TLS pin")
	}
	res, err := t.roundTrip(r, host, k, pin)
	if !retryable(r, err) {
		return res, err
	}
	wait, cancel := context.WithTimeout(r.Context(), quicconn.HandshakeTimeout(policy))
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	draining := quicconn.Draining(t.Engine)
	for {
		nextKey, nextPin, found := t.Resolve(host)
		if found && !nextKey.IsZero() && (nextKey != k || nextPin != pin) {
			if !validPin(nextPin) {
				return nil, errors.New("invalid TLS pin")
			}
			return t.roundTrip(r, host, nextKey, nextPin)
		}
		t.mu.Lock()
		closed := t.closed
		t.mu.Unlock()
		if closed {
			return nil, net.ErrClosed
		}
		select {
		case <-wait.Done():
			if r.Context().Err() != nil {
				return nil, context.Cause(r.Context())
			}
			return nil, err
		case <-draining:
			return nil, engine.ErrShutdown
		case <-tick.C:
		}
	}
}

// retryable reports whether err, the first attempt's result for r, may be
// followed by a second attempt once the resolver supplies a new identity: r is
// a bodyless GET or HEAD, its dial or handshake failed, and the failure is not
// one that a different identity cannot change.
func retryable(r *http.Request, err error) bool {
	if err == nil || r.Context().Err() != nil {
		return false
	}
	if _, dialFailed := errors.AsType[*dialError](err); !dialFailed {
		return false
	}
	if errors.Is(err, engine.ErrProtocolRefused) || errors.Is(err, engine.ErrNoLease) || errors.Is(err, engine.ErrShutdown) {
		return false
	}
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.Body == nil || r.Body == http.NoBody)
}

// dialError marks an error from the dial or the handshake, before a connection
// exists. It keeps the underlying error visible to errors.Is and errors.As.
type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

func validPin(pin string) bool {
	digest, err := base64.StdEncoding.DecodeString(pin)
	return err == nil && len(digest) == sha256.Size
}

// closeRequestBody closes r's body for a return that does not hand the request
// to the HTTP/3 transport, which closes it itself. The retry that follows a
// failed dial runs only for a request without a body, so a second close finds
// none.
func closeRequestBody(r *http.Request) {
	if r != nil && r.Body != nil {
		_ = r.Body.Close()
	}
}

func (t *Transport) roundTrip(r *http.Request, host string, k protocol.NodeKey, pin string) (*http.Response, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		closeRequestBody(r)
		return nil, net.ErrClosed
	}
	if t.Engine == nil {
		t.mu.Unlock()
		closeRequestBody(r)
		return nil, errors.New("engine required")
	}
	if t.draining() {
		t.mu.Unlock()
		closeRequestBody(r)
		return nil, engine.ErrShutdown
	}
	// The drain check and the count share one critical section, so a drain that
	// starts after this request is admitted waits for it.
	t.inflight++
	if t.hosts == nil {
		t.hosts = make(map[string]*hostTransport)
	}
	if t.done == nil {
		t.done = make(chan struct{})
		go t.watchDrain(quicconn.Draining(t.Engine), t.done)
	}
	entry := t.hosts[host]
	if entry == nil || entry.key != k || entry.pin != pin {
		if entry != nil {
			_ = entry.http.Close()
		}
		entry = &hostTransport{key: k, pin: pin, http: &http3.Transport{Dial: t.dialHost(host, k, pin)}}
		t.hosts[host] = entry
	}
	t.mu.Unlock()

	res, err := entry.http.RoundTrip(r)
	if err != nil {
		_, dialFailed := errors.AsType[*dialError](err)
		err = quicconn.TranslateError(err)
		if ctxErr := r.Context().Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			// The HTTP/3 client reports a context that ended as its Err(). The
			// caller's cause is what net/http returns, and no retry follows.
			err = context.Cause(r.Context())
		} else if _, marked := errors.AsType[*dialError](err); dialFailed && !marked {
			err = &dialError{err}
		}
		t.requestDone()
		return nil, err
	}
	if res.Body == nil {
		t.requestDone()
		return res, nil
	}
	res.Body = &responseBody{ReadCloser: res.Body, t: t, ctx: r.Context()}
	return res, nil
}

// dialHost returns the dial function of the host's HTTP/3 transport: it dials
// k through the engine, which admits the connection, holds the peer to pin and
// translates its errors. qc carries the settings HTTP/3 needs.
func (t *Transport) dialHost(host string, k protocol.NodeKey, pin string) func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
	return func(ctx context.Context, _ string, _ *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		currentKey, currentPin, ok := t.Resolve(host)
		if !ok || currentKey != k || currentPin != pin {
			return nil, &dialError{errors.New("peer identity changed during dial")}
		}
		// The policy in force now decides this dial, not the one in force when
		// the host entry was made. HTTP/3 adjusts qc for its own use.
		p := t.protocol()
		c, err := quicconn.Dial(ctx, t.Engine, k, p.Name, p.CloseCode, pin, t.policy(), func(dc *quic.Config) {
			dc.Versions, dc.MaxIncomingStreams, dc.EnableDatagrams = qc.Versions, qc.MaxIncomingStreams, qc.EnableDatagrams
			if t.dialed != nil {
				t.dialed(host, dc)
			}
		})
		if err != nil {
			return nil, &dialError{err}
		}
		return quicconn.Raw(c), nil
	}
}

// watchDrain closes the pooled connections when the engine starts to drain and
// no request is in flight, and stops when the Transport closes.
func (t *Transport) watchDrain(draining <-chan struct{}, done <-chan struct{}) {
	select {
	case <-draining:
		t.mu.Lock()
		t.closeDrainedLocked()
		t.mu.Unlock()
	case <-done:
	}
}

// requestDone ends one request's time in flight.
func (t *Transport) requestDone() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inflight--
	t.closeDrainedLocked()
}

// closeDrainedLocked closes every pooled connection once the engine's Shutdown
// started and no request is in flight, so a connection that stays pooled does
// not hold the Shutdown until its context ends. It does not use the HTTP/3
// transport's idle check: a connection whose request body is still sending
// after its response closed fails that check, and nothing closes the
// connection when the body ends. Closing it ends the upload, which the HTTP/3
// client ends itself once the response is closed. A close error leaves the
// connection to Close, which tries again. The caller holds t.mu.
func (t *Transport) closeDrainedLocked() {
	if t.inflight > 0 || !t.draining() {
		return
	}
	for _, h := range t.hosts {
		_ = h.http.Close()
	}
}

// responseBody translates the errors of a response body and ends its request's
// time in flight when the body closes.
type responseBody struct {
	io.ReadCloser
	t    *Transport
	ctx  context.Context // the request's context
	done sync.Once
}

func (b *responseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	return n, b.bodyError(err)
}

func (b *responseBody) Close() error {
	err := b.ReadCloser.Close()
	b.done.Do(b.t.requestDone)
	return b.bodyError(err)
}

// bodyError translates err as bodyError does, except that a stream this engine
// canceled once the request's context ended is that context's cause: the HTTP/3
// client cancels the stream when the context ends, and the caller asked for
// that end. A reset by the peer, or a local cancel while the context is live,
// stays a stream error.
func (b *responseBody) bodyError(err error) error {
	err = bodyError(err)
	if se, ok := errors.AsType[*engine.StreamError](err); ok && !se.Remote && b.ctx.Err() != nil {
		return context.Cause(b.ctx)
	}
	return err
}

// bodyError translates a body error to an engine error, leaving io.EOF as it is.
func bodyError(err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	return quicconn.TranslateError(err)
}

// CloseIdleConnections releases idle HTTP/3 connections for every resolved
// host. Active requests and the shared engine remain available.
func (t *Transport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, h := range t.hosts {
		h.http.CloseIdleConnections()
	}
}

// Close closes all host transports, returning their joined errors. It is
// idempotent and never closes the engine.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if t.done != nil {
		close(t.done)
	}
	var err error
	for _, h := range t.hosts {
		if e := h.http.Close(); e != nil {
			err = errors.Join(err, quicconn.TranslateError(e))
		}
	}
	return err
}
