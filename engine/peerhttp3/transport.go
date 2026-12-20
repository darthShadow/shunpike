package peerhttp3

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
)

type hostTransport struct {
	key  protocol.NodeKey
	pin  string
	http *http3.Transport
}

// Transport dials resolved node identities using one shared QUIC transport.
// Configure fields before use and keep them unchanged, except that SetPolicy is
// the one way to change Policy after use; a caller that reads Policy directly
// while another goroutine calls SetPolicy must synchronize the two. Resolve is concurrent
// and supplies an already trusted SPKI pin; identity is the node key and pin.
// A Transport must not be copied after use. Close leaves its engine owned by
// the caller. Requests carry their original headers without added credentials.
type Transport struct {
	Engine  *engine.Engine
	Policy  Policy
	Resolve func(host string) (k protocol.NodeKey, spkiSHA256Base64 string, ok bool)

	mu     sync.Mutex
	udp    *quic.Transport
	hosts  map[string]*hostTransport
	closed bool

	// policyMu guards Policy once the Transport is in use. It is separate from
	// mu because a dial reads the policy while Close, holding mu, waits for
	// that dial to finish.
	policyMu sync.Mutex
	// dialed, when set, sees the QUIC configuration of every dial. Tests use it.
	dialed func(host string, c *quic.Config)
}

// SetPolicy validates p and makes it the policy of every connection dialed
// after the call. Open connections keep their policy until they close.
func (t *Transport) SetPolicy(p Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	t.policyMu.Lock()
	t.Policy = p
	t.policyMu.Unlock()
	return nil
}

// policy returns the policy the next dial uses.
func (t *Transport) policy() Policy {
	t.policyMu.Lock()
	defer t.policyMu.Unlock()
	return t.Policy
}

// RoundTrip sends an HTTPS request to a resolved peer. Unresolved hosts fail
// before socket access. A bodyless GET or HEAD whose dial or handshake fails
// retries once only after Resolve supplies a different node key or SPKI pin,
// within the handshake timeout. That includes the re-dial that follows a cached
// connection found dead. A request that fails on an established connection
// returns its error at once. Other requests are never replayed by this transport.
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
	if _, dialFailed := errors.AsType[*dialError](err); err == nil || !dialFailed || r.Context().Err() != nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) || (r.Body != nil && r.Body != http.NoBody) {
		return res, err
	}
	wait, cancel := context.WithTimeout(r.Context(), policy.QUICConfig().HandshakeIdleTimeout)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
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
			return nil, err
		case <-tick.C:
		}
	}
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
	if t.udp == nil {
		t.udp = &quic.Transport{Conn: t.Engine.ClientPacketConn()}
		t.hosts = make(map[string]*hostTransport)
	}
	entry := t.hosts[host]
	if entry == nil || entry.key != k || entry.pin != pin {
		if entry != nil {
			_ = entry.http.Close()
		}
		udp := t.udp
		tlsConfig := PinnedTLS(pin)
		tlsConfig.NextProtos = []string{http3.NextProtoH3}
		tr := &http3.Transport{TLSClientConfig: tlsConfig, QUICConfig: t.policy().QUICConfig()}
		tr.Dial = func(ctx context.Context, _ string, conf *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			currentKey, currentPin, ok := t.Resolve(host)
			if !ok || currentKey != k || currentPin != pin {
				return nil, &dialError{errors.New("peer identity changed during dial")}
			}
			// The policy in force now decides this dial, not the one in force
			// when the host entry was made. HTTP/3 adjusts qc for its own use.
			dialConfig := t.policy().QUICConfig()
			dialConfig.Versions, dialConfig.MaxIncomingStreams, dialConfig.EnableDatagrams = qc.Versions, qc.MaxIncomingStreams, qc.EnableDatagrams
			if t.dialed != nil {
				t.dialed(host, dialConfig)
			}
			c, err := udp.Dial(ctx, engine.Addr{Key: k}, conf, dialConfig)
			if err != nil {
				return nil, &dialError{err}
			}
			if err := t.Engine.TrackConnection(c); err != nil {
				_ = c.CloseWithError(closeNoError, "no peer lease")
				return nil, err
			}
			return c, nil
		}
		entry = &hostTransport{key: k, pin: pin, http: tr}
		t.hosts[host] = entry
	}
	t.mu.Unlock()
	return entry.http.RoundTrip(r)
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

// Close closes all host transports and the shared QUIC transport, returning
// their joined errors. It is idempotent and never closes the engine's adapter.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	var err error
	for _, h := range t.hosts {
		err = errors.Join(err, h.http.Close())
	}
	if t.udp != nil {
		err = errors.Join(err, t.udp.Close())
	}
	return err
}
