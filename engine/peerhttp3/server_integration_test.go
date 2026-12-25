package peerhttp3

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
)

func testTLS(t *testing.T) (*tls.Config, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}, base64.StdEncoding.EncodeToString(sum[:])
}

func privateKey(t *testing.T) engine.NodePrivate {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return engine.NodePrivateFromBytes(b)
}

// testEngine starts an engine on port. It serves with tc, which is nil for an
// engine that only dials.
func testEngine(t *testing.T, k engine.NodePrivate, port uint16, tc *tls.Config) *engine.Engine {
	t.Helper()
	c := engine.Config{PrivateKey: k, Port: port, StaticNetwork: true, GSO: true}
	if tc != nil {
		c.Serve = &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()}
	}
	e, err := engine.New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func pair(t *testing.T, a, b *engine.Engine) {
	t.Helper()
	for _, p := range [][2]*engine.Engine{{a, b}, {b, a}} {
		if err := p[0].SetPeers([]engine.Peer{{NodeKey: p[1].PublicKey(), DiscoKey: p[1].DiscoKey(), Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p[1].LocalPort())}, Expires: time.Now().Add(time.Minute)}}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for a.Path(b.PublicKey()).Class != "direct" || b.Path(a.PublicKey()).Class != "direct" {
		select {
		case <-ctx.Done():
			t.Fatal("direct discovery: ", ctx.Err())
		case <-tick.C:
		}
	}
}

// startServer serves h over H3 on e until the test ends or stop runs.
func startServer(t *testing.T, e *engine.Engine, h http.Handler) (*Server, func()) {
	t.Helper()
	return startServerFor(t, e, H3(), h)
}

func startServerFor(t *testing.T, e *engine.Engine, p engine.Protocol, h http.Handler) (*Server, func()) {
	t.Helper()
	s, err := NewServer(e, p, h)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			if err := s.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(stop)
	return s, stop
}

func rangeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "fixture", time.Time{}, bytes.NewReader([]byte("0123456789abcdefghijklmnopqrstuvwxyz")))
	})
}

func transportFor(t *testing.T, e *engine.Engine, k protocol.NodeKey, pin string) *Transport {
	t.Helper()
	tr := &Transport{Engine: e, Policy: engine.DefaultDialPolicy(), Resolve: func(host string) (protocol.NodeKey, string, bool) { return k, pin, host == "peer.invalid" }}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Error(err)
		}
	})
	return tr
}

func rangeRequest(t *testing.T, tr http.RoundTripper) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Range", "bytes=10-15")
	res, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := res.Body.Close(); err != nil {
			t.Error(err)
		}
	})
	return res
}

func checkRange(t *testing.T, res *http.Response) {
	t.Helper()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusPartialContent || string(body) != "abcdef" {
		t.Fatalf("range status=%d body=%q, want 206 abcdef", res.StatusCode, body)
	}
}

// get sends a GET for path to peer.invalid and bounds it by d.
func get(t *testing.T, tr http.RoundTripper, path string, d time.Duration) (*http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tr.RoundTrip(r)
}

// heldHandler answers every path with "ok" except /held: that one sends its
// headers, tells the test, and then waits for release or for its request to end.
type heldHandler struct {
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
	canceled atomic.Bool
}

func newHeld() *heldHandler {
	return &heldHandler{started: make(chan struct{}), release: make(chan struct{})}
}

func (h *heldHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/held" {
		_, _ = io.WriteString(w, "ok")
		return
	}
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	h.once.Do(func() { close(h.started) })
	select {
	case <-h.release:
		_, _ = io.WriteString(w, "tail")
	case <-r.Context().Done():
		h.canceled.Store(true)
	}
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not happen within 5s", what)
	}
}

// forkTypesIn lists the types in err's unwrap tree declared in the quic-go or
// Tailscale modules, dereferencing pointer types first.
func forkTypesIn(err error) []string {
	if err == nil {
		return nil
	}
	var found []string
	typ := reflect.TypeOf(err)
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if p := typ.PkgPath(); strings.HasPrefix(p, "github.com/quic-go/quic-go") || strings.HasPrefix(p, "tailscale.com") {
		found = append(found, p+"."+typ.Name())
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		found = append(found, forkTypesIn(e.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			found = append(found, forkTypesIn(inner)...)
		}
	}
	return found
}

func TestHTTP3RangeOverEngine(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := ConnFromContext(r.Context()); !ok || c.Peer() != b.PublicKey() || c.Protocol() != http3.NextProtoH3 {
			t.Errorf("request connection ok=%v, want a connection from %v on h3", ok, b.PublicKey())
		}
		if r.Header.Get("Authorization") != "test credential" {
			t.Error("request authorization changed")
		}
		rangeHandler().ServeHTTP(w, r)
	})
	startServer(t, a, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Range", "bytes=10-15")
	r.Header.Set("Authorization", "test credential")
	res, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := res.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	checkRange(t, res)
}

func TestTransportSamePinReusesConnection(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	var connections sync.Map
	startServer(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := ConnFromContext(r.Context()); ok {
			connections.Store(c.ID(), struct{}{})
		}
		rangeHandler().ServeHTTP(w, r)
	}))
	tr := transportFor(t, b, a.PublicKey(), pin)
	var resolves atomic.Int32
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) {
		resolves.Add(1)
		return a.PublicKey(), strings.Clone(pin), true
	}
	for range 2 {
		res := rangeRequest(t, tr)
		checkRange(t, res)
		if err := res.Body.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	connections.Range(func(any, any) bool { n++; return true })
	if n != 1 || resolves.Load() != 3 {
		t.Fatalf("same pin connections=%d resolves=%d, want 1/3", n, resolves.Load())
	}
}

// A request that keeps a retained connection identity after the peer's lease
// ended is refused at the request boundary, independent of the connection close.
func TestRequestAfterLeaseRevokedGets403(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	contexts := make(chan context.Context, 1)
	s, _ := startServer(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contexts <- r.Context(); rangeHandler().ServeHTTP(w, r) }))
	checkRange(t, rangeRequest(t, transportFor(t, b, a.PublicKey(), pin)))
	ctx := <-contexts
	a.Expire()
	// Connections close on expiry; replay their retained identity directly at
	// the request boundary to prove its independent check.
	r := httptest.NewRequest(http.MethodGet, "https://peer.invalid/media", nil).WithContext(context.WithoutCancel(ctx))
	rec := httptest.NewRecorder()
	s.h3.Handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired request status=%d, want 403", rec.Code)
	}
}

func TestPinRefusesOtherKey(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	startServer(t, a, rangeHandler())
	for _, good := range []bool{false, true} {
		p := pin
		if !good {
			p = base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		c, err := b.Dial(ctx, a.PublicKey(), engine.DialConfig{Protocol: H3(), Pin: p, Policy: engine.DefaultDialPolicy()})
		cancel()
		if good && err != nil {
			t.Fatalf("matching pin: %v", err)
		}
		if !good && err == nil {
			t.Fatal("wrong pin accepted")
		}
		if c != nil {
			_ = c.Close(0, "test complete")
		}
	}
}

func TestTransportRetriesAfterHostRestart(t *testing.T) {
	k := privateKey(t)
	tc, pin := testTLS(t)
	newTLS, newPin := testTLS(t)
	a, b := testEngine(t, k, 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	_, stop := startServer(t, a, rangeHandler())
	var current atomic.Value
	current.Store(pin)
	tr := transportFor(t, b, a.PublicKey(), pin)
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) { return k.Public(), current.Load().(string), true }
	checkRange(t, rangeRequest(t, tr))
	tr.CloseIdleConnections()
	// Observe the actual failing dial, without changing the pin verifier: the
	// resolver learns the new pin before the transport sees that failure.
	prior := tr.hosts["peer.invalid"]
	if err := prior.http.Close(); err != nil {
		t.Fatal(err)
	}
	dial := prior.http.Dial
	prior.http = &http3.Transport{TLSClientConfig: prior.http.TLSClientConfig, QUICConfig: prior.http.QUICConfig, Dial: func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		c, err := dial(ctx, addr, tc, qc)
		if err != nil {
			current.Store(newPin)
		}
		return c, err
	}}
	port, disco := a.LocalPort(), a.DiscoKey()
	stop()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	next := testEngine(t, k, port, newTLS)
	if next.DiscoKey() == disco {
		t.Fatal("restart retained discovery key")
	}
	pair(t, next, b)
	startServer(t, next, rangeHandler())
	checkRange(t, rangeRequest(t, tr))
}

// A cached connection to a host that restarted is dead. The transport re-dials
// once, and that dial fails on the old pin. The resolver still answers the old
// pin, so the GET returns the failure without waiting for a new one, and the
// next GET uses the new pin.
func TestTransportReturnsAfterRedialFailsOnDeadConnection(t *testing.T) {
	k := privateKey(t)
	tc, pin := testTLS(t)
	a, b := testEngine(t, k, 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	_, stop := startServer(t, a, rangeHandler())
	var current atomic.Value
	current.Store(pin)
	tr := transportFor(t, b, a.PublicKey(), pin)
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) { return k.Public(), current.Load().(string), true }
	// The first GET leaves its connection cached; the restart below kills it.
	checkRange(t, rangeRequest(t, tr))
	port := a.LocalPort()
	stop()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	newTLS, newPin := testTLS(t)
	next := testEngine(t, k, port, newTLS)
	pair(t, next, b)
	startServer(t, next, rangeHandler())
	res, err := get(t, tr, "/media", 8*time.Second)
	if err == nil {
		_ = res.Body.Close()
	}
	// A GET that waited would end with its own deadline.
	if !errors.Is(err, engine.ErrPinMismatch) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("GET with the old pin = %v, want the pin mismatch before the deadline", err)
	}
	current.Store(newPin)
	checkRange(t, rangeRequest(t, tr))
}

// After a rebind no request joins a connection opened before it, even one that
// still carries a response. That response is not cut, and its connection closes
// once it ends.
func TestTransportRedialsAfterRebind(t *testing.T) {
	tc, pin := testTLS(t)
	_, otherPin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	held := newHeld()
	arrived := make(chan *engine.Conn, 8)
	startServer(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ConnFromContext(r.Context())
		if !ok {
			t.Error("request without a connection")
			return
		}
		arrived <- c
		held.ServeHTTP(w, r)
	}))
	var current atomic.Value
	current.Store(pin)
	tr := transportFor(t, b, a.PublicKey(), pin)
	tr.Resolve = func(host string) (protocol.NodeKey, string, bool) {
		return a.PublicKey(), current.Load().(string), host == "peer.invalid"
	}
	// open returns a response, body unread, and the host's side of the
	// connection it came over.
	open := func(path string) (*http.Response, *engine.Conn) {
		res, err := get(t, tr, path, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = res.Body.Close() })
		return res, <-arrived
	}
	closed := func(c *engine.Conn, what string) {
		t.Helper()
		waitFor(t, c.Context().Done(), what+" closing")
	}

	busy, old := open("/held")
	b.Rebind()
	idle, fresh := open("/media")
	if fresh == old {
		t.Fatal("a request after the rebind joined a connection opened before it")
	}
	close(held.release)
	if body, err := io.ReadAll(busy.Body); err != nil || string(body) != "tail" {
		t.Fatalf("response open across the rebind: body=%q err=%v, want tail", body, err)
	}
	if err := busy.Body.Close(); err != nil {
		t.Fatal(err)
	}
	closed(old, "the connection whose last request ended")

	if err := idle.Body.Close(); err != nil {
		t.Fatal(err)
	}
	b.Rebind()
	_, third := open("/media")
	closed(fresh, "the connection that was idle at the rebind")

	// A new identity ends a host's older connections, one with a request too.
	b.Rebind()
	open("/media")
	current.Store(otherPin)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.RoundTrip(r); err == nil {
		_ = res.Body.Close()
		t.Fatal("request under a pin the host does not have succeeded")
	}
	closed(third, "the connection of the old identity")

	// Close leaves none behind.
	current.Store(pin)
	_, last := open("/media")
	b.Rebind()
	open("/media")
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	closed(last, "the connection a rebind had retired")
}

// A request that resolved its host just before the identity changed reaches the
// transport after another request already uses the new identity. It must not
// close the new identity's connection.
func TestTransportStaleResolveKeepsTheNewConnection(t *testing.T) {
	_, oldPin := testTLS(t)
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := newHeld()
	startServer(t, a, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	var stale atomic.Bool
	stale.Store(true)
	var held *http.Response
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) {
		if stale.CompareAndSwap(true, false) {
			// The outer request has read the old identity and has not used it
			// yet. Another request runs with the new one and stays open.
			res, err := get(t, tr, "/held", 10*time.Second)
			if err != nil {
				t.Fatalf("request on the new identity: %v", err)
			}
			held = res
			return a.PublicKey(), oldPin, true
		}
		return a.PublicKey(), pin, true
	}
	res, err := get(t, tr, "/media", 5*time.Second)
	if err != nil {
		t.Errorf("the request whose first answer was stale: %v", err)
	} else {
		_ = res.Body.Close()
	}
	close(h.release)
	body, err := io.ReadAll(held.Body)
	_ = held.Body.Close()
	if err != nil || string(body) != "tail" {
		t.Fatalf("the open response on the new identity read %q, %v, want tail: a request with the old identity closed its connection", body, err)
	}
}

// A request whose connection a newer identity closes before it is sent goes to
// the new identity.
func TestTransportRetriesAfterANewerIdentityClosesItsConnection(t *testing.T) {
	_, oldPin := testTLS(t)
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	startServer(t, a, newHeld())
	tr := transportFor(t, b, a.PublicKey(), pin)
	var changed atomic.Bool
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) {
		if changed.Load() {
			return a.PublicKey(), pin, true
		}
		return a.PublicKey(), oldPin, true
	}
	// GetConn runs after the transport admitted the request and before the
	// HTTP/3 client looks for its connection.
	var once sync.Once
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GetConn: func(string) {
		once.Do(func() {
			changed.Store(true)
			res, err := get(t, tr, "/media", 5*time.Second)
			if err != nil {
				t.Errorf("request on the new identity: %v", err)
				return
			}
			_ = res.Body.Close()
		})
	}})
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatalf("request whose connection was closed: %v", err)
	}
	_ = res.Body.Close()
}

// A request that reaches a live connection and fails there is not a key or pin
// problem, so the transport returns its error without waiting for the resolver
// to change.
func TestTransportReturnsConnectedFailureAtOnce(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		// Aborting the handler resets the request stream on a live connection.
		panic(http.ErrAbortHandler)
	})
	startServer(t, a, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := tr.RoundTrip(r)
	elapsed := time.Since(start)
	if err == nil {
		_ = res.Body.Close()
		t.Fatal("request on an aborted stream succeeded")
	}
	if _, dialFailed := errors.AsType[*dialError](err); dialFailed {
		t.Fatalf("error = %v, want a failure on a live connection, not a dial failure", err)
	}
	if elapsed > time.Second {
		t.Fatalf("error took %v, want it returned at once", elapsed)
	}
}

// One engine serves HTTP/3 and dials a peer that does the same, with requests
// in both directions at once. The server's request after the client's first
// must complete on the same endpoint.
func TestOneEngineServesAndDials(t *testing.T) {
	tcA, pinA := testTLS(t)
	tcB, pinB := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tcA), testEngine(t, privateKey(t), 0, tcB)
	pair(t, a, b)
	answer := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, name) })
	}
	startServer(t, a, answer("a"))
	startServer(t, b, answer("b"))
	aToB := transportFor(t, a, b.PublicKey(), pinB)
	bToA := transportFor(t, b, a.PublicKey(), pinA)
	ask := func(tr *Transport, want string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/who", nil)
		if err != nil {
			return err
		}
		res, err := tr.RoundTrip(r)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(res.Body)
		if cerr := res.Body.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if string(body) != want {
			return errors.New("answer " + string(body) + ", want " + want)
		}
		return nil
	}
	// The first request each way, in order, then four concurrent streams of
	// requests each way.
	if err := ask(bToA, "a"); err != nil {
		t.Fatalf("b to a, first request: %v", err)
	}
	if err := ask(aToB, "b"); err != nil {
		t.Fatalf("a to b, first request: %v", err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 5 {
				if err := ask(bToA, "a"); err != nil {
					t.Errorf("b to a: %v", err)
					return
				}
			}
		})
		wg.Go(func() {
			for range 5 {
				if err := ask(aToB, "b"); err != nil {
					t.Errorf("a to b: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestNewServerRefusesBadArguments(t *testing.T) {
	tc, _ := testTLS(t)
	serving, dialOnly := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	closeIfServer := func(s *Server) {
		if s != nil {
			_ = s.Close()
		}
	}
	s, err := NewServer(nil, H3(), rangeHandler())
	closeIfServer(s)
	if err == nil {
		t.Error("NewServer accepted a nil engine")
	}
	s, err = NewServer(serving, H3(), nil)
	closeIfServer(s)
	if err == nil {
		t.Error("NewServer accepted a nil handler")
	}
	s, err = NewServer(dialOnly, H3(), rangeHandler())
	closeIfServer(s)
	if !errors.Is(err, engine.ErrNotServing) {
		t.Errorf("NewServer on an engine without Serve = %v, want engine.ErrNotServing", err)
	}
	// None of the refusals above registered the protocol.
	first, err := NewServer(serving, H3(), rangeHandler())
	if err != nil {
		t.Fatalf("NewServer after refusals: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })
	s, err = NewServer(serving, H3(), rangeHandler())
	closeIfServer(s)
	if err == nil {
		t.Error("NewServer registered the same protocol twice")
	}
}

// A host that does not serve the protocol refuses the dial, and a bodyless GET
// returns that refusal at once instead of waiting for the resolver to change.
func TestRefusedProtocolReturnsAtOnce(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	startServerFor(t, a, engine.Protocol{Name: "test-other/1", CloseCode: 7}, rangeHandler())
	tr := transportFor(t, b, a.PublicKey(), pin)
	start := time.Now()
	res, err := get(t, tr, "/media", 5*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		_ = res.Body.Close()
		t.Fatal("GET to a host without the protocol succeeded")
	}
	if !errors.Is(err, engine.ErrProtocolRefused) {
		t.Fatalf("error = %v, want engine.ErrProtocolRefused", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("refusal took %v, want one handshake round trip", elapsed)
	}
}

func TestServerCloseUnregisters(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	s, _ := startServer(t, a, rangeHandler())
	dial := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		c, err := b.Dial(ctx, a.PublicKey(), engine.DialConfig{Protocol: H3(), Pin: pin, Policy: engine.DefaultDialPolicy()})
		if c != nil {
			_ = c.Close(0, "test complete")
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("dial before Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dial(); !errors.Is(err, engine.ErrProtocolRefused) {
		t.Fatalf("dial after Close = %v, want engine.ErrProtocolRefused", err)
	}
}

// Engine.Shutdown on the host sends GOAWAY, lets the request in flight finish
// with 200, refuses a request made after it started, and ends once the client
// has closed its connection.
func TestEngineShutdownDrainsHTTP3Request(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := newHeld()
	startServer(t, a, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	held, err := get(t, tr, "/held", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, h.started, "the held request starting")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	shutdown := make(chan error, 1)
	go func() { shutdown <- a.Shutdown(ctx) }()

	// Until the drain reaches the host, a request is answered; once it has, the
	// host refuses the new connection the request needs.
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for refused := false; !refused; {
		res, err := get(t, tr, "/media", 2*time.Second)
		switch {
		case err == nil:
			_ = res.Body.Close()
		case errors.Is(err, context.DeadlineExceeded):
			t.Fatalf("a request during the drain timed out instead of being refused: %v", err)
		default:
			if bad := forkTypesIn(err); len(bad) > 0 {
				t.Fatalf("refusal %v holds fork types %v", err, bad)
			}
			refused = true
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("the host never refused a request during its Shutdown")
		}
	}
	select {
	case err := <-shutdown:
		t.Fatalf("Shutdown returned %v while a request was in flight", err)
	default:
	}
	close(h.release)
	body, err := io.ReadAll(held.Body)
	if err != nil || string(body) != "tail" || held.StatusCode != http.StatusOK {
		t.Fatalf("held request status=%d body=%q err=%v, want 200 tail", held.StatusCode, body, err)
	}
	if err := held.Body.Close(); err != nil {
		t.Error(err)
	}
	if h.canceled.Load() {
		t.Error("Shutdown canceled the request in flight")
	}
	select {
	case err := <-shutdown:
		if err != nil {
			t.Fatalf("Shutdown = %v, want nil: the client closes after GOAWAY once its request is done", err)
		}
	case <-ctx.Done():
		t.Fatal("Shutdown did not finish after the request completed")
	}
}

// Engine.Shutdown on the client refuses new requests with engine.ErrShutdown,
// lets the request in flight finish, and closes the pooled connection once it
// is idle, so Shutdown can end.
func TestTransportDrainsWithItsEngine(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := newHeld()
	startServer(t, a, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	held, err := get(t, tr, "/held", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, h.started, "the held request starting")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	shutdown := make(chan error, 1)
	go func() { shutdown <- b.Shutdown(ctx) }()

	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		res, err := get(t, tr, "/media", 2*time.Second)
		if err == nil {
			_ = res.Body.Close()
		} else if errors.Is(err, engine.ErrShutdown) {
			break
		} else {
			t.Fatalf("request while the engine drains = %v, want engine.ErrShutdown", err)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("the transport never refused a request during its engine's Shutdown")
		}
	}
	select {
	case err := <-shutdown:
		t.Fatalf("Shutdown returned %v while a request was in flight", err)
	default:
	}
	close(h.release)
	body, err := io.ReadAll(held.Body)
	if err != nil || string(body) != "tail" {
		t.Fatalf("held request body=%q err=%v, want tail", body, err)
	}
	if err := held.Body.Close(); err != nil {
		t.Error(err)
	}
	select {
	case err := <-shutdown:
		if err != nil {
			t.Fatalf("Shutdown = %v, want nil: the idle pooled connection closes with the last response body", err)
		}
	case <-ctx.Done():
		t.Fatal("Shutdown did not finish after the request completed")
	}
}

// gatedBody is a request body whose Read waits for the test. Close does not end
// that Read, so the upload is still sending after its response closed.
type gatedBody struct {
	release chan struct{}
	once    sync.Once
}

func (b *gatedBody) Read([]byte) (int, error) {
	<-b.release
	return 0, io.EOF
}

func (b *gatedBody) Close() error { return nil }

// open lets the Read return.
func (b *gatedBody) open() { b.once.Do(func() { close(b.release) }) }

// Engine.Shutdown on the client ends after the application closes the response
// of a request whose upload is still sending. The HTTP/3 client holds the
// stream until the upload's Read returns, so the connection is never idle again
// and the host sends no GOAWAY: only the Transport's own close ends it.
func TestTransportDrainsWhenResponseClosesDuringUpload(t *testing.T) {
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := newHeld()
	startServer(t, a, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	body := &gatedBody{release: make(chan struct{})}
	t.Cleanup(body.open)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://peer.invalid/held", body)
	if err != nil {
		t.Fatal(err)
	}
	r.ContentLength = -1
	res, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, h.started, "the held response starting")
	sctx, scancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer scancel()
	shutdown := make(chan error, 1)
	go func() { shutdown <- b.Shutdown(sctx) }()

	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		other, err := get(t, tr, "/media", 2*time.Second)
		if err == nil {
			_ = other.Body.Close()
		} else if errors.Is(err, engine.ErrShutdown) {
			break
		} else {
			t.Fatalf("request while the engine drains = %v, want engine.ErrShutdown", err)
		}
		select {
		case <-tick.C:
		case <-sctx.Done():
			t.Fatal("the transport never refused a request during its engine's Shutdown")
		}
	}
	if err := res.Body.Close(); err != nil {
		t.Error(err)
	}
	// The upload's Read returns only now, after the response closed.
	body.open()
	if err := <-shutdown; err != nil {
		t.Fatalf("Shutdown = %v, want nil: the pooled connection closes once no request is in flight", err)
	}
}

// A server on a protocol with its own close code closes with that code, never
// H3_NO_ERROR, when Shutdown's context ends first, and Shutdown survives
// connections entering while it runs.
func TestCustomProtocolShutdownTimeout(t *testing.T) {
	custom := engine.Protocol{Name: "test-h3-custom/1", CloseCode: 0x2a}
	tc, pin := testTLS(t)
	a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
	pair(t, a, b)
	h := newHeld() // release is never closed: the request ends only with its connection
	s, _ := startServerFor(t, a, custom, h)
	tr := transportFor(t, b, a.PublicKey(), pin)
	tr.Protocol = custom
	held, err := get(t, tr, "/held", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, h.started, "the held request starting")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				c, err := b.Dial(ctx, a.PublicKey(), engine.DialConfig{Protocol: custom, Pin: pin, Policy: engine.DefaultDialPolicy()})
				cancel()
				if err == nil {
					_ = c.Close(0, "entry stress")
				}
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	err = s.Shutdown(ctx)
	cancel()
	close(stop)
	wg.Wait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want context.DeadlineExceeded", err)
	}

	_, err = io.ReadAll(held.Body)
	ce, ok := errors.AsType[*engine.CloseError](err)
	if !ok || ce.Code != custom.CloseCode || !ce.Remote {
		t.Fatalf("held response error = %v, want a peer *engine.CloseError with code %#x", err, custom.CloseCode)
	}
	_ = held.Body.Close()
}

// Errors from a real HTTP/3 stream reset and from a lease revoked in the middle
// of a request are engine errors, from RoundTrip and from the response body.
func TestErrorsCarryNoForkTypes(t *testing.T) {
	isStream := func(err error) bool { _, ok := errors.AsType[*engine.StreamError](err); return ok }
	isClose := func(err error) bool { _, ok := errors.AsType[*engine.CloseError](err); return ok }
	for _, row := range []struct {
		name string
		// handler runs on the host. It calls started once it has sent what it
		// will before the failure, and a reset waits for proceed.
		handler func(started func(), proceed <-chan struct{}, w http.ResponseWriter, r *http.Request)
		revoke  bool // the failure is the test ending the client's lease, not a reset
		inBody  bool // the failure shows in the response body, not in RoundTrip
		is      func(error) bool
		want    string
	}{
		{"reset before headers", func(started func(), proceed <-chan struct{}, _ http.ResponseWriter, _ *http.Request) {
			started()
			<-proceed
			panic(http.ErrAbortHandler)
		}, false, false, isStream, "*engine.StreamError"},
		{"reset mid body", func(started func(), proceed <-chan struct{}, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
			started()
			<-proceed
			panic(http.ErrAbortHandler)
		}, false, true, isStream, "*engine.StreamError"},
		{"revoked before headers", func(started func(), _ <-chan struct{}, _ http.ResponseWriter, r *http.Request) {
			started()
			<-r.Context().Done()
		}, true, false, isClose, "*engine.CloseError"},
		{"revoked mid body", func(started func(), _ <-chan struct{}, w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			started()
			<-r.Context().Done()
		}, true, true, isClose, "*engine.CloseError"},
	} {
		t.Run(row.name, func(t *testing.T) {
			tc, pin := testTLS(t)
			a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
			pair(t, a, b)
			started, proceed := make(chan struct{}), make(chan struct{})
			var once sync.Once
			startServer(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				row.handler(func() { once.Do(func() { close(started) }) }, proceed, w, r)
			}))
			tr := transportFor(t, b, a.PublicKey(), pin)
			type result struct {
				res *http.Response
				err error
			}
			done := make(chan result, 1)
			go func() {
				res, err := get(t, tr, "/media", 5*time.Second)
				done <- result{res, err}
			}()
			// fail makes the failure happen: the lease ends, or the handler resets.
			fail := func() {
				if row.revoke {
					a.Expire()
				} else {
					close(proceed)
				}
			}
			waitFor(t, started, "the handler starting")
			var got result
			if row.inBody {
				// A reset can discard headers still in flight, so the failure waits
				// until the client has them.
				got = <-done
				fail()
			} else {
				fail()
				got = <-done
			}
			err := got.err
			if row.inBody {
				if err != nil {
					t.Fatalf("RoundTrip = %v, want the response headers", err)
				}
				_, err = io.ReadAll(got.res.Body)
				if cerr := got.res.Body.Close(); cerr != nil {
					if bad := forkTypesIn(cerr); len(bad) > 0 {
						t.Errorf("Close error %v holds fork types %v", cerr, bad)
					}
				}
			} else if got.res != nil {
				_ = got.res.Body.Close()
			}
			if err == nil {
				t.Fatal("the failure did not reach the caller")
			}
			if !row.is(err) {
				t.Errorf("error = %v (%T), want %s", err, err, row.want)
			}
			if bad := forkTypesIn(err); len(bad) > 0 {
				t.Errorf("error %v holds fork types %v", err, bad)
			}
		})
	}
}

// A response body whose request context ends mid-body fails with that context's
// cause, so a caller matches its own deadline, cancel or cause with errors.Is.
// The keep-case is TestErrorsCarryNoForkTypes: a peer's reset with the context
// live is still an *engine.StreamError.
func TestResponseBodyReturnsContextCause(t *testing.T) {
	errStop := errors.New("the caller stopped the request")
	for _, row := range []struct {
		name string
		// ctx returns the request's context and the act that ends it. A nil act
		// leaves the end to the context's own deadline.
		ctx  func(parent context.Context) (context.Context, func())
		want error
	}{
		{"canceled", func(p context.Context) (context.Context, func()) {
			ctx, cancel := context.WithCancel(p)
			return ctx, cancel
		}, context.Canceled},
		{"custom cause", func(p context.Context) (context.Context, func()) {
			ctx, cancel := context.WithCancelCause(p)
			return ctx, func() { cancel(errStop) }
		}, errStop},
		{"deadline", func(p context.Context) (context.Context, func()) {
			ctx, cancel := context.WithTimeout(p, 2*time.Second)
			t.Cleanup(cancel)
			return ctx, nil
		}, context.DeadlineExceeded},
	} {
		t.Run(row.name, func(t *testing.T) {
			tc, pin := testTLS(t)
			a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
			pair(t, a, b)
			held := newHeld()
			startServer(t, a, held)
			tr := transportFor(t, b, a.PublicKey(), pin)
			ctx, end := row.ctx(t.Context())
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/held", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.RoundTrip(r)
			if err != nil {
				t.Fatalf("RoundTrip = %v, want the response headers", err)
			}
			waitFor(t, held.started, "the handler sending its headers")
			read := make(chan error, 1)
			go func() {
				_, err := io.ReadAll(res.Body)
				read <- err
			}()
			if end != nil {
				end()
			}
			var got error
			select {
			case got = <-read:
			case <-time.After(10 * time.Second):
				t.Fatal("the body read did not end within 10s of its request context ending")
			}
			if !errors.Is(got, row.want) {
				t.Errorf("body read error = %v (%T), want one matching %v", got, got, row.want)
			}
			if _, ok := errors.AsType[*engine.StreamError](got); ok {
				t.Errorf("body read error = %v, want the context's cause, not a stream error", got)
			}
			if cerr := res.Body.Close(); cerr != nil && !errors.Is(cerr, row.want) {
				t.Errorf("body close error = %v (%T), want nil or one matching %v", cerr, cerr, row.want)
			}
		})
	}
}

// A request whose context ends before the response headers arrive fails
// RoundTrip with that context's cause, not only its Err().
func TestRoundTripReturnsContextCause(t *testing.T) {
	errStop := errors.New("the caller stopped the request")
	for _, row := range []struct {
		name string
		// ctx returns the request's context and the act that ends it. A nil act
		// leaves the end to the context's own deadline.
		ctx  func(parent context.Context) (context.Context, func())
		want error
	}{
		{"canceled", func(p context.Context) (context.Context, func()) {
			ctx, cancel := context.WithCancel(p)
			return ctx, cancel
		}, context.Canceled},
		{"custom cause", func(p context.Context) (context.Context, func()) {
			ctx, cancel := context.WithCancelCause(p)
			return ctx, func() { cancel(errStop) }
		}, errStop},
		{"deadline", func(p context.Context) (context.Context, func()) {
			ctx, cancel := context.WithTimeout(p, 2*time.Second)
			t.Cleanup(cancel)
			return ctx, nil
		}, context.DeadlineExceeded},
	} {
		t.Run(row.name, func(t *testing.T) {
			tc, pin := testTLS(t)
			a, b := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, nil)
			pair(t, a, b)
			started := make(chan struct{})
			var once sync.Once
			// The handler reads the request and holds its headers back.
			startServer(t, a, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				once.Do(func() { close(started) })
				<-r.Context().Done()
			}))
			tr := transportFor(t, b, a.PublicKey(), pin)
			ctx, end := row.ctx(t.Context())
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/held", nil)
			if err != nil {
				t.Fatal(err)
			}
			type result struct {
				res *http.Response
				err error
			}
			done := make(chan result, 1)
			go func() {
				res, err := tr.RoundTrip(r)
				done <- result{res, err}
			}()
			waitFor(t, started, "the handler receiving the request")
			if end != nil {
				end()
			}
			var got result
			select {
			case got = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("RoundTrip did not return within 10s of its request context ending")
			}
			if got.res != nil {
				_ = got.res.Body.Close()
				t.Fatalf("RoundTrip = status %d, want an error", got.res.StatusCode)
			}
			if !errors.Is(got.err, row.want) {
				t.Errorf("RoundTrip error = %v (%T), want one matching %v", got.err, got.err, row.want)
			}
			if bad := forkTypesIn(got.err); len(bad) > 0 {
				t.Errorf("RoundTrip error %v holds fork types %v", got.err, bad)
			}
		})
	}
}
