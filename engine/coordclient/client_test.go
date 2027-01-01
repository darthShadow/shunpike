package coordclient_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

func tlsFor(srv *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// stub answers registration and netmap requests with one fixed host and records
// what it receives.
type stub struct {
	srv    *httptest.Server
	host   protocol.NodeKey
	netmap protocol.Netmap
	deny   atomic.Bool
	// reply, when set, may refuse a request: a nonzero code answers it with that
	// status and the Retry-After header value (empty for none).
	reply   atomic.Pointer[func(r *http.Request) (code int, retryAfter string)]
	mu      sync.Mutex
	headers map[string][]http.Header
}

func newStub(t *testing.T) *stub {
	t.Helper()
	s := &stub{host: engine.NodePrivateFromBytes(key.NewNode().Raw32()).Public(), headers: map[string][]http.Header{}}
	var disco protocol.DiscoKey
	if _, err := rand.Read(disco[:]); err != nil {
		t.Fatal(err)
	}
	s.netmap = protocol.Netmap{LeaseSeconds: 10, RefreshSeconds: 3, Hosts: []protocol.Host{{
		Label:     "host",
		NodeKey:   s.host,
		DiscoKey:  disco,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")},
	}}}
	s.netmap.Version = protocol.NetmapVersion(s.netmap)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /registration", func(w http.ResponseWriter, r *http.Request) {
		if !s.admit(w, r) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /netmap", func(w http.ResponseWriter, r *http.Request) {
		if !s.admit(w, r) {
			return
		}
		if r.URL.Query().Get("version") == s.netmap.Version {
			select {
			case <-time.After(50 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		_ = json.NewEncoder(w).Encode(s.netmap)
	})
	s.srv = httptest.NewTLSServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stub) admit(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	s.headers[r.URL.Path] = append(s.headers[r.URL.Path], r.Header.Clone())
	s.mu.Unlock()
	if reply := s.reply.Load(); reply != nil {
		if code, retryAfter := (*reply)(r); code != 0 {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			http.Error(w, "refused", code)
			return false
		}
	}
	if s.deny.Load() {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *stub) seen(path string) []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers[path]...)
}

// idleEngine returns an engine whose signaling never connects, so a test sees
// only the client's own requests.
func idleEngine(t *testing.T) *engine.Engine {
	t.Helper()
	e, err := engine.New(t.Context(), engine.Config{
		PrivateKey:    engine.NodePrivateFromBytes(key.NewNode().Raw32()),
		StaticNetwork: true,
		Signaling: &engine.Signaling{Dial: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("signaling disabled")
		}},
	})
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

func waitFor(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %v", what, within)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// cuttable is a dialer whose connections can be cut off from the network: what
// they send and receive from then on is lost and nothing reports it, as for a
// connection made from an address the machine has left.
type cuttable struct {
	mu    sync.Mutex
	conns []*cutConn
}

func (d *cuttable) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conn := &cutConn{Conn: c}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.conns = append(d.conns, conn)
	return conn, nil
}

func (d *cuttable) cut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		c.dead.Store(true)
	}
}

type cutConn struct {
	net.Conn
	dead atomic.Bool
}

func (c *cutConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if err != nil || !c.dead.Load() {
			return n, err
		}
	}
}

func (c *cutConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// A network change leaves the client's connections dead. The engine's rebind
// makes both the held netmap request and the next registration use new ones,
// and a request it interrupts is not reported as failed.
func TestClientLeavesDeadConnectionsOnRebind(t *testing.T) {
	s := newStub(t)
	// A netmap request that names a version stays in flight until the client
	// drops it.
	held := func(r *http.Request) (int, string) {
		if r.URL.Query().Has("version") {
			<-r.Context().Done()
		}
		return 0, ""
	}
	s.reply.Store(&held)
	e := idleEngine(t)
	var mu sync.Mutex
	var failed []coordclient.Result
	result := func(r coordclient.Result) {
		if r.Err != nil {
			mu.Lock()
			defer mu.Unlock()
			failed = append(failed, r)
		}
	}
	var network cuttable
	err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv), DialContext: network.dial, Result: result}, e)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "second netmap request", 5*time.Second, func() bool { return len(s.seen("/netmap")) >= 2 })
	network.cut()
	netmaps, registrations := len(s.seen("/netmap")), len(s.seen("/registration"))
	e.Rebind()
	waitFor(t, "a netmap request after the rebind", 3*time.Second, func() bool { return len(s.seen("/netmap")) > netmaps })
	// The stub asks for a registration every three seconds.
	waitFor(t, "a registration after the rebind", 6*time.Second, func() bool { return len(s.seen("/registration")) > registrations })
	// The interrupted request has been sent again, so a report of it is in.
	mu.Lock()
	defer mu.Unlock()
	if len(failed) > 0 {
		t.Errorf("a clean switch reported failed requests: %+v", failed)
	}
}

func TestClientSendsOnlyGivenHeaders(t *testing.T) {
	s := newStub(t)
	e := idleEngine(t)
	given := http.Header{"X-Credential": {"token-1"}}
	err := coordclient.Run(t.Context(), coordclient.Options{
		BaseURL:   s.srv.URL,
		TLSConfig: tlsFor(s.srv),
		Headers:   func(context.Context) (http.Header, error) { return given.Clone(), nil },
	}, e)
	if err != nil {
		t.Fatal(err)
	}
	// The first netmap answered Run; the held follow-up carries ?version=.
	waitFor(t, "second netmap request", 5*time.Second, func() bool { return len(s.seen("/netmap")) >= 2 })
	for _, path := range []string{"/registration", "/netmap"} {
		seen := s.seen(path)
		if len(seen) == 0 {
			t.Fatalf("no %s request", path)
		}
		for _, h := range seen {
			// The HTTP transport frames the registration body with its length.
			h.Del("Content-Length")
			if !reflect.DeepEqual(h, given) {
				t.Fatalf("%s headers = %v, want exactly %v", path, h, given)
			}
		}
	}
}

func TestClientExpiresOn401(t *testing.T) {
	s := newStub(t)
	e := idleEngine(t)
	err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv)}, e)
	if err != nil {
		t.Fatal(err)
	}
	if !e.IsPeer(s.host) {
		t.Fatal("first netmap did not make the host a peer")
	}
	s.deny.Store(true)
	waitFor(t, "peer expiry after 401", 5*time.Second, func() bool { return !e.IsPeer(s.host) })
}

// pausingContext runs a hook once, at the client's next call of Err or of
// Deadline, or as the netmap worker next starts a wait. The worker calls Err
// before each request and Deadline inside one, before the request reads anything
// that a refusal changes. A wait asks for Done.
type pausingContext struct {
	context.Context
	err, deadline, wait atomic.Pointer[func()]
}

func (c *pausingContext) Err() error {
	if hook := c.err.Swap(nil); hook != nil {
		(*hook)()
	}
	return c.Context.Err()
}

func (c *pausingContext) Deadline() (time.Time, bool) {
	if hook := c.deadline.Swap(nil); hook != nil {
		(*hook)()
	}
	return c.Context.Deadline()
}

func (c *pausingContext) Done() <-chan struct{} {
	if hook := c.wait.Load(); hook != nil && calledByNetmapWait() && c.wait.CompareAndSwap(hook, nil) {
		(*hook)()
	}
	return c.Context.Done()
}

// calledByNetmapWait reports whether the netmap loop is on the stack with no
// request under way, which is where it waits. The other callers of Done are the
// register loop and the context package's work for a request.
func calledByNetmapWait() bool {
	pc := make([]uintptr, 16)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	inLoop := false
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, ".(*client).exchange") {
			return false
		}
		inLoop = inLoop || strings.HasSuffix(frame.Function, ".(*client).netmapLoop")
		if !more {
			return inLoop
		}
	}
}

// A refusal removes the peers. A netmap request that has not yet read the
// refusal context then asks without a version: with one, the service may hold it
// until the view changes. A refusal during a wait does not cut the wait short.
func TestNetmapRequestAfterARefusalNamesNoVersion(t *testing.T) {
	type request struct {
		version string
		at      time.Time
	}
	onErr := func(c *pausingContext) *atomic.Pointer[func()] { return &c.err }
	onDeadline := func(c *pausingContext) *atomic.Pointer[func()] { return &c.deadline }
	onWait := func(c *pausingContext) *atomic.Pointer[func()] { return &c.wait }
	for _, row := range []struct {
		name string
		// After Run's first netmap, the netmap worker stops at the call that hook
		// names, until the refusal has removed the peers.
		hook func(*pausingContext) *atomic.Pointer[func()]
		next int // the number of the netmap request that follows the refusal
		// wait is the least time from the netmap request before that one to it.
		wait time.Duration
		// limited answers the second netmap request with a 429 asking for wait.
		limited bool
		// busy answers the request that follows the refusal with a 429.
		busy bool
	}{
		{name: "before the first poll", hook: onErr, next: 2},
		{name: "inside the next request", hook: onDeadline, next: 2},
		{name: "during an idle wait", hook: onWait, next: 3, wait: time.Second},
		{name: "during a 429 wait", hook: onWait, next: 3, wait: 2 * time.Second, limited: true},
		{name: "before a 429 answer", hook: onWait, next: 3, busy: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			s := newStub(t)
			// Too long a refresh to pass here: only a changed registration
			// registers, so the test chooses when the refusal happens.
			s.netmap.LeaseSeconds, s.netmap.RefreshSeconds = 600, 200
			s.netmap.Version = protocol.NetmapVersion(s.netmap)
			var refuse atomic.Bool
			var mu sync.Mutex
			var requests []request
			reply := func(r *http.Request) (int, string) {
				if r.URL.Path == "/registration" {
					if refuse.Swap(false) {
						return http.StatusForbidden, ""
					}
					return 0, ""
				}
				mu.Lock()
				defer mu.Unlock()
				requests = append(requests, request{r.URL.Query().Get("version"), time.Now()})
				if row.limited && len(requests) == 2 {
					return http.StatusTooManyRequests, strconv.Itoa(int(row.wait / time.Second))
				}
				if row.busy && len(requests) == row.next {
					return http.StatusTooManyRequests, ""
				}
				return 0, ""
			}
			s.reply.Store(&reply)
			seen := func() []request {
				mu.Lock()
				defer mu.Unlock()
				return slices.Clone(requests)
			}
			e := idleEngine(t)
			advertise := func(endpoint string) {
				t.Helper()
				if err := e.SetAdvertisedEndpoints([]netip.AddrPort{netip.MustParseAddrPort(endpoint)}); err != nil {
					t.Fatal(err)
				}
			}
			// The engine's endpoints are settled before Run reads them.
			advertise("203.0.113.9:50000")
			waitFor(t, "the advertised endpoint", 10*time.Second, func() bool {
				reg, err := e.Registration()
				return err == nil && slices.Contains(reg.Endpoints, netip.MustParseAddrPort("203.0.113.9:50000"))
			})

			paused, resume := make(chan struct{}), make(chan struct{})
			pause := func() {
				close(paused)
				select {
				case <-resume:
				case <-t.Context().Done():
				}
			}
			ctx := &pausingContext{Context: t.Context()}
			var reports atomic.Int32
			result := func(r coordclient.Result) {
				if r.Op == "netmap" && reports.Add(1) == 1 {
					row.hook(ctx).Store(&pause)
				}
			}
			if err := coordclient.Run(ctx, coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv), Result: result}, e); err != nil {
				t.Fatal(err)
			}
			within(t, "the client's pause", paused)
			refuse.Store(true)
			advertise("203.0.113.10:50000")
			waitFor(t, "peer expiry after the refusal", 10*time.Second, func() bool { return !e.IsPeer(s.host) })
			before := seen()
			if len(before) != row.next-1 {
				t.Fatalf("setup: %d netmap requests when the peers expired, want %d", len(before), row.next-1)
			}
			last := before[len(before)-1].at
			// A wait that the refusal cut short must still show as short.
			if row.wait > 0 && time.Since(last) >= row.wait/2 {
				t.Fatalf("setup: the peers expired %v into a wait of %v", time.Since(last), row.wait)
			}
			close(resume)

			waitFor(t, "the netmap request after the refusal", 10*time.Second, func() bool { return len(seen()) >= row.next })
			got := seen()[row.next-1]
			if got.version != "" {
				t.Fatalf("the netmap request after the refusal named version %q, want none", got.version)
			}
			if after := got.at.Sub(last); after < row.wait {
				t.Errorf("the refusal cut the wait short: the next request came %v after the one before, want at least %v", after, row.wait)
			}
			answered := row.next // the number of the request that brings the peers back
			if row.busy {
				answered++
				waitFor(t, "the request after the 429", 10*time.Second, func() bool { return len(seen()) >= answered })
				if v := seen()[answered-1].version; v != "" {
					t.Fatalf("with the peers still removed, a request after a 429 named version %q, want none", v)
				}
			}
			waitFor(t, "return of the peers", 10*time.Second, func() bool { return e.IsPeer(s.host) })
			waitFor(t, "the request after the peers returned", 10*time.Second, func() bool { return len(seen()) > answered })
			if v := seen()[answered].version; v != s.netmap.Version {
				t.Errorf("the request after the peers returned named version %q, want %q", v, s.netmap.Version)
			}
		})
	}
}

func TestResultHookSeesFailuresBeforeExpiry(t *testing.T) {
	s := newStub(t)
	// A one-second refresh makes the client register again at once.
	s.netmap.RefreshSeconds = 1
	s.netmap.Version = protocol.NetmapVersion(s.netmap)
	var registrations, netmaps atomic.Int32
	reply := func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/registration":
			if registrations.Add(1) > 1 {
				return http.StatusUnauthorized, ""
			}
		case "/netmap":
			if netmaps.Add(1) > 1 {
				return http.StatusServiceUnavailable, "7"
			}
		}
		return 0, ""
	}
	s.reply.Store(&reply)
	e := idleEngine(t)
	type report struct {
		op         string
		code       int
		failed     bool
		retryAfter time.Duration
	}
	var mu sync.Mutex
	seen := map[report]bool{}
	var unexpected []report
	var firstRegisterFailure, peerHeldAtIt bool
	want := []report{
		{op: "register", code: http.StatusNoContent},
		{op: "netmap", code: http.StatusOK},
		{op: "register", code: http.StatusUnauthorized, failed: true},
		{op: "netmap", code: http.StatusServiceUnavailable, failed: true, retryAfter: 7 * time.Second},
	}
	result := func(r coordclient.Result) {
		mu.Lock()
		defer mu.Unlock()
		got := report{r.Op, r.Code, r.Err != nil, r.RetryAfter}
		if !slices.Contains(want, got) {
			unexpected = append(unexpected, got)
		}
		if r.Op == "register" && r.Err != nil && !firstRegisterFailure {
			firstRegisterFailure, peerHeldAtIt = true, e.IsPeer(s.host)
		}
		seen[got] = true
	}
	err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv), Result: result}, e)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "every result", 10*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return !slices.ContainsFunc(want, func(w report) bool { return !seen[w] })
	})
	mu.Lock()
	defer mu.Unlock()
	if len(unexpected) > 0 {
		t.Errorf("hook saw %v, want only %v", unexpected, want)
	}
	if !peerHeldAtIt {
		t.Error("the hook ran after the 401 had expired the engine's peers, want before")
	}
}

// The engine refuses itself as a peer, and with it the whole set, so the client
// leaves its own key out of the hosts a netmap lists.
func TestClientSkipsItsOwnNodeKey(t *testing.T) {
	s := newStub(t)
	e := idleEngine(t)
	self := s.netmap.Hosts[0]
	self.Label, self.NodeKey = "self", e.PublicKey()
	self.DiscoKey[0] ^= 1
	s.netmap.Hosts = append(s.netmap.Hosts, self)
	s.netmap.Version = protocol.NetmapVersion(s.netmap)
	if err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv)}, e); err != nil {
		t.Fatal(err)
	}
	if !e.IsPeer(s.host) {
		t.Fatal("the other host of the netmap is no peer")
	}
}

// The credential headers reach the service BaseURL names, over HTTPS, and
// nowhere else; a request with no credential is not sent.
func TestClientKeepsCredentialsAtTheService(t *testing.T) {
	var reached atomic.Int32
	count := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	elsewhere := httptest.NewTLSServer(count)
	defer elsewhere.Close()
	plain := httptest.NewServer(count)
	defer plain.Close()
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()
	noCredential := errors.New("no credential")
	given := func(context.Context) (http.Header, error) { return http.Header{"X-Credential": {"token-1"}}, nil }
	for _, row := range []struct {
		name    string
		url     string
		headers func(context.Context) (http.Header, error)
		want    error // nil: any error
		codes   []int // the codes of the reported results, in order
	}{
		{"a redirect", redirecting.URL, given, nil, []int{http.StatusTemporaryRedirect}},
		{"an http URL", plain.URL, given, nil, nil},
		{"a headers error", elsewhere.URL, func(context.Context) (http.Header, error) { return nil, noCredential }, noCredential, []int{0}},
	} {
		t.Run(row.name, func(t *testing.T) {
			// A failing Run starts no worker, so only its own goroutine reports.
			var codes []int
			result := func(r coordclient.Result) { codes = append(codes, r.Code) }
			// The test servers share one certificate.
			err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: row.url, TLSConfig: tlsFor(redirecting), Headers: row.headers, Result: result}, idleEngine(t))
			if err == nil || (row.want != nil && !errors.Is(err, row.want)) {
				t.Errorf("Run = %v, want an error", err)
			}
			if !slices.Equal(codes, row.codes) {
				t.Errorf("reported codes = %v, want %v", codes, row.codes)
			}
			if n := reached.Swap(0); n != 0 {
				t.Errorf("%d requests left for another place", n)
			}
		})
	}
}

// The client speaks HTTP/1.1 to a service that offers HTTP/2. With no TLSConfig
// and no DialContext a Go transport would otherwise take HTTP/2.
func TestClientSpeaksHTTP11(t *testing.T) {
	for _, row := range []struct {
		name string
		tls  func(t *testing.T, srv *httptest.Server) *tls.Config
	}{
		{"the platform's TLS settings", func(t *testing.T, srv *httptest.Server) *tls.Config {
			if runtime.GOOS != "linux" {
				t.Skip("only Linux reads the test server's root from SSL_CERT_FILE")
			}
			roots := filepath.Join(t.TempDir(), "roots.pem")
			if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SSL_CERT_FILE", roots)
			return nil
		}},
		{"a TLSConfig that offers h2", func(_ *testing.T, srv *httptest.Server) *tls.Config {
			c := tlsFor(srv)
			c.NextProtos = []string{"h2", "http/1.1"}
			return c
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newStub(t)
			var netmaps, above atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 1 {
					above.Add(1)
				}
				if r.URL.Path == "/netmap" {
					netmaps.Add(1)
				}
				s.srv.Config.Handler.ServeHTTP(w, r)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer func() {
				srv.CloseClientConnections()
				srv.Close()
			}()
			if err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: srv.URL, TLSConfig: row.tls(t, srv)}, idleEngine(t)); err != nil {
				t.Fatal(err)
			}
			if netmaps.Load() == 0 || above.Load() != 0 {
				t.Fatalf("netmap requests = %d, requests above HTTP/1 = %d", netmaps.Load(), above.Load())
			}
		})
	}
}
