package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// upstream is a fake round tripper that records every request it gets.
type upstream struct {
	mu    sync.Mutex
	calls []*http.Request
	fn    func(*http.Request) (*http.Response, error)
}

func (u *upstream) RoundTrip(r *http.Request) (*http.Response, error) {
	u.mu.Lock()
	u.calls = append(u.calls, r)
	u.mu.Unlock()
	return u.fn(r)
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.calls)
}

func reply(r *http.Request, code int, body string, kv ...string) (*http.Response, error) {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func newGateway(t *testing.T, up *upstream, mod func(*Config)) *Gateway {
	t.Helper()
	c := Config{Transport: func() (http.RoundTripper, error) { return up, nil }}
	if mod != nil {
		mod(&c)
	}
	g := New(c)
	t.Cleanup(g.Stop)
	return g
}

// open stages s and activates it at once, as a caller with nothing to check in
// between does, and returns the route's URLs.
func open(g *Gateway, s Spec) ([]string, error) {
	st, err := g.Stage(s)
	if err != nil {
		return nil, err
	}
	if err := g.Activate(st); err != nil {
		return nil, err
	}
	return st.URLs, nil
}

// do serves a request for the URL open returned, at the handler seam.
func do(g *Gateway, method, target string, hdr http.Header) *httptest.ResponseRecorder {
	u, err := url.Parse(target)
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequest(method, u.RequestURI(), nil)
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// raw serves a request whose request line is exactly path.
func raw(g *Gateway, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func tokenOf(t *testing.T, target string) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	rest := strings.TrimPrefix(u.Path, "/d/")
	tok, _, _ := strings.Cut(rest, "/")
	return tok
}

func TestOpenReturnsLoopbackURLs(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "") }}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{
		{Path: "/files/42"},
		{Path: "/sub/1", Query: QueryExact, RawQuery: "a=1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 2 || !strings.HasPrefix(urls[0], "http://127.0.0.1:") || !strings.HasSuffix(urls[0], "/files/42") {
		t.Fatalf("urls = %v", urls)
	}
	if !strings.HasSuffix(urls[1], "/sub/1?a=1") {
		t.Fatalf("exact-query url = %q", urls[1])
	}
	if tok := tokenOf(t, urls[0]); len(tok) != 32 {
		t.Fatalf("token %q is not 128 bits of hex", tok)
	}
}

func TestOpenRefusesNonCanonicalResources(t *testing.T) {
	g := newGateway(t, &upstream{}, nil)
	for _, p := range []string{"", "files", "/a/../b", "/a//b", "/a/", "/a?x=1"} {
		if _, err := open(g, Spec{ID: "x", Host: "h", Resources: []Resource{{Path: p}}}); err == nil {
			t.Errorf("Open accepted resource path %q", p)
		}
	}
}

// Every request outside a route's scope ends locally and reaches no upstream.
func TestScopeMissesReachNoUpstream(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "media") }}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{
		{Path: "/files/42"},
		{Path: "/hls/s1/segment", Child: true},
		{Path: "/sub/1", Query: QueryIdentity, RawQuery: "lang=en&n=2", Extra: []string{"position"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	tok := tokenOf(t, urls[0])
	prefix := "/d/" + tok
	cases := []struct {
		name, method, target string
	}{
		{"unknown token", "GET", "/d/" + strings.Repeat("0", 32) + "/files/42"},
		{"wrong method", "POST", prefix + "/files/42"},
		{"path outside the route", "GET", prefix + "/files/43"},
		{"sibling directory", "GET", prefix + "/files"},
		{"encoded slash", "GET", prefix + "/files%2F42"},
		{"dot segments", "GET", prefix + "/files/../files/42"},
		{"double slash", "GET", prefix + "//files/42"},
		{"trailing slash", "GET", prefix + "/files/42/"},
		{"no token", "GET", "/d//files/42"},
		{"no prefix", "GET", "/files/42"},
		{"two segments under a child resource", "GET", prefix + "/hls/s1/segment/a/b"},
		{"the child directory itself", "GET", prefix + "/hls/s1/segment"},
		{"a changed identity parameter", "GET", prefix + "/sub/1?lang=fr&n=2"},
		{"a missing identity parameter", "GET", prefix + "/sub/1?lang=en"},
		{"an extra parameter that is not allowed", "GET", prefix + "/sub/1?lang=en&n=2&token=x"},
	}
	for _, c := range cases {
		rec := raw(g, c.method, c.target)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", c.name, rec.Code)
		}
	}
	if n := up.count(); n != 0 {
		t.Fatalf("%d upstream requests for requests outside the scope, want 0", n)
	}
	// The same route serves what is in scope.
	for _, target := range []string{
		prefix + "/files/42",
		prefix + "/hls/s1/segment/seg-001.ts?x=1",
		prefix + "/sub/1?lang=en&n=2&position=4",
	} {
		if rec := raw(g, "GET", target); rec.Code != 200 {
			t.Errorf("%s: status %d, want 200", target, rec.Code)
		}
	}
	if rec := raw(g, "HEAD", prefix+"/files/42"); rec.Code != 200 {
		t.Errorf("HEAD: status %d, want 200", rec.Code)
	}
}

func TestClosedAndReplacedTokensGet404(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "x") }}
	g := newGateway(t, up, nil)
	spec := Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}}
	first, err := open(g, spec)
	if err != nil {
		t.Fatal(err)
	}
	second, err := open(g, spec)
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", first[0], nil); rec.Code != 404 {
		t.Fatalf("replaced token: status %d, want 404", rec.Code)
	}
	if rec := do(g, "GET", second[0], nil); rec.Code != 200 {
		t.Fatalf("current token: status %d, want 200", rec.Code)
	}
	g.Close(RouteRef{ID: "p1"})
	if rec := do(g, "GET", second[0], nil); rec.Code != 404 {
		t.Fatalf("closed token: status %d, want 404", rec.Code)
	}
}

func TestOneShotAllowsOneGet(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "probe") }}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", Query: QueryExact, RawQuery: "size=1", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "HEAD", urls[0], nil); rec.Code != 404 {
		t.Fatalf("HEAD on a one-shot resource: status %d, want 404", rec.Code)
	}
	if rec := do(g, "GET", urls[0], nil); rec.Code != 200 {
		t.Fatalf("first GET: status %d, want 200", rec.Code)
	}
	if rec := do(g, "GET", urls[0], nil); rec.Code != 404 {
		t.Fatalf("second GET: status %d, want 404", rec.Code)
	}
	if n := up.count(); n != 1 {
		t.Fatalf("%d upstream requests, want 1", n)
	}
}

func TestOneShotExpires(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "probe") }}
	var now atomic.Int64
	g := newGateway(t, up, func(c *Config) { c.Now = func() time.Time { return time.Unix(0, now.Load()) } })
	urls, err := open(g, Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	now.Store(int64(OneShotLife))
	if rec := do(g, "GET", urls[0], nil); rec.Code != 404 {
		t.Fatalf("GET after %v: status %d, want 404", OneShotLife, rec.Code)
	}
	if up.count() != 0 {
		t.Fatal("an expired one-shot route reached upstream")
	}
}

func TestForwardsTheCheckedRequest(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		return reply(r, 206, "0123456789", "Content-Range", "bytes 0-9/100", "Connection", "x-hop", "X-Hop", "1", "Keep-Alive", "timeout=5", "X-Reply", "kept")
	}}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test:8443", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	rec := do(g, "GET", urls[0]+"?st=abc", http.Header{
		"Authorization": {"Bearer secret"}, "Range": {"bytes=0-9"}, "Connection": {"close, x-client-hop"}, "X-Client-Hop": {"1"}, "Te": {"trailers"},
	})
	if rec.Code != 206 || rec.Body.String() != "0123456789" {
		t.Fatalf("response %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Hop") != "" || rec.Header().Get("Keep-Alive") != "" || rec.Header().Get("Connection") != "" {
		t.Fatalf("hop-by-hop headers passed to the player: %v", rec.Header())
	}
	if rec.Header().Get("X-Reply") != "kept" || rec.Header().Get("Content-Range") != "bytes 0-9/100" {
		t.Fatalf("end-to-end response headers lost: %v", rec.Header())
	}
	if up.count() != 1 {
		t.Fatalf("%d upstream requests, want 1", up.count())
	}
	got := up.calls[0]
	if got.URL.Scheme != "https" || got.URL.Host != "files.test:8443" || got.URL.Path != "/files/42" || got.URL.RawQuery != "st=abc" {
		t.Fatalf("upstream URL = %s", got.URL)
	}
	if got.Host != "files.test:8443" {
		t.Fatalf("upstream Host = %q, want the logical host", got.Host)
	}
	if got.Header.Get("Range") != "bytes=0-9" {
		t.Fatalf("end-to-end request headers lost: %v", got.Header)
	}
	if got.Header.Get("Authorization") != "" {
		t.Fatalf("the player's Authorization reached upstream: %v", got.Header)
	}
	if got.Header.Get("X-Client-Hop") != "" || got.Header.Get("Te") != "" || got.Header.Get("Connection") != "" {
		t.Fatalf("hop-by-hop request headers reached upstream: %v", got.Header)
	}
}

func TestRedirectBecomesBadGatewayAndNotModifiedPasses(t *testing.T) {
	status := 307
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		return reply(r, status, "", "Location", "https://elsewhere.test/x", "Etag", "\"v1\"")
	}}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		status = code
		rec := do(g, "GET", urls[0], http.Header{"Authorization": {"Bearer secret"}})
		if rec.Code != http.StatusBadGateway || rec.Header().Get("Location") != "" {
			t.Fatalf("upstream %d: status %d Location %q, want a local 502", code, rec.Code, rec.Header().Get("Location"))
		}
	}
	if up.count() != 5 {
		t.Fatalf("%d upstream requests, want one per redirect and none after", up.count())
	}
	status = 304
	rec := do(g, "GET", urls[0], nil)
	if rec.Code != 304 || rec.Header().Get("Location") != "" || rec.Header().Get("Etag") != "\"v1\"" {
		t.Fatalf("304: status %d Location %q Etag %q, want 304 without Location", rec.Code, rec.Header().Get("Location"), rec.Header().Get("Etag"))
	}
}

func TestMisdirectedPassesAndNotifies(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 421, "wrong host") }}
	var got []string
	g := newGateway(t, up, func(c *Config) { c.Hooks.Misdirected = func(ref RouteRef) { got = append(got, ref.ID) } })
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	rec := do(g, "GET", urls[0], nil)
	if rec.Code != 421 || rec.Body.String() != "wrong host" {
		t.Fatalf("response %d %q, want the 421 to pass", rec.Code, rec.Body.String())
	}
	if len(got) != 1 || got[0] != "p1" {
		t.Fatalf("misdirected hook calls = %v", got)
	}
}

// Neither the logs nor the 502 body hold a token, a header value or a query.
func TestFailureHoldsNoSecrets(t *testing.T) {
	const secretQuery = "st=SECRETQUERYVALUE"
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		inner := errors.New("dial https://files.test/files/42?" + secretQuery + " failed: refused")
		return nil, &url.Error{Op: "Get", URL: "https://files.test/files/42?" + secretQuery, Err: inner}
	}}
	var logs bytes.Buffer
	g := newGateway(t, up, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	token := tokenOf(t, urls[0])
	rec := do(g, "GET", urls[0]+"?"+secretQuery, http.Header{"Authorization": {"Bearer HEADERSECRETVALUE"}})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", rec.Code)
	}
	all := logs.String() + rec.Body.String()
	for _, secret := range []string{token, "SECRETQUERYVALUE", "HEADERSECRETVALUE", "st="} {
		if strings.Contains(all, secret) {
			t.Fatalf("log or body holds %q:\n%s", secret, all)
		}
	}
	if logs.Len() == 0 {
		t.Fatal("the failure was not logged at all")
	}
}

// The port belongs to the gateway, not to an engine generation: a new upstream
// serves the same URL.
func TestPortSurvivesAnUpstreamSwap(t *testing.T) {
	first := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "one") }}
	second := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "two") }}
	var cur atomic.Pointer[upstream]
	cur.Store(first)
	g := New(Config{Transport: func() (http.RoundTripper, error) { return cur.Load(), nil }})
	t.Cleanup(g.Stop)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	addr := g.Addr()
	if body := do(g, "GET", urls[0], nil).Body.String(); body != "one" {
		t.Fatalf("body %q", body)
	}
	cur.Store(second)
	if body := do(g, "GET", urls[0], nil).Body.String(); body != "two" {
		t.Fatalf("body after the swap %q", body)
	}
	if g.Addr() != addr {
		t.Fatalf("port changed from %s to %s", addr, g.Addr())
	}
}

func TestShutdownRevokesEveryTokenAndRebindsOnResume(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "x") }}
	g := newGateway(t, up, nil)
	spec := func(id string) Spec { return Spec{ID: id, Host: "files.test", Resources: []Resource{{Path: "/" + id}}} }
	a, _ := open(g, spec("a"))
	b, _ := open(g, spec("b"))
	g.Shutdown()
	if g.Addr() != "" {
		t.Fatal("the listener is still bound after Shutdown")
	}
	for _, u := range []string{a[0], b[0]} {
		if rec := do(g, "GET", u, nil); rec.Code != 404 {
			t.Fatalf("revoked token: status %d, want 404", rec.Code)
		}
	}
	if _, err := open(g, spec("a")); !errors.Is(err, ErrSuspended) {
		t.Fatalf("Open while suspended: err = %v, want ErrSuspended", err)
	}
	if g.Addr() != "" {
		t.Fatal("Open bound a listener while suspended")
	}
	g.Resume()
	c, err := open(g, spec("a"))
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", c[0], nil); rec.Code != 200 {
		t.Fatalf("route reopened after Resume: status %d, want 200", rec.Code)
	}
}

// A one-shot route that ended with its request leaves no listener behind.
func TestEndedOneShotReleasesTheListener(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "probe") }}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", urls[0], nil); rec.Code != 200 {
		t.Fatalf("GET: status %d, want 200", rec.Code)
	}
	if g.Has("probe") || g.Addr() != "" {
		t.Fatalf("after the GET: route open %v, listener %q; want neither", g.Has("probe"), g.Addr())
	}
}

// A one-shot route nobody fetched ends when its life does, at the next sweep.
func TestSweepEndsAnUnfetchedOneShotAndReleasesTheListener(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "probe") }}
	var now atomic.Int64
	g := newGateway(t, up, func(c *Config) { c.Now = func() time.Time { return time.Unix(0, now.Load()) } })
	if _, err := open(g, Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := open(g, Spec{ID: "plan", Host: "files.test", Resources: []Resource{{Path: "/plan"}}}); err != nil {
		t.Fatal(err)
	}
	g.Sweep()
	if !g.Has("probe") {
		t.Fatal("a sweep before the life ended revoked the probe")
	}
	now.Store(int64(OneShotLife))
	g.Sweep()
	if g.Has("probe") || !g.Has("plan") || g.Addr() == "" {
		t.Fatalf("after the life: probe open %v, plan open %v, listener %q; want the plan only", g.Has("probe"), g.Has("plan"), g.Addr())
	}
	g.Close(RouteRef{ID: "plan"})
	if g.Addr() != "" {
		t.Fatal("the listener stayed bound with no route open")
	}
	if _, err := open(g, Spec{ID: "probe2", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}}); err != nil {
		t.Fatal(err)
	}
	now.Store(int64(3 * OneShotLife))
	g.Sweep()
	if g.Addr() != "" {
		t.Fatal("a sweep left the listener of an expired probe bound")
	}
}

// A request after the life ended is refused without cancelling the request that
// claimed the route.
func TestLateRequestDoesNotCancelTheClaimedOne(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		close(entered)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		return reply(r, 200, "probe")
	}}
	var now atomic.Int64
	g := newGateway(t, up, func(c *Config) { c.Now = func() time.Time { return time.Unix(0, now.Load()) } })
	urls, err := open(g, Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() { done <- do(g, "GET", urls[0], nil).Code }()
	<-entered
	now.Store(int64(OneShotLife))
	if rec := do(g, "GET", urls[0], nil); rec.Code != 404 {
		t.Fatalf("late second request: status %d, want 404", rec.Code)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("claimed request: status %d, want 200", code)
	}
}

// A request that claimed its probe and is still reading when the probe's life
// ends is cancelled by the next Sweep, not left to finish.
func TestSweepEndsAClaimedProbeAtItsLife(t *testing.T) {
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-r.Context().Done()
		close(cancelled)
		return nil, r.Context().Err()
	}}
	var now atomic.Int64
	g := newGateway(t, up, func(c *Config) { c.Now = func() time.Time { return time.Unix(0, now.Load()) } })
	urls, err := open(g, Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { do(g, "GET", urls[0], nil); close(done) }()
	<-entered
	now.Store(int64(OneShotLife))
	g.Sweep()
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("a sweep at the probe's life left its claimed request reading")
	}
	<-done
}

// The end of an old route does not take the route that replaced it under the
// same ID.
func TestReplacedRouteSurvivesTheEndOfTheOldOne(t *testing.T) {
	entered := make(chan struct{})
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/old" {
			close(entered)
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		return reply(r, 200, "new")
	}}
	g := newGateway(t, up, nil)
	old, err := open(g, Spec{ID: "p", Host: "files.test", Resources: []Resource{{Path: "/old", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { do(g, "GET", old[0], nil); close(done) }()
	<-entered
	if _, err := open(g, Spec{ID: "p", Host: "files.test", Resources: []Resource{{Path: "/new"}}}); err != nil {
		t.Fatal(err)
	}
	<-done
	if !g.Has("p") {
		t.Fatal("the old route's end revoked the route that replaced it")
	}
}

func TestListenerClosesWhenTheLastRouteCloses(t *testing.T) {
	entered, closed, stopped, release := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var g *Gateway
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/held" {
			close(entered)
			<-closed
			g.Stop()
			close(stopped)
			<-release
		}
		return reply(r, 200, "x")
	}}
	g = newGateway(t, up, nil)
	t.Cleanup(func() { close(release) })
	if _, err := open(g, Spec{ID: "a", Host: "files.test", Resources: []Resource{{Path: "/a"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := open(g, Spec{ID: "b", Host: "files.test", Resources: []Resource{{Path: "/b"}}}); err != nil {
		t.Fatal(err)
	}
	g.Close(RouteRef{ID: "a"})
	if g.Addr() == "" {
		t.Fatal("the listener closed while a route was open")
	}
	g.Close(RouteRef{ID: "b"})
	if g.Addr() != "" {
		t.Fatal("the listener stayed bound with no route open")
	}

	// A request still being served when the last route closes is left to drain.
	// Stop cuts the drain and returns, even when that request is its caller.
	urls, err := open(g, Spec{ID: "c", Host: "files.test", Resources: []Resource{{Path: "/held"}}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(urls[0])
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", u.RequestURI(), u.Host); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(streamWait):
		t.Fatal("the held request never reached upstream")
	}
	g.Close(RouteRef{ID: "c"})
	close(closed)
	select {
	case <-stopped:
	case <-time.After(drainTime / 2):
		t.Fatal("Stop waited out the drain")
	}
	if err := conn.SetReadDeadline(time.Now().Add(drainTime / 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read after Stop = %v, want a closed connection", err)
	}
}

func TestStopRefusesLaterOpens(t *testing.T) {
	g := New(Config{Transport: func() (http.RoundTripper, error) { return nil, errors.New("none") }})
	g.Stop()
	if _, err := open(g, Spec{ID: "a", Host: "h", Resources: []Resource{{Path: "/a"}}}); err == nil {
		t.Fatal("Open succeeded after Stop")
	}
}

func TestStalledCountsOnlyTimeWaitingForUpstream(t *testing.T) {
	entered := make(chan struct{})
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-r.Context().Done()
		return nil, r.Context().Err()
	}}
	var now atomic.Int64
	now.Store(int64(time.Hour)) // a zero instant reads as "not waiting"
	g := newGateway(t, up, func(c *Config) { c.Now = func() time.Time { return time.Unix(0, now.Load()) } })
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- do(g, "GET", urls[0], nil) }()
	<-entered
	window := time.Second
	if g.Stalled("p1", time.Unix(0, now.Load()).Add(window-time.Millisecond), window) {
		t.Fatal("stalled before the window ended")
	}
	if !g.Stalled("p1", time.Unix(0, now.Load()).Add(window), window) {
		t.Fatal("not stalled after the window")
	}
	if n := g.Cancel(RouteRef{ID: "p1", Serial: 9}); n != 0 {
		t.Fatalf("Cancel of another serial canceled %d requests, want 0", n)
	}
	if n := g.Cancel(RouteRef{ID: "p1"}); n != 1 {
		t.Fatalf("Cancel canceled %d requests, want 1", n)
	}
	if rec := <-done; rec.Code != http.StatusBadGateway {
		t.Fatalf("canceled request: status %d, want 502", rec.Code)
	}
	if g.Stalled("p1", time.Unix(0, now.Load()).Add(time.Hour), window) {
		t.Fatal("a finished request still counts as stalled")
	}
}

func TestMeterWindows(t *testing.T) {
	m := meter{window: 2 * time.Second}
	if _, done := m.observe(1000, time.Second); done {
		t.Fatal("window done after half its read time")
	}
	kbps, done := m.observe(1000, time.Second)
	if !done || kbps != 8 {
		t.Fatalf("window = %d kbps done=%v, want 8 kbps (2000 bytes over 2 s)", kbps, done)
	}
	if _, done := m.observe(1000, time.Second); done {
		t.Fatal("the next window did not start empty")
	}
}

// clockBody is a response body whose reads take fake time: each read that
// returns data advances clock by cost.
type clockBody struct {
	r     io.Reader
	clock *atomic.Int64
	cost  time.Duration
}

func (b *clockBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if n > 0 {
		b.clock.Add(int64(b.cost))
	}
	return n, err
}

func (b *clockBody) Close() error { return nil }

// A player that ranges through a file sends many short requests, none of which
// is long enough to fill a window by itself. The window must span them.
func TestMeterWindowSpansShortRequests(t *testing.T) {
	var clock atomic.Int64
	clock.Store(int64(time.Hour))
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		body := &clockBody{r: bytes.NewReader(make([]byte, 1000)), clock: &clock, cost: 600 * time.Millisecond}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body, Request: r}, nil
	}}
	var got []int64
	g := newGateway(t, up, func(c *Config) {
		c.Now = func() time.Time { return time.Unix(0, clock.Load()) }
		c.Window = 2 * time.Second
		c.Hooks.Window = func(_ RouteRef, kbps int64, _ Totals) { got = append(got, kbps) }
	})
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}, Meter: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		do(g, "GET", urls[0], nil)
		if len(got) != 0 {
			t.Fatalf("a window completed after %d requests, 1.8 s of read time", i+1)
		}
	}
	do(g, "GET", urls[0], nil)
	// 4000 bytes over 2.4 s of read time.
	if len(got) != 1 || got[0] != 13 {
		t.Fatalf("windows = %v, want one of 13 kbps", got)
	}
}

// gatedBody serves two chunks of 1000 bytes, each read waiting for its release.
type gatedBody struct {
	entered chan<- struct{}
	release <-chan struct{}
	reads   int
}

func (b *gatedBody) Read(p []byte) (int, error) {
	if b.reads == 2 {
		return 0, io.EOF
	}
	b.entered <- struct{}{}
	<-b.release
	b.reads++
	return copy(p, make([]byte, 1000)), nil
}

func (b *gatedBody) Close() error { return nil }

// Parallel range requests read the same wall time, so their waits count once.
func TestMeterCountsOverlappingRequestsOnce(t *testing.T) {
	var clock atomic.Int64
	clock.Store(int64(time.Hour))
	entered := make(chan struct{}, 4)
	release := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	var next atomic.Int32
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		body := &gatedBody{entered: entered, release: release[next.Add(1)-1]}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body, Request: r}, nil
	}}
	windows := make(chan int64, 4)
	ats := make(chan Totals, 4)
	g := newGateway(t, up, func(c *Config) {
		c.Now = func() time.Time { return time.Unix(0, clock.Load()) }
		c.Window = 2 * time.Second
		c.Hooks.Window = func(_ RouteRef, kbps int64, at Totals) { windows <- kbps; ats <- at }
	})
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}, Meter: true})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 2)
	for range 2 {
		go func() { do(g, "GET", urls[0], nil); done <- struct{}{} }()
		<-entered // one request at a time, so release[0] is the first to arrive
	}
	advance := func(d time.Duration) { clock.Add(int64(d)) }
	step := func(i int) {
		t.Helper()
		release[i] <- struct{}{}
		<-entered // the request's next read began
	}
	advance(time.Second)
	step(0)
	step(1)
	select {
	case kbps := <-windows:
		t.Fatalf("two overlapping 1 s reads completed a 2 s window at %d kbps", kbps)
	default:
	}
	advance(time.Second)
	release[0] <- struct{}{}
	<-done // the first handler ran its window hook before it returned
	// 3000 bytes over 2 s of wall time.
	select {
	case kbps := <-windows:
		if kbps != 12 {
			t.Fatalf("window = %d kbps, want 12", kbps)
		}
	default:
		t.Fatal("no window after 2 s of wall time")
	}
	// The window's totals count the overlapping reads' wall time once, and equal
	// what Totals reports while no read has landed since.
	at := <-ats
	if want := (Totals{Bytes: 3000, Read: 2 * time.Second}); at != want {
		t.Fatalf("window totals = %+v, want %+v", at, want)
	}
	if now, ok := g.Totals(RouteRef{ID: "p1"}); !ok || now != at {
		t.Fatalf("Totals = %+v, %v, want the window's %+v", now, ok, at)
	}
	release[1] <- struct{}{}
	<-done
	select {
	case kbps := <-windows:
		t.Fatalf("a second window of %d kbps completed", kbps)
	default:
	}
}

func TestMeteredRouteReportsWindows(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		return reply(r, 200, strings.Repeat("a", 100000))
	}}
	var step atomic.Int64
	var got []int64
	g := newGateway(t, up, func(c *Config) {
		// Every read of the body takes one second of fake time.
		c.Now = func() time.Time { return time.Unix(0, step.Add(int64(500*time.Millisecond))) }
		c.Window = time.Second
		c.Hooks.Window = func(_ RouteRef, kbps int64, _ Totals) { got = append(got, kbps) }
	})
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/files/42"}}, Meter: true})
	if err != nil {
		t.Fatal(err)
	}
	do(g, "GET", urls[0], nil)
	if len(got) == 0 {
		t.Fatal("a metered route reported no window")
	}
	unmetered, err := open(g, Spec{ID: "p2", Host: "files.test", Resources: []Resource{{Path: "/files/43"}}})
	if err != nil {
		t.Fatal(err)
	}
	before := len(got)
	do(g, "GET", unmetered[0], nil)
	if len(got) != before {
		t.Fatal("a route opened without Meter reported a window")
	}
}

// A request that the player already canceled is not an upstream failure, even
// when no engine runs to take it.
func TestNoUpstreamFailureHonorsACanceledRequest(t *testing.T) {
	var failed []RouteRef
	g := newGateway(t, &upstream{}, func(c *Config) {
		c.Transport = func() (http.RoundTripper, error) { return nil, errors.New("no engine is running") }
		c.Hooks.Failed = func(ref RouteRef) { failed = append(failed, ref) }
	})
	urls, err := open(g, Spec{ID: "p1", Serial: 7, Host: "files.test", Resources: []Resource{{Path: "/files/42"}}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(urls[0])
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil).WithContext(canceled))
	if rec.Code != http.StatusBadGateway || len(failed) != 0 {
		t.Fatalf("canceled request: status %d, failures %v; want 502 and none", rec.Code, failed)
	}
	if rec := do(g, "GET", urls[0], nil); rec.Code != http.StatusBadGateway || len(failed) != 1 || failed[0] != (RouteRef{ID: "p1", Serial: 7}) {
		t.Fatalf("live request: status %d, failures %v; want 502 and one for p1 serial 7", rec.Code, failed)
	}
}

// A route's window is read time the Client can change while the route is open: a
// longer one extends the window now filling, a shorter one closes it at the next
// read. A ref that names another generation of the route reaches nothing.
func TestSetWindowResizesTheWindowNowFilling(t *testing.T) {
	var clock atomic.Int64
	clock.Store(int64(time.Hour))
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		body := &clockBody{r: bytes.NewReader(make([]byte, 1000)), clock: &clock, cost: 600 * time.Millisecond}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body, Request: r}, nil
	}}
	var got []int64
	g := newGateway(t, up, func(c *Config) {
		c.Now = func() time.Time { return time.Unix(0, clock.Load()) }
		c.Window = 2 * time.Second
		c.Hooks.Window = func(_ RouteRef, kbps int64, _ Totals) { got = append(got, kbps) }
	})
	urls, err := open(g, Spec{ID: "p1", Serial: 7, Host: "files.test", Resources: []Resource{{Path: "/files/42"}}, Meter: true})
	if err != nil {
		t.Fatal(err)
	}
	ref, other := RouteRef{ID: "p1", Serial: 7}, RouteRef{ID: "p1", Serial: 8}
	get := func(n int) {
		for range n {
			do(g, "GET", urls[0], nil)
		}
	}

	if _, ok := g.Totals(other); ok {
		t.Fatal("Totals answered for another generation of the route")
	}
	g.SetWindow(other, time.Millisecond) // reaches nothing
	get(2)                               // 1.2 s of read time
	if len(got) != 0 {
		t.Fatalf("windows = %v after 1.2 s of a 2 s window", got)
	}

	g.SetWindow(ref, 3*time.Second)
	get(2) // 2.4 s: a 2 s window would have closed at the fourth read
	if len(got) != 0 {
		t.Fatalf("windows = %v: the longer window did not extend the one filling", got)
	}
	get(1) // 3.0 s, 5000 bytes
	if len(got) != 1 || got[0] != 13 {
		t.Fatalf("windows = %v, want one of 13 kbps", got)
	}

	get(1)                                 // 0.6 s into the next window
	g.SetWindow(ref, 500*time.Millisecond) // already full
	if len(got) != 1 {
		t.Fatalf("windows = %v: shrinking closed the window before a read", got)
	}
	get(1)
	if len(got) != 2 {
		t.Fatalf("windows = %v, want the shorter window to close at the next read", got)
	}
	if at, ok := g.Totals(ref); !ok || at.Bytes != 7000 || at.Read != 4200*time.Millisecond {
		t.Fatalf("Totals = %+v, %v, want 7000 bytes over 4.2 s", at, ok)
	}
}

// pacedBody is a response body of reads chunks of chunk bytes, each of which
// takes step on clock, and which then ends with end.
type pacedBody struct {
	clock        *atomic.Int64
	step         time.Duration
	reads, chunk int
	end          error
}

func (b *pacedBody) Read([]byte) (int, error) {
	if b.reads == 0 {
		return 0, b.end
	}
	b.reads--
	b.clock.Add(int64(b.step))
	return b.chunk, nil
}

func (b *pacedBody) Close() error { return nil }

// A request's playback reading is what it has read over the time since it left:
// as each of its first five seconds passes, and at an end within them.
func TestPlaybackReadings(t *testing.T) {
	const chunk = 32 << 10
	type reading struct {
		bps   int64
		after time.Duration // from the request's start
	}
	for _, row := range []struct {
		name    string
		method  string
		status  int
		oneShot bool
		wait    time.Duration // what upstream takes to answer
		body    pacedBody
		want    []reading
	}{
		{"a mark each second to the fifth", http.MethodGet, 200, false, 0, pacedBody{step: 500 * time.Millisecond, reads: 12, chunk: chunk, end: io.EOF}, []reading{
			{524288, time.Second}, {524288, 2 * time.Second}, {524288, 3 * time.Second}, {524288, 4 * time.Second}, {524288, 5 * time.Second},
		}},
		{"a short segment reports at its end", http.MethodGet, 206, false, 0, pacedBody{step: 100 * time.Millisecond, reads: 2, chunk: chunk, end: io.EOF},
			[]reading{{2621440, 200 * time.Millisecond}}},
		{"an end after five seconds", http.MethodGet, 200, false, 0, pacedBody{step: 2700 * time.Millisecond, reads: 2, chunk: chunk, end: io.EOF}, nil},
		{"under 64 KiB", http.MethodGet, 200, false, 0, pacedBody{step: 100 * time.Millisecond, reads: 2, chunk: chunk - 1, end: io.EOF}, nil},
		{"a one-shot", http.MethodGet, 200, true, 0, pacedBody{step: 100 * time.Millisecond, reads: 2, chunk: chunk, end: io.EOF}, nil},
		{"a HEAD", http.MethodHead, 200, false, 0, pacedBody{step: 100 * time.Millisecond, reads: 2, chunk: chunk, end: io.EOF}, nil},
		{"a 404", http.MethodGet, 404, false, 0, pacedBody{step: 100 * time.Millisecond, reads: 2, chunk: chunk, end: io.EOF}, nil},
		{"a read error", http.MethodGet, 200, false, 0, pacedBody{step: 100 * time.Millisecond, reads: 2, chunk: chunk, end: io.ErrUnexpectedEOF}, nil},
		// The bytes wait in a buffer by the time they are read, which takes no time.
		{"a body already waiting", http.MethodGet, 200, false, 2 * time.Second, pacedBody{reads: 2, chunk: chunk, end: io.EOF},
			[]reading{{262144, 2 * time.Second}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var clock atomic.Int64
			clock.Store(int64(time.Hour))
			start := time.Unix(0, clock.Load())
			up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
				clock.Add(int64(row.wait))
				body := row.body
				body.clock = &clock
				return &http.Response{StatusCode: row.status, Header: http.Header{}, Body: &body, Request: r}, nil
			}}
			var got []reading
			g := newGateway(t, up, func(c *Config) {
				c.Now = func() time.Time { return time.Unix(0, clock.Load()) }
				c.Hooks.Playback = func(ref RouteRef, bps int64, reqStart, at time.Time) {
					if ref != (RouteRef{ID: "p1"}) || !reqStart.Equal(start) {
						t.Errorf("reading of %+v from %v, want p1 from %v", ref, reqStart, start)
					}
					got = append(got, reading{bps, at.Sub(reqStart)})
				}
			})
			urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/f", OneShot: row.oneShot}}})
			if err != nil {
				t.Fatal(err)
			}
			func() {
				// A read error aborts the player's connection by a panic.
				defer func() {
					if p := recover(); p != nil && p != http.ErrAbortHandler {
						panic(p)
					}
				}()
				do(g, row.method, urls[0], nil)
			}()
			if up.count() != 1 {
				t.Fatalf("%d upstream requests, want 1", up.count())
			}
			if !slices.Equal(got, row.want) {
				t.Errorf("readings = %v, want %v", got, row.want)
			}
		})
	}
}
