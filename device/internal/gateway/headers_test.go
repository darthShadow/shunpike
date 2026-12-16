package gateway

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// seen returns the headers of upstream call i.
func (u *upstream) seen(i int) http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls[i].Header
}

// injectedRoute is a route that injects a bearer and a device ID, with a stream
// resource that sets its own bearer and one more header.
func injectedRoute(id string) Spec {
	return Spec{
		ID: id, Host: "files.test",
		Headers: http.Header{"Authorization": {"Bearer route-token"}, "X-Device-Id": {"dev-1"}},
		Resources: []Resource{
			{Path: "/stream", Headers: http.Header{"Authorization": {"Bearer stream-token"}, "X-Extra": {"e"}}},
			{Path: "/sub"},
		},
	}
}

func TestInjectedHeaders(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		return reply(r, 200, "x", "X-Receipt", "r1")
	}}
	g := newGateway(t, up, nil)
	urls, err := open(g, injectedRoute("p1"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := open(g, Spec{ID: "other", Host: "files.test", Resources: []Resource{{Path: "/other"}}})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a resource's name wins over the route's", func(t *testing.T) {
		if rec := do(g, "GET", urls[0], nil); rec.Code != 200 {
			t.Fatalf("status %d", rec.Code)
		}
		h := up.seen(up.count() - 1)
		if got := h.Values("Authorization"); len(got) != 1 || got[0] != "Bearer stream-token" {
			t.Fatalf("Authorization = %q, want the stream resource's", got)
		}
		if h.Get("X-Device-Id") != "dev-1" || h.Get("X-Extra") != "e" {
			t.Fatalf("headers = %v", h)
		}
	})
	t.Run("a resource with none gets the route's", func(t *testing.T) {
		do(g, "GET", urls[1], nil)
		h := up.seen(up.count() - 1)
		if h.Get("Authorization") != "Bearer route-token" || h.Get("X-Device-Id") != "dev-1" || h.Get("X-Extra") != "" {
			t.Fatalf("headers = %v", h)
		}
	})
	t.Run("another route sees none of them", func(t *testing.T) {
		do(g, "GET", other[0], nil)
		h := up.seen(up.count() - 1)
		if h.Get("Authorization") != "" || h.Get("X-Device-Id") != "" {
			t.Fatalf("headers = %v", h)
		}
	})
	t.Run("a probe sends them on its one GET and passes the receipt back", func(t *testing.T) {
		spec := injectedRoute("probe")
		spec.Resources = []Resource{{Path: "/probe", OneShot: true}}
		probe, err := open(g, spec)
		if err != nil {
			t.Fatal(err)
		}
		before := up.count()
		rec := do(g, "GET", probe[0], nil)
		if rec.Code != 200 || rec.Header().Get("X-Receipt") != "r1" {
			t.Fatalf("status %d, receipt %q", rec.Code, rec.Header().Get("X-Receipt"))
		}
		h := up.seen(up.count() - 1)
		if h.Get("Authorization") != "Bearer route-token" || h.Get("X-Device-Id") != "dev-1" {
			t.Fatalf("headers = %v", h)
		}
		if rec := do(g, "GET", probe[0], nil); rec.Code != 404 || up.count() != before+1 {
			t.Fatalf("second GET: status %d, upstream calls %d, want 404 and %d", rec.Code, up.count(), before+1)
		}
	})
}

func TestInjectedHeadersRefusalsHoldNoValue(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	for name, h := range map[string]http.Header{
		"a space in a name":   {"X Bad": {"v-secret"}},
		"Host":                {"Host": {"v-secret"}},
		"Content-Length":      {"Content-Length": {"1"}},
		"a hop-by-hop name":   {"Transfer-Encoding": {"v-secret"}},
		"a line break":        {"X-Ok": {"v-secret\r\nX-Evil: 1"}},
		"a NUL byte in value": {"X-Ok": {"v-secret\x00"}},
		"a C0 control byte":   {"X-Ok": {"v-secret\x01"}},
		"a DEL byte":          {"X-Ok": {"v-secret\x7f"}},
	} {
		spec := plain("p", 1)
		spec.Headers = h
		_, err := g.Stage(spec)
		if err == nil {
			t.Errorf("%s: Stage accepted it", name)
			continue
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "X-Evil") {
			t.Errorf("%s: the refusal holds a value: %v", name, err)
		}
	}
}

// HTAB is the one control byte a header value may hold.
func TestHeaderValueMayHoldATab(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	spec := plain("p", 1)
	spec.Headers = http.Header{"X-Ok": {"a\tb"}}
	if _, err := g.Stage(spec); err != nil {
		t.Fatalf("Stage refused a tab: %v", err)
	}
}

func TestPlayerCredentialsDropped(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "x") }}
	g := newGateway(t, up, nil)
	urls, err := open(g, injectedRoute("p1"))
	if err != nil {
		t.Fatal(err)
	}
	plainURLs, err := open(g, Spec{ID: "p2", Host: "files.test", Resources: []Resource{{Path: "/plain"}}})
	if err != nil {
		t.Fatal(err)
	}
	player := http.Header{
		"Authorization": {"Bearer player-token"},
		"Cookie":        {"sid=1"},
		"x-device-id":   {"player-device"}, // not canonical on purpose
		"X-Extra":       {"player-extra"},
		"X-Keep":        {"keep"},
	}

	do(g, "GET", urls[0], player)
	h := up.seen(up.count() - 1)
	if got := h.Values("Authorization"); len(got) != 1 || got[0] != "Bearer stream-token" {
		t.Fatalf("Authorization = %q, want only the route's", got)
	}
	if got := h.Values("X-Device-Id"); len(got) != 1 || got[0] != "dev-1" {
		t.Fatalf("X-Device-Id = %q, want only the route's", got)
	}
	if got := h.Values("X-Extra"); len(got) != 1 || got[0] != "e" {
		t.Fatalf("X-Extra = %q, want only the resource's", got)
	}
	if h.Get("Cookie") != "" || h.Get("X-Keep") != "keep" {
		t.Fatalf("headers = %v, want no Cookie and X-Keep kept", h)
	}
	for k := range h {
		if strings.EqualFold(k, "x-device-id") && k != "X-Device-Id" {
			t.Fatalf("the player's header %q reached upstream", k)
		}
	}

	do(g, "GET", plainURLs[0], player)
	h = up.seen(up.count() - 1)
	if h.Get("Authorization") != "" || h.Get("Cookie") != "" || h.Get("X-Keep") != "keep" {
		t.Fatalf("a route with nothing injected sent %v, want no credentials and X-Keep", h)
	}
}

func TestHeaderSnapshot(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "x") }}
	var g *Gateway
	var once sync.Once
	var ref RouteRef
	var setErr error
	// The first request has found its route and taken its snapshot when the
	// transport is asked for; the headers change in that gap.
	g = newGateway(t, up, func(c *Config) {
		c.Transport = func() (http.RoundTripper, error) {
			once.Do(func() { setErr = g.SetHeaders(ref, http.Header{"Authorization": {"Bearer new"}}, nil) })
			return up, nil
		}
	})
	st, err := g.Stage(Spec{ID: "p1", Serial: 3, Host: "files.test", Headers: http.Header{"Authorization": {"Bearer old"}}, Resources: []Resource{{Path: "/a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Activate(st); err != nil {
		t.Fatal(err)
	}
	ref = RouteRef{ID: "p1", Serial: 3}

	do(g, "GET", st.URLs[0], nil)
	if setErr != nil {
		t.Fatalf("SetHeaders: %v", setErr)
	}
	if got := up.seen(0).Get("Authorization"); got != "Bearer old" {
		t.Fatalf("the request in flight sent %q, want the bearer it started with", got)
	}
	do(g, "GET", st.URLs[0], nil)
	if got := up.seen(1).Get("Authorization"); got != "Bearer new" {
		t.Fatalf("the next request sent %q, want the new bearer", got)
	}
}

func TestSetHeadersRules(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "x") }}
	g := newGateway(t, up, nil)
	callers := http.Header{"authorization": {"Bearer one"}} // not canonical on purpose
	spec := Spec{ID: "p1", Serial: 1, Host: "files.test", Headers: callers, Resources: []Resource{
		{Path: "/a", Headers: http.Header{"X-A": {"a"}}},
		{Path: "/b", Headers: http.Header{"X-B": {"b"}}},
	}}
	st, err := g.Stage(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Activate(st); err != nil {
		t.Fatal(err)
	}
	ref := RouteRef{ID: "p1", Serial: 1}

	callers.Set("Authorization", "Bearer changed-by-caller")
	do(g, "GET", st.URLs[0], nil)
	if got := up.seen(0).Get("Authorization"); got != "Bearer one" {
		t.Fatalf("a change to the caller's map reached the route: %q", got)
	}

	// A nil resources slice and a nil element keep resource headers; an empty
	// element empties them.
	if err := g.SetHeaders(ref, http.Header{"Authorization": {"Bearer two"}}, nil); err != nil {
		t.Fatal(err)
	}
	do(g, "GET", st.URLs[0], nil)
	if h := up.seen(1); h.Get("X-A") != "a" || h.Get("Authorization") != "Bearer two" {
		t.Fatalf("headers = %v, want X-A kept and the new bearer", h)
	}
	if err := g.SetHeaders(ref, http.Header{"Authorization": {"Bearer three"}}, []http.Header{nil, {}}); err != nil {
		t.Fatal(err)
	}
	do(g, "GET", st.URLs[0], nil)
	do(g, "GET", st.URLs[1], nil)
	if h := up.seen(2); h.Get("X-A") != "a" {
		t.Fatalf("a nil element dropped the resource's headers: %v", h)
	}
	if h := up.seen(3); h.Get("X-B") != "" || h.Get("Authorization") != "Bearer three" {
		t.Fatalf("an empty element kept the resource's headers: %v", h)
	}

	if err := g.SetHeaders(ref, http.Header{}, []http.Header{nil}); err == nil {
		t.Fatal("a wrong resource count was accepted")
	}
	if err := g.SetHeaders(ref, http.Header{"X Bad": {"v-secret"}}, nil); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("a bad name: %v", err)
	}
	do(g, "GET", st.URLs[0], nil)
	if got := up.seen(4).Get("Authorization"); got != "Bearer three" {
		t.Fatalf("a refused call changed the route: %q", got)
	}

	// Another generation of the ID, a closed route and a missing one are not live.
	if err := g.SetHeaders(RouteRef{ID: "p1", Serial: 2}, http.Header{}, nil); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("another serial: %v, want ErrNoRoute", err)
	}
	g.Close(ref)
	if err := g.SetHeaders(ref, http.Header{}, nil); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("a closed route: %v, want ErrNoRoute", err)
	}
	if err := g.SetHeaders(RouteRef{ID: "none"}, http.Header{}, nil); !errors.Is(err, ErrNoRoute) {
		t.Fatalf("a missing route: %v, want ErrNoRoute", err)
	}
}

func TestInjectedRedacted(t *testing.T) {
	var logs bytes.Buffer
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("tls: handshake failed sending Bearer tok-secret-1 with tok-secret-1, dev-secret-5 and sh-val-77")
	}}
	g := newGateway(t, up, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	urls, err := open(g, Spec{
		ID: "p1", Host: "files.test",
		Headers:   http.Header{"Authorization": {"Bearer tok-secret-1"}, "X-Device-Id": {"dev-secret-5"}},
		Resources: []Resource{{Path: "/stream", Headers: http.Header{"X-Stream": {"sh-val-77"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", urls[0], nil); rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", rec.Code)
	}
	out := logs.String()
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("the log has no redaction: %q", out)
	}
	for _, secret := range []string{"Bearer tok-secret-1", "tok-secret-1", "dev-secret-5", "sh-val-77"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the log holds %q: %s", secret, out)
		}
	}
}

// The gateway cannot tell which injected header holds a secret, so a value is
// redacted whatever its length.
func TestShortInjectedValuesAreRedacted(t *testing.T) {
	var logs bytes.Buffer
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("tls: handshake failed sending Bearer q9 and z7")
	}}
	g := newGateway(t, up, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	urls, err := open(g, Spec{
		ID: "p1", Host: "files.test",
		Headers:   http.Header{"Authorization": {"Bearer q9"}, "X-Device-Id": {"z7"}},
		Resources: []Resource{{Path: "/stream"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", urls[0], nil); rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", rec.Code)
	}
	out := logs.String()
	for _, secret := range []string{"q9", "z7"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the log holds %q: %s", secret, out)
		}
	}
}

// A short injected value that sits inside a longer one must not split it: the
// longer one goes first. Map order picks the order of the values, so the loop
// makes a wrong order near certain to show.
func TestShortInjectedValueDoesNotSplitALongerOne(t *testing.T) {
	var logs bytes.Buffer
	g := newGateway(t, okUpstream(), func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	inject := http.Header{"Authorization": {"Bearer tok-zq-secret"}, "X-Device-Id": {"zq"}}
	r := httptest.NewRequest("GET", "/d/none/x", nil)
	for range 64 {
		g.logUpstreamError("p1", errors.New("failed sending Bearer tok-zq-secret"), r, inject)
	}
	if out := logs.String(); strings.Contains(out, "tok-") || strings.Contains(out, "secret") {
		t.Fatalf("the log holds part of a bearer: %s", out)
	}
}
