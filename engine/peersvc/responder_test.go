package peersvc

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// clock is a settable time source for the responder and its budget.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Unix(1_700_000_000, 0)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// principalHeader names the request header that the tests' Authorize turns
// into a principal, so one handler serves several principals.
const principalHeader = "X-Principal"

func authorizeHeader(r *http.Request) (string, bool) {
	p := r.Header.Get(principalHeader)
	return p, p != ""
}

func smallBudget() Budget {
	return Budget{Bytes: 1 << 20, Window: time.Minute, MaxBytes: 1 << 19, MaxTime: 10 * time.Second, MaxConcurrent: 2}
}

func testResponder(t *testing.T, e *engine.Engine, o Options, now func() time.Time) *Responder {
	t.Helper()
	r, err := newResponder(e, o, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// deadlineRecorder is a recorder whose request deadlines can be set, as a
// network response writer's can.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadline, writeDeadline time.Time
}

func newDeadlineRecorder() *deadlineRecorder {
	return &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error  { d.readDeadline = t; return nil }
func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.writeDeadline = t; return nil }

// plainWriter hides every method of the writer under it but the three of
// http.ResponseWriter, as middleware without Unwrap does.
type plainWriter struct{ w http.ResponseWriter }

func (p plainWriter) Header() http.Header         { return p.w.Header() }
func (p plainWriter) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p plainWriter) WriteHeader(code int)        { p.w.WriteHeader(code) }

// unwrappingWriter is middleware that exposes the writer it wraps.
type unwrappingWriter struct{ plainWriter }

func (u unwrappingWriter) Unwrap() http.ResponseWriter { return u.w }

// newRequest builds a request for the tests' handlers. It carries the
// Shunpike-Test header and the principal.
func newRequest(method, target string, body io.Reader, principal string) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set(headerTest, "1")
	r.Header.Set(principalHeader, principal)
	return r
}

func serve(h http.Handler, r *http.Request) *deadlineRecorder {
	rec := newDeadlineRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// errorCode returns the error of an {"error":...} reply.
func errorCode(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("reply %q is not an error document: %v", body, err)
	}
	return e.Error
}

func decodeInto(t *testing.T, body string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
}

func TestResponderNewValidation(t *testing.T) {
	good := smallBudget()
	tests := []struct {
		name   string
		budget Budget
		ok     bool
	}{
		{"zero budget", Budget{}, true},
		{"valid", good, true},
		{"max bytes equals bytes", Budget{Bytes: 10, Window: time.Minute, MaxBytes: 10, MaxTime: time.Second, MaxConcurrent: 1}, true},
		{"max time exactly 1ms", Budget{Bytes: 10, Window: time.Minute, MaxBytes: 10, MaxTime: time.Millisecond, MaxConcurrent: 1}, true},
		{"bytes zero", func() Budget { b := good; b.Bytes = 0; return b }(), false},
		{"bytes negative", func() Budget { b := good; b.Bytes = -1; return b }(), false},
		{"window zero", func() Budget { b := good; b.Window = 0; return b }(), false},
		{"max bytes zero", func() Budget { b := good; b.MaxBytes = 0; return b }(), false},
		{"max bytes above bytes", func() Budget { b := good; b.MaxBytes = b.Bytes + 1; return b }(), false},
		{"max time zero", func() Budget { b := good; b.MaxTime = 0; return b }(), false},
		{"max time below 1ms", func() Budget { b := good; b.MaxTime = 999 * time.Microsecond; return b }(), false},
		{"max time equals window", func() Budget { b := good; b.MaxTime = b.Window; return b }(), false},
		{"max time above window", func() Budget { b := good; b.MaxTime = 2 * b.Window; return b }(), false},
		{"max concurrent zero", func() Budget { b := good; b.MaxConcurrent = 0; return b }(), false},
		{"only bytes set", Budget{Bytes: 10}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewResponder(nil, Options{Budget: tc.budget})
			if (err == nil) != tc.ok {
				t.Fatalf("NewResponder error = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && r == nil {
				t.Fatal("NewResponder returned no Responder")
			}
		})
	}
}

func TestResponderServeWithoutEngine(t *testing.T) {
	r, err := NewResponder(nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Serve(); !errors.Is(err, engine.ErrNotServing) {
		t.Fatalf("Serve without an engine error = %v, want engine.ErrNotServing", err)
	}
	if got, want := Protocol(), (engine.Protocol{Name: "shunpike-svc/1", CloseCode: peerhttp3.H3().CloseCode}); got != want {
		t.Fatalf("Protocol() = %+v, want %+v", got, want)
	}
}

func TestQueryParsing(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: smallBudget()}, clk.now)
	h := r.Handler()
	bad := []struct{ name, query string }{
		{"negative bytes", "bytes=-1&ms=100"},
		{"zero bytes", "bytes=0&ms=100"},
		{"zero ms", "bytes=100&ms=0"},
		{"negative ms", "bytes=100&ms=-5"},
		{"overflow int64", "bytes=9223372036854775808&ms=100"},
		{"overflow digits", "bytes=99999999999999999999&ms=100"},
		{"hex", "bytes=0x10&ms=100"},
		{"exponent", "bytes=1e3&ms=100"},
		{"fraction", "bytes=5.0&ms=100"},
		{"plus sign", "bytes=%2B5&ms=100"},
		{"leading space", "bytes=%205&ms=100"},
		{"empty bytes", "bytes=&ms=100"},
		{"empty ms", "bytes=100&ms="},
		{"missing bytes", "ms=100"},
		{"missing ms", "bytes=100"},
		{"no query", ""},
		{"duplicate bytes", "bytes=1&bytes=2&ms=100"},
		{"duplicate ms", "bytes=1&ms=100&ms=200"},
		{"above max bytes", "bytes=524289&ms=100"},
		{"above max time", "bytes=100&ms=10001"},
		{"malformed escape", "bytes=1&ms=%zz"},
	}
	routes := []struct{ method, path string }{{http.MethodGet, "/down"}, {http.MethodPut, "/up"}}
	for _, route := range routes {
		for _, tc := range bad {
			t.Run(route.path+"/"+tc.name, func(t *testing.T) {
				target := route.path
				if tc.query != "" {
					target += "?" + tc.query
				}
				rec := serve(h, newRequest(route.method, target, nil, "p"))
				if rec.Code != http.StatusBadRequest || errorCode(t, rec.Body.String()) != "bad_request" {
					t.Fatalf("%s %s = %d %q, want 400 bad_request", route.method, target, rec.Code, rec.Body)
				}
				if principals, running := r.budget.size(); principals != 0 || running != 0 {
					t.Fatalf("a refused query reserved a slot: principals=%d running=%d", principals, running)
				}
			})
		}
	}
	// The limits themselves are valid. This runs after the refusals, which
	// assert that nothing was reserved.
	for _, route := range routes {
		t.Run(route.path+"/limits accepted", func(t *testing.T) {
			rec := serve(h, newRequest(route.method, route.path+"?bytes=524288&ms=10000", nil, "limits"))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s at the limits = %d %q, want 200", route.method, rec.Code, rec.Body)
			}
		})
	}
}

func TestResponderRouting(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: smallBudget()}, clk.now)
	direct := r.Handler()
	prefixed := http.StripPrefix("/svc", r.Handler())
	tests := []struct {
		name   string
		h      http.Handler
		method string
		target string
		want   int
	}{
		{"index at root", direct, http.MethodGet, "/", 200},
		{"index at empty path under a prefix", prefixed, http.MethodGet, "/svc", 200},
		{"index at slash under a prefix", prefixed, http.MethodGet, "/svc/", 200},
		{"ping", direct, http.MethodGet, "/ping", 204},
		{"ping under a prefix", prefixed, http.MethodGet, "/svc/ping", 204},
		{"stats", direct, http.MethodGet, "/stats", 200},
		{"HEAD index", direct, http.MethodHead, "/", 405},
		{"POST index", direct, http.MethodPost, "/", 405},
		{"HEAD ping", direct, http.MethodHead, "/ping", 405},
		{"POST stats", direct, http.MethodPost, "/stats", 405},
		{"HEAD down", direct, http.MethodHead, "/down?bytes=100&ms=100", 405},
		{"PUT down", direct, http.MethodPut, "/down?bytes=100&ms=100", 405},
		{"GET up", direct, http.MethodGet, "/up?bytes=100&ms=100", 405},
		{"POST up", direct, http.MethodPost, "/up?bytes=100&ms=100", 405},
		{"unknown path", direct, http.MethodGet, "/nope", 404},
		{"trailing slash is another path", direct, http.MethodGet, "/ping/", 404},
		{"prefix of a path", direct, http.MethodGet, "/do", 404},
		{"other case", direct, http.MethodGet, "/PING", 404},
		{"unstripped prefix", direct, http.MethodGet, "/svc/ping", 404},
		{"path inside a path", direct, http.MethodGet, "/down/x", 404},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(tc.h, newRequest(tc.method, tc.target, nil, "p"))
			if rec.Code != tc.want {
				t.Fatalf("%s %s = %d %q, want %d", tc.method, tc.target, rec.Code, rec.Body, tc.want)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store, no-transform" {
				t.Fatalf("Cache-Control = %q, want no-store, no-transform", got)
			}
			if got := rec.Header().Get(headerConn); got != "" {
				t.Fatalf("%s = %q on a mount without an engine connection, want none", headerConn, got)
			}
		})
	}
	// A refused HEAD or wrong method never reserved a slot or a charge.
	if principals, running := r.budget.size(); principals != 0 || running != 0 {
		t.Fatalf("a refused request reserved a slot: principals=%d running=%d", principals, running)
	}

	var idx Index
	decodeInto(t, serve(direct, newRequest(http.MethodGet, "/", nil, "p")).Body.String(), &idx)
	want := Index{Version: 1, Services: []string{"index", "ping", "stats", "down", "up"}, MaxBytes: 1 << 19, MaxTime: 10 * time.Second, RemainingBytes: 1 << 20}
	if !slices.Equal(idx.Services, want.Services) || idx.Version != want.Version || idx.MaxBytes != want.MaxBytes || idx.MaxTime != want.MaxTime || idx.RemainingBytes != want.RemainingBytes {
		t.Fatalf("index = %+v, want %+v", idx, want)
	}
	if rec := serve(direct, newRequest(http.MethodGet, "/ping", nil, "p")); rec.Body.Len() != 0 {
		t.Fatalf("ping body = %q, want empty", rec.Body)
	}
	if rec := serve(direct, newRequest(http.MethodGet, "/stats", nil, "p")); rec.Body.String() != `{"conn":null,"link":null}` {
		t.Fatalf("stats without an engine connection = %q, want {\"conn\":null,\"link\":null}", rec.Body)
	}
}

func TestZeroBudget(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader}, clk.now)
	h := r.Handler()
	for _, route := range []struct{ method, target string }{{http.MethodGet, "/down?bytes=100&ms=100"}, {http.MethodPut, "/up?bytes=100&ms=100"}} {
		rec := serve(h, newRequest(route.method, route.target, nil, "p"))
		if rec.Code != http.StatusNotImplemented || errorCode(t, rec.Body.String()) != "unsupported" {
			t.Fatalf("%s %s with a zero budget = %d %q, want 501 unsupported", route.method, route.target, rec.Code, rec.Body)
		}
	}
	var idx Index
	rec := serve(h, newRequest(http.MethodGet, "/", nil, "p"))
	decodeInto(t, rec.Body.String(), &idx)
	if !slices.Equal(idx.Services, []string{"index", "ping", "stats"}) {
		t.Fatalf("index services under a zero budget = %v, want [index ping stats]", idx.Services)
	}
	if rec := serve(h, newRequest(http.MethodGet, "/ping", nil, "p")); rec.Code != http.StatusNoContent {
		t.Fatalf("ping under a zero budget = %d, want 204", rec.Code)
	}
	if rec := serve(h, newRequest(http.MethodGet, "/stats", nil, "p")); rec.Code != http.StatusOK {
		t.Fatalf("stats under a zero budget = %d, want 200", rec.Code)
	}
}

func TestCSRFHeaderRequired(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: smallBudget()}, clk.now)
	h := r.Handler()
	routes := []struct{ method, target string }{{http.MethodGet, "/down?bytes=100&ms=100"}, {http.MethodPut, "/up?bytes=100&ms=100"}}
	headers := []struct {
		name   string
		values []string
	}{
		{"missing", nil},
		{"zero", []string{"0"}},
		{"true", []string{"true"}},
		{"empty", []string{""}},
		{"list", []string{"1, 1"}},
		{"repeated", []string{"1", "1"}},
	}
	for _, route := range routes {
		for _, hv := range headers {
			t.Run("refused/"+route.method+"/"+hv.name, func(t *testing.T) {
				req := newRequest(route.method, route.target, nil, "p")
				req.Header.Del(headerTest)
				for _, v := range hv.values {
					req.Header.Add(headerTest, v)
				}
				rec := serve(h, req)
				if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.String()) != "forbidden" {
					t.Fatalf("%s with Shunpike-Test %q = %d %q, want 403 forbidden", route.method, hv.values, rec.Code, rec.Body)
				}
				if principals, running := r.budget.size(); principals != 0 || running != 0 {
					t.Fatalf("a refused request reserved a slot: principals=%d running=%d", principals, running)
				}
			})
		}
	}
	for _, route := range routes {
		t.Run("accepted/"+route.method, func(t *testing.T) {
			if rec := serve(h, newRequest(route.method, route.target, nil, "p")); rec.Code != http.StatusOK {
				t.Fatalf("%s with Shunpike-Test: 1 = %d %q, want 200", route.method, rec.Code, rec.Body)
			}
		})
	}

	// Authorize decides every request, whether it names a route or not: a
	// caller it refuses gets 403 for an unknown path or a wrong method too, and
	// learns nothing of the routes.
	all := []struct{ method, target string }{
		{http.MethodGet, "/"}, {http.MethodGet, "/ping"}, {http.MethodGet, "/stats"},
		{http.MethodGet, "/down?bytes=100&ms=100"}, {http.MethodPut, "/up?bytes=100&ms=100"},
		{http.MethodGet, "/nope"}, {http.MethodPost, "/ping"}, {http.MethodPut, "/down?bytes=100&ms=100"},
	}
	for _, route := range all {
		// authorizeHeader refuses a request with no principal.
		rec := serve(h, newRequest(route.method, route.target, nil, ""))
		if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.String()) != "forbidden" {
			t.Fatalf("denied %s %s = %d %q, want 403 forbidden", route.method, route.target, rec.Code, rec.Body)
		}
	}
	// With no Authorize, a request that carries no engine connection has no
	// principal, so every route refuses it.
	open := testResponder(t, nil, Options{Budget: smallBudget()}, clk.now)
	for _, route := range all {
		rec := serve(open.Handler(), newRequest(route.method, route.target, nil, "p"))
		if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.String()) != "forbidden" {
			t.Fatalf("nil Authorize on a mount without an engine connection: %s %s = %d %q, want 403 forbidden", route.method, route.target, rec.Code, rec.Body)
		}
	}
	if principals, running := open.budget.size(); principals != 0 || running != 0 {
		t.Fatalf("a refused request reserved a slot: principals=%d running=%d", principals, running)
	}
}

func TestDeadlineSetOnActiveRoutes(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: smallBudget()}, clk.now)
	h := r.Handler()
	start := clk.now()
	wantDeadline := start.Add(2500*time.Millisecond + time.Second)

	down := serve(h, newRequest(http.MethodGet, "/down?bytes=1000&ms=2500", nil, "p"))
	if down.Code != http.StatusOK || down.Body.Len() != 1000 {
		t.Fatalf("down = %d with %d bytes, want 200 with 1000", down.Code, down.Body.Len())
	}
	if !down.writeDeadline.Equal(wantDeadline) {
		t.Fatalf("download write deadline = %v, want start + ms + 1s = %v", down.writeDeadline, wantDeadline)
	}
	up := serve(h, newRequest(http.MethodPut, "/up?bytes=1000&ms=2500", strings.NewReader("abc"), "p"))
	if up.Code != http.StatusOK {
		t.Fatalf("up = %d %q, want 200", up.Code, up.Body)
	}
	if !up.readDeadline.Equal(wantDeadline) {
		t.Fatalf("upload read deadline = %v, want start + ms + 1s = %v", up.readDeadline, wantDeadline)
	}
	// The reply is written after the slots are freed, but a reader that stalls
	// must not hold the connection past one more grace.
	if wantReply := wantDeadline.Add(time.Second); !up.writeDeadline.Equal(wantReply) {
		t.Fatalf("upload write deadline = %v, want start + ms + 2s = %v", up.writeDeadline, wantReply)
	}
}

func TestDeadlineUnavailableRefuses(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: smallBudget()}, clk.now)
	h := r.Handler()
	for _, route := range []struct{ method, target string }{{http.MethodGet, "/down?bytes=1000&ms=100"}, {http.MethodPut, "/up?bytes=1000&ms=100"}} {
		before := r.budget.remaining("p")
		rec := httptest.NewRecorder()
		// A writer without deadlines, as behind middleware that lacks Unwrap.
		h.ServeHTTP(plainWriter{rec}, newRequest(route.method, route.target, nil, "p"))
		if rec.Code != http.StatusInternalServerError || errorCode(t, rec.Body.String()) != "no_deadline" {
			t.Fatalf("%s without deadline support = %d %q, want 500 no_deadline", route.method, rec.Code, rec.Body)
		}
		if _, running := r.budget.size(); running != 0 {
			t.Fatalf("%s without deadline support left %d tests running, want slots released", route.method, running)
		}
		if got := r.budget.remaining("p"); got != before {
			t.Fatalf("%s without deadline support left remaining %d, want the %d from before refunded", route.method, got, before)
		}
		// Middleware that implements Unwrap lets the controller reach the writer.
		inner := newDeadlineRecorder()
		h.ServeHTTP(unwrappingWriter{plainWriter{inner}}, newRequest(route.method, route.target, nil, "p"))
		if inner.Code != http.StatusOK {
			t.Fatalf("%s behind middleware with Unwrap = %d %q, want 200", route.method, inner.Code, inner.Body)
		}
	}
}

func TestUploadSizeEnforcement(t *testing.T) {
	ceiling := Budget{Bytes: 10, Window: time.Minute, MaxBytes: 10, MaxTime: 10 * time.Second, MaxConcurrent: 1}
	newHandler := func(t *testing.T) (*Responder, http.Handler, *clock) {
		clk := newClock()
		r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: ceiling}, clk.now)
		return r, r.Handler(), clk
	}
	upload := func(h http.Handler, body string, contentLength int64, bytes int) *deadlineRecorder {
		req := newRequest(http.MethodPut, "/up?bytes="+strconv.Itoa(bytes)+"&ms=1000", strings.NewReader(body), "p")
		req.ContentLength = contentLength
		return serve(h, req)
	}

	t.Run("declared length above bytes charges nothing", func(t *testing.T) {
		r, h, _ := newHandler(t)
		rec := upload(h, "0123456789", 10, 5)
		if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec.Body.String()) != "too_large" {
			t.Fatalf("declared 10 of 5 = %d %q, want 413 too_large", rec.Code, rec.Body)
		}
		if principals, running := r.budget.size(); principals != 0 || running != 0 {
			t.Fatalf("a refused declared length reserved a slot: principals=%d running=%d", principals, running)
		}
		if got := r.budget.remaining("p"); got != 10 {
			t.Fatalf("remaining after a declared-length refusal = %d, want 10 (charged 0)", got)
		}
	})
	t.Run("body above bytes charges bytes", func(t *testing.T) {
		r, h, _ := newHandler(t)
		// Unknown length: the byte 11 arrives while reading.
		rec := upload(h, strings.Repeat("x", 11), -1, 10)
		if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec.Body.String()) != "too_large" {
			t.Fatalf("sent 11 of 10 = %d %q, want 413 too_large", rec.Code, rec.Body)
		}
		if _, running := r.budget.size(); running != 0 {
			t.Fatalf("an oversize upload left %d tests running, want slots released", running)
		}
		// Charged exactly bytes, so the ceiling holds when MaxBytes equals Bytes.
		if got := r.budget.remaining("p"); got != 0 {
			t.Fatalf("remaining after an oversize upload = %d, want 0 (charged 10 of 10, never 11)", got)
		}
		rec = upload(h, "x", -1, 1)
		if rec.Code != http.StatusTooManyRequests || errorCode(t, rec.Body.String()) != "budget" {
			t.Fatalf("an upload after the budget was spent = %d %q, want 429 budget", rec.Code, rec.Body)
		}
	})
	t.Run("exactly bytes then end", func(t *testing.T) {
		r, h, _ := newHandler(t)
		rec := upload(h, strings.Repeat("x", 10), -1, 10)
		if rec.Code != http.StatusOK {
			t.Fatalf("sent 10 of 10 = %d %q, want 200", rec.Code, rec.Body)
		}
		var got uploadBody
		decodeInto(t, rec.Body.String(), &got)
		if got.Bytes != 10 || !got.EOF {
			t.Fatalf("report = %+v, want 10 bytes and eof", got)
		}
		if got := r.budget.remaining("p"); got != 0 {
			t.Fatalf("remaining after a full upload = %d, want 0", got)
		}
	})
	t.Run("short body refunds the rest", func(t *testing.T) {
		r, h, _ := newHandler(t)
		rec := upload(h, "abcd", -1, 10)
		var got uploadBody
		decodeInto(t, rec.Body.String(), &got)
		if rec.Code != http.StatusOK || got.Bytes != 4 || !got.EOF {
			t.Fatalf("short upload = %d %+v, want 200 with 4 bytes and eof", rec.Code, got)
		}
		if got := r.budget.remaining("p"); got != 6 {
			t.Fatalf("remaining after 4 of 10 = %d, want 6 refunded", got)
		}
	})
	t.Run("report has no relay count without an engine connection", func(t *testing.T) {
		_, h, _ := newHandler(t)
		rec := upload(h, "abcd", -1, 10)
		var doc map[string]any
		decodeInto(t, rec.Body.String(), &doc)
		if v, ok := doc["relayed_received"]; !ok || v != nil {
			t.Fatalf("relayed_received = %v (present %v), want null", v, ok)
		}
	})
	t.Run("a read error ends the test without eof", func(t *testing.T) {
		r, h, _ := newHandler(t)
		req := newRequest(http.MethodPut, "/up?bytes=10&ms=1000", io.NopCloser(io.MultiReader(strings.NewReader("abc"), errReader{io.ErrUnexpectedEOF})), "p")
		rec := serve(h, req)
		var got uploadBody
		decodeInto(t, rec.Body.String(), &got)
		if rec.Code != http.StatusOK || got.Bytes != 3 || got.EOF {
			t.Fatalf("upload cut by an error = %d %+v, want 200 with 3 bytes and eof false", rec.Code, got)
		}
		if got := r.budget.remaining("p"); got != 7 {
			t.Fatalf("remaining after 3 of 10 = %d, want 7", got)
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// stepReader returns each chunk on its own Read after advancing the clock by
// the chunk's delay.
type stepReader struct {
	clk    *clock
	chunks []stepChunk
}

type stepChunk struct {
	after time.Duration
	size  int
}

func (s *stepReader) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, io.EOF
	}
	c := s.chunks[0]
	s.chunks = s.chunks[1:]
	s.clk.advance(c.after)
	return copy(p, make([]byte, c.size)), nil
}

func TestUploadWindows(t *testing.T) {
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: smallBudget()}, clk.now)
	// First byte 50 ms after the request starts, then 100 bytes; 600 ms later
	// 100 more; 40 ms later 100 more. Windows count from the first byte.
	body := &stepReader{clk: clk, chunks: []stepChunk{{50 * time.Millisecond, 100}, {600 * time.Millisecond, 100}, {40 * time.Millisecond, 100}}}
	rec := serve(r.Handler(), newRequest(http.MethodPut, "/up?bytes=1000&ms=5000", io.NopCloser(body), "p"))
	var got uploadBody
	decodeInto(t, rec.Body.String(), &got)
	want := uploadBody{
		Bytes: 300, ElapsedNS: int64(640 * time.Millisecond), FirstByteNS: int64(50 * time.Millisecond), EOF: true,
		// 250 ms and 500 ms windows close; the 100 bytes at 600 ms and the 100
		// at 640 ms share the window that ends with the last byte.
		Windows: []uploadWindow{{EndNS: int64(250 * time.Millisecond), Bytes: 100}, {EndNS: int64(500 * time.Millisecond), Bytes: 0}, {EndNS: int64(640 * time.Millisecond), Bytes: 200}},
	}
	if got.Bytes != want.Bytes || got.ElapsedNS != want.ElapsedNS || got.FirstByteNS != want.FirstByteNS || got.EOF != want.EOF || !slices.Equal(got.Windows, want.Windows) {
		t.Fatalf("report = %+v, want %+v", got, want)
	}
}

// TestResponderBudgetSharedAcrossMounts spends a whole budget through one
// mount and expects the other to refuse.
func TestResponderBudgetSharedAcrossMounts(t *testing.T) {
	clk := newClock()
	cfg := Budget{Bytes: 4096, Window: time.Minute, MaxBytes: 4096, MaxTime: 10 * time.Second, MaxConcurrent: 2}
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, clk.now)
	a := r.Handler()
	b := http.StripPrefix("/svc", r.Handler())

	if rec := serve(a, newRequest(http.MethodGet, "/down?bytes=4096&ms=1000", nil, "p")); rec.Code != http.StatusOK || rec.Body.Len() != 4096 {
		t.Fatalf("first mount download = %d with %d bytes, want 200 with 4096", rec.Code, rec.Body.Len())
	}
	rec := serve(b, newRequest(http.MethodGet, "/svc/down?bytes=1&ms=1000", nil, "p"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("spent 2x Budget.Bytes: second mount status %d %q, want 429 after the first mount spent the whole budget", rec.Code, rec.Body)
	}
	var refusal struct {
		Error        string `json:"error"`
		RetryAfterMS int64  `json:"retry_after_ms"`
	}
	decodeInto(t, rec.Body.String(), &refusal)
	if refusal.Error != "budget" || refusal.RetryAfterMS != 60_000 {
		t.Fatalf("refusal = %+v, want budget with retry_after_ms 60000 (the first download's start leaves the window then)", refusal)
	}
	if got := rec.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After = %q, want 60", got)
	}
	var idx Index
	decodeInto(t, serve(b, newRequest(http.MethodGet, "/svc/", nil, "p")).Body.String(), &idx)
	if idx.RemainingBytes != 0 {
		t.Fatalf("remaining_bytes on the second mount = %d, want 0", idx.RemainingBytes)
	}
	// Another principal has its own budget.
	if rec := serve(b, newRequest(http.MethodGet, "/svc/down?bytes=4096&ms=1000", nil, "q")); rec.Code != http.StatusOK {
		t.Fatalf("a second principal's download = %d %q, want 200", rec.Code, rec.Body)
	}
	clk.advance(time.Minute)
	if rec := serve(b, newRequest(http.MethodGet, "/svc/down?bytes=4096&ms=1000", nil, "p")); rec.Code != http.StatusOK {
		t.Fatalf("download a window later = %d %q, want 200", rec.Code, rec.Body)
	}
}

// --- The budget property test -------------------------------------------

// errGate ends a gated download as a broken connection does.
var errGate = errors.New("gate: connection ended")

// gateWriter is the response writer of a flight. A download parks in its
// first body Write until the driver finishes it with the bytes it may send.
type gateWriter struct {
	hdr      http.Header
	status   int
	body     strings.Builder
	gated    bool
	admitted chan struct{}
	once     sync.Once
	permit   chan struct{}
	limit    int64
	written  int64
}

func newGateWriter(gated bool) *gateWriter {
	return &gateWriter{hdr: http.Header{}, gated: gated, admitted: make(chan struct{}), permit: make(chan struct{})}
}

func (g *gateWriter) Header() http.Header { return g.hdr }
func (g *gateWriter) WriteHeader(code int) {
	if g.status == 0 {
		g.status = code
	}
}

func (g *gateWriter) Write(p []byte) (int, error) {
	if g.status == 0 {
		g.status = http.StatusOK
	}
	if !g.gated || g.status != http.StatusOK {
		g.body.Write(p)
		return len(p), nil
	}
	g.once.Do(func() { close(g.admitted) })
	<-g.permit
	room := g.limit - g.written
	if room <= 0 {
		return 0, errGate
	}
	k := min(int64(len(p)), room)
	g.written += k
	if k < int64(len(p)) {
		return int(k), errGate
	}
	return int(k), nil
}

func (g *gateWriter) SetReadDeadline(time.Time) error  { return nil }
func (g *gateWriter) SetWriteDeadline(time.Time) error { return nil }

// gateReader is the body of an upload flight: its first Read parks until the
// driver finishes the flight, then it yields limit bytes and ends.
type gateReader struct {
	admitted chan struct{}
	once     sync.Once
	permit   chan struct{}
	limit    int64
	read     int64
}

func (g *gateReader) Read(p []byte) (int, error) {
	g.once.Do(func() { close(g.admitted) })
	<-g.permit
	if g.read >= g.limit {
		return 0, io.EOF
	}
	k := min(int64(len(p)), g.limit-g.read)
	g.read += k
	return int(k), nil
}

// ledgerEntry is the oracle's record of one admitted test.
type ledgerEntry struct {
	start   time.Time
	expires time.Time // when its charge leaves the window once settled
	charge  int64
	settled bool
}

// flight is one admitted test the driver has not finished.
type flight struct {
	principal string
	upload    bool
	bytes     int64
	ent       *ledgerEntry
	w         *gateWriter
	r         *gateReader
	done      chan struct{}
}

// oracle restates the budget rules from the spec text, apart from the code:
// a test is admitted iff its principal has no running test, fewer than
// MaxConcurrent tests run, and the principal's in-window usage plus the test's
// bytes is at most Budget.Bytes. A settled charge stays in the window until
// the first boundary of a grid of Window/64 parts, anchored where the budget
// was made, that is at or after its test's start plus Window.
type oracle struct {
	cfg     Budget
	origin  time.Time
	width   time.Duration
	ledger  map[string][]*ledgerEntry
	flights []*flight
}

// expiryOf walks the grid from its anchor to the first boundary at or after
// start plus Window.
func (o *oracle) expiryOf(start time.Time) time.Time {
	want := start.Add(o.cfg.Window)
	end := o.origin
	for end.Before(want) {
		end = end.Add(o.width)
	}
	return end
}

// usage sums the charges of the principal's running tests and of its settled
// tests that have not left the window at at.
func (o *oracle) usage(p string, at time.Time) int64 {
	var sum int64
	for _, e := range o.ledger[p] {
		if !e.settled || at.Before(e.expires) {
			sum += e.charge
		}
	}
	return sum
}

func (o *oracle) principalRunning(p string) bool {
	for _, f := range o.flights {
		if f.principal == p {
			return true
		}
	}
	return false
}

// expected returns the status and error code the rules give a new test, and
// for a refused budget the shortest wait after which it would pass.
func (o *oracle) expected(p string, bytes int64, now time.Time) (status int, code string, wait time.Duration) {
	switch {
	case o.principalRunning(p), len(o.flights) >= o.cfg.MaxConcurrent:
		return http.StatusTooManyRequests, "busy", 0
	case o.usage(p, now)+bytes > o.cfg.Bytes:
		var candidates []time.Duration
		for _, e := range o.ledger[p] {
			if left := e.expires.Sub(now); left > 0 && e.charge > 0 {
				candidates = append(candidates, left)
			}
		}
		slices.Sort(candidates)
		for _, c := range candidates {
			if o.usage(p, now.Add(c))+bytes <= o.cfg.Bytes {
				return http.StatusTooManyRequests, "budget", c
			}
		}
		return http.StatusTooManyRequests, "budget", -1
	}
	return http.StatusOK, "", 0
}

// assertCeiling checks that for every principal and every entry, the net
// charge of the entries that started in the Window ending at that entry's
// start is at most Budget.Bytes.
func (o *oracle) assertCeiling(t *testing.T, step int) {
	t.Helper()
	for p, entries := range o.ledger {
		for _, e := range entries {
			var sum int64
			for _, f := range entries {
				if !f.start.After(e.start) && e.start.Sub(f.start) < o.cfg.Window {
					sum += f.charge
				}
			}
			if sum > o.cfg.Bytes {
				t.Fatalf("step %d: principal %q was charged %d in the window ending at %v, above Budget.Bytes %d", step, p, sum, e.start, o.cfg.Bytes)
			}
		}
	}
}

func TestBudgetProperty(t *testing.T) {
	for seed := uint64(1); seed <= 24; seed++ {
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) { runBudgetSequence(t, seed) })
	}
}

func runBudgetSequence(t *testing.T, seed uint64) {
	cfg := Budget{Bytes: 3000, Window: time.Minute, MaxBytes: 1000, MaxTime: 10 * time.Second, MaxConcurrent: 3}
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, clk.now)
	mounts := []http.Handler{r.Handler(), http.StripPrefix("/svc", r.Handler())}
	prefixes := []string{"", "/svc"}
	principals := []string{"a", "b", "c", "d"}
	rng := mrand.New(mrand.NewPCG(seed, 0xB0D6E7))
	o := &oracle{cfg: cfg, origin: clk.now(), width: cfg.Window / 64, ledger: map[string][]*ledgerEntry{}}

	start := func(step int) {
		p := principals[rng.IntN(len(principals))]
		m := rng.IntN(len(mounts))
		bytes := 1 + rng.Int64N(cfg.MaxBytes)
		upload := rng.IntN(3) == 0
		f := &flight{principal: p, upload: upload, bytes: bytes, done: make(chan struct{})}
		var req *http.Request
		var w *gateWriter
		if upload {
			f.r = &gateReader{admitted: make(chan struct{}), permit: make(chan struct{})}
			req = newRequest(http.MethodPut, fmt.Sprintf("%s/up?bytes=%d&ms=10000", prefixes[m], bytes), f.r, p)
			w = newGateWriter(false)
		} else {
			req = newRequest(http.MethodGet, fmt.Sprintf("%s/down?bytes=%d&ms=10000", prefixes[m], bytes), nil, p)
			w = newGateWriter(true)
		}
		f.w = w
		now := clk.now()
		wantStatus, wantCode, wait := o.expected(p, bytes, now)
		go func() {
			defer close(f.done)
			mounts[m].ServeHTTP(w, req)
		}()
		admittedCh := w.admitted
		if upload {
			admittedCh = f.r.admitted
		}
		select {
		case <-admittedCh:
			if wantStatus != http.StatusOK {
				t.Fatalf("step %d: admitted %q for %d bytes, the rules give %d %s", step, p, bytes, wantStatus, wantCode)
			}
			f.ent = &ledgerEntry{start: now, expires: o.expiryOf(now), charge: bytes}
			o.ledger[p] = append(o.ledger[p], f.ent)
			o.flights = append(o.flights, f)
		case <-f.done:
			if w.status != wantStatus {
				t.Fatalf("step %d: %q for %d bytes got status %d %q, the rules give %d %s", step, p, bytes, w.status, w.body.String(), wantStatus, wantCode)
			}
			if got := errorCode(t, w.body.String()); got != wantCode {
				t.Fatalf("step %d: %q for %d bytes got error %q, the rules give %q", step, p, bytes, got, wantCode)
			}
			if wantCode == "budget" {
				var refusal struct {
					RetryAfterMS int64 `json:"retry_after_ms"`
				}
				decodeInto(t, w.body.String(), &refusal)
				wantMS := int64((wait + time.Millisecond - 1) / time.Millisecond)
				if wait < 0 || refusal.RetryAfterMS != wantMS {
					t.Fatalf("step %d: retry_after_ms = %d, the shortest wait is %v (%d ms)", step, refusal.RetryAfterMS, wait, wantMS)
				}
				if got, want := w.hdr.Get("Retry-After"), strconv.FormatInt((wantMS+999)/1000, 10); got != want {
					t.Fatalf("step %d: Retry-After = %q, want %q", step, got, want)
				}
			}
		}
	}

	finish := func(step int) {
		i := rng.IntN(len(o.flights))
		f := o.flights[i]
		o.flights = slices.Delete(o.flights, i, i+1)
		var limit int64
		switch rng.IntN(4) {
		case 0:
			limit = 0
		case 1:
			limit = f.bytes
		case 2:
			limit = rng.Int64N(f.bytes + 1)
		default:
			limit = f.bytes
			if f.upload {
				limit = f.bytes + 1
			}
		}
		if f.upload {
			f.r.limit = limit
			close(f.r.permit)
		} else {
			f.w.limit = limit
			close(f.w.permit)
		}
		<-f.done
		f.ent.settled = true
		switch {
		case f.upload && limit > f.bytes:
			f.ent.charge = f.bytes
			if f.w.status != http.StatusRequestEntityTooLarge {
				t.Fatalf("step %d: upload of %d past its %d bytes got status %d, want 413", step, limit, f.bytes, f.w.status)
			}
		case f.upload:
			f.ent.charge = limit
			if f.w.status != http.StatusOK {
				t.Fatalf("step %d: upload of %d got status %d %q, want 200", step, limit, f.w.status, f.w.body.String())
			}
		default:
			// A download of at most 1000 bytes is one slice. The gate cuts it short
			// or refuses it when limit is below bytes, and a slice whose Write fails
			// is charged in full, so a download always costs its bytes. Uploads
			// cover the partial charges.
			f.ent.charge = f.bytes
			if f.w.status != http.StatusOK {
				t.Fatalf("step %d: download got status %d, want 200", step, f.w.status)
			}
		}
	}

	advance := func() {
		d := time.Duration(rng.Int64N(int64(90*time.Second)/1000)) * time.Microsecond
		if rng.IntN(5) == 0 {
			// Land exactly where an entry leaves the window.
			var at []time.Duration
			for _, es := range o.ledger {
				for _, e := range es {
					if left := e.expires.Sub(clk.now()); left > 0 {
						at = append(at, left)
					}
				}
			}
			if len(at) > 0 {
				d = at[rng.IntN(len(at))]
			}
		}
		clk.advance(d)
	}

	index := func(step int) {
		p := principals[rng.IntN(len(principals))]
		m := rng.IntN(len(mounts))
		rec := serve(mounts[m], newRequest(http.MethodGet, prefixes[m]+"/", nil, p))
		var idx Index
		decodeInto(t, rec.Body.String(), &idx)
		if want := max(0, cfg.Bytes-o.usage(p, clk.now())); idx.RemainingBytes != want {
			t.Fatalf("step %d: remaining_bytes for %q = %d, the rules give %d", step, p, idx.RemainingBytes, want)
		}
	}

	for step := range 300 {
		switch n := rng.IntN(10); {
		case n < 4:
			start(step)
		case n < 7 && len(o.flights) > 0:
			finish(step)
		case n < 9:
			advance()
		default:
			index(step)
		}
		o.assertCeiling(t, step)
		if _, running := r.budget.size(); running != len(o.flights) {
			t.Fatalf("step %d: the budget counts %d running tests, %d are in flight", step, running, len(o.flights))
		}
		if len(o.flights) > cfg.MaxConcurrent {
			t.Fatalf("step %d: %d tests in flight, above MaxConcurrent %d", step, len(o.flights), cfg.MaxConcurrent)
		}
	}
	for len(o.flights) > 0 {
		finish(-1)
	}
	o.assertCeiling(t, -1)
	// A Window and one part after the last start, every principal is idle and
	// gone.
	clk.advance(cfg.Window + o.width)
	if got := r.budget.remaining("nobody"); got != cfg.Bytes {
		t.Fatalf("remaining for a new principal = %d, want %d", got, cfg.Bytes)
	}
	if n, running := r.budget.size(); n != 0 || running != 0 {
		t.Fatalf("a Window after the last test: %d principals held and %d running, want none", n, running)
	}
}

// size returns the number of principals the budget holds and the number of
// tests it counts as running.
func (b *budget) size() (principals, running int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.accounts), b.running
}

// held returns the most entries one principal holds and the number of times
// in the expiry heap.
func (b *budget) held() (entries, queued int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, a := range b.accounts {
		entries = max(entries, len(a.entries))
	}
	return entries, len(b.expiries)
}

// TestBudgetBoundedMemory runs a test every 20 ms for a whole Window, half of
// them charging 1 byte and half 0 bytes, which no byte ceiling limits. The
// principal still holds one entry per part of the Window at most, and the
// expiry heap one time.
func TestBudgetBoundedMemory(t *testing.T) {
	cfg := Budget{Bytes: 1 << 30, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 10 * time.Second, MaxConcurrent: 4}
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, clk.now)
	h := r.Handler()
	for i := range 3000 {
		clk.advance(20 * time.Millisecond)
		if rec := serve(h, newRequest(http.MethodGet, "/down?bytes=1&ms=100", nil, "p")); rec.Code != http.StatusOK {
			t.Fatalf("test %d: 1-byte download = %d %q, want 200", i, rec.Code, rec.Body)
		}
		empty := newRequest(http.MethodPut, "/up?bytes=1&ms=100", strings.NewReader(""), "p")
		if rec := serve(h, empty); rec.Code != http.StatusOK {
			t.Fatalf("test %d: empty upload = %d %q, want 200", i, rec.Code, rec.Body)
		}
	}
	entries, queued := r.budget.held()
	// Each entry leaves the window at a boundary of the Window/64 grid, and the
	// last Window of starts spans 65 boundaries at most.
	if entries > 65 {
		t.Fatalf("one principal holds %d entries after 3000 tests of 1 and 0 bytes in one Window, want at most 65 (one per part of the Window)", entries)
	}
	if principals, _ := r.budget.size(); queued > principals {
		t.Fatalf("the expiry heap holds %d times for %d principals, want at most one each", queued, principals)
	}
	if got, want := r.budget.remaining("p"), cfg.Bytes-3000; got != want {
		t.Fatalf("remaining after 3000 tests of 1 byte = %d, want %d: merging charges must keep every byte", got, want)
	}
}

// breakWriter is a response writer whose connection breaks on its failAt-th
// body Write, as an HTTP/2 stream does when the client resets it: the Write
// that fails reports no bytes, although the earlier frames of its slice went
// out.
type breakWriter struct {
	hdr    http.Header
	failAt int
	sizes  []int // the size of each body Write
}

func (w *breakWriter) Header() http.Header { return w.hdr }
func (w *breakWriter) WriteHeader(int)     {}
func (w *breakWriter) Write(p []byte) (int, error) {
	w.sizes = append(w.sizes, len(p))
	if len(w.sizes) == w.failAt {
		return 0, errGate
	}
	return len(p), nil
}
func (w *breakWriter) SetReadDeadline(time.Time) error  { return nil }
func (w *breakWriter) SetWriteDeadline(time.Time) error { return nil }

// TestDownChargesFailedSlice resets a download on its third Write. Go does not
// say how much of the failed Write reached the reader, so the whole slice is
// charged, and the slice is small enough that repeated resets overshoot the
// budget by at most one slice each.
func TestDownChargesFailedSlice(t *testing.T) {
	cfg := Budget{Bytes: 1 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 10 * time.Second, MaxConcurrent: 1}
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, clk.now)
	w := &breakWriter{hdr: http.Header{}, failAt: 3}
	r.Handler().ServeHTTP(w, newRequest(http.MethodGet, "/down?bytes=1048576&ms=5000", nil, "p"))
	for i, n := range w.sizes {
		if n > 64<<10 {
			t.Fatalf("Write %d carried %d bytes, want slices of at most 64 KiB, so a reset leaves at most one slice in doubt", i+1, n)
		}
	}
	if len(w.sizes) != 3 {
		t.Fatalf("the download made %d Writes, want 3: it stops at the one that failed", len(w.sizes))
	}
	if got, want := r.budget.remaining("p"), cfg.Bytes-3*(64<<10); got != want {
		t.Fatalf("remaining after a reset on the third slice = %d, want %d: the failed slice is charged in full, never refunded", got, want)
	}
	if _, running := r.budget.size(); running != 0 {
		t.Fatalf("a reset download left %d tests running, want the slots released", running)
	}
}

// replyProbe is a response writer that records how many tests the budget
// counts as running when the reply starts.
type replyProbe struct {
	*deadlineRecorder
	budget  *budget
	started bool
	running int
}

func (p *replyProbe) note() {
	if !p.started {
		p.started = true
		_, p.running = p.budget.size()
	}
}

func (p *replyProbe) WriteHeader(code int) {
	p.note()
	p.deadlineRecorder.WriteHeader(code)
}

func (p *replyProbe) Write(b []byte) (int, error) {
	p.note()
	return p.deadlineRecorder.Write(b)
}

// TestUploadFreesSlotsBeforeReply checks that no test is running when an
// upload's reply is first written: a reader that stops reading the reply then
// holds the connection only, never a principal's slot or a global one.
func TestUploadFreesSlotsBeforeReply(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"report", "abcd", http.StatusOK},
		{"too large", strings.Repeat("x", 11), http.StatusRequestEntityTooLarge},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			cfg := Budget{Bytes: 1 << 20, Window: time.Minute, MaxBytes: 10, MaxTime: 10 * time.Second, MaxConcurrent: 1}
			clk := newClock()
			r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, clk.now)
			w := &replyProbe{deadlineRecorder: newDeadlineRecorder(), budget: r.budget}
			req := newRequest(http.MethodPut, "/up?bytes=10&ms=1000", strings.NewReader(tc.body), "p")
			req.ContentLength = -1
			r.Handler().ServeHTTP(w, req)
			if w.Code != tc.want || !w.started {
				t.Fatalf("upload of %q = %d %q, want %d with a reply", tc.body, w.Code, w.Body, tc.want)
			}
			if w.running != 0 {
				t.Fatalf("the reply began with %d tests running, want the slots freed first", w.running)
			}
		})
	}
}

// TestUploadAtLargestBudget runs an upload under the largest limit a Budget
// allows. Reading one byte past the limit must not overflow.
func TestUploadAtLargestBudget(t *testing.T) {
	cfg := Budget{Bytes: math.MaxInt64, Window: time.Minute, MaxBytes: math.MaxInt64, MaxTime: 10 * time.Second, MaxConcurrent: 1}
	clk := newClock()
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, clk.now)
	target := "/up?bytes=" + strconv.FormatInt(math.MaxInt64, 10) + "&ms=100"
	var rec *deadlineRecorder
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("PUT /up with bytes=MaxInt64 panicked: %v", p)
			}
		}()
		rec = serve(r.Handler(), newRequest(http.MethodPut, target, strings.NewReader("abcd"), "p"))
	}()
	var got uploadBody
	decodeInto(t, rec.Body.String(), &got)
	if rec.Code != http.StatusOK || got.Bytes != 4 || !got.EOF {
		t.Fatalf("upload of 4 bytes under bytes=MaxInt64 = %d %+v, want 200 with 4 bytes and eof", rec.Code, got)
	}
	if got, want := r.budget.remaining("p"), int64(math.MaxInt64-4); got != want {
		t.Fatalf("remaining after 4 bytes = %d, want %d", got, want)
	}
}

// --- Real HTTP/1.1 stalls -----------------------------------------------

// rawRequest sends head to a test server over a plain TCP connection, which
// the test then reads at its own pace.
func rawRequest(t *testing.T, srv *httptest.Server, head string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, head); err != nil {
		t.Fatal(err)
	}
	return c, bufio.NewReader(c)
}

// waitFor polls cond until it holds or limit passes.
func waitFor(t *testing.T, limit time.Duration, cond func() bool) bool {
	t.Helper()
	timeout := time.NewTimer(limit)
	defer timeout.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-timeout.C:
			return cond()
		case <-tick.C:
		}
	}
	return true
}

// stalledConn passes the first limit bytes written to it and then blocks every
// Write until its write deadline passes, as the connection of a reader that
// stopped reading does once the socket buffers are full. A test that uses it
// stalls whatever the buffer sizes of the host are.
type stalledConn struct {
	net.Conn
	mu        sync.Mutex
	left      int
	deadline  time.Time
	done      chan struct{}
	closeOnce sync.Once
}

func (c *stalledConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *stalledConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	pass := len(p) <= c.left
	if pass {
		c.left -= len(p)
	}
	deadline := c.deadline
	c.mu.Unlock()
	if pass {
		return c.Conn.Write(p)
	}
	var expired <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case <-expired:
		return 0, os.ErrDeadlineExceeded
	case <-c.done:
		return 0, net.ErrClosed
	}
}

func (c *stalledConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// stallListener wraps each connection it accepts in a stalledConn.
type stallListener struct {
	net.Listener
	limit int
	mu    sync.Mutex
	conns []*stalledConn
}

func (l *stallListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	sc := &stalledConn{Conn: c, left: l.limit, done: make(chan struct{})}
	l.mu.Lock()
	l.conns = append(l.conns, sc)
	l.mu.Unlock()
	return sc, nil
}

// release closes every accepted connection, which frees a Write still blocked
// in one.
func (l *stallListener) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

func TestStalledDownloadFreesSlots(t *testing.T) {
	cfg := Budget{Bytes: 1 << 30, Window: time.Hour, MaxBytes: 1 << 29, MaxTime: 5 * time.Second, MaxConcurrent: 1}
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, time.Now)
	srv := httptest.NewUnstartedServer(r.Handler())
	// The server's connections take 256 KiB and then block: a download of 256
	// MiB stalls in a Write long before its time is up, on any host.
	sl := &stallListener{Listener: srv.Listener, limit: 256 << 10}
	srv.Listener = sl
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(sl.release) // runs first, so Close need not wait for a blocked handler

	const ms = 200
	sent := time.Now()
	// The reader sends the request, reads the headers and then stops reading.
	_, br := rawRequest(t, srv, fmt.Sprintf("GET /down?bytes=%d&ms=%d HTTP/1.1\r\nHost: x\r\n%s: 1\r\n%s: p\r\n\r\n", 256<<20, ms, headerTest, principalHeader))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d, want 200", resp.StatusCode)
	}
	if _, running := r.budget.size(); running != 1 {
		t.Fatalf("running tests during the download = %d, want 1", running)
	}
	other := newRequest(http.MethodGet, "/down?bytes=1&ms=1", nil, "other")
	if rec := serve(r.Handler(), other); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a second test while the global slot is held = %d, want 429", rec.Code)
	}
	if !waitFor(t, ms*time.Millisecond+time.Second+1500*time.Millisecond, func() bool { _, running := r.budget.size(); return running == 0 }) {
		t.Fatalf("slots still held %v after the request; the write deadline of ms + 1s must free them", time.Since(sent))
	}
	if elapsed := time.Since(sent); elapsed < time.Second {
		t.Fatalf("slots freed after %v, before the write deadline: the download was not stalled", elapsed)
	}
	if got := r.budget.remaining("p"); got < cfg.Bytes-64<<20 {
		t.Fatalf("remaining after a stalled download = %d, want the unsent bytes refunded", got)
	}
}

func TestStalledUploadReportsPartial(t *testing.T) {
	cfg := Budget{Bytes: 1 << 30, Window: time.Hour, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 1}
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, time.Now)
	srv := httptest.NewServer(r.Handler())
	t.Cleanup(srv.Close)

	sent := time.Now()
	// One 100-byte chunk, then silence: the body never ends.
	head := fmt.Sprintf("PUT /up?bytes=%d&ms=200 HTTP/1.1\r\nHost: x\r\n%s: 1\r\n%s: p\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n%s\r\n", 1<<20, headerTest, principalHeader, strings.Repeat("x", 100))
	c, br := rawRequest(t, srv, head)
	if err := c.SetReadDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no reply %v after the request, want one at the read deadline of ms + 1s: %v", time.Since(sent), err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got uploadBody
	decodeInto(t, string(raw), &got)
	if resp.StatusCode != http.StatusOK || got.Bytes != 100 || got.EOF {
		t.Fatalf("stalled upload = %d %+v, want 200 with 100 bytes and eof false", resp.StatusCode, got)
	}
	if _, running := r.budget.size(); running != 0 {
		t.Fatalf("running tests after the reply = %d, want 0", running)
	}
	if got := r.budget.remaining("p"); got != cfg.Bytes-100 {
		t.Fatalf("remaining after a stalled upload = %d, want %d (100 charged)", got, cfg.Bytes-100)
	}
}

func TestResponderDownBodyRefused(t *testing.T) {
	cfg := Budget{Bytes: 1 << 20, Window: time.Hour, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 1}
	r := testResponder(t, nil, Options{Authorize: authorizeHeader, Budget: cfg}, time.Now)
	// handled reports each request the Responder has finished answering. The
	// HTTP/1.1 server may still be draining the request body, which it does
	// before it writes a reply.
	handled := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.Handler().ServeHTTP(w, req)
		handled <- struct{}{}
	}))
	t.Cleanup(srv.Close)

	tests := []struct {
		name string
		head string
		// rest finishes the request body after the Responder has answered.
		rest string
	}{
		// A positive Content-Length whose body is still unfinished when the
		// Responder answers: 2 of its 5 bytes have arrived.
		{"content length", fmt.Sprintf("GET /down?bytes=1000&ms=100 HTTP/1.1\r\nHost: x\r\n%s: 1\r\n%s: p\r\nContent-Length: 5\r\n\r\nab", headerTest, principalHeader), "cde"},
		// A chunked body that is still unfinished when the Responder answers.
		{"chunked", fmt.Sprintf("GET /down?bytes=1000&ms=100 HTTP/1.1\r\nHost: x\r\n%s: 1\r\n%s: p\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n", headerTest, principalHeader), "0\r\n\r\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := r.budget.remaining("p")
			c, br := rawRequest(t, srv, tc.head)
			select {
			case <-handled:
			case <-time.After(5 * time.Second):
				t.Fatalf("download with a %s body: the handler held its slots instead of refusing at once", tc.name)
			}
			if _, running := r.budget.size(); running != 0 {
				t.Fatalf("a download with a %s body holds %d running tests, want none", tc.name, running)
			}
			if got := r.budget.remaining("p"); got != before {
				t.Fatalf("a download with a %s body changed remaining from %d to %d, want no charge", tc.name, before, got)
			}
			if tc.rest != "" {
				if _, err := io.WriteString(c, tc.rest); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("no reply to a download with a %s body: %v", tc.name, err)
			}
			defer func() { _ = resp.Body.Close() }()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusBadRequest || errorCode(t, string(raw)) != "bad_request" {
				t.Fatalf("download with a %s body = %d %q, want 400 bad_request", tc.name, resp.StatusCode, raw)
			}
			// The slot is free: a bodyless download starts at once.
			ok, err := http.DefaultClient.Do(mustRequest(t, srv.URL+"/down?bytes=1000&ms=100"))
			if err != nil {
				t.Fatal(err)
			}
			n, _ := io.Copy(io.Discard, ok.Body)
			_ = ok.Body.Close()
			<-handled
			if ok.StatusCode != http.StatusOK || n != 1000 {
				t.Fatalf("bodyless download after the refusal = %d with %d bytes, want 200 with 1000", ok.StatusCode, n)
			}
		})
	}

	// The protocol decides what ContentLength means. Go's HTTP/1.x and HTTP/2
	// servers report 0 for no body and -1 for an open one of unknown length.
	// The HTTP/3 server reports -1 for every request without a Content-Length
	// header, which is the normal bodyless GET, and never drains an unread
	// body, so on HTTP/3 only a declared length counts.
	for _, tc := range []struct {
		proto         string
		major         int
		contentLength int64
		want          int
	}{
		{"HTTP/1.1", 1, 0, http.StatusOK},
		{"HTTP/1.1", 1, 5, http.StatusBadRequest},
		{"HTTP/1.1", 1, -1, http.StatusBadRequest},
		{"HTTP/2", 2, 0, http.StatusOK},
		{"HTTP/2", 2, 5, http.StatusBadRequest},
		{"HTTP/2", 2, -1, http.StatusBadRequest},
		{"HTTP/3", 3, -1, http.StatusOK},
		{"HTTP/3", 3, 0, http.StatusOK},
		{"HTTP/3", 3, 5, http.StatusBadRequest},
	} {
		t.Run(fmt.Sprintf("%s/content length %d", tc.proto, tc.contentLength), func(t *testing.T) {
			before := r.budget.remaining("q")
			req := newRequest(http.MethodGet, "/down?bytes=1000&ms=100", nil, "q")
			req.ProtoMajor, req.ProtoMinor, req.ContentLength = tc.major, 0, tc.contentLength
			rec := serve(r.Handler(), req)
			if rec.Code != tc.want {
				t.Fatalf("GET /down on %s with ContentLength %d = %d %q, want %d", tc.proto, tc.contentLength, rec.Code, rec.Body, tc.want)
			}
			after := r.budget.remaining("q")
			if tc.want == http.StatusOK && (rec.Body.Len() != 1000 || after != before-1000) {
				t.Fatalf("GET /down on %s with ContentLength %d sent %d bytes and left %d of %d, want 1000 bytes and 1000 charged", tc.proto, tc.contentLength, rec.Body.Len(), after, before)
			}
			if tc.want == http.StatusBadRequest && after != before {
				t.Fatalf("GET /down on %s with ContentLength %d changed remaining from %d to %d, want no reservation", tc.proto, tc.contentLength, before, after)
			}
			if _, running := r.budget.size(); running != 0 {
				t.Fatalf("GET /down on %s with ContentLength %d left %d tests running", tc.proto, tc.contentLength, running)
			}
		})
	}
}

func mustRequest(t *testing.T, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(headerTest, "1")
	req.Header.Set(principalHeader, "p")
	return req
}

// --- Engine mounts -------------------------------------------------------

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

// testEngine starts an engine on an ephemeral port. It serves with tc, which
// is nil for an engine that only dials.
func testEngine(t *testing.T, tc *tls.Config) *engine.Engine {
	t.Helper()
	c := engine.Config{PrivateKey: privateKey(t), StaticNetwork: true, GSO: true}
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

// env is a serving engine and a dialing engine that hold each other's leases.
type env struct {
	server, client *engine.Engine
	pin            string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	tc, pin := testTLS(t)
	v := &env{server: testEngine(t, tc), client: testEngine(t, nil), pin: pin}
	pair(t, v.server, v.client)
	return v
}

// httpClient returns an HTTP client that sends over the client engine to the
// server engine on protocol p.
func (v *env) httpClient(t *testing.T, p engine.Protocol, policy engine.Policy) *http.Client {
	t.Helper()
	tr := &peerhttp3.Transport{Engine: v.client, Policy: policy, Protocol: p, Resolve: func(host string) (protocol.NodeKey, string, bool) {
		return v.server.PublicKey(), v.pin, host == "peer.invalid"
	}}
	t.Cleanup(func() { _ = tr.Close() })
	return &http.Client{Transport: tr}
}

// mountSvc serves r on its own protocol. mountShared serves it under /svc of
// an HTTP/3 handler. Each returns when the mount is up.
func mountSvc(t *testing.T, r *Responder) {
	t.Helper()
	s, err := r.Serve()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
}

func mountShared(t *testing.T, e *engine.Engine, h http.Handler) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/svc/", http.StripPrefix("/svc", h))
	s, err := peerhttp3.NewServer(e, peerhttp3.H3(), mux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
}

// doCall sends one request with the test header and reads the whole reply.
func doCall(ctx context.Context, cl *http.Client, method, path string, body io.Reader) (status int, header http.Header, data []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://peer.invalid"+path, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set(headerTest, "1")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err = io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s %s: reading the reply: %w", method, path, err)
	}
	return resp.StatusCode, resp.Header, data, nil
}

// callPeer is doCall for the test goroutine: it fails the test on an error.
func callPeer(t *testing.T, cl *http.Client, method, path string, body io.Reader) (status int, header http.Header, data []byte) {
	t.Helper()
	status, header, data, err := doCall(t.Context(), cl, method, path, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, header, data
}

// connIDs returns the server's connection IDs by protocol name for the client.
func (v *env) connIDs(t *testing.T) map[string]string {
	t.Helper()
	ids := map[string]string{}
	for _, c := range v.server.Link(v.client.PublicKey()).Conns {
		ids[c.Protocol] = strconv.FormatUint(uint64(c.ID), 10)
	}
	return ids
}

func TestResponderLastAllowance(t *testing.T) {
	v := newEnv(t)
	cfg := Budget{Bytes: 1 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 4}
	r := testResponder(t, v.server, Options{Budget: cfg}, time.Now)
	mountSvc(t, r)
	mountShared(t, v.server, r.Handler())
	own := v.httpClient(t, Protocol(), engine.DefaultDialPolicy())
	shared := v.httpClient(t, peerhttp3.H3(), engine.DefaultDialPolicy())

	type result struct {
		mount  string
		status int
		body   []byte
		err    error
	}
	results := make(chan result, 2)
	for _, m := range []struct {
		name string
		cl   *http.Client
		path string
	}{{"own", own, "/down"}, {"shared", shared, "/svc/down"}} {
		go func() {
			status, _, body, err := doCall(t.Context(), m.cl, http.MethodGet, m.path+"?bytes=1048576&ms=5000", nil)
			results <- result{m.name, status, body, err}
		}()
	}
	var won, lost []result
	for range 2 {
		res := <-results
		if res.err != nil {
			t.Fatalf("download on %s: %v", res.mount, res.err)
		}
		if res.status == http.StatusOK {
			won = append(won, res)
		} else {
			lost = append(lost, res)
		}
	}
	if len(won) != 1 || len(lost) != 1 {
		t.Fatalf("two downloads for the last allowance: %d won, %d lost, want exactly one of each", len(won), len(lost))
	}
	if len(won[0].body) != 1<<20 {
		t.Fatalf("the winning download on %s carried %d bytes, want %d", won[0].mount, len(won[0].body), 1<<20)
	}
	if lost[0].status != http.StatusTooManyRequests {
		t.Fatalf("the losing download on %s = %d %q, want 429", lost[0].mount, lost[0].status, lost[0].body)
	}
	if code := errorCode(t, string(lost[0].body)); code != "busy" && code != "budget" {
		t.Fatalf("the losing download's error = %q, want busy or budget", code)
	}

	// The spent budget is the same on both mounts, and every reply names its connection.
	ids := v.connIDs(t)
	for _, m := range []struct {
		name, proto string
		cl          *http.Client
		prefix      string
	}{{"own", Protocol().Name, own, ""}, {"shared", "h3", shared, "/svc"}} {
		status, h, body := callPeer(t, m.cl, http.MethodGet, m.prefix+"/", nil)
		var idx Index
		decodeInto(t, string(body), &idx)
		if status != http.StatusOK || idx.RemainingBytes != 0 {
			t.Fatalf("index on %s = %d remaining %d, want 200 with 0 left", m.name, status, idx.RemainingBytes)
		}
		if got := h.Get(headerConn); got == "" || got != ids[m.proto] {
			t.Fatalf("%s on %s = %q, want the server's connection ID %q", headerConn, m.name, got, ids[m.proto])
		}
		if got := h.Get("Cache-Control"); got != "no-store, no-transform" {
			t.Fatalf("Cache-Control on %s = %q", m.name, got)
		}
		status, h, body = callPeer(t, m.cl, http.MethodGet, m.prefix+"/down?bytes=1&ms=100", nil)
		if status != http.StatusTooManyRequests || errorCode(t, string(body)) != "budget" || h.Get("Retry-After") == "" {
			t.Fatalf("download on %s after the budget was spent = %d %q Retry-After %q, want 429 budget with Retry-After", m.name, status, body, h.Get("Retry-After"))
		}
	}
	var stats RemoteStats
	_, _, body := callPeer(t, own, http.MethodGet, "/stats", nil)
	decodeInto(t, string(body), &stats)
	if stats.Conn == nil || stats.Link == nil || stats.Conn.Protocol != Protocol().Name || len(stats.Link.Conns) != 2 {
		t.Fatalf("stats = %s, want this connection and a link of 2 connections", body)
	}
}

func TestResponderLeaseExpiredRefused(t *testing.T) {
	t.Run("retained request", func(t *testing.T) {
		v := newEnv(t)
		cfg := Budget{Bytes: 1 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 4}
		r := testResponder(t, v.server, Options{Budget: cfg}, time.Now)
		contexts := make(chan context.Context, 1)
		mountShared(t, v.server, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			select {
			case contexts <- req.Context():
			default:
			}
			r.Handler().ServeHTTP(w, req)
		}))
		cl := v.httpClient(t, peerhttp3.H3(), engine.DefaultDialPolicy())
		if status, _, _ := callPeer(t, cl, http.MethodGet, "/svc/ping", nil); status != http.StatusNoContent {
			t.Fatalf("ping before the lease ended = %d, want 204", status)
		}
		ctx := <-contexts
		v.server.Expire()
		// Connections close on expiry; replay the retained connection identity
		// directly at the responder to prove its own lease check.
		for _, route := range []struct{ method, target string }{
			{http.MethodGet, "/ping"}, {http.MethodGet, "/"}, {http.MethodGet, "/stats"},
			{http.MethodGet, "/down?bytes=1000&ms=100"}, {http.MethodPut, "/up?bytes=1000&ms=100"},
		} {
			req := httptest.NewRequest(route.method, route.target, nil).WithContext(context.WithoutCancel(ctx))
			req.Header.Set(headerTest, "1")
			rec := httptest.NewRecorder()
			r.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.String()) != "forbidden" {
				t.Fatalf("replayed %s %s after the lease ended = %d %q, want 403 forbidden", route.method, route.target, rec.Code, rec.Body)
			}
		}
		if principals, running := r.budget.size(); principals != 0 || running != 0 {
			t.Fatalf("a replayed request reserved a slot: principals=%d running=%d", principals, running)
		}
	})

	t.Run("slow Authorize", func(t *testing.T) {
		v := newEnv(t)
		cfg := Budget{Bytes: 1 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 4}
		entered, release := make(chan struct{}), make(chan struct{})
		var enter sync.Once
		r := testResponder(t, v.server, Options{Authorize: func(req *http.Request) (string, bool) {
			enter.Do(func() { close(entered) })
			<-release
			return "p", true
		}, Budget: cfg}, time.Now)
		statuses := make(chan int, 1)
		s, err := peerhttp3.NewServer(v.server, Protocol(), http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			sw := &statusWriter{ResponseWriter: w}
			r.Handler().ServeHTTP(sw, req)
			statuses <- sw.status
		}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		cl := v.httpClient(t, Protocol(), engine.DefaultDialPolicy())
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/down?bytes=1000&ms=100", nil)
			if err != nil {
				return
			}
			req.Header.Set(headerTest, "1")
			if resp, err := cl.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}()
		<-entered
		v.server.Expire()
		close(release)
		select {
		case status := <-statuses:
			if status != http.StatusForbidden {
				t.Fatalf("a request authorized after its lease ended = %d, want 403", status)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the responder never answered a request authorized after its lease ended")
		}
		if principals, running := r.budget.size(); principals != 0 || running != 0 {
			t.Fatalf("a request refused after Authorize reserved a slot: principals=%d running=%d", principals, running)
		}
	})
}

// statusWriter records the status the handler under it writes.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func TestResponderLeaseRevokedDuringBlockedWrite(t *testing.T) {
	v := newEnv(t)
	cfg := Budget{Bytes: 32 << 20, Window: time.Minute, MaxBytes: 32 << 20, MaxTime: 10 * time.Second, MaxConcurrent: 4}
	r := testResponder(t, v.server, Options{Budget: cfg}, time.Now)
	mountSvc(t, r)
	// Stream credit of 4 MiB: a reader that stops reading blocks the server's
	// write long before the download's 32 MiB are sent.
	policy := engine.DefaultDialPolicy()
	policy.MaxStreamReceiveWindow = 4 << 20
	cl := v.httpClient(t, Protocol(), policy)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/down?bytes=33554432&ms=8000", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(headerTest, "1")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d, want 200", resp.StatusCode)
	}
	// Never read the body. Wait until the connection has carried the credit.
	if !waitFor(t, 10*time.Second, func() bool {
		for _, c := range v.server.Link(v.client.PublicKey()).Conns {
			if c.Protocol == Protocol().Name && c.BytesSent >= 3<<20 {
				return true
			}
		}
		return false
	}) {
		t.Fatal("the server never filled the reader's stream credit")
	}
	if _, running := r.budget.size(); running != 1 {
		t.Fatalf("running tests while the write is blocked = %d, want 1", running)
	}
	v.server.Expire()
	// The download's own deadline is 8 s away, so only the lease end frees the slots.
	if !waitFor(t, 5*time.Second, func() bool { _, running := r.budget.size(); return running == 0 }) {
		t.Fatal("the slots were still held 5 s after the lease ended")
	}
	if got := r.budget.remaining(v.client.PublicKey().String()); got < 20<<20 {
		t.Fatalf("remaining after the revoked download = %d, want the unsent bytes refunded (at least %d)", got, 20<<20)
	}
}

func TestResponderNilEngineOnEngineMount(t *testing.T) {
	v := newEnv(t)
	r, err := NewResponder(nil, Options{Budget: smallBudget()})
	if err != nil {
		t.Fatal(err)
	}
	s, err := peerhttp3.NewServer(v.server, Protocol(), r.Handler())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	cl := v.httpClient(t, Protocol(), engine.DefaultDialPolicy())
	for _, path := range []string{"/ping", "/stats"} {
		status, _, body := callPeer(t, cl, http.MethodGet, path, nil)
		if status != http.StatusForbidden || errorCode(t, string(body)) != "forbidden" {
			t.Fatalf("GET %s on a responder without an engine, mounted on an engine = %d %q, want 403 forbidden", path, status, body)
		}
	}
}

func TestResponderServeShutdown(t *testing.T) {
	v := newEnv(t)
	r := testResponder(t, v.server, Options{Budget: smallBudget()}, time.Now)
	mountSvc(t, r)
	cl := v.httpClient(t, Protocol(), engine.DefaultDialPolicy())
	if status, _, _ := callPeer(t, cl, http.MethodGet, "/ping", nil); status != http.StatusNoContent {
		t.Fatalf("ping = %d, want 204", status)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := v.server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown with the services mounted: %v", err)
	}
}
