package speedtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// userAuth takes the principal from a header; the user "refused" is refused.
func userAuth(r *http.Request) (string, bool) {
	user := r.Header.Get("X-User")
	return user, user != "refused"
}

// site is a handler behind a TLS server that offers HTTP/2 and HTTP/1.1.
type site struct {
	url    string
	h1, h2 *http.Client
}

func serve(t *testing.T, h http.Handler) site {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// Keep-alives stay on, so that a reply's Connection: close is the server's.
	h1 := pinned(srv.Client().Transport.(*http.Transport))
	t.Cleanup(h1.CloseIdleConnections)
	return site{url: srv.URL, h1: &http.Client{Transport: h1}, h2: srv.Client()}
}

// send makes one request of a test client, with the test header.
func (s site) send(t *testing.T, ctx context.Context, method, path, user string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, s.url+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(testHeader, "1")
	req.Header.Set("X-User", user)
	resp, err := s.h1.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (s site) status(t *testing.T, method, path, user string, body io.Reader) int {
	t.Helper()
	resp := s.send(t, t.Context(), method, path, user, body)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// noUnwrap is a middleware's ResponseWriter that hides the one under it.
type noUnwrap struct{ http.ResponseWriter }

func TestHandlerRefusals(t *testing.T) {
	h := NewHandler(userAuth)
	s := serve(t, h)

	// ping sends a ping of the user "a", with or without the test header.
	ping := func(client *http.Client, header string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.url+pathPing, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-User", "a")
		if header != "" {
			req.Header.Set(testHeader, header)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	if resp := ping(s.h2, "1"); resp.ProtoMajor != 2 || resp.StatusCode != http.StatusHTTPVersionNotSupported {
		t.Errorf("over %s: status %d, want 505 over HTTP/2", resp.Proto, resp.StatusCode)
	}
	if resp := ping(s.h1, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("without the test header: status %d, want 403", resp.StatusCode)
	}

	for _, c := range []struct {
		name, method, path, user string
		want                     int
	}{
		{"served", http.MethodGet, pathPing, "a", http.StatusNoContent},
		{"refused", http.MethodGet, pathPing, "refused", http.StatusForbidden},
		{"empty principal", http.MethodGet, pathPing, "", http.StatusForbidden},
		{"refused, unknown path", http.MethodGet, "/other", "refused", http.StatusForbidden},
		{"unknown path", http.MethodGet, "/other", "a", http.StatusNotFound},
		{"wrong method", http.MethodPost, pathPing, "a", http.StatusMethodNotAllowed},
		{"bad query", http.MethodGet, pathDown + "?mode=check&need=1", "a", http.StatusBadRequest},
	} {
		if got := s.status(t, c.method, c.path, c.user, nil); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}

	if got := serve(t, NewHandler(nil)).status(t, http.MethodGet, pathPing, "a", nil); got != http.StatusForbidden {
		t.Errorf("nil authorize over HTTPS: status %d, want 403", got)
	}

	// Without deadlines a silent client would hold its slot for good.
	wrapped := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(noUnwrap{w}, r) }))
	if got := wrapped.status(t, http.MethodGet, pathPing, "a", nil); got != http.StatusInternalServerError {
		t.Errorf("a writer without Unwrap: status %d, want 500", got)
	}
}

func TestHandlerUploads(t *testing.T) {
	h := NewHandler(userAuth).(*server)
	h.maxBytes = 64 << 10
	s := serve(t, h)

	resp := s.send(t, t.Context(), http.MethodPut, pathUp+"?mode=full", "a", bytes.NewReader(make([]byte, h.maxBytes)))
	var out reply
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || out.Stop != StopBytes || out.Bytes != h.maxBytes {
		t.Errorf("an upload of the cap: status %d, reply %+v", resp.StatusCode, out)
	}
	if !resp.Close {
		t.Error("an upload over HTTP/1.1 kept its connection")
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Errorf("X-Accel-Buffering %q, want no", got)
	}

	over := bytes.NewReader(make([]byte, h.maxBytes+1))
	if got := s.status(t, http.MethodPut, pathUp+"?mode=full", "b", over); got != http.StatusRequestEntityTooLarge {
		t.Errorf("an upload over the cap: status %d, want 413", got)
	}

	// The upload stops partway through a chunk, so the read that gives up still
	// holds the bytes that came before the silence.
	addr := strings.TrimPrefix(s.url, "https://")
	conn, err := tls.Dial("tcp", addr, s.h1.Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(2 * fullHorizon)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	chunk := strings.Repeat("x", 1<<10)
	_, _ = io.WriteString(conn, "PUT "+pathUp+"?mode=full HTTP/1.1\r\nHost: "+addr+"\r\n"+testHeader+": 1\r\nX-User: c\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n400\r\n"+chunk+"\r\n")
	time.Sleep(200 * time.Millisecond) // the server reads the first chunk
	_, _ = io.WriteString(conn, "8000\r\n"+chunk)
	stalled, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalled.Body.Close() }()
	if stalled.StatusCode != http.StatusRequestTimeout {
		t.Errorf("a stalled upload: status %d, want 408", stalled.StatusCode)
	}
	if took := time.Since(start); took > fullHorizon {
		t.Errorf("a stalled upload held its slot for %v", took)
	}

	// A check of 25 Mbit/s at 6.5 is judged by eventRule with settle=1, which
	// names a rate, and by evaluator without it, which replies as it always has.
	slow := serve(t, NewHandler(userAuth))
	for _, c := range []struct{ user, settle string }{{"settled", "&settle=1"}, {"legacy", ""}} {
		resp := slow.send(t, t.Context(), http.MethodPut, pathUp+"?mode=check&need=25000000&rtt_ms=100"+c.settle, c.user, trickle(t))
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var out reply
		var fields map[string]any
		if err := errors.Join(json.Unmarshal(body, &out), json.Unmarshal(body, &fields)); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if c.settle != "" {
			if out.Kind == EstimateUnknown || out.Verdict != VerdictNo || out.Bps < 1_000_000 || out.Bps > 12_000_000 {
				t.Errorf("with settle=1: %s", body)
			}
			continue
		}
		for name := range fields {
			if !slices.Contains([]string{"verdict", "reason", "bps", "bytes", "duration_ns"}, name) {
				t.Errorf("without settle=1: a new field in %s", body)
			}
		}
		if out.Verdict == VerdictYes {
			t.Errorf("without settle=1: %s", body)
		}
	}
}

// trickle is a request body that sends 8 KiB every 10 ms, about 6.5 Mbit/s,
// until its request drops it or 6 s have passed.
func trickle(t *testing.T) io.Reader {
	t.Helper()
	r, w := io.Pipe()
	t.Cleanup(func() { _ = r.Close() })
	go func() {
		defer func() { _ = w.Close() }()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		chunk := make([]byte, 8<<10)
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); <-tick.C {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}()
	return r
}

// A ping shows the live number of the caller's own upload, asked for by its id,
// and nobody else's.
func TestPingShowsOnlyOwnUpload(t *testing.T) {
	s := serve(t, NewHandler(userAuth))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.url+pathUp+"?mode=full&id=upload1", trickle(t))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(testHeader, "1")
	req.Header.Set("X-User", "a")
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := s.h1.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	defer func() {
		cancel()
		<-done
	}()

	ping := func(user, id string) string {
		t.Helper()
		resp := s.send(t, t.Context(), http.MethodGet, pathPing+"?id="+id, user, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("ping of %s with id %s: status %d, want 204", user, id, resp.StatusCode)
		}
		_ = resp.Body.Close()
		return resp.Header.Get(progressHeader)
	}
	for deadline := time.After(3 * time.Second); ; {
		if live, ok := parseProgress(ping("a", "upload1")); ok && live.Bps > 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("the upload's own ping showed nothing")
		case <-time.After(150 * time.Millisecond):
		}
	}
	if got := ping("b", "upload1"); got != "" {
		t.Errorf("another caller saw %q", got)
	}
	if got := ping("a", "upload2"); got != "" {
		t.Errorf("another id of the same caller saw %q", got)
	}
	if got := s.status(t, http.MethodGet, pathPing+"?id=a-b", "a", nil); got != http.StatusBadRequest {
		t.Errorf("a malformed id: status %d, want 400", got)
	}
}

func TestHandlerSlots(t *testing.T) {
	s := serve(t, NewHandler(userAuth))
	// A check this slow runs for its whole horizon.
	const check, full = pathDown + "?mode=check&need=100000", pathDown + "?mode=full"

	// hold starts a download, which holds its slots until stop.
	hold := func(path, user string) (stop context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		if resp := s.send(t, ctx, http.MethodGet, path, user, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s as %s: status %d, want 200", path, user, resp.StatusCode)
		}
		return cancel
	}
	refused := func(path, user, retry string) {
		t.Helper()
		resp := s.send(t, t.Context(), http.MethodGet, path, user, nil)
		if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != retry {
			t.Errorf("%s as %s: status %d, Retry-After %q; want 429, %s", path, user, resp.StatusCode, resp.Header.Get("Retry-After"), retry)
		}
		_ = resp.Body.Close()
	}

	stop := hold(check, "a")
	refused(check, "a", retryCheck) // one test per principal
	refused(full, "a", retryFull)   // of either class
	for _, user := range []string{"b", "c", "d"} {
		hold(check, user)
	}
	refused(check, "e", retryCheck) // four checks in all
	hold(full, "e")
	refused(full, "f", retryFull) // one full test in all

	stop()
	// The server sees the client go at its next write.
	deadline := time.After(3 * time.Second)
	for {
		ctx, cancel := context.WithCancel(t.Context())
		resp := s.send(t, ctx, http.MethodGet, check, "a", nil)
		code := resp.StatusCode
		cancel()
		if code == http.StatusOK {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("the slot of an ended test stays taken: status %d", code)
		case <-time.After(10 * time.Millisecond):
		}
	}
}
