package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestWebSocketDialerWithStatus checks that an upgrade answered with a status
// other than 101 reports that status and its Retry-After, and that the plain
// dialer fails the same way without a hook.
func TestWebSocketDialerWithStatus(t *testing.T) {
	refuseUpgrade(t, http.StatusUnauthorized, "", 0)
	refuseUpgrade(t, http.StatusServiceUnavailable, "7", 7*time.Second)
}

// refuseUpgrade serves a TLS endpoint that answers every request with code and
// the Retry-After value retryAfter (none when empty), dials it, and expects the
// status hook to see code and want exactly once.
func refuseUpgrade(t *testing.T, code int, retryAfter string, want time.Duration) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tlsConfig := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	type call struct {
		code       int
		retryAfter time.Duration
	}
	var calls []call // the dial calls the hook on its own goroutine, so no lock
	dial := WebSocketDialerWithStatus(tlsConfig, nil, func(gotCode int, gotRetryAfter time.Duration) {
		calls = append(calls, call{gotCode, gotRetryAfter})
	})
	if _, err := dial(t.Context(), srv.URL); err == nil {
		t.Fatalf("status %d: dial against a server that refuses the upgrade succeeded", code)
	}
	if len(calls) != 1 || calls[0] != (call{code, want}) {
		t.Fatalf("status hook calls = %v, want one call of %v", calls, call{code, want})
	}
	if _, err := WebSocketDialer(tlsConfig, nil)(t.Context(), srv.URL); err == nil {
		t.Fatalf("status %d: WebSocketDialer against a server that refuses the upgrade succeeded", code)
	}
}

// A redirected upgrade is not followed: the credential headers would reach
// another place.
func TestWebSocketDialerFollowsNoRedirect(t *testing.T) {
	var reached atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer elsewhere.Close()
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()
	pool := x509.NewCertPool()
	pool.AddCert(redirecting.Certificate()) // the test servers share one certificate
	headers := func(context.Context) (http.Header, error) { return http.Header{"X-Credential": {"token-1"}}, nil }
	dial := WebSocketDialer(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, headers)
	if _, err := dial(t.Context(), redirecting.URL); err == nil {
		t.Fatal("a redirected dial succeeded")
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("%d requests followed the redirect", n)
	}
}
