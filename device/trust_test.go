package device

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// useVerifier runs the Android path: coordination and signaling are verified by
// the installed callback and by nothing else.
func useVerifier(t *testing.T, v func(host string, chainDER []byte) error) {
	t.Helper()
	old := usesVerifier
	usesVerifier = func() bool { return true }
	SetTrustVerifier(v)
	t.Cleanup(func() {
		usesVerifier = old
		SetTrustVerifier(nil)
	})
}

func fetch(cfg *tls.Config, url string) error {
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(url)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func TestVerifierDecidesEveryHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	leaf := srv.Certificate().Raw
	r := newRig(t, nil)

	t.Run("no verifier fails", func(t *testing.T) {
		useVerifier(t, nil)
		if err := fetch(r.c.tlsFor("example.com"), srv.URL); err == nil {
			t.Fatal("a handshake succeeded with no verifier installed")
		}
	})
	t.Run("a verifier that refuses fails with its error", func(t *testing.T) {
		useVerifier(t, func(string, []byte) error { return errors.New("untrusted by the platform") })
		err := fetch(r.c.tlsFor("example.com"), srv.URL)
		if err == nil || !strings.Contains(err.Error(), "untrusted by the platform") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a chain the verifier passes still needs the hostname to match", func(t *testing.T) {
		useVerifier(t, func(string, []byte) error { return nil })
		if err := fetch(r.c.tlsFor("wrong.test"), srv.URL); err == nil {
			t.Fatal("a handshake succeeded for a host the leaf does not name")
		}
	})
	t.Run("the verifier gets the dialed host and the chain", func(t *testing.T) {
		var host string
		var chain []byte
		useVerifier(t, func(h string, c []byte) error { host, chain = h, c; return nil })
		if err := fetch(r.c.tlsFor("example.com"), srv.URL); err != nil {
			t.Fatal(err)
		}
		if host != "example.com" || !bytes.Equal(chain, leaf) {
			t.Fatalf("host = %q, chain matches = %v", host, bytes.Equal(chain, leaf))
		}
	})
	t.Run("an IP literal is handed over as the host", func(t *testing.T) {
		var host string
		useVerifier(t, func(h string, _ []byte) error { host = h; return nil })
		if err := fetch(r.c.tlsFor("127.0.0.1"), srv.URL); err != nil {
			t.Fatal(err)
		}
		if host != "127.0.0.1" {
			t.Fatalf("host = %q", host)
		}
	})
	t.Run("a resumed session runs the callback again", func(t *testing.T) {
		var mu sync.Mutex
		calls, resumed := 0, 0
		useVerifier(t, func(string, []byte) error { mu.Lock(); calls++; mu.Unlock(); return nil })
		cfg := r.c.tlsFor("example.com")
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		inner := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if cs.DidResume {
				mu.Lock()
				resumed++
				mu.Unlock()
			}
			return inner(cs)
		}
		for range 2 {
			if err := fetch(cfg, srv.URL); err != nil {
				t.Fatal(err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if calls != 2 || resumed < 1 {
			t.Fatalf("verifier calls = %d, resumed handshakes = %d", calls, resumed)
		}
	})
}

func TestCoordinationAndSignalingAreVerifiedForTheirOwnHosts(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	var mu sync.Mutex
	var hosts []string
	useVerifier(t, func(h string, _ []byte) error { mu.Lock(); hosts = append(hosts, h); mu.Unlock(); return nil })
	r := newRig(t, nil)
	r.ready()

	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{srv.Certificate()}}
	coordination := r.session(1).lastOpts().TLSConfig
	signaling := r.launches[0].tls("signal.test")
	for name, cfg := range map[string]*tls.Config{"coordination": coordination, "signaling": signaling} {
		if cfg == nil || !cfg.InsecureSkipVerify || cfg.VerifyConnection == nil {
			t.Fatalf("%s is not verified by the callback: %+v", name, cfg)
		}
		_ = cfg.VerifyConnection(state) // the leaf names neither host; only the callback's input matters here
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hosts) != 2 || !(hosts[0] == "coord.test" || hosts[1] == "coord.test") || !(hosts[0] == "signal.test" || hosts[1] == "signal.test") {
		t.Fatalf("verified hosts = %v", hosts)
	}
}
