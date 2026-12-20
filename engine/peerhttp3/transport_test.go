package peerhttp3

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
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

func TestTransportRefusesUnresolvedHost(t *testing.T) {
	// No engine exists: resolving an unknown host must fail before socket use.
	tr := &Transport{Policy: engine.DefaultDialPolicy(), Resolve: func(string) (protocol.NodeKey, string, bool) { return protocol.NodeKey{}, "", false }}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Error(err)
		}
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://unknown.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.RoundTrip(req); err == nil || res != nil {
		t.Fatalf("unresolved request = %v, %v", res, err)
	}
}

func failedHTTP3(t *testing.T, dials *atomic.Int32) *http3.Transport {
	t.Helper()
	h := &http3.Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
		dials.Add(1)
		return nil, &dialError{errors.New("injected dial failure")}
	}}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func cachedFailure(t *testing.T, k protocol.NodeKey, pin string, dials *atomic.Int32) *Transport {
	t.Helper()
	tr := &Transport{Engine: &engine.Engine{}, Policy: engine.DefaultDialPolicy(), hosts: map[string]*hostTransport{
		"peer.invalid": {key: k, pin: pin, http: failedHTTP3(t, dials)},
	}}
	// Each host transport closes in its own cleanup; this ends the drain watcher.
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func TestTransportSamePinKeepsPool(t *testing.T) {
	k := protocol.NodeKey{1}
	pin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	var dials, attempts atomic.Int32
	tr := cachedFailure(t, k, pin, &dials)
	entry := tr.hosts["peer.invalid"]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resolves := 0
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) {
		resolves++
		// Let one unchanged resolution finish before ending the wait. An
		// incorrect retry on that resolution must reach the network boundary.
		if resolves == 3 {
			cancel()
		}
		return k, strings.Clone(pin), true
	}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GetConn: func(string) { attempts.Add(1) }})
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tr.RoundTrip(r); err == nil || res != nil {
		t.Fatalf("failed connection returned %v/%v", res, err)
	}
	if tr.hosts["peer.invalid"] != entry {
		t.Fatal("same pin replaced pooled transport")
	}
	if dials.Load() != 1 || attempts.Load() != 1 {
		t.Fatalf("same pin dials=%d attempts=%d, want 1/1", dials.Load(), attempts.Load())
	}
}

// A caller that ends while the retry waits for a new identity gets its own
// cause, as the doc of RoundTrip says, not the dial error of the first attempt.
func TestTransportRetryWaitReturnsContextCause(t *testing.T) {
	k := protocol.NodeKey{1}
	pin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	var dials atomic.Int32
	tr := cachedFailure(t, k, pin, &dials)
	errStop := errors.New("test: the caller is done")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	resolves := 0
	tr.Resolve = func(string) (protocol.NodeKey, string, bool) {
		resolves++
		if resolves == 3 {
			cancel(errStop)
		}
		return k, strings.Clone(pin), true
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.RoundTrip(r)
	if res != nil || !errors.Is(err, errStop) {
		t.Fatalf("RoundTrip returned %v/%v, want the caller's cause %v", res, err, errStop)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials=%d, want 1", dials.Load())
	}
}

func TestTransportRetriesOnlyChangedIdentity(t *testing.T) {
	for _, row := range []struct {
		name, method, change string
		body                 bool
		want                 int32
	}{
		{"get_pin", http.MethodGet, "pin", false, 2},
		{"head_pin", http.MethodHead, "pin", false, 2},
		{"get_key", http.MethodGet, "key", false, 2},
		{"head_key", http.MethodHead, "key", false, 2},
		{"post", http.MethodPost, "pin", false, 1},
		{"get_body", http.MethodGet, "pin", true, 1},
		{"head_body", http.MethodHead, "key", true, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			k := protocol.NodeKey{1}
			pin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
			nextKey, nextPin := k, pin
			if row.change == "key" {
				nextKey = protocol.NodeKey{2}
			} else {
				digest := make([]byte, sha256.Size)
				digest[0] = 1
				nextPin = base64.StdEncoding.EncodeToString(digest)
			}
			var dials atomic.Int32
			tr := cachedFailure(t, k, pin, &dials)
			resolves := 0
			tr.Resolve = func(string) (protocol.NodeKey, string, bool) {
				resolves++
				if resolves == 1 {
					return k, pin, true
				}
				// Seed the replacement connection's network failure boundary.
				tr.hosts["peer.invalid"] = &hostTransport{key: nextKey, pin: nextPin, http: failedHTTP3(t, &dials)}
				return nextKey, nextPin, true
			}
			var body io.Reader
			if row.body {
				body = strings.NewReader("payload")
			}
			r, err := http.NewRequestWithContext(t.Context(), row.method, "https://peer.invalid/media", body)
			if err != nil {
				t.Fatal(err)
			}
			if res, err := tr.RoundTrip(r); err == nil || res != nil {
				t.Fatalf("failed connection returned %v/%v", res, err)
			}
			if dials.Load() != row.want {
				t.Fatalf("dial attempts=%d, want %d", dials.Load(), row.want)
			}
		})
	}
}

func TestTransportMalformedPinBeforePackets(t *testing.T) {
	for _, pin := range []string{"!", "", "YQ=="} {
		t.Run(pin, func(t *testing.T) {
			// No engine: malformed pins must fail before adapter access.
			tr := &Transport{Policy: engine.DefaultDialPolicy(), Resolve: func(string) (protocol.NodeKey, string, bool) { return protocol.NodeKey{1}, pin, true }}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.RoundTrip(r)
			if err == nil || !strings.Contains(err.Error(), "pin") || res != nil || tr.hosts != nil {
				t.Fatalf("malformed pin result=%v/%v, transport initialized=%v", res, err, tr.hosts != nil)
			}
		})
	}
}

func TestConnFromContextWithoutConnection(t *testing.T) {
	if c, ok := ConnFromContext(context.Background()); ok || c != nil {
		t.Fatalf("connection = %v/%v, want absent", c, ok)
	}
}

// pairClient lets client and each host reach only each other, then waits for
// direct paths. pair does the same for exactly two engines.
func pairClient(t *testing.T, client *engine.Engine, hosts ...*engine.Engine) {
	t.Helper()
	peer := func(e *engine.Engine) engine.Peer {
		return engine.Peer{NodeKey: e.PublicKey(), DiscoKey: e.DiscoKey(), Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), e.LocalPort())}, Expires: time.Now().Add(time.Minute)}
	}
	var peers []engine.Peer
	for _, h := range hosts {
		peers = append(peers, peer(h))
		if err := h.SetPeers([]engine.Peer{peer(client)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.SetPeers(peers); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for _, h := range hosts {
		for client.Path(h.PublicKey()).Class != "direct" || h.Path(client.PublicKey()).Class != "direct" {
			select {
			case <-ctx.Done():
				t.Fatal("direct discovery: ", ctx.Err())
			case <-tick.C:
			}
		}
	}
}

// TestSetPolicyAppliesAtTheNextDial holds a request open on one host, changes
// the policy, and checks which policy each later dial used: a dial to another
// host and a redial to the first host through its existing entry use the new
// one, the held request finishes on its old connection, and one QUIC transport
// serves them all.
func TestSetPolicyAppliesAtTheNextDial(t *testing.T) {
	tc, pin := testTLS(t)
	client := testEngine(t, privateKey(t), 0, nil)
	hostA, hostB := testEngine(t, privateKey(t), 0, tc), testEngine(t, privateKey(t), 0, tc)
	pairClient(t, client, hostA, hostB)
	release, started := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseHeld := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHeld)
	handlerA := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/held" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-release:
			_, _ = io.WriteString(w, "tail")
		case <-r.Context().Done():
		}
	})
	startServer(t, hostA, handlerA)
	startServer(t, hostB, rangeHandler())

	keys := map[string]protocol.NodeKey{"a.invalid": hostA.PublicKey(), "b.invalid": hostB.PublicKey()}
	tr := &Transport{Engine: client, Policy: engine.DefaultDialPolicy(), Resolve: func(host string) (protocol.NodeKey, string, bool) {
		k, ok := keys[host]
		return k, pin, ok
	}}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Error(err)
		}
	})
	type dial struct {
		host string
		ack  bool
	}
	var mu sync.Mutex
	var dials []dial
	tr.dialed = func(host string, c *quic.Config) {
		mu.Lock()
		defer mu.Unlock()
		dials = append(dials, dial{host, c.ACKDecimation})
	}
	dialsOf := func(host string) []dial {
		mu.Lock()
		defer mu.Unlock()
		var out []dial
		for _, d := range dials {
			if d.host == host {
				out = append(out, d)
			}
		}
		return out
	}
	get := func(url string) *http.Response {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	drain := func(res *http.Response) string {
		t.Helper()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.Body.Close(); err != nil {
			t.Fatal(err)
		}
		return string(body)
	}

	held := get("https://a.invalid/held")
	<-started

	if err := tr.SetPolicy(engine.Policy{}); err == nil {
		t.Fatal("SetPolicy accepted a policy with no loss profile")
	}
	flipped := engine.DefaultDialPolicy()
	flipped.ACKDecimation = false
	if err := tr.SetPolicy(flipped); err != nil {
		t.Fatal(err)
	}

	if got := drain(get("https://b.invalid/media")); got != "0123456789abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("host b body = %q", got)
	}
	releaseHeld()
	if got := drain(held); got != "tail" {
		t.Fatalf("held request body = %q, want tail", got)
	}
	if d := dialsOf("a.invalid"); len(d) != 1 {
		t.Fatalf("host a dials after the held request ended = %v, want one: it must finish on its old connection", d)
	}

	// Once the old connection is idle, closing idle connections leaves host a's
	// entry in place without a connection, so the next request dials through it.
	deadline := time.Now().Add(5 * time.Second)
	for len(dialsOf("a.invalid")) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("host a was not dialed again within 5s")
		}
		tr.CloseIdleConnections()
		drain(get("https://a.invalid/media"))
	}

	want := map[string][]dial{"a.invalid": {{"a.invalid", true}, {"a.invalid", false}}, "b.invalid": {{"b.invalid", false}}}
	for host, w := range want {
		if got := dialsOf(host); !slices.Equal(got, w) {
			t.Errorf("dials to %s = %v, want %v (ACKDecimation of each, in order)", host, got, w)
		}
	}
}

// trackedBody records whether the request body was closed.
type trackedBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *trackedBody) Close() error { b.closed.Store(true); return nil }

// http.RoundTripper requires RoundTrip to close the request body even when it
// returns an error, and an upload that hands its body over and gets an early
// error back would otherwise leak whatever the body holds open.
func TestTransportClosesRequestBodyOnEarlyErrors(t *testing.T) {
	pin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	resolved := func(string) (protocol.NodeKey, string, bool) { return protocol.NodeKey{1}, pin, true }
	for _, row := range []struct {
		name string
		url  string
		tr   func() *Transport
	}{
		{"not https", "http://peer.invalid/up", func() *Transport { return &Transport{Policy: engine.DefaultDialPolicy(), Resolve: resolved} }},
		{"invalid policy", "https://peer.invalid/up", func() *Transport { return &Transport{Policy: engine.Policy{Loss: "bogus"}, Resolve: resolved} }},
		{"no resolver", "https://peer.invalid/up", func() *Transport { return &Transport{Policy: engine.DefaultDialPolicy()} }},
		{"unresolved host", "https://peer.invalid/up", func() *Transport {
			return &Transport{Policy: engine.DefaultDialPolicy(), Resolve: func(string) (protocol.NodeKey, string, bool) { return protocol.NodeKey{}, "", false }}
		}},
		{"invalid pin", "https://peer.invalid/up", func() *Transport {
			return &Transport{Policy: engine.DefaultDialPolicy(), Resolve: func(string) (protocol.NodeKey, string, bool) { return protocol.NodeKey{1}, "bogus", true }}
		}},
		{"no engine", "https://peer.invalid/up", func() *Transport { return &Transport{Policy: engine.DefaultDialPolicy(), Resolve: resolved} }},
		{"engine draining", "https://peer.invalid/up", func() *Transport {
			e := testEngine(t, privateKey(t), 0, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := e.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			return &Transport{Engine: e, Policy: engine.DefaultDialPolicy(), Resolve: resolved}
		}},
		{"closed", "https://peer.invalid/up", func() *Transport {
			tr := &Transport{Engine: &engine.Engine{}, Policy: engine.DefaultDialPolicy(), Resolve: resolved}
			if err := tr.Close(); err != nil {
				t.Fatal(err)
			}
			return tr
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			body := &trackedBody{Reader: strings.NewReader("upload")}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPut, row.url, body)
			if err != nil {
				t.Fatal(err)
			}
			if res, err := row.tr().RoundTrip(r); err == nil || res != nil {
				t.Fatalf("RoundTrip = %v, %v, want an error", res, err)
			}
			if !body.closed.Load() {
				t.Fatal("the request body stayed open after the error")
			}
		})
	}
}

// A bodyless GET that waits for a new identity after a failed dial ends with
// engine.ErrShutdown once the engine's Shutdown starts, not at the handshake
// timeout.
func TestTransportRetryWaitEndsWhenEngineDrains(t *testing.T) {
	e := testEngine(t, privateKey(t), 0, nil)
	k := protocol.NodeKey{1}
	pin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	var dials atomic.Int32
	tr := &Transport{Engine: e, Policy: engine.DefaultDialPolicy(), hosts: map[string]*hostTransport{
		"peer.invalid": {key: k, pin: pin, http: failedHTTP3(t, &dials)},
	}, Resolve: func(string) (protocol.NodeKey, string, bool) { return k, pin, true }}
	t.Cleanup(func() { _ = tr.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/media", nil)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		res, err := tr.RoundTrip(r)
		if res != nil {
			_ = res.Body.Close()
		}
		result <- err
	}()
	// The first dial failed, so the request now waits for a new identity.
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for dials.Load() == 0 {
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatal("the request never dialed")
		}
	}
	sctx, scancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer scancel()
	if err := e.Shutdown(sctx); err != nil {
		t.Fatalf("Shutdown = %v, want nil", err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, engine.ErrShutdown) {
			t.Fatalf("RoundTrip = %v, want engine.ErrShutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RoundTrip was still waiting for a new identity 3s after the engine's Shutdown")
	}
}
