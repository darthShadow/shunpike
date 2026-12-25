package signaling

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

// outageStore reads no device: a store that cannot answer.
type outageStore struct{ server.Store }

func (outageStore) Device(context.Context, server.DeviceRef, time.Time) (server.Device, error) {
	return server.Device{}, server.ErrUnavailable
}

// deviceReadStore counts the Device reads Server.Authorize makes.
type deviceReadStore struct {
	server.Store
	reads atomic.Int32
}

func (s *deviceReadStore) Device(ctx context.Context, ref server.DeviceRef, now time.Time) (server.Device, error) {
	s.reads.Add(1)
	return s.Store.Device(ctx, ref, now)
}

// regionOn returns a region over a server on st, sharing the fixture's directory.
func (f *regionFixture) regionOn(t *testing.T, st server.Store) *Region {
	t.Helper()
	r, err := NewRegion(RegionOptions{Server: newTestServer(t, st, server.Options{}), Directory: f.d})
	requireNoError(t, err)
	t.Cleanup(func() { requireNoError(t, r.Close()) })
	return r
}

// socketServe serves one WebSocket request for r and p, as Region.ServeWebSocket does.
type socketServe func(r *Region, w http.ResponseWriter, req *http.Request, p server.Principal) error

// socketTest is a TLS server that runs serve for each request and sends the error it
// returns to errs. Its tls config trusts the server's certificate.
type socketTest struct {
	srv  *httptest.Server
	tls  *tls.Config
	errs chan error
}

func newSocketTest(t *testing.T, r *Region, p server.Principal, serve socketServe) *socketTest {
	t.Helper()
	st := &socketTest{errs: make(chan error, 8)}
	st.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		st.errs <- serve(r, w, req, p)
	}))
	t.Cleanup(st.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(st.srv.Certificate())
	st.tls = &tls.Config{RootCAs: pool}
	return st
}

// served waits for the error of the next request the server finished serving.
func (st *socketTest) served(t *testing.T, ctx context.Context) error {
	t.Helper()
	select {
	case err := <-st.errs:
		return err
	case <-ctx.Done():
		t.Fatal("the handler did not return:", ctx.Err())
		return nil
	}
}

func TestOffersDERP(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"none", nil, false},
		{"other_only", []string{"other"}, false},
		{"derp_only", []string{"derp"}, true},
		{"derp_among_others", []string{"other, derp, third"}, true},
		{"separate_header_lines", []string{"other", "derp"}, true},
		{"any_case", []string{"DERP"}, true},
		{"longer_token", []string{"derp2, xderp"}, false},
		{"empty_tokens", []string{" , "}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add("Sec-WebSocket-Protocol", v)
			}
			if got := OffersDERP(h); got != tc.want {
				t.Fatalf("OffersDERP(%q) = %v, want %v", tc.values, got, tc.want)
			}
		})
	}
}

// TestServeWebSocketSubprotocols dials with websocket.Dial and explicit subprotocols,
// because the engine's dialer always offers derp.
func TestServeWebSocketSubprotocols(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offer  []string
		status int
	}{
		{"no_offer", nil, http.StatusBadRequest},
		{"other_only", []string{"other"}, http.StatusBadRequest},
		{"derp_among_others", []string{"derp", "other"}, http.StatusSwitchingProtocols},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRegionFixture(t)
			st := newSocketTest(t, f.r, f.p, (*Region).ServeWebSocket)
			c, resp, err := websocket.Dial(f.ctx, st.srv.URL, &websocket.DialOptions{HTTPClient: st.srv.Client(), Subprotocols: tc.offer})
			if resp == nil {
				t.Fatalf("no HTTP response (err %v), want status %d", err, tc.status)
			}
			if resp.StatusCode != tc.status {
				if c != nil {
					_ = c.CloseNow()
				}
				t.Fatalf("status = %d (err %v), want %d", resp.StatusCode, err, tc.status)
			}
			if tc.status != http.StatusSwitchingProtocols {
				if err == nil {
					_ = c.CloseNow()
					t.Fatal("dial succeeded, want a refused upgrade")
				}
				if got := st.served(t, f.ctx); !errors.Is(got, protocol.ErrInvalid) {
					t.Fatalf("ServeWebSocket = %v, want %v", got, protocol.ErrInvalid)
				}
				return
			}
			requireNoError(t, err)
			if got := c.Subprotocol(); got != "derp" {
				t.Errorf("selected subprotocol = %q, want derp", got)
			}
			_ = c.CloseNow()
			_ = st.served(t, f.ctx)
		})
	}
}

// testStatusRows runs the refusal rows against serve. A refused request must reach the
// client as an HTTP status before any upgrade: the engine's dialer reports the status
// to its callback only for an answer other than 101.
func testStatusRows(t *testing.T, serve socketServe) {
	for _, tc := range []struct {
		name       string
		setup      func(t *testing.T, f *regionFixture) (*Region, server.Principal)
		status     int
		retryAfter bool
		err        error
	}{
		{"closed_region", func(t *testing.T, f *regionFixture) (*Region, server.Principal) {
			requireNoError(t, f.r.Close())
			return f.r, f.p
		}, http.StatusServiceUnavailable, false, net.ErrClosed},
		{"expired_principal", func(t *testing.T, f *regionFixture) (*Region, server.Principal) {
			p := f.p
			p.Expires = time.Now().Add(-time.Second)
			return f.r, p
		}, http.StatusUnauthorized, false, server.ErrUnauthorized},
		{"store_outage", func(t *testing.T, f *regionFixture) (*Region, server.Principal) {
			return f.regionOn(t, outageStore{f.st}), f.p
		}, http.StatusServiceUnavailable, true, server.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRegionFixture(t)
			r, p := tc.setup(t, f)
			st := newSocketTest(t, r, p, serve)
			var calls int
			var code int
			var retry time.Duration
			dial := engine.WebSocketDialerWithStatus(st.tls, nil, func(c int, after time.Duration) { calls, code, retry = calls+1, c, after })
			conn, err := dial(f.ctx, st.srv.URL)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("dial succeeded, want an upgrade refused with status %d", tc.status)
			}
			if calls != 1 || code != tc.status {
				t.Fatalf("status callback: %d calls, last status %d (dial error %v), want one call with %d", calls, code, err, tc.status)
			}
			if tc.retryAfter != (retry > 0) {
				t.Errorf("Retry-After = %v, want one: %v", retry, tc.retryAfter)
			}
			if got := st.served(t, f.ctx); !errors.Is(got, tc.err) {
				t.Fatalf("ServeWebSocket = %v, want %v", got, tc.err)
			}
		})
	}
}

func TestServeWebSocketStatus(t *testing.T) {
	testStatusRows(t, (*Region).ServeWebSocket)
}

// TestServeWebSocketServes upgrades an authorized device and runs its ClientInfo
// through the region: the device is listed once admitted, and its principal was
// authorized twice, once before the upgrade and once by ClientInfo.
func TestServeWebSocketServes(t *testing.T) {
	f := newRegionFixture(t)
	reads := &deviceReadStore{Store: f.st}
	r := f.regionOn(t, reads)
	st := newSocketTest(t, r, f.p, (*Region).ServeWebSocket)
	nc, err := engine.WebSocketDialer(st.tls, nil)(f.ctx, st.srv.URL)
	requireNoError(t, err)
	t.Cleanup(func() { _ = nc.Close() })
	c, err := derp.NewClient(f.device, nc, bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc)), t.Logf)
	requireNoError(t, err)
	m, err := c.Recv()
	requireNoError(t, err)
	if _, ok := m.(derp.ServerInfoMessage); !ok {
		t.Fatalf("first message = %T, want ServerInfo", m)
	}
	if got, want := r.StreamKeys(), []protocol.NodeKey{f.p.NodeKey}; !slices.Equal(got, want) {
		t.Fatalf("StreamKeys = %v, want %v", got, want)
	}
	if got := reads.reads.Load(); got != 2 {
		t.Fatalf("Authorize read the device %d times, want 2: one before the upgrade and one for ClientInfo", got)
	}
	_ = nc.Close()
	_ = st.served(t, f.ctx)
}

// waitStreams waits until r holds want streams, local or not, admitted or not.
func waitStreams(t *testing.T, ctx context.Context, r *Region, want int) {
	t.Helper()
	for {
		r.mu.Lock()
		n := len(r.all)
		r.mu.Unlock()
		if n == want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("region holds %d streams, want %d: %v", n, want, ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func sortedKeys(keys ...protocol.NodeKey) []protocol.NodeKey {
	slices.SortFunc(keys, func(a, b protocol.NodeKey) int { return bytes.Compare(a[:], b[:]) })
	return keys
}

func TestStreamKeys(t *testing.T) {
	f := newRegionFixture(t)
	if got := f.r.StreamKeys(); len(got) != 0 {
		t.Fatalf("an empty region lists %v", got)
	}
	f.local(t) // the host stream is registered and never listed
	f.client(t, f.device, f.p, nil)
	f.pipe(t, f.p, nil) // a second stream of the same device, held before ClientInfo
	held := []protocol.NodeKey{f.p.NodeKey}
	for i := range 3 {
		p := f.addDevice(t, key.NewNode(), disco(byte(100+i)), fmt.Sprintf("held-%d", i))
		f.pipe(t, p, nil)
		held = append(held, p.NodeKey)
	}
	waitStreams(t, f.ctx, f.r, 6)
	want := sortedKeys(held...)
	got := f.r.StreamKeys()
	if !slices.Equal(got, want) {
		t.Fatalf("StreamKeys = %v, want the 4 device keys sorted, each once: %v", got, want)
	}
	got[0] = protocol.NodeKey{}
	if again := f.r.StreamKeys(); !slices.Equal(again, want) {
		t.Fatalf("StreamKeys after the caller changed its slice = %v, want %v", again, want)
	}
	// Disconnect reaches every stream StreamKeys lists, admitted and held.
	f.r.Disconnect(f.p.NodeKey)
	rest := slices.DeleteFunc(slices.Clone(want), func(k protocol.NodeKey) bool { return k == f.p.NodeKey })
	if got := f.r.StreamKeys(); !slices.Equal(got, rest) {
		t.Fatalf("StreamKeys after Disconnect = %v, want %v", got, rest)
	}
}
