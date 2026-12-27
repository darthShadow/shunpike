package device

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/memnet"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
	"github.com/darthShadow/shunpike/engine/speedtest"
	"github.com/darthShadow/shunpike/internal/testcoord"
)

// appHeader is the header the test app's credential travels in.
const appHeader = "X-App"

func appAuth(req *http.Request) error {
	req.Header.Set(appHeader, "t")
	return nil
}

// speedServer is a host's speed test handler that counts the requests that
// reach it, and holds or slows its downloads when a test asks.
type speedServer struct {
	h http.Handler
	// requests counts every request, and downloads the download ones.
	requests, downloads atomic.Int64
	// directAuth counts the direct requests that carried the app's credential.
	directAuth atomic.Int64
	// rate, when above zero, is the most bytes a second a download writes.
	rate atomic.Int64
	// busy makes every request answer 429.
	busy atomic.Bool
	// machine is the host's machine on newEngineRig's simulated network.
	machine *vhost

	mu        sync.Mutex
	gate      chan struct{} // nil unless hold ran
	holdAfter int
	// held gets one value for each download that reaches the gate, and ended
	// one for each whose request ends while it waits there.
	held, ended chan struct{}
}

func newSpeedServer() *speedServer {
	var callers atomic.Int64
	s := &speedServer{held: make(chan struct{}, 8), ended: make(chan struct{}, 8)}
	// Each request is its own principal, so no test runs into the limits of one.
	s.h = speedtest.NewHandler(func(req *http.Request) (string, bool) {
		_, direct := peerhttp3.ConnFromContext(req.Context())
		return strconv.FormatInt(callers.Add(1), 10), direct || req.Header.Get(appHeader) == "t"
	})
	return s
}

// hold makes every download wait once it has sent after bytes, until release
// runs or the test ends.
func (s *speedServer) hold(t *testing.T, after int) (release func()) {
	gate := make(chan struct{})
	s.mu.Lock()
	s.gate, s.holdAfter = gate, after
	s.mu.Unlock()
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	return release
}

// awaitHeld waits for a download to reach the gate. It runs inside a bubble.
func (s *speedServer) awaitHeld(t *testing.T) {
	t.Helper()
	select {
	case <-s.held:
	case <-time.After(10 * time.Second):
		t.Fatalf("no download reached the server (%d requests did)", s.requests.Load())
	}
}

func (s *speedServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	s.requests.Add(1)
	if _, direct := peerhttp3.ConnFromContext(req.Context()); direct && req.Header.Get(appHeader) != "" {
		s.directAuth.Add(1)
	}
	if s.busy.Load() {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if req.URL.Path == "/down" {
		s.downloads.Add(1)
		w = &slowWriter{ResponseWriter: w, s: s, ctx: req.Context()}
	}
	s.h.ServeHTTP(w, req)
}

// slowWriter is the writer of one download.
type slowWriter struct {
	http.ResponseWriter
	s    *speedServer
	ctx  context.Context
	sent int
}

func (w *slowWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *slowWriter) Write(p []byte) (int, error) {
	w.s.mu.Lock()
	gate, after := w.s.gate, w.s.holdAfter
	w.s.mu.Unlock()
	if gate != nil && w.sent >= after {
		if err := w.wait(gate); err != nil {
			return 0, err
		}
	}
	if rate := w.s.rate.Load(); rate > 0 {
		// The pacing ends with the request, as the wait at the gate does: closing
		// a server does not wait for its handlers, and a bubble's clock stops once
		// its test returns.
		select {
		case <-time.After(time.Duration(len(p)) * time.Second / time.Duration(rate)):
		case <-w.ctx.Done():
			return 0, w.ctx.Err()
		}
	}
	n, err := w.ResponseWriter.Write(p)
	w.sent += n
	return n, err
}

func (w *slowWriter) wait(gate chan struct{}) error {
	select {
	case <-gate:
		return nil
	default:
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
	w.s.held <- struct{}{}
	select {
	case <-gate:
		return nil
	case <-w.ctx.Done():
		w.s.ended <- struct{}{}
		return w.ctx.Err()
	}
}

// media answers a player's download of as many bytes as the request asks for,
// held and slowed as a test download is.
func (s *speedServer) media(w http.ResponseWriter, req *http.Request) {
	n, _ := strconv.Atoi(req.URL.Query().Get("bytes"))
	out := &slowWriter{ResponseWriter: w, s: s, ctx: req.Context()}
	w.Header().Set("Content-Length", strconv.Itoa(n))
	chunk := make([]byte, 32<<10)
	for n > 0 {
		sent, err := out.Write(chunk[:min(n, len(chunk))])
		if err != nil {
			return
		}
		n -= sent
	}
}

// speedMux mounts s where speedHost and its changed URL point, and its media at
// /media.
func speedMux(s *speedServer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/speed/", http.StripPrefix("/speed", s))
	mux.HandleFunc("/media", s.media)
	return mux
}

// serveRegular serves s over HTTPS as host.test on an in-memory network and
// returns a transport that reaches it. The server also offers HTTP/2.
func serveRegular(t *testing.T, s *speedServer) *http.Transport {
	t.Helper()
	tc, _ := hostTLS(t)
	cert, err := x509.ParseCertificate(tc.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ln := memnet.Listen("host.test:443")
	hs := &http.Server{Handler: speedMux(s), TLSConfig: tc}
	var wg sync.WaitGroup
	wg.Go(func() { _ = hs.ServeTLS(ln, "", "") })
	t.Cleanup(func() {
		_ = hs.Close()
		wg.Wait()
	})
	return &http.Transport{DialContext: ln.Dial, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
}

// newEngineRig is a Client on an unmetered network with a direct path up to a
// real host engine, which serves the returned speed server on its HTTP/3
// server. The same server answers over HTTPS, for the regular route. It runs
// inside a virtualTime bubble.
func newEngineRig(t *testing.T) (*Client, *speedServer) {
	t.Helper()
	t.Cleanup(resetPlatform)
	setCost(NetworkCostUnmetered)
	v := newVNet(t, 20*time.Millisecond)
	vc := newVCoord(v.ctx, t)
	tc, pin := hostTLS(t)
	machine := v.f.host("198.51.100.10")
	hostEng := v.engine(t, machine, func(cfg *engine.Config) {
		cfg.Signaling = vc.hostSignaling()
		cfg.Serve = &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()}
	})
	vc.serveHost(t, hostEng)

	s := newSpeedServer()
	s.machine = machine
	h3, err := peerhttp3.NewServer(hostEng, peerhttp3.H3(), speedMux(s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h3.Close() })

	devHost := v.f.host("198.51.100.20")
	ref := server.DeviceRef{Account: "account", Device: "phone"}
	c, err := newClient(Config{RegularTransport: serveRegular(t, s), RegularAuth: appAuth}, clientOptions{
		tlsBase: &tls.Config{RootCAs: vc.roots, MinVersion: tls.VersionTLS12},
		budget: func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 40*time.Second)
		},
		probe: func(context.Context, *slog.Logger, []string) bool { return false },
		launch: func(ctx context.Context, a launchArgs) (session, error) {
			sess, err := launchWith(ctx, a, func(cfg *engine.Config) {
				cfg.StaticNetwork = true
				cfg.Signaling = vc.deviceSignaling(ref, a.key.Public())
				cfg.TestOnlyPacketListener = devHost
				cfg.Logger = virtualLogger(t)
			})
			if err != nil {
				return nil, err
			}
			return &virtualSession{liveSession: sess.(*liveSession), dial: vc.dial}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	host := Host{
		Available: true, Origin: "https://host.test", CoordinationURL: "https://" + vcoordAddr,
		NodeKey: hostEng.PublicKey(), TLSPin: pin, STUNServers: []string{v.stun.String()},
		SpeedTestURL: "https://host.test/speed",
	}
	if err := c.SetHost(host); err != nil {
		t.Fatal(err)
	}
	c.NoteIntent(IntentCommitted)
	var req Action
	for _, a := range c.Status().Actions {
		if a.Kind == ActionCredential {
			req = a
		}
	}
	var devKey protocol.NodeKey
	if err := devKey.UnmarshalText([]byte(req.NodeKey)); err != nil {
		t.Fatalf("no credential request: %v", err)
	}
	expires := time.Now().Add(time.Hour)
	if _, err := vc.srv.Enroll(vc.ctx, ref, devKey, nil, nil, expires); err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{testcoord.Header: {testcoord.Sign(vc.secret, server.Principal{Ref: ref, NodeKey: devKey, Expires: expires})}}
	if err := c.SetCredential(req.RequestID, hdr, expires); err != nil {
		t.Fatal(err)
	}
	if err := c.AwaitPath(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := c.Status(); st.Path != "direct" {
		t.Fatalf("no direct path to run a test on: %+v", st)
	}
	return c, s
}

var bothRoutes = []speedtest.Route{speedtest.RouteDirect, speedtest.RouteRegular}

// CheckSpeed and FullSpeed reach the host's handler on both routes, and the
// app's credential goes to the regular route only.
func TestSpeedTestsOnBothRoutes(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		c, s := newEngineRig(t)
		s.rate.Store(1 << 20)
		for _, route := range bothRoutes {
			check, err := c.CheckSpeed(t.Context(), route, speedtest.Download, 2_000_000, false)
			if err != nil || check.Verdict != speedtest.VerdictYes || (check.PathEpoch != 0) != (route == speedtest.RouteDirect) {
				t.Errorf("route %d check: %+v, %v", route, check, err)
			}
			full, err := c.FullSpeed(t.Context(), route, speedtest.Download, false)
			if err != nil || full.StopReason != speedtest.StopTime || full.KeptBps <= 0 {
				t.Errorf("route %d full speed: %+v, %v", route, full, err)
			}
		}
		if n := s.directAuth.Load(); n != 0 {
			t.Errorf("%d direct requests carried the app's credential", n)
		}
	})
}

func TestSpeedTestsRefusedOffUnmetered(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		c, s := newEngineRig(t)
		for _, cost := range []NetworkCost{NetworkCostUnknown, NetworkCostMetered} {
			setCost(cost)
			for _, route := range bothRoutes {
				check, err := c.CheckSpeed(t.Context(), route, speedtest.Download, 2_000_000, false)
				if !errors.Is(err, ErrMetered) || check.Verdict != speedtest.VerdictUnknown {
					t.Errorf("route %d check on cost %q: %+v, %v; want unknown and ErrMetered", route, cost, check, err)
				}
				if _, err := c.FullSpeed(t.Context(), route, speedtest.Download, false); !errors.Is(err, ErrMetered) {
					t.Errorf("route %d full speed on cost %q: err = %v, want ErrMetered", route, cost, err)
				}
			}
		}
		settle(time.Second)
		if n := s.requests.Load(); n != 0 {
			t.Errorf("%d requests reached the host off an unmetered network, want 0", n)
		}
		// A permission covers its own call and no other.
		for _, route := range bothRoutes {
			check, err := c.CheckSpeed(t.Context(), route, speedtest.Download, 2_000_000, true)
			if err != nil || check.Verdict != speedtest.VerdictYes {
				t.Errorf("route %d check with allowMetered: %+v, %v", route, check, err)
			}
			if _, err := c.CheckSpeed(t.Context(), route, speedtest.Download, 2_000_000, false); !errors.Is(err, ErrMetered) {
				t.Errorf("route %d check after a permitted one: err = %v, want ErrMetered", route, err)
			}
		}
	})
}

// A running test ends at once, with no result, when the cost stops being
// unmetered, the app is hidden, the host's identity changes, the Client closes
// or the caller cancels. A test with allowMetered outlives the cost change, and
// one of a Client with a background claim outlives the hiding.
func TestRunningSpeedTestEnds(t *testing.T) {
	metered := func(*Client, context.CancelFunc) { setCost(NetworkCostMetered) }
	hidden := func(*Client, context.CancelFunc) { setForeground(false) }
	for _, tc := range []struct {
		name         string
		route        speedtest.Route
		allowMetered bool
		stop         func(c *Client, cancel context.CancelFunc)
		want         error // nil: the test runs on
	}{
		{"metered", speedtest.RouteRegular, false, metered, ErrMetered},
		{"unknown", speedtest.RouteDirect, false, func(*Client, context.CancelFunc) { setCost(NetworkCostUnknown) }, ErrMetered},
		{"host", speedtest.RouteDirect, false, func(c *Client, _ context.CancelFunc) { _ = c.SetHost(Host{}) }, ErrStale},
		{"closed", speedtest.RouteRegular, false, func(c *Client, _ context.CancelFunc) { _ = c.Close() }, ErrClosed},
		{"caller", speedtest.RouteDirect, false, func(_ *Client, cancel context.CancelFunc) { cancel() }, context.Canceled},
		{"allowed on metered, direct", speedtest.RouteDirect, true, metered, nil},
		{"allowed on metered, regular", speedtest.RouteRegular, true, metered, nil},
		{"hidden", speedtest.RouteDirect, false, hidden, ErrNotReady},
		{"hidden then shown", speedtest.RouteRegular, false, func(c *Client, cancel context.CancelFunc) {
			hidden(c, cancel)
			setForeground(true)
		}, ErrNotReady},
		{"hidden with a background claim", speedtest.RouteDirect, false, func(c *Client, cancel context.CancelFunc) {
			c.SetBackgroundActive(true)
			hidden(c, cancel)
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			virtualTime(t, func(t *testing.T) {
				c, s := newEngineRig(t)
				s.rate.Store(1 << 20)
				release := s.hold(t, 64<<10)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				type outcome struct {
					res speedtest.FullResult
					err error
				}
				done := make(chan outcome, 1)
				go func() {
					res, err := c.FullSpeed(ctx, tc.route, speedtest.Download, tc.allowMetered)
					done <- outcome{res, err}
				}()
				s.awaitHeld(t)
				settle(500 * time.Millisecond) // the client reads what was sent
				start := time.Now()
				tc.stop(c, cancel)
				if tc.want == nil {
					settle(500 * time.Millisecond)
					select {
					case got := <-done:
						t.Fatalf("a test that was to run on ended: %+v, %v", got.res, got.err)
					default:
					}
					release()
					if got := <-done; got.err != nil || got.res.StopReason != speedtest.StopTime {
						t.Errorf("a test that was to run on: %+v, %v", got.res, got.err)
					}
					return
				}
				got := <-done
				if late := time.Since(start); late > time.Second {
					t.Errorf("the test still ran %v after it was to end", late)
				}
				if !errors.Is(got.err, tc.want) {
					t.Errorf("err = %v, want %v", got.err, tc.want)
				}
				if got.res != (speedtest.FullResult{}) {
					t.Errorf("an ended test returned a result: %+v", got.res)
				}
			})
		})
	}
}

// A direct test is demand for the engine: one that outlives the intent that
// started the engine still finishes, and the engine goes once the test's grace
// ends.
func TestSpeedTestHoldsTheEngine(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		c, s := newEngineRig(t)
		s.rate.Store(1 << 20)
		// A short test leaves the committed intent its time, past the test's grace.
		if _, err := c.CheckSpeed(t.Context(), speedtest.RouteDirect, speedtest.Download, 2_000_000, false); err != nil {
			t.Fatal(err)
		}
		settle(warm.Grace + time.Second)
		if st := c.Status(); st.Engine != "active" {
			t.Fatalf("engine = %q inside the committed intent after a test, want active", st.Engine)
		}
		// A new intent dates its own end, so the next test starts 3 s before it
		// and runs past it.
		c.NoteIntent(IntentCommitted)
		settle(warm.CommittedTTL - 3*time.Second)
		if st := c.Status(); st.Engine != "active" {
			t.Fatalf("engine = %q before the test, want active", st.Engine)
		}
		full, err := c.FullSpeed(t.Context(), speedtest.RouteDirect, speedtest.Download, false)
		if err != nil || full.StopReason != speedtest.StopTime {
			t.Fatalf("a test past the committed intent: %+v, %v", full, err)
		}
		settle(warm.Grace + time.Second)
		if st := c.Status(); st.Engine != "off" {
			t.Fatalf("engine = %q after the test's grace, want off", st.Engine)
		}
	})
}

var errReleased = errors.New("released")

// heldAuth is a RegularAuth that returns only when the test releases it, so that
// several causes can land while its test runs. It fails then, so the test sends
// nothing, and records whether the request had been cancelled.
type heldAuth struct {
	entered, release chan struct{}
	cancelled        atomic.Bool
}

func (h *heldAuth) auth(req *http.Request) error {
	h.entered <- struct{}{}
	<-h.release
	h.cancelled.Store(req.Context().Err() != nil)
	return errReleased
}

// When several endings apply to one test, Close is reported ahead of the network
// cost, the cost ahead of a hidden app and that ahead of a new host identity, in
// either order of arrival and though the app is back; the host comes ahead of
// the caller's own cancel. With allowMetered the cost ends nothing.
func TestSpeedTestReportsOneCause(t *testing.T) {
	type stop = func(*rig, context.CancelFunc)
	newHost := func(r *rig, _ context.CancelFunc) {
		h := speedHost()
		h.NodeKey[0] = 2
		if err := r.c.SetHost(h); err != nil {
			r.t.Fatal(err)
		}
	}
	// metered and hidden each leave the other as it is.
	metered := func(*rig, context.CancelFunc) {
		p := currentPlatform()
		p.NetworkCost = NetworkCostMetered
		SetPlatform(p)
	}
	hidden := func(*rig, context.CancelFunc) { setForeground(false) }
	shown := func(*rig, context.CancelFunc) { setForeground(true) }
	closeClient := func(r *rig, _ context.CancelFunc) { _ = r.c.Close() }
	caller := func(_ *rig, cancel context.CancelFunc) { cancel() }
	for _, tc := range []struct {
		name         string
		allowMetered bool
		stops        []stop
		want         error // errReleased: nothing cancelled the test
	}{
		{"host", false, []stop{newHost}, ErrStale},
		{"host then cost", false, []stop{newHost, metered}, ErrMetered},
		{"cost then host", false, []stop{metered, newHost}, ErrMetered},
		{"host then close", false, []stop{newHost, closeClient}, ErrClosed},
		{"cost then close", false, []stop{metered, closeClient}, ErrClosed},
		{"caller then host", false, []stop{caller, newHost}, ErrStale},
		{"allowed: cost", true, []stop{metered}, errReleased},
		{"allowed: cost then host", true, []stop{metered, newHost}, ErrStale},
		{"allowed: host then cost", true, []stop{newHost, metered}, ErrStale},
		{"allowed: cost then close", true, []stop{metered, closeClient}, ErrClosed},
		{"hidden then shown", false, []stop{hidden, shown}, ErrNotReady},
		{"hidden then host", false, []stop{hidden, newHost}, ErrNotReady},
		{"host then hidden", false, []stop{newHost, hidden}, ErrNotReady},
		{"hidden then cost", false, []stop{hidden, metered}, ErrMetered},
		{"cost then hidden", false, []stop{metered, hidden}, ErrMetered},
		{"hidden then close", false, []stop{hidden, closeClient}, ErrClosed},
		{"caller then hidden then shown", false, []stop{caller, hidden, shown}, ErrNotReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := &heldAuth{entered: make(chan struct{}), release: make(chan struct{})}
			r := newRigConfig(t, Config{RegularAuth: held.auth}, nil)
			r.ready()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := r.c.FullSpeed(ctx, speedtest.RouteRegular, speedtest.Download, tc.allowMetered)
				done <- err
			}()
			select {
			case <-held.entered:
			case err := <-done:
				t.Fatalf("FullSpeed returned %v before it built a request", err)
			}
			for _, s := range tc.stops {
				s(r, cancel)
			}
			close(held.release)
			if err := <-done; !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if got, want := held.cancelled.Load(), tc.want != errReleased; got != want {
				t.Errorf("the request was cancelled = %v, want %v", got, want)
			}
		})
	}
}

func TestSpeedTestRefusals(t *testing.T) {
	r := newRig(t, nil)
	setCost(NetworkCostUnmetered)
	want := func(what string, route speedtest.Route, err error) {
		t.Helper()
		_, checkErr := r.c.CheckSpeed(t.Context(), route, speedtest.Download, 1_000_000, false)
		_, fullErr := r.c.FullSpeed(t.Context(), route, speedtest.Download, false)
		if !errors.Is(checkErr, err) || !errors.Is(fullErr, err) {
			t.Errorf("%s: CheckSpeed = %v, FullSpeed = %v, want %v", what, checkErr, fullErr, err)
		}
	}
	want("route 0", 0, ErrInvalid)
	want("route 3", 3, ErrInvalid)
	want("direct with no host", speedtest.RouteDirect, ErrNotReady)
	want("regular with no host", speedtest.RouteRegular, speedtest.ErrUnsupported)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	want("direct with no speed test URL", speedtest.RouteDirect, speedtest.ErrUnsupported)
	want("regular with no speed test URL", speedtest.RouteRegular, speedtest.ErrUnsupported)
	if err := r.c.SetHost(speedHost()); err != nil {
		t.Fatal(err)
	}
	want("direct with no engine", speedtest.RouteDirect, ErrNotReady)
	setForeground(false)
	want("regular while hidden", speedtest.RouteRegular, ErrNotReady)
	setForeground(true)
	if n := r.sessionCount(); n != 0 {
		t.Errorf("a speed test started %d engines", n)
	}
	_ = r.c.Close()
	want("direct on a closed Client", speedtest.RouteDirect, ErrClosed)
	want("regular on a closed Client", speedtest.RouteRegular, ErrClosed)
}

// A transport that dials TLS itself cannot be held to HTTP/1.1.
func TestNewRefusesATransportThatDialsTLS(t *testing.T) {
	for name, rt := range map[string]*http.Transport{
		"DialTLSContext": {DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return nil, errReleased }},
		"DialTLS":        {DialTLS: func(string, string) (net.Conn, error) { return nil, errReleased }}, //nolint:staticcheck // the deprecated field is refused too
	} {
		c, err := New(Config{RegularTransport: rt})
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("New with %s = %v, want ErrInvalid", name, err)
		}
		if err == nil {
			_ = c.Close()
		}
	}
}

// The regular route takes the app's credentials, so the speed test URL stays at
// the origin.
func TestSetHostRefusesASpeedTestURLAwayFromTheOrigin(t *testing.T) {
	r := newRig(t, nil)
	set := func(url string) error {
		h := speedHost()
		h.SpeedTestURL = url
		return r.c.SetHost(h)
	}
	for _, url := range []string{
		"http://host.test/speed", "https://other.test/speed", "https://host.test:8443/speed",
		"https://user@host.test/speed", "https://host.test/speed?x=1",
	} {
		if err := set(url); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetHost with %q = %v, want ErrInvalid", url, err)
		}
	}
	for _, url := range []string{"", "https://host.test", "https://host.test/speed"} {
		if err := set(url); err != nil {
			t.Errorf("SetHost with %q = %v", url, err)
		}
	}
}

// externalIPv4 returns an IPv4 address of this machine that is not loopback, and
// the name of its interface.
func externalIPv4(t *testing.T) (netip.Addr, string) {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
				return p.Addr(), ifi.Name
			}
		}
	}
	t.Skip("this machine has no IPv4 address outside loopback, which a socket binding test needs")
	return netip.Addr{}, ""
}

// serveSpeedAt serves s over HTTPS on ip and returns the server's URL and the
// roots that verify it.
func serveSpeedAt(t *testing.T, s *speedServer, ip netip.Addr) (string, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{ip.AsSlice()}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: speedMux(s), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}}
	var wg sync.WaitGroup
	wg.Go(func() { _ = hs.ServeTLS(ln, "", "") })
	t.Cleanup(func() {
		_ = hs.Close()
		wg.Wait()
	})
	return "https://" + ln.Addr().String(), roots
}

// useInterfaceBinding runs the Apple binding path on any platform: bind stands
// for the system's call. It returns the count of those calls.
func useInterfaceBinding(t *testing.T, bind func(network string, index int) error) *atomic.Int64 {
	t.Helper()
	calls := new(atomic.Int64)
	oldBinds, oldBind := bindsByInterface, bindToInterface
	bindsByInterface = func() bool { return true }
	bindToInterface = func(_ int, network string, index int) error {
		calls.Add(1)
		return bind(network, index)
	}
	t.Cleanup(func() { bindsByInterface, bindToInterface = oldBinds, oldBind })
	return calls
}

// onDefaultRoute reports an unmetered network whose default route leaves by the
// interface name.
func onDefaultRoute(name string) {
	p := currentPlatform()
	p.NetworkCost, p.DefaultRouteInterface = NetworkCostUnmetered, name
	SetPlatform(p)
}

// A regular test on the internal transport that may not use paid data reaches
// the server only through a socket bound to the unmetered network.
func TestRegularSpeedTestSocketBinding(t *testing.T) {
	errBind := errors.New("bind refused")
	// start serves a speed test on a non-loopback address and returns a Client
	// that knows it.
	start := func(t *testing.T, ip netip.Addr, auth func(*http.Request) error) (*rig, *speedServer) {
		s := newSpeedServer()
		url, roots := serveSpeedAt(t, s, ip)
		r := newRigConfig(t, Config{RegularAuth: auth}, func(o *clientOptions) {
			o.tlsBase = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		})
		setCost(NetworkCostUnmetered)
		h := speedHost()
		h.Origin, h.SpeedTestURL = url, url+"/speed"
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		return r, s
	}
	passes := func(t *testing.T, r *rig, allowMetered bool) {
		t.Helper()
		check, err := r.c.CheckSpeed(t.Context(), speedtest.RouteRegular, speedtest.Download, 1_000_000, allowMetered)
		if err != nil || check.Verdict != speedtest.VerdictYes {
			t.Fatalf("check: %+v, %v; want yes", check, err)
		}
	}
	// refused runs a test that must fail with want, having sent the server nothing.
	refused := func(t *testing.T, r *rig, s *speedServer, want error) {
		t.Helper()
		_, err := r.c.FullSpeed(t.Context(), speedtest.RouteRegular, speedtest.Download, false)
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("err = %v, want %v", err, want)
		}
		if n := s.requests.Load(); n != 0 {
			t.Errorf("%d requests reached the server", n)
		}
	}

	t.Run("apple binds to the default route's interface", func(t *testing.T) {
		ip, name := externalIPv4(t)
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := start(t, ip, appAuth)
		calls := useInterfaceBinding(t, func(network string, index int) error {
			if network != "tcp4" || index != ifi.Index {
				return errBind
			}
			return nil
		})
		onDefaultRoute(name)
		passes(t, r, false)
		if calls.Load() == 0 {
			t.Error("no socket was bound")
		}
	})
	t.Run("apple bind error", func(t *testing.T) {
		ip, name := externalIPv4(t)
		r, s := start(t, ip, appAuth)
		useInterfaceBinding(t, func(string, int) error { return errBind })
		onDefaultRoute(name)
		refused(t, r, s, errBind)
	})
	t.Run("apple with no interface name", func(t *testing.T) {
		ip, _ := externalIPv4(t)
		r, s := start(t, ip, appAuth)
		useInterfaceBinding(t, func(string, int) error { return nil })
		onDefaultRoute("")
		refused(t, r, s, speedtest.ErrUnsupported)
	})
	t.Run("apple with an unknown interface", func(t *testing.T) {
		ip, _ := externalIPv4(t)
		r, s := start(t, ip, appAuth)
		calls := useInterfaceBinding(t, func(string, int) error { return nil })
		onDefaultRoute("no-such-if0")
		refused(t, r, s, nil)
		if n := calls.Load(); n != 0 {
			t.Errorf("%d sockets were bound", n)
		}
	})
	t.Run("apple on a network that turns metered before the dial", func(t *testing.T) {
		ip, name := externalIPv4(t)
		var r *rig
		r, s := start(t, ip, func(req *http.Request) error {
			// The Client has not heard of the change, so only the dial can refuse.
			// The default route keeps its interface name, as a cellular one does.
			unregisterClient(r.c)
			p := currentPlatform()
			p.NetworkCost = NetworkCostMetered
			SetPlatform(p)
			return appAuth(req)
		})
		calls := useInterfaceBinding(t, func(string, int) error { return nil })
		onDefaultRoute(name)
		refused(t, r, s, ErrMetered)
		if n := calls.Load(); n != 0 {
			t.Errorf("%d sockets were bound", n)
		}
	})
	t.Run("a test with allowMetered is not bound", func(t *testing.T) {
		ip, _ := externalIPv4(t)
		r, _ := start(t, ip, appAuth)
		calls := useInterfaceBinding(t, func(string, int) error { return errBind })
		setCost(NetworkCostMetered)
		passes(t, r, true)
		if n := calls.Load(); n != 0 {
			t.Errorf("%d sockets were bound", n)
		}
	})
	android := func(t *testing.T, bind func(fd int) error) (*rig, *speedServer) {
		ip, _ := externalIPv4(t)
		r, s := start(t, ip, appAuth)
		useVerifier(t, func(string, []byte) error { return nil })
		SetSocketBinder(bind)
		t.Cleanup(func() { SetSocketBinder(nil) })
		return r, s
	}
	t.Run("android with no binder", func(t *testing.T) {
		r, s := android(t, nil)
		refused(t, r, s, speedtest.ErrUnsupported)
	})
	t.Run("android binder error", func(t *testing.T) {
		r, s := android(t, func(int) error { return errBind })
		refused(t, r, s, errBind)
	})
	t.Run("android binder", func(t *testing.T) {
		var calls atomic.Int64
		r, _ := android(t, func(int) error { calls.Add(1); return nil })
		passes(t, r, false)
		if calls.Load() == 0 {
			t.Error("no socket was bound")
		}
	})
	t.Run("a loopback server is not bound", func(t *testing.T) {
		r, _ := start(t, netip.MustParseAddr("127.0.0.1"), appAuth)
		calls := useInterfaceBinding(t, func(string, int) error { return errBind })
		onDefaultRoute("")
		passes(t, r, false)
		if n := calls.Load(); n != 0 {
			t.Errorf("%d sockets were bound", n)
		}
	})
}

// newWatchRig is a rig whose engine generations answer for an idle real engine,
// which the automatic check watches, and whose speed test server answers on the
// regular route. It runs inside a synctest bubble.
func newWatchRig(t *testing.T) (*rig, *speedServer) {
	t.Helper()
	restore := gateway.SetListenerForTest(func() (net.Listener, error) { return memnet.Listen("127.0.0.1:8080"), nil })
	t.Cleanup(restore)
	v := newVNet(t, 20*time.Millisecond)
	eng := v.engine(t, v.f.host("198.51.100.20"), nil)
	s := newSpeedServer()
	r := newRigConfig(t, Config{RegularTransport: serveRegular(t, s), RegularAuth: appAuth}, nil)
	r.eng = eng
	r.ready()
	return r, s
}

// slow reads 3 s at 1000 kbps on the route of URL u, which needs 8000 kbps: far
// enough behind for a check, or for a yes held from one.
func (r *rig) slow(u string) {
	r.t.Helper()
	r.stream(u, 1000, 3*time.Second)
}

func (r *rig) demoted() bool {
	r.t.Helper()
	fb := r.find(ActionFallback)
	return len(fb) == 1 && fb[0].Reason == "udp_slow" && fb[0].RouteID == "a" && fb[0].RequireHTTP11 && hasFact(r.c.Status(), "udp_slow")
}

func TestSpeedWatchSwitchesOnlyOnceTheAppAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		u := r.open("a", 8000)
		r.slow(u)
		settle(3 * time.Second)
		if n := s.requests.Load(); n != 0 || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("with the check off: %d requests, actions %+v", n, r.c.Status().Actions)
		}
		r.c.SetSpeedWatch(true, false)
		r.slow(u)
		settle(3 * time.Second)
		if !r.demoted() || s.downloads.Load() != 1 {
			t.Fatalf("downloads = %d, actions %+v", s.downloads.Load(), r.c.Status().Actions)
		}
	})
}

// A regular route that is slow too ends the rule until the route catches up.
func TestSpeedWatchKeepsDirectWhenRegularIsSlowToo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		s.rate.Store(400_000) // 3200 kbps, under the 8000 the route needs
		r.c.SetSpeedWatch(true, false)
		u := r.open("a", 8000)
		r.slow(u)
		settle(10 * time.Second)
		if n := s.downloads.Load(); n != 1 || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("downloads = %d, actions %+v", n, r.c.Status().Actions)
		}
		settle(61 * time.Second) // past the time between two checks
		r.slow(u)
		settle(10 * time.Second)
		if n := s.downloads.Load(); n != 1 {
			t.Fatalf("downloads = %d: the same slow spell was checked twice", n)
		}
		r.stream(u, 16000, 3*time.Second)
		r.slow(u)
		settle(10 * time.Second)
		if n := s.downloads.Load(); n != 2 {
			t.Fatalf("downloads = %d: a new slow spell after a recovery was not checked", n)
		}
	})
}

func TestSpeedWatchKeepsDirectOnAnUnknownAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		s.busy.Store(true)
		r.c.SetSpeedWatch(true, false)
		u := r.open("a", 8000)
		r.slow(u)
		settle(10 * time.Second)
		if n := s.requests.Load(); n == 0 || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("requests = %d, actions %+v", n, r.c.Status().Actions)
		}
	})
}

// SetPlatform stores the new state before it tells a Client, so an answer can
// arrive ahead of the change that voids it.
func TestSpeedWatchDropsAnAnswerFromAnOldNetwork(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(r *rig)
		demoted bool
	}{
		{"nothing changed", func(*rig) {}, true},
		{"a new route epoch not yet delivered", func(r *rig) {
			unregisterClient(r.c)
			SetPlatform(Platform{Foreground: true, RouteEpoch: 1, NetworkCost: NetworkCostUnmetered})
		}, false},
		{"a metered interval not yet delivered", func(r *rig) {
			unregisterClient(r.c)
			setCost(NetworkCostMetered)
			setCost(NetworkCostUnmetered)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, s := newWatchRig(t)
				r.c.SetSpeedWatch(true, false)
				u := r.open("a", 8000)
				release := s.hold(t, 0)
				r.slow(u)
				s.awaitHeld(t)
				tc.change(r)
				release()
				settle(3 * time.Second)
				if got := r.demoted(); got != tc.demoted {
					t.Fatalf("demoted = %v, want %v: %+v", got, tc.demoted, r.c.Status().Actions)
				}
			})
		})
	}
}

// A new host identity ends every test, and a new speed test URL ends the
// automatic check alone.
func TestSpeedWatchCheckEndsWithItsHost(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(h *Host)
		explicit bool // an app's own test runs beside the check, and outlives the change
	}{
		{"a new host identity", func(h *Host) { h.NodeKey[0] = 2 }, false},
		{"a new speed test URL", func(h *Host) { h.SpeedTestURL = "https://host.test/speed/" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, s := newWatchRig(t)
				r.c.SetSpeedWatch(true, false)
				s.rate.Store(1 << 20)
				u := r.open("a", 8000)
				release := s.hold(t, 0)
				r.slow(u)
				s.awaitHeld(t)
				done := make(chan error, 1)
				if tc.explicit {
					go func() {
						_, err := r.c.FullSpeed(context.Background(), speedtest.RouteRegular, speedtest.Download, false)
						done <- err
					}()
					s.awaitHeld(t)
				}
				h := speedHost()
				tc.change(&h)
				if err := r.c.SetHost(h); err != nil {
					t.Fatal(err)
				}
				settle(500 * time.Millisecond)
				if n := len(s.ended); n != 1 {
					t.Fatalf("%d requests ended, want the automatic check's alone", n)
				}
				if !tc.explicit {
					return
				}
				select {
				case err := <-done:
					t.Fatalf("the app's test ended: %v", err)
				default:
				}
				release()
				if err := <-done; err != nil {
					t.Fatalf("the app's test: %v", err)
				}
			})
		})
	}
}

func TestSpeedWatchOnAMeteredNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		setCost(NetworkCostMetered)
		r.c.SetSpeedWatch(true, false)
		u := r.open("a", 8000)
		r.slow(u)
		settle(3 * time.Second)
		if n := s.requests.Load(); n != 0 {
			t.Fatalf("%d requests on a metered network without allowMetered", n)
		}
		r.c.SetSpeedWatch(true, true)
		release := s.hold(t, 0)
		r.slow(u)
		s.awaitHeld(t)
		setCost(NetworkCostUnmetered)
		setCost(NetworkCostMetered)
		// No time may pass while the download is held: the server's pacer would
		// send what it owes in one burst, which a check reads as a buffering proxy.
		synctest.Wait()
		if n := len(s.ended); n != 0 {
			t.Fatal("a cost change ended a check that may use paid data")
		}
		release()
		settle(3 * time.Second)
		if !r.demoted() {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
}

// pausedPlayer is a player that takes no bytes until resume closes. Its request
// then waits for the player and not for upstream, so the path watch does not
// count it as stalled.
type pausedPlayer struct {
	*httptest.ResponseRecorder
	resume <-chan struct{}
}

func (p pausedPlayer) Write(b []byte) (int, error) {
	<-p.resume
	return p.ResponseRecorder.Write(b)
}

// PlaybackSpeed answers with what the latest download through an open route
// read, for 30 s and only while the Client has the path it was read on.
func TestPlaybackSpeed(t *testing.T) {
	directEpoch := func(c *Client) uint64 {
		c.mu.Lock()
		defer c.mu.Unlock()
		if link, direct := c.directLinkLocked(); direct {
			return link.Epoch
		}
		return 0
	}
	// download reads n bytes through the route at u, as a player does, and one
	// with resume takes none until it closes. A route that ends under it aborts
	// the request.
	download := func(c *Client, u *url.URL, n int, resume <-chan struct{}) (rec *httptest.ResponseRecorder) {
		rec = httptest.NewRecorder()
		var w http.ResponseWriter = rec
		if resume != nil {
			w = pausedPlayer{rec, resume}
		}
		defer func() {
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}()
		c.gw.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.RequestURI()+"?bytes="+strconv.Itoa(n), nil))
		return rec
	}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, c *Client, s *speedServer)
		keeps  bool // the route stays open, so a download under way ends in full
		stands bool // the change leaves readings as they were
		// The player takes no bytes while the change lands. A change that takes
		// the path down needs it: the path watch ends a direct download that
		// waits policy.ProgressWindow for upstream while the path is not direct.
		pauses bool
	}{
		{"nothing changes", func(*testing.T, *Client, *speedServer) {}, true, true, false},
		{"a new route epoch", func(_ *testing.T, c *Client, _ *speedServer) {
			// The Client learns of the epoch and the engine is not told to read the
			// network, so the download and its path go on.
			unregisterClient(c)
			old := currentPlatform()
			p := old
			p.RouteEpoch++
			SetPlatform(p)
			_, seq, _ := lastCall()
			c.platformChanged(old, p, false, seq)
		}, true, false, false},
		{"a new path", func(t *testing.T, c *Client, s *speedServer) {
			before := directEpoch(c)
			s.machine.remap(1000)
			for range 100 {
				settle(100 * time.Millisecond)
				if epoch := directEpoch(c); epoch != 0 && epoch != before {
					return
				}
			}
			t.Fatalf("no new direct path: epoch %d, was %d", directEpoch(c), before)
		}, true, false, true},
		{"a new host", func(t *testing.T, c *Client, _ *speedServer) {
			c.mu.Lock()
			h := c.host
			c.mu.Unlock()
			h.NodeKey[0]++
			if err := c.SetHost(h); err != nil {
				t.Fatal(err)
			}
		}, false, false, false},
		{"hidden", func(*testing.T, *Client, *speedServer) { setForeground(false) }, false, false, false},
		{"closed", func(_ *testing.T, c *Client, _ *speedServer) { _ = c.Close() }, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			virtualTime(t, func(t *testing.T) {
				c, s := newEngineRig(t)
				s.rate.Store(1 << 20)
				t.Cleanup(gateway.SetListenerForTest(func() (net.Listener, error) { return memnet.Listen("127.0.0.1:8080"), nil }))
				urls, err := c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/media"}}})
				if err != nil {
					t.Fatal(err)
				}
				u, err := url.Parse(urls[0])
				if err != nil {
					t.Fatal(err)
				}
				if got, ok := c.PlaybackSpeed(); ok {
					t.Fatalf("a reading before any download: %+v", got)
				}
				if rec := download(c, u, 1<<20, nil); rec.Code != http.StatusOK || rec.Body.Len() != 1<<20 {
					t.Fatalf("download: status %d, %d bytes", rec.Code, rec.Body.Len())
				}
				// 1 MiB at 1 MiB/s, and the round trip that asked for it.
				if got, ok := c.PlaybackSpeed(); !ok || got.AtLeastBps < 4<<20 || got.AtLeastBps > 8<<20 || got.Age != 0 {
					t.Fatalf("after a download: %+v, %v", got, ok)
				}

				// A download that is under way when the change lands.
				release := s.hold(t, 128<<10)
				var resume chan struct{}
				play := func() {}
				if tc.pauses {
					resume = make(chan struct{})
					play = sync.OnceFunc(func() { close(resume) })
					t.Cleanup(play)
				}
				start := time.Now()
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- download(c, u, 256<<10, resume) }()
				s.awaitHeld(t)
				settle(500 * time.Millisecond)
				tc.change(t, c, s)
				if got, ok := c.PlaybackSpeed(); ok != tc.stands {
					t.Errorf("after the change: %+v, %v", got, ok)
				}
				play()
				release()
				rec := <-done
				// Past 5 s a download gives no reading, whatever changed.
				if took := time.Since(start); tc.keeps && (rec.Body.Len() != 256<<10 || took > 5*time.Second) {
					t.Fatalf("the download under way: %d bytes in %v", rec.Body.Len(), took)
				}
				got, ok := c.PlaybackSpeed()
				if ok != tc.stands {
					t.Fatalf("after the download that began before the change: %+v, %v", got, ok)
				}
				if !tc.stands {
					return
				}
				if got.Age != 0 {
					t.Fatalf("the later download's reading is %v old", got.Age)
				}
				settle(30 * time.Second)
				if got, ok := c.PlaybackSpeed(); !ok || got.Age != 30*time.Second {
					t.Fatalf("after 30 s: %+v, %v", got, ok)
				}
				settle(time.Second)
				if got, ok := c.PlaybackSpeed(); ok {
					t.Fatalf("after 31 s: %+v", got)
				}
			})
		})
	}
}
