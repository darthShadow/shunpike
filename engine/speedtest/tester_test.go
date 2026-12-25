package speedtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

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

func testEngine(t *testing.T, tc *tls.Config) *engine.Engine {
	t.Helper()
	var key [32]byte
	_, _ = rand.Read(key[:])
	c := engine.Config{PrivateKey: engine.NodePrivateFromBytes(key), StaticNetwork: true, GSO: true}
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

// lease leases p to e, under the discovery key of disco.
func lease(t *testing.T, e, p, disco *engine.Engine) {
	t.Helper()
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.LocalPort())
	if err := e.SetPeers([]engine.Peer{{NodeKey: p.PublicKey(), DiscoKey: disco.DiscoKey(), Endpoints: []netip.AddrPort{at}, Expires: time.Now().Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
}

// rig is one handler on a peerhttp3 server and on a TLS server, and a Tester
// that reaches both.
type rig struct {
	client, server *engine.Engine
	handler        *server
	tester         *Tester

	// slow, when set, delays every write of a reply and reports the first.
	slow    atomic.Bool
	written chan struct{}

	mu     sync.Mutex
	protos map[bool]map[string]bool // direct -> protocols the server saw
}

type slowWriter struct {
	http.ResponseWriter
	written chan struct{}
}

func (w slowWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w slowWriter) Write(b []byte) (int, error) {
	select {
	case w.written <- struct{}{}:
	default:
	}
	time.Sleep(20 * time.Millisecond)
	return w.ResponseWriter.Write(b)
}

func newRig(t *testing.T) *rig {
	t.Helper()
	tc, pin := testTLS(t)
	r := &rig{client: testEngine(t, nil), server: testEngine(t, tc), written: make(chan struct{}, 1), protos: map[bool]map[string]bool{true: {}, false: {}}}
	user := r.client.PublicKey().String()
	// One caller has one principal on both routes: a direct request by its
	// connection, a regular one by its token.
	r.handler = NewHandler(func(req *http.Request) (string, bool) {
		if conn, ok := peerhttp3.ConnFromContext(req.Context()); ok {
			return conn.Peer().String(), true
		}
		return user, req.Header.Get("Authorization") == "Bearer token"
	}).(*server)
	mux := http.NewServeMux()
	mux.Handle("/speedtest/", http.StripPrefix("/speedtest", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, direct := peerhttp3.ConnFromContext(req.Context())
		r.mu.Lock()
		r.protos[direct][req.Proto] = true
		r.mu.Unlock()
		if r.slow.Load() && req.URL.Path == pathDown {
			w = slowWriter{w, r.written}
		}
		r.handler.ServeHTTP(w, req)
	})))

	h3, err := peerhttp3.NewServer(r.server, peerhttp3.H3(), mux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h3.Close() })
	lease(t, r.client, r.server, r.server)
	lease(t, r.server, r.client, r.client)
	for deadline := time.After(5 * time.Second); r.client.Path(r.server.PublicKey()).Class != engine.PathDirect || r.server.Path(r.client.PublicKey()).Class != engine.PathDirect; {
		select {
		case <-deadline:
			t.Fatal("no direct path")
		case <-time.After(time.Millisecond):
		}
	}

	web := serve(t, mux)
	regular := web.h2.Transport.(*http.Transport).Clone()
	regular.ForceAttemptHTTP2 = true // the Tester must not use it
	r.tester, err = NewTester(Config{
		Engine: r.client, Peer: r.server.PublicKey(), TLSPin: pin,
		DirectURL: "https://peer.invalid/speedtest", RegularURL: web.url + "/speedtest", RegularTransport: regular,
		Auth: func(req *http.Request) error {
			req.Header.Set("Authorization", "Bearer token")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.tester.Close() })
	return r
}

// ready waits until the server has given back every slot, which it does a little
// after a client ends its test, and the client's ping bucket is full again.
// Loopback runs tests faster than the bucket refills.
func (r *rig) ready(t *testing.T) {
	t.Helper()
	user := r.client.PublicKey().String()
	for deadline := time.After(3 * time.Second); ; {
		r.handler.mu.Lock()
		running, pings := len(r.handler.active), float64(pingBurst)
		if b := r.handler.pings[user]; b != nil {
			pings = min(pings, b.tokens+time.Since(b.at).Seconds()*pingRate)
		}
		r.handler.mu.Unlock()
		if running == 0 && pings == pingBurst {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("the server is not ready: %d tests running, %.1f pings left", running, pings)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestBothRoutesAndDirections(t *testing.T) {
	r := newRig(t)
	// Loopback reaches the byte cap long before the time limit.
	r.handler.maxBytes, r.tester.maxBytes = 4<<20, 4<<20
	for _, route := range []Route{RouteDirect, RouteRegular} {
		for _, dir := range []Direction{Download, Upload} {
			r.ready(t)
			check, err := r.tester.Check(t.Context(), route, dir, 1_000_000)
			if err != nil || check.Verdict != VerdictYes || check.Reason != "" || check.Bytes <= 0 || check.UnloadedRTT <= 0 || (check.PathEpoch != 0) != (route == RouteDirect) {
				t.Errorf("Check(route %d, direction %d) = %+v, %v", route, dir, check, err)
			}
			r.ready(t)
			full, err := r.tester.FullSpeed(t.Context(), route, dir)
			if err != nil || full.StopReason != StopBytes || full.Bytes != 4<<20 || full.KeptBps <= 0 || (full.PathEpoch != 0) != (route == RouteDirect) {
				t.Errorf("FullSpeed(route %d, direction %d) = %+v, %v", route, dir, full, err)
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for direct, want := range map[bool]string{true: "HTTP/3.0", false: "HTTP/1.1"} {
		if len(r.protos[direct]) != 1 || !r.protos[direct][want] {
			t.Errorf("direct %t: the server saw %v, want only %s", direct, r.protos[direct], want)
		}
	}
}

func TestDirectTestEndsWhenPathChanges(t *testing.T) {
	r := newRig(t)
	r.slow.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := r.tester.FullSpeed(t.Context(), RouteDirect, Download)
		done <- err
	}()
	select {
	case <-r.written:
	case err := <-done:
		t.Fatal("the test ended before any data: ", err)
	}
	// A discovery key the server does not hold ends the direct path.
	lease(t, r.client, r.server, testEngine(t, nil))
	changed := time.Now()
	if err := <-done; !errors.Is(err, ErrPathChanged) {
		t.Errorf("FullSpeed() = %v, want ErrPathChanged", err)
	}
	if took := time.Since(changed); took > fullHorizon/2 {
		t.Errorf("the test went on for %v after its path changed", took)
	}
}

func TestDirectTestNeedsDirectPath(t *testing.T) {
	client, silent := testEngine(t, nil), testEngine(t, nil)
	lease(t, client, silent, silent) // it never answers: it does not know the client
	_, pin := testTLS(t)
	tester, err := NewTester(Config{Engine: client, Peer: silent.PublicKey(), TLSPin: pin, DirectURL: "https://peer.invalid/speedtest"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tester.Close() }()
	check, err := tester.Check(t.Context(), RouteDirect, Download, 1_000_000)
	if err != nil || check.Verdict != VerdictUnknown || check.Reason != ReasonRelayedRefused {
		t.Errorf("Check() = %+v, %v; want unknown, relayed_refused", check, err)
	}
	if _, err := tester.FullSpeed(t.Context(), RouteDirect, Download); !errors.Is(err, ErrRelayedRefused) {
		t.Errorf("FullSpeed() = %v, want ErrRelayedRefused", err)
	}
}

func TestNewTesterRefusesUnsafeConfig(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }
	for name, cfg := range map[string]Config{
		"DialTLSContext":   {RegularURL: "https://a.invalid", RegularTransport: &http.Transport{DialTLSContext: dial}},
		"plain http":       {RegularURL: "http://a.invalid"},
		"user information": {DirectURL: "https://user@a.invalid"},
		"query":            {RegularURL: "https://a.invalid/?token=x"},
		"fragment":         {RegularURL: "https://a.invalid/#x"},
	} {
		if _, err := NewTester(cfg); err == nil {
			t.Errorf("NewTester accepted %s", name)
		}
	}
}

func TestWatcherChecksOncePerSlowEpisode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const need, slow = 1_000_000, 500_000
		tester, err := NewTester(Config{RegularURL: "https://a.invalid"})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tester.Close() }()

		var probes atomic.Int32
		probe := func(context.Context) CheckResult {
			probes.Add(1)
			return CheckResult{Verdict: VerdictYes}
		}
		watch := func(onResult func(WatchResult)) (*Watcher, chan engine.LinkEvent) {
			events := make(chan engine.LinkEvent)
			ctx, cancel := context.WithCancel(t.Context())
			w, err := tester.newWatcher(ctx, cancel, need, 1, events, probe, onResult)
			if err != nil {
				t.Fatal(err)
			}
			return w, events
		}
		want := func(when string, n int32) {
			t.Helper()
			synctest.Wait()
			if got := probes.Load(); got != n {
				t.Fatalf("%s: %d checks, want %d", when, got, n)
			}
		}

		var got WatchResult
		w, events := watch(func(r WatchResult) { got = r })
		slowTwice := func(w *Watcher) {
			w.Report(slow, true)
			w.Report(slow, true)
		}
		w.Report(slow, true)
		w.Report(slow, false) // the sender had nothing to send
		w.Report(slow, true)
		want("slow windows apart", 0)
		w.Report(slow, true)
		want("two slow windows", 1)
		if got != (WatchResult{DirectBps: slow, Regular: CheckResult{Verdict: VerdictYes}, PathEpoch: 1}) {
			t.Fatalf("onResult got %+v", got)
		}

		time.Sleep(watchCooldown + time.Second)
		slowTwice(w)
		want("the same episode", 1)
		w.Report(need, false) // recovered
		slowTwice(w)
		want("a new episode", 2)

		w.Report(need, true)
		other, _ := watch(func(WatchResult) {})
		slowTwice(w)
		slowTwice(other)
		want("inside the cooldown, from either watcher", 2)
		time.Sleep(watchCooldown - time.Second)
		w.Report(slow, true)
		want("before the cooldown ends", 2)
		time.Sleep(2 * time.Second)
		w.Report(slow, true)
		want("after the cooldown", 3)

		time.Sleep(watchCooldown + time.Second)
		events <- engine.LinkEvent{Epoch: 2}
		synctest.Wait()
		slowTwice(w)
		want("a new path", 4)

		time.Sleep(watchCooldown + time.Second)
		var closed atomic.Bool
		var last *Watcher
		last, _ = watch(func(WatchResult) {
			last.Close() // must not wait for itself
			closed.Store(true)
		})
		slowTwice(last)
		want("a third watcher", 5)
		if !closed.Load() {
			t.Fatal("Close from onResult did not return")
		}
	})
}

// pace is how long the n bytes of one piece take to cross a link, on a
// connection dialed since ago that carried sent bytes before them.
type pace func(since time.Duration, sent, n int) time.Duration

func cross(n int, bps int64) time.Duration {
	return time.Duration(n) * 8 * time.Second / time.Duration(bps)
}

func atRate(bps int64) pace {
	return func(_ time.Duration, _, n int) time.Duration { return cross(n, bps) }
}

// changing carries first until at, and then then.
func changing(first int64, at time.Duration, then int64) pace {
	return func(since time.Duration, _, n int) time.Duration {
		if since < at {
			return cross(n, first)
		}
		return cross(n, then)
	}
}

// stalling carries bps for the first bytes, holds everything once for pause, and
// then slows nothing.
func stalling(bps int64, first int, pause time.Duration) pace {
	return func(_ time.Duration, sent, n int) time.Duration {
		switch {
		case sent+n <= first:
			return cross(n, bps)
		case sent <= first:
			return pause
		}
		return 0
	}
}

// pacedConn is the client's end of a connection over a link with a pace in each
// direction. A nil pace slows nothing.
type pacedConn struct {
	net.Conn
	down, up      pace
	start         time.Time
	read, written int // one reader and one writer at a time
}

func (c *pacedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p[:min(len(p), 4<<10)])
	if c.down != nil && n > 0 {
		time.Sleep(c.down(time.Since(c.start), c.read, n))
		c.read += n
	}
	return n, err
}

func (c *pacedConn) Write(p []byte) (done int, err error) {
	for done < len(p) && err == nil {
		piece := p[done:min(len(p), done+4<<10)]
		if c.up != nil {
			time.Sleep(c.up(time.Since(c.start), c.written, len(piece)))
		}
		var n int
		n, err = c.Conn.Write(piece)
		done, c.written = done+n, c.written+n
	}
	return done, err
}

type dialFunc = func(context.Context, string, string) (net.Conn, error)

// pacedDial serves handler on an in-memory network and dials it over a link of
// these paces. Inside a synctest bubble its time is the bubble's.
func pacedDial(t *testing.T, handler http.Handler, down, up pace) dialFunc {
	t.Helper()
	// Runs last: a sleeping end of a link finishes before the bubble does.
	t.Cleanup(func() { time.Sleep(time.Minute) })
	dial := httptest.NewTestServer(t, handler).Client().Transport.(*http.Transport).DialContext
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &pacedConn{Conn: c, down: down, up: up, start: time.Now()}, nil
	}
}

// dialTester is a Tester whose regular route is dial, in plain HTTP/1.1.
func dialTester(t *testing.T, dial dialFunc) *Tester {
	t.Helper()
	tester, err := NewTester(Config{RegularURL: "https://a.invalid", RegularTransport: &http.Transport{DialContext: dial}})
	if err != nil {
		t.Fatal(err)
	}
	tester.regular.Scheme = "http"
	t.Cleanup(func() { _ = tester.Close() })
	return tester
}

// openHandler serves every request as one caller's.
func openHandler() *server {
	return NewHandler(func(*http.Request) (string, bool) { return "a", true }).(*server)
}

// linkTester is a Tester and its server over a link, with tests of at most
// maxBytes.
func linkTester(t *testing.T, h *server, maxBytes int64, down, up pace) *Tester {
	t.Helper()
	h.maxBytes = maxBytes
	tester := dialTester(t, pacedDial(t, h, down, up))
	tester.maxBytes = maxBytes
	return tester
}

// A Watcher's check keeps evaluator: a route that starts slowly and recovers is
// fast enough to it, where Check settles on the slow start.
func TestWatchKeepsItsRule(t *testing.T) {
	const need = 25_000_000
	for name, c := range map[string]struct {
		down pace
		want Verdict
	}{
		"slow, then fast": {changing(20_000_000, 450*time.Millisecond, 100_000_000), VerdictYes},
		"just below":      {atRate(need / 100 * 95), VerdictUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			// Watch starts goroutines that wait on the engine, so it runs outside
			// the bubble, and its probe inside.
			var dial dialFunc
			tester := dialTester(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dial(ctx, network, addr)
			})
			tester.cfg.Engine = testEngine(t, nil)
			w, err := tester.Watch(t.Context(), need, Download, func(WatchResult) {})
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			tester.ctx.Done() // made here, since Close closes it outside the bubble
			synctest.Test(t, func(t *testing.T) {
				dial = pacedDial(t, openHandler(), c.down, nil)
				if got := w.probe(t.Context()); got.Verdict != c.want {
					t.Errorf("the watcher's check = %+v, want verdict %d", got, c.want)
				}
			})
		})
	}
}

// lateBody's second read returns wait after its bytes arrived, with no error.
type lateBody struct {
	io.ReadCloser
	wait  time.Duration
	reads int
}

func (b *lateBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.reads++; b.reads == 2 {
		time.Sleep(b.wait)
	}
	return n, err
}

// A test whose link went silent for 2 s, or that wakes past its limit, takes
// none of the bytes that arrive afterwards. A slow link is not silent.
func TestSilenceCreditsNothing(t *testing.T) {
	const (
		need, maxBytes = 8_000_000, 8 << 20
		rate, first    = 20_000_000, 100 << 10
		pause          = 2500 * time.Millisecond
	)
	for _, c := range []struct {
		name     string
		dir      Direction
		down, up pace
	}{
		{"download", Download, stalling(rate, first, pause), nil},
		{"upload", Upload, nil, stalling(rate, first, pause)},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tester := linkTester(t, openHandler(), maxBytes, c.down, c.up)
				got, err := tester.Check(t.Context(), RouteRegular, c.dir, need)
				if err != nil || got.Verdict != VerdictUnknown || got.Reason != ReasonTimeout || got.Kind != EstimateUnknown || got.RateBps != 0 || got.Bytes > 2*first {
					t.Errorf("Check() = %+v, %v; want unknown, timeout, without the late bytes", got, err)
				}
				time.Sleep(time.Second) // the server gives the slot back
				if _, err := tester.FullSpeed(t.Context(), RouteRegular, c.dir); !errors.Is(err, ErrStalled) {
					t.Errorf("FullSpeed() = %v, want ErrStalled", err)
				}
			})
		})
	}

	// The server can wake long after bytes arrived, with no error to say so.
	t.Run("a read that returns late", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := openHandler()
			late := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == pathUp {
					r.Body = &lateBody{ReadCloser: r.Body, wait: pause}
				}
				h.ServeHTTP(w, r)
			})
			h.maxBytes = maxBytes
			tester := dialTester(t, pacedDial(t, late, nil, atRate(rate)))
			tester.maxBytes = maxBytes
			if got, err := tester.FullSpeed(t.Context(), RouteRegular, Upload); !errors.Is(err, ErrStalled) {
				t.Errorf("FullSpeed() = %+v, %v; want ErrStalled", got, err)
			}
		})
	})

	t.Run("a wake past the limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tester := linkTester(t, openHandler(), maxBytes, stalling(rate, first, 16*time.Second), nil)
			got, err := tester.Check(t.Context(), RouteRegular, Download, need)
			if err != nil || got != (CheckResult{Verdict: VerdictUnknown, Reason: ReasonTimeout}) {
				t.Errorf("Check() = %+v, %v; want only unknown, timeout", got, err)
			}
			time.Sleep(10 * time.Second)
			if _, err := tester.FullSpeed(t.Context(), RouteRegular, Download); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("FullSpeed() = %v, want the test's limit", err)
			}
		})
	})

	// A read of an HTTP/1.1 body waits for its buffer or its chunk, and a check
	// of 100 Mbit/s sends chunks that take 6.5 s at 80 kbit/s.
	t.Run("a slow link", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tester := linkTester(t, openHandler(), maxBytes, atRate(80_000), nil)
			got, err := tester.Check(t.Context(), RouteRegular, Download, 100_000_000)
			if err != nil || got.Bytes < 48<<10 || got.Duration < 3*time.Second {
				t.Errorf("Check() = %+v, %v; want the whole of a slow test", got, err)
			}
		})
	})
}

// pacedBody hands out r at bps.
type pacedBody struct {
	r   io.Reader
	bps int64
}

func (b pacedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p[:min(len(p), 4<<10)])
	time.Sleep(cross(n, b.bps))
	return n, err
}

func (b pacedBody) Close() error { return nil }

// holding takes an upload for hold and then passes on what it took at bps, as a
// buffering proxy does.
func holding(h http.Handler, hold time.Duration, bps int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == pathUp {
			var taken bytes.Buffer
			buf := make([]byte, 32<<10)
			for start := time.Now(); time.Since(start) < hold; {
				n, err := r.Body.Read(buf)
				taken.Write(buf[:n])
				if err != nil {
					break
				}
			}
			r.Body = pacedBody{&taken, bps}
		}
		h.ServeHTTP(w, r)
	})
}

// lateWriter holds a reply back.
type lateWriter struct{ http.ResponseWriter }

func (w lateWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w lateWriter) Write(b []byte) (int, error) {
	time.Sleep(1200 * time.Millisecond)
	return w.ResponseWriter.Write(b)
}

func TestUploadSeesHeldBackData(t *testing.T) {
	// The proxy passes a check's upload on at its pace, which the server cannot
	// tell from a fast link by the arrivals.
	const need, maxBytes = 25_000_000, 32 << 20
	t.Run("check", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := openHandler()
			h.maxBytes = maxBytes
			tester := dialTester(t, pacedDial(t, holding(h, 5*time.Second, need/100*115), nil, nil))
			got, err := tester.Check(t.Context(), RouteRegular, Upload, need)
			if err != nil || got.Verdict != VerdictUnknown || got.Reason != ReasonProxyBuffered || got.RateBps != 0 {
				t.Errorf("Check() = %+v, %v; want unknown, proxy_buffered", got, err)
			}
		})
	})
	t.Run("full", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := openHandler()
			h.maxBytes = maxBytes
			tester := dialTester(t, pacedDial(t, holding(h, 5*time.Second, 200_000_000), nil, atRate(10_000_000)))
			tester.maxBytes = maxBytes
			if got, err := tester.FullSpeed(t.Context(), RouteRegular, Upload); !errors.Is(err, ErrProxyBuffered) {
				t.Errorf("FullSpeed() = %+v, %v; want ErrProxyBuffered", got, err)
			}
		})
	})
	// The sender's writes drain into buffers while the reply is on its way, so
	// a late reply lengthens the time they take.
	t.Run("a late reply", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := openHandler()
			late := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == pathUp {
					w = lateWriter{w}
				}
				h.ServeHTTP(w, r)
			})
			tester := dialTester(t, pacedDial(t, late, nil, nil))
			got, err := tester.Check(t.Context(), RouteRegular, Upload, 8_000_000)
			if err != nil || got.Verdict != VerdictYes {
				t.Errorf("Check() = %+v, %v; want yes", got, err)
			}
		})
	})
}

// A live number's calls come one at a time, before the test returns, in order.
func TestProgress(t *testing.T) {
	const (
		need, maxBytes = 8_000_000, 16 << 20
		fast, slow     = 20_000_000, 5_000_000
		drop           = 3 * time.Second
	)
	// run runs one test with a live number and returns what it was told. The
	// race detector sees calls that overlap.
	run := func(t *testing.T, test func(context.Context) error) (got []Progress) {
		t.Helper()
		var returned atomic.Bool
		ctx := WithProgress(t.Context(), func(p Progress) {
			if returned.Load() {
				t.Error("a live number after the test returned")
			}
			got = append(got, p)
		})
		if err := test(ctx); err != nil {
			t.Fatal(err)
		}
		returned.Store(true)
		time.Sleep(time.Second)
		for i, p := range got {
			if p.Bps <= 0 || p.Bytes <= 0 || i > 0 && p.Duration <= got[i-1].Duration {
				t.Errorf("live number %d of %+v", i, got)
			}
		}
		return got
	}
	for _, c := range []struct {
		name     string
		dir      Direction
		down, up pace
	}{
		{"download", Download, changing(fast, drop, slow), nil},
		{"upload", Upload, nil, changing(fast, drop, slow)},
	} {
		t.Run("check "+c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tester := linkTester(t, openHandler(), maxBytes, c.down, c.up)
				got := run(t, func(ctx context.Context) error {
					res, err := tester.Check(ctx, RouteRegular, c.dir, need)
					if res.Verdict != VerdictYes {
						t.Errorf("Check() = %+v, want yes", res)
					}
					return err
				})
				if len(got) == 0 {
					t.Fatal("no live number")
				}
				for _, p := range got {
					if p.Bps > need {
						t.Errorf("a check of %d bit/s showed %d", need, p.Bps)
					}
				}
				// A Watcher's check has none, whatever its context holds.
				if got := run(t, func(ctx context.Context) error {
					_, err := tester.checkLegacy(ctx, RouteRegular, c.dir, need)
					return err
				}); len(got) != 0 {
					t.Errorf("a watcher's check showed %+v", got)
				}
			})
		})
		t.Run("full "+c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tester := linkTester(t, openHandler(), maxBytes, c.down, c.up)
				got := run(t, func(ctx context.Context) error {
					_, err := tester.FullSpeed(ctx, RouteRegular, c.dir)
					return err
				})
				var before, after int
				for _, p := range got {
					switch {
					case p.Duration < drop-500*time.Millisecond:
						before++
						if p.Bps < fast*3/4 {
							t.Errorf("before the drop: %+v", p)
						}
					case p.Duration > drop+1300*time.Millisecond:
						after++
						if p.Bps > slow*5/4 || !p.Settled {
							t.Errorf("after the drop: %+v", p)
						}
					}
				}
				if before == 0 || after == 0 {
					t.Errorf("%d live numbers before the drop, %d after", before, after)
				}
			})
		})
	}
}
