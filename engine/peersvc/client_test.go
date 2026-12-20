package peersvc

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// rtFunc is an http.RoundTripper made of a function.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(status int, header map[string]string, body io.ReadCloser) *http.Response {
	h := http.Header{}
	for k, v := range header {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), Header: h, Body: body}
}

func jsonReply(status int, doc string) *http.Response {
	return respond(status, map[string]string{"Content-Type": "application/json"}, io.NopCloser(strings.NewReader(doc)))
}

// stubClient returns a regular-target client that sends through rt.
func stubClient(t *testing.T, rt http.RoundTripper) *Client {
	t.Helper()
	cl, err := Over(rt, &url.URL{Scheme: "https", Host: "peer.invalid"}, nil, protocol.NodeKey{})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// scriptBody is a download reply: left bytes, then after runs once, then the
// body ends or, with stall, waits for the request to end.
type scriptBody struct {
	ctx   context.Context
	left  int64
	after func()
	stall bool
}

func (b *scriptBody) Read(p []byte) (int, error) {
	if b.left > 0 {
		n := int(min(int64(len(p)), b.left))
		clear(p[:n])
		b.left -= int64(n)
		return n, nil
	}
	if b.after != nil {
		f := b.after
		b.after = nil
		f()
	}
	if b.stall {
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
	return 0, io.EOF
}

func (b *scriptBody) Close() error { return nil }

// fakeLinks stands in for the engine's two link reads, so a test moves the
// peer's path at a chosen point of a transfer.
type fakeLinks struct {
	mu   sync.Mutex
	peer protocol.NodeKey
	link engine.Link
	sub  chan engine.LinkEvent
	// ctx is the context of the latest watch.
	ctx context.Context
	// silent moves the link without an event for the watcher.
	silent bool
	// afterWatch runs once the watch is registered, before the client's first
	// link read.
	afterWatch func()
}

func newFakeLinks(epoch uint64) *fakeLinks {
	return &fakeLinks{peer: protocol.NodeKey{1}, link: engine.Link{Epoch: epoch, Path: engine.PathStatus{Class: engine.PathDirect}}}
}

func (f *fakeLinks) watch(ctx context.Context) <-chan engine.LinkEvent {
	out := make(chan engine.LinkEvent, 16)
	f.mu.Lock()
	f.sub, f.ctx = out, ctx
	hook := f.afterWatch
	f.mu.Unlock()
	go func() {
		<-ctx.Done()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.sub = nil
		close(out)
	}()
	if hook != nil {
		hook()
	}
	return out
}

func (f *fakeLinks) read(protocol.NodeKey) engine.Link {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.link
}

// move gives the peer a new epoch and, unless silent, tells the watcher.
func (f *fakeLinks) move(epoch uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.link.Epoch = epoch
	if f.sub != nil && !f.silent {
		f.sub <- engine.LinkEvent{Peer: f.peer, Epoch: epoch, Leased: true}
	}
}

func (f *fakeLinks) relayed(n uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.link.RelayedReceived = n
}

// linkedClient is a shared-target client whose link reads are f's.
func linkedClient(t *testing.T, rt http.RoundTripper, f *fakeLinks) *Client {
	t.Helper()
	cl := stubClient(t, rt)
	cl.target, cl.peer, cl.watch, cl.link = TargetShared, f.peer, f.watch, f.read
	return cl
}

// waitIdle waits until r runs no test. A reply can reach the client before the
// handler that sent it returns and frees its slot.
func waitIdle(t *testing.T, r *Responder) {
	t.Helper()
	if !waitFor(t, 5*time.Second, func() bool { _, running := r.budget.size(); return running == 0 }) {
		t.Fatal("the responder still runs a test 5 s after the client's call returned")
	}
}

func TestClientConstructors(t *testing.T) {
	e := testEngine(t, nil)
	peer := protocol.NodeKey{2}
	pin := base64.StdEncoding.EncodeToString(make([]byte, 32))
	t.Run("Dial", func(t *testing.T) {
		refused := []struct {
			name string
			e    *engine.Engine
			peer protocol.NodeKey
			pin  string
			p    engine.Policy
		}{
			{"no engine", nil, peer, pin, engine.Policy{}},
			{"no peer", e, protocol.NodeKey{}, pin, engine.Policy{}},
			{"pin not base64", e, peer, "!!!", engine.Policy{}},
			{"pin of the wrong length", e, peer, base64.StdEncoding.EncodeToString(make([]byte, 31)), engine.Policy{}},
			{"invalid policy", e, peer, pin, engine.Policy{Loss: "bogus", IdleTimeout: time.Second}},
		}
		for _, tc := range refused {
			t.Run(tc.name, func(t *testing.T) {
				if cl, err := Dial(tc.e, tc.peer, tc.pin, tc.p); err == nil {
					_ = cl.Close()
					t.Fatal("Dial succeeded, want an error")
				}
			})
		}
		cl, err := Dial(e, peer, pin, engine.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cl.Close() }()
		tr, ok := cl.closer.(*peerhttp3.Transport)
		if !ok || cl.target != TargetOwn {
			t.Fatalf("Dial client = target %q closer %T, want own over a peerhttp3.Transport", cl.target, cl.closer)
		}
		want := engine.DefaultDialPolicy()
		want.KeepAlive = 0
		if tr.Policy != want || tr.Protocol != Protocol() {
			t.Fatalf("zero policy became %+v on %+v, want %+v on %+v", tr.Policy, tr.Protocol, want, Protocol())
		}
		if cl2, err := Dial(e, peer, pin, engine.DefaultDialPolicy()); err != nil {
			t.Fatalf("Dial with a valid policy: %v", err)
		} else {
			_ = cl2.Close()
		}
	})
	t.Run("Over", func(t *testing.T) {
		rt := http.DefaultTransport
		refused := []struct {
			name string
			rt   http.RoundTripper
			base string
			e    *engine.Engine
			peer protocol.NodeKey
		}{
			{"no round tripper", nil, "https://h", nil, protocol.NodeKey{}},
			{"no base", rt, "", nil, protocol.NodeKey{}},
			{"not http", rt, "ftp://h", nil, protocol.NodeKey{}},
			{"no host", rt, "https:///svc", nil, protocol.NodeKey{}},
			{"user info", rt, "https://u@h", nil, protocol.NodeKey{}},
			{"query", rt, "https://h/?a=b", nil, protocol.NodeKey{}},
			{"fragment", rt, "https://h/#f", nil, protocol.NodeKey{}},
			{"engine without a peer", rt, "https://h", e, protocol.NodeKey{}},
		}
		for _, tc := range refused {
			t.Run(tc.name, func(t *testing.T) {
				var base *url.URL
				if tc.base != "" {
					var err error
					if base, err = url.Parse(tc.base); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := Over(tc.rt, base, tc.e, tc.peer); err == nil {
					t.Fatal("Over succeeded, want an error")
				}
			})
		}
		for _, tc := range []struct {
			base string
			e    *engine.Engine
			want Target
		}{{"https://h", nil, TargetRegular}, {"http://127.0.0.1:1/svc/", nil, TargetRegular}, {"https://h/svc", e, TargetShared}} {
			base, err := url.Parse(tc.base)
			if err != nil {
				t.Fatal(err)
			}
			cl, err := Over(rt, base, tc.e, peer)
			if err != nil {
				t.Fatalf("Over(%q): %v", tc.base, err)
			}
			if cl.target != tc.want {
				t.Fatalf("Over(%q) target = %q, want %q", tc.base, cl.target, tc.want)
			}
			if err := cl.Close(); err != nil {
				t.Fatalf("Close of an Over client: %v", err)
			}
		}
	})
}

// TestClientRequests checks the URL, method and headers of each of the five
// routes, behind a mount prefix.
func TestClientRequests(t *testing.T) {
	type sent struct {
		method, path, query, encoding, test string
		length                              int64
	}
	var got []sent
	rt := rtFunc(func(req *http.Request) (*http.Response, error) {
		got = append(got, sent{req.Method, req.URL.Path, req.URL.RawQuery, req.Header.Get("Accept-Encoding"), req.Header.Get(headerTest), req.ContentLength})
		return nil, errors.New("stub: no reply")
	})
	cl, err := Over(rt, &url.URL{Scheme: "https", Host: "h", Path: "/svc/"}, nil, protocol.NodeKey{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_, _ = cl.Index(ctx)
	_, _ = cl.Ping(ctx, 1)
	_, _ = cl.RemoteStats(ctx)
	// 1.5 ms rounds up to the 2 ms the responder counts.
	_, _ = cl.Download(ctx, TestRequest{Bytes: 10, Time: 1500 * time.Microsecond})
	_, _ = cl.Upload(ctx, TestRequest{Bytes: 20, Time: 3 * time.Second})
	want := []sent{
		{"GET", "/svc/", "", "identity", "", 0},
		{"GET", "/svc/ping", "", "identity", "", 0},
		{"GET", "/svc/stats", "", "identity", "", 0},
		{"GET", "/svc/down", "bytes=10&ms=2", "identity", "1", 0},
		{"PUT", "/svc/up", "bytes=20&ms=3000", "identity", "1", -1},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("requests = %+v, want %+v", got, want)
	}
}

// TestClientAsksForIdentity sends all five routes through each real transport:
// Go's HTTP client to a regular HTTPS server, and peerhttp3 on the services'
// own protocol and under an app's HTTP/3 prefix. Every request must reach the
// responder with Accept-Encoding: identity, because both transports add gzip
// to a request that sets none.
func TestClientAsksForIdentity(t *testing.T) {
	budget := Budget{Bytes: 64 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 2}
	var mu sync.Mutex
	seen := map[string][]string{}
	// record keeps the Accept-Encoding of each request by mount and route.
	record := func(mount string, h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen[mount+r.URL.Path] = append(seen[mount+r.URL.Path], r.Header.Get("Accept-Encoding"))
			mu.Unlock()
			h.ServeHTTP(w, r)
		})
	}
	routes := []string{"/", "/ping", "/stats", "/down", "/up"}
	check := func(t *testing.T, prefix string, cl *Client, r *Responder) {
		t.Helper()
		ctx := t.Context()
		test := TestRequest{Bytes: 64 << 10, Time: 2 * time.Second}
		if _, err := cl.Index(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.Ping(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.RemoteStats(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.Download(ctx, test); err != nil {
			t.Fatal(err)
		}
		waitIdle(t, r)
		if _, err := cl.Upload(ctx, test); err != nil {
			t.Fatal(err)
		}
		waitIdle(t, r)
		mu.Lock()
		defer mu.Unlock()
		for _, route := range routes {
			if got := seen[prefix+route]; len(got) == 0 || slices.ContainsFunc(got, func(v string) bool { return v != "identity" }) {
				t.Errorf("Accept-Encoding on %s%s = %q, want identity on every request", prefix, route, got)
			}
		}
	}

	t.Run("regular", func(t *testing.T) {
		r := testResponder(t, nil, Options{Authorize: func(*http.Request) (string, bool) { return "p", true }, Budget: budget}, time.Now)
		srv := httptest.NewTLSServer(record("regular", r.Handler()))
		t.Cleanup(srv.Close)
		base, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		cl, err := Over(srv.Client().Transport, base, nil, protocol.NodeKey{})
		if err != nil {
			t.Fatal(err)
		}
		check(t, "regular", cl, r)
	})
	t.Run("engine mounts", func(t *testing.T) {
		v := newEnv(t)
		r := testResponder(t, v.server, Options{Budget: budget}, time.Now)
		own, err := peerhttp3.NewServer(v.server, Protocol(), record("own", r.Handler()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = own.Close() })
		mux := http.NewServeMux()
		mux.Handle("/svc/", http.StripPrefix("/svc", record("shared", r.Handler())))
		shared, err := peerhttp3.NewServer(v.server, peerhttp3.H3(), mux)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = shared.Close() })

		dialed, err := Dial(v.client, v.server.PublicKey(), v.pin, engine.Policy{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dialed.Close() })
		check(t, "own", dialed, r)

		over, err := Over(v.httpClient(t, peerhttp3.H3(), engine.DefaultDialPolicy()).Transport, &url.URL{Scheme: "https", Host: "peer.invalid", Path: "/svc"}, v.client, v.server.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		check(t, "shared", over, r)
	})
}

// TestClientOverEngine runs the whole client against a responder on the
// services' own protocol and under an app's HTTP/3 prefix, with real link reads.
func TestClientOverEngine(t *testing.T) {
	v := newEnv(t)
	budget := Budget{Bytes: 64 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 2}
	r := testResponder(t, v.server, Options{Budget: budget}, time.Now)
	mountSvc(t, r)
	mountShared(t, v.server, r.Handler())
	ctx := t.Context()
	test := TestRequest{Bytes: 256 << 10, Time: 3 * time.Second}

	own, err := Dial(v.client, v.server.PublicKey(), v.pin, engine.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = own.Close() }()
	shared, err := Over(v.httpClient(t, peerhttp3.H3(), engine.DefaultDialPolicy()).Transport, &url.URL{Scheme: "https", Host: "peer.invalid", Path: "/svc"}, v.client, v.server.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		name     string
		cl       *Client
		target   Target
		protocol string
	}{{"own", own, TargetOwn, Protocol().Name}, {"shared", shared, TargetShared, peerhttp3.H3().Name}} {
		t.Run(m.name, func(t *testing.T) {
			idx, err := m.cl.Index(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(idx.Services, []string{"index", "ping", "stats", "down", "up"}) || idx.MaxBytes != budget.MaxBytes || idx.MaxTime != budget.MaxTime || idx.Version != 1 {
				t.Fatalf("index = %+v", idx)
			}
			ping, err := m.cl.Ping(ctx, 3)
			if err != nil || len(ping.Samples) != 3 || ping.ConnChanged || ping.Min > ping.Median || ping.Median > ping.Max {
				t.Fatalf("ping = %+v, %v, want 3 ordered samples on one connection", ping, err)
			}
			stats, err := m.cl.RemoteStats(ctx)
			if err != nil || stats.Conn == nil || stats.Link == nil || stats.Conn.Protocol != m.protocol {
				t.Fatalf("stats = %+v, %v, want this connection on %q and the link", stats, err, m.protocol)
			}
			for _, run := range []struct {
				dir Direction
				do  func(context.Context, TestRequest) (TestResult, error)
			}{{Down, m.cl.Download}, {Up, m.cl.Upload}} {
				res, err := run.do(ctx, test)
				if err != nil {
					t.Fatalf("%s: %v", run.dir, err)
				}
				waitIdle(t, r)
				if res.Direction != run.dir || res.Target != m.target || res.Stop != StopBytes || !res.Confirmed || res.Bytes != test.Bytes {
					t.Fatalf("%s result = %+v, want %d confirmed bytes ending at the byte bound on %q", run.dir, res, test.Bytes, m.target)
				}
				if res.StartEpoch == 0 || res.StartEpoch != res.EndEpoch || res.StartPath.Class != engine.PathDirect || res.EndPath.Class != engine.PathDirect {
					t.Fatalf("%s epochs %d to %d, paths %q to %q, want one direct epoch", run.dir, res.StartEpoch, res.EndEpoch, res.StartPath.Class, res.EndPath.Class)
				}
				if len(res.Windows) == 0 {
					t.Fatalf("%s result has no windows, want the receiver's goodput windows", run.dir)
				}
				if run.dir == Down && (res.Sender == nil || res.Sender.Protocol != m.protocol) {
					t.Fatalf("download sender = %+v, want the responder's statistics of this connection on %q", res.Sender, m.protocol)
				}
			}
		})
	}

	// A host that does not serve the protocol is ErrUnsupported, not an error to
	// retry: the dial is refused by name.
	bare := newEnv(t)
	mountShared(t, bare.server, http.NotFoundHandler())
	absent, err := Dial(bare.client, bare.server.PublicKey(), bare.pin, engine.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = absent.Close() }()
	if _, err := absent.Index(ctx); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Index on a host without the protocol = %v, want ErrUnsupported", err)
	}
}

// TestClientRefusesEmptyTest sends nothing for a test without a byte or time
// bound.
func TestClientRefusesEmptyTest(t *testing.T) {
	var requests int
	rt := rtFunc(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("stub: no reply")
	})
	cl := stubClient(t, rt)
	for _, tc := range []struct {
		name string
		r    TestRequest
	}{
		{"zero bytes", TestRequest{Bytes: 0, Time: time.Second}},
		{"zero time", TestRequest{Bytes: 10, Time: 0}},
		{"negative bytes", TestRequest{Bytes: -1, Time: time.Second}},
		{"negative time", TestRequest{Bytes: 10, Time: -time.Second}},
		{"nothing", TestRequest{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, run := range []struct {
				dir Direction
				do  func(context.Context, TestRequest) (TestResult, error)
			}{{Down, cl.Download}, {Up, cl.Upload}} {
				before := requests
				res, err := run.do(t.Context(), tc.r)
				if err == nil || res.Stop != StopError || res.Direction != run.dir || res.Target != TargetRegular {
					t.Fatalf("%s of %+v = %+v, %v, want an error with Stop %q", run.dir, tc.r, res, err, StopError)
				}
				if requests != before {
					t.Fatalf("%s of %+v sent %d requests, want none", run.dir, tc.r, requests-before)
				}
			}
		})
	}
	if _, err := cl.Ping(t.Context(), 0); err == nil || requests != 0 {
		t.Fatalf("Ping(0) = %v after %d requests, want an error and none", err, requests)
	}
}

// TestClientPathChange moves the peer's path while a test runs. The result
// must name the change, and the test must stop at once, whatever the
// transfer would otherwise have reported.
func TestClientPathChange(t *testing.T) {
	const bytes = 1000
	req := TestRequest{Bytes: bytes, Time: 200 * time.Millisecond}
	// A download's own end falls r.Time after its headers, so the time is long
	// enough here that only the path change can stop a stalled body early.
	downReq := TestRequest{Bytes: bytes, Time: 5 * time.Second}
	cases := []struct {
		name    string
		silent  bool
		move    func(f *fakeLinks)
		wantEnd uint64
	}{
		{"switch at half time", false, func(f *fakeLinks) { f.move(8) }, 8},
		// The path returns to its first address, but a new epoch names it.
		{"switch away and back at half time", false, func(f *fakeLinks) { f.move(8); f.move(9) }, 9},
		// The watcher never hears of it; only the end reading shows it.
		{"switch no event reports", true, func(f *fakeLinks) { f.move(8) }, 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeLinks(7)
			f.silent = tc.silent
			// A silent switch happens as the last byte arrives: the transfer
			// then completes normally and only the end reading can tell.
			left := int64(bytes / 2)
			if tc.silent {
				left = bytes
			}
			rt := rtFunc(func(r *http.Request) (*http.Response, error) {
				return respond(http.StatusOK, nil, &scriptBody{ctx: r.Context(), left: left, after: func() { tc.move(f) }, stall: !tc.silent}), nil
			})
			cl := linkedClient(t, rt, f)
			start := time.Now()
			res, err := cl.Download(t.Context(), downReq)
			if !errors.Is(err, ErrPathChanged) || res.Stop != StopPathChanged {
				t.Fatalf("download = stop %q, error %v, want ErrPathChanged with %q", res.Stop, err, StopPathChanged)
			}
			if res.StartEpoch != 7 || res.EndEpoch != tc.wantEnd || res.Direction != Down || res.Target != TargetShared {
				t.Fatalf("download epochs %d to %d (%s, %s), want 7 to %d", res.StartEpoch, res.EndEpoch, res.Direction, res.Target, tc.wantEnd)
			}
			// Without the cancel a stalled body ends only at the download's own
			// end, the test's time after the headers.
			if d := time.Since(start); d >= time.Second {
				t.Fatalf("download took %v, want a stop at the path change", d)
			}
		})
	}

	t.Run("upload", func(t *testing.T) {
		f := newFakeLinks(7)
		rt := rtFunc(func(r *http.Request) (*http.Response, error) {
			if _, err := io.ReadFull(r.Body, make([]byte, 500)); err != nil {
				return nil, err
			}
			f.move(8)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		res, err := linkedClient(t, rt, f).Upload(t.Context(), req)
		if !errors.Is(err, ErrPathChanged) || res.Stop != StopPathChanged || res.Confirmed || res.Bytes != 500 || res.EndEpoch != 8 {
			t.Fatalf("upload = %+v, %v, want ErrPathChanged, unconfirmed, with the 500 bytes written", res, err)
		}
	})
}

// TestClientWatchesBeforeReading moves the path between the watch and the
// first link read. The start reading then already holds the new epoch, and
// the event for it must not cancel a test that began on it.
func TestClientWatchesBeforeReading(t *testing.T) {
	f := newFakeLinks(7)
	f.afterWatch = func() { f.move(8) }
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		return respond(http.StatusOK, nil, &scriptBody{ctx: r.Context(), left: 100}), nil
	})
	res, err := linkedClient(t, rt, f).Download(t.Context(), TestRequest{Bytes: 100, Time: time.Second})
	if err != nil || res.Stop != StopBytes || res.StartEpoch != 8 || res.EndEpoch != 8 {
		t.Fatalf("download = %+v, %v, want a normal end on epoch 8", res, err)
	}
}

// TestClientDownloadCounts counts a download the way the responder counts an
// upload: from the first byte, in 250 ms windows.
func TestClientDownloadCounts(t *testing.T) {
	clk := newClock()
	// The first byte comes 50 ms after the request; 600 ms later 100 more; 40
	// ms later 100 more.
	body := &stepReader{clk: clk, chunks: []stepChunk{{50 * time.Millisecond, 100}, {600 * time.Millisecond, 100}, {40 * time.Millisecond, 100}}}
	cl := stubClient(t, rtFunc(func(*http.Request) (*http.Response, error) {
		return respond(http.StatusOK, nil, io.NopCloser(body)), nil
	}))
	cl.now = clk.now
	res, err := cl.Download(t.Context(), TestRequest{Bytes: 300, Time: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	wantWindows := []Window{{End: 250 * time.Millisecond, Bytes: 100}, {End: 500 * time.Millisecond, Bytes: 0}, {End: 640 * time.Millisecond, Bytes: 200}}
	if res.Bytes != 300 || res.Stop != StopBytes || !res.Confirmed || res.Elapsed != 640*time.Millisecond || res.FirstByte != 50*time.Millisecond || !slices.Equal(res.Windows, wantWindows) {
		t.Fatalf("download = %+v, want 300 bytes in %v", res, wantWindows)
	}

	// A body that ends before the byte bound ended at the time bound.
	short := &stepReader{clk: clk, chunks: []stepChunk{{time.Millisecond, 100}}}
	cl = stubClient(t, rtFunc(func(*http.Request) (*http.Response, error) {
		return respond(http.StatusOK, nil, io.NopCloser(short)), nil
	}))
	cl.now = clk.now
	if res, err := cl.Download(t.Context(), TestRequest{Bytes: 300, Time: 5 * time.Second}); err != nil || res.Stop != StopTime || res.Bytes != 100 {
		t.Fatalf("short download = %+v, %v, want 100 bytes ending at the time bound", res, err)
	}
}

func TestClientDownloadExcessBytes(t *testing.T) {
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		// 101 bytes for a test of 100, then a wait that nothing should reach.
		return respond(http.StatusOK, nil, &scriptBody{ctx: r.Context(), left: 101, after: func() { t.Error("the client read on after the byte past its limit") }, stall: true}), nil
	})
	res, err := stubClient(t, rt).Download(t.Context(), TestRequest{Bytes: 100, Time: 200 * time.Millisecond})
	if err == nil || res.Stop != StopError || res.Bytes != 101 {
		t.Fatalf("download = %+v, %v, want an error with Stop %q after 101 bytes", res, err, StopError)
	}
}

// TestClientDownloadStalled ends a responder that sends its headers and then
// nothing at the test's time after the headers, as an error: no byte arrived.
func TestClientDownloadStalled(t *testing.T) {
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		return respond(http.StatusOK, nil, &scriptBody{ctx: r.Context(), stall: true}), nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	res, err := stubClient(t, rt).Download(ctx, TestRequest{Bytes: 100, Time: 100 * time.Millisecond})
	if d := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || res.Stop != StopError || res.Bytes != 0 || d >= 800*time.Millisecond {
		t.Fatalf("download = stop %q with %d bytes after %v, error %v, want StopError with a deadline error at about the test's 100 ms", res.Stop, res.Bytes, d, err)
	}
	cancel()
	rt = rtFunc(func(r *http.Request) (*http.Response, error) {
		return respond(http.StatusOK, nil, &scriptBody{ctx: r.Context(), stall: true}), nil
	})
	if res, err := stubClient(t, rt).Download(ctx, TestRequest{Bytes: 100, Time: time.Second}); !errors.Is(err, context.Canceled) || res.Stop != StopCanceled {
		t.Fatalf("download of a canceled context = stop %q, error %v, want StopCanceled", res.Stop, err)
	}
}

// TestClientDownloadBoundOverEngine ends a download at its time, mid-body, over
// the engine's HTTP/3 transport. The responder here stalls after its first
// bytes, so only the client's own end stops the body. That end is normal: the
// read it interrupts returns the client's cause, not a stream error.
func TestClientDownloadBoundOverEngine(t *testing.T) {
	v := newEnv(t)
	stall := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 1024))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv, err := peerhttp3.NewServer(v.server, Protocol(), stall)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cl, err := Dial(v.client, v.server.PublicKey(), v.pin, engine.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	res, err := cl.Download(t.Context(), TestRequest{Bytes: 1 << 20, Time: 200 * time.Millisecond})
	if err != nil || res.Stop != StopTime || res.Bytes <= 0 {
		t.Fatalf("download = stop %q with %d bytes, error %v, want StopTime with the bytes counted and no error", res.Stop, res.Bytes, err)
	}
}

// streamBody is a download reply that sends 1 KiB a millisecond until its
// request ends.
type streamBody struct{ ctx context.Context }

func (b streamBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	time.Sleep(time.Millisecond)
	n := min(len(p), 1024)
	clear(p[:n])
	return n, nil
}

func (streamBody) Close() error { return nil }

// TestClientDownloadTimeStartsAtHeaders sends the response headers late, within
// the setup bound, and then streams without end. The download counts for the
// test's time from the headers and ends there as a normal end: the late headers
// do not cost the client bytes, and the stream cannot hold it longer.
func TestClientDownloadTimeStartsAtHeaders(t *testing.T) {
	const (
		tm    = 200 * time.Millisecond
		delay = tm + 800*time.Millisecond
	)
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return nil, context.Cause(r.Context())
		}
		return respond(http.StatusOK, nil, streamBody{r.Context()}), nil
	})
	start := time.Now()
	res, err := stubClient(t, rt).Download(t.Context(), TestRequest{Bytes: 1 << 30, Time: tm})
	d := time.Since(start)
	if err != nil || res.Stop != StopTime || res.Bytes <= 0 {
		t.Fatalf("download = stop %q with %d bytes, error %v, want StopTime with the bytes counted and no error", res.Stop, res.Bytes, err)
	}
	if d < delay+tm || d >= delay+tm+400*time.Millisecond {
		t.Fatalf("download took %v, want the headers' %v plus the test's %v", d, delay, tm)
	}
}

// TestClientDownloadSetupBound keeps the bound before the response headers: a
// responder that never answers ends the call at the test's time plus the
// grace, with an error, whichever context error the transport reports.
func TestClientDownloadSetupBound(t *testing.T) {
	const tm = 100 * time.Millisecond
	for name, report := range map[string]func(context.Context) error{
		"transport reports the cause":     context.Cause,
		"transport reports only Canceled": func(ctx context.Context) error { return ctx.Err() },
	} {
		t.Run(name, func(t *testing.T) {
			rt := rtFunc(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, report(r.Context())
			})
			start := time.Now()
			res, err := stubClient(t, rt).Download(t.Context(), TestRequest{Bytes: 100, Time: tm})
			d := time.Since(start)
			if !errors.Is(err, context.DeadlineExceeded) || res.Stop != StopError || res.Bytes != 0 {
				t.Fatalf("download = stop %q with %d bytes, error %v, want StopError with a deadline error", res.Stop, res.Bytes, err)
			}
			if d < tm+deadlineGrace || d >= tm+deadlineGrace+500*time.Millisecond {
				t.Fatalf("download took %v, want the test's %v plus the grace of %v", d, tm, deadlineGrace)
			}
		})
	}
}

func TestClientSender(t *testing.T) {
	const stats = `{"conn":{"id":7,"protocol":"shunpike-svc/1"},"link":null}`
	for _, tc := range []struct {
		name            string
		downConn        string
		statsConn       string
		statsStatus     int
		wantSender      bool
		wantStatsCalled bool
	}{
		{"same connection", "7", "7", http.StatusOK, true, true},
		{"another connection", "7", "8", http.StatusOK, false, true},
		{"stats without a connection ID", "7", "", http.StatusOK, false, true},
		{"download without a connection ID", "", "", http.StatusOK, false, false},
		{"stats refused", "7", "7", http.StatusForbidden, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var called bool
			rt := rtFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/down":
					return respond(http.StatusOK, map[string]string{headerConn: tc.downConn}, io.NopCloser(&scriptBody{ctx: r.Context(), left: 50})), nil
				case "/stats":
					called = true
					resp := jsonReply(tc.statsStatus, stats)
					resp.Header.Set(headerConn, tc.statsConn)
					return resp, nil
				}
				return nil, fmt.Errorf("stub: unexpected %s", r.URL.Path)
			})
			res, err := stubClient(t, rt).Download(t.Context(), TestRequest{Bytes: 50, Time: time.Second})
			if err != nil || res.Stop != StopBytes {
				t.Fatalf("download = %+v, %v, want a normal end whatever the stats call did", res, err)
			}
			if (res.Sender != nil) != tc.wantSender || (tc.wantSender && res.Sender.ID != 7) {
				t.Fatalf("sender = %+v, want present=%v for the connection %q", res.Sender, tc.wantSender, tc.statsConn)
			}
			if called != tc.wantStatsCalled {
				t.Fatalf("stats called = %v, want %v", called, tc.wantStatsCalled)
			}
		})
	}
}

// TestClientStatsEndsWithTheTest runs the statistics call that follows a
// download. The link watch has ended by then, so a path change during the call
// cannot discard a transfer that finished on one path, and the call ends the
// responder's grace after it starts instead of at its own 30 s.
func TestClientStatsEndsWithTheTest(t *testing.T) {
	req := TestRequest{Bytes: 50, Time: 200 * time.Millisecond}
	f := newFakeLinks(7)
	var statsDeadline, statsBegin time.Time
	var watchLive bool
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/down":
			return respond(http.StatusOK, map[string]string{headerConn: "7"}, io.NopCloser(&scriptBody{ctx: r.Context(), left: 50})), nil
		case "/stats":
			statsBegin = time.Now()
			statsDeadline, _ = r.Context().Deadline()
			f.mu.Lock()
			watchLive = f.ctx.Err() == nil
			f.mu.Unlock()
			f.move(8)
			resp := jsonReply(http.StatusOK, `{"conn":{"id":7},"link":null}`)
			resp.Header.Set(headerConn, "7")
			return resp, nil
		}
		return nil, fmt.Errorf("stub: unexpected %s", r.URL.Path)
	})
	res, err := linkedClient(t, rt, f).Download(t.Context(), req)
	if err != nil || res.Stop != StopBytes || res.StartEpoch != 7 || res.EndEpoch != 7 || res.Sender == nil {
		t.Fatalf("download = %+v, %v, want a normal end on epoch 7 with the sender's statistics, whatever the path did during the statistics call", res, err)
	}
	if watchLive {
		t.Fatal("the link watch was still running when the statistics call began, want it ended with the transfer")
	}
	if statsDeadline.IsZero() || statsDeadline.Sub(statsBegin) > deadlineGrace+100*time.Millisecond {
		t.Fatalf("the statistics call ends %v after it began, want within the grace of %v", statsDeadline.Sub(statsBegin), deadlineGrace)
	}
}

// TestClientUploadClockStartsAtFirstRead holds the request in setup, as a cold
// handshake does, for longer than the responder's grace before the transport
// first reads the body. The upload's time and its context start at that read,
// so the setup shortens neither.
func TestClientUploadClockStartsAtFirstRead(t *testing.T) {
	const setup = deadlineGrace + 200*time.Millisecond
	var sent int64
	var ctxErr error
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		time.Sleep(setup)
		ctxErr = r.Context().Err()
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return nil, err
		}
		sent = n
		return jsonReply(http.StatusOK, fmt.Sprintf(`{"bytes":%d,"elapsed_ns":1,"first_byte_ns":1,"windows":[],"eof":true,"relayed_received":null}`, n)), nil
	})
	res, err := stubClient(t, rt).Upload(t.Context(), TestRequest{Bytes: 1000, Time: 100 * time.Millisecond})
	if ctxErr != nil {
		t.Fatalf("the request context ended during a %v setup: %v, want the upload's bound to start at the first body read", setup, ctxErr)
	}
	if sent != 1000 || err != nil || res.Stop != StopBytes || !res.Confirmed {
		t.Fatalf("upload after a %v setup sent %d of 1000 bytes: %+v, %v, want all of them", setup, sent, res, err)
	}
}

// uploadReplyJSON is a valid reply of an upload that counted 700 bytes.
const uploadReplyJSON = `{"bytes":700,"elapsed_ns":300000000,"first_byte_ns":20000000,"windows":[{"end_ns":300000000,"bytes":700}],"eof":true,"relayed_received":null}`

// rttLinks is a link whose peer holds one dialed connection with the smoothed RTT.
func rttLinks(rtt time.Duration) *fakeLinks {
	f := newFakeLinks(7)
	f.link.Conns = []engine.ConnStats{{Dialed: true, SmoothedRTT: rtt}}
	return f
}

// TestClientUploadWaitsForTheReply reads the whole body and answers late, as a
// responder does behind a deep queue: after the grace and two more seconds. The
// responder's count must stand. A responder that never answers must end the
// call, unconfirmed with the bytes written, at the body's end plus the wait:
// the grace and twice the RTT, or the grace and a flat allowance without one.
// The error matches context.DeadlineExceeded either way.
func TestClientUploadWaitsForTheReply(t *testing.T) {
	const tm = 100 * time.Millisecond
	req := TestRequest{Bytes: 1000, Time: tm}
	late := deadlineGrace + 2*time.Second
	for _, tc := range []struct {
		name  string
		rtt   time.Duration // 0 gives the client no link
		reply time.Duration // 0 never answers
		wait  time.Duration // what a client that never gets an answer waits after the body
	}{
		{"no RTT and a late reply", 0, late, 0},
		{"RTT known and a late reply", 1500 * time.Millisecond, late, 0},
		{"no RTT and no reply", 0, 0, deadlineGrace + replyAllowance},
		{"RTT known and no reply", 1500 * time.Millisecond, 0, deadlineGrace + 3*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := rtFunc(func(r *http.Request) (*http.Response, error) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					return nil, err
				}
				var answer <-chan time.Time
				if tc.reply > 0 {
					answer = time.After(tc.reply)
				}
				select {
				case <-answer:
					return jsonReply(http.StatusOK, uploadReplyJSON), nil
				case <-r.Context().Done():
					// Like net/http: the context's Err, not its cause.
					return nil, r.Context().Err()
				}
			})
			cl := stubClient(t, rt)
			if tc.rtt > 0 {
				cl = linkedClient(t, rt, rttLinks(tc.rtt))
			}
			start := time.Now()
			res, err := cl.Upload(t.Context(), req)
			d := time.Since(start)
			if tc.reply > 0 {
				if err != nil || !res.Confirmed || res.Bytes != 700 || res.Stop != StopTime || d < tc.reply {
					t.Fatalf("upload = %+v, %v after %v, want the responder's 700 bytes after the late reply at %v", res, err, d, tc.reply)
				}
				return
			}
			if !errors.Is(err, context.DeadlineExceeded) || res.Confirmed || res.Stop != StopError || res.Bytes != 1000 {
				t.Fatalf("upload = %+v, %v, want an unconfirmed error matching context.DeadlineExceeded after the 1000 bytes written", res, err)
			}
			if want := tm + tc.wait; d < want || d >= want+800*time.Millisecond {
				t.Fatalf("upload ended after %v, want about the body's end plus the wait (%v)", d, want)
			}
		})
	}
}

// TestClientUploadWaitReadsTheRTTAtTheBodysEnd moves the peer's smoothed RTT
// from 100 ms to 1.5 s after the transport's first read of the body and before
// the body is due to end, and answers after a wait that only the later reading
// covers: the grace plus twice 100 ms ends before the reply, the grace plus
// twice 1.5 s ends after it. A client that reads the RTT when the body starts
// cuts the call at the first.
func TestClientUploadWaitReadsTheRTTAtTheBodysEnd(t *testing.T) {
	const (
		tm    = 100 * time.Millisecond
		early = 100 * time.Millisecond // the RTT at the first read
		later = 1500 * time.Millisecond
		// The reply comes this long after the first read: 1.3 s past the cut of
		// the early reading (tm + grace + 2*early) and 1.5 s before the cut of
		// the later one (tm + grace + 2*later).
		reply = tm + deadlineGrace + 1500*time.Millisecond
	)
	f := rttLinks(early)
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		// The first read starts the body's clock.
		if _, err := io.ReadFull(r.Body, make([]byte, 1)); err != nil {
			return nil, err
		}
		answer := time.After(reply)
		f.mu.Lock()
		f.link.Conns = []engine.ConnStats{{Dialed: true, SmoothedRTT: later}}
		f.mu.Unlock()
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return nil, err
		}
		select {
		case <-answer:
			return jsonReply(http.StatusOK, uploadReplyJSON), nil
		case <-r.Context().Done():
			// Like net/http: the context's Err, not its cause.
			return nil, r.Context().Err()
		}
	})
	start := time.Now()
	res, err := linkedClient(t, rt, f).Upload(t.Context(), TestRequest{Bytes: 1000, Time: tm})
	if d := time.Since(start); err != nil || !res.Confirmed || res.Bytes != 700 || d < reply {
		t.Fatalf("upload = %+v, %v after %v, want the responder's 700 bytes after the reply at %v: the wait reads the RTT of %v when the body ends, not the %v of its first read", res, err, d, reply, later, early)
	}
}

// TestClientReplyWait gives the wait of every input: the grace plus twice the
// largest dialed RTT, the flat allowance without one, and the cap.
func TestClientReplyWait(t *testing.T) {
	rt := rtFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("stub: unused") })
	for _, tc := range []struct {
		name  string
		conns []engine.ConnStats
		want  time.Duration
	}{
		{"no connection", nil, deadlineGrace + replyAllowance},
		{"zero RTT", []engine.ConnStats{{Dialed: true}}, deadlineGrace + replyAllowance},
		{"accepted connection only", []engine.ConnStats{{SmoothedRTT: 9 * time.Second}}, deadlineGrace + replyAllowance},
		{"one dialed connection", []engine.ConnStats{{Dialed: true, SmoothedRTT: 1500 * time.Millisecond}}, deadlineGrace + 3*time.Second},
		{"the largest of several", []engine.ConnStats{{Dialed: true, SmoothedRTT: time.Second}, {Dialed: true, SmoothedRTT: 3 * time.Second}, {SmoothedRTT: 9 * time.Second}}, deadlineGrace + 6*time.Second},
		{"capped", []engine.ConnStats{{Dialed: true, SmoothedRTT: time.Minute}}, replyWaitMax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeLinks(7)
			f.link.Conns = tc.conns
			if got := linkedClient(t, rt, f).replyWait(); got != tc.want {
				t.Fatalf("replyWait = %v, want %v", got, tc.want)
			}
		})
	}
	if got := stubClient(t, rt).replyWait(); got != deadlineGrace+replyAllowance {
		t.Fatalf("replyWait without an engine link = %v, want %v", got, deadlineGrace+replyAllowance)
	}
}

// TestClientRelayedReceived counts the receiver's relayed packets: for a
// download the client's own change over the test, for an upload the
// responder's report, never the client's reading.
func TestClientRelayedReceived(t *testing.T) {
	f := newFakeLinks(7)
	f.relayed(10)
	down := rtFunc(func(r *http.Request) (*http.Response, error) {
		return respond(http.StatusOK, nil, &scriptBody{ctx: r.Context(), left: 100, after: func() { f.relayed(25) }}), nil
	})
	res, err := linkedClient(t, down, f).Download(t.Context(), TestRequest{Bytes: 100, Time: time.Second})
	if err != nil || res.RelayedReceived != 15 {
		t.Fatalf("download relayed = %d, %v, want 25 - 10", res.RelayedReceived, err)
	}
	if res, err := stubClient(t, down).Download(t.Context(), TestRequest{Bytes: 100, Time: time.Second}); err != nil || res.RelayedReceived != 0 || res.StartEpoch != 0 || res.EndEpoch != 0 || res.Target != TargetRegular {
		t.Fatalf("regular download = %+v, %v, want no epochs and no relayed count", res, err)
	}

	for _, tc := range []struct {
		name, reply string
		want        uint64
	}{
		{"the responder's count", `{"bytes":1000,"elapsed_ns":300000000,"first_byte_ns":20000000,"windows":[{"end_ns":250000000,"bytes":400},{"end_ns":300000000,"bytes":600}],"eof":true,"relayed_received":5}`, 5},
		{"no count", `{"bytes":1000,"elapsed_ns":300000000,"first_byte_ns":20000000,"windows":[],"eof":true,"relayed_received":null}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeLinks(7)
			f.relayed(0)
			up := rtFunc(func(*http.Request) (*http.Response, error) {
				// The client's own reading of the link moves a lot; it is not the receiver's.
				f.relayed(99)
				return jsonReply(http.StatusOK, tc.reply), nil
			})
			res, err := linkedClient(t, up, f).Upload(t.Context(), TestRequest{Bytes: 1000, Time: time.Second})
			if err != nil || res.RelayedReceived != tc.want || !res.Confirmed || res.Stop != StopBytes || res.Bytes != 1000 {
				t.Fatalf("upload = %+v, %v, want relayed %d from the reply", res, err, tc.want)
			}
		})
	}
}

func TestClientUploadReply(t *testing.T) {
	reply := `{"bytes":700,"elapsed_ns":300000000,"first_byte_ns":20000000,"windows":[{"end_ns":250000000,"bytes":400},{"end_ns":300000000,"bytes":300}],"eof":true,"relayed_received":null}`
	cl := stubClient(t, rtFunc(func(*http.Request) (*http.Response, error) { return jsonReply(http.StatusOK, reply), nil }))
	res, err := cl.Upload(t.Context(), TestRequest{Bytes: 1000, Time: time.Second})
	want := []Window{{End: 250 * time.Millisecond, Bytes: 400}, {End: 300 * time.Millisecond, Bytes: 300}}
	if err != nil || !res.Confirmed || res.Bytes != 700 || res.Stop != StopTime || res.Elapsed != 300*time.Millisecond || res.FirstByte != 20*time.Millisecond || !slices.Equal(res.Windows, want) {
		t.Fatalf("upload = %+v, %v, want the receiver's 700 bytes and windows %v", res, err, want)
	}
}

// TestClientUploadOutcomes separates a lease the host ended from every other
// failure of an upload that gets no reply.
func TestClientUploadOutcomes(t *testing.T) {
	leaseClose := &engine.CloseError{Code: 0x201, Reason: "lease removed", Remote: true}
	cases := []struct {
		name     string
		fail     error
		moveTo   uint64
		wantStop Stop
		wantErr  error
	}{
		{"host removed the lease", leaseClose, 0, StopLeaseEnded, leaseClose},
		{"dial without a lease", fmt.Errorf("dial: %w", engine.ErrNoLease), 0, StopLeaseEnded, engine.ErrNoLease},
		{"clean close by the host", &engine.CloseError{Code: 0x201, Remote: true}, 0, StopError, nil},
		{"this engine closed it", &engine.CloseError{Code: 0x201, Reason: "lease removed"}, 0, StopError, nil},
		{"transport error", errors.New("boom"), 0, StopError, nil},
		{"lease and epoch change together", leaseClose, 8, StopLeaseEnded, leaseClose},
		{"epoch change after another failure", errors.New("boom"), 8, StopPathChanged, ErrPathChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeLinks(7)
			f.silent = true
			rt := rtFunc(func(r *http.Request) (*http.Response, error) {
				if _, err := io.ReadFull(r.Body, make([]byte, 1000)); err != nil {
					return nil, err
				}
				if tc.moveTo != 0 {
					f.move(tc.moveTo)
				}
				return nil, tc.fail
			})
			res, err := linkedClient(t, rt, f).Upload(t.Context(), TestRequest{Bytes: 5000, Time: time.Second})
			if res.Stop != tc.wantStop || res.Confirmed || res.Bytes != 1000 || err == nil {
				t.Fatalf("upload = %+v, %v, want unconfirmed 1000 written bytes, Stop %q and an error", res, err, tc.wantStop)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("upload error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantStop == StopError && (errors.Is(err, ErrPathChanged) || leaseEnded(err)) {
				t.Fatalf("upload error = %v, want a plain failure", err)
			}
		})
	}
}

// TestClientRefusals maps every refusal a responder gives to its error, on a
// route that is not a test and on one that is.
func TestClientRefusals(t *testing.T) {
	sentinels := []error{ErrUnsupported, ErrForbidden, ErrBudget, ErrBusy, ErrPathChanged}
	cases := []struct {
		name   string
		reply  func() (*http.Response, error)
		want   error
		reason string
	}{
		{"forbidden", func() (*http.Response, error) { return jsonReply(403, `{"error":"forbidden"}`), nil }, ErrForbidden, ""},
		{"unsupported", func() (*http.Response, error) { return jsonReply(501, `{"error":"unsupported"}`), nil }, ErrUnsupported, ""},
		{"budget", func() (*http.Response, error) { return jsonReply(429, `{"error":"budget","retry_after_ms":1500}`), nil }, ErrBudget, "1.5s"},
		{"busy", func() (*http.Response, error) { return jsonReply(429, `{"error":"busy"}`), nil }, ErrBusy, ""},
		{"another 429", func() (*http.Response, error) { return jsonReply(429, `{"error":"slow_down"}`), nil }, nil, "slow_down"},
		{"plain 404", func() (*http.Response, error) {
			return respond(404, nil, io.NopCloser(strings.NewReader("not found"))), nil
		}, nil, "404"},
		{"404 with the error document", func() (*http.Response, error) { return jsonReply(404, `{"error":"not_found"}`), nil }, nil, "not_found"},
		{"bad request", func() (*http.Response, error) { return jsonReply(400, `{"error":"bad_request"}`), nil }, nil, "bad_request"},
		{"too large", func() (*http.Response, error) { return jsonReply(413, `{"error":"too_large"}`), nil }, nil, "too_large"},
		{"no deadline", func() (*http.Response, error) { return jsonReply(500, `{"error":"no_deadline"}`), nil }, nil, "no_deadline"},
		{"protocol refused", func() (*http.Response, error) { return nil, fmt.Errorf("dial: %w", engine.ErrProtocolRefused) }, ErrUnsupported, "does not serve"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := stubClient(t, rtFunc(func(*http.Request) (*http.Response, error) { return tc.reply() }))
			ctx := t.Context()
			check := func(what string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s succeeded, want an error", what)
				}
				for _, s := range sentinels {
					if errors.Is(err, s) != (s == tc.want) {
						t.Fatalf("%s error %q: errors.Is(%q) = %v, want %v", what, err, s, s != tc.want, s == tc.want)
					}
				}
				if !strings.Contains(err.Error(), tc.reason) {
					t.Fatalf("%s error %q does not say %q", what, err, tc.reason)
				}
			}
			_, err := cl.Index(ctx)
			check("Index", err)
			down, err := cl.Download(ctx, TestRequest{Bytes: 10, Time: time.Second})
			check("Download", err)
			if down.Stop != StopError {
				t.Fatalf("download Stop = %q, want %q", down.Stop, StopError)
			}
			up, err := cl.Upload(ctx, TestRequest{Bytes: 10, Time: time.Second})
			check("Upload", err)
			if up.Stop != StopError || up.Confirmed {
				t.Fatalf("upload = %+v, want an unconfirmed %q stop", up, StopError)
			}
		})
	}
}

// TestClientRejectsBadReplies feeds the decoders what a broken or hostile
// responder could send.
func TestClientRejectsBadReplies(t *testing.T) {
	t.Run("index", func(t *testing.T) {
		good := `{"version":1,"services":["index"],"max_bytes":1,"max_time_ns":2,"remaining_bytes":3}`
		if x, err := parseIndex([]byte(good)); err != nil || x.MaxTime != 2 || x.RemainingBytes != 3 {
			t.Fatalf("a valid index = %+v, %v", x, err)
		}
		for name, doc := range map[string]string{
			"negative max_bytes":       `{"version":1,"max_bytes":-1}`,
			"negative max_time_ns":     `{"version":1,"max_time_ns":-1}`,
			"negative remaining_bytes": `{"version":1,"remaining_bytes":-1}`,
			"another version":          `{"version":2}`,
			"no version":               `{}`,
			"null":                     `null`,
			"malformed":                `{"version":1,`,
			"trailing data":            good + ` {}`,
			"max_time_ns as a string":  `{"version":1,"max_time_ns":"5"}`,
			"oversized":                `{"version":1,"services":["` + strings.Repeat("a", maxReply) + `"]}`,
		} {
			if x, err := parseIndex([]byte(doc)); err == nil {
				t.Errorf("%s: index %+v accepted", name, x)
			}
		}
	})
	t.Run("upload", func(t *testing.T) {
		const ok = `"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":[{"end_ns":1,"bytes":10}],"eof":true,"relayed_received":null`
		if u, err := parseUpload([]byte(`{`+ok+`}`), 10); err != nil || u.Bytes != 10 {
			t.Fatalf("a valid report = %+v, %v", u, err)
		}
		for name, doc := range map[string]string{
			"negative bytes":              `{"eof":true,"bytes":-1,"elapsed_ns":1,"first_byte_ns":1,"windows":[]}`,
			"negative elapsed_ns":         `{"eof":true,"bytes":10,"elapsed_ns":-1,"first_byte_ns":1,"windows":[]}`,
			"negative first_byte_ns":      `{"eof":true,"bytes":10,"elapsed_ns":1,"first_byte_ns":-1,"windows":[]}`,
			"negative window end_ns":      `{"eof":true,"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":[{"end_ns":-1,"bytes":10}]}`,
			"negative window bytes":       `{"eof":true,"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":[{"end_ns":1,"bytes":-10}]}`,
			"negative relayed_received":   `{"eof":true,"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":[],"relayed_received":-1}`,
			"more bytes than were sent":   `{"eof":true,"bytes":11,"elapsed_ns":1,"first_byte_ns":1,"windows":[]}`,
			"bytes beyond an int64":       `{"eof":true,"bytes":9223372036854775808,"elapsed_ns":1,"first_byte_ns":1,"windows":[]}`,
			"malformed":                   `{"bytes":`,
			"trailing data":               `{` + ok + `}x`,
			"windows not a list":          `{"eof":true,"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":{}}`,
			"relayed_received as a float": `{"eof":true,"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":[],"relayed_received":1.5}`,
			"null":                        `null`,
			"empty object":                `{}`,
			"no eof":                      `{"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"windows":[{"end_ns":1,"bytes":10}],"relayed_received":null}`,
			"no windows":                  `{"bytes":10,"elapsed_ns":1,"first_byte_ns":1,"eof":true,"relayed_received":null}`,
		} {
			t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
				if u, err := parseUpload([]byte(doc), 10); err == nil {
					t.Fatalf("report %+v accepted", u)
				}
			})
		}
	})
	t.Run("stats", func(t *testing.T) {
		for _, doc := range []string{`{"conn":null,"link":null}`, `{}`, `{"conn":{"id":1,"min_rtt_ns":5},"link":{"epoch":3,"conns":[{"id":2}]}}`} {
			if _, err := parseStats([]byte(doc)); err != nil {
				t.Errorf("a valid %s: %v", doc, err)
			}
		}
		for name, doc := range map[string]string{
			"negative conn rtt":           `{"conn":{"min_rtt_ns":-1},"link":null}`,
			"negative conn handshake":     `{"conn":{"handshake_ns":-1},"link":null}`,
			"negative link conn rtt":      `{"conn":null,"link":{"conns":[{"smoothed_rtt_ns":-1}]}}`,
			"negative time to direct":     `{"conn":null,"link":{"path":{"time_to_direct_ns":-1}}}`,
			"negative link counter":       `{"conn":null,"link":{"relayed_received":-1}}`,
			"negative bytes_sent":         `{"conn":{"bytes_sent":-1},"link":null}`,
			"conn that is not an object":  `{"conn":3,"link":null}`,
			"malformed":                   `{"conn":`,
			"trailing data after the end": `{"conn":null,"link":null}{}`,
			"null":                        `null`,
		} {
			if s, err := parseStats([]byte(doc)); err == nil {
				t.Errorf("%s: stats %+v accepted", name, s)
			}
		}
	})
	t.Run("upload without a report over the wire", func(t *testing.T) {
		for _, doc := range []string{`null`, `{}`} {
			cl := stubClient(t, rtFunc(func(r *http.Request) (*http.Response, error) {
				_, _ = io.Copy(io.Discard, r.Body)
				return jsonReply(http.StatusOK, doc), nil
			}))
			if res, err := cl.Upload(t.Context(), TestRequest{Bytes: 10, Time: 50 * time.Millisecond}); err == nil || res.Confirmed {
				t.Errorf("upload answered %s = %+v, %v, want an error and no confirmation", doc, res, err)
			}
		}
	})
	t.Run("oversized reply over the wire", func(t *testing.T) {
		big := `{"version":1,"services":["` + strings.Repeat("a", maxReply) + `"]}`
		cl := stubClient(t, rtFunc(func(*http.Request) (*http.Response, error) { return jsonReply(http.StatusOK, big), nil }))
		if x, err := cl.Index(t.Context()); err == nil {
			t.Fatalf("an index of %d bytes accepted: %d services", len(big), len(x.Services))
		}
	})
}

func TestPingResult(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		name        string
		rtts        []time.Duration
		conns       []string
		min, median time.Duration
		max         time.Duration
		changed     bool
	}{
		{"odd count", []time.Duration{30 * ms, 10 * ms, 20 * ms}, []string{"1", "1", "1"}, 10 * ms, 20 * ms, 30 * ms, false},
		{"even count", []time.Duration{10 * ms, 40 * ms, 20 * ms, 30 * ms}, []string{"", "", "", ""}, 10 * ms, 25 * ms, 40 * ms, false},
		{"one sample", []time.Duration{7 * ms}, []string{"3"}, 7 * ms, 7 * ms, 7 * ms, false},
		{"connection changed", []time.Duration{5 * ms, 5 * ms, 5 * ms}, []string{"1", "1", "2"}, 5 * ms, 5 * ms, 5 * ms, true},
		{"connection ID appears", []time.Duration{5 * ms, 5 * ms}, []string{"", "2"}, 5 * ms, 5 * ms, 5 * ms, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newClock()
			var i int
			cl := stubClient(t, rtFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/ping" {
					return nil, fmt.Errorf("stub: unexpected %s", r.URL.Path)
				}
				clk.advance(tc.rtts[i])
				hdr := map[string]string{}
				if tc.conns[i] != "" {
					hdr[headerConn] = tc.conns[i]
				}
				i++
				return respond(http.StatusNoContent, hdr, http.NoBody), nil
			}))
			cl.now = clk.now
			res, err := cl.Ping(t.Context(), len(tc.rtts))
			if err != nil || !slices.Equal(res.Samples, tc.rtts) || res.Min != tc.min || res.Median != tc.median || res.Max != tc.max || res.ConnChanged != tc.changed {
				t.Fatalf("ping = %+v, %v, want min %v median %v max %v changed %v", res, err, tc.min, tc.median, tc.max, tc.changed)
			}
		})
	}
	cl := stubClient(t, rtFunc(func(*http.Request) (*http.Response, error) { return jsonReply(403, `{"error":"forbidden"}`), nil }))
	if _, err := cl.Ping(t.Context(), 2); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ping of a refusing responder = %v, want ErrForbidden", err)
	}
}

// TestClientOverRegularServer runs both tests against a regular HTTPS server,
// which has no engine connection behind it.
func TestClientOverRegularServer(t *testing.T) {
	r := testResponder(t, nil, Options{Authorize: func(*http.Request) (string, bool) { return "p", true }, Budget: Budget{Bytes: 64 << 20, Window: time.Minute, MaxBytes: 1 << 20, MaxTime: 5 * time.Second, MaxConcurrent: 2}}, time.Now)
	srv := httptest.NewTLSServer(r.Handler())
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := Over(srv.Client().Transport, base, nil, protocol.NodeKey{})
	if err != nil {
		t.Fatal(err)
	}
	test := TestRequest{Bytes: 128 << 10, Time: 2 * time.Second}
	for _, run := range []struct {
		dir Direction
		do  func(context.Context, TestRequest) (TestResult, error)
	}{{Down, cl.Download}, {Up, cl.Upload}} {
		res, err := run.do(t.Context(), test)
		if err != nil {
			t.Fatalf("%s: %v", run.dir, err)
		}
		if res.Target != TargetRegular || res.Stop != StopBytes || !res.Confirmed || res.Bytes != test.Bytes || res.StartEpoch != 0 || res.EndEpoch != 0 || res.RelayedReceived != 0 || res.Sender != nil {
			t.Fatalf("%s = %+v, want %d bytes on the regular target with no epochs, relayed count or sender", run.dir, res, test.Bytes)
		}
	}
	if st, err := cl.RemoteStats(t.Context()); err != nil || st.Conn != nil || st.Link != nil {
		t.Fatalf("stats on a regular path = %+v, %v, want none", st, err)
	}
}
