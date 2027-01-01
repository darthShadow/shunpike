package peerhttp3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/testutils/simnet"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
)

// TestHTTP3PoolTraces records runs of Transport and Server for
// formal/http3_pool/HTTP3PoolTrace.tla, which judges them: the test drives the
// steps of a scenario and notes what it sees after each one. A step the code
// cannot take does nothing, so a change of behavior reaches the trace.
//
// The pool, the fork's HTTP/3 and QUIC run unchanged over a simulated network.
// Only the engine is replaced, through the quicconn hooks, which cannot be put
// back: the test runs only when the check script asks for its traces, and the
// script runs it alone.
func TestHTTP3PoolTraces(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("scripts/verify-formal.sh --model http3_pool sets SHUNPIKE_FORMAL_TRACES")
	}
	var current atomic.Pointer[poolRig]
	quicconn.Register(poolHooks(&current))
	for _, sc := range poolScenarios {
		t.Run(sc.name, func(t *testing.T) {
			var trace []string
			synctest.Test(t, func(t *testing.T) {
				g := newPoolRig(t)
				current.Store(g)
				defer g.close()
				for _, s := range sc.steps {
					g.drive(s)
					poolSettle()
					arg := s.arg
					switch {
					case s.name == "DialOk" || s.name == "DialFail" || s.name == "ConnDies":
					case arg == "":
						arg = "0"
					default:
						arg = strconv.Quote(arg)
					}
					trace = append(trace, fmt.Sprintf("<<%q, %s>>", s.name, arg), fmt.Sprintf(`<<"See", %s>>`, g.see(sc.reqs)))
				}
			})
			folder := filepath.Join(dir, sc.name)
			if err := os.MkdirAll(folder, 0o755); err != nil {
				t.Fatal(err)
			}
			data := "---- MODULE TraceData ----\nTrace == <<\n" + strings.Join(trace, ",\n") + "\n>>\n====\n"
			if err := os.WriteFile(filepath.Join(folder, "TraceData.tla"), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// poolStep is one driven step of the model: its name and its argument, which is
// a request, the number of a dial, a server connection or nothing.
type poolStep struct{ name, arg string }

type poolScenario struct {
	name  string // the configuration of the trace module that checks the run
	reqs  int    // that configuration's requests; zero for the server
	steps []poolStep
}

// Each step is followed by one observation, so the configuration's Planned is
// twice the number of steps.
var poolScenarios = []poolScenario{
	// A stale answer is asked for again, and a new identity ends the
	// connections of the old one: a dialing one, and one that a retry replaced
	// under a held response, with the one that took its place.
	{name: "TraceIdentity", reqs: 5, steps: []poolStep{
		{"Resolve", "r1"}, {"Identity", ""},
		{"Resolve", "r2"}, {"Release", "r2"}, {"Get", "r2"}, {"DialOk", "1"}, {"Respond", "r2"},
		{"Release", "r1"}, {"Get", "r1"}, {"Respond", "r1"}, {"CloseBody", "r1"},
		{"Resolve", "r5"}, {"Release", "r5"}, {"Get", "r5"}, {"Reject", "r5"},
		{"Get", "r5"}, {"DialOk", "2"}, {"Respond", "r5"}, {"CloseBody", "r5"},
		{"Identity", ""}, {"Resolve", "r3"}, {"Release", "r3"}, {"Get", "r3"},
		{"CloseBody", "r2"},
		{"Identity", ""}, {"Resolve", "r4"}, {"Release", "r4"},
		{"Get", "r4"}, {"Get", "r3"}, {"DialOk", "4"}, {"Respond", "r3"}, {"Respond", "r4"},
		{"CloseBody", "r3"}, {"CloseBody", "r4"},
	}},
	// A rebind retires the transport a request is on and closes an idle one; a
	// new identity ends the retired one.
	{name: "TraceRebind", reqs: 4, steps: []poolStep{
		{"Resolve", "r1"}, {"Release", "r1"}, {"Get", "r1"}, {"DialOk", "1"}, {"Respond", "r1"},
		{"Rebind", ""}, {"Resolve", "r2"}, {"Release", "r2"}, {"Get", "r2"}, {"DialOk", "2"}, {"Respond", "r2"},
		{"Rebind", ""}, {"CloseBody", "r2"},
		{"Resolve", "r3"}, {"Release", "r3"}, {"Get", "r3"}, {"DialOk", "3"}, {"Respond", "r3"},
		{"Identity", ""}, {"Resolve", "r4"}, {"Release", "r4"},
		{"CloseBody", "r1"}, {"CloseBody", "r3"},
		{"Get", "r4"}, {"DialOk", "4"}, {"Respond", "r4"}, {"CloseBody", "r4"},
	}},
	// A rejected request replaces its connection, which stays open for the
	// response it holds and closes a while after it.
	{name: "TraceRetry", reqs: 4, steps: []poolStep{
		{"Resolve", "r1"}, {"Release", "r1"}, {"Get", "r1"}, {"DialOk", "1"},
		{"Resolve", "r2"}, {"Release", "r2"}, {"Get", "r2"}, {"Respond", "r2"},
		{"Reject", "r1"}, {"Get", "r1"}, {"DialOk", "2"}, {"Respond", "r1"},
		{"Tick", ""}, {"CloseBody", "r2"}, {"Tick", ""},
		{"ConnDies", "2"}, {"CloseBody", "r1"},
		{"Resolve", "r3"}, {"Release", "r3"}, {"Get", "r3"}, {"DialOk", "3"}, {"Respond", "r3"}, {"CloseBody", "r3"},
		{"Resolve", "r4"}, {"Release", "r4"}, {"Get", "r4"}, {"Reject", "r4"},
		{"Get", "r4"}, {"DialOk", "4"}, {"Reject", "r4"},
		{"Tick", ""}, {"CloseIdle", ""},
	}},
	// A draining engine refuses new requests and closes the pool once the last
	// admitted one ends.
	{name: "TraceDrain", reqs: 3, steps: []poolStep{
		{"Resolve", "r1"}, {"Release", "r1"}, {"Get", "r1"}, {"DialOk", "1"}, {"Respond", "r1"},
		{"Resolve", "r3"}, {"Release", "r3"}, {"Resolve", "r2"},
		{"Drain", ""}, {"Release", "r2"}, {"CloseBody", "r1"},
		{"Get", "r3"}, {"Respond", "r3"}, {"CloseBody", "r3"},
	}},
	// A failed dial leaves the pool, and is tried again only under a new
	// identity.
	{name: "TraceDialFail", reqs: 3, steps: []poolStep{
		{"Resolve", "r1"}, {"Release", "r1"}, {"Get", "r1"},
		{"Resolve", "r2"}, {"Release", "r2"}, {"Get", "r2"}, {"DialFail", "1"},
		{"Resolve", "r3"}, {"Release", "r3"}, {"Get", "r3"}, {"Identity", ""}, {"DialFail", "2"},
		{"Get", "r3"}, {"DialOk", "3"}, {"Respond", "r3"}, {"CloseBody", "r3"},
	}},
	// Close ends every connection: the pooled one, the replaced one and the
	// dialing one.
	{name: "TraceClose", reqs: 3, steps: []poolStep{
		{"Resolve", "r1"}, {"Release", "r1"}, {"Get", "r1"}, {"DialOk", "1"}, {"Respond", "r1"},
		{"Resolve", "r2"}, {"Release", "r2"}, {"Get", "r2"}, {"Reject", "r2"}, {"Get", "r2"},
		{"Resolve", "r3"}, {"Close", ""}, {"Release", "r3"}, {"CloseBody", "r1"},
	}},
	// Shutdown waits for the connections still entering, and refuses later
	// ones.
	{name: "TraceServer", steps: []poolStep{
		{"Enter", "s1"}, {"Enter", "s2"}, {"Reach", "s1"}, {"Stop", ""},
		{"Enter", "s3"}, {"Leave", "s2"}, {"Leave", "s1"},
	}},
}

const poolSettleTime = 20 * time.Millisecond

// poolSettle lets the code finish what the last step started.
func poolSettle() {
	time.Sleep(poolSettleTime)
	synctest.Wait()
}

// poolRig is one scenario's Transport and Server, the engine they see and the
// two HTTP/3 servers the Transport's identities name.
type poolRig struct {
	tr   *Transport
	srv  *Server
	stop chan struct{} // ends every wait of the rig

	net       *simnet.Simnet
	endpoints []*simnet.SimConn
	listeners []io.Closer
	roots     *x509.CertPool // verifies the two servers' certificate

	mu       sync.Mutex
	identity byte         // what Resolve answers: 1 or 2
	holdNext *poolRequest // the request whose Resolve call waits for Release
	requests map[string]*poolRequest
	dials    []*poolDial
	served   map[string]*quic.Conn // server side of each connection, by client address
	draining chan struct{}
	rebound  context.Context
	rebind   context.CancelFunc

	entries map[string]*quic.Conn // the server's tracked connections
	stopped chan struct{}         // closed once Server.Shutdown returns
}

type poolRequest struct {
	state string        // the model's pc
	gate  chan struct{} // closed by Release and Get
	act   chan string   // the handler's next step
	body  io.Closer
}

type poolDial struct {
	answer chan bool
	done   bool
	conn   *quic.Conn
}

func poolHooks(current *atomic.Pointer[poolRig]) quicconn.Hooks {
	return quicconn.Hooks{
		Raw: func(conn any) *quic.Conn {
			c, _ := conn.(*quic.Conn)
			return c
		},
		Dial: func(ctx context.Context, _ any, peer protocol.NodeKey, _ string, _ uint64, _ string, _ any, adjust func(*quic.Config)) (any, error) {
			c, err := current.Load().dial(ctx, peer[0], adjust)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Draining: func(any) <-chan struct{} { return current.Load().draining },
		Rebound: func(any) context.Context {
			g := current.Load()
			g.mu.Lock()
			defer g.mu.Unlock()
			return g.rebound
		},
		TranslateError: func(err error) error { return err },
	}
}

func poolServerAddr(identity byte) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(10, 0, 0, identity), Port: 4433}
}

func newPoolRig(t *testing.T) *poolRig {
	g := &poolRig{
		stop:     make(chan struct{}),
		net:      &simnet.Simnet{Router: &simnet.PerfectRouter{}},
		identity: 1,
		requests: map[string]*poolRequest{},
		served:   map[string]*quic.Conn{},
		draining: make(chan struct{}),
		entries:  map[string]*quic.Conn{},
	}
	g.rebound, g.rebind = context.WithCancel(context.Background())
	g.tr = &Transport{Engine: &engine.Engine{}, Policy: engine.DefaultDialPolicy(), Resolve: g.resolve}
	g.srv = &Server{h3: &http3.Server{}, conns: map[*quic.Conn]*connEntry{}, unregister: func() {}}
	serverTLS, _ := testTLS(t)
	cert, err := x509.ParseCertificate(serverTLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	g.roots = x509.NewCertPool()
	g.roots.AddCert(cert)
	for identity := byte(1); identity <= 2; identity++ {
		ln, err := quic.ListenEarly(g.endpoint(poolServerAddr(identity)), http3.ConfigureTLSConfig(serverTLS), &quic.Config{MaxIdleTimeout: 10 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		h3 := &http3.Server{
			Handler: http.HandlerFunc(g.handle),
			ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.served[c.RemoteAddr().String()] = c
				return ctx
			},
		}
		go func() { _ = h3.ServeListener(ln) }()
		g.listeners = append(g.listeners, h3, ln)
	}
	return g
}

func (g *poolRig) endpoint(addr *net.UDPAddr) *simnet.SimConn {
	c := g.net.NewEndpoint(addr, simnet.NodeBiDiLinkSettings{Latency: time.Millisecond})
	g.mu.Lock()
	defer g.mu.Unlock()
	g.endpoints = append(g.endpoints, c)
	return c
}

// close ends the scenario, whatever its steps left waiting.
func (g *poolRig) close() {
	close(g.stop)
	_ = g.tr.Close()
	g.mu.Lock()
	var bodies []io.Closer
	for _, q := range g.requests {
		if q.body != nil {
			bodies = append(bodies, q.body)
		}
	}
	g.mu.Unlock()
	for _, b := range bodies {
		_ = b.Close()
	}
	for s := range g.entries {
		g.leave(s)
	}
	if g.stopped != nil {
		<-g.stopped
	}
	// Past the grace period of a replaced connection and the draining period of
	// a closed one.
	time.Sleep(time.Minute)
	for _, c := range g.listeners {
		_ = c.Close()
	}
	time.Sleep(time.Minute)
	for _, c := range g.endpoints {
		_ = c.Close()
	}
	_ = g.net.Close()
	g.rebind()
	synctest.Wait()
}

// resolve is Transport.Resolve. The call a request starts with answers what
// held when it was made, once Release lets it.
func (g *poolRig) resolve(string) (protocol.NodeKey, string, bool) {
	g.mu.Lock()
	identity, q := g.identity, g.holdNext
	g.holdNext = nil
	g.mu.Unlock()
	if q != nil {
		g.hold(q, "resolved")
	}
	pin := make([]byte, 32)
	pin[0] = identity
	return protocol.NodeKey{identity}, base64.StdEncoding.EncodeToString(pin), true
}

// hold keeps the calling request in state until the driver releases it.
func (g *poolRig) hold(q *poolRequest, state string) {
	gate := make(chan struct{})
	g.mu.Lock()
	q.state, q.gate = state, gate
	g.mu.Unlock()
	select {
	case <-gate:
	case <-g.stop:
	}
}

func (g *poolRig) release(name, state string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if q := g.requests[name]; q != nil && q.gate != nil {
		close(q.gate)
		q.gate, q.state = nil, state
	}
}

// dial is the engine's dial of the server that identity names.
func (g *poolRig) dial(ctx context.Context, identity byte, adjust func(*quic.Config)) (*quic.Conn, error) {
	d := &poolDial{answer: make(chan bool, 1)}
	g.mu.Lock()
	g.dials = append(g.dials, d)
	local := &net.UDPAddr{IP: net.IPv4(10, 0, 1, byte(len(g.dials))), Port: 9000}
	g.mu.Unlock()
	var c *quic.Conn
	var err error
	select {
	case ok := <-d.answer:
		if !ok {
			err = errors.New("dial failed")
			break
		}
		qc := &quic.Config{}
		adjust(qc)
		qc.MaxIdleTimeout, qc.KeepAlivePeriod = 10*time.Minute, 10*time.Second
		c, err = quic.Dial(ctx, g.endpoint(local), poolServerAddr(identity), &tls.Config{RootCAs: g.roots, ServerName: "peer.invalid", NextProtos: []string{http3.NextProtoH3}}, qc)
	case <-ctx.Done():
		err = ctx.Err()
	case <-g.stop:
		err = errors.New("scenario over")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	d.done, d.conn = true, c
	return c, err
}

// handle serves one request as the driver says: it answers and holds the
// response open, or rejects it.
func (g *poolRig) handle(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	q := g.requests[r.Header.Get("X-Req")]
	q.state = "sent"
	g.mu.Unlock()
	select {
	case act := <-q.act:
		if act == "Reject" {
			w.(http3.HTTPStreamer).HTTPStream().CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-g.stop:
		}
	case <-r.Context().Done():
	case <-g.stop:
	}
}

// start calls RoundTrip for a new request, which stops in its Resolve call.
func (g *poolRig) start(name string) {
	q := &poolRequest{state: "new", act: make(chan string, 1)}
	g.mu.Lock()
	g.requests[name] = q
	g.holdNext = q
	g.mu.Unlock()
	// GetConn runs before the fork takes a connection from its pool, for a
	// retry too.
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GetConn: func(string) { g.hold(q, "gate") },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/", nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("X-Req", name)
	go func() {
		res, err := g.tr.RoundTrip(req)
		g.mu.Lock()
		defer g.mu.Unlock()
		if err != nil {
			q.state = "done"
			return
		}
		q.state, q.body = "held", res.Body
	}()
}

func (g *poolRig) drive(s poolStep) {
	n, _ := strconv.Atoi(s.arg)
	var dial *poolDial
	g.mu.Lock()
	if n >= 1 && n <= len(g.dials) {
		dial = g.dials[n-1]
	}
	q := g.requests[s.arg]
	g.mu.Unlock()
	switch s.name {
	case "Resolve":
		g.start(s.arg)
	case "Release":
		g.release(s.arg, "gate")
	case "Get":
		g.release(s.arg, "dialwait")
	case "DialOk", "DialFail":
		if dial != nil {
			select {
			case dial.answer <- s.name == "DialOk":
			default:
			}
		}
	case "ConnDies":
		g.mu.Lock()
		var peer *quic.Conn
		if dial != nil && dial.conn != nil {
			peer = g.served[dial.conn.LocalAddr().String()]
		}
		g.mu.Unlock()
		if peer != nil {
			_ = peer.CloseWithError(0, "")
		}
	case "Respond", "Reject":
		if q != nil {
			select {
			case q.act <- s.name:
			default:
			}
		}
	case "CloseBody":
		g.mu.Lock()
		var body io.Closer
		if q != nil && q.body != nil {
			body, q.body, q.state = q.body, nil, "done"
		}
		g.mu.Unlock()
		if body != nil {
			_ = body.Close()
		}
	case "Identity":
		g.mu.Lock()
		g.identity = 3 - g.identity
		g.mu.Unlock()
	case "Rebind":
		g.mu.Lock()
		g.rebind()
		g.rebound, g.rebind = context.WithCancel(context.Background())
		g.mu.Unlock()
	case "Drain":
		close(g.draining)
	case "Close":
		_ = g.tr.Close()
	case "CloseIdle":
		g.tr.CloseIdleConnections()
	case "Tick":
		// Past the grace period of a replaced connection.
		time.Sleep(6 * time.Second)
	case "Enter":
		g.enter(s.arg)
	case "Reach":
		if raw := g.entries[s.arg]; raw != nil {
			g.srv.connContext(context.Background(), raw)
		}
	case "Leave":
		g.leave(s.arg)
	case "Stop":
		g.stopped = make(chan struct{})
		go func() {
			defer close(g.stopped)
			_ = g.srv.Shutdown(context.Background())
		}()
	default:
		panic("unknown step " + s.name)
	}
}

// enter is Server.serve up to its HTTP/3 service, which needs no connection of
// an engine. A closing server refuses in serve itself.
func (g *poolRig) enter(name string) {
	s := g.srv
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		s.serve(&engine.Conn{})
		return
	}
	defer s.mu.Unlock()
	raw := new(quic.Conn)
	var once sync.Once
	s.conns[raw] = &connEntry{enterDone: func() { once.Do(s.entering.Done) }}
	s.entering.Add(1)
	g.entries[name] = raw
}

// leave is the end of Server.serve.
func (g *poolRig) leave(name string) {
	s, raw := g.srv, g.entries[name]
	if raw == nil {
		return
	}
	delete(g.entries, name)
	s.mu.Lock()
	entry := s.conns[raw]
	s.mu.Unlock()
	entry.enterDone()
	s.mu.Lock()
	delete(s.conns, raw)
	s.mu.Unlock()
}

// see returns what the trace module's Seen holds for the same state.
func (g *poolRig) see(requests int) string {
	if requests == 0 {
		g.srv.mu.Lock()
		defer g.srv.mu.Unlock()
		passed := false
		select {
		case <-g.stopped:
			passed = true
		default:
		}
		return fmt.Sprintf("[closing |-> %s, tracked |-> %d, passed |-> %s]", tlaBool(g.srv.closing), len(g.srv.conns), tlaBool(passed))
	}
	t := g.tr
	t.mu.Lock()
	host := 0
	for _, h := range t.hosts {
		host = int(h.key[0])
	}
	retired, inflight, closed := len(t.retired), t.inflight, t.closed
	t.mu.Unlock()

	g.mu.Lock()
	defer g.mu.Unlock()
	states := make([]string, requests)
	for i := range states {
		name, state := "r"+strconv.Itoa(i+1), "new"
		if q := g.requests[name]; q != nil {
			state = q.state
		}
		states[i] = fmt.Sprintf("%s |-> %q", name, state)
	}
	conns := make([]string, len(g.dials))
	for i, d := range g.dials {
		state := "open"
		switch {
		case !d.done:
			state = "dialing"
		case d.conn == nil:
			state = "failed"
		case d.conn.Context().Err() != nil:
			state = "closed"
		}
		conns[i] = strconv.Quote(state)
	}
	return fmt.Sprintf("[reqs |-> [%s], conns |-> <<%s>>, host |-> %d, retired |-> %d, inflight |-> %d, closed |-> %s]",
		strings.Join(states, ", "), strings.Join(conns, ", "), host, retired, inflight, tlaBool(closed))
}

func tlaBool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }
