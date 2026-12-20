package peersvc_test

// This file holds the outside checks of the peer services: what an integrator
// sees through the exported API alone. It imports shunpike packages and the
// standard library only, and every engine here runs on sockets that hide all
// but the net.PacketConn methods, so a network a test simulates can stand in
// for the operating system's.
//
// The four checks are:
//
//  1. TestOutsideNoForkTypes: no error an integrator can reach holds a type
//     from the QUIC or WireGuard forks. The package's imports are checked by
//     the Unit's go list command, and its exported API by scripts/checkapi.go.
//  2. TestOutsideRawProtocolEndToEnd: a protocol that is not HTTP, from a
//     stream and a datagram to a download and an ordered drain.
//  3. TestOutsideRevocationMidTransfer: ending one peer's lease ends its upload
//     and leaves another peer's calls alone.
//  4. TestOutsideOffMeansOff: a host that mounts no responder, and an idle host
//     that does, put nothing of the services on the wire.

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
	"github.com/darthShadow/shunpike/engine/peersvc"
)

// --- The simulated network ------------------------------------------------

// discoMagic starts every path-discovery message. Those share the sockets with
// the connections' packets and are not the connections' traffic.
const discoMagic = "TS\xf0\x9f\x92\xac"

type wireClass int

// The classes of one datagram on an engine's socket. The first byte of a QUIC
// packet tells the long header types (RFC 9000 section 17.2) from the short
// header that carries every application byte.
const (
	wireDisco wireClass = iota
	wireInitial
	wireHandshake
	wireOtherLong // 0-RTT and Retry
	wireShort
	wireOther
	wireClasses
)

func classify(b []byte) wireClass {
	switch {
	case bytes.HasPrefix(b, []byte(discoMagic)):
		return wireDisco
	case len(b) == 0:
		return wireOther
	case b[0]&0xc0 == 0xc0:
		switch (b[0] >> 4) & 3 {
		case 0:
			return wireInitial
		case 2:
			return wireHandshake
		}
		return wireOtherLong
	case b[0]&0xc0 == 0x40:
		return wireShort
	}
	return wireOther
}

// wire counts datagrams by class.
type wire [wireClasses]int64

func (w wire) minus(o wire) (d wire) {
	for i := range w {
		d[i] = w[i] - o[i]
	}
	return d
}

// quic is the datagrams of connections of any kind.
func (w wire) quic() int64 {
	return w[wireInitial] + w[wireHandshake] + w[wireOtherLong] + w[wireShort]
}

// pastInitial is the datagrams of a handshake that went beyond its first flight
// or of an established connection.
func (w wire) pastInitial() int64 { return w[wireHandshake] + w[wireOtherLong] + w[wireShort] }

func (w wire) String() string {
	return fmt.Sprintf("initial %d, handshake %d, 0-RTT or retry %d, short %d, discovery %d, other %d",
		w[wireInitial], w[wireHandshake], w[wireOtherLong], w[wireShort], w[wireDisco], w[wireOther])
}

// simNet opens an engine's sockets. Each is a plain net.PacketConn on the
// loopback interface that counts the datagrams it carries.
type simNet struct {
	sent, recv [wireClasses]atomic.Int64
}

func (n *simNet) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &simConn{PacketConn: pc, counts: n}, nil
}

// snapshot returns the datagrams sent and received so far.
func (n *simNet) snapshot() (sent, recv wire) {
	for i := range wireClasses {
		sent[i], recv[i] = n.sent[i].Load(), n.recv[i].Load()
	}
	return sent, recv
}

// simConn is a net.PacketConn and nothing more: the embedded interface hides the
// socket's other methods.
type simConn struct {
	net.PacketConn
	counts *simNet
}

func (c *simConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if n > 0 {
		c.counts.recv[classify(b[:n])].Add(1)
	}
	return n, addr, err
}

func (c *simConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	if err == nil {
		c.counts.sent[classify(b)].Add(1)
	}
	return n, err
}

// --- Engines ---------------------------------------------------------------

type node struct {
	e   *engine.Engine
	sim *simNet
}

func (n *node) key() protocol.NodeKey { return n.e.PublicKey() }

// newNode starts an engine on the simulated network. It serves with tc and
// negotiates datagrams when tc is not nil, and only dials otherwise.
func newNode(t *testing.T, tc *tls.Config) *node {
	t.Helper()
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	n := &node{sim: &simNet{}}
	cfg := engine.Config{PrivateKey: engine.NodePrivateFromBytes(seed), StaticNetwork: true, TestOnlyPacketListener: n.sim}
	if tc != nil {
		accept := engine.DefaultAcceptPolicy()
		accept.Datagrams = true
		cfg.Serve = &engine.ServeConfig{TLS: tc, Policy: accept}
	}
	e, err := engine.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	n.e = e
	return n
}

func peerOf(n *node) engine.Peer {
	return engine.Peer{
		NodeKey:   n.key(),
		DiscoKey:  n.e.DiscoKey(),
		Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.e.LocalPort())},
		Expires:   time.Now().Add(2 * time.Minute),
	}
}

// mesh makes every node a leased peer of every other and returns once each
// pair has a direct path.
func mesh(t *testing.T, nodes ...*node) {
	t.Helper()
	for _, n := range nodes {
		var peers []engine.Peer
		for _, o := range nodes {
			if o != n {
				peers = append(peers, peerOf(o))
			}
		}
		if err := n.e.SetPeers(peers); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range nodes {
		for _, o := range nodes {
			if o != n {
				waitUntil(t, 15*time.Second, "a direct path between two engines", func() bool { return n.e.Path(o.key()).Class == engine.PathDirect })
			}
		}
	}
}

// waitUntil polls cond every 5 ms and fails the test after limit.
func waitUntil(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline.C:
			t.Fatalf("%s: not within %v", what, limit)
		case <-t.Context().Done():
			t.Fatalf("%s: the test ended first", what)
		case <-tick.C:
		}
	}
}

// serverTLS returns a self-signed certificate and the pin that names its key.
func serverTLS(t *testing.T) (*tls.Config, string) {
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

// budget is a budget no check here comes near.
func budget() peersvc.Budget {
	return peersvc.Budget{Bytes: 4 << 30, Window: time.Minute, MaxBytes: 1 << 30, MaxTime: 10 * time.Second, MaxConcurrent: 4}
}

// mountServices serves a responder on its own protocol and closes it with the test.
func mountServices(t *testing.T, e *engine.Engine, o peersvc.Options) *peersvc.Responder {
	t.Helper()
	r, err := peersvc.NewResponder(e, o)
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Serve()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return r
}

// dialServices returns a client of host's services protocol, closed with the test.
func dialServices(t *testing.T, from, host *node, pin string) *peersvc.Client {
	t.Helper()
	cl, err := peersvc.Dial(from.e, host.key(), pin, engine.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return cl
}

// rawProto is a protocol that is not HTTP.
var rawProto = engine.Protocol{Name: "raw-echo/1", CloseCode: 0x2a}

// rawEcho answers the first stream of a connection with its bytes in upper case
// and every datagram with itself, and returns when the engine starts to drain.
func rawEcho(c *engine.Conn) {
	ctx, cancel := context.WithCancel(c.Context())
	defer cancel()
	go func() {
		for {
			b, err := c.ReceiveDatagram(ctx)
			if err != nil || c.SendDatagram(b) != nil {
				return
			}
		}
	}()
	go func() {
		for {
			s, err := c.AcceptStream(ctx)
			if err != nil {
				return
			}
			data, err := io.ReadAll(s)
			if err != nil {
				return
			}
			_, _ = s.Write(bytes.ToUpper(data))
			_ = s.Close()
		}
	}()
	select {
	case <-c.Draining():
	case <-ctx.Done():
	}
}

// forkTypes lists the types in err's chain, joins included, that come from the
// QUIC or WireGuard forks.
func forkTypes(err error) []string {
	var found []string
	var walk func(error)
	walk = func(err error) {
		if err == nil {
			return
		}
		t := reflect.TypeOf(err)
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		for _, module := range []string{"github.com/quic-go/quic-go", "tailscale.com"} {
			if p := t.PkgPath(); p == module || strings.HasPrefix(p, module+"/") {
				found = append(found, t.String())
			}
		}
		switch u := err.(type) {
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		case interface{ Unwrap() []error }:
			for _, e := range u.Unwrap() {
				walk(e)
			}
		}
	}
	walk(err)
	return found
}

// --- 1. No fork in an integrator's errors ----------------------------------

func TestOutsideNoForkTypes(t *testing.T) {
	tc, pin := serverTLS(t)
	host, client := newNode(t, tc), newNode(t, nil)
	mesh(t, host, client)
	if _, err := host.e.Handle(rawProto, rawEcho); err != nil {
		t.Fatal(err)
	}
	// An Authorize that refuses everyone makes a refusal the services' client sees.
	mountServices(t, host.e, peersvc.Options{Budget: budget(), Authorize: func(*http.Request) (string, bool) { return "", false }})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	// check holds an error the integrator gets: it is an error, it is the one
	// asked for when want is not nil, and no part of it is a fork's type.
	check := func(name string, err, want error) {
		t.Helper()
		switch {
		case err == nil:
			t.Errorf("%s returned no error", name)
			return
		case want != nil && !errors.Is(err, want):
			t.Errorf("%s = %v, want %v", name, err, want)
		}
		if bad := forkTypes(err); len(bad) > 0 {
			t.Errorf("%s: error %q holds fork types %v", name, err, bad)
		}
	}
	dial := func(p engine.Protocol, pin string, policy engine.Policy) (*engine.Conn, error) {
		return client.e.Dial(ctx, host.key(), engine.DialConfig{Protocol: p, Pin: pin, Policy: policy})
	}

	// Dial and Handle.
	_, err := client.e.Dial(ctx, protocol.NodeKey{9}, engine.DialConfig{Protocol: rawProto, Pin: pin, Policy: engine.DefaultDialPolicy()})
	check("Dial of a peer with no lease", err, engine.ErrNoLease)
	_, err = dial(engine.Protocol{Name: "absent/1", CloseCode: 1}, pin, engine.DefaultDialPolicy())
	check("Dial of a protocol the host does not serve", err, engine.ErrProtocolRefused)
	wrong := sha256.Sum256([]byte("a key the host does not have"))
	_, err = dial(rawProto, base64.StdEncoding.EncodeToString(wrong[:]), engine.DefaultDialPolicy())
	check("Dial with the wrong pin", err, nil)
	_, err = client.e.Handle(rawProto, rawEcho)
	check("Handle on an engine that does not serve", err, engine.ErrNotServing)

	// A connection that negotiated no datagrams, and one this engine closed.
	c, err := dial(rawProto, pin, engine.DefaultDialPolicy())
	if err != nil {
		t.Fatal(err)
	}
	check("SendDatagram without datagrams", c.SendDatagram([]byte("x")), engine.ErrNoDatagrams)
	if err := c.Close(0x77, "done"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, err = c.OpenStream(ctx)
	check("OpenStream after Close", err, net.ErrClosed)
	if ce, ok := errors.AsType[*engine.CloseError](err); !ok || ce.Remote || ce.Code != 0x77 {
		t.Errorf("OpenStream after Close = %v, want a *engine.CloseError for this engine's close with code 0x77", err)
	}
	check("Close with a code QUIC cannot carry", c.Close(1<<62, "too big"), nil)

	// The services' client: a request it refuses before sending, and one the
	// responder refuses.
	cl := dialServices(t, client, host, pin)
	_, err = cl.Download(ctx, peersvc.TestRequest{})
	check("Download of no bytes", err, nil)
	_, err = cl.Download(ctx, peersvc.TestRequest{Bytes: 1 << 10, Time: time.Second})
	check("Download refused by Authorize", err, peersvc.ErrForbidden)
	_, err = cl.Upload(ctx, peersvc.TestRequest{Bytes: 1 << 10, Time: time.Second})
	check("Upload refused by Authorize", err, peersvc.ErrForbidden)
}

// --- 2. A protocol that is not HTTP, end to end ----------------------------

func TestOutsideRawProtocolEndToEnd(t *testing.T) {
	tc, pin := serverTLS(t)
	host, client := newNode(t, tc), newNode(t, nil)
	mesh(t, host, client)
	if _, err := host.e.Handle(rawProto, rawEcho); err != nil {
		t.Fatal(err)
	}
	mountServices(t, host.e, peersvc.Options{Budget: budget()})
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	policy := engine.DefaultDialPolicy()
	policy.Datagrams = true
	c, err := client.e.Dial(ctx, host.key(), engine.DialConfig{Protocol: rawProto, Pin: pin, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Stats().Datagrams {
		t.Fatal("datagrams were not negotiated on the raw connection that both ends asked for them on")
	}

	// A stream.
	const message = "bytes over a stream of a protocol that is not HTTP"
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte(message)); err != nil {
		t.Fatalf("stream write: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("stream close: %v", err)
	}
	if got, err := io.ReadAll(s); err != nil || string(got) != strings.ToUpper(message) {
		t.Fatalf("the stream's echo = %q, %v, want %q", got, err, strings.ToUpper(message))
	}

	// A datagram. Datagrams are unreliable, so a lost one is sent again.
	payload := []byte("a datagram of the raw protocol")
	var echoed []byte
	for attempt := 0; attempt < 5 && echoed == nil; attempt++ {
		if err := c.SendDatagram(payload); err != nil {
			t.Fatalf("datagram send: %v", err)
		}
		wait, stop := context.WithTimeout(ctx, time.Second)
		if b, err := c.ReceiveDatagram(wait); err == nil {
			echoed = b
		}
		stop()
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("the datagram's echo = %q, want %q", echoed, payload)
	}

	// The link names the path and this connection.
	l := client.e.Link(host.key())
	if l.Path.Class != engine.PathDirect || l.Epoch == 0 {
		t.Errorf("link = path %q epoch %d, want a direct path in an epoch the engine issued", l.Path.Class, l.Epoch)
	}
	var raw *engine.ConnStats
	for i := range l.Conns {
		if l.Conns[i].Protocol == rawProto.Name {
			raw = &l.Conns[i]
		}
	}
	if raw == nil || !raw.Dialed || !raw.Datagrams || raw.BytesSent == 0 || raw.BytesReceived == 0 {
		t.Errorf("link connection on %q = %+v, want a dialed connection with datagrams that carried bytes both ways", rawProto.Name, raw)
	}

	// One test of the services on the same pair of engines.
	const want = 256 << 10
	res, err := dialServices(t, client, host, pin).Download(ctx, peersvc.TestRequest{Bytes: want, Time: 5 * time.Second})
	if err != nil || res.Stop != peersvc.StopBytes || !res.Confirmed || res.Bytes != want || res.Target != peersvc.TargetOwn || res.StartEpoch == 0 || res.StartEpoch != res.EndEpoch {
		t.Errorf("download = %+v, %v, want %d confirmed bytes on %q in one epoch, ending at the byte bound", res, err, want, peersvc.TargetOwn)
	}

	// Shutdown drains: the host finishes its handlers, its connections close with
	// their protocols' codes, and the dialer sees the close.
	drain, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	if err := host.e.Shutdown(drain); err != nil {
		t.Errorf("Shutdown with a raw connection and the services open = %v, want nil", err)
	}
	select {
	case <-c.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the raw connection was still open 5 s after the host's Shutdown returned")
	}
	if ce, ok := errors.AsType[*engine.CloseError](context.Cause(c.Context())); !ok || !ce.Remote || ce.Code != rawProto.CloseCode {
		t.Errorf("the raw connection ended with %v, want the host's close with code %#x", context.Cause(c.Context()), rawProto.CloseCode)
	}
	if _, err := host.e.Handle(engine.Protocol{Name: "late/1"}, rawEcho); !errors.Is(err, engine.ErrShutdown) {
		t.Errorf("Handle after Shutdown = %v, want ErrShutdown", err)
	}
	if _, err := host.e.Dial(ctx, client.key(), engine.DialConfig{Protocol: rawProto, Pin: pin, Policy: engine.DefaultDialPolicy()}); !errors.Is(err, engine.ErrShutdown) {
		t.Errorf("Dial after Shutdown = %v, want ErrShutdown", err)
	}
}

// --- 3. Revocation mid-transfer ---------------------------------------------

// received is what host's connection on protocol name with peer has received.
func received(host, peer *node, name string) uint64 {
	for _, c := range host.e.Link(peer.key()).Conns {
		if c.Protocol == name {
			return c.BytesReceived
		}
	}
	return 0
}

func TestOutsideRevocationMidTransfer(t *testing.T) {
	tc, pin := serverTLS(t)
	host, uploader, controller := newNode(t, tc), newNode(t, nil), newNode(t, nil)
	mesh(t, host, uploader, controller)
	mountServices(t, host.e, peersvc.Options{Budget: budget()})
	up, ctl := dialServices(t, uploader, host, pin), dialServices(t, controller, host, pin)
	ctx := t.Context()

	if _, err := ctl.RemoteStats(ctx); err != nil {
		t.Fatalf("the controller's stats before the upload: %v", err)
	}
	type outcome struct {
		res peersvc.TestResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		// The byte bound is far above what the connection carries in the time bound,
		// so only the end of the lease can end the upload early.
		res, err := up.Upload(ctx, peersvc.TestRequest{Bytes: 1 << 30, Time: 8 * time.Second})
		done <- outcome{res, err}
	}()
	const midway = 2 << 20
	waitUntil(t, 10*time.Second, "the host receiving the upload", func() bool { return received(host, uploader, peersvc.Protocol().Name) >= midway })
	if _, err := ctl.RemoteStats(ctx); err != nil {
		t.Fatalf("the controller's stats during the upload: %v", err)
	}

	// The host keeps the controller and drops the uploader.
	revoked := time.Now()
	if err := host.e.SetPeers([]engine.Peer{peerOf(controller)}); err != nil {
		t.Fatal(err)
	}
	var o outcome
	select {
	case o = <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("upload still running %v after the host removed the lease", time.Since(revoked).Round(time.Millisecond))
	}
	if o.err == nil || o.res.Stop != peersvc.StopLeaseEnded || o.res.Confirmed || o.res.Bytes < midway {
		t.Errorf("upload after the lease ended = stop %q confirmed %v bytes %d err %v, want an error, unconfirmed, stop %q and at least the %d bytes the host had received",
			o.res.Stop, o.res.Confirmed, o.res.Bytes, o.err, peersvc.StopLeaseEnded, midway)
	}
	if host.e.IsPeer(uploader.key()) || !host.e.IsPeer(controller.key()) {
		t.Errorf("host leases after the removal: uploader %v, controller %v, want false and true", host.e.IsPeer(uploader.key()), host.e.IsPeer(controller.key()))
	}
	stats, err := ctl.RemoteStats(ctx)
	if err != nil || stats.Conn == nil || stats.Link == nil {
		t.Errorf("the controller's stats after the revocation = %+v, %v, want its connection and link", stats, err)
	}
}

// --- 4. Off means off ---------------------------------------------------------

// site is a serving host with a small HTTP/3 app and one client of it.
type site struct {
	host, client *node
	pin          string
	app          *http.Client
}

// newSite starts a host whose app answers /hello. With services, the host also
// mounts a responder on its own protocol and under /svc of the app.
func newSite(t *testing.T, services bool) *site {
	t.Helper()
	tc, pin := serverTLS(t)
	s := &site{host: newNode(t, tc), client: newNode(t, nil), pin: pin}
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") })
	if services {
		r := mountServices(t, s.host.e, peersvc.Options{Budget: budget()})
		mux.Handle("/svc/", http.StripPrefix("/svc", r.Handler()))
	}
	app, err := peerhttp3.NewServer(s.host.e, peerhttp3.H3(), mux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	mesh(t, s.host, s.client)
	tr := &peerhttp3.Transport{Engine: s.client.e, Policy: engine.DefaultDialPolicy(), Protocol: peerhttp3.H3(), Resolve: func(host string) (protocol.NodeKey, string, bool) {
		return s.host.key(), s.pin, host == "peer.invalid"
	}}
	t.Cleanup(func() { _ = tr.Close() })
	s.app = &http.Client{Transport: tr}
	return s
}

// get returns the status, headers and body of one GET of the app.
func (s *site) get(t *testing.T, path string) (int, http.Header, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := s.app.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// protocols lists the protocols of n's connections with peer.
func protocols(n *node, peer *node) []string {
	var names []string
	for _, c := range n.e.Link(peer.key()).Conns {
		names = append(names, c.Protocol)
	}
	return names
}

func TestOutsideOffMeansOff(t *testing.T) {
	off := newSite(t, false)
	on := newSite(t, true)
	sites := map[string]*site{"without services": off, "with services": on}

	// Idle: with every pair paired and nobody dialing, no host or client sends or
	// receives a datagram of a connection, and the engine's own counters of
	// connection traffic stay put, mounted responder or not.
	type idle struct {
		sent, recv wire
		counters   engine.Counters
	}
	snap := func(n *node) idle {
		sent, recv := n.sim.snapshot()
		return idle{sent, recv, n.e.Counters()}
	}
	before := map[*node]idle{}
	for _, s := range sites {
		before[s.host], before[s.client] = snap(s.host), snap(s.client)
	}
	select {
	case <-time.After(300 * time.Millisecond):
	case <-t.Context().Done():
		t.Fatal("the test ended during the idle window")
	}
	for name, s := range sites {
		for role, n := range map[string]*node{"host": s.host, "client": s.client} {
			was, now := before[n], snap(n)
			if d := now.sent.minus(was.sent); d.quic() != 0 {
				t.Errorf("idle %s of the site %s sent connection datagrams: %v", role, name, d)
			}
			if d := now.recv.minus(was.recv); d.quic() != 0 {
				t.Errorf("idle %s of the site %s received connection datagrams: %v", role, name, d)
			}
			if now.counters.SendDatagrams != was.counters.SendDatagrams || now.counters.BindSends != was.counters.BindSends || now.counters.ReceiveBatches != was.counters.ReceiveBatches {
				t.Errorf("idle %s of the site %s moved its counters from %+v to %+v, want no connection traffic", role, name, was.counters, now.counters)
			}
		}
	}

	// Dialing the services' protocol on the host without them is refused by name
	// in the handshake's first flight: Initial packets only, no connection.
	hostSent0, hostRecv0 := off.host.sim.snapshot()
	clientSent0, clientRecv0 := off.client.sim.snapshot()
	cl := dialServices(t, off.client, off.host, off.pin)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err := cl.Index(ctx)
	if !errors.Is(err, peersvc.ErrUnsupported) || !errors.Is(err, engine.ErrProtocolRefused) {
		t.Fatalf("dialing the services' protocol on a host without them = %v, want ErrUnsupported wrapping ErrProtocolRefused", err)
	}
	if bad := forkTypes(err); len(bad) > 0 {
		t.Errorf("the refusal holds fork types %v", bad)
	}
	hostSent1, hostRecv1 := off.host.sim.snapshot()
	clientSent1, clientRecv1 := off.client.sim.snapshot()
	for _, d := range []struct {
		name string
		got  wire
	}{
		{"the host sent", hostSent1.minus(hostSent0)}, {"the host received", hostRecv1.minus(hostRecv0)},
		{"the client sent", clientSent1.minus(clientSent0)}, {"the client received", clientRecv1.minus(clientRecv0)},
	} {
		if d.got.pastInitial() != 0 {
			t.Errorf("refused dial: %s %v, want Initial packets only and no application byte", d.name, d.got)
		}
	}
	if answered := hostSent1.minus(hostSent0); answered[wireInitial] == 0 {
		t.Errorf("refused dial: the host sent %v, want its refusal in an Initial packet", answered)
	}
	// The ClientHello spans at most two Initial datagrams; a dial that repeated
	// its first flight would send more.
	if sent := clientSent1.minus(clientSent0); sent[wireInitial] == 0 || sent[wireInitial] > 4 {
		t.Errorf("refused dial: the client sent %d Initial datagrams, want one flight of at most 4", sent[wireInitial])
	}
	if names := protocols(off.host, off.client); len(names) != 0 {
		t.Errorf("host connections with the client after the refused dial = %v, want none", names)
	}

	// An ordinary HTTP/3 request needs no feature exchange: the same requests
	// get the same replies, over one connection that speaks only h3, with and
	// without the services mounted.
	type reply struct {
		status int
		body   string
	}
	var replies []reply
	for name, s := range sites {
		for range 3 {
			status, header, body := s.get(t, "/hello")
			replies = append(replies, reply{status, body})
			for k := range header {
				if strings.HasPrefix(http.CanonicalHeaderKey(k), "Shunpike-") || k == "Cache-Control" {
					t.Errorf("reply of the site %s carries %s, which only the services set", name, k)
				}
			}
		}
		want := []string{peerhttp3.H3().Name}
		if got := protocols(s.host, s.client); !slices.Equal(got, want) {
			t.Errorf("host connections with the client at the site %s = %v, want %v", name, got, want)
		}
		if got := protocols(s.client, s.host); !slices.Equal(got, want) {
			t.Errorf("client connections with the host at the site %s = %v, want %v", name, got, want)
		}
		for role, n := range map[string]*node{"host": s.host, "client": s.client} {
			if c := n.e.Counters(); c.Relayed != 0 || c.RelayedSent != 0 {
				t.Errorf("counters of the %s at the site %s = %+v, want no relayed packet", role, name, c)
			}
		}
	}
	for _, r := range replies {
		if r != (reply{http.StatusOK, "hello"}) {
			t.Errorf("reply = %+v, want 200 hello at both sites", r)
		}
	}
}
