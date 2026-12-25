package host

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// The tests of this file use real sockets and the real clock, so they run outside
// a synctest bubble: a device's DERP client and QUIC connection talk to a real
// listener and a real engine.

const wireTimeout = 30 * time.Second

// wireDevice is a device identity that is both a DERP client and an engine key.
type wireDevice struct {
	name   string
	engKey engine.NodePrivate
	sigKey key.NodePrivate
	pub    protocol.NodeKey
	eng    *engine.Engine
	tr     *peerhttp3.Transport
}

// newWireDevice makes one random identity, in the form the engine and the DERP
// client each take, and checks that both name the same public key.
func newWireDevice(t *testing.T, name string) *wireDevice {
	t.Helper()
	sig := key.NewNode()
	d := &wireDevice{name: name, engKey: engine.NodePrivateFromBytes(sig.Raw32()), sigKey: sig}
	d.pub = d.engKey.Public()
	if got := d.sigKey.Public().String(); got != d.pub.String() {
		t.Fatalf("the DERP key %v and the engine key %v differ", got, d.pub)
	}
	return d
}

// hostTLS returns a TLS configuration with a self-signed certificate and the
// base64 SHA-256 of its public key, which a device pins.
func hostTLS(t *testing.T) (*tls.Config, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireNoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	requireNoError(t, err)
	cert, err := x509.ParseCertificate(der)
	requireNoError(t, err)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}, base64.StdEncoding.EncodeToString(sum[:])
}

// signalEnv serves a Coordination's Handler over TLS, with the caller of each
// request named by a header.
type signalEnv struct {
	t    *testing.T
	r    *hostRig
	srv  *httptest.Server
	pool *x509.CertPool

	mu         sync.Mutex
	principals map[string]server.Principal
}

func newSignalEnv(t *testing.T, r *hostRig) *signalEnv {
	t.Helper()
	s := &signalEnv{t: t, r: r, principals: map[string]server.Principal{}}
	s.srv = httptest.NewTLSServer(r.c.Handler(s.authorize))
	t.Cleanup(s.srv.Close)
	s.pool = x509.NewCertPool()
	s.pool.AddCert(s.srv.Certificate())
	return s
}

func (s *signalEnv) authorize(req *http.Request) (server.Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.principals[req.Header.Get("X-Test-Device")]
	if !ok {
		return server.Principal{}, server.ErrUnauthorized
	}
	return p, nil
}

// enroll enrolls d under ref with a one-hour lease.
func (s *signalEnv) enroll(d *wireDevice, ref server.DeviceRef, policy byte) server.Principal {
	s.t.Helper()
	ctx := context.Background()
	p := server.Principal{Ref: ref, NodeKey: d.pub, Expires: time.Now().Add(time.Hour)}
	_, err := s.r.c.Enroll(ctx, ref, d.pub, policyOf(policy), nil, p.Expires)
	requireNoError(s.t, err)
	s.mu.Lock()
	s.principals[d.name] = p
	s.mu.Unlock()
	return p
}

// register stores d's registration, which loads it into the Coordination's
// directory.
func (s *signalEnv) register(d *wireDevice, p server.Principal, dk protocol.DiscoKey, eps []netip.AddrPort) {
	s.t.Helper()
	requireNoError(s.t, s.r.c.Register(context.Background(), p, protocol.Registration{NodeKey: d.pub, DiscoKey: dk, Endpoints: eps}))
}

// signalStream is a device's DERP client on /signal. One goroutine reads it:
// closed ends when the stream does, and pongs carries each pong.
type signalStream struct {
	c      *derp.Client
	closed chan struct{}
	pongs  chan derp.PongMessage
}

// open dials /signal as d, completes the DERP handshake and reads the server's
// info message.
func (s *signalEnv) open(d *wireDevice) *signalStream {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(s.t.Context(), wireTimeout)
	defer cancel()
	dial := engine.WebSocketDialer(&tls.Config{RootCAs: s.pool}, func(context.Context) (http.Header, error) {
		h := http.Header{}
		h.Set("X-Test-Device", d.name)
		return h, nil
	})
	nc, err := dial(ctx, s.srv.URL+"/signal")
	requireNoError(s.t, err)
	s.t.Cleanup(func() { _ = nc.Close() })
	c, err := derp.NewClient(d.sigKey, nc, bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc)), s.t.Logf)
	requireNoError(s.t, err)
	m, err := c.Recv()
	requireNoError(s.t, err)
	if _, ok := m.(derp.ServerInfoMessage); !ok {
		s.t.Fatalf("first message = %T, want ServerInfo", m)
	}
	st := &signalStream{c: c, closed: make(chan struct{}), pongs: make(chan derp.PongMessage, 4)}
	go func() {
		defer close(st.closed)
		for {
			m, err := c.Recv()
			if err != nil {
				return
			}
			if p, ok := m.(derp.PongMessage); ok {
				select {
				case st.pongs <- p:
				default:
				}
			}
		}
	}()
	return st
}

// ping sends a ping and requires its pong.
func (st *signalStream) ping(t *testing.T) {
	t.Helper()
	data := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	requireNoError(t, st.c.SendPing(data))
	select {
	case p := <-st.pongs:
		if [8]byte(p) != data {
			t.Fatalf("pong = %v, want %v", p, data)
		}
	case <-st.closed:
		t.Fatal("the signaling stream closed before it answered a ping")
	case <-time.After(wireTimeout):
		t.Fatal("no pong")
	}
}

// waitClosed requires that the server ends the stream.
func (st *signalStream) waitClosed(t *testing.T, why string) {
	t.Helper()
	select {
	case <-st.closed:
	case <-time.After(wireTimeout):
		t.Fatalf("the signaling stream stayed open after %s", why)
	}
}

// TestSignalHandshakeAndWithdraw is the wire check of Handler's /signal: a DERP
// client completes its handshake, reads the server's info, gets a pong, and is
// closed by Withdraw.
func TestSignalHandshakeAndWithdraw(t *testing.T) {
	r := newHostRig(t, 0)
	r.start(Config{})
	env := newSignalEnv(t, r)
	d := newWireDevice(t, "phone")
	ref := deviceRef("phone")
	eps := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1234")}
	p := env.enroll(d, ref, 1)
	env.register(d, p, disco(1), eps)

	st := env.open(d)
	st.ping(t)
	if !slices.Contains(r.c.region.StreamKeys(), d.pub) {
		t.Fatal("the region lists no stream for the device after its handshake")
	}
	requireNoError(t, r.c.Withdraw(context.Background(), ref))
	st.waitClosed(t, "Withdraw")
	if slices.Contains(r.c.region.StreamKeys(), d.pub) {
		t.Error("the region still lists the withdrawn device's stream")
	}
}

// wireEnv is a real Host on real engines: devices connect to it over loopback
// QUIC and DERP.
type wireEnv struct {
	*signalEnv
	h         *Host
	hostKey   protocol.NodeKey
	hostDisco protocol.DiscoKey
	pin       string
	permit    atomic.Pointer[time.Time]
}

func newWireEnv(t *testing.T) *wireEnv {
	t.Helper()
	r := newHostRig(t, 0)
	e := &wireEnv{}
	tc, pin := hostTLS(t)
	e.pin = pin
	far := time.Now().Add(24 * time.Hour)
	e.permit.Store(&far)
	ctx, cancel := context.WithTimeout(t.Context(), wireTimeout)
	defer cancel()
	h, err := Start(ctx, r.c, Config{
		Engine: engine.Config{
			PrivateKey:           engine.GenerateNodePrivate(),
			StaticNetwork:        true,
			Serve:                &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()},
			PacketPermitDeadline: func() time.Time { return *e.permit.Load() },
		},
		HTTP3: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }),
	})
	requireNoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	e.h = h
	hosts, err := r.mem.Hosts(ctx, time.Now())
	requireNoError(t, err)
	if len(hosts) != 1 {
		t.Fatalf("host entries = %v, want the Host's own", hosts)
	}
	e.hostKey, e.hostDisco = hosts[0].NodeKey, hosts[0].DiscoKey
	e.signalEnv = newSignalEnv(t, r)
	return e
}

// loopback is the address of port on this machine.
func loopback(port uint16) []netip.AddrPort {
	return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
}

// device creates device name's engine and points it at the Host. The Host knows
// nothing of it until it is enrolled and registered.
func (e *wireEnv) device(name string) *wireDevice {
	e.t.Helper()
	d := newWireDevice(e.t, name)
	eng, err := engine.New(e.t.Context(), engine.Config{PrivateKey: d.engKey, StaticNetwork: true})
	requireNoError(e.t, err)
	e.t.Cleanup(func() { _ = eng.Close() })
	d.eng = eng
	requireNoError(e.t, eng.SetPeers([]engine.Peer{{NodeKey: e.hostKey, DiscoKey: e.hostDisco, Endpoints: loopback(e.h.Status().LocalPort), Expires: time.Now().Add(time.Hour)}}))
	d.tr = &peerhttp3.Transport{Engine: eng, Policy: engine.DefaultDialPolicy(), Resolve: func(host string) (protocol.NodeKey, string, bool) {
		return e.hostKey, e.pin, host == "peer.invalid"
	}}
	e.t.Cleanup(func() { _ = d.tr.Close() })
	return d
}

// admit registers d, waits for a direct path between it and the Host, and opens
// its signaling stream.
func (e *wireEnv) admit(d *wireDevice, p server.Principal) *signalStream {
	e.t.Helper()
	e.register(d, p, d.eng.DiscoKey(), loopback(d.eng.LocalPort()))
	deadline := time.Now().Add(wireTimeout)
	for e.h.Link(d.pub).Path.Class != engine.PathDirect || d.eng.Link(e.hostKey).Path.Class != engine.PathDirect {
		if time.Now().After(deadline) {
			e.t.Fatalf("no direct path between the Host and %s", d.name)
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := e.open(d)
	st.ping(e.t)
	return st
}

// get fetches the Host's page as d, over HTTP/3 on d's engine.
func (e *wireEnv) get(d *wireDevice, timeout time.Duration) (string, error) {
	client := &http.Client{Transport: d.tr, Timeout: timeout}
	resp, err := client.Get("https://peer.invalid/")
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// requireGet requires a successful fetch and that d now holds a QUIC connection.
func (e *wireEnv) requireGet(d *wireDevice) {
	e.t.Helper()
	body, err := e.get(d, 10*time.Second)
	if err != nil || body != "ok" {
		e.t.Fatalf("GET as %s = %q, %v, want ok", d.name, body, err)
	}
	if len(d.eng.Link(e.hostKey).Conns) == 0 {
		e.t.Fatalf("%s holds no QUIC connection to the Host after a GET", d.name)
	}
}

// requireCut requires that d's QUIC connection closes and that d cannot fetch
// again.
func (e *wireEnv) requireCut(d *wireDevice, why string) {
	e.t.Helper()
	deadline := time.Now().Add(wireTimeout)
	for len(d.eng.Link(e.hostKey).Conns) != 0 {
		if time.Now().After(deadline) {
			e.t.Fatalf("%s's QUIC connection stayed open after %s", d.name, why)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if body, err := e.get(d, 3*time.Second); err == nil {
		e.t.Fatalf("%s fetched %q after %s, want it cut off", d.name, body, why)
	}
}

// TestKeyReplacementCutsQUICAndSignaling is the key-replacement check: with an
// open QUIC connection and signaling stream as A, Enroll(ref, B) closes both and
// A cannot send again; Withdraw(ref) does the same for B.
func TestKeyReplacementCutsQUICAndSignaling(t *testing.T) {
	e := newWireEnv(t)
	ref := deviceRef("phone")
	a := e.device("a")
	pa := e.enroll(a, ref, 1)
	sa := e.admit(a, pa)
	e.requireGet(a)

	b := e.device("b")
	pb := e.enroll(b, ref, 2) // replaces A's key
	sa.waitClosed(t, "Enroll replaced the key")
	e.requireCut(a, "Enroll replaced the key")

	sb := e.admit(b, pb)
	e.requireGet(b)
	requireNoError(t, e.r.c.Withdraw(context.Background(), ref))
	sb.waitClosed(t, "Withdraw")
	e.requireCut(b, "Withdraw")
}

// TestPermitLossStopsPacketsAndWrites is the permit-loss check on a real engine:
// after the permit ends the engine drops what it would exchange (PermitDrops
// rises), the Host writes nothing more, a wrapped function that reopens changes
// nothing, and Close leaves the host entry.
func TestPermitLossStopsPacketsAndWrites(t *testing.T) {
	e := newWireEnv(t)
	ref := deviceRef("phone")
	a := e.device("a")
	pa := e.enroll(a, ref, 1)
	e.admit(a, pa)
	e.requireGet(a)

	past := time.Now().Add(-time.Second)
	e.permit.Store(&past)
	deadline := time.Now().Add(wireTimeout)
	for e.h.Counters().PermitDrops == 0 {
		if time.Now().After(deadline) {
			t.Fatal("PermitDrops stayed 0 although the device kept sending after the permit ended")
		}
		_, _ = e.get(a, time.Second)
	}
	future := time.Now().Add(24 * time.Hour)
	e.permit.Store(&future)
	if e.h.Status().Ready {
		t.Error("the Host is ready after the permit ended and the wrapped function reopened")
	}
	puts, deletes := e.r.st.count("PutHost"), e.r.st.count("DeleteHost")
	time.Sleep(time.Second)
	if got := e.r.st.count("PutHost"); got != puts {
		t.Errorf("the Host wrote its entry %d times after the permit ended, want none", got-puts)
	}
	requireNoError(t, e.h.Close())
	if got := e.r.st.count("DeleteHost"); got != deletes {
		t.Errorf("Close deleted the host entry after permit loss (%d calls)", got-deletes)
	}
	if hosts := e.r.hosts(); len(hosts) != 1 {
		t.Errorf("host entries after Close = %v, want the Host's own left for its successor", hosts)
	}
}
