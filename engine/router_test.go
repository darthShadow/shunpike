package engine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// echoProto is the protocol the router tests' echo handler serves.
var echoProto = Protocol{Name: "test-echo/1", CloseCode: 0x201}

func routerCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// spkiPin returns the pin of tc's first certificate.
func spkiPin(t *testing.T, tc *tls.Config) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(tc.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// servingConfig is an engine configuration that accepts connections, with
// datagrams on.
func servingConfig(tc *tls.Config) Config {
	p := DefaultAcceptPolicy()
	p.Datagrams = true
	return Config{Serve: &ServeConfig{TLS: tc, Policy: p}}
}

// routerDial dials protocol p at the host whose certificate has pin, with
// datagrams on.
func routerDial(pin string, p Protocol) DialConfig {
	pol := DefaultDialPolicy()
	pol.Datagrams = true
	return DialConfig{Protocol: p, Pin: pin, Policy: pol}
}

// pairAll gives every engine a lease and a direct path to every other.
func pairAll(t *testing.T, es ...*Engine) {
	t.Helper()
	for _, e := range es {
		var peers []Peer
		for _, o := range es {
			if o != e {
				peers = append(peers, Peer{NodeKey: o.PublicKey(), DiscoKey: o.DiscoKey(), Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), o.LocalPort())}, Expires: time.Now().Add(time.Minute)})
			}
		}
		if err := e.SetPeers(peers); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, e := range es {
		for _, o := range es {
			if o != e {
				poll(t, ctx, func() bool {
					_, _ = e.ping(ctx, nodePublic(o.PublicKey()))
					return e.Path(o.PublicKey()).Class == "direct"
				})
			}
		}
	}
}

// routerRig is a serving host and a dial-only dialer with a direct path.
type routerRig struct {
	host, dialer *Engine
	pin          string
}

type rigOpts struct {
	host   func(*Config)
	dialer func(*Config)
	tls    func(*tls.Config)
}

func newRig(t *testing.T, o rigOpts) *routerRig {
	t.Helper()
	tc := testTLS(t)
	if o.tls != nil {
		o.tls(tc)
	}
	hc := servingConfig(tc)
	if o.host != nil {
		o.host(&hc)
	}
	var dc Config
	if o.dialer != nil {
		o.dialer(&dc)
	}
	host := testEngine(t, hc)
	dialer := testEngine(t, dc)
	pairAll(t, host, dialer)
	return &routerRig{host: host, dialer: dialer, pin: spkiPin(t, tc)}
}

func (r *routerRig) dial(ctx context.Context, p Protocol) (*Conn, error) {
	return r.dialer.Dial(ctx, r.host.PublicKey(), routerDial(r.pin, p))
}

func (r *routerRig) mustDial(t *testing.T, ctx context.Context, p Protocol) *Conn {
	t.Helper()
	c, err := r.dial(ctx, p)
	if err != nil {
		t.Fatalf("Dial %q: %v", p.Name, err)
	}
	return c
}

func mustHandle(t *testing.T, e *Engine, p Protocol, serve func(*Conn)) func() {
	t.Helper()
	unregister, err := e.Handle(p, serve)
	if err != nil {
		t.Fatal(err)
	}
	return unregister
}

// holdHandler keeps a connection open until it ends.
func holdHandler(c *Conn) { <-c.Context().Done() }

// echoHandler echoes every stream and datagram of a connection until it ends.
func echoHandler(c *Conn) {
	go func() {
		for {
			b, err := c.ReceiveDatagram(c.Context())
			if err != nil {
				return
			}
			_ = c.SendDatagram(b)
		}
	}()
	for {
		s, err := c.AcceptStream(c.Context())
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(s, s)
			_ = s.Close()
		}()
	}
}

// echoStream sends msg on a new stream and checks the echo.
func echoStream(ctx context.Context, c *Conn, msg string) error {
	s, err := c.OpenStream(ctx)
	if err != nil {
		return err
	}
	s.SetPriority(1, false)
	if _, err := s.Write([]byte(msg)); err != nil {
		return err
	}
	if err := s.Close(); err != nil {
		return err
	}
	got, err := io.ReadAll(s)
	if err != nil {
		return err
	}
	if string(got) != msg {
		return fmt.Errorf("stream echo %q, want %q", got, msg)
	}
	return nil
}

// echoDatagram sends msg until the echo returns.
func echoDatagram(ctx context.Context, c *Conn, msg string) error {
	got := make(chan []byte, 1)
	go func() {
		if b, err := c.ReceiveDatagram(ctx); err == nil {
			got <- b
		}
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := c.SendDatagram([]byte(msg)); err != nil {
			return err
		}
		select {
		case b := <-got:
			if string(b) != msg {
				return fmt.Errorf("datagram echo %q, want %q", b, msg)
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// connCause waits for c to end and returns its context's cause.
func connCause(t *testing.T, ctx context.Context, c *Conn) error {
	t.Helper()
	select {
	case <-c.Context().Done():
	case <-ctx.Done():
		t.Fatal("connection did not close")
	}
	cause := context.Cause(c.Context())
	if bad := forkTypesIn(cause); len(bad) > 0 {
		t.Fatalf("connection cause %v holds fork types %v", cause, bad)
	}
	return cause
}

// wantCloseCause waits for c to end and checks that it ended with an
// application close carrying code.
func wantCloseCause(t *testing.T, ctx context.Context, c *Conn, code uint64, reason string, remote bool) {
	t.Helper()
	cause := connCause(t, ctx, c)
	ce, ok := errors.AsType[*CloseError](cause)
	if !ok || ce.Code != code || ce.Remote != remote || (reason != "" && ce.Reason != reason) {
		t.Fatalf("close cause = %v, want *CloseError code %#x reason %q remote=%v", cause, code, reason, remote)
	}
	if !errors.Is(cause, net.ErrClosed) {
		t.Fatalf("close cause %v does not match net.ErrClosed", cause)
	}
}

// remoteClose returns the *CloseError that the host's refusal after the
// handshake gave a dial: either Dial returns it, or it returns a connection
// that then ends with it, depending on which packet the dialer sees first.
func remoteClose(t *testing.T, ctx context.Context, c *Conn, err error) *CloseError {
	t.Helper()
	if err != nil {
		ce, ok := errors.AsType[*CloseError](err)
		if !ok {
			t.Fatalf("Dial error = %v, want *CloseError", err)
		}
		return ce
	}
	ce, ok := errors.AsType[*CloseError](connCause(t, ctx, c))
	if !ok {
		t.Fatalf("connection cause = %v, want *CloseError", context.Cause(c.Context()))
	}
	return ce
}

func handshakingOf(e *Engine, k key.NodePublic) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.handshaking[k]
}

func connCountOf(e *Engine, k key.NodePublic) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.peerConnCountLocked(k)
}

// controllablePermit returns a PacketPermitDeadline that stays open until end
// is called.
func controllablePermit() (deadline func() time.Time, end func()) {
	var ended atomic.Bool
	return func() time.Time {
			if ended.Load() {
				return time.Time{}
			}
			return time.Now().Add(time.Hour)
		}, func() {
			ended.Store(true)
		}
}

// verifyHook is a tls.Config.VerifyConnection whose action a test sets after
// the engines exist. The host runs it in each handshake, after TLS chose the
// protocol and before the handshake completes.
type verifyHook struct{ action atomic.Pointer[func()] }

func (h *verifyHook) set(f func()) { h.action.Store(&f) }

func (h *verifyHook) verify(tls.ConnectionState) error {
	if f := h.action.Load(); f != nil {
		(*f)()
	}
	return nil
}

// One engine serves and dials at the same time, with raw streams, datagrams
// and stream priority, in both directions on one pair of engines.
func TestRouterServeAndDialOnOneEngine(t *testing.T) {
	tc := testTLS(t)
	a := testEngine(t, servingConfig(tc))
	b := testEngine(t, servingConfig(tc))
	pairAll(t, a, b)
	for _, e := range []*Engine{a, b} {
		mustHandle(t, e, echoProto, echoHandler)
	}
	pin := spkiPin(t, tc)
	ctx := routerCtx(t)
	var wg sync.WaitGroup
	for _, dir := range [][2]*Engine{{a, b}, {b, a}} {
		wg.Go(func() {
			from, to := dir[0], dir[1]
			c, err := from.Dial(ctx, to.PublicKey(), routerDial(pin, echoProto))
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			if !c.Dialed() || c.Protocol() != echoProto.Name || c.Peer() != to.PublicKey() {
				t.Errorf("conn dialed=%v protocol=%q peer=%v", c.Dialed(), c.Protocol(), c.Peer())
			}
			for i := range 10 {
				if err := echoStream(ctx, c, fmt.Sprintf("stream-%d", i)); err != nil {
					t.Errorf("stream %d: %v", i, err)
					return
				}
			}
			if err := echoDatagram(ctx, c, "datagram"); err != nil {
				t.Errorf("datagram: %v", err)
			}
		})
	}
	wg.Wait()
	// Each engine now holds the connection it dialed and the one it accepted.
	for _, pair := range [][2]*Engine{{a, b}, {b, a}} {
		poll(t, ctx, func() bool { return connCountOf(pair[0], nodePublic(pair[1].PublicKey())) == 2 })
	}
}

// A QUIC datagram from a leased peer that arrives before the engine has a
// QUIC endpoint is dropped and counted; the receive workers keep reading.
func TestEarlyDatagramDoesNotBlockReceive(t *testing.T) {
	a := testEngine(t, Config{})
	b := testEngine(t, Config{})
	pairAll(t, a, b)
	ctx := routerCtx(t)
	if _, err := b.packets.WriteTo(make([]byte, 1200), Addr{Key: a.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	poll(t, ctx, func() bool { return a.Counters().NoEndpointDrops == 1 })
	if got := a.Counters().ReceiveBatches; got != 0 {
		t.Fatalf("ReceiveBatches = %d, want 0: a dropped datagram is not handed to an endpoint", got)
	}
	// A receive worker parked on the datagram would stop magicsock's discovery.
	if _, err := a.ping(ctx, nodePublic(b.PublicKey())); err != nil {
		t.Fatalf("ping after the early datagram: %v", err)
	}
}

// New refuses a serving engine whose accept policy waits on a full receive
// queue, and a serving engine dials with the wait off.
func TestServeRejectsBlockReceiveQueue(t *testing.T) {
	tc := testTLS(t)
	p := DefaultAcceptPolicy()
	p.BlockReceiveQueue = true
	c := Config{PrivateKey: NodePrivateFromBytes(key.NewNode().Raw32()), StaticNetwork: true, Serve: &ServeConfig{TLS: tc, Policy: p}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "BlockReceiveQueue") {
		t.Fatalf("Validate = %v, want an error naming BlockReceiveQueue", err)
	}
	if e, err := New(t.Context(), c); err == nil {
		_ = e.Close()
		t.Fatal("New accepted a serving policy with BlockReceiveQueue")
	}

	// Dial builds its QUIC configuration through the same builder, whatever
	// the dial policy says.
	pin := spkiPin(t, tc)
	a := testEngine(t, servingConfig(tc))
	b := testEngine(t, servingConfig(tc))
	d := testEngine(t, Config{})
	pairAll(t, a, b, d)
	mustHandle(t, b, echoProto, holdHandler)
	ctx := routerCtx(t)
	for _, row := range []struct {
		name string
		from *Engine
		want bool
	}{{"serving engine", a, false}, {"dial-only engine", d, true}} {
		got, called := false, false
		pol := DefaultDialPolicy()
		if !pol.BlockReceiveQueue {
			t.Fatal("DefaultDialPolicy lost BlockReceiveQueue")
		}
		conn, err := row.from.dial(ctx, b.PublicKey(), echoProto, pin, pol, func(qc *quic.Config) { got, called = qc.BlockReceiveQueue, true })
		if err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
		_ = conn.Close(echoProto.CloseCode, "done")
		if !called || got != row.want {
			t.Errorf("%s: dial QUIC config BlockReceiveQueue = %v (called=%v), want %v", row.name, got, called, row.want)
		}
	}
}

// Every protocol's connections are refused once the packet permit ends,
// including a connection whose permit ends between its completed handshake
// and its admission.
func TestAdmitRefusesAfterPermitEnds(t *testing.T) {
	for _, proto := range []Protocol{{Name: "h3", CloseCode: 0x100}, {Name: "shunpike-svc/1", CloseCode: 0x300}, echoProto} {
		// The host's TLS callback runs after the protocol is negotiated and before
		// the host's handshake completes, so before admission. Ending the permit
		// there would also remove the peer from magicsock and drop the client's
		// last handshake flight, so the accepted side drops the lease record
		// instead; admit checks both in one call, and the dialed side below ends
		// the permit itself.
		name := strings.ReplaceAll(proto.Name, "/", "_")
		t.Run("accepted_"+name, func(t *testing.T) {
			var hook verifyHook
			rig := newRig(t, rigOpts{tls: func(tc *tls.Config) { tc.VerifyConnection = hook.verify }})
			mustHandle(t, rig.host, proto, holdHandler)
			ctx := routerCtx(t)
			c := rig.mustDial(t, ctx, proto)
			_ = c.Close(proto.CloseCode, "done")

			hook.set(func() {
				rig.host.mu.Lock()
				delete(rig.host.peerConfig, nodePublic(rig.dialer.PublicKey()))
				rig.host.mu.Unlock()
			})
			c, err := rig.dial(ctx, proto)
			ce := remoteClose(t, ctx, c, err)
			if ce.Code != proto.CloseCode || !ce.Remote || ce.Reason != "no peer lease" {
				t.Fatalf("refused connection closed with %v, want code %#x, reason %q, by the host", ce, proto.CloseCode, "no peer lease")
			}
			// Before the handshake, the host refuses at once.
			k := nodePublic(rig.dialer.PublicKey())
			if _, err := rig.host.connContext(ctx, &quic.ClientInfo{RemoteAddr: Addr{Key: rig.dialer.PublicKey()}}); !errors.Is(err, ErrNoLease) {
				t.Fatalf("connContext after the permit ended = %v, want ErrNoLease", err)
			}
			if n := handshakingOf(rig.host, k); n != 0 {
				t.Fatalf("host counts %d handshakes in flight after refusals, want 0", n)
			}
			if n := connCountOf(rig.host, k); n != 0 {
				t.Fatalf("host holds %d connections for the dialer, want 0", n)
			}
		})
		t.Run("dialed_"+name, func(t *testing.T) {
			dialerPermit, endDialer := controllablePermit()
			rig := newRig(t, rigOpts{dialer: func(c *Config) { c.PacketPermitDeadline = dialerPermit }})
			mustHandle(t, rig.host, proto, holdHandler)
			ctx := routerCtx(t)
			// Complete a handshake outside Dial, end the permit, then admit.
			d := rig.dialer
			d.mu.Lock()
			tr := d.dialTransportLocked()
			d.mu.Unlock()
			raw, err := tr.Dial(ctx, Addr{Key: rig.host.PublicKey()}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto.Name}}, DefaultDialPolicy().quicConfig(true))
			if err != nil {
				t.Fatal(err)
			}
			endDialer()
			c, err := d.admit(raw, nodePublic(rig.host.PublicKey()), proto, true, nil, true, 0)
			if c != nil || !errors.Is(err, ErrNoLease) {
				t.Fatalf("admit after the permit ended = %v, %v, want nil, ErrNoLease", c, err)
			}
			select {
			case <-raw.Context().Done():
			case <-ctx.Done():
				t.Fatal("refused connection stayed open")
			}
			ce, ok := errors.AsType[*CloseError](translateError(context.Cause(raw.Context())))
			if !ok || ce.Code != proto.CloseCode || ce.Remote {
				t.Fatalf("refused connection closed with %v, want code %#x closed by this engine", ce, proto.CloseCode)
			}
			if _, err := rig.dial(ctx, proto); !errors.Is(err, ErrNoLease) {
				t.Fatalf("Dial after the permit ended = %v, want ErrNoLease", err)
			}
		})
	}
}

// A peer holds at most MaxConnsPerPeer connections on a host, and an engine
// refuses its own dial at the same bound, counting both directions.
func TestCapRefusesPastMaxConnsPerPeer(t *testing.T) {
	if got := testEngine(t, Config{}).maxConnsPerPeer(); got != 16 {
		t.Fatalf("dial-only engine bound = %d, want 16", got)
	}
	t.Run("host refuses", func(t *testing.T) {
		rig := newRig(t, rigOpts{host: func(c *Config) { c.Serve.MaxConnsPerPeer = 2 }})
		mustHandle(t, rig.host, echoProto, echoHandler)
		ctx := routerCtx(t)
		c1 := rig.mustDial(t, ctx, echoProto)
		_ = rig.mustDial(t, ctx, echoProto)
		if _, err := rig.dial(ctx, echoProto); !errors.Is(err, ErrProtocolRefused) {
			t.Fatalf("third dial = %v, want ErrProtocolRefused from the host's refusal", err)
		}
		if err := echoStream(ctx, c1, "still open"); err != nil {
			t.Fatalf("existing connection after the refusal: %v", err)
		}
		// A connection that ends frees its place.
		_ = c1.Close(echoProto.CloseCode, "done")
		poll(t, ctx, func() bool {
			c, err := rig.dial(ctx, echoProto)
			if err == nil {
				_ = c.Close(echoProto.CloseCode, "done")
			}
			return err == nil
		})
	})
	t.Run("dialer refuses locally", func(t *testing.T) {
		tc := testTLS(t)
		hc := servingConfig(tc)
		hc.Serve.MaxConnsPerPeer = 2
		a := testEngine(t, hc)
		b := testEngine(t, hc)
		pairAll(t, a, b)
		for _, e := range []*Engine{a, b} {
			mustHandle(t, e, echoProto, echoHandler)
		}
		pin := spkiPin(t, tc)
		ctx := routerCtx(t)
		for range 2 {
			if _, err := a.Dial(ctx, b.PublicKey(), routerDial(pin, echoProto)); err != nil {
				t.Fatal(err)
			}
		}
		want := func(err error) {
			t.Helper()
			if !errors.Is(err, ErrTransport) || errors.Is(err, ErrProtocolRefused) || !strings.Contains(err.Error(), "peer connection cap reached") {
				t.Fatalf("dial over the bound = %v, want an error wrapping ErrTransport that names the cap", err)
			}
		}
		start := time.Now()
		_, err := a.Dial(ctx, b.PublicKey(), routerDial(pin, echoProto))
		want(err)
		if time.Since(start) > 2*time.Second {
			t.Fatal("the local refusal waited on the network")
		}
		// b holds the two connections a dialed, so its own dial to a counts them.
		poll(t, ctx, func() bool { return connCountOf(b, nodePublic(a.PublicKey())) == 2 })
		_, err = b.Dial(ctx, a.PublicKey(), routerDial(pin, echoProto))
		want(err)
	})
}

// In-flight handshakes are capped at MaxConnsPerPeer before the host opens a
// qlog file for them.
func TestHandshakeCapBeforeQlogFiles(t *testing.T) {
	dir := t.TempDir()
	tc := testTLS(t)
	hc := servingConfig(tc)
	hc.Serve.MaxConnsPerPeer = 3
	hc.Serve.Policy.QlogDir = dir
	a := testEngine(t, hc)
	b := testEngine(t, Config{})
	pairAll(t, a, b)
	mustHandle(t, a, echoProto, echoHandler)
	ctx := routerCtx(t)

	// A client that stalls inside its TLS verification never finishes the
	// handshake, so the host holds each of its connections in flight.
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	stalled := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{echoProto.Name}, VerifyConnection: func(tls.ConnectionState) error {
		<-release
		return nil
	}}
	b.mu.Lock()
	tr := b.dialTransportLocked()
	b.mu.Unlock()
	type outcome struct {
		conn *quic.Conn
		err  error
	}
	outcomes := make(chan outcome, 3)
	for range 3 {
		go func() {
			c, err := tr.Dial(ctx, Addr{Key: a.PublicKey()}, stalled.Clone(), DefaultDialPolicy().quicConfig(true))
			outcomes <- outcome{c, err}
		}()
	}
	kb := nodePublic(b.PublicKey())
	poll(t, ctx, func() bool { return handshakingOf(a, kb) == 3 })

	_, err := tr.Dial(ctx, Addr{Key: a.PublicKey()}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{echoProto.Name}}, DefaultDialPolicy().quicConfig(true))
	if !errors.Is(translateError(err), ErrProtocolRefused) {
		t.Fatalf("fourth handshake = %v, want a refusal", err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*_server.sqlog"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Fatalf("host opened %d qlog files for 4 handshakes, want 3: %v", len(files), files)
	}

	unblock()
	for range 3 {
		if o := <-outcomes; o.err != nil {
			t.Fatalf("stalled handshake: %v", o.err)
		}
	}
	poll(t, ctx, func() bool { return handshakingOf(a, kb) == 0 && connCountOf(a, kb) == 3 })
}

// A handshake that fails frees its slot.
func TestHandshakeSlotReleasedOnFailure(t *testing.T) {
	rig := newRig(t, rigOpts{host: func(c *Config) { c.Serve.MaxConnsPerPeer = 2 }})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	missing := Protocol{Name: "test-missing/1", CloseCode: 1}
	for i := range 5 {
		if _, err := rig.dial(ctx, missing); !errors.Is(err, ErrProtocolRefused) {
			t.Fatalf("dial %d of an unregistered protocol = %v, want ErrProtocolRefused", i, err)
		}
	}
	poll(t, ctx, func() bool { return handshakingOf(rig.host, nodePublic(rig.dialer.PublicKey())) == 0 })
	if _, err := rig.dial(ctx, echoProto); err != nil {
		t.Fatalf("dial after five failed handshakes with a bound of 2: %v", err)
	}
}

// A handler runs only after the handshake completed, and its connection
// reports the negotiated protocol and who dialed.
func TestHandshakeCompletedBeforeHandler(t *testing.T) {
	rig := newRig(t, rigOpts{})
	type seen struct {
		complete  bool
		protocol  string
		handshake time.Duration
		dialed    bool
	}
	got := make(chan seen, 1)
	mustHandle(t, rig.host, echoProto, func(c *Conn) {
		st := c.raw.ConnectionState()
		got <- seen{st.TLS.HandshakeComplete, st.TLS.NegotiatedProtocol, c.Stats().Handshake, c.Dialed()}
		<-c.Context().Done()
	})
	ctx := routerCtx(t)
	c := rig.mustDial(t, ctx, echoProto)
	var s seen
	select {
	case s = <-got:
	case <-ctx.Done():
		t.Fatal("handler never ran")
	}
	if !s.complete || s.protocol != echoProto.Name || s.dialed || s.handshake != 0 {
		t.Fatalf("handler saw %+v, want a completed handshake on %q, accepted, handshake time 0", s, echoProto.Name)
	}
	if h := c.Stats().Handshake; h <= 0 {
		t.Fatalf("dialed connection handshake time = %v, want > 0", h)
	}
}

// After unregister, and with nothing registered, a dial is refused at once;
// connections already admitted keep running.
func TestUnregisterRefusesNewDials(t *testing.T) {
	ctx := routerCtx(t)
	other := Protocol{Name: "test-other/1", CloseCode: 0x202}
	t.Run("nothing registered", func(t *testing.T) {
		rig := newRig(t, rigOpts{})
		start := time.Now()
		if _, err := rig.dial(ctx, echoProto); !errors.Is(err, ErrProtocolRefused) {
			t.Fatalf("dial with no protocol registered = %v, want ErrProtocolRefused", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("refusal took %v, want one handshake round trip", d)
		}
	})
	t.Run("unregistered", func(t *testing.T) {
		rig := newRig(t, rigOpts{})
		unregister := mustHandle(t, rig.host, echoProto, echoHandler)
		mustHandle(t, rig.host, other, echoHandler)
		c := rig.mustDial(t, ctx, echoProto)
		waitAdmitted(t, ctx, rig, 1)
		unregister()
		unregister() // idempotent
		if _, err := rig.dial(ctx, echoProto); !errors.Is(err, ErrProtocolRefused) {
			t.Fatalf("dial after unregister = %v, want ErrProtocolRefused", err)
		}
		if err := echoStream(ctx, c, "admitted connection keeps running"); err != nil {
			t.Fatal(err)
		}
		rig.mustDial(t, ctx, other)
		// The name can be registered again.
		mustHandle(t, rig.host, echoProto, echoHandler)
		rig.mustDial(t, ctx, echoProto)
	})
	t.Run("last one", func(t *testing.T) {
		rig := newRig(t, rigOpts{})
		unregister := mustHandle(t, rig.host, echoProto, echoHandler)
		c := rig.mustDial(t, ctx, echoProto)
		waitAdmitted(t, ctx, rig, 1)
		unregister()
		if _, err := rig.dial(ctx, echoProto); !errors.Is(err, ErrProtocolRefused) {
			t.Fatalf("dial after the last protocol was unregistered = %v, want ErrProtocolRefused", err)
		}
		if err := echoStream(ctx, c, "still"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("before dispatch", func(t *testing.T) {
		var hook verifyHook
		rig := newRig(t, rigOpts{tls: func(tc *tls.Config) { tc.VerifyConnection = hook.verify }})
		hook.set(mustHandle(t, rig.host, echoProto, echoHandler))
		c, err := rig.dial(ctx, echoProto)
		ce := remoteClose(t, ctx, c, err)
		if ce.Code != 0 || !ce.Remote || ce.Reason != "protocol unregistered" {
			t.Fatalf("connection closed with %v, want code 0 and reason %q from the host", ce, "protocol unregistered")
		}
	})
}

// A lease removal closes each connection with its own protocol's code, and a
// dial to a peer without a lease fails at once.
func TestCloseCodeOnLeaseRemoval(t *testing.T) {
	rig := newRig(t, rigOpts{})
	protos := []Protocol{{Name: "test-code-a/1", CloseCode: 0x201}, {Name: "test-code-b/1", CloseCode: 0x302}}
	for _, p := range protos {
		mustHandle(t, rig.host, p, holdHandler)
	}
	ctx := routerCtx(t)
	var conns []*Conn
	for _, p := range protos {
		conns = append(conns, rig.mustDial(t, ctx, p))
	}
	poll(t, ctx, func() bool { return connCountOf(rig.host, nodePublic(rig.dialer.PublicKey())) == 2 })
	if err := rig.host.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	for i, c := range conns {
		wantCloseCause(t, ctx, c, protos[i].CloseCode, "lease removed", true)
	}
	start := time.Now()
	_, err := rig.dialer.Dial(ctx, nodeKey(key.NewNode().Public()), routerDial(rig.pin, protos[0]))
	if !errors.Is(err, ErrNoLease) || time.Since(start) > time.Second {
		t.Fatalf("dial to an unleased peer = %v after %v, want ErrNoLease at once", err, time.Since(start))
	}
}

// Close returns while a handler blocks on its connection and while another
// handler starts a dial that cannot finish, and closes every connection with
// its protocol's code.
func TestCloseOrderHandlersAndDial(t *testing.T) {
	tcA, tcB := testTLS(t), testTLS(t)
	release := make(chan struct{})
	a := testEngine(t, servingConfig(tcA))
	hostB := servingConfig(tcB)
	// b stalls every handshake, so a dial to it cannot finish.
	tcB.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		<-release
		return nil, nil
	}
	b := testEngine(t, hostB)
	c := testEngine(t, Config{})
	// Registered after the engines, so it runs before their Close.
	t.Cleanup(func() { close(release) })
	pairAll(t, a, b, c)
	mustHandle(t, b, echoProto, echoHandler)
	pinA, pinB := spkiPin(t, tcA), spkiPin(t, tcB)
	held := Protocol{Name: "test-held/1", CloseCode: 0x301}
	dialErr := make(chan error, 1)
	mustHandle(t, a, held, func(cc *Conn) {
		_, err := a.Dial(context.Background(), b.PublicKey(), routerDial(pinB, echoProto))
		dialErr <- err
		<-cc.Context().Done()
	})
	ctx := routerCtx(t)
	cc, err := c.Dial(ctx, a.PublicKey(), routerDial(pinA, held))
	if err != nil {
		t.Fatal(err)
	}
	poll(t, ctx, func() bool { return handshakingOf(b, nodePublic(a.PublicKey())) == 1 })

	closed := make(chan error, 1)
	go func() { closed <- a.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close = %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Close did not return while a handler dialed and another waited on its connection")
	}
	if err := <-dialErr; !errors.Is(err, ErrShutdown) {
		t.Fatalf("the handler's dial ended with %v, want ErrShutdown", err)
	}
	wantCloseCause(t, ctx, cc, held.CloseCode, "engine closed", true)
}

// A relay send that the engine refuses while it closes a connection must not
// wait on a lock Close holds.
func TestCloseOrderRelayDeniedPeer(t *testing.T) {
	srv, dial := signalingFixture(t)
	var allow atomic.Bool
	allow.Store(true)
	tc := testTLS(t)
	ac := servingConfig(tc)
	ac.Signaling = &Signaling{Dial: dial}
	ac.RelayedDataAllowed = func(protocol.NodeKey) bool { return allow.Load() }
	a := testEngine(t, ac)
	b := testEngine(t, Config{Signaling: &Signaling{Dial: dial}, RelayedDataAllowed: func(protocol.NodeKey) bool { return true }})
	for _, e := range []*Engine{a, b} {
		o := a
		if e == a {
			o = b
		}
		if err := e.SetPeers([]Peer{{NodeKey: o.PublicKey(), DiscoKey: o.DiscoKey(), HomeRegion: 0, Expires: time.Now().Add(time.Minute)}}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := routerCtx(t)
	poll(t, ctx, func() bool {
		return srv.IsClientConnectedForTest(nodePublic(a.PublicKey())) && srv.IsClientConnectedForTest(nodePublic(b.PublicKey()))
	})
	if pong, err := b.ping(ctx, nodePublic(a.PublicKey())); err != nil || pong.DERPRegionID == 0 {
		t.Fatalf("relay disco = %+v, err = %v", pong, err)
	}
	mustHandle(t, a, echoProto, echoHandler)
	c, err := b.Dial(ctx, a.PublicKey(), routerDial(spkiPin(t, tc), echoProto))
	if err != nil {
		t.Fatalf("dial over the relay: %v", err)
	}
	if err := echoStream(ctx, c, "over the relay"); err != nil {
		t.Fatal(err)
	}
	// From now on a's relay sends are refused, including the close of c.
	allow.Store(false)
	closed := make(chan error, 1)
	go func() { closed <- a.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close = %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Close did not return while the relay refused its sends")
	}
}

// A dial to a peer that never answers returns ErrHandshakeTimeout, not
// ErrIdleTimeout, though quic-go's idle check fires first, and still matches
// net.ErrClosed.
func TestHandshakeTimeoutOnSilentPeer(t *testing.T) {
	// b leases a but has no QUIC endpoint, so it drops a's Initial packets.
	a := testEngine(t, Config{})
	b := testEngine(t, Config{})
	pairAll(t, a, b)
	ctx := routerCtx(t)
	pin := spkiPin(t, testTLS(t))
	start := time.Now()
	_, err := a.dial(ctx, b.PublicKey(), echoProto, pin, DefaultDialPolicy(), func(qc *quic.Config) { qc.HandshakeIdleTimeout = 300 * time.Millisecond })
	if !errors.Is(err, ErrHandshakeTimeout) || errors.Is(err, ErrIdleTimeout) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial to a silent peer = %v after %v, want ErrHandshakeTimeout matching net.ErrClosed", err, time.Since(start))
	}
	if bad := forkTypesIn(err); len(bad) > 0 {
		t.Fatalf("error %v holds fork types %v", err, bad)
	}
	if n := handshakingOf(a, nodePublic(b.PublicKey())); n != 0 {
		t.Fatalf("dialer counts %d handshakes in flight after the timeout, want 0", n)
	}
}

// Policy.QlogDir gives each connection its own qlog file, on both sides.
func TestQlogOneFilePerConnection(t *testing.T) {
	hostDir, dialDir := t.TempDir(), t.TempDir()
	rig := newRig(t, rigOpts{host: func(c *Config) { c.Serve.Policy.QlogDir = hostDir }})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	d := routerDial(rig.pin, echoProto)
	d.Policy.QlogDir = dialDir
	for range 2 {
		c, err := rig.dialer.Dial(ctx, rig.host.PublicKey(), d)
		if err != nil {
			t.Fatal(err)
		}
		if err := echoStream(ctx, c, "traced"); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct{ dir, glob string }{{hostDir, "*_server.sqlog"}, {dialDir, "*_client.sqlog"}} {
		files, err := filepath.Glob(filepath.Join(row.dir, row.glob))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 2 {
			t.Errorf("%s: %d files, want 2: %v", row.glob, len(files), files)
		}
	}
}

// An engine that neither serves nor dials runs no QUIC transport and sees no
// endpoint drops.
func TestIdleNoTransport(t *testing.T) {
	a := testEngine(t, Config{})
	b := testEngine(t, Config{})
	pairAll(t, a, b)
	for _, e := range []*Engine{a, b} {
		e.mu.RLock()
		tr, ln := e.transport, e.listener
		e.mu.RUnlock()
		if tr != nil || ln != nil {
			t.Fatal("an engine without Serve and without a dial created a QUIC transport")
		}
		if e.packets.subscriber.Load() != nil {
			t.Fatal("an idle engine holds a packet subscription")
		}
		if c := e.Counters(); c.NoEndpointDrops != 0 || c.ReceiveBatches != 0 {
			t.Fatalf("idle counters = %+v, want no endpoint drops and no receive batches", c)
		}
	}
	if _, err := a.Handle(echoProto, echoHandler); !errors.Is(err, ErrNotServing) {
		t.Fatalf("Handle without Serve = %v, want ErrNotServing", err)
	}
}

// plainUDP opens real UDP sockets but hides everything except the
// net.PacketConn methods.
var plainUDP = listenFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return struct{ net.PacketConn }{pc}, nil
})

// An engine whose listener returns a plain net.PacketConn starts and
// exchanges a datagram.
func TestPlainPacketListenerStarts(t *testing.T) {
	a := testEngine(t, Config{TestOnlyPacketListener: plainUDP})
	b := testEngine(t, Config{TestOnlyPacketListener: plainUDP})
	pairAll(t, a, b)
	got := make(chan int, 1)
	unsubscribe, ok := a.packets.SubscribePackets(func(data []byte, _ net.Addr) {
		select {
		case got <- len(data):
		default:
		}
	}, func(error) {})
	if !ok {
		t.Fatal("no subscription")
	}
	defer unsubscribe()
	ctx := routerCtx(t)
	if _, err := b.packets.WriteTo(make([]byte, 1200), Addr{Key: a.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-got:
		if n != 1200 {
			t.Fatalf("datagram length = %d, want 1200", n)
		}
	case <-ctx.Done():
		t.Fatal("no datagram arrived over the plain listener")
	}
}

// Every error a Conn or Stream returns is an engine error with no fork type.
func TestErrorTranslationOnConnAndStream(t *testing.T) {
	rig := newRig(t, rigOpts{})
	reset := Protocol{Name: "test-reset/1", CloseCode: 0x203}
	causes := make(chan error, 8)
	mustHandle(t, rig.host, reset, func(c *Conn) {
		if s, err := c.AcceptStream(c.Context()); err == nil {
			buf := make([]byte, 1)
			_, _ = s.Read(buf)
			s.CancelWrite(7)
			s.CancelRead(8)
		}
		<-c.Context().Done()
		causes <- context.Cause(c.Context())
	})
	ctx := routerCtx(t)
	noFork := func(t *testing.T, err error) {
		t.Helper()
		if bad := forkTypesIn(err); len(bad) > 0 {
			t.Fatalf("error %v holds fork types %v", err, bad)
		}
	}

	t.Run("stream reset", func(t *testing.T) {
		c := rig.mustDial(t, ctx, reset)
		s, err := c.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		_, err = s.Read(make([]byte, 1))
		noFork(t, err)
		if se, ok := errors.AsType[*StreamError](err); !ok || se.Code != 7 || !se.Remote {
			t.Fatalf("Read after the peer reset its side = %v, want *StreamError code 7 from the peer", err)
		}
		// The peer's stop-sending reaches the writer.
		var werr error
		for range 100 {
			if _, werr = s.Write([]byte{2}); werr != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		noFork(t, werr)
		if se, ok := errors.AsType[*StreamError](werr); !ok || se.Code != 8 || !se.Remote {
			t.Fatalf("Write after the peer stopped reading = %v, want *StreamError code 8 from the peer", werr)
		}
		// An application close reaches the peer's handler as a *CloseError.
		if err := c.Close(0x55, "bye"); err != nil {
			t.Fatal(err)
		}
		select {
		case cause := <-causes:
			ce, ok := errors.AsType[*CloseError](cause)
			if !ok || ce.Code != 0x55 || ce.Reason != "bye" || !ce.Remote {
				t.Fatalf("peer's connection cause = %v, want *CloseError code 0x55 reason bye from the peer", cause)
			}
			noFork(t, cause)
		case <-ctx.Done():
			t.Fatal("peer's handler never saw the close")
		}
		wantCloseCause(t, ctx, c, 0x55, "bye", false)
	})

	t.Run("datagrams", func(t *testing.T) {
		c := rig.mustDial(t, ctx, reset)
		defer func() { _ = c.Close(reset.CloseCode, "done") }()
		err := c.SendDatagram(make([]byte, 4000))
		noFork(t, err)
		if tl, ok := errors.AsType[*DatagramTooLargeError](err); !ok || tl.MaxPayload <= 0 || tl.MaxPayload >= 4000 {
			t.Fatalf("oversize SendDatagram = %v, want *DatagramTooLargeError with the path limit", err)
		}
		d := routerDial(rig.pin, reset)
		d.Policy.Datagrams = false
		off, err := rig.dialer.Dial(ctx, rig.host.PublicKey(), d)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = off.Close(reset.CloseCode, "done") }()
		if err := off.SendDatagram([]byte("x")); !errors.Is(err, ErrNoDatagrams) {
			t.Fatalf("SendDatagram without datagrams = %v, want ErrNoDatagrams", err)
		}
	})

	t.Run("idle timeout", func(t *testing.T) {
		d := routerDial(rig.pin, reset)
		d.Policy.IdleTimeout = 300 * time.Millisecond
		d.Policy.KeepAlive = 0
		c, err := rig.dialer.Dial(ctx, rig.host.PublicKey(), d)
		if err != nil {
			t.Fatal(err)
		}
		if cause := connCause(t, ctx, c); !errors.Is(cause, ErrIdleTimeout) {
			t.Fatalf("idle connection cause = %v, want ErrIdleTimeout", cause)
		} else if !errors.Is(cause, net.ErrClosed) {
			t.Fatalf("idle connection cause %v does not match net.ErrClosed", cause)
		}
	})
}

// A stream that passes its deadline returns an error that still matches
// os.ErrDeadlineExceeded and reports Timeout, so callers that test for a
// timeout keep working, and holds no fork type.
func TestErrorTranslationStreamDeadline(t *testing.T) {
	rig := newRig(t, rigOpts{})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	c := rig.mustDial(t, ctx, echoProto)
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err = s.Read(make([]byte, 1))
	if bad := forkTypesIn(err); len(bad) > 0 {
		t.Fatalf("error %v holds fork types %v", err, bad)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read past its deadline = %v, want an error matching os.ErrDeadlineExceeded", err)
	}
	if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
		t.Fatalf("Read past its deadline = %v, want a net.Error that reports Timeout", err)
	}
}

// pinVerifier refuses a pin that is not a base64 SHA-256 digest before any
// connection exists, and holds a connection to the pinned key: a peer with no
// certificate or another key fails the handshake.
func TestPinVerifier(t *testing.T) {
	cert := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("trusted public key")}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	good := base64.StdEncoding.EncodeToString(sum[:])
	for _, row := range []struct {
		name, pin string
		certs     []*x509.Certificate
		badPin    bool // pinVerifier refuses the pin itself
		refuses   bool // the verification refuses the connection
	}{
		{name: "matching", pin: good, certs: []*x509.Certificate{cert}},
		{name: "mismatch", pin: base64.StdEncoding.EncodeToString(make([]byte, sha256.Size)), certs: []*x509.Certificate{cert}, refuses: true},
		{name: "malformed", pin: "!", certs: []*x509.Certificate{cert}, badPin: true},
		{name: "trailing_garbage", pin: good + "!!!!", certs: []*x509.Certificate{cert}, badPin: true},
		{name: "short", pin: "YQ==", certs: []*x509.Certificate{cert}, badPin: true},
		{name: "absent_certificate", pin: good, refuses: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			verify, err := pinVerifier(row.pin)
			if (err != nil) != row.badPin {
				t.Fatalf("pinVerifier(%q) error = %v, want an error: %t", row.pin, err, row.badPin)
			}
			if row.badPin {
				return
			}
			if err := verify(tls.ConnectionState{PeerCertificates: row.certs}); (err != nil) != row.refuses || errors.Is(err, ErrPinMismatch) != row.refuses {
				t.Fatalf("verification error = %v, want ErrPinMismatch: %t", err, row.refuses)
			}
		})
	}
}

// The name of a refused key survives the QUIC layer of a real handshake.
func TestDialReportsPinMismatch(t *testing.T) {
	rig := newRig(t, rigOpts{})
	mustHandle(t, rig.host, echoProto, holdHandler)
	other := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	c, err := rig.dialer.Dial(routerCtx(t), rig.host.PublicKey(), routerDial(other, echoProto))
	if err == nil {
		_ = c.Close(echoProto.CloseCode, "done")
	}
	if !errors.Is(err, ErrPinMismatch) || !errors.Is(err, ErrTransport) {
		t.Fatalf("Dial with another key's pin = %v, want ErrPinMismatch and ErrTransport", err)
	}
	if bad := forkTypesIn(err); len(bad) > 0 {
		t.Fatalf("error %v holds fork types %v", err, bad)
	}
}
