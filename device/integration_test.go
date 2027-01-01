package device

import (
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
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/stun/stuntest"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/coordination/signaling"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
	"github.com/darthShadow/shunpike/internal/testcoord"
)

// hostTLS makes the host's HTTP/3 certificate and its pin.
func hostTLS(t *testing.T) (*tls.Config, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"host.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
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

// TestKnobChangeKeepsOneEngineAndBothReadsFinish runs a real host engine, a
// real coordination server and the real launch path. A read is held open, a
// host knob changes, and a second route opens: both finish on the one engine
// generation. A knob change that replaced the engine would close the
// connection the held read runs on and break it.
func TestKnobChangeKeepsOneEngineAndBothReadsFinish(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	secret := []byte("test secret")

	store := server.NewMemoryStore()
	srv, err := server.New(server.Options{Store: store, LeaseDuration: 10 * time.Second, RefreshInterval: 3 * time.Second, HoldTimeout: time.Second, ReconcileInterval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dir := server.NewDirectory(store, server.DirectoryOptions{RefreshInterval: time.Second})
	region, err := signaling.NewRegion(signaling.RegionOptions{Server: srv, Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = region.Close() })
	go func() { _ = srv.Run(ctx) }()
	go func() { _ = dir.Run(ctx) }()
	ts := httptest.NewTLSServer(testcoord.New(srv, region, secret))
	t.Cleanup(ts.Close)
	stunAddr, closeSTUN := stuntest.Serve(t)
	t.Cleanup(closeSTUN)

	// The host engine, fed the directory's devices as an embedding server does.
	hostPriv := engine.NodePrivateFromBytes(key.NewNode().Raw32())
	ready := make(chan struct{})
	tc, pin := hostTLS(t)
	hostEng, err := engine.New(ctx, engine.Config{
		PrivateKey: hostPriv, StaticNetwork: true, STUNServers: []string{stunAddr.String()},
		Serve: &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()},
		Signaling: &engine.Signaling{Dial: func(c context.Context, _ string) (net.Conn, error) {
			select {
			case <-ready:
			case <-c.Done():
				return nil, c.Err()
			}
			return region.DialLocal(ctx)
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hostEng.Close() })
	owner := server.NewHostOwner()
	if err := srv.ClaimHost(ctx, server.HostEntry{Label: "host", NodeKey: hostEng.PublicKey(), DiscoKey: hostEng.DiscoKey()}, "", owner); err != nil {
		t.Fatal(err)
	}
	publish := func() {
		reg, err := hostEng.Registration()
		if err != nil {
			return
		}
		_ = srv.PutHost(ctx, server.HostEntry{Label: "host", NodeKey: hostEng.PublicKey(), DiscoKey: hostEng.DiscoKey(), Endpoints: reg.Endpoints}, owner)
		for _, c := range reg.Confirmations {
			_ = srv.SetConfirmation(ctx, "host", owner, c)
		}
	}
	feed := func() {
		var peers []engine.Peer
		for _, p := range dir.Devices() {
			peers = append(peers, engine.Peer{NodeKey: p.NodeKey, DiscoKey: p.DiscoKey, Endpoints: p.Endpoints, Expires: p.Expires})
		}
		_ = hostEng.SetPeers(peers)
	}
	publish()
	close(ready)
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hostEng.RegistrationChanged():
				publish()
			case <-dir.Changed():
				feed()
			case <-tick.C:
				publish()
				feed()
			}
		}
	}()

	// The host's HTTP/3 server: one held body and one quick one.
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/hold", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "-second")
	})
	mux.HandleFunc("/quick", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "quick") })
	h3, err := peerhttp3.NewServer(hostEng, peerhttp3.H3(), mux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h3.Close() })

	// The device: the real launch path on a fixed network.
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	var launches atomic.Int32
	c, err := newClient(Config{}, clientOptions{
		tlsBase: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		budget: func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 40*time.Second)
		},
		launch: func(ctx context.Context, a launchArgs) (session, error) {
			launches.Add(1)
			return launchWith(ctx, a, func(cfg *engine.Config) {
				if cfg.GSO {
					t.Error("the core turned GSO on")
				}
				cfg.StaticNetwork = true
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	host := Host{Available: true, Origin: "https://host.test", CoordinationURL: ts.URL, NodeKey: hostEng.PublicKey(), TLSPin: pin, STUNServers: []string{stunAddr.String()}}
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
	if req.RequestID == "" {
		t.Fatalf("no credential request: %+v", c.Status().Actions)
	}
	var devKey protocol.NodeKey
	if err := devKey.UnmarshalText([]byte(req.NodeKey)); err != nil {
		t.Fatal(err)
	}
	ref := server.DeviceRef{Account: "account", Device: "phone"}
	expires := time.Now().Add(time.Hour)
	if _, err := srv.Enroll(ctx, ref, devKey, nil, nil, expires); err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{testcoord.Header: {testcoord.Sign(secret, server.Principal{Ref: ref, NodeKey: devKey, Expires: expires})}}
	if err := c.SetCredential(req.RequestID, hdr, expires); err != nil {
		t.Fatal(err)
	}

	urls, err := c.openRoute(Route{ID: "hold", Wait: true, Resources: []Resource{{Path: "/hold"}}})
	if err != nil {
		t.Fatalf("OpenRoute(hold): %v", err)
	}
	client := &http.Client{Timeout: 60 * time.Second}
	held, err := client.Get(urls[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Body.Close() }()
	first := make([]byte, len("first"))
	if _, err := io.ReadFull(held.Body, first); err != nil || string(first) != "first" {
		t.Fatalf("held read: %q, %v", first, err)
	}

	// A knob change with the read open applies to later dials and keeps the engine.
	changed := host
	v := !policyFor(host).ACKDecimation
	changed.ACKDecimation = &v
	if err := c.SetHost(changed); err != nil {
		t.Fatal(err)
	}

	quickURLs, err := c.openRoute(Route{ID: "quick", Wait: true, Resources: []Resource{{Path: "/quick"}}})
	if err != nil {
		t.Fatalf("OpenRoute(quick): %v", err)
	}
	quick, err := client.Get(quickURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quick.Body)
	_ = quick.Body.Close()
	if err != nil || string(body) != "quick" {
		t.Fatalf("second route: %q, %v", body, err)
	}

	close(release)
	rest, err := io.ReadAll(held.Body)
	if err != nil || string(rest) != "-second" {
		t.Fatalf("held read finished with %q, %v", rest, err)
	}
	if n := launches.Load(); n != 1 {
		t.Fatalf("engine generations = %d, want 1", n)
	}
	// The real socket's grant reaches the status, with no logger set. Windows
	// reports none: the fork asks only a Unix kernel.
	if n := c.Status().ReceiveBufferBytes; n <= 0 && runtime.GOOS != "windows" {
		t.Fatalf("Status().ReceiveBufferBytes = %d, want the socket's receive buffer", n)
	}
}
