// Command peerhttp3 runs a server or a timed client over a static peer graph.
// A throughput run downloads through the peer services of engine/peersvc; a
// range run requests a file over HTTP/3.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
	"github.com/darthShadow/shunpike/engine/peersvc"
)

// The server's test budget. The command runs between two peers that lease
// each other, so a client may ask for any transfer a run needs. The limits only
// keep a request in range, and run checks the client's flags against them.
const (
	maxTestBytes = 1 << 50
	maxTestTime  = time.Hour
	// busySettle is how long a measured download after a path-changed warm-up
	// retries a busy refusal, and busyRetry the pause between tries. The
	// responder frees the slot within its one second of write grace.
	busySettle = 3 * time.Second
	busyRetry  = 50 * time.Millisecond
)

var testBudget = peersvc.Budget{
	Bytes:         1 << 60,
	Window:        24 * time.Hour,
	MaxBytes:      maxTestBytes,
	MaxTime:       maxTestTime,
	MaxConcurrent: 1024,
}

type identity struct {
	protocol.Registration
	Pin string `json:"pin"`
}

type options struct {
	role, mode, private, peerKey, peerDisco, endpoints, peerFile, readyFile, advertise, pin, pinFile, media, path, loss string
	port                                                                                                                uint
	gso                                                                                                                 bool
	window                                                                                                              uint64
	bytes, warmupBytes                                                                                                  int64
	duration, warmup, timeout, waitDirect                                                                               time.Duration
}

func main() {
	var o options
	flag.StringVar(&o.role, "role", "client", "server or client")
	flag.StringVar(&o.mode, "mode", "throughput", "throughput or range")
	flag.StringVar(&o.private, "private-key", "", "optional 32-byte private scalar as hex")
	flag.UintVar(&o.port, "udp-port", 0, "fixed UDP port; 0 selects an available port")
	flag.StringVar(&o.peerKey, "peer-key", "", "canonical peer node key")
	flag.StringVar(&o.peerDisco, "peer-disco-key", "", "canonical peer discovery key")
	flag.StringVar(&o.endpoints, "peer-endpoints", "", "comma-separated peer IP:port endpoints")
	flag.StringVar(&o.peerFile, "peer-file", "", "read the peer's ready JSON after publishing this peer's identity")
	flag.StringVar(&o.readyFile, "ready-file", "", "write this peer's identity JSON here before waiting for its peer")
	flag.StringVar(&o.advertise, "advertise", "", "advertised IP:port; default is loopback and the bound port")
	flag.StringVar(&o.pin, "pin", "", "trusted server SPKI SHA-256 pin in base64")
	flag.StringVar(&o.pinFile, "quic-pin-file", "", "server writes its public pin; client reads the trusted pin")
	flag.StringVar(&o.media, "media", "", "file served at /media with range support")
	flag.StringVar(&o.path, "path", "/media", "range request path")
	flag.StringVar(&o.loss, "loss", "both", "both, no_lower, loss_thresh, or off")
	flag.BoolVar(&o.gso, "gso", true, "send paced datagram trains together")
	flag.BoolVar(&o.gso, "direct-gso", true, "alias for --gso")
	flag.Uint64Var(&o.window, "window", 128<<20, "maximum client stream receive window in bytes")
	flag.Uint64Var(&o.window, "quic-max-stream-window", 128<<20, "alias for --window")
	flag.Int64Var(&o.bytes, "bytes", 512<<20, "payload bytes for an exact transfer")
	flag.Int64Var(&o.warmupBytes, "warmup-bytes", 8<<20, "unmeasured bytes before an exact transfer")
	flag.DurationVar(&o.duration, "duration", 0, "measurement duration after warm-up; 0 selects exact bytes")
	flag.DurationVar(&o.warmup, "warmup-duration", 5*time.Second, "unmeasured duration on the same connection")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "total timeout for peer setup and transfer")
	flag.DurationVar(&o.waitDirect, "wait-direct", 0, "wait for an observed direct path; 0 disables")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, o options) error {
	if (o.role != "server" && o.role != "client") || (o.mode != "throughput" && o.mode != "range") || o.port > 65535 || o.timeout <= 0 || o.duration < 0 || o.warmup < 0 || o.waitDirect < 0 || o.bytes <= 0 || o.warmupBytes < 0 {
		return errors.New("invalid role, mode, port, duration or byte count")
	}
	if o.mode == "throughput" && (o.bytes > maxTestBytes || o.warmupBytes > maxTestBytes || o.duration > maxTestTime || o.warmup > maxTestTime) {
		return fmt.Errorf("a throughput transfer takes at most %d bytes and %v", int64(maxTestBytes), maxTestTime)
	}
	p := engine.DefaultDialPolicy()
	if o.role == "server" {
		p = engine.DefaultAcceptPolicy()
	} else {
		p.MaxStreamReceiveWindow = o.window
		if o.window == 0 {
			p.InitialStreamReceiveWindow = 0
		}
	}
	p.Loss = engine.LossProfile(o.loss)
	if err := p.Validate(); err != nil {
		return err
	}
	var scalar [32]byte
	if o.private == "" {
		if _, err := rand.Read(scalar[:]); err != nil {
			return err
		}
	} else {
		b, err := hex.DecodeString(o.private)
		if err != nil || len(b) != len(scalar) {
			return errors.New("private key must contain 32 hex-encoded bytes")
		}
		copy(scalar[:], b)
	}
	cfg := engine.Config{PrivateKey: engine.NodePrivateFromBytes(scalar), Port: uint16(o.port), GSO: o.gso, StaticNetwork: true}
	var pin string
	if o.role == "server" {
		var tc *tls.Config
		var err error
		tc, pin, err = serverIdentity()
		if err != nil {
			return err
		}
		cfg.Serve = &engine.ServeConfig{TLS: tc, Policy: p}
	}
	e, err := engine.New(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = e.Close() }()
	if o.role == "server" {
		if o.pinFile != "" {
			if err := os.WriteFile(o.pinFile, []byte(pin+"\n"), 0600); err != nil {
				return err
			}
		}
		// Both protocols are registered before the peer's lease exists, so no
		// admitted connection can find one missing.
		s, err := peerhttp3.NewServer(e, peerhttp3.H3(), mediaHandler(o.media))
		if err != nil {
			return err
		}
		defer func() { _ = s.Close() }()
		responder, err := peersvc.NewResponder(e, peersvc.Options{Budget: testBudget})
		if err != nil {
			return err
		}
		svc, err := responder.Serve()
		if err != nil {
			return err
		}
		defer func() { _ = svc.Close() }()
	}
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), e.LocalPort())
	if o.advertise != "" {
		ep, err = netip.ParseAddrPort(o.advertise)
		if err != nil {
			return err
		}
	}
	self := identity{Registration: protocol.Registration{NodeKey: e.PublicKey(), DiscoKey: e.DiscoKey(), Endpoints: []netip.AddrPort{ep}}, Pin: pin}
	encoded, err := json.Marshal(self)
	if err != nil {
		return err
	}
	if o.readyFile != "" {
		ready, err := os.CreateTemp(filepath.Dir(o.readyFile), ".peer-identity-")
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(ready.Name()) }()
		_, writeErr := ready.Write(append(encoded, '\n'))
		if err := errors.Join(writeErr, ready.Close()); err != nil {
			return err
		}
		if err := os.Rename(ready.Name(), o.readyFile); err != nil {
			return err
		}
	}
	fmt.Fprintln(os.Stderr, string(encoded))
	setup, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	peer, err := readPeer(setup, o)
	if err != nil {
		return err
	}
	if err := e.SetPeers([]engine.Peer{{NodeKey: peer.NodeKey, DiscoKey: peer.DiscoKey, Endpoints: peer.Endpoints, Expires: time.Now().Add(24 * time.Hour)}}); err != nil {
		return err
	}
	if o.role == "server" {
		// The server runs until interrupted; the deferred Close ends the
		// requests in flight, then the engine closes.
		<-ctx.Done()
		return nil
	}
	if o.pin != "" {
		peer.Pin = o.pin
	}
	if o.pinFile != "" {
		b, err := os.ReadFile(o.pinFile)
		if err != nil {
			return err
		}
		peer.Pin = strings.TrimSpace(string(b))
	}
	if peer.Pin == "" {
		return errors.New("trusted peer pin required")
	}
	if o.waitDirect > 0 {
		if err := waitDirect(setup, e, peer.NodeKey, o.waitDirect); err != nil {
			return err
		}
	}
	if o.mode == "range" {
		tr := &peerhttp3.Transport{Engine: e, Policy: p, Resolve: func(host string) (protocol.NodeKey, string, bool) {
			return peer.NodeKey, peer.Pin, host == "peer.invalid"
		}}
		defer func() { _ = tr.Close() }()
		return rangeTransfer(setup, o, e, peer.NodeKey, tr)
	}
	c, err := peersvc.Dial(e, peer.NodeKey, peer.Pin, p)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return throughput(setup, o, e, peer.NodeKey, c)
}

// waitDirect returns when the peer's path is direct, or the context or d ends
// first. The watch starts before the first read, so a path that turns direct
// between the two is not missed.
func waitDirect(ctx context.Context, e *engine.Engine, k protocol.NodeKey, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	events := e.WatchLinks(ctx)
	for e.Path(k).Class != engine.PathDirect {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-events:
			if !ok {
				if err := ctx.Err(); err != nil {
					return err
				}
				return errors.New("engine closed while waiting for a direct path")
			}
		}
	}
	return nil
}

func readPeer(ctx context.Context, o options) (identity, error) {
	var p identity
	if o.peerFile != "" {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			b, err := os.ReadFile(o.peerFile)
			if err == nil {
				if err := json.Unmarshal(b, &p); err != nil {
					return p, err
				}
				return p, p.Validate()
			}
			if !errors.Is(err, os.ErrNotExist) {
				return p, err
			}
			select {
			case <-ctx.Done():
				return p, ctx.Err()
			case <-tick.C:
			}
		}
	}
	if err := p.NodeKey.UnmarshalText([]byte(o.peerKey)); err != nil {
		return p, err
	}
	if err := p.DiscoKey.UnmarshalText([]byte(o.peerDisco)); err != nil {
		return p, err
	}
	for _, raw := range strings.Split(o.endpoints, ",") {
		ep, err := netip.ParseAddrPort(raw)
		if err != nil {
			return p, err
		}
		p.Endpoints = append(p.Endpoints, ep)
	}
	return p, p.Validate()
}

func serverIdentity() (*tls.Config, string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.invalid"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	if err != nil {
		return nil, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}, base64.StdEncoding.EncodeToString(sum[:]), nil
}

// mediaHandler serves the file at path with range support at /media.
func mediaHandler(media string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /media", func(w http.ResponseWriter, r *http.Request) {
		if media == "" {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(media)
		if err != nil {
			http.Error(w, "media unavailable", http.StatusNotFound)
			return
		}
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		if err != nil {
			http.Error(w, "media unavailable", http.StatusInternalServerError)
			return
		}
		http.ServeContent(w, r, info.Name(), info.ModTime(), f)
	})
	return mux
}

// throughput downloads through the peer services on one connection and reports
// what the client counted. An exact transfer of o.bytes follows an unmeasured
// download of o.warmupBytes; a timed one of o.duration follows an unmeasured
// one of o.warmup. The measured download fails if the peer's path changes during
// it, since its bytes no longer belong to one path. A path change during the
// warm-up only shortens the warm-up.
func throughput(ctx context.Context, o options, e *engine.Engine, k protocol.NodeKey, c *peersvc.Client) error {
	timed := o.duration > 0
	warm := peersvc.TestRequest{Bytes: o.warmupBytes, Time: maxTestTime}
	measured := peersvc.TestRequest{Bytes: o.bytes, Time: maxTestTime}
	if timed {
		warm = peersvc.TestRequest{Bytes: maxTestBytes, Time: o.warmup}
		measured = peersvc.TestRequest{Bytes: maxTestBytes, Time: o.duration}
	}
	var settling bool
	if (timed && o.warmup > 0) || (!timed && o.warmupBytes > 0) {
		_, err := c.Download(ctx, warm)
		settling = errors.Is(err, peersvc.ErrPathChanged)
		if err != nil && !settling {
			return fmt.Errorf("warm-up: %w", err)
		}
	}
	res, err := c.Download(ctx, measured)
	// A warm-up that stopped on a path change leaves the responder's test
	// running until the responder sees the cancel, and it runs one test at a
	// time for this client. The measured test then meets ErrBusy for a moment,
	// so it waits for the slot instead of failing the run.
	for end := time.Now().Add(busySettle); settling && errors.Is(err, peersvc.ErrBusy) && time.Now().Before(end); {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(busyRetry):
		}
		res, err = c.Download(ctx, measured)
	}
	if err != nil {
		return err
	}
	if !timed && res.Bytes != o.bytes {
		return fmt.Errorf("received %d bytes, want %d", res.Bytes, o.bytes)
	}
	return summarize(e, k, res.Bytes, res.Elapsed)
}

// rangeTransfer requests o.path with a byte range over HTTP/3 and reports what
// the client counted.
func rangeTransfer(ctx context.Context, o options, e *engine.Engine, k protocol.NodeKey, tr http.RoundTripper) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid"+o.path, nil)
	if err != nil {
		return err
	}
	r.Header.Set("Range", "bytes=10-15")
	res, err := tr.RoundTrip(r)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("HTTP status %d", res.StatusCode)
	}
	start := time.Now()
	count, err := io.Copy(io.Discard, res.Body)
	if err != nil {
		return err
	}
	return summarize(e, k, count, time.Since(start))
}

// summarize writes the run's JSON summary. A transfer that took no measurable
// time has goodput 0, since JSON has no infinity.
func summarize(e *engine.Engine, k protocol.NodeKey, count int64, elapsed time.Duration) error {
	seconds := elapsed.Seconds()
	var goodput float64
	if seconds > 0 {
		goodput = float64(count) * 8 / seconds / 1e6
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Bytes    int64             `json:"bytes"`
		Seconds  float64           `json:"seconds"`
		Goodput  float64           `json:"goodput_mbps"`
		Path     engine.PathStatus `json:"path"`
		Counters engine.Counters   `json:"counters"`
	}{count, seconds, goodput, e.Path(k), e.Counters()})
}
