// Command peerhttp3 runs a server or a timed client over a static peer graph.
// A throughput run downloads from the server's /bench handler and a range run
// requests a file, both over HTTP/3.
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
	"math"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

var (
	errPathChanged = errors.New("path changed during the download")
	errTimeUp      = errors.New("download time is up")
)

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
	flag.StringVar(&o.loss, "loss", string(engine.LossAutomatic), "automatic, or the deprecated both, no_lower, loss_thresh or off")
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
	p := engine.DefaultDialPolicy()
	if o.role == "server" {
		p = engine.DefaultAcceptPolicy()
	} else {
		p.MaxStreamReceiveWindow = o.window
		if o.window == 0 {
			p.InitialStreamReceiveWindow = 0
		}
	}
	p.Loss = engine.LossProfile(o.loss) //nolint:staticcheck // --loss still takes the deprecated profiles until a later release removes them
	if err := p.Validate(); err != nil {
		return err
	}
	if o.loss != "" && o.loss != string(engine.LossAutomatic) {
		fmt.Fprintf(os.Stderr, "warning: --loss %s is deprecated and a later release removes it; leave --loss unset\n", o.loss)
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
		// The protocol is registered before the peer's lease exists, so no
		// admitted connection can find it missing.
		s, err := peerhttp3.NewServer(e, peerhttp3.H3(), routes(o.media))
		if err != nil {
			return err
		}
		defer func() { _ = s.Close() }()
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
	tr := &peerhttp3.Transport{Engine: e, Policy: p, Resolve: func(host string) (protocol.NodeKey, string, bool) {
		return peer.NodeKey, peer.Pin, host == "peer.invalid"
	}}
	defer func() { _ = tr.Close() }()
	if o.mode == "range" {
		return rangeTransfer(setup, o, e, peer.NodeKey, tr)
	}
	return throughput(setup, o, e, peer.NodeKey, tr)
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

// routes serves the file at media with range support at /media, and the bench
// payload at /bench.
func routes(media string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /bench", benchHandler())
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

// benchHandler sends as many random bytes as the query's bytes asks for, or
// fewer if the client ends the request first.
func benchHandler() http.HandlerFunc {
	block := make([]byte, 64<<10)
	_, _ = rand.Read(block) // never fails since Go 1.24
	return func(w http.ResponseWriter, r *http.Request) {
		left, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if err != nil || left <= 0 {
			http.Error(w, "bytes must be a positive number", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		for left > 0 {
			n, err := w.Write(block[:min(int64(len(block)), left)])
			if err != nil {
				return
			}
			left -= int64(n)
		}
	}
}

// throughput downloads /bench on one connection and reports what the client
// counted. An exact transfer of o.bytes follows an unmeasured download of
// o.warmupBytes; a timed one of o.duration follows an unmeasured one of
// o.warmup. The measured download fails if the peer's path changes during it,
// since its bytes no longer belong to one path. A path change during the warm-up
// only shortens the warm-up.
func throughput(ctx context.Context, o options, e *engine.Engine, k protocol.NodeKey, tr http.RoundTripper) error {
	size, warmSize, warmTime := o.bytes, o.warmupBytes, time.Duration(0)
	if o.duration > 0 {
		// A timed run has no byte limit: its time ends each download.
		size, warmSize, warmTime = math.MaxInt64, math.MaxInt64, o.warmup
		if o.warmup == 0 {
			warmSize = 0
		}
	}
	if warmSize > 0 {
		if _, _, err := download(ctx, e, k, tr, warmSize, warmTime); err != nil && !errors.Is(err, errPathChanged) {
			return fmt.Errorf("warm-up: %w", err)
		}
	}
	count, elapsed, err := download(ctx, e, k, tr, size, o.duration)
	if err != nil {
		return err
	}
	return summarize(e, k, count, elapsed)
}

// download is fetch on one path of the peer k: it ends at once with
// errPathChanged if that path changes.
func download(ctx context.Context, e *engine.Engine, k protocol.NodeKey, tr http.RoundTripper, size int64, d time.Duration) (int64, time.Duration, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// The watch starts before the epoch is read, so no change falls between.
	events := e.WatchLinks(ctx)
	epoch := e.Link(k).Epoch
	go func() {
		for ev := range events {
			if ev.Peer == k && ev.Epoch != epoch {
				cancel(errPathChanged)
				return
			}
		}
	}()
	count, elapsed, err := fetch(ctx, cancel, tr, size, d)
	if e.Link(k).Epoch != epoch {
		err = errPathChanged
	}
	return count, elapsed, err
}

// fetch reads size bytes of /bench, and fails if fewer arrive. A positive d ends
// the transfer normally, with what arrived, d after the response headers; cancel
// ends ctx for it. It returns the bytes it counted and the time from the first
// of them to the last.
func fetch(ctx context.Context, cancel context.CancelCauseFunc, tr http.RoundTripper, size int64, d time.Duration) (int64, time.Duration, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://peer.invalid/bench?bytes="+strconv.FormatInt(size, 10), nil)
	if err != nil {
		return 0, 0, err
	}
	res, err := tr.RoundTrip(r)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return 0, 0, fmt.Errorf("HTTP status %d", res.StatusCode)
	}
	if d > 0 {
		timer := time.AfterFunc(d, func() { cancel(errTimeUp) })
		defer timer.Stop()
	}
	var count int64
	var first, last time.Time
	buf := make([]byte, 32<<10)
	for {
		n, err := res.Body.Read(buf)
		if n > 0 {
			last = time.Now()
			if count == 0 {
				first = last
			}
			count += int64(n)
		}
		if err == nil {
			continue
		}
		timeUp := errors.Is(context.Cause(ctx), errTimeUp) && count > 0
		switch {
		case timeUp, errors.Is(err, io.EOF) && count == size:
			err = nil
		case errors.Is(err, io.EOF):
			err = fmt.Errorf("received %d bytes, want %d", count, size)
		}
		return count, last.Sub(first), err
	}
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
