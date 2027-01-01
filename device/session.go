package device

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// session is one running engine generation: the engine, the one HTTP/3
// transport over its packet connection, and what it needs to run coordination.
// The warm controller starts and closes it; nothing else does.
type session interface {
	warm.Session
	// Path returns the observed path to the host.
	Path(host protocol.NodeKey) engine.PathStatus
	// Ready waits for direct evidence in both directions.
	Ready(ctx context.Context, host protocol.NodeKey) error
	// Coordinate runs coordination for this engine until ctx ends.
	Coordinate(ctx context.Context, o coordclient.Options) error
	// NetworkChanged tells the engine to read the network again. It also
	// forgets a local-network denial.
	NetworkChanged()
	// LocalNetworkDenied reports whether the OS denied a send to a
	// local-network address since the last NetworkChanged.
	LocalNetworkDenied() bool
	// ReceiveBufferBytes is the engine's granted receive buffer, 0 if unknown.
	ReceiveBufferBytes() int
	// RoundTripper carries upstream requests over the engine.
	RoundTripper() http.RoundTripper
	// Engine is the engine itself, which speed tests dial and watch.
	Engine() *engine.Engine
	// SetPolicy applies a policy to connections dialed from now on.
	SetPolicy(p engine.Policy) error
}

// launchArgs is what a new engine generation is built from.
type launchArgs struct {
	host   Host
	key    engine.NodePrivate
	policy engine.Policy
	// headers returns the signaling headers and the coordination generation they
	// were read under; status reports a signaling status of that generation.
	headers func(context.Context) (http.Header, int64, error)
	status  func(gen int64, op string, code int, retryAfter time.Duration)
	tls     func(host string) *tls.Config
	log     *slog.Logger
}

type launchFunc func(ctx context.Context, a launchArgs) (session, error)

var errNoHost = errors.New("no host available")

// liveSession is the real session.
type liveSession struct {
	eng  *engine.Engine
	tr   *peerhttp3.Transport
	host protocol.NodeKey
}

// launchLive starts an engine and its transport. Signaling is dialed with the
// trust of the URL's own host, so a regional signaling host that differs from
// the coordination host is verified for its own name.
func launchLive(ctx context.Context, a launchArgs) (session, error) {
	return launchWith(ctx, a, nil)
}

// launchWith is launchLive with a hook that adjusts the engine's configuration
// before it starts; tests use it to run on a fixed network.
func launchWith(ctx context.Context, a launchArgs, tune func(*engine.Config)) (session, error) {
	origin, err := url.Parse(a.host.Origin)
	if err != nil || origin.Hostname() == "" {
		return nil, errNoHost
	}
	dial := func(ctx context.Context, rawURL string) (net.Conn, error) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, errors.New("signaling URL does not parse")
		}
		// The generation is read with the headers of this dial and rides back with
		// its status.
		var gen atomic.Int64
		headers := func(ctx context.Context) (http.Header, error) {
			h, g, err := a.headers(ctx)
			gen.Store(g)
			return h, err
		}
		status := func(code int, retryAfter time.Duration) { a.status(gen.Load(), "signal", code, retryAfter) }
		return engine.WebSocketDialerWithStatus(a.tls(u.Hostname()), headers, status)(ctx, rawURL)
	}
	cfg := engine.Config{
		PrivateKey:  a.key,
		Logger:      a.log,
		STUNServers: a.host.STUNServers,
		Signaling:   &engine.Signaling{RegionID: 0, Dial: dial},
	}
	if tune != nil {
		tune(&cfg)
	}
	eng, err := engine.New(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("start engine: %w", err)
	}
	hostName, hostKey, pin := origin.Hostname(), a.host.NodeKey, a.host.TLSPin
	tr := &peerhttp3.Transport{Engine: eng, Policy: a.policy, Resolve: func(h string) (protocol.NodeKey, string, bool) {
		return hostKey, pin, h == hostName
	}}
	return &liveSession{eng: eng, tr: tr, host: hostKey}, nil
}

func (s *liveSession) Path(k protocol.NodeKey) engine.PathStatus { return s.eng.Path(k) }

func (s *liveSession) Ready(ctx context.Context, k protocol.NodeKey) error {
	return s.eng.Ready(ctx, k)
}

func (s *liveSession) Coordinate(ctx context.Context, o coordclient.Options) error {
	return coordclient.Run(ctx, o, s.eng)
}

func (s *liveSession) NetworkChanged() { s.eng.NetworkChanged() }

func (s *liveSession) LocalNetworkDenied() bool { return s.eng.LocalNetworkDenied() }

func (s *liveSession) Rebind() { s.eng.Rebind() }

func (s *liveSession) RoundTripper() http.RoundTripper { return s.tr }

func (s *liveSession) Engine() *engine.Engine { return s.eng }

func (s *liveSession) ReceiveBufferBytes() int { return s.eng.ReceiveBufferBytes() }

func (s *liveSession) SetPolicy(p engine.Policy) error { return s.tr.SetPolicy(p) }

func (s *liveSession) CloseIdle() { s.tr.CloseIdleConnections() }

func (s *liveSession) Confirmed() bool { return s.eng.Path(s.host).Class == engine.PathDirect }

// Close closes the transport first, so no request is left on a closed engine.
func (s *liveSession) Close() error {
	return errors.Join(s.tr.Close(), s.eng.Close())
}

// policyFor builds the transport policy a host's knobs ask for.
func policyFor(h Host) engine.Policy {
	p := engine.DefaultDialPolicy()
	if h.ACKDecimation != nil {
		p.ACKDecimation = *h.ACKDecimation
	}
	if h.ReceiveWindowMiB != 0 {
		p.MaxStreamReceiveWindow = uint64(h.ReceiveWindowMiB) << 20
		p.InitialStreamReceiveWindow = min(p.InitialStreamReceiveWindow, p.MaxStreamReceiveWindow)
	}
	return p
}
