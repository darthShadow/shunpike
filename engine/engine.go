package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"go4.org/mem"
	_ "tailscale.com/feature/portmapper"
	"tailscale.com/health"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// NodePrivate holds a clamped X25519 scalar. Its zero value is unconfigured.
type NodePrivate struct{ scalar key.NodePrivate }

// NodePrivateFromBytes accepts any bytes and clamps them as RFC 7748 specifies.
func NodePrivateFromBytes(b [32]byte) NodePrivate {
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	scalar, err := key.ParseNodePrivateUntyped(mem.S(hex.EncodeToString(b[:])))
	if err != nil {
		panic(err)
	}
	return NodePrivate{scalar: scalar}
}

func (k NodePrivate) private() key.NodePrivate { return k.scalar }

// Public returns the public identity; an unconfigured private key returns zero.
func (k NodePrivate) Public() protocol.NodeKey {
	if k.scalar.IsZero() {
		return protocol.NodeKey{}
	}
	return nodeKey(k.private().Public())
}

func nodePublic(k protocol.NodeKey) key.NodePublic    { return key.NodePublicFromRaw32(mem.B(k[:])) }
func discoPublic(k protocol.DiscoKey) key.DiscoPublic { return key.DiscoPublicFromRaw32(mem.B(k[:])) }

// Signaling supplies the only connection path to the engine's home region.
// Dial receives an empty URL until a listed region supplies one.
type Signaling struct {
	RegionID int
	Dial     func(ctx context.Context, url string) (net.Conn, error)
}

// Config controls one engine. A zero Port requests an ephemeral UDP port.
// Nil RelayedDataAllowed denies all relayed data. The engine may call
// RelayedDataAllowed while it holds its own locks, and while magicsock holds its
// Conn lock, so it must not call the engine or magicsock. StaticNetwork
// disables mapping.
type Config struct {
	PrivateKey         NodePrivate
	Port               uint16
	Logger             *slog.Logger
	Signaling          *Signaling
	Regions            []protocol.Region
	STUNServers        []string
	PortMapping        bool
	GSO                bool
	RelayedDataAllowed func(peer protocol.NodeKey) bool
	StaticNetwork      bool
	// PacketPermitDeadline, when set, returns the instant the engine's permission
	// to exchange packets with peers ends; a zero or past instant means it has
	// ended. The engine reads it before each probe, on each pong, confirmation
	// read, peer update and lease check, and again at the instant it returned, so
	// a later instant extends the permission. Once it has ended the engine
	// removes every peer, so magicsock sends and accepts no discovery for them,
	// and it records no confirmation and installs no later peer until Close.
	// Until the expiry loop has removed the peers, magicsock can still answer a
	// ping already in flight: one timer firing and one peer update, or up to one
	// 500 ms probe round when PacketPermitDeadline ends without moving its
	// instant. The engine may call PacketPermitDeadline while it holds its own
	// locks, and while magicsock holds its Conn and endpoint locks (inside the
	// direct-path callback), so it must not call the engine or magicsock.
	// Nil sets no limit.
	PacketPermitDeadline func() time.Time
	// Serve, when set, makes the engine accept QUIC connections for the
	// protocols registered with Handle. Nil: the engine only dials.
	Serve *ServeConfig
	// TestOnlyPacketListener, when set, opens the engine's UDP sockets instead of
	// the operating system, so a test can run it on a simulated network. It also
	// turns off the don't-fragment control, which needs a real socket. Only tests
	// set it.
	TestOnlyPacketListener PacketListener
}

// Validate refuses an unconfigured key, missing dialer, malformed servers or
// regions, and a Serve that cannot serve: no TLS configuration, an invalid
// accept policy, a policy that sets BlockReceiveQueue, or a negative
// MaxConnsPerPeer.
func (c Config) Validate() error {
	if c.PrivateKey.scalar.IsZero() {
		return errors.New("node private key required")
	}
	if c.Signaling != nil && (c.Signaling.Dial == nil || c.Signaling.RegionID < 0) {
		return errors.New("signaling requires a nonnegative region and dialer")
	}
	if c.Serve != nil {
		if err := c.Serve.validate(); err != nil {
			return err
		}
	}
	if len(c.STUNServers) > 0 {
		if _, err := stunMap(c.STUNServers); err != nil {
			return err
		}
	}
	return validateRegions(c.Regions)
}

type discoConn interface {
	Ping(tailcfg.NodeView, *ipnstate.PingResult, int, func(*ipnstate.PingResult))
	DiscoPublicKey() key.DiscoPublic
	UpdateStatus(*ipnstate.StatusBuilder)
}

// directDiscovery is what the engine has seen of one peer's direct path. minRTT
// is the lowest direct pong round trip from rttAt, the endpoint it was measured
// on; zero means unset.
type directDiscovery struct {
	first, direct time.Time
	minRTT        time.Duration
	rttAt         netip.AddrPort
}

// directPath is the one direct path magicsock last published for a peer and the
// engine accepted. It is the only source of path truth: Path, Registration and
// LiveConfirmations read it, and only while it is live (see liveDirectLocked).
// validUntil is absolute as magicsock pushed it, and zero means none. pushedAt and
// lastPong are the wall time of the last direct push; a hold moves neither.
type directPath struct {
	addr       netip.AddrPort
	disco      key.DiscoPublic
	validUntil mono.Time
	pushedAt   time.Time
	lastPong   time.Time
}

// Engine owns one magicsock bind, its shared packet adapter and the one QUIC
// endpoint over it. Close releases them.
type Engine struct {
	config  Config
	private NodePrivate
	magic   *magicsock.Conn
	disco   discoConn
	packets *packetConn
	// packetsPtr is packets, set before the network comes up, for callbacks
	// that magicsock makes from its own goroutines.
	packetsPtr      atomic.Pointer[packetConn]
	bus             *eventbus.Bus
	health          *health.Tracker
	monitor         *netmon.Monitor
	unregister      func()
	ctx             context.Context
	cancel          context.CancelFunc
	workers         sync.WaitGroup
	mu              sync.RWMutex // never held while calling into magicsock; see directPathPublished
	applyMu         sync.Mutex
	peers           map[key.NodePublic]tailcfg.NodeView
	peerConfig      map[key.NodePublic]Peer
	paths           map[key.NodePublic]directPath
	discovery       map[key.NodePublic]directDiscovery
	links           linkState // path epochs, relay-refusal marks and watchers; see link.go
	rttGen          uint64    // advances when the socket rebinds; a probe from an older one reports no RTT
	regions         []protocol.Region
	regionIDs       map[int]tailcfg.DERPRegionID
	endpointChanged chan struct{}
	probeChanged    chan struct{}
	leaseChanged    chan struct{}
	endpoints       []tailcfg.Endpoint
	lastPort        uint16
	portDriftLogged bool
	timerWake       func() // observes deadline firings in clock-controlled tests
	permitEnded     atomic.Bool
	once            sync.Once
	closed          bool
	closeErr        error

	// The QUIC endpoint. transport is created in New when Config.Serve is set
	// and at the first Dial otherwise; listener exists only with Serve. They
	// and the fields below are guarded by mu.
	transport *quic.Transport
	listener  *quic.Listener
	protocols map[string]*protocolEntry
	// peerConns is the registry of admitted connections by peer; connCount is
	// their number. handshaking counts each peer's handshakes in flight.
	peerConns   map[key.NodePublic]map[ConnID]*Conn
	connCount   int
	handshaking map[key.NodePublic]int
	nextConnID  ConnID
	// draining is set when Shutdown starts, and drainingCh closes with it.
	// drained closes once the engine is draining or closed and the registry
	// is empty.
	draining      bool
	drainingCh    chan struct{}
	drained       chan struct{}
	drainedClosed bool
	// handlers tracks the goroutines running protocol handlers, apart from
	// workers, which tracks the engine's own loops.
	handlers sync.WaitGroup
}

// New validates c and opens ordinary UDP sockets. It returns ErrPortUnavailable
// if the configured fixed port is unavailable, releasing all partial resources.
func New(ctx context.Context, c Config) (_ *Engine, retErr error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	netns.SetEnabled(false)
	ctx, cancel := context.WithCancel(ctx)
	c.Regions = append([]protocol.Region(nil), c.Regions...)
	c.STUNServers = append([]string(nil), c.STUNServers...)
	if c.Signaling != nil {
		s := *c.Signaling
		c.Signaling = &s
	}
	if c.Serve != nil {
		s := *c.Serve
		c.Serve = &s
	}
	e := newEngineState(c)
	e.ctx, e.cancel, e.bus = ctx, cancel, eventbus.New()
	defer func() {
		if retErr != nil {
			_ = e.Close()
		}
	}()
	logf := probeLogf(ctx, c.Logger)
	e.health = health.NewTracker(e.bus)
	metrics := new(usermetric.Registry)
	e.health.SetMetricsRegistry(metrics)
	var err error
	if c.StaticNetwork {
		e.monitor = netmon.NewStatic()
	} else {
		e.monitor, err = netmon.New(e.bus, logf)
	}
	if err != nil {
		return nil, fmt.Errorf("network monitor: %w", err)
	}
	opts := magicsock.Options{Metrics: metrics, DisablePortMapper: !c.PortMapping || c.StaticNetwork, EventBus: e.bus, NetMon: e.monitor, HealthTracker: e.health, Logf: logf, Port: c.Port, EndpointsFunc: e.endpointsUpdated}
	e.configurePolicy(&opts)
	if c.TestOnlyPacketListener != nil {
		opts.TestOnlyPacketListener = adaptPacketListener(c.TestOnlyPacketListener)
		opts.QUICDontFragment = nil
	}
	magic, err := magicsock.NewConn(opts)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.magic = magic
	e.mu.Unlock()
	e.disco = e.magic
	if err := e.checkPort(true); err != nil {
		return nil, err
	}
	bind := e.magic.Bind()
	fns, _, err := bind.Open(0)
	if err != nil {
		return nil, err
	}
	// ReceiveNames reads the opened bind, so it follows Open.
	named, ok := bind.(interface{ ReceiveNames() []string })
	if !ok {
		return nil, errors.New("pinned magicsock bind does not name its receive functions")
	}
	// noteRelayRefusal is wired here, before the receive workers start, so a
	// refused relayed packet is never seen by a worker that cannot report it.
	e.packets, err = newNamedPacketConn(bind, fns, named.ReceiveNames(), e.relayedDataAllowed, e.noteRelayRefusal)
	if err != nil {
		return nil, fmt.Errorf("pinned magicsock receive functions: %w", err)
	}
	e.packetsPtr.Store(e.packets)
	e.packets.SetGSO(c.GSO)
	e.magic.SetNetworkUp(true)
	if err := e.magic.SetPrivateKey(c.PrivateKey.private()); err != nil {
		return nil, err
	}
	if err := e.SetRegions(c.Regions); err != nil {
		return nil, err
	}
	e.unregister = e.monitor.RegisterChangeCallback(func(d *netmon.ChangeDelta) {
		e.magic.SetNetworkUp(d.AnyInterfaceUp())
		if d.AnyInterfaceUp() {
			if d.RebindLikelyRequired {
				e.Rebind()
			}
			e.magic.ReSTUN("engine-link-change")
		}
	})
	e.monitor.Start()
	if c.Serve != nil {
		if err := e.startServing(); err != nil {
			return nil, err
		}
	}
	e.workers.Go(e.expiryLoop)
	e.workers.Go(func() { e.probeLoop(ctx) })
	return e, nil
}

// PublicKey returns this engine's stable node identity.
func (e *Engine) PublicKey() protocol.NodeKey { return e.private.Public() }

// DiscoKey returns the current discovery identity.
func (e *Engine) DiscoKey() protocol.DiscoKey {
	return discoKey(e.disco.DiscoPublicKey())
}

// LocalPort returns the actual bound UDP port.
func (e *Engine) LocalPort() uint16 { return e.magic.LocalPort() }

// RegistrationChanged returns a capacity-1 coalescing channel for one registration
// reader. It fires when the registered endpoints or confirmations change.
func (e *Engine) RegistrationChanged() <-chan struct{} { return e.endpointChanged }

// Counters returns cumulative adapter statistics without resetting them.
func (e *Engine) Counters() Counters { return e.packets.Counters() }

// RelayedDataSuppressed returns the number of relayed sends denied by policy.
func (e *Engine) RelayedDataSuppressed() int64 { return e.magic.DERPDataSuppressed() }

// Shutdown drains the engine, then closes it. From its start the engine
// refuses every new connection before its handshake, Dial and Handle
// return ErrShutdown, and every Conn's Draining channel closes. Shutdown
// waits until every connection has closed or ctx ends, then runs Close,
// which closes the rest with their protocols' close codes. It returns
// ctx's error when ctx ended first, else Close's error. A Close call during
// Shutdown, or the end of the context given to New, also ends the wait: the
// connections left then close without a drain. The engine's probe, expiry and
// registration loops keep running while it drains, so a connection still
// draining keeps its lease.
//
// Handlers must finish and return once their connection's Draining channel
// closes; a handler must not call Shutdown or Close, which wait for it.
func (e *Engine) Shutdown(ctx context.Context) error {
	e.mu.Lock()
	if !e.draining {
		e.draining = true
		close(e.drainingCh)
	}
	e.signalDrainedLocked()
	e.mu.Unlock()
	select {
	case <-e.drained:
		return e.Close()
	case <-e.ctx.Done():
		return e.Close()
	case <-ctx.Done():
		_ = e.Close()
		return ctx.Err()
	}
}

// Close cancels work and releases connections, sockets and monitors exactly once.
// It returns any socket or monitor close error; repeated calls return that error.
//
// Close stops the engine's loops, closes every connection with its protocol's
// close code, waits for every protocol handler to return, and then closes the
// QUIC endpoint, the packet adapter and the sockets. A handler must return
// once its connection's Context ends, and must not call Close or Shutdown
// synchronously: Close waits for it with no engine lock held, so a handler
// may call the engine otherwise, but a handler that never returns blocks Close.
func (e *Engine) Close() error {
	e.once.Do(func() {
		// 1. Stop new work: the engine's context, the network monitor, the listener.
		e.cancel()
		if e.unregister != nil {
			e.unregister()
		}
		e.mu.RLock()
		ln := e.listener
		e.mu.RUnlock()
		if ln != nil {
			_ = ln.Close()
		}
		// 2. Wait for the engine's own loops, including the accept loop.
		e.workers.Wait()
		// 3. Refuse every later admission, and close the connections admitted so
		// far with their protocols' codes. e.mu is released before any close:
		// closing sends a packet, and a refused relay send re-enters the engine.
		e.applyMu.Lock()
		e.mu.Lock()
		e.closed = true
		conns := e.takeConnsLocked()
		e.signalDrainedLocked()
		e.mu.Unlock()
		for _, c := range conns {
			_ = c.raw.CloseWithError(quic.ApplicationErrorCode(c.proto.CloseCode), "engine closed")
		}
		e.applyMu.Unlock()
		// 4. Wait for every handler with no engine lock held.
		e.handlers.Wait()
		// 5. Close the QUIC endpoint before the adapter it reads from: closing the
		// transport waits for the deliveries still running on the receive
		// workers, so the adapter then finds no subscriber.
		e.applyMu.Lock()
		e.mu.RLock()
		tr := e.transport // set before closed was; no dial creates one after
		e.mu.RUnlock()
		if tr != nil {
			e.closeErr = errors.Join(e.closeErr, tr.Close())
		}
		if e.packets != nil {
			e.closeErr = errors.Join(e.closeErr, e.packets.Close())
		}
		if e.magic != nil {
			e.closeErr = errors.Join(e.closeErr, e.magic.Close())
		}
		e.applyMu.Unlock()
		if e.monitor != nil {
			e.closeErr = errors.Join(e.closeErr, e.monitor.Close())
		}
		if e.bus != nil {
			e.bus.Close()
		}
	})
	return e.closeErr
}

func nodeKey(k key.NodePublic) protocol.NodeKey {
	var b [32]byte
	k.AppendTo(b[:0])
	return protocol.NodeKey(b)
}
func discoKey(k key.DiscoPublic) protocol.DiscoKey {
	var b [32]byte
	k.AppendTo(b[:0])
	return protocol.DiscoKey(b)
}

// newEngineState initializes the same peer state and notification channels for
// socket startup and clock-controlled discovery tests. It opens no resources.
func newEngineState(c Config) *Engine {
	return &Engine{config: c, private: c.PrivateKey,
		peers: map[key.NodePublic]tailcfg.NodeView{}, peerConfig: map[key.NodePublic]Peer{}, paths: map[key.NodePublic]directPath{}, discovery: map[key.NodePublic]directDiscovery{}, protocols: map[string]*protocolEntry{}, peerConns: map[key.NodePublic]map[ConnID]*Conn{}, handshaking: map[key.NodePublic]int{}, drainingCh: make(chan struct{}), drained: make(chan struct{}), regionIDs: map[int]tailcfg.DERPRegionID{}, endpointChanged: make(chan struct{}, 1), probeChanged: make(chan struct{}, 1), leaseChanged: make(chan struct{}, 1)}
}
