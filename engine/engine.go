package engine

import (
	"context"
	"crypto/rand"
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
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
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

// GenerateNodePrivate returns a new random node identity: 32 bytes from
// crypto/rand, clamped by NodePrivateFromBytes. It has no error result because
// crypto/rand.Read never returns an error and always fills its buffer: if the
// system's random source fails, the program crashes instead. The returned
// NodePrivate cannot be exported; for a persistent identity, generate and save
// 32 random bytes yourself and pass them to NodePrivateFromBytes.
func GenerateNodePrivate() NodePrivate {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return NodePrivateFromBytes(b)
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
// Dial receives an empty URL until a listed region supplies one. The Close of a
// stream from Dial must not wait for the peer, because the engine calls it while
// it holds a lock that its signaling sends and receives take. Close must end the
// Reads and Writes that are blocked, and may be called more than once, also at
// the same time. The streams of [WebSocketDialer] meet this.
type Signaling struct {
	RegionID int
	Dial     func(ctx context.Context, url string) (net.Conn, error)
}

// Config controls one engine. A zero Port requests ephemeral IPv4 and IPv6 ports.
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
	// ended. The engine reads it before each ping Ready sends, on each direct path
	// magicsock publishes, confirmation read, peer update and lease check, and
	// again at the instant it returned, so a later instant extends the
	// permission. While it holds a peer it also reads it at least every 500 ms.
	// Once it has ended the engine removes every peer, so magicsock sends and
	// accepts no discovery for them, and it records no confirmation and installs
	// no later peer until Close.
	// Until the expiry loop has removed the peers, magicsock can still send and
	// answer discovery pings: for one timer firing and one peer update, or for up
	// to 500 ms, the expiry loop's recheck interval, when PacketPermitDeadline
	// ends earlier than the instant it last returned. That gap covers discovery
	// only. The engine also reads
	// PacketPermitDeadline at most once for each data datagram it is about to
	// hand to QUIC, and at most once for each write QUIC makes, before the peer
	// lookup. A segmented write, a whole train of datagrams, counts as one write.
	// From the first read that finds the permission ended, every later check
	// refuses. The engine counts each datagram it refuses in
	// Counters.PermitDrops, and a write it refuses reports success, as a lost
	// datagram does. The check is not a barrier: a datagram or write that passed
	// its check before that first read can still reach QUIC or the bind
	// afterwards, because ending the permission waits for no delivery or send
	// already in progress. The engine may call PacketPermitDeadline while it
	// holds its own locks, while magicsock holds its Conn and endpoint locks
	// (inside the direct-path callback), and on each receive and send path, so
	// it must be fast, must not block and must not call the engine or
	// magicsock. Nil sets no limit and adds no per-datagram work beyond one nil
	// check.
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
// validUntil is absolute as magicsock pushed it, and zero means none: it is the
// one bound on the record's life, the end of magicsock's silence window. lastPong
// is the wall time of the last direct push that a pong made, which
// LiveConfirmations reports and Ready requires: a push on acknowledged data
// (FromProgress) keeps it, or sets it if the path has no record, and a hold
// never moves it.
type directPath struct {
	addr       netip.AddrPort
	disco      key.DiscoPublic
	validUntil mono.Time
	lastPong   time.Time
}

// Engine owns one magicsock bind, its shared packet adapter and the one QUIC
// endpoint over it. Close releases them.
type Engine struct {
	config  Config
	private NodePrivate
	// magic is set once, in New, and read without mu, so it carries no lock mark.
	magic   *magicsock.Conn
	disco   discoConn
	packets *packetConn
	// packetsPtr is packets, set before the network comes up, for callbacks
	// that magicsock makes from its own goroutines.
	packetsPtr atomic.Pointer[packetConn]
	bus        *eventbus.Bus
	health     *health.Tracker
	monitor    *netmon.Monitor
	unregister func()
	ctx        context.Context
	cancel     context.CancelFunc
	workers    sync.WaitGroup
	mu         sync.RWMutex // never held while calling into magicsock; see directPathPublished
	applyMu    sync.Mutex
	// +checklocks:mu
	peers map[key.NodePublic]tailcfg.NodeView
	// +checklocks:mu
	peerConfig map[key.NodePublic]Peer
	// +checklocks:mu
	paths map[key.NodePublic]directPath
	// +checklocks:mu
	discovery map[key.NodePublic]directDiscovery
	// +checklocks:mu
	links linkState // path epochs, relay-refusal marks and watchers; see link.go
	// +checklocks:mu
	pongWaits map[chan struct{}]key.NodePublic // awaitPong's channels and their peers
	// +checklocks:mu
	regions []protocol.Region
	// +checklocks:mu
	regionIDs       map[int]tailcfg.DERPRegionID
	endpointChanged chan struct{}
	leaseChanged    chan struct{}
	// +checklocks:mu
	endpoints []tailcfg.Endpoint
	// +checklocks:mu
	lastPort uint16
	// +checklocks:mu
	portDriftLogged bool
	timerWake       func() // observes deadline firings in clock-controlled tests
	permitEnded     atomic.Bool
	once            sync.Once
	// +checklocks:mu
	closed   bool
	closeErr error

	// The QUIC endpoint. transport is created in New when Config.Serve is set
	// and at the first Dial otherwise; listener exists only with Serve. They
	// and the fields below are guarded by mu.
	// +checklocks:mu
	transport *quic.Transport
	// +checklocks:mu
	listener *quic.Listener
	// +checklocks:mu
	protocols map[string]*protocolEntry
	// peerConns is the registry of admitted connections by peer; connCount is
	// their number. handshaking counts each peer's handshakes in flight.
	// +checklocks:mu
	peerConns map[key.NodePublic]map[ConnID]*Conn
	// +checklocks:mu
	connCount int
	// +checklocks:mu
	handshaking map[key.NodePublic]int
	// +checklocks:mu
	nextConnID ConnID
	// draining is set when Shutdown starts, and drainingCh closes with it.
	// drained closes once the engine is draining or closed and the registry
	// is empty.
	// +checklocks:mu
	draining bool
	// drainingCh is made with the engine and never replaced, so it carries no
	// lock mark.
	drainingCh chan struct{}
	// network ends when the TCP connections opened before may be dead, and
	// rebound at the next Rebind; each is then replaced, and its cancel function
	// ends it. All are guarded by mu. See quicconn.Network and quicconn.Rebound.
	// +checklocks:mu
	network context.Context
	// +checklocks:mu
	endNetwork context.CancelFunc
	// +checklocks:mu
	rebound context.Context
	// +checklocks:mu
	endRebound context.CancelFunc
	// drained is made with the engine and never replaced, so it carries no lock
	// mark.
	drained chan struct{}
	// +checklocks:mu
	drainedClosed bool
	// handlers tracks the goroutines running protocol handlers, apart from
	// workers, which tracks the engine's own loops.
	// handlers and installed carry no lock mark: a WaitGroup and an InstallRecord
	// synchronize themselves.
	handlers sync.WaitGroup
	// installed is for the coordination clients; see quicconn.Installed.
	installed quicconn.InstallRecord
}

// New validates c and opens ordinary UDP sockets. It returns ErrPortUnavailable
// if the fixed port is unavailable on IPv4, releasing all partial resources.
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
	knobs := offloadKnobs(c.GSO, c.Logger)
	opts := magicsock.Options{Metrics: metrics, DisablePortMapper: !c.PortMapping || c.StaticNetwork, EventBus: e.bus, NetMon: e.monitor, HealthTracker: e.health, Logf: logf, Port: c.Port, EndpointsFunc: e.endpointsUpdated, ControlKnobs: knobs}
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
	// The permit check is wired with it: the engine asks it before each delivery
	// to QUIC and before each write's peer lookup, so those checks refuse after
	// the permission ends, whether or not the expiry loop has removed the
	// peers. A datagram or write already past its check can still cross the
	// bind. An engine with no PacketPermitDeadline passes none and pays one nil
	// check.
	var permit func() bool
	if c.PacketPermitDeadline != nil {
		permit = e.packetPermitOpen
	}
	e.packets, err = newNamedPacketConn(bind, fns, named.ReceiveNames(), e.relayedDataAllowed, e.noteRelayRefusal, permit)
	if err != nil {
		return nil, fmt.Errorf("pinned magicsock receive functions: %w", err)
	}
	e.packetsPtr.Store(e.packets)
	// No trains on a kernel whose UDP GSO the knobs turn off.
	e.packets.SetGSO(c.GSO && knobs == nil)
	e.magic.SetNetworkUp(true)
	if err := e.magic.SetPrivateKey(c.PrivateKey.private()); err != nil {
		return nil, err
	}
	if err := e.SetRegions(c.Regions); err != nil {
		return nil, err
	}
	// The monitor spaces changes at least a second apart, and lastNetwork is
	// the state the change before this one reported.
	var networkMu sync.Mutex
	lastNetwork := e.monitor.InterfaceState()
	e.unregister = e.monitor.RegisterChangeCallback(func(d *netmon.ChangeDelta) {
		networkMu.Lock()
		old := lastNetwork
		lastNetwork = d.CurrentState()
		networkMu.Unlock()
		e.magic.SetNetworkUp(d.AnyInterfaceUp())
		if d.AnyInterfaceUp() {
			e.networkChanged(old, d)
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
	return e, nil
}

// PublicKey returns this engine's stable node identity.
func (e *Engine) PublicKey() protocol.NodeKey { return e.private.Public() }

// DiscoKey returns the current discovery identity.
func (e *Engine) DiscoKey() protocol.DiscoKey {
	return discoKey(e.disco.DiscoPublicKey())
}

// ReceiveBufferBytes returns the receive buffer the operating system says it
// granted the engine's UDP socket, read when the socket was bound or last bound
// again: the smallest among the IPv4 sockets, or with none the IPv6 socket's.
// Linux reports twice the size it makes usable for data, as its bookkeeping
// shares the buffer. It is 0 when unknown, as after Close.
func (e *Engine) ReceiveBufferBytes() int { return e.magic.ReceiveBufferBytes() }

// LocalPort returns the port the engine's IPv4 UDP socket is bound to.
func (e *Engine) LocalPort() uint16 { return e.magic.LocalPort() }

// LocalPort6 returns the port the engine's IPv6 UDP socket is bound to, or 0
// when the engine has no IPv6 socket. IPv4 and IPv6 each have a socket and
// their ports can differ, also with a fixed Config.Port, so an IPv6 address of
// this machine pairs with this port. It is set when New returns, and a rebind
// can change it.
func (e *Engine) LocalPort6() uint16 { return e.magic.LocalPort6() }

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
// connections left then close without a drain. The engine's expiry and
// registration loops and magicsock's path probing keep running while it drains,
// so a connection still draining keeps its lease.
//
// Handlers must finish and return once their connection's Draining channel
// closes; a handler must not call Shutdown or Close, which wait for it.
// Shutdown runs Close after ctx ends, and Close waits for every protocol
// handler to return, so a handler that hangs and ignores cancellation makes
// Shutdown outlast ctx.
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
	network, endNetwork := context.WithCancel(context.Background())
	rebound, endRebound := context.WithCancel(context.Background())
	return &Engine{config: c, private: c.PrivateKey, network: network, endNetwork: endNetwork, rebound: rebound, endRebound: endRebound,
		peers: map[key.NodePublic]tailcfg.NodeView{}, peerConfig: map[key.NodePublic]Peer{}, paths: map[key.NodePublic]directPath{}, discovery: map[key.NodePublic]directDiscovery{}, protocols: map[string]*protocolEntry{}, peerConns: map[key.NodePublic]map[ConnID]*Conn{}, handshaking: map[key.NodePublic]int{}, drainingCh: make(chan struct{}), drained: make(chan struct{}), regionIDs: map[int]tailcfg.DERPRegionID{}, endpointChanged: make(chan struct{}, 1), leaseChanged: make(chan struct{}, 1)}
}
