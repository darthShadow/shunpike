package host

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

const (
	// defaultLabel is Config.Label when it is empty.
	defaultLabel = "host"
	// defaultPresenceTTL is the presence deadline of a Coordination whose
	// server.Options leave PresenceTTL zero. It repeats the default of
	// coordination/server, which does not export it.
	defaultPresenceTTL = 90 * time.Second
	// deleteHostTimeout bounds the removal of the host entry in Shutdown. It runs
	// detached from Shutdown's context so a drain that used the context up still
	// removes the entry.
	deleteHostTimeout = 5 * time.Second
)

// homeRegion is the region a host publishes: the first listed region, or 0 when
// none is listed.
func homeRegion(regions []protocol.Region) int {
	if len(regions) == 0 {
		return 0
	}
	return regions[0].ID
}

// ProtocolBinding is one raw QUIC protocol the Host registers on its engine.
type ProtocolBinding struct {
	// Protocol names the ALPN protocol and its close code.
	Protocol engine.Protocol
	// Handler serves each admitted connection. It must return once the
	// connection's Context ends, and must not call Shutdown or Close on the Host.
	Handler func(*engine.Conn)
}

// Config configures [Start].
type Config struct {
	// Label names the host entry in the store. Empty means "host". It must be a
	// valid host label: 1 to 64 bytes of lowercase letters, digits and ._:-.
	Label string
	// Origin is an opaque origin advertised in the host entry of every netmap.
	Origin string
	// Engine configures the host's engine. PrivateKey is required, and Serve is
	// required when HTTP3 or Protocols is set. Signaling must stay nil: the Host
	// dials its own Coordination's signaling region.
	//
	// PacketPermitDeadline is wrapped in one latching function that the engine and
	// the Host share: the first time it reports the permission ended, the engine
	// and every later write of the Host see it ended for good. Nil sets no limit.
	Engine engine.Config
	// HTTP3 serves HTTP/3 on every connection that negotiates h3. Nil serves none.
	// To serve speed tests, mount NewHandler of engine/speedtest in it.
	HTTP3 http.Handler
	// Protocols are raw QUIC protocols registered before the host entry is
	// published.
	Protocols []ProtocolBinding
	// AdvertisedEndpoints are addresses the host announces besides those the
	// engine discovers, such as a forwarded port.
	AdvertisedEndpoints []netip.AddrPort
	// Logger receives the Host's messages. Nil uses the Coordination's logger.
	Logger *slog.Logger
}

// invalid returns an error wrapping protocol.ErrInvalid.
func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", protocol.ErrInvalid, fmt.Sprintf(format, args...))
}

// check refuses a Config that cannot start, before anything is attached or
// opened.
func (c Config) check() error {
	if !protocol.ValidLabel(cmp.Or(c.Label, defaultLabel)) {
		return invalid("host label %q must be 1 to 64 bytes of lowercase letters, digits and ._:-", c.Label)
	}
	if c.Engine.Signaling != nil {
		return invalid("Engine.Signaling must be nil: the host dials its coordination's signaling region")
	}
	if c.Engine.Serve == nil && (c.HTTP3 != nil || len(c.Protocols) > 0) {
		return invalid("HTTP3 and Protocols need Engine.Serve")
	}
	for _, b := range c.Protocols {
		if b.Handler == nil {
			return invalid("protocol %q has no handler", b.Protocol.Name)
		}
	}
	return nil
}

// Status is a snapshot of a Host.
type Status struct {
	// Ready is true while the host entry is published, the packet permit is open
	// and no stop has begun. The entry counts as published for one presence TTL
	// from the start of the last write the store accepted, so Ready turns false
	// while writes keep failing and true again with the next accepted one. It may
	// also turn false for a moment after a slow store write. It does not read the
	// store, so it does not show an entry that something else replaced or removed.
	Ready bool
	// Label is the host entry's label.
	Label string
	// NodeKey is the engine's identity.
	NodeKey protocol.NodeKey
	// LocalPort is the port of the engine's IPv4 UDP socket.
	LocalPort uint16
	// LocalPort6 is the port of the engine's IPv6 UDP socket, or 0 when it has
	// none. An IPv6 address of this machine pairs with this port in
	// [Host.SetAdvertisedEndpoints]. See [engine.Engine.LocalPort6].
	LocalPort6 uint16
	// PeerCount is the number of peers last installed in the engine.
	PeerCount int
	// LastPublish is the time of the last host entry write the store accepted.
	LastPublish time.Time
	// PublishErr is the error of the last host entry write, or nil after a
	// successful one.
	PublishErr error
}

// hostEngine is what a Host uses of its engine. liveEngine is the real one; a
// test supplies another so the lifecycle runs without sockets.
type hostEngine interface {
	PublicKey() protocol.NodeKey
	LocalPort() uint16
	LocalPort6() uint16
	Registration() (protocol.Registration, error)
	RegistrationChanged() <-chan struct{}
	WatchLinks(ctx context.Context) <-chan engine.LinkEvent
	Link(peer protocol.NodeKey) engine.Link
	Path(peer protocol.NodeKey) engine.PathStatus
	Counters() engine.Counters
	SetPeers(peers []engine.Peer) error
	SetAdvertisedEndpoints(endpoints []netip.AddrPort) error
	Handle(p engine.Protocol, serve func(*engine.Conn)) (unregister func(), err error)
	Shutdown(ctx context.Context) error
	Close() error

	// serveHTTP3 serves h over HTTP/3 on the connections that negotiate h3.
	serveHTTP3(h http.Handler) (io.Closer, error)
}

// engineOpener opens a Host's engine.
type engineOpener func(ctx context.Context, cfg engine.Config) (hostEngine, error)

// liveEngine is the real engine behind a Host.
type liveEngine struct{ *engine.Engine }

// openEngine opens the engine of a Host. The engine lives until ctx ends or it
// is closed.
func openEngine(ctx context.Context, cfg engine.Config) (hostEngine, error) {
	e, err := engine.New(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return liveEngine{e}, nil
}

func (l liveEngine) serveHTTP3(h http.Handler) (io.Closer, error) {
	s, err := peerhttp3.NewServer(l.Engine, peerhttp3.H3(), h)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Host is one running engine generation attached to a [Coordination]: it serves
// the direct paths, keeps the engine's peers equal to the coordination's devices,
// and publishes its host entry and its confirmations of direct paths. [Start]
// creates it, and [Host.Shutdown] or [Host.Close] ends it.
//
// A Host owns its engine. There is no accessor for it, so nothing else sets its
// peers or registers a protocol after the host entry is published.
//
// # Start
//
// Start refuses while another Host is attached to the Coordination or still
// stopping. It opens the engine, registers the HTTP/3 handler and the
// protocols, then removes the previous host entry under the same label with
// its confirmations, and writes the first host entry. The engine's first dial of
// the signaling region waits for that write, so a device never finds a host the
// store does not list. A failed first write closes the engine and detaches.
//
// # Publication
//
// Two loops write to the store while the packet permit is open. One writes the
// host entry whenever the engine's registration changes and every third of the
// presence TTL. The other writes a confirmation when the engine's link to a
// device changes, and rewrites every confirmation it published every third of
// the presence TTL, so a link that never changes stays confirmed.
//
// # Shutdown and Close
//
// Shutdown refuses new signaling, stops both loops and waits for them, drains the
// engine, closes the signaling streams, removes the host entry if the permit is
// still open, and detaches. Close is the permit-loss path: it cuts the engine
// first, never drains and never removes the host entry. After either, the
// Coordination and its signaling region stay open for the next Start.
//
// Removing the host entry takes no generation or fence argument from the store
// ([server.Store.DeleteHost]). A store shared by several processes keeps a
// successor's entry safe by fencing its own writes; the Host guarantees only that
// its loops have ended before the delete and that it never deletes after the
// permit ended.
type Host struct {
	coord *Coordination
	att   *attachment
	label string
	// origin is the host entry's Origin.
	origin string
	home   int
	gate   *permitGate
	log    *slog.Logger

	// life ends when the Host stops. The engine and the signaling streams of its
	// local dial run under it.
	life       context.Context
	lifeCancel context.CancelFunc
	// dialOpen closes once the first host entry is stored.
	dialOpen chan struct{}

	loopCancel context.CancelFunc
	loops      sync.WaitGroup
	syncCancel context.CancelFunc
	syncDone   sync.WaitGroup

	// closers is set by Start before it returns.
	closers []io.Closer

	mu       sync.Mutex // guards the fields below
	eng      hostEngine
	key      protocol.NodeKey
	ready    bool
	stopping bool
	// cut is set by a Close that found a stop already running: the stop then
	// starts no removal of the host entry.
	cut bool
	// cancelDelete cancels the removal of the host entry once Shutdown started it.
	cancelDelete context.CancelFunc
	// installed is the peer set last installed in the engine. It is replaced whole,
	// never changed in place, so a reader may keep it after it unlocks.
	installed   []engine.Peer
	peers       int
	lastPublish time.Time
	publishErr  error
	dialed      map[*localConn]struct{}
	stopErr     error
	done        chan struct{}

	// liveUntil is when the last accepted host entry write stops counting. mu
	// guards it.
	liveUntil time.Time
}

// Start attaches a Host to coord, opens its engine and publishes its host entry.
// It returns once the first host entry is stored. ctx bounds only Start: it
// retries the store until ctx ends, and the Host outlives it.
//
// Start refuses a Config that cannot work (an error wrapping
// [protocol.ErrInvalid]), a closed Coordination, and a Coordination that has a
// Host attached or still stopping.
func Start(ctx context.Context, coord *Coordination, cfg Config) (*Host, error) {
	return start(ctx, coord, cfg, openEngine)
}

func start(ctx context.Context, coord *Coordination, cfg Config, open engineOpener) (*Host, error) {
	if coord == nil {
		return nil, errors.New("start host: nil coordination")
	}
	if err := cfg.check(); err != nil {
		return nil, fmt.Errorf("start host: %w", err)
	}
	h := &Host{
		coord:    coord,
		label:    cmp.Or(cfg.Label, defaultLabel),
		origin:   cfg.Origin,
		home:     coord.home,
		gate:     newPermitGate(cfg.Engine.PacketPermitDeadline),
		log:      cmp.Or(cfg.Logger, coord.log),
		dialOpen: make(chan struct{}),
		dialed:   make(map[*localConn]struct{}),
		done:     make(chan struct{}),
	}
	h.life, h.lifeCancel = context.WithCancel(context.WithoutCancel(ctx))
	att, err := coord.attach(h)
	if err != nil {
		h.lifeCancel()
		return nil, fmt.Errorf("start host: %w", err)
	}
	h.att = att
	if err := h.boot(ctx, cfg, open); err != nil {
		h.abort()
		return nil, fmt.Errorf("start host: %w", err)
	}
	return h, nil
}

// boot opens the engine and publishes the first host entry. It starts the loops
// last, so a failure leaves nothing running but the engine and its mounts.
func (h *Host) boot(ctx context.Context, cfg Config, open engineOpener) error {
	ecfg := cfg.Engine
	ecfg.PacketPermitDeadline = h.gate.engineDeadline()
	if h.coord.region != nil {
		ecfg.Signaling = &engine.Signaling{RegionID: h.home, Dial: h.dialLocal}
	}
	eng, err := open(h.life, ecfg)
	if err != nil {
		return fmt.Errorf("open engine: %w", err)
	}
	h.mu.Lock()
	h.eng, h.key = eng, eng.PublicKey()
	h.mu.Unlock()
	if err := h.mount(cfg, eng); err != nil {
		return err
	}
	if len(cfg.AdvertisedEndpoints) > 0 {
		if err := eng.SetAdvertisedEndpoints(cfg.AdvertisedEndpoints); err != nil {
			return fmt.Errorf("advertised endpoints: %w", err)
		}
	}
	if err := retry(ctx, h.clearPredecessor); err != nil {
		return fmt.Errorf("clear the previous host entry: %w", err)
	}
	if err := retry(ctx, h.putHost); err != nil {
		return fmt.Errorf("first host entry: %w", err)
	}
	h.coord.dir.Invalidate(h.key)
	close(h.dialOpen)
	h.startLoops()
	return nil
}

// mount registers Config.HTTP3 and Config.Protocols on eng.
func (h *Host) mount(cfg Config, eng hostEngine) error {
	if cfg.HTTP3 != nil {
		srv, err := eng.serveHTTP3(cfg.HTTP3)
		if err != nil {
			return fmt.Errorf("http3: %w", err)
		}
		h.closers = append(h.closers, srv)
	}
	for _, b := range cfg.Protocols {
		if _, err := eng.Handle(b.Protocol, b.Handler); err != nil {
			return fmt.Errorf("protocol %q: %w", b.Protocol.Name, err)
		}
	}
	return nil
}

// startLoops starts the publication loops and the peer sync, and marks the Host
// ready.
func (h *Host) startLoops() {
	lctx, lcancel := context.WithCancel(h.life)
	h.loopCancel = lcancel
	h.loops.Go(func() { h.publishLoop(lctx) })
	h.loops.Go(func() { h.confirmLoop(lctx) })
	// The sync outlives life: Shutdown stops it as its sixth step.
	sctx, scancel := context.WithCancel(context.Background())
	h.syncCancel = scancel
	h.syncDone.Go(func() { h.syncLoop(sctx) })
	h.mu.Lock()
	h.ready = true
	h.mu.Unlock()
}

// abort undoes a Start that failed before its loops started: it closes the
// engine and everything mounted on it, and detaches. It leaves the host entry:
// a first write that failed may have applied, and the entry then expires.
func (h *Host) abort() {
	if eng := h.engine(); eng != nil {
		_ = eng.Close()
	}
	h.closeConnections()
	h.detach()
}

func (h *Host) engine() hostEngine {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.eng
}

// applyPeers installs devices as the engine's peers. The Coordination calls it
// under its mutation lock, as the Host's peer-sync step and after each eviction.
func (h *Host) applyPeers(devices []server.PeerEntry) {
	eng := h.engine()
	if eng == nil {
		return
	}
	h.mu.Lock()
	self := h.key
	h.mu.Unlock()
	peers := make([]engine.Peer, 0, len(devices))
	for _, d := range devices {
		if d.IsHost || d.NodeKey == self || d.DiscoKey.IsZero() {
			continue
		}
		peers = append(peers, engine.Peer{NodeKey: d.NodeKey, DiscoKey: d.DiscoKey, Endpoints: d.Endpoints, HomeRegion: h.home, Expires: d.Expires})
	}
	err := eng.SetPeers(peers)
	h.mu.Lock()
	stopping := h.stopping
	if err == nil {
		h.peers = len(peers)
		h.installed = peers
	}
	h.mu.Unlock()
	// The wire rule refuses the endpoints the engine refuses, so a failure here is
	// not a registration's doing. It is logged: the previous peer set stays, and the
	// next change tries again.
	if err != nil && !stopping {
		h.log.Warn("host: install peers", slog.String("label", h.label), slog.Any("error", err))
	}
}

// syncLoop applies the directory's devices to the engine on each directory
// change. The first pass runs at once, because attach signals one change.
func (h *Host) syncLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.att.changed:
			h.coord.syncPeers(h.att)
		}
	}
}

// localConn is a stream of the engine's own signaling dial.
type localConn struct {
	net.Conn
	h *Host
}

func (c *localConn) Close() error {
	c.h.mu.Lock()
	delete(c.h.dialed, c)
	c.h.mu.Unlock()
	return c.Conn.Close()
}

// dialLocal is the engine's signaling dialer. It waits until the first host
// entry is stored, then opens the in-process stream to the region, which the
// region serves under the Host's life.
func (h *Host) dialLocal(ctx context.Context, _ string) (net.Conn, error) {
	select {
	case <-h.dialOpen:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-h.life.Done():
		return nil, net.ErrClosed
	}
	conn, err := h.coord.region.DialLocal(h.life)
	if err != nil {
		return nil, err
	}
	lc := &localConn{Conn: conn, h: h}
	h.mu.Lock()
	h.dialed[lc] = struct{}{}
	h.mu.Unlock()
	return lc, nil
}

// Status returns a snapshot of the Host.
func (h *Host) Status() Status {
	eng := h.engine()
	h.mu.Lock()
	s := Status{Label: h.label, NodeKey: h.key, PeerCount: h.peers, LastPublish: h.lastPublish, PublishErr: h.publishErr}
	ready := h.ready && !h.stopping
	until := h.liveUntil
	h.mu.Unlock()
	s.LocalPort = eng.LocalPort()
	s.LocalPort6 = eng.LocalPort6()
	s.Ready = ready && h.gate.open() && h.coord.now().Before(until)
	return s
}

// Link returns the engine's link to peer: its path, path epoch, why it has no
// direct path, and its open connections. See [engine.Engine.Link].
func (h *Host) Link(peer protocol.NodeKey) engine.Link { return h.engine().Link(peer) }

// WatchLinks delivers an event each time a peer's link may have changed, until
// ctx ends or the engine closes. See [engine.Engine.WatchLinks].
func (h *Host) WatchLinks(ctx context.Context) <-chan engine.LinkEvent {
	return h.engine().WatchLinks(ctx)
}

// Counters returns the engine's cumulative packet statistics. PermitDrops counts
// datagrams dropped since the packet permit ended.
func (h *Host) Counters() engine.Counters { return h.engine().Counters() }

// SetAdvertisedEndpoints replaces the addresses the host announces besides those
// the engine discovers, and returns the engine's answer. A nil or empty list
// clears them. A list the engine refuses (an address that is not unicast or has
// no port) returns an error wrapping [protocol.ErrInvalid], and the previous list
// stays. After Shutdown or Close it returns [net.ErrClosed].
//
// A nil error means the engine accepted the list. The change reaches the host
// entry after the engine's next endpoint refresh, and the call does not wait for
// that write. See [engine.Engine.SetAdvertisedEndpoints].
func (h *Host) SetAdvertisedEndpoints(eps []netip.AddrPort) error {
	return h.engine().SetAdvertisedEndpoints(eps)
}

// Shutdown stops the Host gracefully:
//
//  1. Mark the Host stopping: /signal and Start refuse.
//  2. Stop the publication loops and wait for them.
//  3. Drain and close the engine. It waits for the connections to end until ctx
//     ends, then closes them.
//  4. Close the local signaling stream and every signaling stream.
//  5. Remove the host entry if the packet permit is still open. This runs under
//     its own 5 s timeout and does not stop when ctx has ended, so a drain that
//     used ctx up still removes the entry. A Close cancels it.
//  6. Stop the peer sync.
//  7. Detach from the Coordination, which then accepts the next Start.
//
// The Coordination and its signaling region stay open. Shutdown returns ctx's
// error when the drain did not finish, joined with any other failure. Engine
// close waits for every protocol handler to return, so a handler that hangs
// makes Shutdown outlast ctx. A second call, or a call after Close, waits for
// the first stop and returns its result, or ctx's error if ctx ends first.
func (h *Host) Shutdown(ctx context.Context) error { return h.stop(ctx, true) }

// Close stops the Host at once, for a lost packet permit or a failed Start of its
// replacement: it marks the Host stopping, closes the engine, stops the loops,
// closes the signaling streams, stops the peer sync and detaches. It does not
// drain and starts no removal of the host entry, which a successor may already
// hold. It is safe to call more than once and during Shutdown, which it ends
// early: it cancels a removal under way and waits for it to end. A removal the
// store already applied, or applies after the canceled call returned, stands.
func (h *Host) Close() error { return h.stop(context.Background(), false) }

func (h *Host) stop(ctx context.Context, graceful bool) error {
	h.mu.Lock()
	if h.stopping {
		if !graceful {
			// Cut a drain that is still waiting. The stop then starts no removal of
			// the host entry and cancels one under way: Close leaves the entry for a
			// successor.
			h.cut = true
			if h.cancelDelete != nil {
				h.cancelDelete()
			}
		}
		h.mu.Unlock()
		if !graceful {
			_ = h.engine().Close()
		}
		select {
		case <-h.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.stopErr
	}
	h.stopping = true
	h.ready = false
	h.mu.Unlock()
	err := h.runStop(ctx, graceful)
	h.mu.Lock()
	h.stopErr = err
	h.mu.Unlock()
	close(h.done)
	return err
}

// runStop runs the steps of Shutdown, or those of Close.
func (h *Host) runStop(ctx context.Context, graceful bool) error {
	var errs []error
	h.coord.beginStop(h.att)
	if graceful {
		h.stopLoops()
		errs = append(errs, h.engine().Shutdown(ctx))
	} else {
		h.loopCancel()
		errs = append(errs, h.engine().Close())
		h.loops.Wait()
	}
	h.closeConnections()
	if graceful {
		errs = append(errs, h.deleteHostEntry(ctx))
	}
	h.stopSync()
	h.detach()
	return errors.Join(errs...)
}

// wasCut reports whether a Close cut this stop while it ran.
func (h *Host) wasCut() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cut
}

// stopLoops cancels the publication loops and waits for them to return, so no
// write of theirs can land after the host entry is removed.
func (h *Host) stopLoops() {
	h.loopCancel()
	h.loops.Wait()
}

func (h *Host) stopSync() {
	if h.syncCancel != nil {
		h.syncCancel()
	}
	h.syncDone.Wait()
}

// deleteHostEntry removes the host entry while the packet permit is open and no
// Close has cut the stop. A Close during the call cancels it.
func (h *Host) deleteHostEntry(ctx context.Context) error {
	if !h.gate.open() {
		return nil
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deleteHostTimeout)
	defer cancel()
	h.mu.Lock()
	if h.cut {
		h.mu.Unlock()
		return nil
	}
	h.cancelDelete = cancel
	h.mu.Unlock()
	err := h.coord.srv.DeleteHost(dctx, h.label)
	if err == nil || errors.Is(err, context.Canceled) && h.wasCut() {
		return nil
	}
	return fmt.Errorf("delete host entry: %w", err)
}

// closeConnections closes what the Host opened besides the engine: the local
// signaling streams, the servers mounted on the engine, and every signaling
// stream of the region, which it leaves open. It first ends the attachment's
// life, so a /signal request still admitting, or upgraded after the sweep of the
// region's streams below, ends too.
func (h *Host) closeConnections() {
	h.att.cancel()
	h.mu.Lock()
	local := slices.Collect(maps.Keys(h.dialed))
	h.mu.Unlock()
	for _, c := range local {
		_ = c.Close()
	}
	h.lifeCancel()
	for _, c := range h.closers {
		_ = c.Close()
	}
	if r := h.coord.region; r != nil {
		for _, k := range r.StreamKeys() {
			r.Disconnect(k)
		}
	}
}

func (h *Host) detach() { h.coord.detach(h.att) }
