package host

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/coordination/signaling"
)

const (
	// defaultSweepInterval is the revocation sweep period when SignalingConfig
	// leaves RevocationSweepInterval zero.
	defaultSweepInterval = 15 * time.Second
	// storeTimeout bounds each store operation a Coordination starts on its own
	// account: an enrollment change, an authorization before an upgrade and a
	// revocation read. A stalled store then holds no device's lock for longer.
	storeTimeout = 10 * time.Second
	// retryAfterSeconds is the Retry-After of a refusal the caller should retry.
	retryAfterSeconds = "5"
)

// SignalingConfig turns on the signaling Region of a Coordination.
type SignalingConfig struct {
	// PrivateKey is the Region's identity. Zero generates one that stays in
	// this process.
	PrivateKey [32]byte
	// Budget sets the envelope limits of every stream and pair; a zero field uses
	// the protocol default. See [signaling.RegionOptions].
	Budget protocol.BudgetLimits
	// LocalConnectionBytes and LocalConnectionBytesPerPair size the host's own
	// stream. See [signaling.RegionOptions].
	LocalConnectionBytes        int
	LocalConnectionBytesPerPair int
	// RevocationSweepInterval is the period of the revocation sweep. Zero selects
	// 15 s; a negative value is refused.
	RevocationSweepInterval time.Duration
}

// CoordinationConfig configures NewCoordination.
type CoordinationConfig struct {
	// Server configures the coordination server. A nil Store uses
	// [server.NewMemoryStore].
	Server server.Options
	// Directory configures the peer cache.
	Directory server.DirectoryOptions
	// Signaling turns signaling on for this coordinator. Nil leaves it off: Handler
	// mounts no /signal route and ServeWebSocket answers 404. When nil in a
	// multi-replica deployment, route /registration to the replica with the
	// attached Host or call [Coordination.ReloadLocal] there, including after a
	// host owner change.
	Signaling *SignalingConfig
	// Logger receives this package's messages. Nil uses Server.Logger, and a nil
	// Server.Logger discards them.
	Logger *slog.Logger
}

// Coordination is the control plane of a server: enrollment, registration,
// netmaps and, when configured, signaling. It runs the coordination server and
// its peer directory, and, with signaling on, the revocation sweep. It opens no
// UDP socket.
//
// Enroll, Withdraw and WithdrawIf change the store and evict what they displace
// in this process only. Another replica's Coordination sees the change after its
// directory refreshes and one revocation sweep runs.
type Coordination struct {
	srv   *server.Server
	store server.Store
	dir   *server.Directory
	// region is nil when signaling is off.
	region     *signaling.Region
	log        *slog.Logger
	now        func() time.Time
	sweepEvery time.Duration
	// home is the region a Host publishes and dials as its own: the first listed
	// region, or 0 when none is listed, as Server.PutHost publishes it.
	home int
	// presenceTTL is how long a write of a host entry or confirmation keeps it
	// live. A Host rewrites both every third of it.
	presenceTTL time.Duration
	// sweepWake wakes the revocation sweep early; capacity 1, nil when signaling
	// is off.
	sweepWake chan struct{}

	// mutation is the global mutation lock, held for one buffered token. It covers
	// only the local steps of an eviction and of the attached Host's peer sync:
	// Directory.Invalidate, Directory.Devices, the sink's applyPeers and
	// Region.Disconnect. No store call runs under it. It is a channel rather than
	// a sync.Mutex so that a goroutine waiting for it is durably blocked, which
	// testing/synctest can observe.
	// mutation carries no lock mark: the checker follows only mutexes.
	mutation chan struct{}

	refMu sync.Mutex
	// +checklocks:refMu
	refs map[server.DeviceRef]*refLock

	mu sync.Mutex // guards closed and host
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	host *attachment

	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// NewCoordination builds a Coordination. A nil Server.Store uses an in-memory
// store. It starts Server.Run and Directory.Run's refresh, the revocation sweep
// with signaling on, and the reader of Directory.Changed, and Close joins them.
func NewCoordination(cfg CoordinationConfig) (*Coordination, error) {
	if sc := cfg.Signaling; sc != nil && sc.RevocationSweepInterval < 0 {
		return nil, fmt.Errorf("%w: negative revocation sweep interval", protocol.ErrInvalid)
	}
	if cfg.Server.Store == nil {
		cfg.Server.Store = server.NewMemoryStore()
	}
	log := cmp.Or(cfg.Logger, cfg.Server.Logger, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := cfg.Server.Clock
	if now == nil {
		now = time.Now
	}
	srv, err := server.New(cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("new coordination: %w", err)
	}
	c := &Coordination{
		srv:         srv,
		store:       cfg.Server.Store,
		dir:         server.NewDirectory(cfg.Server.Store, cfg.Directory),
		log:         log,
		now:         now,
		home:        homeRegion(cfg.Server.Regions),
		presenceTTL: cmp.Or(cfg.Server.PresenceTTL, defaultPresenceTTL),
		mutation:    make(chan struct{}, 1),
		refs:        make(map[server.DeviceRef]*refLock),
	}
	if sc := cfg.Signaling; sc != nil {
		c.region, err = signaling.NewRegion(signaling.RegionOptions{
			Server:                      srv,
			Directory:                   c.dir,
			PrivateKey:                  sc.PrivateKey,
			Budget:                      protocol.Budget{Limits: sc.Budget},
			LocalConnectionBytes:        sc.LocalConnectionBytes,
			LocalConnectionBytesPerPair: sc.LocalConnectionBytesPerPair,
			Logger:                      log,
			Clock:                       cfg.Server.Clock,
		})
		if err != nil {
			return nil, fmt.Errorf("new coordination: signaling region: %w", err)
		}
		c.sweepEvery = cmp.Or(sc.RevocationSweepInterval, defaultSweepInterval)
		c.sweepWake = make(chan struct{}, 1)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.wg.Go(func() { _ = c.srv.Run(ctx) })
	c.wg.Go(func() { _ = c.dir.Run(ctx) })
	c.wg.Go(func() { c.fanOut(ctx) })
	if c.region != nil {
		c.wg.Go(func() { c.sweepLoop(ctx) })
	}
	return c, nil
}

// Register stores the device's registration for the server's PresenceTTL, then
// loads the device into this process's directory, so an attached Host installs
// its new endpoints as a peer at once instead of at the directory's next refresh.
// With signaling off, a cold host replica's periodic refresh rereads only keys
// it already holds, so a multi-replica deployment must route /registration to
// the replica with the attached Host or call [Coordination.ReloadLocal] there,
// including after a host owner change. Register never creates an enrollment,
// and refuses p without a live enrollment with server.ErrUnauthorized. The load
// is bounded to 2 s and by ctx, and cannot fail the call: a read that fails
// leaves the directory's entry as it was.
func (c *Coordination) Register(ctx context.Context, p server.Principal, reg protocol.Registration) error {
	if err := c.srv.Register(ctx, p, reg); err != nil {
		return err
	}
	c.dir.Reload(ctx, p.NodeKey)
	return nil
}

// Netmap returns every live host in this Coordination's [server.Store], with no
// filtering by account or room: one store is one trust domain. Each netmap is
// limited to at most 256 live hosts and, separately, at most 1 MiB of encoded
// JSON ([protocol.DecodeNetmap]), which long host origins, region fields or
// region lists can reach earlier. A request whose sinceVersion equals the
// current version is held until the netmap changes or the server's HoldTimeout
// passes. See [server.Server.Netmap].
func (c *Coordination) Netmap(ctx context.Context, p server.Principal, sinceVersion string) (protocol.Netmap, error) {
	return c.srv.Netmap(ctx, p, sinceVersion)
}

// Authorize returns the enrollment of the device p names. It accepts p only when
// the credential has not expired, the device has a live enrollment, the node key
// matches and the lease is live, and returns [server.ErrUnauthorized] otherwise.
// A store failure is returned wrapped, not as a refusal. It needs no
// registration, and it reads the store on each call, bounded by ctx alone. The
// application verifies the credential behind p before it calls. See
// [server.Server.Authorize].
func (c *Coordination) Authorize(ctx context.Context, p server.Principal) (server.Device, error) {
	return c.srv.Authorize(ctx, p)
}

// LookupLocal returns this process's directory entry for k ([server.Directory.Lookup]);
// it performs no synchronous store I/O. A miss starts one asynchronous read.
func (c *Coordination) LookupLocal(ctx context.Context, k protocol.NodeKey) (server.PeerEntry, bool) {
	return c.dir.Lookup(ctx, k)
}

// ReloadLocal rereads k from the store into this process's directory and wakes the
// attached Host's peer sync when the entry changed. A cluster with pub/sub
// invalidation calls it on a remote change.
func (c *Coordination) ReloadLocal(ctx context.Context, k protocol.NodeKey) {
	c.dir.Reload(ctx, k)
}

// InvalidateLocal drops k from this process's directory. The peer sync then
// removes it from the attached Host's peers, and the revocation sweep closes its
// signaling stream unless the store still holds it.
func (c *Coordination) InvalidateLocal(k protocol.NodeKey) {
	c.dir.Invalidate(k)
}

// Close stops the Coordination's loops, waits for them to end and closes the
// signaling Region with every stream. It is safe to call more than once and to
// call concurrently; each call returns the Region's close error. It does not stop
// an attached Host, which the caller shuts down first.
func (c *Coordination) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.cancel()
		c.wg.Wait()
		if c.region != nil {
			c.closeErr = c.region.Close()
		}
	})
	return c.closeErr
}

// hostSink is what a Coordination needs of the Host attached to it.
type hostSink interface {
	// applyPeers installs devices, the directory's live device entries sorted by
	// node key, as the engine's peer set. The Coordination calls it holding its
	// mutation lock, so it must neither wait for store I/O nor call back into the
	// Coordination.
	applyPeers(devices []server.PeerEntry)
}

// attachment is a Host's registration with a Coordination, from Start's attach
// to the detach that ends Shutdown or Close.
type attachment struct {
	sink hostSink
	// changed carries one pending signal whenever the directory changed, and one
	// on attach so the Host starts with a full sync. It is the Host's only source
	// of directory changes: the Coordination is the one reader of
	// Directory.Changed.
	changed chan struct{}
	// stopping is set by beginStop, under Coordination.mu.
	// It carries no lock mark: the checker cannot name Coordination.mu from an
	// attachment.
	stopping bool
	// life ends when the Host closes the signaling streams of a stop, and at
	// detach. A /signal request carries it: a request still admitting when life
	// ends is refused, and a stream upgraded after the Host's sweep of the streams
	// ends with it.
	life   context.Context
	cancel context.CancelFunc
}

// errHostAttached is attach's refusal while another Host holds the Coordination.
var errHostAttached = errors.New("another host is attached or still stopping")

// attach registers sink as the Coordination's Host. It refuses a closed
// Coordination and one with a Host attached or still stopping.
func (c *Coordination) attach(sink hostSink) (*attachment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.host != nil {
		return nil, errHostAttached
	}
	a := &attachment{sink: sink, changed: make(chan struct{}, 1)}
	a.life, a.cancel = context.WithCancel(context.Background())
	a.changed <- struct{}{}
	c.host = a
	return a, nil
}

// beginStop marks a stopping. /signal then refuses and attach keeps refusing
// until detach.
func (c *Coordination) beginStop(a *attachment) {
	c.mu.Lock()
	a.stopping = true
	c.mu.Unlock()
}

// detach ends a's registration, which lets attach accept the next Host.
func (c *Coordination) detach(a *attachment) {
	c.mu.Lock()
	if c.host == a {
		c.host = nil
	}
	c.mu.Unlock()
	a.cancel()
}

func (c *Coordination) currentHost() *attachment {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.host
}

// syncPeers is the Host's peer-sync step: under the mutation lock it reads the
// directory's devices and applies them. Reading and applying in one critical
// section keeps an older snapshot from restoring a key an eviction removed. It
// does nothing once a is no longer the attached Host.
func (c *Coordination) syncPeers(a *attachment) {
	c.lockMutation()
	defer c.unlockMutation()
	if c.currentHost() != a {
		return
	}
	a.sink.applyPeers(c.dir.Devices())
}

// syncHost syncs the attached Host's peers now, if one is attached.
func (c *Coordination) syncHost() {
	if a := c.currentHost(); a != nil {
		c.syncPeers(a)
	}
}

// runningHost returns the attached Host's attachment, or the reason /signal must
// refuse before it upgrades or reads the store: the Coordination is closed, or no
// Host is attached or the Host is stopping.
func (c *Coordination) runningHost() (*attachment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return nil, net.ErrClosed
	case c.host == nil || c.host.stopping:
		return nil, fmt.Errorf("signaling needs a running host: %w", server.ErrUnavailable)
	}
	return c.host, nil
}

// signalingReady reports why /signal must refuse; see runningHost.
func (c *Coordination) signalingReady() error {
	_, err := c.runningHost()
	return err
}

// stillRunning reports why a request admitted onto a must refuse now: a is no
// longer the attached Host, because it is stopping or a successor replaced it.
func (c *Coordination) stillRunning(a *attachment) error {
	cur, err := c.runningHost()
	if err != nil {
		return err
	}
	if cur != a {
		return fmt.Errorf("signaling needs a running host: %w", server.ErrUnavailable)
	}
	return nil
}

func (c *Coordination) lockMutation()   { c.mutation <- struct{}{} }
func (c *Coordination) unlockMutation() { <-c.mutation }
