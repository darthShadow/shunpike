package device

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
)

// tickEvery is how often the Client reads the path, renews credentials and ends
// expired demand.
const tickEvery = 250 * time.Millisecond

// Client is the core for one host and account.
type Client struct {
	log    *slog.Logger
	now    func() time.Time
	launch launchFunc
	// tlsBase is a test's TLS configuration for coordination and signaling; nil
	// selects the platform's.
	tlsBase *tls.Config
	// sleep waits d or until ctx ends, and reports whether the full wait passed.
	sleep func(ctx context.Context, d time.Duration) bool
	// budget returns a context that ends after the readiness budget d.
	budget func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)
	// probe reports whether a STUN probe of the servers got no reply.
	probe func(ctx context.Context, log *slog.Logger, servers []string) bool
	// openHook is a test's step between the stages of an open that run outside the
	// lock: "bind" before the gateway stages the route, "publish" before Activate
	// rechecks and records it.
	openHook func(stage string)
	warm     *warm.Controller[session]
	gw       *gateway.Gateway
	stop     chan struct{}
	wg       sync.WaitGroup

	mu      sync.Mutex
	closed  bool
	gen     int64
	changed chan struct{}
	last    Status
	priv    [32]byte
	key     engine.NodePrivate
	host    Host
	strict  bool
	local   bool
	cred    credential
	pending *credRequest
	refused string
	enroll  enrollBackoff
	nextReq int
	nextAct int
	// nextSample numbers sample requests.
	nextSample int
	// routeSerial numbers the routes the Client opens, so a gateway hook that a
	// retired route raised late is not taken for the route that replaced it.
	routeSerial atomic.Uint64
	actions     []Action
	state       *policy.State
	routes      map[string]*route
	// stages are the routes that StageRoute made and Activate has not yet made live,
	// by serial. regular maps the ID of each Regular open to its serial: such an open
	// serves nothing, so suspension, metering and reopen never see it.
	stages  map[uint64]*stage
	regular map[string]uint64
	// readDirect and readRegular are the full readings behind the state's
	// evidence, for Comparison; they follow the state's epoch.
	readDirect, readRegular *Reading
	// suspended is set while the gateway is shut down for the background;
	// reopen lists the routes it closed.
	suspended bool
	reopen    []string
	// backgroundMedia is this Client's claim that the app plays its media in the
	// background; it keeps the Client visible while the app is away.
	backgroundMedia bool
	coord           coordState
}

// clientOptions replace the Client's clocks, launcher and loops in tests.
type clientOptions struct {
	launch  launchFunc
	now     func() time.Time
	sleep   func(ctx context.Context, d time.Duration) bool
	budget  func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)
	probe   func(ctx context.Context, log *slog.Logger, servers []string) bool
	tlsBase *tls.Config
	column  warm.Column
	// openHook is the Client's openHook.
	openHook func(stage string)
	// noTick keeps the Client from running its own tick loop; a test calls tick.
	noTick bool
	// inline starts the engine on the caller's goroutine.
	inline bool
}

// New creates a Client. It opens nothing on the network.
func New(c Config) (*Client, error) { return newClient(c, clientOptions{}) }

func newClient(cfg Config, o clientOptions) (*Client, error) {
	var priv [32]byte
	switch len(cfg.NodeKey) {
	case 0:
		_, _ = rand.Read(priv[:])
	case 32:
		copy(priv[:], cfg.NodeKey)
	default:
		return nil, fmt.Errorf("%w: a node key is 32 bytes", ErrInvalid)
	}
	c := &Client{
		log: cfg.Logger, now: o.now, launch: o.launch, sleep: o.sleep, budget: o.budget, probe: o.probe, tlsBase: o.tlsBase, openHook: o.openHook,
		stop: make(chan struct{}), changed: make(chan struct{}), routes: map[string]*route{},
		stages: map[uint64]*stage{}, regular: map[string]uint64{},
		priv: priv, key: engine.NodePrivateFromBytes(priv),
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.launch == nil {
		c.launch = launchLive
	}
	if c.sleep == nil {
		c.sleep = sleepFor
	}
	if c.budget == nil {
		c.budget = func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, d)
		}
	}
	if c.probe == nil {
		c.probe = probeBlocked
	}
	p := currentPlatform()
	c.state = policy.New(c.now())
	c.state.SetEpoch(p.RouteEpoch, c.now())
	c.gw = gateway.New(gateway.Config{
		Transport: c.upstream, Logger: c.log, Now: c.now, Window: policy.SlowWindow,
		Hooks: gateway.Hooks{Misdirected: c.onMisdirected, Window: c.onWindow, Failed: c.onFailed},
	})
	c.warm = warm.New(warm.Config[session]{
		Start:   c.startSession,
		Changed: c.onEngineChanged,
		OnError: func(err error) { c.log.Warn("engine start failed", "error", err) },
		Now:     c.now,
		Column:  o.column,
		Inline:  o.inline,
	})
	c.warm.Enable(false)
	c.warm.SetVisible(p.Foreground)
	c.settleNow()
	registerClient(c)
	if !o.noTick {
		c.wg.Go(c.tickLoop)
	}
	return c, nil
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// effects are calls into the warm controller, the gateway and coordination.
// They run after the Client's lock is released, because the controller calls
// back into the Client.
type effects []func()

func (e *effects) add(f func()) { *e = append(*e, f) }

func (e effects) run() {
	for _, f := range e {
		f()
	}
}

// upstream is the gateway's transport: the running engine's.
func (c *Client) upstream() (http.RoundTripper, error) {
	sess, ok := c.warm.Session()
	if !ok {
		return nil, errors.New("no engine is running")
	}
	return sess.RoundTripper(), nil
}

// startSession is the warm controller's start function.
func (c *Client) startSession(ctx context.Context) (session, error) {
	c.mu.Lock()
	a := launchArgs{host: c.host, key: c.key, policy: policyFor(c.host), headers: c.headersGen, status: c.onCoordStatus, tls: c.tlsFor, log: c.log}
	ok := c.host.Available && !c.closed
	c.mu.Unlock()
	if !ok {
		return nil, errNoHost
	}
	return c.launch(ctx, a)
}

// onEngineChanged follows the engine's start and stop: coordination runs with
// the engine and ends with it.
func (c *Client) onEngineChanged() {
	sess, ok := c.warm.Session()
	c.mu.Lock()
	var fx effects
	switch {
	case !ok:
		c.cancelCoordLocked()
		c.coord.sess = nil
	case !c.coord.running || c.coord.sess != sess:
		c.startCoordLocked(sess)
		fx.add(func() { c.watchReady(sess) })
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}

// NodeKey returns the node private key, for the app's secure store only. It
// never appears in an action, a log or a request.
func (c *Client) NodeKey() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.priv[:]...)
}

// pubKeyLocked returns the public key in its nodekey: form.
func (c *Client) pubKeyLocked() string { return c.key.Public().String() }

// Status returns the Client's state and its pending actions.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settleLocked()
	st := c.statusLocked()
	st.Generation = c.gen
	return st
}

// statusLocked computes Status with a zero Generation.
func (c *Client) statusLocked() Status {
	now := c.now()
	p := currentPlatform()
	d := c.decideLocked()
	st := Status{Engine: c.warm.State(), LowPower: p.LowPower, Path: "regular", Advice: "regular", AdviceReason: d.Reason}
	if d.Direct {
		st.Advice, st.AdviceReason = "direct", ""
	}
	switch {
	case c.local:
		st.Path = "local"
	case c.host.Available && c.pathDirectLocked():
		st.Path = "direct"
	}
	for _, f := range c.state.Facts(now) {
		st.Facts = append(st.Facts, string(f))
	}
	if sess, ok := c.warm.Session(); ok && sess.LocalNetworkDenied() {
		st.Facts = append(st.Facts, FactLocalNetworkDenied)
		slices.Sort(st.Facts)
	}
	for _, a := range c.actions {
		a.RouteIDs = append([]string(nil), a.RouteIDs...)
		st.Actions = append(st.Actions, a)
	}
	return st
}

// settleNow settles the status under the lock.
func (c *Client) settleNow() {
	c.mu.Lock()
	c.settleLocked()
	c.mu.Unlock()
}

// settleLocked raises the generation and wakes waiters when anything in Status
// changed since the last call. Every method that changes state calls it before
// it unlocks.
func (c *Client) settleLocked() {
	st := c.statusLocked()
	if reflect.DeepEqual(st, c.last) {
		return
	}
	c.last = st
	c.gen++
	close(c.changed)
	c.changed = make(chan struct{})
}

// WaitChange returns once Status.Generation is greater than after. It returns
// ErrClosed after Close and ctx's error when ctx ends first.
func (c *Client) WaitChange(ctx context.Context, after int64) (int64, error) {
	for {
		c.mu.Lock()
		if c.closed {
			gen := c.gen
			c.mu.Unlock()
			return gen, ErrClosed
		}
		if c.gen > after {
			gen := c.gen
			c.mu.Unlock()
			return gen, nil
		}
		ch := c.changed
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			c.mu.Lock()
			gen := c.gen
			c.mu.Unlock()
			return gen, ctx.Err()
		}
	}
}

// Close stops everything the Client started: the engine, coordination and the
// gateway. A second call does nothing.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.backgroundMedia = false
	c.cancelCoordLocked()
	var fx effects
	c.discardStagesLocked(&fx)
	close(c.stop)
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
	fx.run()
	unregisterClient(c)
	c.warm.Close()
	c.gw.Stop()
	c.wg.Wait()
	return nil
}

func (c *Client) tickLoop() {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			c.tick(c.now())
		}
	}
}

// nextActionID returns a new action ID.
func (c *Client) nextActionID() string {
	c.nextAct++
	return "a" + strconv.Itoa(c.nextAct)
}

// addActionLocked adds a to the pending actions.
func (c *Client) addActionLocked(a Action) {
	a.ID = c.nextActionID()
	a.Generation = c.gen + 1
	c.actions = append(c.actions, a)
}

// dropActionsLocked removes every pending action that match selects.
func (c *Client) dropActionsLocked(match func(Action) bool) {
	kept := c.actions[:0]
	for _, a := range c.actions {
		if !match(a) {
			kept = append(kept, a)
		}
	}
	for i := len(kept); i < len(c.actions); i++ {
		c.actions[i] = Action{}
	}
	c.actions = kept
}
