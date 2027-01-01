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

// Client is the core for one host and account. Its methods are safe to call from
// several goroutines.
type Client struct {
	log    *slog.Logger
	now    func() time.Time
	launch launchFunc
	// tlsBase is a test's TLS configuration for coordination, signaling and
	// regular speed tests; nil selects the platform's.
	tlsBase *tls.Config
	// regularTransport and regularAuth are Config.RegularTransport and
	// Config.RegularAuth.
	regularTransport *http.Transport
	regularAuth      func(*http.Request) error
	// sleep waits d or until ctx ends, and reports whether the full wait passed.
	sleep func(ctx context.Context, d time.Duration) bool
	// budget returns a context that ends after the wait budget d.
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
	// done closes when the first Close has stopped everything.
	done chan struct{}

	mu sync.Mutex
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	gen int64
	// +checklocks:mu
	changed chan struct{}
	// +checklocks:mu
	last Status
	// +checklocks:mu
	priv [32]byte
	// +checklocks:mu
	key engine.NodePrivate
	// +checklocks:mu
	host Host
	// launched is the host description whose knobs the running or starting
	// engine has.
	// +checklocks:mu
	launched Host
	// +checklocks:mu
	strict bool
	// +checklocks:mu
	local bool
	// +checklocks:mu
	cred credential
	// +checklocks:mu
	pending *credRequest
	// +checklocks:mu
	refused string
	// +checklocks:mu
	enroll enrollBackoff
	// +checklocks:mu
	nextReq int
	// +checklocks:mu
	nextAct int
	// speedWatch and watchMetered are the arguments of SetSpeedWatch. auto is the
	// automatic check's Tester, nil until a read needs one, and watches its
	// watchers by route serial.
	// +checklocks:mu
	speedWatch, watchMetered bool
	// +checklocks:mu
	auto *autoTester
	// +checklocks:mu
	watches map[uint64]*routeWatch
	// routeSerial numbers the routes the Client opens, so a gateway hook that a
	// retired route raised late is not taken for the route that replaced it.
	routeSerial atomic.Uint64
	// +checklocks:mu
	actions []Action
	// +checklocks:mu
	state *policy.State
	// +checklocks:mu
	routes map[string]*route
	// stages are the routes that StageRoute made and Activate has not yet made live,
	// by serial. regular maps the ID of each Regular open to its serial: such an open
	// serves nothing, so suspension, metering and reopen never see it.
	// +checklocks:mu
	stages map[uint64]*stage
	// +checklocks:mu
	regular map[string]uint64
	// suspended is set while the gateway is shut down for the background;
	// reopen lists the routes it closed.
	// +checklocks:mu
	suspended bool
	// +checklocks:mu
	reopen []string
	// suspensions counts the times the Client became suspended, so that a test
	// tells that one ended it though the app is back.
	// +checklocks:mu
	suspensions uint64
	// playback is the reading PlaybackSpeed answers from, and playbackFloor the
	// earliest start of a request that may set one; see
	// invalidatePlaybackLocked.
	// +checklocks:mu
	playback playbackSample
	// +checklocks:mu
	playbackFloor time.Time
	// backgroundActive is this Client's claim that the app still has work for it
	// in the background; it keeps the Client visible while the app is away.
	// +checklocks:mu
	backgroundActive bool
	// +checklocks:mu
	keepWarm bool // the app asked for the engine to be kept running; see SetKeepWarm
	// +checklocks:mu
	coord coordState
	// search is the Client's record of its search for a direct path; see
	// observeSearchLocked.
	// +checklocks:mu
	search pathSearch
	// platSeq is the number of the latest SetPlatform call whose state the Client
	// took, and costGen the highest cost generation it has seen. active holds the
	// cancel function of every running active test, by the key nextActive minted;
	// see startActiveLocked.
	// +checklocks:mu
	platSeq, costGen uint64
	// +checklocks:mu
	active map[uint64]activeTest
	// +checklocks:mu
	nextActive uint64
	// wake is closed and replaced by wakeLocked, to wake a wait on a change that
	// leaves Status as it was: searchableLocked changing (a Client with
	// backgroundActive set while the app leaves the foreground), a suspension and
	// the end of a stage. canSearch is the last searchableLocked value seen.
	// +checklocks:mu
	wake chan struct{}
	// +checklocks:mu
	canSearch bool
}

// pathSearch is the record of one search for a direct path: the engine looks,
// and an Automatic start waits for it. The Client's lock guards it.
type pathSearch struct {
	// since is when the engine began to look; zero when no search runs.
	since time.Time
	// evidence is since when the search has had a counting credential and working
	// coordination; zero when it has not.
	evidence time.Time
	// gen and epoch are the engine generation and route epoch the search began
	// on; a new one of either begins a new search.
	gen, epoch int64
	// seen is the wall time of the last observation. Ticks end every observation
	// by 250 ms, so a longer gap is a suspend, whoever settles first.
	seen time.Time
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

// New creates a Client. It opens nothing on the network. It returns ErrInvalid
// for a node key of another length and for a RegularTransport that dials TLS
// itself.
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
	// A transport that dials TLS itself chooses its own protocol, so a speed test
	// cannot hold it to HTTP/1.1.
	if rt := cfg.RegularTransport; rt != nil && (rt.DialTLSContext != nil || rt.DialTLS != nil) { //nolint:staticcheck // refusing the deprecated field needs reading it
		return nil, fmt.Errorf("%w: RegularTransport must not set DialTLSContext or DialTLS", ErrInvalid)
	}
	c := &Client{
		log: cfg.Logger, now: o.now, launch: o.launch, sleep: o.sleep, budget: o.budget, probe: o.probe, tlsBase: o.tlsBase, openHook: o.openHook,
		stop: make(chan struct{}), done: make(chan struct{}), changed: make(chan struct{}), wake: make(chan struct{}), routes: map[string]*route{},
		stages: map[uint64]*stage{}, regular: map[string]uint64{}, active: map[uint64]activeTest{}, watches: map[uint64]*routeWatch{},
		priv: priv, key: engine.NodePrivateFromBytes(priv), regularTransport: cfg.RegularTransport, regularAuth: cfg.RegularAuth,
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
	c.state = policy.New() // +checklocksignore: c is not shared yet
	c.gw = gateway.New(gateway.Config{
		Transport: c.upstream, Logger: c.log, Now: c.now,
		Hooks: gateway.Hooks{Misdirected: c.onMisdirected, Read: c.onRead, Failed: c.onFailed, Playback: c.onPlayback},
	})
	c.warm = warm.New(warm.Config[session]{
		Start:   c.startSession,
		Changed: c.onEngineChanged,
		OnError: func(err error) { c.log.Warn("engine start failed", "error", err) },
		Now:     c.now,
		Column:  o.column,
		Inline:  o.inline,
	})
	c.warm.MarkEnabled(false)
	// The Client registers and reads the platform state under its own lock, the one
	// platformChanged takes: a SetPlatform that lands meanwhile applies its newer
	// state after this, so neither visibility nor the route epoch can go back.
	c.mu.Lock()
	p, seq, costGen := registerClient(c)
	c.platSeq, c.costGen = seq, costGen
	c.state.SetEpoch(p.RouteEpoch)
	var fx effects
	c.visibilityLocked(p.Foreground, &fx)
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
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
	a := launchArgs{host: c.host, key: c.key, policy: policyFor(c.host), headers: c.engineHeaders(c.host, c.priv), status: c.onCoordStatus, tls: c.tlsFor, log: c.log}
	ok := c.host.Available && !c.closed
	if ok {
		c.launched = c.host
	}
	c.mu.Unlock()
	if !ok {
		return nil, errNoHost
	}
	return c.launch(ctx, a)
}

// onEngineChanged follows the engine's start and stop: coordination runs with
// the engine and ends with it.
func (c *Client) onEngineChanged() {
	c.mu.Lock()
	sess, ok := c.warm.Session()
	switch {
	case !ok:
		c.cancelCoordLocked()
		c.coord.sess, c.coord.up = nil, nil
	case !c.coord.running || c.coord.sess != sess:
		c.startCoordLocked(sess)
	}
	// The host may have changed while the engine started.
	c.applyKnobsLocked()
	// The intent that started the engine can be older than the host, and then it asked for nothing.
	if ok && !c.closed && c.eligibleLocked() {
		c.demandCredentialLocked()
	}
	c.settleLocked()
	c.mu.Unlock()
}

// NodeKey returns the node private key, for the app's secure store only. It
// never appears in an action, a log or a request.
func (c *Client) NodeKey() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.priv[:]...)
}

// pubKeyLocked returns the public key in its nodekey: form.
//
// +checklocks:c.mu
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
//
// +checklocks:c.mu
func (c *Client) statusLocked() Status {
	now := c.now()
	p := currentPlatform()
	d := c.decideLocked()
	st := Status{Engine: c.warm.State(), LowPower: p.LowPower, NetworkCost: p.NetworkCost, Path: "regular", Advice: "regular", AdviceReason: d.Reason,
		Offered: c.host.Available, Refusal: c.refused, Enrolled: c.credOKLocked(now)}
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
	if sess, ok := c.warm.Session(); ok {
		st.ReceiveBufferBytes = sess.ReceiveBufferBytes()
		if sess.LocalNetworkDenied() {
			st.Facts = append(st.Facts, FactLocalNetworkDenied)
		}
	}
	if c.warm.StartFailed() {
		st.Facts = append(st.Facts, FactEngineFailed)
	}
	if c.coord.registerFailed || c.coord.netmapFailed {
		st.Facts = append(st.Facts, FactCoordinationFailed)
	}
	slices.Sort(st.Facts)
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

// eligibleLocked reports whether the Client can use a direct path: the host is
// available, no Local route is active, no credential refusal holds, and
// coordination was not stopped by a status the host lists in StopOn. Committed
// demand and credential requests that intents make read it.
//
// +checklocks:c.mu
func (c *Client) eligibleLocked() bool {
	return c.host.Available && !c.local && c.refused == "" && !c.coord.stopped
}

// passiveLocked reports whether demand that is only likely may run the engine:
// the Client is eligible, low power is off and no udp_blocked fact is live.
//
// +checklocks:c.mu
func (c *Client) passiveLocked() bool {
	return c.eligibleLocked() && !currentPlatform().LowPower && !c.state.Has(policy.UDPBlocked, c.now())
}

// searchableLocked reports whether a start can still find a direct path: the
// Client is eligible and not strict, the app is in the foreground, no network
// fact that rules Direct out and no path_not_found memo holds, the advice is not
// Direct yet, and a credential counts or a request for one is out. "Not Direct
// yet" rather than "no path" keeps the search going while a warm path waits for
// a new credential, as after a switch from Direct only or a 401. A Client in an
// enrollment back-off with no request out is not searchable: no path can come
// before the back-off ends.
//
// +checklocks:c.mu
func (c *Client) searchableLocked(now time.Time) bool {
	if !c.eligibleLocked() || c.strict || !currentPlatform().Foreground {
		return false
	}
	for _, f := range []policy.Fact{policy.UDPBlocked, policy.UDPSlow, policy.DirectUnavailable} {
		if c.state.Has(f, now) {
			return false
		}
	}
	return !c.state.Missed(now) && !c.decideLocked().Direct && (c.credOKLocked(now) || c.pending != nil)
}

// observeSearchLocked keeps the search record and the path_not_found memo in step
// with the Client's state. settleLocked runs it first, on every state change and
// at the end of every tick.
//
// A search runs while the Client is searchable and the engine starts or runs. A
// new engine generation or route epoch begins a new one, and so does a host
// identity change (setHost clears the record) and a suspend gap: more than
// warm.SuspendGap since the last observation, whoever made it. Its evidence runs
// while a credential counts and coordination works: its first requests succeeded
// and no later one stands failed. A ticket that lapsed ends it, though no settle
// saw it lapse (SetCredential). A search that has had PathSearchBound of
// evidence writes the memo for the route epoch. A confirmed direct path ends the
// memo.
//
// +checklocks:c.mu
func (c *Client) observeSearchLocked(now time.Time) {
	if c.pathDirectLocked() {
		c.state.ClearMiss()
	}
	s := &c.search
	if !c.searchableLocked(now) || c.warm.State() == "off" {
		*s = pathSearch{}
		return
	}
	wall := now.Round(0) // the wall clock counts the time the device slept
	if !s.since.IsZero() && wall.Sub(s.seen) > warm.SuspendGap {
		*s = pathSearch{}
	}
	if gen, epoch := c.warm.Generation(), c.state.Epoch(); s.since.IsZero() || s.gen != gen || s.epoch != epoch {
		*s = pathSearch{since: now, gen: gen, epoch: epoch}
	}
	s.seen = wall
	switch {
	case !c.credOKLocked(now) || !c.coord.ok || c.coord.registerFailed || c.coord.netmapFailed:
		s.evidence = time.Time{}
	case s.evidence.IsZero():
		s.evidence = now
	}
	if !s.evidence.IsZero() && !now.Before(s.evidence.Add(policy.PathSearchBound)) {
		c.state.NoteMiss(now)
		*s = pathSearch{}
	}
}

// settleLocked raises the generation and wakes waiters when anything in Status
// changed since the last call. Every method that changes state calls it before
// it unlocks.
//
// +checklocks:c.mu
func (c *Client) settleLocked() {
	c.endStaleWatchesLocked()
	now := c.now()
	c.observeSearchLocked(now)
	if can := c.searchableLocked(now); can != c.canSearch {
		c.canSearch = can
		c.wakeLocked()
	}
	c.warm.MarkEligible(c.eligibleLocked())
	c.warm.MarkPassive(c.passiveLocked())
	st := c.statusLocked()
	if reflect.DeepEqual(st, c.last) {
		return
	}
	c.last = st
	c.gen++
	close(c.changed)
	c.changed = make(chan struct{})
}

// wakeLocked wakes every wait that selects on c.wake. A wait reads c.wake in the
// same critical section as the state it waits on, so a change after that read
// closes the channel the wait holds.
//
// +checklocks:c.mu
func (c *Client) wakeLocked() {
	close(c.wake)
	c.wake = make(chan struct{})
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
// gateway. It returns once they have stopped, and a second call waits for that
// too.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		<-c.done
		return nil
	}
	c.closed = true
	c.backgroundActive = false
	c.cancelCoordLocked()
	c.cancelAllActiveLocked()
	c.invalidatePlaybackLocked()
	c.dropAutoLocked()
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
	close(c.done)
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

// activeTest is one running speed test: the cost generation it started on,
// whether it may use paid data, and what stops it.
type activeTest struct {
	costGen      uint64
	allowMetered bool
	cancel       func()
}

// startActiveLocked is the one way a speed test starts. It refuses with
// ErrClosed on a closed Client, with ErrMetered while the network cost is not
// unmetered unless allowMetered is set, and with ErrNotReady while the Client is
// suspended. Otherwise it registers cancel and returns the key for
// endActiveLocked and the cost generation the test started on. The check and the
// registration share the Client's lock, so a SetPlatform either lands before the
// check, and the test is refused, or cancels it through platformChanged.
//
// The Client calls cancel under its lock: it must neither block nor take it, as a
// context.CancelFunc does not.
//
// +checklocks:c.mu
func (c *Client) startActiveLocked(allowMetered bool, cancel func()) (id, costGen uint64, err error) {
	if c.closed {
		return 0, 0, ErrClosed
	}
	cost, gen := currentCost()
	if !allowMetered && cost != NetworkCostUnmetered {
		return 0, 0, ErrMetered
	}
	if c.suspended {
		return 0, 0, ErrNotReady
	}
	c.nextActive++
	c.active[c.nextActive] = activeTest{costGen: gen, allowMetered: allowMetered, cancel: cancel}
	return c.nextActive, gen, nil
}

// countsLocked reports whether the result of test id counts: the Client has not
// cancelled it, and, unless it may use paid data, no network cost other than
// unmetered was set since it started, delivered to this Client yet or not.
//
// +checklocks:c.mu
func (c *Client) countsLocked(id uint64) bool {
	a, ok := c.active[id]
	if !ok {
		return false
	}
	_, gen := currentCost()
	return a.allowMetered || a.costGen == gen
}

// endActiveLocked drops the registration of a finished test and reports whether
// its result counts.
//
// +checklocks:c.mu
func (c *Client) endActiveLocked(id uint64) bool {
	counts := c.countsLocked(id)
	delete(c.active, id)
	return counts
}

// cancelActiveLocked cancels and drops every test that started on a cost
// generation below gen and may not use paid data.
//
// +checklocks:c.mu
func (c *Client) cancelActiveLocked(gen uint64) {
	for id, a := range c.active {
		if !a.allowMetered && a.costGen < gen {
			delete(c.active, id)
			a.cancel()
		}
	}
}

// cancelAllActiveLocked cancels and drops every test.
//
// +checklocks:c.mu
func (c *Client) cancelAllActiveLocked() {
	for id, a := range c.active {
		delete(c.active, id)
		a.cancel()
	}
}

// nextActionID returns a new action ID.
//
// +checklocks:c.mu
func (c *Client) nextActionID() string {
	c.nextAct++
	return "a" + strconv.Itoa(c.nextAct)
}

// addActionLocked adds a to the pending actions.
//
// +checklocks:c.mu
func (c *Client) addActionLocked(a Action) {
	a.ID = c.nextActionID()
	a.Generation = c.gen + 1
	c.actions = append(c.actions, a)
}

// dropActionsLocked removes every pending action that match selects.
//
// +checklocks:c.mu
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
