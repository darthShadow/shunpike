package device

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/speedtest"
)

// CheckSpeed asks whether route carries neededBps, in bits per second, in dir,
// by a short test against Host.SpeedTestURL; see speedtest.Tester.Check for the
// verdicts. A call that returns an error returns speedtest.VerdictUnknown.
//
// A test runs only while the network cost is unmetered, unless allowMetered
// says that the user agreed to this one test on any network. Otherwise the call
// returns ErrMetered and sends nothing. No test starts while the app is hidden,
// that is neither in the foreground nor active in the background
// (SetBackgroundActive): the call returns ErrNotReady and sends nothing.
//
// A running test ends with no result in five cases: Close returns ErrClosed, a
// network cost other than unmetered returns ErrMetered (never with
// allowMetered), a hidden app returns ErrNotReady, a new host identity (SetHost
// or RefreshHost) returns ErrStale, and the end of ctx returns ctx's error. When
// more than one of them applies, the first in that order wins.
//
// A direct test needs an available host and a running engine, and returns
// ErrNotReady without them. It starts no engine: NoteIntent(IntentCommitted)
// asks for one, and AwaitPath also waits for the path, except on a strict Client
// and while the app is not in the foreground, where it returns at once. It holds
// a running engine as an open route does, while it runs and for the grace period
// after, and leaves a committed intent as it was.
//
// A test without a Host.SpeedTestURL, and a regular test without an available
// host, returns speedtest.ErrUnsupported. An unknown route returns ErrInvalid.
// Every other result and error is speedtest's.
func (c *Client) CheckSpeed(ctx context.Context, route speedtest.Route, dir speedtest.Direction, neededBps int64, allowMetered bool) (speedtest.CheckResult, error) {
	res, err := runSpeed(ctx, c, route, allowMetered, func(ctx context.Context, t *speedtest.Tester) (speedtest.CheckResult, error) {
		return t.Check(ctx, route, dir, neededBps)
	})
	if err != nil {
		return speedtest.CheckResult{Verdict: speedtest.VerdictUnknown}, err
	}
	return res, nil
}

// FullSpeed measures the speed that route keeps in dir; see
// speedtest.Tester.FullSpeed. It can move far more data than CheckSpeed.
// Refusals, endings and errors are those of CheckSpeed, and an error comes with
// no result.
func (c *Client) FullSpeed(ctx context.Context, route speedtest.Route, dir speedtest.Direction, allowMetered bool) (speedtest.FullResult, error) {
	return runSpeed(ctx, c, route, allowMetered, func(ctx context.Context, t *speedtest.Tester) (speedtest.FullResult, error) {
		return t.FullSpeed(ctx, route, dir)
	})
}

// runSpeed is the one body of CheckSpeed and FullSpeed. It registers the test
// with startActiveLocked, runs it on a Tester of its own, and drops the result
// of a test that the Client cancelled or that ctx ended.
func runSpeed[R any](ctx context.Context, c *Client, route speedtest.Route, allowMetered bool, run func(context.Context, *speedtest.Tester) (R, error)) (R, error) {
	var none, res R
	if route != speedtest.RouteDirect && route != speedtest.RouteRegular {
		return none, fmt.Errorf("%w: unknown speed test route %d", ErrInvalid, route)
	}
	testCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The host is read where the test registers, so a SetHost either lands first,
	// and the test runs on the new host, or cancels it.
	c.mu.Lock()
	id, costGen, err := c.startActiveLocked(allowMetered, cancel)
	h, suspensions := c.host, c.suspensions
	c.mu.Unlock()
	if err != nil {
		return none, err
	}
	t, done, err := c.speedTester(h, route, allowMetered, id)
	if err == nil {
		res, err = run(testCtx, t)
		done()
	}
	c.mu.Lock()
	counts, closed, hidden := c.endActiveLocked(id), c.closed, c.suspensions != suspensions
	_, now := currentCost()
	c.mu.Unlock()
	switch {
	case !counts && closed:
		return none, ErrClosed
	case !counts && !allowMetered && now != costGen:
		return none, ErrMetered
	case !counts && hidden:
		return none, ErrNotReady
	case !counts:
		// Close, the cost and a hidden app are ruled out, so a new host identity
		// cancelled it.
		return none, ErrStale
	case err != nil && ctx.Err() != nil:
		return none, ctx.Err()
	}
	return res, err
}

// speedTester returns a Tester for one test of h on route, and done, which ends
// it. A direct test holds a running engine until done, under a warm key made
// from its registration id, and starts none.
func (c *Client) speedTester(h Host, route speedtest.Route, allowMetered bool, id uint64) (t *speedtest.Tester, done func(), err error) {
	// SetHost releases the engine of a host that went away only after it unlocks.
	if route == speedtest.RouteDirect && !h.Available {
		return nil, nil, ErrNotReady
	}
	if !h.Available || h.SpeedTestURL == "" {
		return nil, nil, fmt.Errorf("%w: the host names no speed test URL", speedtest.ErrUnsupported)
	}
	var cfg speedtest.Config
	release := func() {}
	if route == speedtest.RouteDirect {
		key := "test/" + strconv.FormatUint(id, 10)
		sess, ok := c.warm.HoldRunning(key)
		if !ok {
			return nil, nil, ErrNotReady
		}
		release = func() { c.warm.Closed(key) }
		dial := policyFor(h)
		dial.KeepAlive = 0 // an idle test connection does not keep the peer alive
		// No Auth: a direct speed test sends no credential, and the host uses the
		// source-attributed peer key for slot accounting only.
		cfg = speedtest.Config{Engine: sess.Engine(), Peer: h.NodeKey, TLSPin: h.TLSPin, DirectURL: h.SpeedTestURL, DirectPolicy: dial}
	} else {
		cfg = c.regularConfig(h, allowMetered)
	}
	t, err = speedtest.NewTester(cfg)
	if err != nil {
		release()
		return nil, nil, err
	}
	return t, func() {
		_ = t.Close()
		release()
	}, nil
}

// regularConfig is the Tester configuration of h's regular route. It is the only
// one that carries Config.RegularAuth.
func (c *Client) regularConfig(h Host, allowMetered bool) speedtest.Config {
	transport := c.regularTransport
	if transport == nil {
		transport = c.speedTransport(h, allowMetered)
	}
	return speedtest.Config{RegularURL: h.SpeedTestURL, Auth: c.regularAuth, RegularTransport: transport}
}

// speedTransport is the transport of a regular test on a Client without a
// Config.RegularTransport. It verifies the server as coordination does and sets
// no proxy, which would carry the traffic outside the bound socket. For a test
// that may not use paid data it binds each socket before it connects.
func (c *Client) speedTransport(h Host, allowMetered bool) *http.Transport {
	var d net.Dialer
	if !allowMetered {
		d.Control = bindTestSocket
	}
	name := ""
	if u, err := url.Parse(h.SpeedTestURL); err == nil {
		name = u.Hostname()
	}
	return &http.Transport{DialContext: d.DialContext, TLSClientConfig: c.tlsFor(name)}
}

var socketBinder struct {
	mu sync.RWMutex
	// +checklocks:mu
	bind func(fd int) error
}

// SetSocketBinder installs the process-wide socket binder, which Android uses.
// There, a regular speed test that may not use paid data, on a Client without a
// Config.RegularTransport, calls bind with each non-loopback socket before it
// connects. bind binds fd to the unmetered network or returns an error, which
// fails the dial; it must not close fd. With no binder installed such a test
// sends nothing: FullSpeed returns speedtest.ErrUnsupported, and CheckSpeed
// answers unknown with speedtest.ReasonUnsupported. Other platforms do not use it.
func SetSocketBinder(bind func(fd int) error) {
	socketBinder.mu.Lock()
	socketBinder.bind = bind
	socketBinder.mu.Unlock()
}

// bindsByInterface reports whether a test socket is bound to the default route's
// interface. It is true on Apple systems; tests replace it to run that path on
// any platform, and bindToInterface with it.
var (
	bindsByInterface = func() bool { return runtime.GOOS == "darwin" || runtime.GOOS == "ios" }
	bindToInterface  = setBoundInterface
)

// bindTestSocket is the dial control of a test that may not use paid data. It
// keeps the socket off any network but the one the platform state judges
// unmetered, or fails the dial, with nothing sent. A loopback address leaves the
// device on no network and stays unbound.
func bindTestSocket(network, address string, conn syscall.RawConn) error {
	if ap, err := netip.ParseAddrPort(address); err == nil && ap.Addr().Unmap().IsLoopback() {
		return nil
	}
	var bind func(fd int) error
	switch {
	case usesVerifier():
		socketBinder.mu.RLock()
		bind = socketBinder.bind
		socketBinder.mu.RUnlock()
		if bind == nil {
			return fmt.Errorf("%w: no socket binder is installed", speedtest.ErrUnsupported)
		}
	case bindsByInterface():
		// One read, so the cost and the name belong to the same network.
		p := currentPlatform()
		if p.NetworkCost != NetworkCostUnmetered {
			return ErrMetered
		}
		if p.DefaultRouteInterface == "" {
			return fmt.Errorf("%w: the platform names no default route interface", speedtest.ErrUnsupported)
		}
		ifi, err := net.InterfaceByName(p.DefaultRouteInterface)
		if err != nil {
			return fmt.Errorf("default route interface %q: %w", p.DefaultRouteInterface, err)
		}
		bind = func(fd int) error { return bindToInterface(fd, network, ifi.Index) }
	default:
		return nil
	}
	var bindErr error
	if err := conn.Control(func(fd uintptr) { bindErr = bind(int(fd)) }); err != nil {
		return fmt.Errorf("bind the test socket: %w", err)
	}
	if bindErr != nil {
		return fmt.Errorf("bind the test socket: %w", bindErr)
	}
	return nil
}

// autoTester is the Tester of the automatic check. There is one for a host
// identity, its SpeedTestURL and a running engine.
type autoTester struct {
	t      *speedtest.Tester
	engine *engine.Engine
}

// routeWatch is the automatic check's watcher of one route.
type routeWatch struct {
	w     *speedtest.Watcher
	ref   gateway.RouteRef
	epoch int64  // the route epoch it was made on
	id    uint64 // its registration in Client.active
	// cancel ends the watcher and its running check. The goroutine that the
	// watcher's making started then closes it, outside the Client's lock.
	cancel context.CancelFunc
}

// SetSpeedWatch turns the automatic speed check on or off; it is off until this
// call. While it is on, the time each direct route's downloads fall behind its
// NeedKbps is counted, and a route far enough behind gets a check of the regular
// route; speedtest.Tester.Watch says when. When that check passes, a route still
// that far behind leaves Direct, and one that is not leaves if it falls that far
// behind again within a minute on the same path and network: ActionFallback with
// reason udp_slow, or ActionStop if strict mode came on while the check ran. A
// pass that goes unused for that minute expires, and the route can then be
// checked again. A strict Client judges no route's speed, so it starts no check.
// allowMetered lets the checks run on a metered or unknown network; without it
// they run only on an unmetered one. A change of either argument cancels a
// running check.
func (c *Client) SetSpeedWatch(enabled, allowMetered bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || (c.speedWatch == enabled && c.watchMetered == allowMetered) {
		return
	}
	c.speedWatch, c.watchMetered = enabled, allowMetered
	c.dropAutoLocked()
}

// reportSpeedLocked gives what route rt read, and the time it waited for it, to
// the route's watcher, and makes the watcher first when the route has none that
// counts.
//
// +checklocks:c.mu
func (c *Client) reportSpeedLocked(rt *route, bytes int64, waited time.Duration) {
	if !c.speedWatch || rt.need < policy.MinCheckKbps {
		return
	}
	t := c.autoTesterLocked()
	if t == nil {
		return
	}
	sw := c.watches[rt.serial]
	// A cost change cancelled it, though the cost may be unmetered again.
	if sw != nil && !c.countsLocked(sw.id) {
		c.endWatchLocked(rt.serial)
		sw = nil
	}
	if sw == nil {
		if sw = c.watchLocked(t, rt); sw == nil {
			return
		}
	}
	sw.w.Report(bytes, waited)
}

// autoTesterLocked returns the automatic check's Tester, or nil when the host or
// the engine cannot carry one. A new engine drops the old Tester and its
// watchers.
//
// +checklocks:c.mu
func (c *Client) autoTesterLocked() *speedtest.Tester {
	sess, ok := c.warm.Session()
	if !ok || !c.host.Available || c.host.SpeedTestURL == "" {
		return nil
	}
	eng := sess.Engine()
	if c.auto != nil && c.auto.engine == eng {
		return c.auto.t
	}
	c.dropAutoLocked()
	cfg := c.regularConfig(c.host, c.watchMetered)
	cfg.Engine, cfg.Peer = eng, c.host.NodeKey // the watcher follows the peer's path changes
	t, err := speedtest.NewTester(cfg)
	if err != nil {
		c.log.Warn("automatic speed check refused", "error", err)
		return nil
	}
	c.auto = &autoTester{t: t, engine: eng}
	return t
}

// watchLocked makes and registers the watcher of route rt, or returns nil when
// the network cost or a suspended Client refuses it, or the route's need is out
// of the test's range.
//
// +checklocks:c.mu
func (c *Client) watchLocked(t *speedtest.Tester, rt *route) *routeWatch {
	// Every read of an unwatched route comes here, so the refusal that lasts a
	// whole metered network is met before anything is made.
	if cost, _ := currentCost(); !c.watchMetered && cost != NetworkCostUnmetered {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	id, _, err := c.startActiveLocked(c.watchMetered, cancel)
	if err != nil {
		cancel()
		return nil
	}
	sw := &routeWatch{ref: rt.ref(), epoch: c.state.Epoch(), id: id, cancel: cancel}
	need := min(rt.need, math.MaxInt64/1000) * 1000
	w, err := t.Watch(ctx, need, speedtest.Download, func(res speedtest.WatchResult) { c.onSpeedResult(sw, res) })
	if err != nil {
		delete(c.active, id)
		cancel()
		c.log.Debug("automatic speed check refused", "route", rt.id, "error", err)
		return nil
	}
	sw.w = w
	c.watches[rt.serial] = sw
	c.wg.Go(func() {
		<-ctx.Done()
		w.Close()
	})
	return sw
}

// onSpeedResult applies a check of the regular route that sw's watcher ran. An
// answer for a watcher that ended, a route that closed or failed, a passed route
// epoch or a replaced direct path changes nothing, and neither does one that
// does not tell the route to leave.
func (c *Client) onSpeedResult(sw *routeWatch, res speedtest.WatchResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.watches[sw.ref.Serial] != sw || !c.countsLocked(sw.id) {
		return
	}
	rt := c.routeLocked(sw.ref)
	// The platform's epoch can be ahead of the state's while SetPlatform delivers.
	if rt == nil || sw.epoch != c.state.Epoch() || sw.epoch != currentPlatform().RouteEpoch || rt.failed {
		return
	}
	// The check ran beside one direct path. Its answer says nothing about a path
	// the engine has since put in that one's place.
	if sess, ok := c.warm.Session(); !ok || sess.Engine() != c.auto.engine || c.auto.engine.Link(c.host.NodeKey).Epoch != res.PathEpoch {
		return
	}
	// A verdict of 0 is a yes held from an earlier check, which was logged then.
	if res.Regular.Verdict != 0 {
		c.log.Debug("slow judgment", "route", rt.id, "regular", res.Regular.Verdict, "reason", res.Regular.Reason, "behind", res.Behind, "leave", res.Leave)
	} else if res.Leave {
		c.log.Debug("slow leave", "route", rt.id, "behind", res.Behind)
	}
	if res.Leave {
		c.failLocked(sw.ref, policy.SiteSlow, "")
		c.settleLocked()
	}
}

// endWatchLocked ends the watcher of the route of serial and its running check,
// if the route has one.
//
// +checklocks:c.mu
func (c *Client) endWatchLocked(serial uint64) {
	sw, ok := c.watches[serial]
	if !ok {
		return
	}
	delete(c.watches, serial)
	delete(c.active, sw.id)
	sw.cancel()
}

// dropAutoLocked ends every watcher and drops their Tester. A later read makes
// new ones.
//
// +checklocks:c.mu
func (c *Client) dropAutoLocked() {
	for serial := range c.watches {
		c.endWatchLocked(serial)
	}
	c.auto = nil
}

// endStaleWatchesLocked ends the watcher of every route that closed or whose
// route epoch has passed.
//
// +checklocks:c.mu
func (c *Client) endStaleWatchesLocked() {
	for serial, sw := range c.watches {
		if c.routeLocked(sw.ref) == nil || sw.epoch != c.state.Epoch() {
			c.endWatchLocked(serial)
		}
	}
}

// playbackLife is how long a playback reading is answered.
const playbackLife = 30 * time.Second

// playbackSample is the latest playback reading and the direct path it was read
// on: the engine generation and that engine's path epoch. An epoch of 0, which
// no engine issues, means there is no reading.
type playbackSample struct {
	bps        int64
	at         time.Time
	generation int64
	pathEpoch  uint64
}

// PlaybackSpeed returns what the latest download through an open route showed
// the direct path to carry. It sends nothing and changes no advice. It answers
// false while there is no reading of the current direct path from the last 30 s:
// on a closed Client, while the app is hidden, and after a new route epoch, host
// identity or direct path until a request that began since gives one.
func (c *Client) PlaybackSpeed() (PlaybackReading, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.playback
	if p.pathEpoch == 0 {
		return PlaybackReading{}, false
	}
	// By the wall clock, which runs on while the device sleeps.
	age := c.now().Round(0).Sub(p.at.Round(0))
	link, direct := c.directLinkLocked()
	if !direct || link.Epoch != p.pathEpoch || c.warm.Generation() != p.generation || age < 0 || age > playbackLife {
		return PlaybackReading{}, false
	}
	return PlaybackReading{AtLeastBps: p.bps, Age: age}, true
}

// onPlayback keeps the reading of a request of route ref that ran from reqStart
// to at, if the whole of it ran on the direct path as it is now. The reading
// read last wins, whether it is higher or lower.
func (c *Client) onPlayback(ref gateway.RouteRef, bps int64, reqStart, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.suspended || c.routeLocked(ref) == nil || reqStart.Before(c.playbackFloor) || at.Before(c.playback.at) {
		return
	}
	generation := c.warm.Generation()
	link, direct := c.directLinkLocked()
	if !direct || reqStart.Before(link.EpochStart) {
		return
	}
	c.playback = playbackSample{bps: bps, at: at, generation: generation, pathEpoch: link.Epoch}
}

// directLinkLocked returns the running engine's link to the host, and whether it
// is a direct path.
//
// +checklocks:c.mu
func (c *Client) directLinkLocked() (engine.Link, bool) {
	sess, ok := c.warm.Session()
	if !ok || sess.Engine() == nil {
		return engine.Link{}, false
	}
	link := sess.Engine().Link(c.host.NodeKey)
	return link, link.Path.Class == engine.PathDirect && link.Epoch != 0
}

// invalidatePlaybackLocked drops the playback reading, and refuses one from a
// request that has begun by now: what it reads is partly of what just ended.
//
// +checklocks:c.mu
func (c *Client) invalidatePlaybackLocked() {
	c.playback, c.playbackFloor = playbackSample{}, c.now()
}
