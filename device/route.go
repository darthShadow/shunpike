package device

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine"
)

// route is the Client's record of an open direct route.
type route struct {
	id      string
	serial  uint64 // names this generation of the route in gateway hooks
	need    int64
	paced   bool
	oneShot bool
	// origin, key and pin are the host identity the route was opened for; a host
	// that no longer matches revokes it.
	origin      string
	key         protocol.NodeKey
	pin         string
	epoch       int64 // the route epoch it opened on
	failed      bool  // a failure action was raised for it
	sampled     bool  // a sample action was raised for it
	slowDone    bool  // the slow-UDP rule has ended for it
	skipWindow  bool  // the next goodput window spans a network change and proves nothing
	sampleID    string
	sampleEpoch int64
	low         *lowWindow    // the last goodput window below the need; nil once a window met it
	window      time.Duration // the goodput window the gateway meters this route over
	lastRead    time.Duration // the read total of the newest window seen; an older window is late
	failedAt    time.Time     // an upstream request failed then and the path has not been seen direct since
}

// lowWindow is a goodput window that read below the route's need, with the
// route's meter totals at the instant it closed.
type lowWindow struct {
	kbps int64
	at   gateway.Totals
}

func (rt *route) ref() gateway.RouteRef { return gateway.RouteRef{ID: rt.id, Serial: rt.serial} }

// metered reports whether the route's goodput is counted.
func (rt *route) metered() bool { return !rt.paced && !rt.oneShot }

func gatewayResources(rs []Resource) []gateway.Resource {
	out := make([]gateway.Resource, len(rs))
	for i, r := range rs {
		out[i] = gateway.Resource{Path: r.Path, RawQuery: r.RawQuery, Child: r.Child, Query: gateway.QueryRule(r.Query), Extra: append([]string(nil), r.Extra...), OneShot: r.OneShot}
	}
	return out
}

// OpenRoute opens r and returns one loopback URL per resource.
//
// A Regular route serves nothing: it records its need, ends a committed intent's
// demand and returns no URL. Any other route holds demand from the call until
// CloseRoute. A Wait route that finds no ready path, because the host is gone,
// the app is suspended or the wait ran out, returns ErrNotReady and raises no
// action. Any other route opened with no confirmed path returns ErrNotRunnable,
// and the route's fallback or stop action is raised. A route that serves a
// one-shot resource is a probe: it does not record its need.
//
// A Regular route replaces any direct route of the same ID: the old token, the
// route and its demand end, so a recovery plan that keeps the plan ID leaves
// nothing of the direct plan open.
//
// A route that a pending ActionReopen lists is opened while the engine is still
// starting, so it waits for a ready path like a Wait route. When none comes it
// is a failure like any other: ErrNotRunnable, the route's fallback or stop
// action, and the route leaves the reopen request. A ClosePlan that arrives
// while the route waits ends the open: it returns ErrNotReady, binds nothing and
// raises nothing.
//
// A one-shot route (a probe) is never served while the app's Local route is
// active: it returns ErrNotReady and raises no action, whether Local was active
// at the call, became active during the wait or after the route opened.
func (c *Client) OpenRoute(r Route) ([]string, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: a route needs an ID", ErrInvalid)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if r.Regular {
		c.state.NoteNeed(r.NeedKbps)
		delete(c.routes, r.ID)
		c.satisfyRouteLocked(r.ID)
		c.settleLocked()
		c.mu.Unlock()
		c.gw.Close(r.ID)
		c.warm.Closed(r.ID)
		c.warm.Regular()
		return nil, nil
	}
	if len(r.Resources) == 0 {
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: a route needs a resource", ErrInvalid)
	}
	oneShot := false
	for _, res := range r.Resources {
		oneShot = oneShot || res.OneShot
	}
	h, suspended := c.host, c.suspended
	authority := ""
	if u, err := url.Parse(h.Origin); err == nil {
		authority = u.Host
	}
	listed := c.reopenListedLocked(r.ID)
	wait := r.Wait || listed
	if wait {
		c.demandCredentialLocked()
	}
	localProbe := oneShot && c.local
	c.settleLocked()
	c.mu.Unlock()
	// unavailable is the answer when direct cannot carry the route: a Wait route
	// or a probe is not ready, any other raises its failure action. A listed
	// route whose reopen entry is gone was closed meanwhile: nothing to raise.
	unavailable := func() error {
		if r.Wait || oneShot {
			return ErrNotReady
		}
		return c.notRunnable(r.ID, "no_path", listed)
	}
	if !h.Available || suspended || localProbe {
		return nil, unavailable()
	}

	c.warm.Open(r.ID)
	var sess session
	if wait {
		s, ok := c.waitReady(context.Background())
		if !ok {
			c.warm.Closed(r.ID)
			return nil, unavailable()
		}
		sess = s
	} else if s, ok := c.warm.Session(); ok {
		sess = s
	}
	var st engine.PathStatus
	if sess != nil {
		st = sess.Path(h.NodeKey)
	}
	if st.Class != engine.PathDirect {
		c.warm.Closed(r.ID)
		return nil, unavailable()
	}
	c.hook("bind")
	serial := c.routeSerial.Add(1)
	window := policy.SlowWindowFor(st.MinRTT)
	urls, err := c.gw.Open(gateway.Spec{ID: r.ID, Host: authority, Resources: gatewayResources(r.Resources), Meter: !r.Paced && !oneShot, Serial: serial, Window: window})
	if err != nil {
		c.warm.Closed(r.ID)
		if errors.Is(err, gateway.ErrSuspended) {
			return nil, unavailable()
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	c.hook("publish")
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.gw.Close(r.ID)
		return nil, ErrClosed
	}
	// The open ran outside the lock. A close of the listed plan, a suspension, a
	// Local route for a probe or a new host identity since then has revoked the
	// route or must not carry it.
	if listed && !c.reopenListedLocked(r.ID) {
		c.mu.Unlock()
		c.gw.Close(r.ID)
		c.warm.Closed(r.ID)
		return nil, ErrNotReady
	}
	if c.suspended || (oneShot && c.local) || !c.host.Available || c.host.Origin != h.Origin || c.host.NodeKey != h.NodeKey || c.host.TLSPin != h.TLSPin || !c.gw.Has(r.ID) {
		c.mu.Unlock()
		c.gw.Close(r.ID)
		c.warm.Closed(r.ID)
		return nil, unavailable()
	}
	if !oneShot {
		c.state.NoteNeed(r.NeedKbps)
	}
	c.routes[r.ID] = &route{id: r.ID, serial: serial, need: r.NeedKbps, paced: r.Paced, oneShot: oneShot, origin: h.Origin, key: h.NodeKey, pin: h.TLSPin, epoch: c.state.Epoch(), window: window}
	c.satisfyRouteLocked(r.ID)
	c.settleLocked()
	c.mu.Unlock()
	return urls, nil
}

// reopenListedLocked reports whether a pending ActionReopen lists route id.
func (c *Client) reopenListedLocked(id string) bool {
	for _, a := range c.actions {
		if a.Kind == ActionReopen && slices.Contains(a.RouteIDs, id) {
			return true
		}
	}
	return false
}

func (c *Client) hook(stage string) {
	if c.openHook != nil {
		c.openHook(stage)
	}
}

// notRunnable raises the fallback or stop action of a route that cannot open and
// returns ErrNotRunnable. A route that a reopen request listed leaves it: its
// action carries the obligation now. When the plan was closed meanwhile, its
// reopen entry is gone and nothing is raised: it returns ErrNotReady.
func (c *Client) notRunnable(id, reason string, listed bool) error {
	c.mu.Lock()
	if listed {
		if !c.reopenListedLocked(id) {
			c.mu.Unlock()
			return ErrNotReady
		}
		c.dropReopenEntryLocked(id)
	}
	c.failLocked(id, policy.SiteOpen, reason)
	c.settleLocked()
	c.mu.Unlock()
	return ErrNotRunnable
}

// Abandon says the app cannot run route id directly, as when it rejects a plan
// that needs a resource the route does not cover. It revokes the route and
// raises the route's fallback or stop action with reason.
func (c *Client) Abandon(id, reason string) {
	if reason == "" {
		reason = "no_path"
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.failLocked(id, policy.SiteOpen, reason)
	delete(c.routes, id)
	c.reopen = slices.DeleteFunc(c.reopen, func(r string) bool { return r == id })
	c.settleLocked()
	c.mu.Unlock()
	c.gw.Close(id)
	c.warm.Closed(id)
}

// CloseRoute closes route id, revokes its token at once and ends its demand. It
// satisfies every pending action that names the route.
func (c *Client) CloseRoute(id string) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	delete(c.routes, id)
	c.satisfyRouteLocked(id)
	c.settleLocked()
	c.mu.Unlock()
	c.gw.Close(id)
	c.warm.Closed(id)
}

// satisfyRouteLocked removes the pending actions that name route id: its
// fallback, stop and sample, and its entry in a reopen request. It also takes
// the route off the list that a suspension kept for the next reopen request.
func (c *Client) satisfyRouteLocked(id string) {
	c.dropReopenEntryLocked(id)
	kept := c.actions[:0:0]
	for _, a := range c.actions {
		if a.Kind != ActionReopen && a.RouteID == id && a.Kind != ActionCredential {
			continue
		}
		kept = append(kept, a)
	}
	c.actions = kept
}

// dropReopenEntryLocked takes route id out of the reopen request and off the
// list that a suspension kept for the next one.
func (c *Client) dropReopenEntryLocked(id string) {
	c.reopen = slices.DeleteFunc(c.reopen, func(r string) bool { return r == id })
	reopened := c.actions[:0:0]
	for _, a := range c.actions {
		if a.Kind == ActionReopen {
			var rest []string
			for _, r := range a.RouteIDs {
				if r != id {
					rest = append(rest, r)
				}
			}
			if len(rest) == 0 {
				continue
			}
			a.RouteIDs = rest
		}
		reopened = append(reopened, a)
	}
	c.actions = reopened
}

// failLocked raises what a failure of route id at site asks of the app: nothing
// when the app's Local route covers it, a stop for a strict client, else a
// fallback. A path that was lost or answered 421 also writes direct_unavailable
// for the epoch, and a route that lost to regular writes udp_slow. A route gets
// one such action. A one-shot probe gets none: it is not a plan, so no app call
// could satisfy the action.
func (c *Client) failLocked(id string, site policy.Site, reason string) {
	now := c.now()
	// A path failure belongs to the epoch the route opened on: a failure of a
	// route from an earlier network writes nothing for this one. Slow-UDP evidence
	// is measured on the current network, since a handoff restarts the rule, so it
	// belongs to the current epoch.
	epoch := c.state.Epoch()
	rt := c.routes[id]
	if rt != nil {
		rt.failed = true
		if site != policy.SiteSlow {
			epoch = rt.epoch
		}
	}
	switch site {
	case policy.SiteRead, policy.SiteMisdirected:
		c.state.Note(epoch, policy.DirectUnavailable, now)
	case policy.SiteSlow:
		c.state.Note(epoch, policy.UDPSlow, now)
	}
	if rt != nil && rt.oneShot {
		return
	}
	o := policy.Failure(site, c.strict, c.local)
	if o.Action == policy.None {
		return
	}
	for _, a := range c.actions {
		if a.RouteID == id && (a.Kind == ActionFallback || a.Kind == ActionStop) {
			return
		}
	}
	if reason == "" {
		reason = o.Reason
	}
	kind := ActionFallback
	if o.Action == policy.Stop {
		kind = ActionStop
	}
	c.addActionLocked(Action{Kind: kind, RouteID: id, Reason: reason, RequireHTTP11: o.RequireHTTP11})
}

// onMisdirected handles an upstream 421 on route id. It passes to the player;
// the Client learns no bandwidth limit from it, writes the direct_unavailable
// cooldown, and asks the app to leave the direct path.
//
// An event that a retired route raised late, after a close, a regular plan of
// the same ID or a probe's end, changes nothing: it is matched to the route
// generation that raised it.
func (c *Client) onMisdirected(ref gateway.RouteRef) {
	c.mu.Lock()
	if !c.closed && c.routeLocked(ref) != nil {
		c.failLocked(ref.ID, policy.SiteMisdirected, "")
		c.settleLocked()
	}
	c.mu.Unlock()
}

// routeLocked returns the open route that ref names, or nil when that
// generation of the route has ended.
func (c *Client) routeLocked(ref gateway.RouteRef) *route {
	if rt := c.routes[ref.ID]; rt != nil && rt.serial == ref.Serial {
		return rt
	}
	return nil
}

// onFailed handles an upstream request of route id that failed with no player
// cancel behind it: the request died on the path, or no engine was running. The
// route's fallback or stop waits for the next tick that finds the path still not
// direct a progress window later, as a stalled read does, so a request that met
// an engine swap or a late pong keeps playing.
func (c *Client) onFailed(ref gateway.RouteRef) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rt := c.routeLocked(ref); !c.closed && rt != nil && !rt.oneShot && !rt.failed && rt.failedAt.IsZero() {
		rt.failedAt = c.now()
	}
}

// onWindow handles a completed goodput window of route id. at is the route's
// meter totals as the window closed.
//
// A window below the need is kept as the route's low reading. A window that met
// the need clears it: the path has recovered, and a later comparison download
// must not judge it by the old reading.
func (c *Client) onWindow(ref gateway.RouteRef, kbps int64, at gateway.Totals) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rt, id := c.routeLocked(ref), ref.ID
	if c.closed || rt == nil {
		return
	}
	// A hook runs on its request goroutine, so a window can arrive after a newer
	// one. The read total orders them, and an older window proves nothing.
	if at.Read <= rt.lastRead {
		return
	}
	rt.lastRead = at.Read
	p := currentPlatform()
	if rt.slowDone || rt.failed || rt.paced || rt.oneShot || rt.need <= 0 ||
		c.strict || c.local || p.LowPower {
		return
	}
	if rt.skipWindow {
		rt.skipWindow = false
		return
	}
	c.log.Debug("slow window", "route", id, "window", rt.window, "kbps", kbps, "need", rt.need)
	if kbps >= rt.need {
		rt.low = nil
		return
	}
	rt.low = &lowWindow{kbps: kbps, at: at}
	now := c.now()
	reg := c.state.Regular(now)
	switch {
	case reg != nil && reg.Protocol == "h3":
		rt.slowDone = true
	case reg != nil && reg.Lanes == 1:
		rt.slowDone = true
		if policy.Beats(*reg, policy.Reading{Kbps: kbps}) {
			c.failLocked(id, policy.SiteSlow, "")
		}
	case !rt.sampled:
		rt.sampled = true
		c.nextSample++
		rt.sampleID, rt.sampleEpoch = "s"+strconv.Itoa(c.nextSample), c.state.Epoch()
		c.addActionLocked(Action{Kind: ActionSample, RouteID: id, SampleID: rt.sampleID, MaxBytes: policy.SampleMaxBytes, MaxMs: policy.SampleMaxMs, RequireHTTP11: true})
	}
	c.settleLocked()
}

// dropSamplesLocked cancels every pending sample: the epoch changed or low power
// began, and a sample from before either proves nothing.
func (c *Client) dropSamplesLocked() {
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionSample })
	for _, rt := range c.routes {
		rt.sampleID = ""
	}
}

// tick reads the path, renews credentials and ends expired demand: a one-shot
// route whose life ended is revoked, fetched or not, and so is its demand. The path
// watch cancels the open requests of a direct route whose reads made no progress
// for the progress window while the path is not direct, and raises its fallback
// or stop action; a flowing read on a path whose pongs are late keeps playing.
// A route whose upstream request failed outright raises the same action once the
// path has stayed not direct for the progress window since that failure.
func (c *Client) tick(now time.Time) {
	c.warm.Tick(now)
	c.gw.Sweep()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	var fx effects
	c.renewLocked(now)
	if len(c.routes) > 0 {
		st, direct := c.pathStatusLocked()
		window := policy.SlowWindowFor(st.MinRTT)
		for id, rt := range c.routes {
			switch {
			case direct:
				rt.failedAt = time.Time{}
				// The minimum round trip only falls while the endpoint and socket stay
				// the same, and a rebind or a new endpoint resets it, so a route that
				// stays open follows the network it is on now.
				if rt.metered() && rt.window != window {
					rt.window = window
					c.gw.SetWindow(rt.ref(), window)
				}
			case rt.failed:
			case c.gw.Stalled(id, now, policy.ProgressWindow):
				c.failLocked(id, policy.SiteRead, "")
				fx.add(func() { c.gw.Cancel(id) })
			case !rt.failedAt.IsZero() && now.Sub(rt.failedAt) >= policy.ProgressWindow:
				c.failLocked(id, policy.SiteRead, "")
			}
		}
	}
	for id := range c.routes {
		if !c.gw.Has(id) {
			delete(c.routes, id)
			fx.add(func() { c.warm.Closed(id) })
		}
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}
