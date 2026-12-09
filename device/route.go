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
	sampleID    string
	sampleEpoch int64
	directKbps  int64 // the last goodput window below the need
}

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
		c.satisfyRouteLocked(r.ID)
		c.settleLocked()
		c.mu.Unlock()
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
	if r.Wait {
		c.demandCredentialLocked()
	}
	c.settleLocked()
	c.mu.Unlock()
	// unavailable is the answer when direct cannot carry the route: a Wait route
	// is not ready, any other raises its failure action.
	unavailable := func() error {
		if r.Wait {
			return ErrNotReady
		}
		return c.notRunnable(r.ID, "no_path")
	}
	if !h.Available || suspended {
		return nil, unavailable()
	}

	c.warm.Open(r.ID)
	var sess session
	if r.Wait {
		s, ok := c.waitReady(context.Background())
		if !ok {
			c.warm.Closed(r.ID)
			return nil, ErrNotReady
		}
		sess = s
	} else if s, ok := c.warm.Session(); ok {
		sess = s
	}
	if sess == nil || sess.Path(h.NodeKey).Class != engine.PathDirect {
		c.warm.Closed(r.ID)
		return nil, unavailable()
	}
	c.hook("bind")
	urls, err := c.gw.Open(gateway.Spec{ID: r.ID, Host: authority, Resources: gatewayResources(r.Resources), Meter: !r.Paced && !oneShot})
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
	// The open ran outside the lock. A suspension or a new host identity since
	// then has revoked the route or must not carry it.
	if c.suspended || !c.host.Available || c.host.Origin != h.Origin || c.host.NodeKey != h.NodeKey || c.host.TLSPin != h.TLSPin || !c.gw.Has(r.ID) {
		c.mu.Unlock()
		c.gw.Close(r.ID)
		c.warm.Closed(r.ID)
		return nil, unavailable()
	}
	if !oneShot {
		c.state.NoteNeed(r.NeedKbps)
	}
	c.routes[r.ID] = &route{id: r.ID, need: r.NeedKbps, paced: r.Paced, oneShot: oneShot, origin: h.Origin, key: h.NodeKey, pin: h.TLSPin, epoch: c.state.Epoch()}
	c.satisfyRouteLocked(r.ID)
	c.settleLocked()
	c.mu.Unlock()
	return urls, nil
}

func (c *Client) hook(stage string) {
	if c.openHook != nil {
		c.openHook(stage)
	}
}

// notRunnable raises the fallback or stop action of a route that cannot open and
// returns ErrNotRunnable.
func (c *Client) notRunnable(id, reason string) error {
	c.mu.Lock()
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
		} else if a.RouteID == id && a.Kind != ActionCredential {
			continue
		}
		reopened = append(reopened, a)
	}
	c.actions = reopened
}

// failLocked raises what a failure of route id at site asks of the app: nothing
// when the app's Local route covers it, a stop for a strict client, else a
// fallback. A path that was lost or answered 421 also writes direct_unavailable
// for the epoch, and a route that lost to regular writes udp_slow. A route gets
// one such action.
func (c *Client) failLocked(id string, site policy.Site, reason string) {
	now := c.now()
	// Evidence belongs to the epoch the route ran on: a failure of a route from
	// an earlier network writes nothing for this one.
	epoch := c.state.Epoch()
	rt := c.routes[id]
	if rt != nil {
		epoch, rt.failed = rt.epoch, true
	}
	switch site {
	case policy.SiteRead, policy.SiteMisdirected:
		c.state.Note(epoch, policy.DirectUnavailable, now)
	case policy.SiteSlow:
		c.state.Note(epoch, policy.UDPSlow, now)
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
func (c *Client) onMisdirected(id string) {
	c.mu.Lock()
	if !c.closed {
		c.failLocked(id, policy.SiteMisdirected, "")
		c.settleLocked()
	}
	c.mu.Unlock()
}

// onWindow handles a completed goodput window of route id.
func (c *Client) onWindow(id string, kbps int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rt := c.routes[id]
	p := currentPlatform()
	if c.closed || rt == nil || rt.slowDone || rt.failed || rt.paced || rt.oneShot || rt.need <= 0 || kbps >= rt.need ||
		c.strict || c.local || p.LowPower || rt.epoch != c.state.Epoch() {
		return
	}
	rt.directKbps = kbps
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
	if len(c.routes) > 0 && !c.pathDirectLocked() {
		for id, rt := range c.routes {
			if !rt.failed && c.gw.Stalled(id, now, policy.ProgressWindow) {
				c.failLocked(id, policy.SiteRead, "")
				fx.add(func() { c.gw.Cancel(id) })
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
