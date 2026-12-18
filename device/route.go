package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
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
	id     string
	serial uint64 // names this generation of the route in gateway hooks
	// warmKey is the key the route's engine demand is held under. It is the key its
	// stage held it under, so the demand never changes hands at activation and a
	// stage that fails can release nothing of another open of the same ID.
	warmKey string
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
	slowFailed  bool  // the slow-UDP rule raised it: its reads are slow, not stalled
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

// stage is one StageRoute that has not been made live. The Client's lock guards
// every field that StageRoute sets after it registers the stage.
type stage struct {
	ref     gateway.RouteRef
	warmKey string
	at      time.Time // when the stage began; its life counts from here
	need    int64
	paced   bool
	regular bool // a Regular stage records nothing until it is activated
	oneShot bool
	listed  bool // a pending reopen request listed the route
	// origin, key and pin are the host identity the stage was made for.
	origin string
	key    protocol.NodeKey
	pin    string
	window time.Duration
	gs     *gateway.Staged
	urls   []string
	// discarded is set when the stage ended without going live; done, when it went
	// live. Either one refuses a later Activate.
	discarded, done bool
}

// Staged is a route that StageRoute validated and Activate has not yet made live.
// Until then its token serves nothing and no live route changes.
type Staged struct {
	c *Client
	s *stage
}

// Ref names the open this stage makes. A live route of the same ID has another
// serial.
func (s *Staged) Ref() RouteRef { return RouteRef(s.s.ref) }

// URLs returns the loopback URLs, one per resource, that the route serves once it
// is active. A Regular stage has none.
func (s *Staged) URLs() []string { return slices.Clone(s.s.urls) }

// Activate makes the stage live: its token is served, and a live route of the same
// ID ends with its token and demand. It returns ErrClosed after Close, and
// ErrNotReady for a stage that expired or was discarded, that ended with the app's
// suspension or a new host identity, or that the recheck refuses: the host is
// gone or changed, a probe's Local route is active, or a pending reopen no longer
// lists the route. A refused stage changes nothing.
func (s *Staged) Activate() error { return s.c.activate(s.s) }

// Discard ends a stage that was not activated, with its token and demand. It does
// nothing after Activate or a second call.
func (s *Staged) Discard() { s.c.discardStage(s.s) }

func gatewayResources(rs []Resource) []gateway.Resource {
	out := make([]gateway.Resource, len(rs))
	for i, r := range rs {
		out[i] = gateway.Resource{Path: r.Path, RawQuery: r.RawQuery, Child: r.Child, Query: gateway.QueryRule(r.Query), Extra: append([]string(nil), r.Extra...), OneShot: r.OneShot, Headers: r.Headers}
	}
	return out
}

// StageRoute validates r and returns it as a stage; Activate makes it live. It
// writes no live route, token, session entry or route demand.
//
// A Regular stage records nothing until it is activated: its activation ends the
// open of the same ID and a committed intent's demand, and returns no URL. Any
// other stage holds engine demand from the call until it is activated or ended,
// and after Activate for as long as the route lives. A Wait route that finds no
// ready path, because the host is gone, the app is suspended or the wait ran out,
// returns ErrNotReady and raises no action. Any other route staged with no confirmed path returns an
// OpenError that wraps ErrNotRunnable, and the route's fallback or stop action is
// raised under the stage's own serial. A route that serves a one-shot resource is
// a probe: the slow-UDP rule does not compare it.
//
// A route that a pending ActionReopen lists is staged while the engine is still
// starting, so it waits for a ready path like a Wait route. When none comes it
// is a failure like any other: the route's fallback or stop action, and the route
// leaves the reopen request. A close of the listed plan while the route waits ends
// the stage: it returns ErrNotReady, stages nothing and raises nothing. A canceled
// ctx ends the wait the same way and returns the context's error.
//
// A one-shot route (a probe) is never served while the app's Local route is
// active: it returns ErrNotReady and raises no action, whether Local was active
// at the call or became active before Activate.
//
// A stage that nothing activates ends after gateway.StageLife. The app's
// suspension, Close and a SetHost that revokes routes end every stage.
func (c *Client) StageRoute(ctx context.Context, r Route) (*Staged, error) {
	if r.ID == "" {
		return nil, fmt.Errorf("%w: a route needs an ID", ErrInvalid)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	serial := c.routeSerial.Add(1)
	s := &stage{ref: gateway.RouteRef{ID: r.ID, Serial: serial}, warmKey: "stage/" + strconv.FormatUint(serial, 10), at: c.now(), need: r.NeedKbps, paced: r.Paced, regular: r.Regular}
	if r.Regular {
		c.mu.Unlock()
		return &Staged{c: c, s: s}, nil
	}
	if len(r.Resources) == 0 {
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: a route needs a resource", ErrInvalid)
	}
	for _, res := range r.Resources {
		s.oneShot = s.oneShot || res.OneShot
	}
	h, suspended := c.host, c.suspended
	authority := ""
	if u, err := url.Parse(h.Origin); err == nil {
		authority = u.Host
	}
	s.listed = c.reopenListedLocked(r.ID)
	wait := r.Wait || s.listed
	held := c.readDirect                 // the Direct reading a probe that finds no path may clear
	local0, strict0 := c.local, c.strict // the modes the wait began in
	// A probe is never served on the Local route, so it asks for no credential.
	if wait && (!s.oneShot || !c.local) {
		c.demandCredentialLocked()
	}
	usable := h.Available && !suspended && (!s.oneShot || !c.local)
	if usable {
		s.origin, s.key, s.pin = h.Origin, h.NodeKey, h.TLSPin
		c.stages[serial] = s
	}
	c.settleLocked()
	c.mu.Unlock()
	// unavailable is the answer when direct cannot carry the route: a Wait route
	// or a probe is not ready, any other raises its failure action. A listed
	// route whose reopen entry is gone was closed meanwhile: nothing to raise.
	unavailable := func() error {
		if r.Wait || s.oneShot {
			return ErrNotReady
		}
		return c.notRunnable(s.ref, "no_path", s.listed)
	}
	// refuse ends the stage and answers: the context's error when the caller
	// canceled, ErrClosed after Close, else unavailable.
	refuse := func() error {
		c.discardStage(s)
		// An event that discarded the stage before warm.Open ran released nothing, so
		// the stage's own key is released here as well; Closed does nothing twice.
		c.warm.Closed(s.warmKey)
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return ErrClosed
		}
		return unavailable()
	}
	if !usable {
		return nil, unavailable()
	}

	c.warm.Open(s.warmKey)
	var sess session
	if wait {
		// The wait ends when the route could no longer be served over Direct: the
		// host is lost, the Client is suspended, a probe meets the Local route, a
		// credential is refused, a udp_blocked fact is live, the stage ended, or a
		// listed route left the reopen request. A probe and a listed route also end
		// when the Local route turns on or strict mode changes while they wait: a
		// wait that began in the mode it is in runs as it always did, and the end it
		// gets is the one its budget would have given in the new mode, only sooner.
		ready, ok, expired := c.waitReady(ctx, func() bool {
			return c.host.Available && !c.suspended && (!s.oneShot || !c.local) && c.refused == "" &&
				!s.discarded && !c.state.Has(policy.UDPBlocked, c.now()) && (!s.listed || c.reopenListedLocked(r.ID)) &&
				((!s.oneShot && !s.listed) || ((!c.local || local0) && c.strict == strict0))
		})
		if !ok {
			if r.Wait && s.oneShot {
				c.probeMissed(ctx, held, expired)
			}
			return nil, refuse()
		}
		sess = ready
	} else if cur, ok := c.warm.Session(); ok {
		sess = cur
	}
	var st engine.PathStatus
	if sess != nil {
		st = sess.Path(h.NodeKey)
	}
	if st.Class != engine.PathDirect {
		return nil, refuse()
	}
	c.hook("bind")
	window := policy.SlowWindowFor(st.MinRTT)
	gs, err := c.gw.Stage(gateway.Spec{ID: r.ID, Host: authority, Resources: gatewayResources(r.Resources), Headers: r.Headers, Meter: !r.Paced && !s.oneShot, Serial: serial, Window: window})
	if err != nil {
		switch {
		case errors.Is(err, gateway.ErrSuspended):
			return nil, refuse()
		case errors.Is(err, net.ErrClosed):
			c.discardStage(s)
			c.warm.Closed(s.warmKey)
			return nil, ErrClosed
		}
		c.discardStage(s)
		c.warm.Closed(s.warmKey)
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// An event that ended the stage while the gateway staged it could not reach the
	// gateway's stage, so it ends here.
	c.mu.Lock()
	if c.closed || s.discarded {
		c.mu.Unlock()
		c.gw.Discard(gs)
		return nil, refuse()
	}
	// The stage's life counts from here: the wait before it is bounded by the
	// wait budget, and a stage that is still waiting has nothing to expire.
	s.gs, s.urls, s.window, s.at = gs, gs.URLs, window, c.now()
	c.mu.Unlock()
	return &Staged{c: c, s: s}, nil
}

// probeMissed clears the stale Direct reading when a probe ends with no path: the
// wait was not cancelled, the route is not Local, a credential counts, and either
// the full wait ran out with the engine up (expired) or a udp_blocked fact holds.
// It clears only held, the reading the probe call began with, so a reading
// recorded during the wait survives. An epoch change has already cleared the
// reading, so held is then no longer the stored one.
func (c *Client) probeMissed(ctx context.Context, held *Reading, expired bool) {
	if held == nil || ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.closed || c.local || !c.credOKLocked(now) || c.readDirect != held {
		return
	}
	if (!expired || c.warm.State() != "active") && !c.state.Has(policy.UDPBlocked, now) {
		return
	}
	c.readDirect = nil
	c.state.DropDirect()
}

// activate makes stage s live.
func (c *Client) activate(s *stage) error {
	if s.regular {
		return c.activateRegular(s)
	}
	c.hook("publish")
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	var fx effects
	err := c.activateLocked(s, &fx)
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
	return err
}

// activateLocked rechecks everything that can have changed since the stage was
// made, then makes the route live. Under the Client's lock it takes the gateway's
// lock, in that order, to swap in the staged token; the old route of the same ID
// loses its token there and its demand when fx runs.
func (c *Client) activateLocked(s *stage, fx *effects) error {
	if s.done || s.discarded {
		return ErrNotReady
	}
	id, h := s.ref.ID, c.host
	switch {
	case !c.now().Before(s.at.Add(gateway.StageLife)),
		c.suspended,
		s.oneShot && c.local,
		!h.Available || h.Origin != s.origin || h.NodeKey != s.key || h.TLSPin != s.pin,
		s.listed && !c.reopenListedLocked(id):
		c.discardStageLocked(s, fx)
		return ErrNotReady
	}
	if err := c.gw.Activate(s.gs); err != nil {
		c.discardStageLocked(s, fx)
		if errors.Is(err, net.ErrClosed) {
			return ErrClosed
		}
		return ErrNotReady
	}
	old := c.routes[id]
	c.routes[id] = &route{id: id, serial: s.ref.Serial, warmKey: s.warmKey, need: s.need, paced: s.paced, oneShot: s.oneShot, origin: s.origin, key: s.key, pin: s.pin, epoch: c.state.Epoch(), window: s.window}
	delete(c.regular, id)
	delete(c.stages, s.ref.Serial)
	s.done = true
	c.satisfyRouteLocked(id)
	if old != nil {
		fx.add(func() { c.warm.Closed(old.warmKey) })
	}
	return nil
}

// activateRegular records a Regular open: the route of the same ID, if any, ends
// with its token and demand, and the committed intent's demand ends.
func (c *Client) activateRegular(s *stage) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if s.done || s.discarded || !c.now().Before(s.at.Add(gateway.StageLife)) {
		c.mu.Unlock()
		return ErrNotReady
	}
	s.done = true
	id := s.ref.ID
	old := c.routes[id]
	delete(c.routes, id)
	c.regular[id] = s.ref.Serial
	c.satisfyRouteLocked(id)
	c.settleLocked()
	c.mu.Unlock()
	if old != nil {
		c.gw.Close(old.ref())
		c.warm.Closed(old.warmKey)
	}
	c.warm.Regular()
	return nil
}

// discardStage ends stage s that was not activated.
func (c *Client) discardStage(s *stage) {
	c.mu.Lock()
	var fx effects
	c.discardStageLocked(s, &fx)
	c.mu.Unlock()
	fx.run()
}

// discardStageLocked marks s ended and leaves the gateway's stage and the demand
// to fx, which runs after the Client's lock drops: the controller calls back into
// the Client. A stage whose StageRoute has not yet reached the gateway has none to
// discard; StageRoute sees the mark and discards its own.
func (c *Client) discardStageLocked(s *stage, fx *effects) {
	if s.discarded || s.done {
		return
	}
	s.discarded = true
	c.wakeLocked() // the stage's own wait, if it has one, ends with it
	delete(c.stages, s.ref.Serial)
	if s.regular {
		return
	}
	gs, key := s.gs, s.warmKey
	fx.add(func() {
		if gs != nil {
			c.gw.Discard(gs)
		}
		c.warm.Closed(key)
	})
}

// discardStagesLocked ends every stage, whatever its age.
func (c *Client) discardStagesLocked(fx *effects) {
	for _, s := range c.stages {
		c.discardStageLocked(s, fx)
	}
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

// notRunnable raises the fallback or stop action of a stage that cannot open, under
// the stage's own serial, and returns it in an OpenError that wraps ErrNotRunnable.
// A route that a reopen request listed leaves it: its action carries the
// obligation now. When the plan was closed meanwhile, its reopen entry is gone and
// nothing is raised: it returns ErrNotReady.
func (c *Client) notRunnable(ref gateway.RouteRef, reason string, listed bool) error {
	c.mu.Lock()
	if listed {
		if !c.reopenListedLocked(ref.ID) {
			c.mu.Unlock()
			return ErrNotReady
		}
		c.dropReopenEntryLocked(ref.ID)
	}
	c.failLocked(ref, policy.SiteOpen, reason)
	c.settleLocked()
	c.mu.Unlock()
	return &OpenError{Ref: RouteRef(ref), Err: ErrNotRunnable}
}

// FailOpen says the app cannot run route id directly, as when it rejects a plan
// that needs a resource the route does not cover. It raises the route's fallback or
// stop action with reason under a new serial, and returns that open's ref. It
// revokes nothing: a live route of the same ID keeps serving.
func (c *Client) FailOpen(id, reason string) RouteRef {
	if reason == "" {
		reason = "no_path"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ref := gateway.RouteRef{ID: id, Serial: c.routeSerial.Add(1)}
	if c.closed {
		return RouteRef(ref)
	}
	c.dropReopenEntryLocked(id)
	c.failLocked(ref, policy.SiteOpen, reason)
	c.settleLocked()
	return RouteRef(ref)
}

// CloseRoute closes the open that ref names. It always satisfies the fallback,
// stop and sample actions that this open raised, whether the open was a stage that
// failed, a route that a host change revoked or the live route; serials are unique
// per open, so no other open's action matches. It revokes the route's token and
// ends its demand only when ref is the live open, so a close that a retired open
// raised late cannot reach the open that replaced it. A ref with serial 0 names no
// open. It never drops an entry of a reopen request: DismissAction does.
func (c *Client) CloseRoute(ref RouteRef) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if ref.Serial == 0 {
		c.mu.Unlock()
		return
	}
	rt := c.routeLocked(gateway.RouteRef(ref))
	if rt != nil {
		delete(c.routes, ref.ID)
	}
	if c.regular[ref.ID] == ref.Serial {
		delete(c.regular, ref.ID)
	}
	c.satisfyOpenLocked(ref)
	c.settleLocked()
	c.mu.Unlock()
	if rt != nil {
		c.gw.Close(rt.ref())
		c.warm.Closed(rt.warmKey)
	}
}

// SetRouteHeaders replaces the headers the gateway sends on the live open ref's
// requests that start after the call; a request in flight keeps what it started
// with. h is required and replaces the route's set. resources is nil, which keeps
// every resource's headers, or has one element per resource of the route in
// Route.Resources order: a nil element keeps that resource's headers, any other
// element, an empty one too, replaces them. Names are canonicalized and every map
// is copied, so a later change to the caller's maps never reaches the route.
//
// It returns ErrStale when ref is not the live open, a Regular open included, and
// ErrInvalid for a nil h, a wrong count or a header the gateway refuses; the
// detail names the field and never holds a value.
func (c *Client) SetRouteHeaders(ref RouteRef, h http.Header, resources []http.Header) error {
	if h == nil {
		return fmt.Errorf("%w: route headers are required", ErrInvalid)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	rt := c.routeLocked(gateway.RouteRef(ref))
	if rt == nil {
		return ErrStale
	}
	switch err := c.gw.SetHeaders(rt.ref(), h, resources); {
	case err == nil:
		return nil
	case errors.Is(err, gateway.ErrNoRoute):
		return ErrStale
	default:
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
}

// satisfyOpenLocked removes the fallback, stop and sample actions that the open
// ref raised.
func (c *Client) satisfyOpenLocked(ref RouteRef) {
	c.dropActionsLocked(func(a Action) bool {
		return a.RouteID == ref.ID && a.serial == ref.Serial && (a.Kind == ActionFallback || a.Kind == ActionStop || a.Kind == ActionSample)
	})
}

// DismissAction retires the pending action that actionID names, as an app does
// when it has handled it or declines it. With routeID it retires only that route's
// entry of a reopen request, and the action stays while other entries remain. It
// never closes a live route. It returns ErrStale when the action, or the entry,
// is gone, and ErrInvalid for an action that has its own answering call: a
// credential request or a refusal.
func (c *Client) DismissAction(actionID, routeID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	i := slices.IndexFunc(c.actions, func(a Action) bool { return a.ID == actionID })
	if i < 0 {
		return ErrStale
	}
	a := c.actions[i]
	switch {
	case a.Kind == ActionCredential || a.Kind == ActionRefused:
		return fmt.Errorf("%w: this action is answered by its own call", ErrInvalid)
	case routeID != "" && a.Kind != ActionReopen:
		return fmt.Errorf("%w: only a reopen request lists routes", ErrInvalid)
	case routeID != "":
		if !slices.Contains(a.RouteIDs, routeID) {
			return ErrStale
		}
		c.dropReopenEntryLocked(routeID)
	default:
		c.dropActionsLocked(func(x Action) bool { return x.ID == actionID })
		if a.Kind == ActionSample {
			for _, rt := range c.routes {
				if rt.sampleID == a.SampleID {
					rt.sampleID = ""
				}
			}
		}
	}
	c.settleLocked()
	return nil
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

// failLocked raises what a failure of the open ref at site asks of the app: nothing
// when the app's Local route covers it, a stop for a strict client, else a
// fallback. A path that was lost or answered 421 also writes direct_unavailable
// for the epoch, and a route that lost to regular writes udp_slow. An open gets
// one such action. A one-shot probe gets none: it is not a plan, so no app call
// could satisfy the action. The action carries ref's serial, and only the live
// route of that serial is marked failed, so a failed stage leaves the live route of
// the same ID alone.
func (c *Client) failLocked(ref gateway.RouteRef, site policy.Site, reason string) {
	now := c.now()
	// A path failure belongs to the epoch the route opened on: a failure of a
	// route from an earlier network writes nothing for this one. Slow-UDP evidence
	// is measured on the current network, since a handoff restarts the rule, so it
	// belongs to the current epoch.
	epoch := c.state.Epoch()
	rt := c.routeLocked(ref)
	if rt != nil {
		rt.failed = true
		if site == policy.SiteSlow {
			rt.slowFailed = true
		} else {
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
		if a.RouteID == ref.ID && a.serial == ref.Serial && (a.Kind == ActionFallback || a.Kind == ActionStop) {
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
	c.addActionLocked(Action{Kind: kind, RouteID: ref.ID, serial: ref.Serial, Reason: reason, RequireHTTP11: o.RequireHTTP11})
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
		c.failLocked(ref, policy.SiteMisdirected, "")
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
	if rt.slowDone || rt.failed || rt.paced || rt.oneShot || rt.need <= 0 || c.strict || c.local {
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
			c.failLocked(ref, policy.SiteSlow, "")
		}
	case !rt.sampled:
		rt.sampled = true
		c.nextSample++
		rt.sampleID, rt.sampleEpoch = "s"+strconv.Itoa(c.nextSample), c.state.Epoch()
		c.addActionLocked(Action{Kind: ActionSample, RouteID: id, serial: ref.Serial, SampleID: rt.sampleID, MaxBytes: policy.SampleMaxBytes, MaxMs: policy.SampleMaxMs, RequireHTTP11: true})
	}
	c.settleLocked()
}

// dropSamplesLocked cancels every pending sample: the epoch changed, and a sample
// from before it proves nothing.
func (c *Client) dropSamplesLocked() {
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionSample })
	for _, rt := range c.routes {
		rt.sampleID = ""
	}
}

// tick reads the path, renews credentials and ends expired demand: a one-shot
// route whose life ended is revoked, fetched or not, and so is its demand, and a
// stage that nothing activated in its life ends the same way. The path watch
// cancels the open requests of a direct route whose reads made no progress for
// the progress window while the path is not direct, and raises its fallback or
// stop action; a flowing read on a path whose pongs are late keeps playing. The
// retry reads of a route that already failed are cancelled the same way, with no
// second action, unless the slow-UDP rule failed it. A
// route whose upstream request failed outright raises the same action once the
// path has stayed not direct for the progress window since that failure.
func (c *Client) tick(now time.Time) {
	gap := c.warm.Tick(now)
	c.gw.Sweep()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if gap {
		// A suspend gap begins a new search: the engine looks again on a network
		// that may have changed.
		c.search = pathSearch{}
	}
	var fx effects
	c.retryEnrollLocked(now)
	c.renewLocked(now)
	if c.holdAppliesLocked() {
		c.demandCredentialLocked()
	}
	for _, s := range c.stages {
		if s.gs != nil && !now.Before(s.at.Add(gateway.StageLife)) {
			c.discardStageLocked(s, &fx)
		}
	}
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
				// The player's retry reads of a failed route stall on a lost path as its
				// first ones did: cancel them, and raise nothing again. A route the
				// slow-UDP rule failed keeps its slow reads.
				if !rt.slowFailed && c.gw.Stalled(id, now, policy.ProgressWindow) {
					ref := rt.ref()
					fx.add(func() { c.gw.Cancel(ref) })
				}
			case c.gw.Stalled(id, now, policy.ProgressWindow):
				c.failLocked(rt.ref(), policy.SiteRead, "")
				ref := rt.ref()
				fx.add(func() { c.gw.Cancel(ref) })
			case !rt.failedAt.IsZero() && now.Sub(rt.failedAt) >= policy.ProgressWindow:
				c.failLocked(rt.ref(), policy.SiteRead, "")
			}
		}
	}
	for id, rt := range c.routes {
		if !c.gw.Has(id) {
			delete(c.routes, id)
			fx.add(func() { c.warm.Closed(rt.warmKey) })
		}
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}
