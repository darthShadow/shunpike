package device

import "slices"

// platformChanged applies a new process-wide platform state to this Client.
//
//   - A new route epoch drops the old epoch's evidence, pending samples and the
//     udp_blocked hold on the engine. A route that stays open starts its
//     slow-UDP rule again on the new network, and skips the one goodput window
//     that spans the change. It keeps the epoch it opened on for failure
//     evidence.
//   - Low power cancels a likely warm and nothing else: advice, a committed play
//     and the slow-UDP rule run as outside low power, and samples in flight stay.
//   - A Client that is neither in the foreground nor playing background media
//     (SetBackgroundMedia) loses its gateway listener and engine; see
//     visibilityLocked.
//   - A network change tells the running engine to read the network again.
func (c *Client) platformChanged(old, p Platform, netChanged bool) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	var fx effects
	now := c.now()
	if c.state.SetEpoch(p.RouteEpoch, now) {
		c.enroll.reset()
		c.dropSamplesLocked()
		c.readDirect, c.readRegular = nil, nil
		for _, rt := range c.routes {
			rt.slowDone, rt.sampled, rt.low, rt.skipWindow = false, false, nil, true
		}
		fx.add(c.warm.Unblock)
	}
	if p.LowPower && !old.LowPower {
		fx.add(c.warm.CancelLikely)
	}
	// p can be stale: the platform may have changed again while this call waited for
	// the lock. The current state decides, and the later call applies it too.
	c.visibilityLocked(currentPlatform().Foreground, &fx)
	if netChanged {
		fx.add(func() {
			if sess, ok := c.warm.Session(); ok {
				sess.NetworkChanged()
			}
		})
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}

// SetBackgroundMedia says whether the app plays media for this Client while it is
// in the background. The claim is the Client's own: the OS's visibility is
// process-wide, but a Client that holds no claim suspends when the app leaves the
// foreground, whatever another Client in the process plays. Close drops the claim.
func (c *Client) SetBackgroundMedia(playing bool) {
	c.mu.Lock()
	if c.closed || c.backgroundMedia == playing {
		c.mu.Unlock()
		return
	}
	c.backgroundMedia = playing
	var fx effects
	c.visibilityLocked(currentPlatform().Foreground, &fx)
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}

// visibilityLocked follows the Client's visibility: the app is in the foreground
// or the Client's own background claim holds.
//
// A Client that is not visible loses its gateway listener and engine, and the
// gateway binds nothing until it is visible again; the plan routes it held are
// listed in ActionReopen then. A one-shot probe is not listed. Each route's demand
// ends when the Client leaves, every stage ends with the live routes, and the
// return starts the engine as a committed intent would, so it is already starting
// when the app opens the listed routes.
func (c *Client) visibilityLocked(foreground bool, fx *effects) {
	visible := foreground || c.backgroundMedia
	switch {
	case !visible && !c.suspended:
		c.suspended = true
		c.wakeLocked()
		for id, rt := range c.routes {
			if !rt.oneShot {
				c.reopen = append(c.reopen, id)
			}
			fx.add(func() { c.warm.Closed(rt.warmKey) })
			delete(c.routes, id)
		}
		slices.Sort(c.reopen)
		// Every stage ends with the live routes, whatever its age: one that outlived
		// the suspension would activate on a port the gateway no longer holds.
		c.discardStagesLocked(fx)
		// Under the lock, so an open in flight cannot bind a listener between the
		// flag and the shutdown. The gateway never calls back into the Client here.
		c.gw.Shutdown()
	case visible && c.suspended:
		c.suspended = false
		c.wakeLocked()
		c.gw.Resume()
		ids := c.reopen
		c.reopen = nil
		if len(ids) > 0 {
			c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionReopen })
			c.addActionLocked(Action{Kind: ActionReopen, RouteIDs: ids})
			fx.add(c.warm.Committed)
		}
	}
	// The flag is set here, under c.mu, so two changes land in the order they were
	// made; the effect runs after the unlock and only reconciles.
	c.warm.MarkVisible(visible)
	fx.add(c.warm.Reconcile)
}
