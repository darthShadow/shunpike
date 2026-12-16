package device

import "slices"

// platformChanged applies a new process-wide platform state to this Client.
//
//   - A new route epoch drops the old epoch's evidence, pending samples and the
//     udp_blocked hold on the engine. A route that stays open starts its
//     slow-UDP rule again on the new network, and skips the one goodput window
//     that spans the change. It keeps the epoch it opened on for failure
//     evidence.
//   - Low power cancels a likely warm and the pending samples.
//   - A platform that is neither in the foreground nor playing background media
//     loses its gateway listener and engine, and the gateway binds nothing until
//     the app returns; the plan routes it held are listed in ActionReopen then.
//     A one-shot probe is not listed. Each route's demand ends when the
//     platform leaves, and the return starts the engine as a committed intent
//     would, so it is already starting when the app opens the listed routes.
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
		c.dropSamplesLocked()
		c.readDirect, c.readRegular = nil, nil
		for _, rt := range c.routes {
			rt.slowDone, rt.sampled, rt.low, rt.skipWindow = false, false, nil, true
		}
		fx.add(c.warm.Unblock)
	}
	if p.LowPower && !old.LowPower {
		c.dropSamplesLocked()
		fx.add(c.warm.CancelLikely)
	}
	visible := p.Foreground || p.BackgroundMedia
	switch {
	case !visible && !c.suspended:
		c.suspended = true
		for id, rt := range c.routes {
			if !rt.oneShot {
				c.reopen = append(c.reopen, id)
			}
			fx.add(func() { c.warm.Closed(id) })
			delete(c.routes, id)
		}
		slices.Sort(c.reopen)
		// Under the lock, so an open in flight cannot bind a listener between the
		// flag and the shutdown. The gateway never calls back into the Client here.
		c.gw.Shutdown()
	case visible && c.suspended:
		c.suspended = false
		c.gw.Resume()
		ids := c.reopen
		c.reopen = nil
		if len(ids) > 0 {
			c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionReopen })
			c.addActionLocked(Action{Kind: ActionReopen, RouteIDs: ids})
			fx.add(c.warm.Committed)
		}
	}
	fx.add(func() { c.warm.SetVisible(visible) })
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
