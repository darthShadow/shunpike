package device

// SetKeepWarm says whether the app wants the engine kept running while the
// Client can use it. The hold applies while the Client is visible, the host is
// available, low power is off, no Local route is active, no credential refusal
// holds, coordination was not stopped by a status the host lists in StopOn, and
// no udp_blocked fact holds; while it applies the engine runs and the Client
// asks for a credential when none counts. A Regular route does not end it. When
// one of those stops holding the hold stops applying, and it applies again by
// itself. It is off when the Client is created. On a platform whose glue keeps
// Platform.Foreground true (Android), the app turns it off when it leaves the
// foreground.
func (c *Client) SetKeepWarm(on bool) {
	c.mu.Lock()
	if c.closed || c.keepWarm == on {
		c.mu.Unlock()
		return
	}
	c.keepWarm = on
	c.warm.MarkHeld(on)
	c.settleLocked()
	c.mu.Unlock()
	c.warm.Reconcile()
}

// holdAppliesLocked reports whether the keep-warm hold applies now: it is on,
// the Client is visible, and the passive gate holds (eligible, low power off, no
// live udp_blocked fact).
//
// +checklocks:c.mu
func (c *Client) holdAppliesLocked() bool {
	return c.keepWarm && !c.suspended && c.passiveLocked()
}
