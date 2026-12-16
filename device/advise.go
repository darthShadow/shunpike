package device

import (
	"context"

	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine"
)

// pathDirectLocked reports whether the engine runs and the host's path is
// confirmed direct.
func (c *Client) pathDirectLocked() bool {
	_, direct := c.pathStatusLocked()
	return direct
}

// pathStatusLocked returns the host's path as the engine reports it, and whether
// the engine runs and that path is confirmed direct. The status is zero when no
// engine runs or the host is unavailable.
func (c *Client) pathStatusLocked() (engine.PathStatus, bool) {
	sess, ok := c.warm.Session()
	if !ok || !c.host.Available {
		return engine.PathStatus{}, false
	}
	st := sess.Path(c.host.NodeKey)
	return st, st.Class == engine.PathDirect
}

// decideLocked applies the advice rules to the Client's current state.
func (c *Client) decideLocked() policy.Decision {
	now := c.now()
	return c.state.Decide(policy.Inputs{
		HostAvailable: c.host.Available,
		Refused:       c.refused,
		Credential:    c.credOKLocked(now),
		Strict:        c.strict,
		Local:         c.local,
		LowPower:      currentPlatform().LowPower,
		PathDirect:    c.pathDirectLocked(),
	}, now)
}

// Advise answers whether the app should play on the direct path now. A strict
// client registers its own committed intent and waits up to the readiness budget
// for the path; it answers Direct either way, because a strict client never
// plays regular, and OpenRoute raises ActionStop when the path did not come.
// ctx also ends the wait.
func (c *Client) Advise(ctx context.Context) Advice {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Advice{Reason: "closed"}
	}
	d := c.decideLocked()
	c.mu.Unlock()
	if d.Wait {
		c.warm.Committed()
		c.waitReady(ctx)
	}
	return Advice{Direct: d.Direct, RequireHTTP11: d.RequireHTTP11, Reason: d.Reason}
}

// waitReady waits up to the readiness budget for a running engine with direct
// evidence in both directions. It follows the Client's own generation, so it
// wakes when the engine starts.
func (c *Client) waitReady(parent context.Context) (session, bool) {
	ctx, cancel := c.budget(parent, policy.ReadinessBudget)
	defer cancel()
	for {
		c.mu.Lock()
		closed, gen, key := c.closed, c.gen, c.host.NodeKey
		c.mu.Unlock()
		if closed {
			return nil, false
		}
		if sess, ok := c.warm.Session(); ok {
			if sess.Ready(ctx, key) != nil {
				return nil, false
			}
			if cur, ok := c.warm.Session(); ok && cur == sess {
				return sess, true
			}
			continue
		}
		if _, err := c.WaitChange(ctx, gen); err != nil {
			return nil, false
		}
	}
}
