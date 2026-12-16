package device

import (
	"context"
	"time"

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

// inputsLocked gathers what the advice rules read from the Client's state.
func (c *Client) inputsLocked(now time.Time) policy.Inputs {
	return policy.Inputs{
		HostAvailable: c.host.Available,
		Refused:       c.refused,
		Credential:    c.credOKLocked(now),
		Strict:        c.strict,
		Local:         c.local,
		PathDirect:    c.pathDirectLocked(),
	}
}

// decideLocked applies the advice rules to the Client's current state.
func (c *Client) decideLocked() policy.Decision {
	now := c.now()
	return c.state.Decide(c.inputsLocked(now), now)
}

// Advise answers whether the app should play on the direct path now. A strict
// client asks for a credential when it holds none, registers its own committed
// intent and waits up to policy.StrictStartBudget for a credential that counts
// and a ready path. After the wait Advise decides again, so a Local route that
// became active during it wins; otherwise a strict client that is not Direct
// gets Stop, because it never plays regular, with the reason it is not Direct:
// that holds for a lost host and a refusal as well. ctx also ends the wait.
func (c *Client) Advise(ctx context.Context) Advice {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return Advice{Reason: "closed"}
	}
	d := c.decideLocked()
	if !d.Wait {
		defer c.mu.Unlock()
		return c.adviceLocked(d)
	}
	c.demandCredentialLocked()
	c.settleLocked()
	c.mu.Unlock()
	c.warm.Committed()
	c.waitStrictStart(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Advice{Reason: "closed"}
	}
	d = c.decideLocked()
	if d.Wait {
		now := c.now()
		d = c.state.StrictStart(c.inputsLocked(now), now)
	}
	return c.adviceLocked(d)
}

// adviceLocked turns a decision into the app's answer: a strict client that is
// not Direct and has no Local route is told to stop.
func (c *Client) adviceLocked(d policy.Decision) Advice {
	return Advice{Direct: d.Direct, RequireHTTP11: d.RequireHTTP11, Reason: d.Reason, Stop: c.strict && !d.Direct && !c.local}
}

// waitStrictStart waits up to policy.StrictStartBudget for a strict client's
// credential to count and for a running engine with direct evidence in both
// directions. It ends early when the advice rules stop asking for a wait (a
// refusal, a Local route or a lost host) and when the Client closes.
func (c *Client) waitStrictStart(parent context.Context) {
	ctx, cancel := c.budget(parent, policy.StrictStartBudget)
	defer cancel()
	for {
		c.mu.Lock()
		closed, gen, key := c.closed, c.gen, c.host.NodeKey
		waiting := c.decideLocked().Wait
		ticket := c.credOKLocked(c.now())
		c.mu.Unlock()
		if closed || !waiting {
			return
		}
		if sess, ok := c.warm.Session(); ok && ticket {
			if sess.Ready(ctx, key) != nil {
				return
			}
			if cur, ok := c.warm.Session(); ok && cur == sess {
				return
			}
			continue
		}
		if _, err := c.WaitChange(ctx, gen); err != nil {
			return
		}
	}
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
