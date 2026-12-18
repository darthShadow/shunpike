package device

import (
	"context"
	"errors"
	"net"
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
// directions. It ends at once when the advice rules stop asking for a wait (a
// refusal, a Local route, a lost host or a change of strict mode), when the
// Client is suspended, when a udp_blocked fact is live and when it closes.
func (c *Client) waitStrictStart(parent context.Context) {
	c.waitPath(parent, policy.StrictStartBudget, true, func() bool {
		return c.decideLocked().Wait && !c.suspended && !c.state.Has(policy.UDPBlocked, c.now())
	})
}

// waitReady waits up to the path wait budget for a running engine with direct
// evidence in both directions. It follows the Client's own generation, so it
// wakes when the engine starts. It ends at once when holds, which it evaluates
// under the Client's lock on every status change, turns false. expired is true
// when the wait failed because its budget ran out, not because parent ended or
// holds turned false.
func (c *Client) waitReady(parent context.Context, holds func() bool) (sess session, ok, expired bool) {
	return c.waitPath(parent, policy.PathWaitBudget, false, holds)
}

// waitPath is the wait of waitStrictStart and waitReady. Its one budget counts
// from the call. It ends with the budget, with parent, when the Client closes
// and when holds turns false; an engine that restarts under it does not end it.
// needTicket says the wait calls Ready only while a credential counts. holds runs
// under the Client's lock. expired is true when the wait failed with its budget
// spent while parent was still live.
func (c *Client) waitPath(parent context.Context, d time.Duration, needTicket bool, holds func() bool) (sess session, ok, expired bool) {
	ctx, cancel := c.budget(parent, d)
	defer cancel()
	sess, ok = c.waitWithin(ctx, needTicket, holds)
	return sess, ok, !ok && parent.Err() == nil && ctx.Err() != nil
}

// waitWithin is waitPath's loop, inside the budget's context ctx.
func (c *Client) waitWithin(ctx context.Context, needTicket bool, holds func() bool) (session, bool) {
	for {
		c.mu.Lock()
		live, gen, key, ticket, wake := !c.closed && holds(), c.gen, c.host.NodeKey, c.credOKLocked(c.now()), c.wake
		c.mu.Unlock()
		if !live {
			return nil, false
		}
		if sess, ok := c.warm.Session(); ok && (ticket || !needTicket) {
			err := c.readyWhile(ctx, holds, func(rctx context.Context) error { return sess.Ready(rctx, key) })
			switch {
			case err == nil:
				if cur, ok := c.warm.Session(); ok && cur == sess {
					return sess, true
				}
				continue
			case ctx.Err() == nil && errors.Is(err, net.ErrClosed):
				// The engine ended under the wait, as a key rotation or a rebind restart
				// ends it: follow the next one within the same budget.
				if err := c.waitChangeOrWake(ctx, gen, wake); err != nil {
					return nil, false
				}
				continue
			default:
				return nil, false
			}
		}
		if err := c.waitChangeOrWake(ctx, gen, wake); err != nil {
			return nil, false
		}
	}
}

// waitChangeOrWake returns nil once Status.Generation is greater than after or
// wake, the channel the caller read with its state, closes. A suspension, the end
// of a stage and a change in what can search leave Status as it was, so a wait
// that follows Status alone would sleep through them. It returns ErrClosed after
// Close and ctx's error when ctx ends first.
func (c *Client) waitChangeOrWake(ctx context.Context, after int64, wake <-chan struct{}) error {
	for {
		c.mu.Lock()
		closed, gen, changed := c.closed, c.gen, c.changed
		c.mu.Unlock()
		switch {
		case closed:
			return ErrClosed
		case gen > after:
			return nil
		}
		select {
		case <-changed:
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// readyWhile runs ready, a call that blocks until the engine is ready or its
// context ends, and cancels it when holds turns false or the Client closes. It
// checks holds on every status change and every wake.
func (c *Client) readyWhile(ctx context.Context, holds func() bool, ready func(context.Context) error) error {
	rctx, cancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	defer func() {
		cancel()
		<-watched
	}()
	go func() {
		defer close(watched)
		for {
			c.mu.Lock()
			live, changed, wake := !c.closed && holds(), c.changed, c.wake
			c.mu.Unlock()
			if !live {
				cancel()
				return
			}
			select {
			case <-changed:
			case <-wake:
			case <-rctx.Done():
				return
			}
		}
	}()
	return ready(rctx)
}
