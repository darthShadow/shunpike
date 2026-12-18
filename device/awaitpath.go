package device

import (
	"context"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

// AwaitPath waits for the path search that a start on a non-strict Client
// would wait on. It counts as a committed intent, as NoteIntent(IntentCommitted)
// does, and returns once the advice is Direct, once the search can no longer
// find a path (a Local route, a lost host, a refusal, stopped coordination, a
// network fact, path_not_found, an enrollment back-off with no request out, the
// app leaving the foreground), or at its deadline: policy.PathSearchBound after
// the search began, or after the call when no search was under way. A later
// restart of the search does not move the deadline. It returns at once, and
// registers nothing, on a strict Client, whose Advise waits itself, and while
// the app is not in the foreground. It answers nothing: call Advise after it.
// It returns ErrClosed after Close and ctx's error when ctx ends first.
func (c *Client) AwaitPath(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.strict || !currentPlatform().Foreground {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	c.NoteIntent(IntentCommitted)

	// The engine's start is under way, so settling now begins the search the
	// deadline counts from; with no search under way the deadline counts from the
	// call. The deadline is fixed here: a restart of the search does not move it.
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	c.settleLocked()
	now := c.now()
	deadline := now.Add(policy.PathSearchBound)
	if !c.search.since.IsZero() {
		deadline = c.search.since.Add(policy.PathSearchBound)
	}
	c.mu.Unlock()

	dctx, cancel := c.budget(ctx, deadline.Sub(now))
	defer cancel()
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return ErrClosed
		}
		searching := c.searchableLocked(c.now())
		changed, wake := c.changed, c.wake
		c.mu.Unlock()
		if !searching {
			return nil
		}
		select {
		case <-changed:
		case <-wake:
		case <-dctx.Done():
			return ctx.Err()
		}
	}
}
