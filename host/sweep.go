package host

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
)

// signal wakes the reader of ch if it has no wake pending. A nil ch is a no-op.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// fanOut is the one reader of Directory.Changed. It wakes the revocation sweep
// and the attached Host's peer sync on each change, and returns when ctx ends.
func (c *Coordination) fanOut(ctx context.Context) {
	changed := c.dir.Changed()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			signal(c.sweepWake)
			if a := c.currentHost(); a != nil {
				signal(a.changed)
			}
		}
	}
}

// sweepLoop runs one revocation pass at a time until ctx ends: when the directory
// changes and sweepEvery after the previous pass ended. A slow pass delays only
// the next one.
func (c *Coordination) sweepLoop(ctx context.Context) {
	timer := time.NewTimer(c.sweepEvery)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.sweepWake:
		case <-timer.C:
		}
		c.sweepRevoked(ctx)
		timer.Reset(c.sweepEvery)
	}
}

// sweepRevoked is one revocation pass. For each key the signaling region holds a
// stream for, in key order, that the directory does not hold, it reads the store
// under a 10 s bound and closes the key's streams when the store has no lease for
// it. A key that left the directory only while its entry reloads, as a
// registration does, keeps its stream, because the store still holds it. A store
// error closes nothing and leaves the key for the next pass; the credential's
// expiry stays the backstop. The reads run one after the other, so a pass over N
// such keys takes at most N times the bound.
//
// The bound for a key deleted on another replica is the directory's refresh
// interval, which drops the key from the directory, plus one pass. That bound
// assumes the store answers promptly: each read of an earlier key that stalls
// delays the pass by up to 10 s, and a key past those reads waits for the pass
// after, or for its credential to expire.
func (c *Coordination) sweepRevoked(ctx context.Context) {
	keys := c.region.StreamKeys()
	if len(keys) == 0 {
		return
	}
	held := make(map[protocol.NodeKey]struct{})
	for _, e := range c.dir.Devices() {
		held[e.NodeKey] = struct{}{}
	}
	var failed int
	var firstErr error
	for _, k := range keys {
		if ctx.Err() != nil {
			return
		}
		if _, ok := held[k]; ok {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, storeTimeout)
		_, err := c.store.DeviceByNodeKey(sctx, k, c.now())
		cancel()
		switch {
		case errors.Is(err, server.ErrNotFound):
			c.region.Disconnect(k)
		case err != nil:
			failed++
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if failed > 0 && ctx.Err() == nil {
		c.log.WarnContext(ctx, "revocation sweep: store read failed, retrying on the next pass", slog.Int("keys", failed), slog.Any("error", firstErr))
	}
}
