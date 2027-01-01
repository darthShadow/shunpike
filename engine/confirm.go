package engine

import (
	"context"
	"fmt"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// sendPing sends one disco ping to k, if k holds a lease and the packet permit
// is open. magicsock calls answered with a reply, possibly before Ping returns
// and under its own locks, so answered must not block. It records nothing:
// magicsock alone probes each leased peer's paths, and what it publishes
// through directPathPublished is the engine's only source for a direct path and
// its round trip. A published path ends at its ValidUntil, the end of
// magicsock's silence window after the last pong, or acknowledgment of data sent
// on the path, that it accepted, and the engine reads no other bound. The caller
// holds no lock of the engine.
func (e *Engine) sendPing(k key.NodePublic, answered func(*ipnstate.PingResult)) error {
	if !e.packetPermitOpen() {
		return errPacketPermitEnded
	}
	e.mu.RLock()
	n := e.peers[k]
	p := e.peerConfig[k]
	valid := !e.closed && time.Now().Before(p.Expires)
	e.mu.RUnlock()
	if !n.Valid() || !valid {
		return fmt.Errorf("no peer lease")
	}
	e.disco.Ping(n, new(ipnstate.PingResult), 0, answered)
	return nil
}

// ping sends one disco ping to k and waits for the reply. The package's tests
// use it.
func (e *Engine) ping(ctx context.Context, k key.NodePublic) (*ipnstate.PingResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ch := make(chan *ipnstate.PingResult, 1)
	if err := e.sendPing(k, func(r *ipnstate.PingResult) {
		select {
		case ch <- r:
		default:
		}
	}); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		if r == nil {
			return nil, fmt.Errorf("empty disco reply")
		}
		if r.Err != "" {
			return r, fmt.Errorf("disco: %s", r.Err)
		}
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Engine) notifyRegistration() { signal(e.endpointChanged) }
