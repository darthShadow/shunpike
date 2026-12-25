package engine

import (
	"context"
	"fmt"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// ping sends one disco ping to k and returns the reply. Ready is its caller. It
// records nothing: magicsock alone probes each leased peer's paths, and what it
// publishes through directPathPublished is the engine's only source for a direct
// path and its round trip. A published path ends at its ValidUntil, the end of
// magicsock's silence window after the last pong, or acknowledgment of data sent
// on the path, that it accepted, and the engine reads no other bound.
func (e *Engine) ping(ctx context.Context, k key.NodePublic) (*ipnstate.PingResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !e.packetPermitOpen() {
		return nil, errPacketPermitEnded
	}
	e.mu.RLock()
	n := e.peers[k]
	p := e.peerConfig[k]
	valid := !e.closed && time.Now().Before(p.Expires)
	e.mu.RUnlock()
	if !n.Valid() || !valid {
		return nil, fmt.Errorf("no peer lease")
	}
	ch := make(chan *ipnstate.PingResult, 1)
	e.disco.Ping(n, new(ipnstate.PingResult), 0, func(r *ipnstate.PingResult) {
		select {
		case ch <- r:
		default:
		}
	})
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
