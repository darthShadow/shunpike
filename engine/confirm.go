package engine

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

const (
	probeConcurrency = 32
	// probePeriod is the time between probe rounds; probeTimeout is how long one
	// ping waits for its pong. A pong that arrives later is still recorded.
	probePeriod  = 500 * time.Millisecond
	probeTimeout = 500 * time.Millisecond
	// confirmationLifetime is how long a direct pong keeps its confirmation. After
	// a pong at t, ping k+1 (t + probePeriod) can be lost, and ping k+2 (t +
	// 2*probePeriod) is answered up to probeTimeout later, so a lifetime of
	// 2*probePeriod + probeTimeout keeps one lost probe from clearing the path
	// for any round trip the engine counts as an answer, while each probe round
	// finishes within probePeriod (at most probeConcurrency peers waiting on a
	// timeout). A lifetime of exactly 2*probePeriod leaves no margin: the pong
	// after a loss lands late whenever its round trip exceeds the last good one.
	// Real loss still clears the confirmation by this bound.
	confirmationLifetime = 2*probePeriod + probeTimeout
)

// probeLoop probes every peer each probePeriod, and at once when probeChanged
// fires, until ctx ends.
func (e *Engine) probeLoop(ctx context.Context) {
	tick := time.NewTicker(probePeriod)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-e.probeChanged:
		}
		e.mu.RLock()
		keys := make([]key.NodePublic, 0, len(e.peers))
		for k := range e.peers {
			keys = append(keys, k)
		}
		e.mu.RUnlock()
		e.probePeers(ctx, keys)
	}
}

func (e *Engine) probePeers(ctx context.Context, keys []key.NodePublic) {
	jobs := make(chan key.NodePublic)
	var workers sync.WaitGroup
	for range min(probeConcurrency, len(keys)) {
		workers.Go(func() {
			for k := range jobs {
				if ctx.Err() != nil {
					return
				}
				pingCtx, stop := context.WithTimeout(ctx, probeTimeout)
				_, _ = e.ping(pingCtx, k)
				stop()
			}
		})
	}
feed:
	for _, k := range keys {
		select {
		case jobs <- k:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	workers.Wait()
}

func (e *Engine) confirmedPongLocked(k key.NodePublic) (protocol.Confirmation, bool) {
	c, ok := e.pongs[k]
	p, present := e.peerConfig[k]
	now := time.Now()
	if ok && (e.closed || !present || !now.Before(p.Expires) || !now.Before(e.discovery[k].lastPong.Add(confirmationLifetime)) || !e.packetPermitOpen()) {
		delete(e.pongs, k)
		e.notifyRegistration()
		return protocol.Confirmation{}, false
	}
	return c, ok
}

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
	gen := e.rttGen
	valid := !e.closed && time.Now().Before(p.Expires)
	e.mu.RUnlock()
	if !n.Valid() || !valid {
		return nil, fmt.Errorf("no peer lease")
	}
	ch := make(chan *ipnstate.PingResult, 1)
	e.disco.Ping(n, new(ipnstate.PingResult), 0, func(r *ipnstate.PingResult) {
		e.recordPong(k, n.DiscoKey(), r, gen)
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

// recordPong records one pong. gen is the engine's rttGen when the probe was
// sent: a pong to a probe from before a socket rebind confirms the path but
// reports no round trip, because it measured the old socket.
func (e *Engine) recordPong(k key.NodePublic, disco key.DiscoPublic, pong *ipnstate.PingResult, gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := e.peers[k]
	now := time.Now()
	if !n.Valid() || n.DiscoKey() != disco || e.closed || !now.Before(e.peerConfig[k].Expires) || !e.packetPermitOpen() {
		return
	}
	old, had := e.confirmedPongLocked(k)
	if directPong(pong) {
		endpoint, _ := netip.ParseAddrPort(pong.Endpoint)
		c := protocol.Confirmation{Peer: nodeKey(k), DiscoKey: discoKey(disco), Endpoint: endpoint}
		e.pongs[k] = c
		d := e.discovery[k]
		d.lastPong = now
		// Stamp at receipt of the direct pong, independently of Path readers.
		if d.direct.IsZero() && !d.first.IsZero() {
			d.direct = now
		}
		// The minimum restarts on a new endpoint and never on a confirmation
		// lapse: on a throttled link pongs queue behind data, and one late pong
		// after a lapse would otherwise set a long window.
		if rtt := time.Duration(math.Round(pong.LatencySeconds * float64(time.Second))); rtt > 0 && gen == e.rttGen {
			if d.minRTT == 0 || d.rttAt != endpoint {
				d.minRTT, d.rttAt = rtt, endpoint
			} else {
				d.minRTT = min(d.minRTT, rtt)
			}
		}
		e.discovery[k] = d
		if !had || old != c {
			e.notifyRegistration()
		}
	}
	// A reply that is not direct leaves the confirmation alone. magicsock sends
	// one probe over DERP and UDP together and reports the first answer, so a
	// DERP reply that beats the direct reply, as it does when a burst queues the
	// UDP probe, says nothing against the direct path. Loss ends the
	// confirmation through confirmationLifetime and through Path, which needs
	// magicsock's current address to match the confirmed one.
	signal(e.leaseChanged)
}

func (e *Engine) notifyRegistration() { signal(e.endpointChanged) }
