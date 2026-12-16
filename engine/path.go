package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// PathClass is PathNone, PathDirect or PathRelayed for the current observed path.
type PathClass string

// The values of PathClass. They are also the strings PathStatus carries in JSON.
const (
	// PathNone means no live peer path is observed.
	PathNone PathClass = "none"
	// PathDirect means a confirmed direct UDP pong matches the peer's current address.
	PathDirect PathClass = "direct"
	// PathRelayed means the peer is active through a relay and relayed data is allowed for it.
	PathRelayed PathClass = "relayed"
)

const (
	// probeInterval is how often Ready repeats its two-sided check.
	probeInterval = 100 * time.Millisecond
	// pingTimeout is how long one Ready attempt waits for its pong.
	pingTimeout = 500 * time.Millisecond
)

// unknownMagicIPAddr is 127.3.3.41, which usableEndpoint refuses as it refuses
// tailcfg.DerpMagicIPAddr. Its origin is unknown: it was refused before this
// name existed, and nothing in this repository says why. It keeps its value.
var unknownMagicIPAddr = netip.AddrFrom4([4]byte{127, 3, 3, 41})

// PathStatus separates the observed UDP endpoint from permitted relay use.
// JSON fields are class, endpoint, time_to_direct_ns and min_rtt_ns (nanoseconds).
// TimeToDirect is zero until the first confirmed direct observation. MinRTT is
// the lowest round trip of a direct pong from the peer's current direct
// endpoint since that endpoint, the peer's disco key or the engine's socket
// last changed. It is zero unless Class is PathDirect, and zero until such a
// pong arrives.
type PathStatus struct {
	Class        PathClass      `json:"class"`
	Endpoint     netip.AddrPort `json:"endpoint"`
	TimeToDirect time.Duration  `json:"time_to_direct_ns"`
	MinRTT       time.Duration  `json:"min_rtt_ns"`
}

func usableEndpoint(a netip.AddrPort) bool {
	addr := a.Addr()
	return a.IsValid() && a.Port() != 0 && !addr.IsUnspecified() && !addr.IsMulticast() && addr != tailcfg.DerpMagicIPAddr && addr != unknownMagicIPAddr
}
func directPong(p *ipnstate.PingResult) bool {
	if p == nil || p.Err != "" || p.PeerRelay != "" || p.DERPRegionID != 0 {
		return false
	}
	a, err := netip.ParseAddrPort(p.Endpoint)
	return err == nil && usableEndpoint(a)
}

// observedPath classifies a status snapshot without taking magicsock locks.
func (e *Engine) observedPath(k key.NodePublic, c *protocol.Confirmation, sb *ipnstate.StatusBuilder) PathStatus {
	s := PathStatus{Class: PathNone}
	if p := sb.Status().Peer[k]; p != nil {
		a, err := netip.ParseAddrPort(p.CurAddr)
		if p.PeerRelay == "" && err == nil && usableEndpoint(a) && c != nil && c.Endpoint == a {
			s.Class = PathDirect
			s.Endpoint = a
		} else if p.PeerRelay == "" && (err != nil || !usableEndpoint(a)) && p.Active && p.Relay != "" && e.relayedDataAllowed(nodeKey(k)) {
			s.Class = PathRelayed
		}
	}
	return s
}

// Path returns the current path for a live peer, or class PathNone. It never
// stamps TimeToDirect; the direct pong callback owns that timestamp.
func (e *Engine) Path(k protocol.NodeKey) PathStatus {
	sb := &ipnstate.StatusBuilder{WantPeers: true}
	e.disco.UpdateStatus(sb)
	e.mu.Lock()
	defer e.mu.Unlock()
	key := nodePublic(k)
	p, ok := e.peerConfig[key]
	if !ok || e.closed || !time.Now().Before(p.Expires) {
		return PathStatus{Class: PathNone}
	}
	c, confirmed := e.confirmedPongLocked(key)
	var evidence *protocol.Confirmation
	if confirmed {
		evidence = &c
	}
	s := e.observedPath(key, evidence, sb)
	d := e.discovery[key]
	if !d.direct.IsZero() {
		s.TimeToDirect = d.direct.Sub(d.first)
	}
	if s.Class == PathDirect && d.rttAt == s.Endpoint {
		s.MinRTT = d.minRTT
	}
	return s
}

// Ready waits for independent direct evidence in both directions. Cancellation,
// engine closure or an absent lease prevents readiness.
func (e *Engine) Ready(ctx context.Context, k protocol.NodeKey) error {
	tick := time.NewTicker(probeInterval)
	defer tick.Stop()
	for {
		pingCtx, stop := context.WithTimeout(ctx, pingTimeout)
		pong, err := e.ping(pingCtx, nodePublic(k))
		stop()
		e.mu.RLock()
		p, ok := e.peerConfig[nodePublic(k)]
		reverse := p.Confirmation
		valid := !e.closed && ok && time.Now().Before(p.Expires) && reverse != nil && reverse.Peer == e.PublicKey() && reverse.DiscoKey == e.DiscoKey() && usableEndpoint(reverse.Endpoint)
		e.mu.RUnlock()
		if err == nil && directPong(pong) && valid && e.Path(k).Class == PathDirect {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("two-sided direct readiness: %w", ctx.Err())
		case <-e.ctx.Done():
			return net.ErrClosed
		case <-tick.C:
		}
	}
}
