package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// PathClass is PathNone, PathDirect or PathRelayed for the current observed path.
type PathClass string

// The values of PathClass. They are also the strings PathStatus carries in JSON.
const (
	// PathNone means no live peer path is observed.
	PathNone PathClass = "none"
	// PathDirect means magicsock published a usable direct address for the peer and
	// its validity has not lapsed.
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

// leasedLocked reports whether k holds an unexpired lease on an open engine whose
// packet permit is open. The caller holds e.mu.
func (e *Engine) leasedLocked(k key.NodePublic) bool {
	p, ok := e.peerConfig[k]
	return ok && !e.closed && time.Now().Before(p.Expires) && e.packetPermitOpen()
}

// timely reports whether the record is inside both of its bounds: magicsock's
// ValidUntil and confirmationLifetime after the last direct push.
func (r directPath) timely(now time.Time, monoNow mono.Time) bool {
	return !r.validUntil.IsZero() && monoNow.Before(r.validUntil) && now.Before(r.pushedAt.Add(confirmationLifetime))
}

// deadline is the wall time the record stops being timely: its earlier bound.
func (r directPath) deadline(now time.Time, monoNow mono.Time) time.Time {
	d := r.pushedAt.Add(confirmationLifetime)
	if v := now.Add(r.validUntil.Sub(monoNow)); v.Before(d) {
		return v
	}
	return d
}

// liveDirectLocked returns k's direct path while it is live: the lease, the
// permit, the engine and the peer's disco key all still match what magicsock
// published it under, and both time bounds hold. The caller holds e.mu and
// returns what it reads inside the same critical section.
func (e *Engine) liveDirectLocked(k key.NodePublic) (directPath, bool) {
	r, ok := e.paths[k]
	if !ok || !e.leasedLocked(k) {
		return directPath{}, false
	}
	if n := e.peers[k]; !n.Valid() || n.DiscoKey() != r.disco {
		return directPath{}, false
	}
	return r, r.timely(time.Now(), mono.Now())
}

// pruneLapsedLocked deletes every record whose time bounds have passed, which
// wakes registration and advances the peer's epoch. It is how a lapse reaches
// registration with no reader; the expiry loop calls it at each record's deadline.
func (e *Engine) pruneLapsedLocked() {
	now, monoNow := time.Now(), mono.Now()
	for k, r := range e.paths {
		if !r.timely(now, monoNow) {
			e.writePathLocked(k, pathRemove, directPath{}, causeLapsed)
		}
	}
}

// relayedClass is PathRelayed when the status shows the peer active through a
// relay that the caller already knows relayed data is allowed for, else PathNone.
// It reads no address: the direct path comes only from the engine's record.
func relayedClass(k key.NodePublic, sb *ipnstate.StatusBuilder) PathClass {
	if p := sb.Status().Peer[k]; p != nil && p.PeerRelay == "" && p.Active && p.Relay != "" {
		return PathRelayed
	}
	return PathNone
}

// Path returns the current path for a live peer, or class PathNone. PathDirect
// comes only from the record magicsock last published for the peer. Path never
// stamps TimeToDirect; the direct push owns that timestamp.
func (e *Engine) Path(k protocol.NodeKey) PathStatus {
	key := nodePublic(k)
	e.mu.Lock()
	s, needStatus := e.pathLocked(key, nil)
	e.mu.Unlock()
	if !needStatus {
		return s
	}
	// The status read calls into magicsock, which may hold its locks while it
	// calls back into the engine: e.mu is never held across it.
	sb := &ipnstate.StatusBuilder{WantPeers: true}
	e.disco.UpdateStatus(sb)
	e.mu.Lock()
	defer e.mu.Unlock()
	s, _ = e.pathLocked(key, sb)
	return s
}

// pathLocked classifies k under e.mu. A live record answers PathDirect. With no
// live record and relayed data denied the answer is PathNone. With relayed data
// allowed it needs a status read: called with a nil sb it reports needStatus, and
// called with the status it rechecks everything above, so a lease, permit or
// record that changed during the unlocked read is judged on its current state.
func (e *Engine) pathLocked(peer key.NodePublic, sb *ipnstate.StatusBuilder) (s PathStatus, needStatus bool) {
	if !e.leasedLocked(peer) {
		return PathStatus{Class: PathNone}, false
	}
	if r, ok := e.liveDirectLocked(peer); ok {
		s = PathStatus{Class: PathDirect, Endpoint: r.addr}
	} else if !e.relayedDataAllowed(nodeKey(peer)) {
		s = PathStatus{Class: PathNone}
	} else if sb == nil {
		return PathStatus{}, true
	} else {
		s = PathStatus{Class: relayedClass(peer, sb)}
	}
	d := e.discovery[peer]
	if !d.direct.IsZero() {
		s.TimeToDirect = d.direct.Sub(d.first)
	}
	if s.Class == PathDirect && d.rttAt == s.Endpoint {
		s.MinRTT = d.minRTT
	}
	return s, false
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
