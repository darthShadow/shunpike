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
	// PathRelayed means no direct path is live, the peer has a relay and no UDP
	// peer relay, and relayed data is allowed for it.
	PathRelayed PathClass = "relayed"
)

const (
	// probeInterval is how often Ready repeats its two-sided check, and the
	// least time from one ping, sent or not, to the next.
	probeInterval = 100 * time.Millisecond
	// pingInterval is the time from a ping that left to the next one while
	// nothing wakes Ready: no answer to a ping and no pong published for the
	// peer.
	pingInterval = 500 * time.Millisecond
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

// leasedLocked reports whether k holds an unexpired lease on an open engine whose
// packet permit is open. The caller holds e.mu.
//
// +checklocksread:e.mu
func (e *Engine) leasedLocked(k key.NodePublic) bool {
	p, ok := e.peerConfig[k]
	return ok && !e.closed && time.Now().Before(p.Expires) && e.packetPermitOpen()
}

// timely reports whether the record is inside its one bound, the ValidUntil
// magicsock pushed. The comparison is monotonic, so a wall-clock step cannot move
// it.
func (r directPath) timely(monoNow mono.Time) bool {
	return !r.validUntil.IsZero() && monoNow.Before(r.validUntil)
}

// deadline is the wall time the record stops being timely, at the moment now.
func (r directPath) deadline(now time.Time, monoNow mono.Time) time.Time {
	return now.Add(r.validUntil.Sub(monoNow))
}

// liveDirectLocked returns k's direct path while it is live: the lease, the
// permit, the engine and the peer's disco key all still match what magicsock
// published it under, and ValidUntil has not passed. The caller holds e.mu and
// returns what it reads inside the same critical section.
//
// +checklocksread:e.mu
func (e *Engine) liveDirectLocked(k key.NodePublic) (directPath, bool) {
	r, ok := e.paths[k]
	if !ok || !e.leasedLocked(k) {
		return directPath{}, false
	}
	if n := e.peers[k]; !n.Valid() || n.DiscoKey() != r.disco {
		return directPath{}, false
	}
	return r, r.timely(mono.Now())
}

// pruneLapsedLocked deletes every record whose ValidUntil has passed, which wakes
// registration and advances the peer's epoch. It is how a lapse reaches
// registration with no reader; the expiry loop calls it at each record's deadline.
//
// +checklocks:e.mu
func (e *Engine) pruneLapsedLocked() {
	monoNow := mono.Now()
	for k, r := range e.paths {
		if !r.timely(monoNow) {
			e.writePathLocked(k, pathRemove, directPath{}, causeLapsed)
		}
	}
}

// relayedClass is PathRelayed when the status shows the peer has a relay and no
// UDP peer relay, for a peer the caller already knows relayed data is allowed
// for, else PathNone. It does not ask whether the peer is active: discovery pings
// are not traffic, so an idle peer keeps its class. It reads no address: the
// direct path comes only from the engine's record.
func relayedClass(k key.NodePublic, sb *ipnstate.StatusBuilder) PathClass {
	if p := sb.Status().Peer[k]; p != nil && p.PeerRelay == "" && p.Relay != "" {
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
//
// +checklocksread:e.mu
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

// readyLocked reports whether k is reachable directly now: a live direct path
// whose pong time is not before since, and k's confirmation of this engine. The
// caller holds e.mu, so all of it is one state of the engine.
//
// +checklocksread:e.mu
func (e *Engine) readyLocked(k key.NodePublic, since time.Time) bool {
	r, ok := e.liveDirectLocked(k)
	if !ok || r.lastPong.Before(since) {
		return false
	}
	c := e.peerConfig[k].Confirmation
	return c != nil && c.Peer == e.PublicKey() && c.DiscoKey == e.DiscoKey() && usableEndpoint(c.Endpoint)
}

// awaitPong makes wake receive a value at each push that moves the pong time of
// k's direct path, until the returned function runs. wake holds one value, so a
// push never blocks. It takes e.mu, as the returned function does.
func (e *Engine) awaitPong(k key.NodePublic, wake chan struct{}) (stop func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pongWaits == nil {
		e.pongWaits = map[chan struct{}]key.NodePublic{}
	}
	e.pongWaits[wake] = k
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		delete(e.pongWaits, wake)
	}
}

// signalPongLocked wakes every awaitPong of k. The caller holds e.mu.
//
// +checklocksread:e.mu
func (e *Engine) signalPongLocked(k key.NodePublic) {
	for wake, peer := range e.pongWaits {
		if peer == k {
			signal(wake)
		}
	}
}

// Ready waits for independent direct evidence in both directions: a live direct
// path to k with a pong time from this call, and k's confirmation of this
// engine. The pong time is when magicsock published the pong to the engine, not
// when the reply arrived, so a reply from just before the call can count. A path
// published on acknowledged data, with no earlier record to keep a pong time
// from, counts the same way.
//
// It pings k at once. The next ping leaves 500 ms after the last one, or 100 ms
// after it once a ping's answer or a published pong has woken Ready and k is
// still not ready. Both run from when the last ping left, so an answer to that
// ping that takes longer than 100 ms lets the next one leave at once. While no
// ping can leave, for want of a lease or an open packet permit, Ready tries
// again every 100 ms.
//
// magicsock gives a ping 5 s: a later reply runs no callback and establishes no
// path. Within 15 s of its ping it still renews the path it was sent on, while
// magicsock trusts that path, and that publication counts here. Cancelling ctx
// or closing the engine ends the wait.
func (e *Engine) Ready(ctx context.Context, k protocol.NodeKey) error {
	start := time.Now()
	peer := nodePublic(k)
	// A ping's answer and a pong's publication of the path both send here.
	// magicsock runs the answer on its own goroutine, so it can arrive first.
	wake := make(chan struct{}, 1)
	defer e.awaitPong(peer, wake)()
	timer := time.NewTimer(probeInterval)
	defer timer.Stop()
	var sent time.Time    // when the last ping left, or could not
	var gap time.Duration // how long after sent the next one may leave
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("two-sided direct readiness: %w", err)
		}
		if e.ctx.Err() != nil {
			return net.ErrClosed
		}
		e.mu.RLock()
		ready := e.readyLocked(peer, start)
		e.mu.RUnlock()
		if ready {
			return nil
		}
		if time.Since(sent) >= gap {
			sent, gap = time.Now(), pingInterval
			// With no lease for k no ping leaves, and a later peer update can
			// bring one, so that is no unanswered ping to wait out.
			if e.sendPing(peer, func(*ipnstate.PingResult) { signal(wake) }) != nil {
				gap = probeInterval
			}
		}
		// Every probeInterval also reads what no signal announces: the peer's
		// confirmation.
		timer.Reset(min(probeInterval, time.Until(sent.Add(gap))))
		select {
		case <-ctx.Done():
		case <-e.ctx.Done():
		case <-wake:
			gap = probeInterval
		case <-timer.C:
		}
	}
}
