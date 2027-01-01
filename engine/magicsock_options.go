package engine

import (
	"context"
	"net"
	"time"

	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

func (e *Engine) relayedDataAllowed(k protocol.NodeKey) bool {
	return e.config.RelayedDataAllowed != nil && e.config.RelayedDataAllowed(k)
}

func (e *Engine) configurePolicy(o *magicsock.Options) {
	o.RelayedDataAllowed = func(k key.NodePublic) bool {
		if e.relayedDataAllowed(nodeKey(k)) {
			return true
		}
		// A refused send is a relay refusal for the peer's link. noteRelayRefusal
		// takes only e.mu, after magicsock's locks, and never calls magicsock.
		e.noteRelayRefusal(k)
		return false
	}
	// magicsock calls this once for each data packet it queues to a relay,
	// possibly under its own locks. packetsPtr is set before the network comes
	// up; the check covers an engine that has no adapter.
	o.RelayedDataSent = func(k key.NodePublic) {
		if p := e.packetsPtr.Load(); p != nil {
			p.recordRelayedSent(k)
		}
	}
	o.QUICDontFragment = dontFragmentControl
	o.DirectPathRecovery = true
	o.DirectPathProgress = e.directPathProgress
	o.DirectPathFunc = func(k key.NodePublic, p magicsock.DirectPath) {
		n := e.directPathPublished(k, p)
		if p.Changed {
			o.Logf("engine: path validated peer=%s probe_now=%d", k.ShortString(), n)
		}
	}
	o.MaxCallMeMaybeEndpoints = protocol.MaxEndpoints
	if s := e.config.Signaling; s != nil {
		id := e.regionIDLocked(s.RegionID) // +checklocksignore: New runs this before anything else can reach e
		o.SignalingRegions = map[int]magicsock.SignalingRegion{int(id): {Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			e.mu.RLock()
			url := ""
			for _, r := range e.regions {
				if r.ID == s.RegionID {
					url = r.URL
					break
				}
			}
			e.mu.RUnlock()
			return s.Dial(ctx, url)
		}}}
	}
}

// directPathPublished is magicsock's DirectPathFunc. magicsock calls it at the end
// of each change to a peer's direct path, holding the peer's endpoint lock and, at
// some call sites, its Conn lock. It sorts the push into one of three kinds and
// returns the number of connections it probed, which is non-zero only for a direct
// push with Changed set:
//
//   - A clear (a zero Addr, or one that usableEndpoint refuses) deletes the peer's
//     record.
//   - A hold (Hold set) never creates a record and never advances lastPong or
//     TimeToDirect. On a live record with the same Addr and Disco it lowers
//     ValidUntil to the held value; otherwise it changes nothing. So a hold cannot
//     revive a path that has lapsed. The engine always sets DirectPathRecovery,
//     and under it magicsock never holds and ValidUntil is the end of its 2.5 s
//     silence window; this branch is defensive.
//   - A direct push stores the record when the peer is leased under Disco, the
//     engine is open and the packet permit is open. One that FromProgress marks
//     extends the path on acknowledged QUIC data: it keeps the record's lastPong
//     and adds no round trip.
//
// Lock order: e.applyMu, magicsock's Conn lock, its endpoint lock, then e.mu. So no
// code may hold e.mu while it calls into magicsock (a Conn method, Ping, or a
// callback that does), and this function takes only e.mu, never e.applyMu, and
// calls no magicsock method. Everything here is cheap and never blocks: the
// registration and lease signals are non-blocking sends, and ProbeNow is one too.
// Config.PacketPermitDeadline, which the permit check calls, is documented not to
// call the engine or magicsock.
func (e *Engine) directPathPublished(k key.NodePublic, p magicsock.DirectPath) int {
	switch {
	case !p.Addr.IsValid() || !usableEndpoint(p.Addr):
		e.clearDirectPath(k)
		return 0
	case p.Hold:
		e.holdDirectPath(k, p)
		return 0
	}
	if !e.storeDirectPath(k, p) || !p.Changed {
		return 0
	}
	// A new or switched direct path: probe each connection to the peer at once
	// instead of waiting out its backoff.
	e.mu.RLock()
	cs := e.peerConnsLocked(k)
	e.mu.RUnlock()
	for _, c := range cs {
		c.probeNow()
	}
	return len(cs)
}

// directPathProgress is magicsock's DirectPathProgress. Among k's connections
// whose newest acknowledged packet left after sentAfter (zero means no floor), it
// returns the send and receipt times of the one whose acknowledgment arrived
// last. The floor filters before that pick, so a late acknowledgment of an older
// packet on one connection does not hide an eligible pair on another.
//
// magicsock calls it from a peer's probe timer or on a peer event, with none of
// its locks held, and may do so after the peer is removed or the engine closed.
// Both take k's connections out of the registry, which is all this reads. It only
// reads under e.mu, which no holder keeps across a wait, so it does not block.
func (e *Engine) directPathProgress(k key.NodePublic, sentAfter time.Time) (sentAt, recvAt time.Time, ok bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, c := range e.peerConns[k] {
		st := c.raw.ConnectionStats()
		sent, recv := st.LastAcked1RTTSentAt, st.LastAcked1RTTRecvAt
		// Both times are zero until an acknowledgment arrives, and a zero time is
		// after no floor, so this also skips a connection with no pair.
		if !sent.After(sentAfter) {
			continue
		}
		if !ok || recv.After(recvAt) || recv.Equal(recvAt) && sent.After(sentAt) {
			sentAt, recvAt, ok = sent, recv, true
		}
	}
	return sentAt, recvAt, ok
}

func (e *Engine) clearDirectPath(k key.NodePublic) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.writePathLocked(k, pathRemove, directPath{}, causeClear) {
		signal(e.leaseChanged)
	}
}

func (e *Engine) holdDirectPath(k key.NodePublic, p magicsock.DirectPath) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.liveDirectLocked(k)
	if !ok || r.addr != p.Addr || r.disco != p.Disco || !p.ValidUntil.Before(r.validUntil) {
		return
	}
	r.validUntil = p.ValidUntil
	e.writePathLocked(k, pathHold, r, causeNone)
	signal(e.leaseChanged)
}

// storeDirectPath records the push and reports whether it did: a push for a peer
// that is not leased under p.Disco, or one that arrives after close or a permit
// close, is refused.
func (e *Engine) storeDirectPath(k key.NodePublic, p magicsock.DirectPath) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if !e.leasedLocked(k) {
		return false
	}
	if n := e.peers[k]; !n.Valid() || n.DiscoKey() != p.Disco {
		return false
	}
	// The write advances the epoch, and wakes registration, when the record is
	// new, differs from the live one, or revives one that lapsed: a lapse already
	// told registration it was gone.
	prev, hadPrev := e.paths[k]
	// A push on acknowledged data is no pong, so the record keeps the time of its
	// last one. With no record of this path to keep it from, because Rebind or a
	// prune has just removed it, lastPong is the time of this push.
	lastPong := now
	if p.FromProgress && hadPrev && prev.addr == p.Addr && prev.disco == p.Disco && !prev.lastPong.IsZero() {
		lastPong = prev.lastPong
	}
	e.writePathLocked(k, pathStore, directPath{addr: p.Addr, disco: p.Disco, validUntil: p.ValidUntil, lastPong: lastPong}, causeNone)
	// After the write, so a waiter that wakes reads this record.
	if lastPong.Equal(now) {
		e.signalPongLocked(k)
	}
	d := e.discovery[k]
	// Stamp at the first direct push, independently of Path readers.
	if d.direct.IsZero() && !d.first.IsZero() {
		d.direct = now
	}
	// The minimum restarts on a new endpoint and never on a lapse: on a throttled
	// link pongs queue behind data, and one late pong after a lapse would
	// otherwise read as the path's floor.
	if !p.FromProgress && p.Latency > 0 {
		if d.minRTT == 0 || d.rttAt != p.Addr {
			d.minRTT, d.rttAt = p.Latency, p.Addr
		} else {
			d.minRTT = min(d.minRTT, p.Latency)
		}
	}
	e.discovery[k] = d
	// The expiry loop is armed for the earliest deadline it saw. A new record or
	// an earlier ValidUntil moves that; a later one it reads when the timer
	// fires, so a pong that only extends the path wakes nothing.
	if !hadPrev || p.ValidUntil.Before(prev.validUntil) {
		signal(e.leaseChanged)
	}
	return true
}
