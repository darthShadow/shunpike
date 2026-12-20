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
	o.DirectPathFunc = func(k key.NodePublic, p magicsock.DirectPath) {
		n := e.directPathPublished(k, p)
		if p.Changed {
			o.Logf("engine: path validated peer=%s probe_now=%d", k.ShortString(), n)
		}
	}
	o.MaxCallMeMaybeEndpoints = protocol.MaxEndpoints
	if s := e.config.Signaling; s != nil {
		id := e.regionIDLocked(s.RegionID)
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
//   - A hold (Hold set) never creates a record and never advances pushedAt,
//     lastPong or TimeToDirect. On a live record with the same Addr and Disco it
//     lowers ValidUntil to the held value; otherwise it changes nothing. So a hold
//     cannot revive a path the engine let lapse: magicsock trusts an address for
//     6.5 s (trustUDPAddrDuration) and the engine for confirmationLifetime.
//   - A direct push stores the record when the peer is leased under Disco, the
//     engine is open and the packet permit is open.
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
	// A new or switched direct path: probe at once instead of at the next tick.
	e.mu.RLock()
	cs := e.peerConnsLocked(k)
	e.mu.RUnlock()
	for _, c := range cs {
		c.probeNow()
	}
	return len(cs)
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
	e.writePathLocked(k, pathStore, directPath{addr: p.Addr, disco: p.Disco, validUntil: p.ValidUntil, pushedAt: now, lastPong: now}, causeNone)
	// Stamp at the first direct push, independently of Path readers.
	if d := e.discovery[k]; d.direct.IsZero() && !d.first.IsZero() {
		d.direct = now
		e.discovery[k] = d
	}
	signal(e.leaseChanged) // the expiry loop's next deadline moved
	return true
}
