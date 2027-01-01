package engine

import (
	"context"
	"slices"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// Link is what the engine knows about one peer's path and connections.
//
// Epoch names the peer's current direct path: it changes whenever the engine
// records a new, different, revived or removed direct path for the peer, and
// never repeats within an engine, even after the peer leaves and returns. It is
// 0, a value the engine never issues, until the peer's first direct path and
// again once the peer has left the peer set. EpochStart is when it began. A change of
// epoch means a result measured before it describes another path; a lapsed
// record shows PathNone with the old epoch until the expiry loop removes it.
// A NAT rebinding that keeps the same address and port does not change it, and
// neither does a switch between relayed and none, which Path computes at read.
//
// NoPath says why there is no direct path and is empty when Path is direct.
// RelayedReceived and RelayedSent count the peer's data packets received from
// and queued to a relay since the peer last joined the peer set; "queued" does
// not mean delivered. Conns lists the peer's open connections in ConnID order.
type Link struct {
	Path            PathStatus   `json:"path"`
	Epoch           uint64       `json:"epoch"`
	EpochStart      time.Time    `json:"epoch_start"`
	NoPath          NoPathReason `json:"no_path,omitempty"`
	RelayedReceived uint64       `json:"relayed_received"`
	RelayedSent     uint64       `json:"relayed_sent"`
	Conns           []ConnStats  `json:"conns"`
}

// NoPathReason is the first reason that applies to a peer with no direct path,
// in the order of the constants below.
type NoPathReason string

// The values of NoPathReason. They are also the strings Link carries in JSON.
const (
	// NoPathPermitEnded means the engine's packet permit has ended. It comes
	// first because an ended permit also expires every lease.
	NoPathPermitEnded NoPathReason = "permit_ended"
	// NoPathNoLease means the engine is closed or the peer holds no unexpired lease.
	NoPathNoLease NoPathReason = "no_lease"
	// NoPathDiscoChanged means the peer's last direct path was dropped, or is
	// held, under a discovery key the peer no longer has.
	NoPathDiscoChanged NoPathReason = "disco_changed"
	// NoPathRelayNotAllowed means the peer's data was refused a relay since its
	// current epoch began, and relayed data is still not allowed for it.
	NoPathRelayNotAllowed NoPathReason = "relay_not_allowed"
	// NoPathNoDirectPong means no validated direct address is published for the
	// peer: none yet, or the last lapsed, was cleared or was dropped by a rebind.
	NoPathNoDirectPong NoPathReason = "no_direct_pong"
)

// LinkEvent is the state of one peer's link after a change. Leased is false
// when the peer holds no lease and, with it, no path.
type LinkEvent struct {
	Peer   protocol.NodeKey
	Epoch  uint64
	Path   PathStatus
	NoPath NoPathReason
	Leased bool
}

// ConnStats is one connection's QUIC state. Statistics are per connection
// because one peer can hold several whose RTT and window do not add up. The
// lost counts can fall: a packet declared lost can arrive later.
type ConnStats struct {
	ID               ConnID        `json:"id"`
	Protocol         string        `json:"protocol"`
	Dialed           bool          `json:"dialed"`
	Opened           time.Time     `json:"opened"`
	Handshake        time.Duration `json:"handshake_ns"`
	MinRTT           time.Duration `json:"min_rtt_ns"`
	LatestRTT        time.Duration `json:"latest_rtt_ns"`
	SmoothedRTT      time.Duration `json:"smoothed_rtt_ns"`
	RTTVariation     time.Duration `json:"rtt_variation_ns"`
	CongestionWindow uint64        `json:"congestion_window"`
	BytesSent        uint64        `json:"bytes_sent"`
	BytesReceived    uint64        `json:"bytes_received"`
	PacketsSent      uint64        `json:"packets_sent"`
	PacketsReceived  uint64        `json:"packets_received"`
	BytesLost        uint64        `json:"bytes_lost"`
	PacketsLost      uint64        `json:"packets_lost"`
	Datagrams        bool          `json:"datagrams"`
	SendRate         SendRate      `json:"send_rate"`
	MTU              uint16        `json:"mtu"`
}

// SendRate is a connection's delivery-rate estimate on its active path, as the
// sender's congestion controller reports it. It is the zero value when the
// connection has no estimate: its sender gives none or it has delivered no data
// yet.
//
// BitsPerSecond saturates at the largest uint64. AppLimited means the sample
// behind the estimate was taken while the sender was not filling the path, so
// the path may carry more.
//
// SampledAt is the time of the sample that sets the reported rate, or, while a
// lower bound that follows packet loss sets it, the time that bound was last
// set. It is not the time of the last delivery or of the read. When two equal
// samples tie, the one that wasn't app-limited is reported. The time can move
// back whenever the rate switches to an estimate set earlier, for example when
// a temporary lower bound clears or the filter drops an older, higher sample.
//
// Stale means SampledAt is before the start of the peer's current path epoch
// (Link.EpochStart), so the estimate may describe another path. It is false
// for a zero SampledAt. After a direct path change it can stay true while data
// flows, until a new sample sets the rate: app-limited samples below the
// reported rate don't set it. A reader that asks "is data flowing?" must use
// byte counts.
type SendRate struct {
	BitsPerSecond uint64    `json:"bits_per_second"`
	AppLimited    bool      `json:"app_limited"`
	SampledAt     time.Time `json:"sampled_at"`
	Stale         bool      `json:"stale"`
}

// pathCause is why the engine last removed a peer's direct-path record.
type pathCause uint8

const (
	causeNone pathCause = iota
	causeClear
	causeLapsed
	causeRebind
	causeDiscoChanged
	causeRemoved
)

// pathOp is one kind of write to e.paths.
type pathOp uint8

const (
	// pathStore writes a record. The epoch advances when the record is new,
	// differs in address or discovery key from the live one, or revives one that
	// lapsed: the cases in which registration changes.
	pathStore pathOp = iota
	// pathHold overwrites a live record's validity. The epoch stays.
	pathHold
	// pathRemove deletes the record, if there is one, and records the cause.
	pathRemove
)

// peerLink is the link state the engine keeps for one peer in its graph.
type peerLink struct {
	epoch      uint64
	epochStart time.Time
	// cause is why the record was last removed. A store resets it.
	cause pathCause
	// refused is set by the first relay refusal since epoch began.
	refused bool
	// dials holds the channels awaitStore gave that stopAwaiting has not taken
	// back.
	dials map[chan struct{}]struct{}
}

// linkWatcher is one WatchLinks subscriber. dirty is guarded by Engine.mu; wake
// has capacity 1 so a signal never blocks the publisher.
type linkWatcher struct {
	dirty map[key.NodePublic]struct{}
	wake  chan struct{}
}

// linkState is the engine's path epochs, relay-refusal marks and watchers. It
// is guarded by Engine.mu, and its zero value is ready.
//
// Neither these fields nor those of peerLink and linkWatcher carry a lock
// mark: the checker cannot name Engine.mu from these types. The mark on
// Engine.links checks only the accesses that go through that field.
type linkState struct {
	// next is the engine-wide epoch counter. Epochs are values of it, so one
	// never repeats, whichever peer holds it.
	next     uint64
	peers    map[key.NodePublic]*peerLink
	watchers map[*linkWatcher]struct{}
}

// peer returns k's link state, creating it.
func (s *linkState) peer(k key.NodePublic) *peerLink {
	if s.peers == nil {
		s.peers = map[key.NodePublic]*peerLink{}
	}
	pl := s.peers[k]
	if pl == nil {
		pl = new(peerLink)
		s.peers[k] = pl
	}
	return pl
}

// awaitStore returns a channel that receives a value at each store of a direct
// path to k that advances its epoch, until stopAwaiting or k leaves the peer
// set. It holds one value, so a store never blocks. The caller holds Engine.mu.
func (s *linkState) awaitStore(k key.NodePublic) chan struct{} {
	pl := s.peer(k)
	if pl.dials == nil {
		pl.dials = map[chan struct{}]struct{}{}
	}
	stored := make(chan struct{}, 1)
	pl.dials[stored] = struct{}{}
	return stored
}

// stopAwaiting ends the values awaitStore's channel receives. The caller holds
// Engine.mu.
func (s *linkState) stopAwaiting(k key.NodePublic, stored chan struct{}) {
	if pl := s.peers[k]; pl != nil {
		delete(pl.dials, stored)
	}
}

// advance gives k the next epoch and clears its refusal mark.
func (s *linkState) advance(k key.NodePublic) {
	s.next++
	pl := s.peer(k)
	pl.epoch, pl.epochStart, pl.refused = s.next, time.Now(), false
}

// markDirty tells every watcher that k changed. It never blocks.
func (s *linkState) markDirty(k key.NodePublic) {
	for w := range s.watchers {
		w.dirty[k] = struct{}{}
		signal(w.wake)
	}
}

// epochStart is when k's current path epoch began. It is the zero time before
// k's first direct path and after k leaves the peer set. It takes e.mu for
// reading, so no caller may hold e.mu.
func (e *Engine) epochStart(k key.NodePublic) time.Time {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if pl := e.links.peers[k]; pl != nil {
		return pl.epochStart
	}
	return time.Time{}
}

// forget drops k's link state when k leaves the peer set, and tells the
// watchers. The next peer to hold the key starts with epoch 0.
func (s *linkState) forget(k key.NodePublic) {
	delete(s.peers, k)
	s.markDirty(k)
}

// writePathLocked is the only writer of e.paths: a store, a hold or a removal.
// When the write creates, replaces, revives or removes a record it advances k's
// epoch, records the cause of a removal, wakes registration and marks k dirty
// for watchers, all under e.mu and without blocking. A store that advances the
// epoch also sends on k's awaitStore channels. It reports whether the epoch
// advanced. The caller holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) writePathLocked(k key.NodePublic, op pathOp, r directPath, cause pathCause) (advanced bool) {
	switch op {
	case pathHold:
		e.paths[k] = r
		return false
	case pathStore:
		prev, live := e.liveDirectLocked(k)
		e.paths[k] = r
		advanced = !live || prev.addr != r.addr || prev.disco != r.disco
		if advanced {
			pl := e.links.peer(k)
			pl.cause = causeNone
			for stored := range pl.dials {
				signal(stored)
			}
		}
	case pathRemove:
		if _, ok := e.paths[k]; !ok {
			return false
		}
		delete(e.paths, k)
		e.links.peer(k).cause = cause
		advanced = true
	}
	if advanced {
		e.links.advance(k)
		e.notifyRegistration()
		e.links.markDirty(k)
	}
	return advanced
}

// noteRelayRefusal records that k's data was refused a relay: magicsock asked
// RelayedDataAllowed and was told no, or the adapter dropped relayed data from k.
// Only the first refusal since k's current epoch began takes the write lock and
// marks k dirty, so a stream of refused packets costs one read lock each. It
// calls nothing outside the engine, so it is safe under magicsock's locks.
func (e *Engine) noteRelayRefusal(k key.NodePublic) {
	e.mu.RLock()
	pl := e.links.peers[k]
	skip := !e.peers[k].Valid() || (pl != nil && pl.refused)
	e.mu.RUnlock()
	if skip {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.peers[k].Valid() {
		return
	}
	if pl := e.links.peer(k); !pl.refused {
		pl.refused = true
		e.links.markDirty(k)
	}
}

// noPathLocked is the first reason that applies to k, given its path s, in the
// order the NoPathReason constants list. It is empty for a direct path. The
// caller holds e.mu.
//
// +checklocksread:e.mu
func (e *Engine) noPathLocked(k key.NodePublic, s PathStatus) NoPathReason {
	if s.Class == PathDirect {
		return ""
	}
	pl := e.links.peers[k]
	switch {
	case !e.packetPermitOpen():
		return NoPathPermitEnded
	case e.noLeaseLocked(k):
		return NoPathNoLease
	case e.discoChangedLocked(k, pl):
		return NoPathDiscoChanged
	case pl != nil && pl.refused && !e.relayedDataAllowed(nodeKey(k)):
		return NoPathRelayNotAllowed
	}
	return NoPathNoDirectPong
}

// noLeaseLocked reports that the engine is closed or k holds no unexpired lease.
//
// +checklocksread:e.mu
func (e *Engine) noLeaseLocked(k key.NodePublic) bool {
	p, ok := e.peerConfig[k]
	return e.closed || !ok || !time.Now().Before(p.Expires)
}

// discoChangedLocked reports that k's record was published under a discovery
// key k no longer has, or that the last removal was SetPeers dropping it for
// that reason and no record has been stored since.
//
// +checklocksread:e.mu
func (e *Engine) discoChangedLocked(k key.NodePublic, pl *peerLink) bool {
	if pl != nil && pl.cause == causeDiscoChanged {
		return true
	}
	if r, ok := e.paths[k]; ok {
		n := e.peers[k]
		return !n.Valid() || n.DiscoKey() != r.disco
	}
	return false
}

// linkLocked reads k's link, without connections or relayed counts, under e.mu.
// Called with a nil sb it reports needStatus when the path needs magicsock's
// status; called with the status it rechecks everything, as pathLocked does.
//
// +checklocksread:e.mu
func (e *Engine) linkLocked(k key.NodePublic, sb *ipnstate.StatusBuilder) (l Link, leased, needStatus bool) {
	s, need := e.pathLocked(k, sb)
	if need {
		return Link{}, false, true
	}
	l.Path = s
	if pl := e.links.peers[k]; pl != nil {
		l.Epoch, l.EpochStart = pl.epoch, pl.epochStart
	}
	l.NoPath = e.noPathLocked(k, s)
	return l, e.leasedLocked(k), false
}

// readLink returns k's link with no connections or counts. Like Path, it reads
// magicsock's status with e.mu released when relay is allowed and no live
// direct path exists, and calls no probe.
func (e *Engine) readLink(k key.NodePublic) (Link, bool) {
	e.mu.RLock()
	l, leased, need := e.linkLocked(k, nil)
	e.mu.RUnlock()
	if !need {
		return l, leased
	}
	// The status read calls into magicsock, which may hold its locks while it
	// calls back into the engine: e.mu is never held across it.
	sb := &ipnstate.StatusBuilder{WantPeers: true}
	e.disco.UpdateStatus(sb)
	e.mu.RLock()
	defer e.mu.RUnlock()
	l, leased, _ = e.linkLocked(k, sb)
	return l, leased
}

// Link returns peer's path, path epoch, the reason it has no direct path, its
// relayed packet counts and the statistics of each of its open connections. It
// calls no probe, so it never triggers a network-namespace change.
func (e *Engine) Link(peer protocol.NodeKey) Link {
	k := nodePublic(peer)
	l, _ := e.readLink(k)
	if p := e.packets; p != nil {
		rx, tx := p.peerRelayedCounts(k)
		l.RelayedReceived, l.RelayedSent = rx, tx
	}
	e.mu.RLock()
	cs := e.peerConnsLocked(k)
	e.mu.RUnlock()
	// A connection's statistics are read with no engine lock held.
	l.Conns = make([]ConnStats, 0, len(cs))
	for _, c := range cs {
		l.Conns = append(l.Conns, c.stats(l.EpochStart))
	}
	return l
}

// WatchLinks delivers a LinkEvent for a peer each time its link may have
// changed: its path record was created, replaced, revived or removed, it joined,
// left or changed discovery key, or its data was first refused a relay in its
// current epoch. It sends no event for the state at the call, so a reader that
// needs it starts the watch first and then reads Link. A reader that falls
// behind gets the latest state of each changed peer and never slows the engine;
// it may get a peer's latest state twice. A change racing delivery can leave one
// older event in flight. The watcher then reports the latest state if changes
// stop and the reader keeps reading. Relayed packet counts are not events; read
// Link.
//
// The channel closes when ctx ends or the engine closes. WatchLinks never
// consumes RegistrationChanged.
func (e *Engine) WatchLinks(ctx context.Context) <-chan LinkEvent {
	out := make(chan LinkEvent)
	w := &linkWatcher{dirty: map[key.NodePublic]struct{}{}, wake: make(chan struct{}, 1)}
	e.mu.Lock()
	if e.closed || e.ctx.Err() != nil {
		e.mu.Unlock()
		close(out)
		return out
	}
	if e.links.watchers == nil {
		e.links.watchers = map[*linkWatcher]struct{}{}
	}
	e.links.watchers[w] = struct{}{}
	e.mu.Unlock()
	go e.runWatcher(ctx, w, out)
	return out
}

// runWatcher sends the latest state of each peer w marked dirty. It reads no
// peer's state until it is about to send it, so a slow reader coalesces.
func (e *Engine) runWatcher(ctx context.Context, w *linkWatcher, out chan<- LinkEvent) {
	defer func() {
		e.mu.Lock()
		delete(e.links.watchers, w)
		e.mu.Unlock()
		close(out)
	}()
	for {
		e.mu.Lock()
		ks := make([]key.NodePublic, 0, len(w.dirty))
		for k := range w.dirty {
			ks = append(ks, k)
		}
		clear(w.dirty)
		e.mu.Unlock()
		if len(ks) == 0 {
			select {
			case <-ctx.Done():
				return
			case <-e.ctx.Done():
				return
			case <-w.wake:
			}
			continue
		}
		slices.SortFunc(ks, func(a, b key.NodePublic) int {
			switch {
			case a.Less(b):
				return -1
			case b.Less(a):
				return 1
			}
			return 0
		})
		for _, k := range ks {
			if !e.sendLink(ctx, w, out, k) {
				return
			}
		}
	}
}

// sendLink sends k's state to out, waiting for the reader. A mark that arrives
// while it waits wakes it: if the mark is k's, the state it holds is
// superseded, so it drops that state and leaves k in w.dirty for the next
// batch to read again. Any other peer's mark stays in w.dirty for the next
// batch too. It reports false when ctx or the engine ended.
func (e *Engine) sendLink(ctx context.Context, w *linkWatcher, out chan<- LinkEvent, k key.NodePublic) bool {
	l, leased := e.readLink(k)
	ev := LinkEvent{Peer: nodeKey(k), Epoch: l.Epoch, Path: l.Path, NoPath: l.NoPath, Leased: leased}
	for {
		select {
		case out <- ev:
			return true
		case <-ctx.Done():
			return false
		case <-e.ctx.Done():
			return false
		case <-w.wake:
			e.mu.RLock()
			_, marked := w.dirty[k]
			e.mu.RUnlock()
			if marked {
				return true
			}
		}
	}
}
