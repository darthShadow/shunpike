package host

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

const (
	// retryMin and retryMax bound the backoff of Start's store writes and of a
	// publication loop after a failed write.
	retryMin = 100 * time.Millisecond
	retryMax = 5 * time.Second
)

// errPermitEnded is the refusal of a store write after the packet permit ended.
var errPermitEnded = errors.New("packet permit ended")

// errClaimRetry sends retry round again after a step of Start found that the
// store had changed under it.
var errClaimRetry = errors.New("the store's record of the label changed")

// permitGate is the one latching view of Config.Engine.PacketPermitDeadline that
// the engine and the Host share. The first read that finds the permit ended is
// final: every later read, by the engine or by a Host write, sees it ended, even
// if the wrapped function later returns a later instant.
type permitGate struct {
	// inner is the integrator's function, or nil for a permit that never ends.
	inner func() time.Time
	ended atomic.Bool
}

func newPermitGate(inner func() time.Time) *permitGate { return &permitGate{inner: inner} }

// deadline is the engine's PacketPermitDeadline. It returns the integrator's
// instant while it is in the future, and the zero time, which means ended, from
// the first read that finds it past.
func (g *permitGate) deadline() time.Time {
	if g.ended.Load() {
		return time.Time{}
	}
	until := g.inner()
	if time.Now().Before(until) {
		return until
	}
	g.ended.Store(true)
	return time.Time{}
}

// engineDeadline returns what the engine gets as PacketPermitDeadline: nil for a
// permit that never ends, so the engine adds no per-datagram work.
func (g *permitGate) engineDeadline() func() time.Time {
	if g.inner == nil {
		return nil
	}
	return g.deadline
}

// open reports whether the permit is still open. A write to the store calls it
// first.
func (g *permitGate) open() bool {
	if g.inner == nil {
		return true
	}
	return !g.deadline().IsZero()
}

// refreshEvery is how often a Host rewrites its host entry and confirmations: a
// third of the presence TTL, so one lost write still leaves the entry live.
func (h *Host) refreshEvery() time.Duration {
	return max(h.coord.presenceTTL/3, time.Millisecond)
}

// failedEvery is how soon a publication loop retries after a failed write.
func (h *Host) failedEvery() time.Duration {
	return min(retryMax, h.refreshEvery())
}

// permanent reports an error no retry can fix. A refusal for another owner is
// one: only a claim can take a label, and Start decides when to make one.
func permanent(err error) bool {
	return errors.Is(err, protocol.ErrInvalid) || errors.Is(err, errPermitEnded) || errors.Is(err, net.ErrClosed) || errors.Is(err, server.ErrStaleHost)
}

// retry runs op until it succeeds, fails permanently or ctx ends, with a backoff
// between attempts. It returns ctx's error joined with the last failure when ctx
// ended first.
func retry(ctx context.Context, op func(context.Context) error) error {
	delay := retryMin
	for {
		err := op(ctx)
		if err == nil || permanent(err) {
			return err
		}
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), err)
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return errors.Join(ctx.Err(), err)
		case <-t.C:
		}
		delay = min(delay*2, retryMax)
	}
}

// claimLabel publishes the first host entry: it claims the label from the owner
// the store records and returns once that entry stands. It returns the entry that
// was live under the label before, or nil.
//
// The entry counts as published from before the first claim, because an accepted
// repeat of a claim may only confirm an earlier attempt. When the claim is
// accepted a refresh period or more later, one normal write follows.
func (h *Host) claimLabel(ctx context.Context) (*server.HostEntry, error) {
	var prev server.HostOwner
	var old *server.HostEntry
	if err := retry(ctx, func(ctx context.Context) (err error) {
		prev, old, err = h.readLabel(ctx)
		return err
	}); err != nil {
		return nil, fmt.Errorf("read the previous host entry: %w", err)
	}
	first := h.coord.now().Round(0) // wall-clock time, as liveUntil
	if err := retry(ctx, func(ctx context.Context) error {
		reg, err := h.engine().Registration()
		if err != nil {
			return fmt.Errorf("read registration: %w", err)
		}
		err = h.claim(ctx, h.entry(reg), prev)
		h.recordPublish(first, err)
		if errors.Is(err, server.ErrStaleHost) {
			err = h.claimRefused(ctx, &prev)
		}
		return err
	}); err != nil {
		return nil, fmt.Errorf("claim the host entry: %w", err)
	}
	if !h.coord.now().Before(first.Add(h.refreshEvery())) {
		if err := retry(ctx, h.writeClaimed); err != nil {
			return nil, fmt.Errorf("first host entry: %w", err)
		}
	}
	return old, nil
}

// readLabel returns the owner the store records for the label, and then the live
// host entry under the label, or nil. The owner is read first: a host that claims
// between the two reads then differs from the owner returned, so a claim over
// that owner is refused.
func (h *Host) readLabel(ctx context.Context) (server.HostOwner, *server.HostEntry, error) {
	if !h.gate.open() {
		return "", nil, errPermitEnded
	}
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	owner, err := h.coord.srv.HostOwner(sctx, h.label)
	if err != nil {
		return "", nil, err
	}
	hosts, err := h.coord.store.Hosts(sctx, h.coord.now())
	if err != nil {
		return "", nil, fmt.Errorf("read host entries: %w", err)
	}
	if i := slices.IndexFunc(hosts, func(e server.HostEntry) bool { return e.Label == h.label }); i >= 0 {
		return owner, &hosts[i], nil
	}
	return owner, nil, nil
}

// claimRefused decides what a refused claim of Start means. A live entry under the
// label ends Start when the store records another owner for the label after it.
// An entry names no owner and two hosts may share a node key, so the owner is
// read once more: this Start's own means that an earlier claim of it arrived
// late, and none means that the store lost its records. Otherwise claimRefused
// sets prev to the owner read last, for the next attempt to claim over, and
// returns errClaimRetry. A failed read leaves prev as it was, so the next attempt
// is refused and reads again.
func (h *Host) claimRefused(ctx context.Context, prev *server.HostOwner) error {
	owner, live, err := h.readLabel(ctx)
	if err == nil && live != nil {
		owner, err = h.readOwner(ctx)
		if err == nil && owner != "" && owner != h.owner {
			return fmt.Errorf("another host holds label %q: %w", h.label, server.ErrStaleHost)
		}
	}
	if err != nil {
		return err
	}
	*prev = owner
	return errClaimRetry
}

// readOwner returns the owner the store records for the label.
func (h *Host) readOwner(ctx context.Context) (server.HostOwner, error) {
	if !h.gate.open() {
		return "", errPermitEnded
	}
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	return h.coord.srv.HostOwner(sctx, h.label)
}

// writeClaimed writes the entry after a claim the store accepted late. A store
// that lost its records since the claim is claimed once more, from no owner, and
// written again.
func (h *Host) writeClaimed(ctx context.Context) error {
	err := h.putHost(ctx)
	if !errors.Is(err, server.ErrHostUnclaimed) {
		return err
	}
	reg, err := h.engine().Registration()
	if err != nil {
		return fmt.Errorf("read registration: %w", err)
	}
	if err := h.claim(ctx, h.entry(reg), ""); err != nil {
		return err
	}
	return errClaimRetry
}

// mayWrite returns why the Host may start no store write, or nil.
func (h *Host) mayWrite() error {
	if !h.gate.open() {
		return errPermitEnded
	}
	if h.isStale() {
		return server.ErrStaleHost
	}
	return nil
}

func (h *Host) isStale() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stale
}

// markStale records for good that another host owns the label: the Host is not
// ready, both publication loops end and it starts no further store write. Its
// connections stay. Only the loops call it, with the store's refusal err and the
// claim count from before the refused write. A claim of this Host that was under
// way at any time since may have recorded it again after the store answered, as
// when the store lost its records meanwhile, so such a refusal changes nothing.
func (h *Host) markStale(err error, claims uint64) {
	h.mu.Lock()
	if h.stale || claims%2 != 0 || claims != h.claims {
		h.mu.Unlock()
		return
	}
	h.stale, h.ready, h.liveUntil, h.publishErr = true, false, time.Time{}, err
	h.mu.Unlock()
	h.loopCancel()
	h.log.Warn("host: another host owns the label, publication ends", slog.String("label", h.label), slog.Any("error", err))
}

// claimCount returns how many starts and ends of claims the Host has counted.
func (h *Host) claimCount() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.claims
}

// countClaim counts one start or one end of a claim.
func (h *Host) countClaim() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.claims++
}

// claim claims the label over prev with e as its first entry.
func (h *Host) claim(ctx context.Context, e server.HostEntry, prev server.HostOwner) error {
	// Counted before mayWrite reads the replaced mark: a claim that passes it keeps
	// markStale from setting the mark.
	h.countClaim()
	defer h.countClaim()
	if err := h.mayWrite(); err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	h.claimSent = true
	if err := h.coord.srv.ClaimHost(sctx, e, prev, h.owner); err != nil {
		return err
	}
	h.coord.evictDisplaced(e.NodeKey)
	return nil
}

// putHost writes the host entry from the engine's current registration and
// records the outcome. It writes nothing once the permit ended.
func (h *Host) putHost(ctx context.Context) error {
	reg, err := h.engine().Registration()
	if err != nil {
		return fmt.Errorf("read registration: %w", err)
	}
	return h.publish(ctx, h.entry(reg))
}

// publish writes e and records the outcome.
func (h *Host) publish(ctx context.Context, e server.HostEntry) error {
	// Read before the write: the server dates the entry's expiry from a later
	// reading, so the Host never counts the entry live longer than the store does.
	began := h.coord.now()
	err := h.writeHost(ctx, e)
	h.recordPublish(began, err)
	return err
}

// republish is the publication loop's write of e. A store that lost its record of
// the label is claimed again, and a refusal for another owner marks the Host
// replaced.
func (h *Host) republish(ctx context.Context, e server.HostEntry) error {
	began := h.coord.now()
	err := h.writeHost(ctx, e)
	if errors.Is(err, server.ErrHostUnclaimed) {
		err = h.claim(ctx, e, "")
	}
	if errors.Is(err, server.ErrStaleHost) {
		// Only this loop claims, so no claim has overtaken this refusal.
		h.markStale(err, h.claimCount())
	}
	h.recordPublish(began, err)
	return err
}

func (h *Host) writeHost(ctx context.Context, e server.HostEntry) error {
	if err := h.mayWrite(); err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	if err := h.coord.srv.PutHost(sctx, e, h.owner); err != nil {
		return err
	}
	h.coord.evictDisplaced(e.NodeKey)
	return nil
}

func (h *Host) entry(reg protocol.Registration) server.HostEntry {
	return server.HostEntry{Label: h.label, NodeKey: reg.NodeKey, DiscoKey: reg.DiscoKey, Endpoints: reg.Endpoints, Origin: h.origin}
}

// recordPublish stores the outcome of a host entry write that started at began,
// and logs only when the outcome changes between success and failure. It records
// nothing for a replaced Host, so a write that succeeds late changes nothing.
func (h *Host) recordPublish(began time.Time, err error) {
	h.mu.Lock()
	if h.stale {
		h.mu.Unlock()
		return
	}
	failedBefore := h.publishErr != nil
	h.publishErr = err
	if err == nil {
		h.lastPublish = h.coord.now()
		// Wall-clock time: a store on another machine keeps counting while this one sleeps.
		h.liveUntil = began.Round(0).Add(h.coord.presenceTTL)
	}
	h.mu.Unlock()
	switch {
	case err != nil && !failedBefore:
		h.log.Warn("host: publish failed", slog.String("label", h.label), slog.Any("error", err))
	case err == nil && failedBefore:
		h.log.Info("host: publish recovered", slog.String("label", h.label))
	}
}

// publishLoop keeps the host entry live. It writes when the engine's registered
// endpoints change and every third of the presence TTL, and again sooner after a
// failure. It writes at once when confirmLoop finds that the store has no record
// of the label. A change signal that leaves the entry as it was writes nothing and does
// not move the next scheduled write, so signals arriving faster than the refresh
// period cannot starve it. It returns when ctx ends, as it does for a replaced
// Host, or the permit ends.
func (h *Host) publishLoop(ctx context.Context) {
	changed := h.engine().RegistrationChanged()
	timer := time.NewTimer(h.refreshEvery())
	defer timer.Stop()
	// last is what the loop wrote. It starts empty, so a registration change that
	// came after Start's first write is published.
	var last server.HostEntry
	for {
		refresh := false
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-h.wake:
			refresh = true
		case <-timer.C:
			refresh = true
		}
		if !h.gate.open() {
			return
		}
		reg, err := h.engine().Registration()
		if err != nil {
			return // the engine closed
		}
		// A change signal also fires for a confirmation, which the host entry does
		// not carry; skip the write when the entry would equal the last one.
		wrote := false
		if cur := h.entry(reg); refresh || !sameHost(cur, last) {
			wrote = true
			if err := h.republish(ctx, cur); err == nil {
				last = cur
			}
		}
		// Only a write schedules the next one. A skipped pass leaves the timer, which
		// the last write set, running.
		if wrote {
			timer.Reset(h.nextWake())
		}
	}
}

// nextWake is the delay to the next scheduled write: a full refresh period after
// a success and a short one after a failure.
func (h *Host) nextWake() time.Duration {
	h.mu.Lock()
	failed := h.publishErr != nil
	h.mu.Unlock()
	if failed {
		return h.failedEvery()
	}
	return h.refreshEvery()
}

// sameHost reports whether a and b carry the same published fields.
func sameHost(a, b server.HostEntry) bool {
	return a.Label == b.Label && a.NodeKey == b.NodeKey && a.DiscoKey == b.DiscoKey && a.Origin == b.Origin && slices.Equal(a.Endpoints, b.Endpoints)
}

// confirmLoop publishes the host's confirmations of direct paths: a confirmation
// when the engine's link to a device changes, and every confirmation again every
// third of the presence TTL, so a link that never changes stays confirmed. A link
// event writes only what changed and does not move the next full rewrite, so
// events arriving faster than the refresh period cannot starve it. It returns
// when ctx ends, as it does for a replaced Host, or the permit ends.
func (h *Host) confirmLoop(ctx context.Context) {
	// Watch first, then read: WatchLinks reports no state at the call.
	events := h.engine().WatchLinks(ctx)
	published := make(map[protocol.NodeKey]protocol.Confirmation)
	ok := h.syncConfirmations(ctx, published, false)
	// renewAt is when the next full rewrite is due, and the timer fires then.
	renewAt := time.Now().Add(h.confirmWake(ok))
	timer := time.NewTimer(time.Until(renewAt))
	defer timer.Stop()
	for {
		renew := false
		select {
		case <-ctx.Done():
			return
		case _, open := <-events:
			if !open {
				return
			}
		case <-timer.C:
			renew = true
		}
		if !h.gate.open() {
			return
		}
		renew = renew || !time.Now().Before(renewAt)
		ok = h.syncConfirmations(ctx, published, renew)
		// A full rewrite sets the next one. A pass that wrote only changes moves it
		// only earlier, to retry after a failed write.
		if next := time.Now().Add(h.confirmWake(ok)); renew || next.Before(renewAt) {
			renewAt = next
		}
		timer.Reset(time.Until(renewAt))
	}
}

func (h *Host) confirmWake(ok bool) time.Duration {
	if ok {
		return h.refreshEvery()
	}
	return h.failedEvery()
}

// directConfirmations returns this host's confirmation of every installed peer
// whose direct path is live. The engine's Registration carries at most
// protocol.MaxConfirmations of them, the first by peer key, because that is the
// wire limit of a device's own registration, and the host publishes straight to the
// store. A Registration below the limit is complete and is used as it is. At the
// limit it may have dropped some, so the Host reads each installed peer's path
// instead, which costs one engine read per installed peer.
func (h *Host) directConfirmations() ([]protocol.Confirmation, error) {
	eng := h.engine()
	reg, err := eng.Registration()
	if err != nil {
		return nil, err
	}
	if len(reg.Confirmations) < protocol.MaxConfirmations {
		return reg.Confirmations, nil
	}
	h.mu.Lock()
	peers := h.installed
	h.mu.Unlock()
	all := make([]protocol.Confirmation, 0, len(reg.Confirmations))
	for _, p := range peers {
		if st := eng.Path(p.NodeKey); st.Class == engine.PathDirect {
			all = append(all, protocol.Confirmation{Peer: p.NodeKey, DiscoKey: p.DiscoKey, Endpoint: st.Endpoint})
		}
	}
	return all, nil
}

// syncConfirmations makes the store's confirmations of this host equal the
// engine's live direct paths. It writes each confirmation that changed, or every
// one when renew is set, and clears each one the engine no longer holds. published
// is the loop's record of what the store holds. The pass shares one store
// deadline and stops at the first write that the permit, the Host's replacement or
// the store's record of the label refuses. It reports whether every write
// succeeded.
func (h *Host) syncConfirmations(ctx context.Context, published map[protocol.NodeKey]protocol.Confirmation, renew bool) bool {
	confirmations, err := h.directConfirmations()
	if err != nil {
		return true // the engine closed; the loop ends with ctx
	}
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	live := make(map[protocol.NodeKey]protocol.Confirmation, len(confirmations))
	// Read before the writes: publishLoop may claim while they are under way.
	claims := h.claimCount()
	allOK := true
	for _, c := range confirmations {
		live[c.Peer] = c
		if old, held := published[c.Peer]; held && old == c && !renew {
			continue
		}
		if h.mayWrite() != nil {
			return false
		}
		switch err := h.coord.srv.SetConfirmation(sctx, h.label, h.owner, c); {
		case err == nil:
			published[c.Peer] = c
		case errors.Is(err, server.ErrNotFound):
			// The device holds no enrollment, so there is nothing to confirm.
			delete(published, c.Peer)
		case h.ownerRefused(err, claims):
			return false
		default:
			allOK = false
			h.log.Debug("host: write confirmation", slog.String("label", h.label), slog.Any("error", err))
		}
	}
	for peer := range published {
		if _, still := live[peer]; still {
			continue
		}
		if h.mayWrite() != nil {
			return false
		}
		switch err := h.coord.srv.ClearConfirmation(sctx, h.label, h.owner, peer); {
		case err == nil, errors.Is(err, server.ErrNotFound):
			delete(published, peer)
		case h.ownerRefused(err, claims):
			return false
		default:
			allOK = false
			h.log.Debug("host: clear confirmation", slog.String("label", h.label), slog.Any("error", err))
		}
	}
	return allOK
}

// ownerRefused handles a confirmation write that the store refused over the
// label's owner, and reports whether err is such a refusal. claims is the claim
// count from before the write. A refusal for another owner marks the Host
// replaced unless a claim was under way since then ([Host.markStale]); the next
// pass then asks the store again. A store with no record of the label is claimed
// again by publishLoop, which this wakes.
func (h *Host) ownerRefused(err error, claims uint64) bool {
	switch {
	case errors.Is(err, server.ErrStaleHost):
		h.markStale(err, claims)
	case errors.Is(err, server.ErrHostUnclaimed):
		select {
		case h.wake <- struct{}{}:
		default:
		}
	default:
		return false
	}
	return true
}
