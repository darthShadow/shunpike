// Package warm decides when the engine runs. It is the only caller of the
// engine's start and close: every other part of the core registers demand here
// and the controller starts the engine when demand begins and releases it
// when the last demand ends.
//
// Demand comes from a committed intent (until a route opens or its time
// limit), a route (from before its readiness wait until it closes), a hold on a
// running engine (which counts as a route), a likely intent (one capped warm)
// and a grace period after the last route closes. A regular route ends a
// committed intent's demand. A client that is neither in
// the foreground nor active in the background has no engine. A committed intent
// counts only while the client is eligible, and a likely intent only while it is
// passive: the caller marks both with MarkEligible and MarkPassive. A committed
// intent that arrived while its gate was false starts the engine when the gate
// turns true, within its time limit; a likely intent made under a false gate is
// dropped.
//
// Each Mark method records one fact and starts or stops nothing. A caller that
// changes a fact while it holds its own lock marks it there, so two changes land
// in the order the caller made them, and calls Reconcile after it unlocks.
package warm

import (
	"context"
	"sync"
	"time"
)

// Session is one running engine generation.
type Session interface {
	// CloseIdle closes idle HTTP/3 connections, so the peer does not stay alive
	// on the keepalive.
	CloseIdle()
	// Rebind makes the engine bind its sockets again.
	Rebind()
	// Confirmed reports whether the host's path is confirmed.
	Confirmed() bool
	// Close releases the engine.
	Close() error
}

// Column is the warm table's column.
type Column int

// The columns of the warm table that exist today.
const (
	// ColdFits means a cold engine reaches readiness inside the apps' tap-to-start
	// window: a likely intent does nothing and the engine closes between plays.
	ColdFits Column = iota + 1
	// ColdMisses means it does not: a likely intent runs one capped warm.
	ColdMisses
)

// Config creates a Controller.
type Config[S Session] struct {
	// Start starts one engine generation. It runs outside the controller's lock.
	// The controller's Close cancels ctx while the start runs; ctx stays live
	// after a start returns, so an engine may bind its lifetime to it.
	Start func(ctx context.Context) (S, error)
	// Changed is called after the engine starts or stops, after a start that
	// fails or is discarded, and when a reconcile forgets a failed start. It runs
	// outside the lock, and never after Close has returned.
	Changed func()
	// OnError receives a failed start.
	OnError func(error)
	Now     func() time.Time // nil: time.Now
	Column  Column           // zero: the lab constant
	// Inline starts and releases the engine on the caller's goroutine, so a test
	// sees the start or the release finish before the call that caused it returns.
	// Without it, a release that demand's end causes runs on its own goroutine.
	Inline bool
}

// Controller owns the engine's lifetime.
type Controller[S Session] struct {
	cfg Config[S]
	now func() time.Time

	mu sync.Mutex
	// +checklocks:mu
	sess S
	// +checklocks:mu
	has bool
	// stale marks a running engine that belongs to a host or a key the client no
	// longer has. No caller gets it, and the next reconcile releases it whether or
	// not demand remains.
	// +checklocks:mu
	stale bool
	// +checklocks:mu
	starting bool
	// startFailed records a failed start; see StartFailed.
	// +checklocks:mu
	startFailed bool
	// cancelStart cancels the start under way; nil when none runs.
	// +checklocks:mu
	cancelStart context.CancelFunc
	// +checklocks:mu
	gen int64
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	hidden bool
	// +checklocks:mu
	disabled bool
	// +checklocks:mu
	eligible bool
	// +checklocks:mu
	passive bool
	// +checklocks:mu
	held bool
	// +checklocks:mu
	blockedUntil time.Time
	// +checklocks:mu
	retryAt time.Time
	// +checklocks:mu
	committedUntil time.Time
	// +checklocks:mu
	likelyUntil time.Time
	// +checklocks:mu
	graceUntil time.Time
	// +checklocks:mu
	routes map[string]struct{}
	// +checklocks:mu
	lastTick time.Time
	// +checklocks:mu
	rebindBy time.Time
	// busy counts the starts, releases and reports of a forgotten failure that
	// have not finished; idle wakes Close when it falls to zero.
	// +checklocks:mu
	busy int
	idle *sync.Cond
	// syncReleasing counts the closes that a caller waits for and that have not
	// finished: Restart's, a discarded start's and reconcile's own, but not a
	// release that demand's end puts on its own goroutine. No engine starts while
	// it is above zero, and whoever lowers it reconciles afterwards.
	// +checklocks:mu
	syncReleasing int
}

// New returns a Controller with no demand.
func New[S Session](c Config[S]) *Controller[S] {
	if c.Column == 0 {
		c.Column = Cold
	}
	k := &Controller[S]{cfg: c, now: c.Now, routes: map[string]struct{}{}, eligible: true, passive: true}
	k.idle = sync.NewCond(&k.mu)
	if k.now == nil {
		k.now = time.Now
	}
	return k
}

// Committed registers a committed intent: use starts now.
func (c *Controller[S]) Committed() {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.committedUntil = c.now().Add(CommittedTTL)
	c.mu.Unlock()
	c.reconcile()
}

// Likely registers a likely intent. allow is false when the client is in low
// power, on a Local route or on a network known to block UDP. A likely intent
// warms the engine for one fixed time only when the column is ColdMisses, and
// repeats inside that time do not extend it.
func (c *Controller[S]) Likely(allow bool) {
	c.mu.Lock()
	c.forgetEndedLocked()
	now := c.now()
	if allow && c.cfg.Column == ColdMisses && !now.Before(c.likelyUntil) {
		c.likelyUntil = now.Add(LikelyTTL)
	}
	c.mu.Unlock()
	c.reconcile()
}

// CancelLikely ends a likely warm, as low power does.
func (c *Controller[S]) CancelLikely() {
	c.mu.Lock()
	c.likelyUntil = time.Time{}
	c.mu.Unlock()
	c.reconcile()
}

// Open registers a route's demand and ends the committed intent that led to it.
func (c *Controller[S]) Open(id string) {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.routes[id] = struct{}{}
	c.committedUntil = time.Time{}
	c.mu.Unlock()
	c.reconcile()
}

// HoldRunning registers id's demand only while an engine runs, and returns that
// engine's session. It starts no engine and, unlike Open, leaves a committed
// intent alone. Closed ends the demand.
func (c *Controller[S]) HoldRunning(id string) (S, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.currentLocked()
	if ok {
		c.routes[id] = struct{}{}
	}
	return s, ok
}

// Closed ends a route's demand. The last one starts the grace period.
func (c *Controller[S]) Closed(id string) {
	c.mu.Lock()
	if _, ok := c.routes[id]; ok {
		delete(c.routes, id)
		if len(c.routes) == 0 {
			c.graceUntil = c.now().Add(Grace)
		}
	}
	c.mu.Unlock()
	c.reconcile()
}

// Regular ends a committed intent's demand: the app plays on its own stack.
func (c *Controller[S]) Regular() {
	c.mu.Lock()
	c.committedUntil = time.Time{}
	c.mu.Unlock()
	c.reconcile()
}

// SetVisible says whether the client is in the foreground or active in the
// background. Without either, the engine is released.
func (c *Controller[S]) SetVisible(visible bool) {
	c.MarkVisible(visible)
	c.reconcile()
}

// MarkVisible records visibility, as SetVisible does.
func (c *Controller[S]) MarkVisible(visible bool) {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.hidden = !visible
	c.mu.Unlock()
}

// MarkEligible records whether the client can use a direct path now; the next
// Tick or Reconcile acts on it. A controller starts eligible.
func (c *Controller[S]) MarkEligible(eligible bool) {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.eligible = eligible
	c.mu.Unlock()
}

// MarkPassive records whether demand that is only likely may run the engine: the
// client is eligible, low power is off and no network that blocks UDP is known.
// A controller starts passive.
func (c *Controller[S]) MarkPassive(passive bool) {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.passive = passive
	c.mu.Unlock()
}

// MarkHeld records whether the app wants the engine kept running while the
// client is passive. Regular and Open leave it alone. A controller starts with
// no hold.
func (c *Controller[S]) MarkHeld(held bool) {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.held = held
	c.mu.Unlock()
}

// Reconcile starts or stops the engine to match the demand and flags now.
func (c *Controller[S]) Reconcile() { c.reconcile() }

// MarkEnabled records whether the host can be reached at all. A client with no
// available host has no engine. An engine that runs or starts when the host goes
// away is for the old host: it is released, even if a host is back before the
// next Reconcile.
func (c *Controller[S]) MarkEnabled(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.disabled = !on
	if !on {
		c.staleLocked()
	}
}

// MarkStale records that an engine that runs or starts now is for a host or a
// key the client no longer has: the next Reconcile releases it and, while demand
// remains, starts its successor. It does not wait out an earlier failed start.
func (c *Controller[S]) MarkStale() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.staleLocked()
	c.retryAt = time.Time{}
}

// staleLocked marks the running engine stale and ends the generation, so a start
// under way is discarded when it returns, and forgets a failed start.
//
// +checklocks:c.mu
func (c *Controller[S]) staleLocked() {
	c.gen++
	c.stale = c.has
	c.startFailed = false
}

// MarkBlocked keeps the engine off until t, as a udp_blocked fact does. The zero
// time lifts the block, as a new route epoch does.
func (c *Controller[S]) MarkBlocked(until time.Time) {
	c.mu.Lock()
	c.forgetEndedLocked()
	c.blockedUntil = until
	c.mu.Unlock()
}

// Wants reports whether demand now asks for the engine to run: an intent, the
// hold, a route or the grace period, on a client that is visible, enabled and
// not blocked.
func (c *Controller[S]) Wants() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wantLocked(c.now())
}

// StartFailed reports that a start failed and no engine has been kept since,
// while demand still asks for one. A start that Close cancelled, or that
// MarkStale or MarkEnabled(false) replaced, does not count. It stays true through
// the retries, and ends when an engine is kept, when demand ends, on MarkStale,
// on MarkEnabled(false) and on Close.
func (c *Controller[S]) StartFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startFailed && c.wantLocked(c.now())
}

// forgetEndedLocked forgets a failed start whose demand has ended, so that
// demand which comes later does not inherit it. Demand can end unseen: a time
// limit lapses with no call, and a Mark call does not look after its change. So
// every call that can bring demand back while a failure is recorded runs it
// before that change. MarkEnabled needs none: disabling forgets the failure, and
// none is recorded while disabled. It reports whether it forgot one.
//
// +checklocks:c.mu
func (c *Controller[S]) forgetEndedLocked() bool {
	if !c.startFailed || c.wantLocked(c.now()) {
		return false
	}
	c.startFailed = false
	return true
}

// Column returns the column the controller follows.
func (c *Controller[S]) Column() Column { return c.cfg.Column }

// State returns "off", "starting" or "active".
func (c *Controller[S]) State() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.has:
		return "active"
	case c.starting:
		return "starting"
	}
	return "off"
}

// Session returns the running generation. It returns none while that one is
// stale.
func (c *Controller[S]) Session() (S, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.currentLocked()
}

// currentLocked returns the running session that is not stale.
//
// +checklocks:c.mu
func (c *Controller[S]) currentLocked() (S, bool) {
	if !c.has || c.stale {
		var zero S
		return zero, false
	}
	return c.sess, true
}

// Restart releases the running engine and, while demand remains, starts a new
// generation once the old one has closed.
func (c *Controller[S]) Restart() {
	c.mu.Lock()
	old, had := c.detachLocked()
	c.retryAt = time.Time{}
	if had {
		c.syncReleasing++
	}
	c.mu.Unlock()
	c.releaseThenReconcile(old, had)
}

// Close releases the engine for good. It cancels a start under way and returns
// once every start, release and Changed call has finished.
func (c *Controller[S]) Close() {
	c.mu.Lock()
	c.closed = true
	if c.cancelStart != nil {
		c.cancelStart()
	}
	old, had := c.detachLocked()
	c.mu.Unlock()
	c.release(old, had)
	c.mu.Lock()
	for c.busy > 0 {
		c.idle.Wait()
	}
	c.mu.Unlock()
}

// Generation returns the engine generation. It changes whenever an engine
// starts, is released or is discarded, and stays while one engine runs.
func (c *Controller[S]) Generation() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// Tick ends expired demand and detects a suspend: a wall-clock gap longer than
// SuspendGap since the last tick makes the engine rebind its sockets, and if
// the path is not confirmed again within RebindBound the engine restarts in a
// new generation. It reports whether this tick found such a gap, engine or not.
func (c *Controller[S]) Tick(now time.Time) (gap bool) {
	c.mu.Lock()
	wall := now.Round(0)
	gap = !c.lastTick.IsZero() && wall.Sub(c.lastTick) > SuspendGap
	c.lastTick = wall
	var rebind S
	doRebind := false
	if gap && c.has {
		rebind, doRebind = c.sess, true
		c.rebindBy = wall.Add(RebindBound)
	}
	restart := false
	if !doRebind && c.has && !c.rebindBy.IsZero() {
		switch {
		case c.sess.Confirmed():
			c.rebindBy = time.Time{}
		case !wall.Before(c.rebindBy):
			c.rebindBy = time.Time{}
			restart = true
		}
	}
	c.mu.Unlock()
	if doRebind {
		rebind.Rebind()
	}
	if restart {
		c.Restart()
		return gap
	}
	c.reconcile()
	return gap
}

// +checklocks:c.mu
func (c *Controller[S]) wantLocked(now time.Time) bool {
	if c.closed || c.hidden || c.disabled || now.Before(c.blockedUntil) {
		return false
	}
	return (c.eligible && now.Before(c.committedUntil)) || len(c.routes) > 0 || (c.passive && (c.held || now.Before(c.likelyUntil))) || now.Before(c.graceUntil)
}

// detachLocked takes the running session out of the controller. The caller
// passes a session it got here to release. The release is counted under the same
// hold of c.mu that detaches it, so Close never misses one.
//
// +checklocks:c.mu
func (c *Controller[S]) detachLocked() (old S, had bool) {
	var zero S
	old, had = c.sess, c.has
	c.sess, c.has, c.stale = zero, false, false
	c.gen++
	c.rebindBy = time.Time{}
	if had {
		c.busy++
	}
	return old, had
}

// release closes idle connections, then the engine.
func (c *Controller[S]) release(s S, had bool) {
	if !had {
		return
	}
	defer c.done()
	s.CloseIdle()
	_ = s.Close()
	c.changed()
}

// releaseThenReconcile releases a session that the caller counted in
// syncReleasing while detaching it, and only then lets a successor start.
func (c *Controller[S]) releaseThenReconcile(s S, had bool) {
	if had {
		c.release(s, had)
		c.mu.Lock()
		c.syncReleasing--
		c.mu.Unlock()
	}
	c.reconcile()
}

// done ends one counted start or release.
func (c *Controller[S]) done() {
	c.mu.Lock()
	c.busy--
	c.idle.Broadcast()
	c.mu.Unlock()
}

func (c *Controller[S]) changed() {
	if c.cfg.Changed != nil {
		c.cfg.Changed()
	}
}

// reconcile starts or releases the engine to match demand.
func (c *Controller[S]) reconcile() {
	c.mu.Lock()
	// A forgotten failure is a change to report. Close waits for the call, and a
	// closed controller makes none.
	forgot := c.forgetEndedLocked() && !c.closed
	if forgot {
		c.busy++
	}
	now := c.now()
	want := c.wantLocked(now)
	var old S
	var had, async bool
	var ctx context.Context
	var gen int64
	switch {
	case c.has && (!want || c.stale):
		// This pass only releases. A release that demand's end causes runs on its
		// own goroutine, so the engine's Close does not hold the call that retired
		// the last demand. Any other is counted and waited for here, and a
		// successor is left to the pass that follows it.
		old, had = c.detachLocked()
		if async = !want && !c.cfg.Inline; !async {
			c.syncReleasing++
		}
	case want && !c.has && !c.starting && c.syncReleasing == 0 && !now.Before(c.retryAt):
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(context.Background())
		c.starting, c.cancelStart = true, cancel
		c.gen++
		gen = c.gen
		c.busy++
	}
	c.mu.Unlock()
	if forgot {
		c.changed()
		c.done()
	}
	switch {
	case async:
		go c.release(old, had)
	case had:
		c.releaseThenReconcile(old, had)
	case ctx != nil && c.cfg.Inline:
		c.start(ctx, gen)
	case ctx != nil:
		go c.start(ctx, gen)
	}
}

func (c *Controller[S]) start(ctx context.Context, gen int64) {
	defer c.done()
	s, err := c.cfg.Start(ctx)
	c.mu.Lock()
	c.starting, c.cancelStart = false, nil
	if err != nil {
		replaced := gen != c.gen
		if ctx.Err() == nil && !replaced {
			c.retryAt = c.now().Add(StartRetry)
			c.startFailed = true
		}
		closed := c.closed
		c.mu.Unlock()
		if !closed && c.cfg.OnError != nil {
			c.cfg.OnError(err)
		}
		c.changed()
		if replaced {
			c.reconcile() // the successor starts without waiting for a tick
		}
		return
	}
	keep := gen == c.gen && c.wantLocked(c.now())
	if keep {
		c.sess, c.has, c.startFailed = s, true, false
	} else {
		c.syncReleasing++
	}
	c.mu.Unlock()
	if !keep {
		s.CloseIdle()
		_ = s.Close()
		c.mu.Lock()
		c.syncReleasing--
		c.mu.Unlock()
	}
	c.changed()
	if !keep {
		c.reconcile()
	}
}
