// Package warm decides when the engine runs. It is the only caller of the
// engine's start and close: every other part of the core registers demand here
// and the controller starts the engine when demand begins and releases it
// when the last demand ends.
//
// Demand comes from a committed intent (until a route opens or its time
// limit), a route (from before its readiness wait until it closes), a likely
// intent (one capped warm) and a grace period after the last route closes. A
// regular route ends a committed intent's demand. A client that is not in the
// foreground and plays no background media has no engine. A committed intent
// counts only while the client is eligible, and a likely intent only while it is
// passive: the caller marks both with MarkEligible and MarkPassive. A committed
// intent that arrived while its gate was false starts the engine when the gate
// turns true, within its time limit; a likely intent made under a false gate is
// dropped.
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
	Start func(ctx context.Context) (S, error)
	// Changed is called after the engine starts or stops, outside the lock.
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

	mu             sync.Mutex
	sess           S
	has            bool
	starting       bool
	gen            int64
	closed         bool
	hidden         bool
	disabled       bool
	eligible       bool
	passive        bool
	held           bool
	blockedUntil   time.Time
	retryAt        time.Time
	committedUntil time.Time
	likelyUntil    time.Time
	graceUntil     time.Time
	routes         map[string]struct{}
	lastTick       time.Time
	rebindBy       time.Time
	// releasing counts the releases that run off the caller's goroutine; idle
	// wakes Close when it falls to zero.
	releasing int
	idle      *sync.Cond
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
	c.routes[id] = struct{}{}
	c.committedUntil = time.Time{}
	c.mu.Unlock()
	c.reconcile()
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

// SetVisible says whether the client is in the foreground or plays background
// media. Without either, the engine is released.
func (c *Controller[S]) SetVisible(visible bool) {
	c.MarkVisible(visible)
	c.reconcile()
}

// MarkVisible records visibility and starts or stops nothing. A caller that
// changes visibility while it holds its own lock marks it there, so two changes
// land in the order the caller made them, and calls Reconcile after it unlocks.
func (c *Controller[S]) MarkVisible(visible bool) {
	c.mu.Lock()
	c.hidden = !visible
	c.mu.Unlock()
}

// MarkEligible records whether the client can use a direct path now, and starts
// or stops nothing: a caller that changes it while it holds its own lock marks
// it there, and the next Tick or Reconcile acts on it. A controller starts
// eligible.
func (c *Controller[S]) MarkEligible(eligible bool) {
	c.mu.Lock()
	c.eligible = eligible
	c.mu.Unlock()
}

// MarkPassive records whether demand that is only likely may run the engine: the
// client is eligible, low power is off and no network that blocks UDP is known.
// Like MarkEligible it starts or stops nothing. A controller starts passive.
func (c *Controller[S]) MarkPassive(passive bool) {
	c.mu.Lock()
	c.passive = passive
	c.mu.Unlock()
}

// MarkHeld records whether the app wants the engine kept running while the
// client is passive. Like MarkEligible it starts or stops nothing: the caller
// reconciles after it unlocks. Regular and Open leave it alone. A controller
// starts with no hold.
func (c *Controller[S]) MarkHeld(held bool) {
	c.mu.Lock()
	c.held = held
	c.mu.Unlock()
}

// Reconcile starts or stops the engine to match the demand and flags now.
func (c *Controller[S]) Reconcile() { c.reconcile() }

// Enable says whether the host can be reached at all. A client with no
// available host has no engine, and a start that was under way when the host
// went away is begun for the old host: it is discarded when it finishes, even if
// the host comes back first.
func (c *Controller[S]) Enable(on bool) {
	c.mu.Lock()
	c.disabled = !on
	if !on {
		c.gen++
	}
	c.mu.Unlock()
	c.reconcile()
}

// Block keeps the engine off until t, as a udp_blocked fact does.
func (c *Controller[S]) Block(until time.Time) {
	c.mu.Lock()
	c.blockedUntil = until
	c.mu.Unlock()
	c.reconcile()
}

// Unblock lifts a Block, as a new route epoch does.
func (c *Controller[S]) Unblock() { c.Block(time.Time{}) }

// Wants reports whether demand now asks for the engine to run: an intent, the
// hold, a route or the grace period, on a client that is visible, enabled and
// not blocked.
func (c *Controller[S]) Wants() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wantLocked(c.now())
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

// Session returns the running generation.
func (c *Controller[S]) Session() (S, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess, c.has
}

// Restart releases the running engine and, while demand remains, starts a new
// generation.
func (c *Controller[S]) Restart() {
	c.mu.Lock()
	old, had := c.detachLocked()
	c.retryAt = time.Time{}
	c.mu.Unlock()
	c.release(old, had)
	c.reconcile()
}

// Close releases the engine for good. It returns once every release has
// finished, including the ones that began off the caller's goroutine.
func (c *Controller[S]) Close() {
	c.mu.Lock()
	c.closed = true
	old, had := c.detachLocked()
	c.mu.Unlock()
	c.release(old, had)
	c.mu.Lock()
	for c.releasing > 0 {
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

func (c *Controller[S]) wantLocked(now time.Time) bool {
	if c.closed || c.hidden || c.disabled || now.Before(c.blockedUntil) {
		return false
	}
	return (c.eligible && now.Before(c.committedUntil)) || len(c.routes) > 0 || (c.passive && (c.held || now.Before(c.likelyUntil))) || now.Before(c.graceUntil)
}

// detachLocked takes the running session out of the controller.
func (c *Controller[S]) detachLocked() (old S, had bool) {
	var zero S
	old, had = c.sess, c.has
	c.sess, c.has = zero, false
	c.gen++
	c.rebindBy = time.Time{}
	return old, had
}

// release closes idle connections, then the engine.
func (c *Controller[S]) release(s S, had bool) {
	if !had {
		return
	}
	s.CloseIdle()
	_ = s.Close()
	c.changed()
}

// beginReleaseLocked reports whether the release of a detached session runs off
// the caller's goroutine, and if so counts it. The count rises under the same
// hold of c.mu that detached the session, so Close, which takes that lock, never
// misses a release in flight.
func (c *Controller[S]) beginReleaseLocked(had bool) bool {
	if !had || c.cfg.Inline {
		return false
	}
	c.releasing++
	return true
}

// releaseAsync releases s on its own goroutine, so the engine's Close does not
// hold the call that retired the last demand.
func (c *Controller[S]) releaseAsync(s S) {
	go func() {
		c.release(s, true)
		c.mu.Lock()
		c.releasing--
		c.idle.Broadcast()
		c.mu.Unlock()
	}()
}

func (c *Controller[S]) changed() {
	if c.cfg.Changed != nil {
		c.cfg.Changed()
	}
}

// reconcile starts or releases the engine to match demand.
func (c *Controller[S]) reconcile() {
	c.mu.Lock()
	now := c.now()
	want := c.wantLocked(now)
	var old S
	var had, start, async bool
	var gen int64
	switch {
	case want && !c.has && !c.starting && !now.Before(c.retryAt):
		c.starting = true
		c.gen++
		gen, start = c.gen, true
	case !want && c.has:
		old, had = c.detachLocked()
		async = c.beginReleaseLocked(had)
	}
	c.mu.Unlock()
	if async {
		c.releaseAsync(old)
	} else {
		c.release(old, had)
	}
	if !start {
		return
	}
	if c.cfg.Inline {
		c.start(gen)
		return
	}
	go c.start(gen)
}

func (c *Controller[S]) start(gen int64) {
	s, err := c.cfg.Start(context.Background())
	c.mu.Lock()
	c.starting = false
	if err != nil {
		c.retryAt = c.now().Add(StartRetry)
		c.mu.Unlock()
		if c.cfg.OnError != nil {
			c.cfg.OnError(err)
		}
		c.changed()
		return
	}
	keep := gen == c.gen && c.wantLocked(c.now())
	if keep {
		c.sess, c.has = s, true
	}
	c.mu.Unlock()
	if !keep {
		s.CloseIdle()
		_ = s.Close()
	}
	c.changed()
	if !keep {
		c.reconcile()
	}
}
