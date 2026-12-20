package peersvc

import (
	"container/heap"
	"slices"
	"sync"
	"time"
)

// budgetBuckets is the number of parts a Window is cut into. A settled charge
// leaves the window at a part boundary.
const budgetBuckets = 64

// budget is the single sliding-window budget owner of a Responder. Every mount
// of the Responder asks it, so a principal cannot spend twice by switching
// mounts.
//
// A test reserves three things when it starts: its principal's one test slot,
// one of the MaxConcurrent global slots, and an entry pre-charged with the
// test's byte limit. A test starts only when the principal's in-window usage
// plus its byte limit stays within Budget.Bytes. Usage is the sum of the
// principal's outstanding reservations and its settled charges that have not
// left the window yet. A finished test refunds its unsent or unread bytes
// against its own entry, so the net charge over any interval of length Window
// never exceeds Budget.Bytes.
//
// A charge leaves the window at the first boundary of a grid of Window/64
// parts, anchored where the budget was made, that is at or after its test's
// start plus Window. It leaves at most Window/64 late and never early.
// Settled charges that leave at the same boundary merge into one entry, so a
// principal holds at most about 65 entries however many tests it runs, and
// the expiry heap holds at most one time per principal.
//
// An entry is pruned once it has left the window, and a principal with no
// running test and no entry is evicted, so memory is bounded by the running
// and recent principals.
type budget struct {
	cfg    Budget
	now    func() time.Time
	origin time.Time     // the clock when the budget was made
	width  time.Duration // one part of the Window

	mu       sync.Mutex
	accounts map[string]*account
	running  int // tests running across all principals
	expiries expiryHeap
}

// account is one principal's slot and entries.
type account struct {
	principal string
	running   bool
	// queued: the expiry heap holds a time for this account. It holds at most
	// one, and none while the account's test ran past it.
	queued  bool
	entries []*entry // in expiry order; only the last can be a running test's
}

// entry is the charge of one test, or of several tests that leave the window
// together.
type entry struct {
	expires time.Time // the first part boundary at or after a test's start plus Window
	amount  int64
	settled bool
}

// reservation is a running test's claim on the budget. Settle it exactly once.
type reservation struct {
	b     *budget
	acct  *account
	ent   *entry
	bytes int64 // the pre-charge
	done  bool  // guarded by b.mu
}

// refusal says why reserve admitted no test.
type refusal int

const (
	admitted refusal = iota
	refusedBusy
	refusedBudget
)

// expiry is a time at which an account may have nothing left in its window.
type expiry struct {
	at   time.Time
	acct *account
}

// expiryHeap is a min-heap of expiry by time.
type expiryHeap []expiry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(expiry)) }
func (h *expiryHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	old[n-1] = expiry{}
	*h = old[:n-1]
	return x
}

func newBudget(cfg Budget, now func() time.Time) *budget {
	return &budget{
		cfg: cfg, now: now, origin: now(),
		width:    max(cfg.Window/budgetBuckets, time.Nanosecond),
		accounts: make(map[string]*account),
	}
}

// expiryOf returns when a charge of a test that starts at start leaves the
// window: the first part boundary at or after start plus Window.
func (b *budget) expiryOf(start time.Time) time.Time {
	d := start.Add(b.cfg.Window).Sub(b.origin)
	return b.origin.Add((d + b.width - 1) / b.width * b.width)
}

// reserve starts a test of up to bytes for principal. When it refuses, it
// returns why and, for refusedBudget, how long until a retry can succeed.
func (b *budget) reserve(principal string, bytes int64) (*reservation, refusal, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.evictLocked(now)
	a := b.accounts[principal]
	if a != nil {
		b.pruneLocked(a, now)
		if a.running {
			return nil, refusedBusy, 0
		}
	}
	if b.running >= b.cfg.MaxConcurrent {
		return nil, refusedBusy, 0
	}
	used := usage(a)
	// Compare against the headroom, not used+bytes: used never exceeds
	// Budget.Bytes, so this cannot overflow.
	if headroom := b.cfg.Bytes - used; bytes > headroom {
		return nil, refusedBudget, b.retryAfterLocked(a, now, bytes-headroom)
	}
	if a == nil {
		a = &account{principal: principal}
		b.accounts[principal] = a
	}
	e := &entry{expires: b.expiryOf(now), amount: bytes}
	a.entries = append(a.entries, e)
	a.running = true
	b.running++
	b.armLocked(a, e.expires)
	return &reservation{b: b, acct: a, ent: e, bytes: bytes}, admitted, 0
}

// settle ends the test, charges it charged bytes (at most its pre-charge) and
// releases both slots. The refund counts against the test's own entry. Later
// calls do nothing.
func (res *reservation) settle(charged int64) {
	b := res.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if res.done {
		return
	}
	res.done = true
	charged = max(0, min(charged, res.bytes))
	a := res.acct
	a.running = false
	b.running--
	// The test's entry is the account's last: pruning leaves a running test's
	// entry alone, and reserve adds none while the account runs.
	i := len(a.entries) - 1
	switch {
	case charged == 0:
		a.entries = slices.Delete(a.entries, i, i+1)
	case i > 0 && a.entries[i-1].expires.Equal(res.ent.expires):
		a.entries[i-1].amount += charged
		a.entries = slices.Delete(a.entries, i, i+1)
	default:
		res.ent.amount = charged
		res.ent.settled = true
	}
	// The account's time in the heap was dropped if it fired while the test
	// still ran. Queue it again so the account is evicted once idle.
	at := b.now()
	if n := len(a.entries); n > 0 {
		at = a.entries[n-1].expires
	}
	b.armLocked(a, at)
}

// remaining returns what principal may still start in the current window.
func (b *budget) remaining(principal string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.evictLocked(now)
	a := b.accounts[principal]
	if a != nil {
		b.pruneLocked(a, now)
	}
	return max(0, b.cfg.Bytes-usage(a))
}

// usage sums a's outstanding reservations and settled charges still in the
// window. The caller pruned a. A nil account has used nothing.
func usage(a *account) int64 {
	if a == nil {
		return 0
	}
	var sum int64
	for _, e := range a.entries {
		sum += e.amount
	}
	return sum
}

// pruneLocked drops a's settled entries that have left the window.
func (b *budget) pruneLocked(a *account, now time.Time) {
	a.entries = slices.DeleteFunc(a.entries, func(e *entry) bool {
		return e.settled && !now.Before(e.expires)
	})
}

// armLocked queues a time at which a may have emptied, unless the heap already
// holds one for it.
func (b *budget) armLocked(a *account, at time.Time) {
	if a.queued {
		return
	}
	a.queued = true
	heap.Push(&b.expiries, expiry{at: at, acct: a})
}

// evictLocked removes the principals whose window has emptied since the last
// call. The heap holds one time per queued account, at which it may have
// become idle. An account that still has entries is queued again at the last
// one's expiry, and one whose test still runs is queued again when it settles.
func (b *budget) evictLocked(now time.Time) {
	for len(b.expiries) > 0 && !b.expiries[0].at.After(now) {
		a := heap.Pop(&b.expiries).(expiry).acct
		a.queued = false
		if a.running {
			continue
		}
		b.pruneLocked(a, now)
		if len(a.entries) == 0 {
			delete(b.accounts, a.principal)
			continue
		}
		b.armLocked(a, a.entries[len(a.entries)-1].expires)
	}
}

// retryAfterLocked returns how long until the settled entries of a, which has
// no running test, free at least need bytes: the time until the entry that
// brings the freed total to need leaves the window.
func (b *budget) retryAfterLocked(a *account, now time.Time, need int64) time.Duration {
	if a == nil {
		return b.cfg.Window
	}
	var freed int64
	for _, e := range a.entries {
		freed += e.amount
		if freed >= need {
			return max(time.Nanosecond, e.expires.Sub(now))
		}
	}
	return b.cfg.Window
}
