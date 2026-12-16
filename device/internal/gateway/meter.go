package gateway

import (
	"sync"
	"time"
)

// meter measures goodput over windows of upstream read time. Time the gateway
// spends waiting for the player to take bytes is not read time, so a paused or
// full-buffer player never reads as slow.
type meter struct {
	window time.Duration
	bytes  int64
	read   time.Duration
}

// observe adds one upstream read that returned n bytes after d. When the
// window's read time is full it returns the window's kilobits per second and
// starts the next window.
func (m *meter) observe(n int64, d time.Duration) (kbps int64, done bool) {
	m.bytes += n
	m.read += d
	if m.read < m.window {
		return 0, false
	}
	kbps = int64(float64(m.bytes) * 8 / m.read.Seconds() / 1000)
	m.bytes, m.read = 0, 0
	return kbps, true
}

// Totals are the bytes and upstream read time a route's meter has counted since
// the route opened. Read time is the meter's own: time spent writing to the
// player is not in it.
type Totals struct {
	Bytes int64
	Read  time.Duration
}

// routeMeter meters one route across all of its requests. A player that ranges
// through a file sends many short requests, and a window of read time spans
// them. Read time is wall time while at least one request of the route waits on
// upstream, so requests that overlap count once, and the time between requests
// counts not at all.
type routeMeter struct {
	mu      sync.Mutex
	m       meter
	total   Totals        // every byte and unit of read time m has observed
	waiting int           // requests inside an upstream body read
	mark    time.Time     // the last instant read time was accrued up to
	pending time.Duration // read time accrued since the last observe
}

func newRouteMeter(window time.Duration) *routeMeter {
	return &routeMeter{m: meter{window: window}}
}

// begin records that a request starts waiting on an upstream body read at now.
func (r *routeMeter) begin(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accrue(now)
	r.waiting++
}

// end records that a request's body read returned n bytes at now. When the
// window's read time is full it returns the window's kilobits per second and
// the route's totals as the window closed, taken under the same lock so reads
// that land after it are not in them.
func (r *routeMeter) end(now time.Time, n int64) (kbps int64, done bool, at Totals) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accrue(now)
	r.waiting--
	if n == 0 {
		return 0, false, Totals{}
	}
	r.total.Bytes += n
	r.total.Read += r.pending
	kbps, done = r.m.observe(n, r.pending)
	r.pending = 0
	return kbps, done, r.total
}

// totals returns the bytes and read time counted so far.
func (r *routeMeter) totals() Totals {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}

// setWindow changes the read time of the window now filling. A longer window
// extends it; a shorter one closes it at the next read that fills it.
func (r *routeMeter) setWindow(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m.window = d
}

// accrue adds the time since the last mark to the pending read time when a
// read is open. A now that is behind the mark, because its caller read the
// clock before another request took the lock, adds nothing.
func (r *routeMeter) accrue(now time.Time) {
	if !now.After(r.mark) {
		return
	}
	if r.waiting > 0 {
		r.pending += now.Sub(r.mark)
	}
	r.mark = now
}
