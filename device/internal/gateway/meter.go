package gateway

import (
	"sync"
	"time"
)

const (
	// A meter reports once this much read time, or this many bytes, have come in
	// since its last report, and when a body ends.
	meterReportEvery = 100 * time.Millisecond
	meterReportBytes = 256 << 10
)

// Totals are the bytes and upstream read time a route's meter has counted since
// the route opened. Read time is the meter's own: time spent writing to the
// player is not in it, so a paused or full-buffer player never reads as slow.
type Totals struct {
	Bytes int64
	Read  time.Duration
}

// routeMeter meters one route across all of its requests. Read time is wall time
// while at least one request of the route waits on upstream, so requests that
// overlap count once, and the time between requests counts not at all.
type routeMeter struct {
	mu sync.Mutex
	// +checklocks:mu
	total Totals // every byte, and the read time up to the last of them
	// +checklocks:mu
	emitted Totals // total as of the last report
	// +checklocks:mu
	waiting int // requests inside an upstream body read
	// +checklocks:mu
	mark time.Time // the last instant read time was accrued up to
	// +checklocks:mu
	pending time.Duration // read time accrued since the last byte
}

func newRouteMeter() *routeMeter { return &routeMeter{} }

// begin records that a request starts waiting on an upstream body read at now.
func (r *routeMeter) begin(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accrue(now)
	r.waiting++
}

// end records that a request's body read returned n bytes at now, eof saying
// that the body ended with it. When a report is due it returns the route's totals
// and true.
func (r *routeMeter) end(now time.Time, n int64, eof bool) (Totals, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accrue(now)
	r.waiting--
	if n > 0 {
		r.total.Bytes += n
		r.total.Read += r.pending
		r.pending = 0
	}
	bytes := r.total.Bytes - r.emitted.Bytes
	if bytes <= 0 || !eof && bytes < meterReportBytes && r.total.Read-r.emitted.Read < meterReportEvery {
		return Totals{}, false
	}
	r.emitted = r.total
	return r.total, true
}

// accrue adds the time since the last mark to the pending read time when a
// read is open. A now that is behind the mark, because its caller read the
// clock before another request took the lock, adds nothing.
//
// +checklocks:r.mu
func (r *routeMeter) accrue(now time.Time) {
	if !now.After(r.mark) {
		return
	}
	if r.waiting > 0 {
		r.pending += now.Sub(r.mark)
	}
	r.mark = now
}
