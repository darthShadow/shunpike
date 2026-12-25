package speedtest

import (
	"context"
	"io"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// sampleEvery is the finest step of a meter's history.
const sampleEvery = 5 * time.Millisecond

// sample is the total that had arrived at one time after the first byte.
type sample struct {
	at    time.Duration
	total int64
}

// meter records when a test's payload arrived, in order, at the measuring end.
// Times of its history count from the first byte.
type meter struct {
	first, last time.Time
	total       int64
	samples     []sample
	mark        time.Duration // when the newest sample was appended
}

// add counts n bytes that arrived at now.
func (m *meter) add(now time.Time, n int) {
	if n <= 0 {
		return
	}
	if m.total == 0 {
		m.first = now
	}
	m.last = now
	m.total += int64(n)
	s := sample{at: now.Sub(m.first), total: m.total}
	if len(m.samples) == 0 || s.at-m.mark >= sampleEvery {
		m.samples = append(m.samples, s)
		m.mark = s.at
		return
	}
	m.samples[len(m.samples)-1] = s
}

// elapsed is the time from the first byte to the last one.
func (m *meter) elapsed() time.Duration { return m.last.Sub(m.first) }

// bytesAt is the total that had arrived by t.
func (m *meter) bytesAt(t time.Duration) int64 {
	if t <= 0 {
		return 0
	}
	i := sort.Search(len(m.samples), func(i int) bool { return m.samples[i].at > t })
	if i == 0 {
		return 0
	}
	return m.samples[i-1].total
}

// rate is the payload rate in bit/s over the span from a to b.
func (m *meter) rate(a, b time.Duration) float64 {
	if b <= a {
		return 0
	}
	return float64(m.bytesAt(b)-m.bytesAt(a)) * 8 / (b - a).Seconds()
}

// The proxy guard's slack is a quarter of the paced bytes, inside these bounds.
const (
	minProxySlack = 128 << 10
	maxProxySlack = 256 << 10
)

// evaluator decides a check from a meter. A check sends at paceFactor times the
// needed rate, so the arrivals alone say whether the route keeps up.
type evaluator struct {
	need, pace float64 // bit/s
	// window is twice the unloaded round trip, from 250 ms to 500 ms.
	window time.Duration
	// noAfter is the earliest a "no" is given: past the slow start of a long
	// round trip.
	noAfter time.Duration
}

// newEvaluator judges a check of needBps on a route whose unloaded round trip
// is rtt.
func newEvaluator(needBps int64, rtt time.Duration) evaluator {
	w := min(max(2*rtt, 250*time.Millisecond), 500*time.Millisecond)
	return evaluator{
		need: float64(needBps), pace: float64(needBps) * paceFactor, window: w,
		noAfter: max(4*w, min(3800*time.Millisecond, 24*rtt)),
	}
}

// decision is a check's verdict and the rate it rests on.
type decision struct {
	verdict Verdict
	reason  Reason
	bps     float64
}

// step judges the arrivals up to the meter's last byte. It reports false while
// they decide nothing.
func (e evaluator) step(m *meter) (decision, bool) {
	t := m.elapsed()
	if t <= 0 {
		return decision{}, false
	}
	// A sender never runs ahead of its pace from the first byte, so bytes that
	// do were held back on the way and then released: a buffering proxy.
	if t >= 100*time.Millisecond {
		paced := e.pace / 8 * t.Seconds()
		slack := min(max(0.25*paced, minProxySlack), maxProxySlack)
		if float64(m.total) > 1.6*paced+slack {
			return decision{VerdictUnknown, ReasonProxyBuffered, m.rate(0, t)}, true
		}
	}
	w := e.window
	if t < 2*w {
		return decision{}, false
	}
	if r := m.rate(0, t); r >= e.need {
		return decision{VerdictYes, "", r}, true
	}
	// A slow ramp holds the average down for long. From 3 s on, the rate after
	// the first second decides too, if the last second still carries it.
	if t >= 3*time.Second {
		if r := m.rate(time.Second, t); r >= e.need && m.rate(t-time.Second, t) >= e.need {
			return decision{VerdictYes, "", r}, true
		}
	}
	if t >= e.noAfter {
		// "no" needs a rate that stays below the need and has stopped rising.
		a, b, all := m.rate(t-4*w, t-2*w), m.rate(t-2*w, t), m.rate(t-4*w, t)
		if a > 0 && b > 0 && a < e.need && b < e.need && all < 0.90*e.need && b >= 0.75*a && b <= 1.05*a {
			return decision{VerdictNo, "", all}, true
		}
	}
	return decision{}, false
}

// undecided is the answer of a check that a limit ended before step decided.
func (e evaluator) undecided(m *meter, reason Reason) decision {
	t := m.elapsed()
	from := time.Duration(0)
	if t >= 2*e.window {
		from = t - 2*e.window
	}
	return decision{VerdictUnknown, reason, m.rate(from, t)}
}

// judge is how a check decides while its data arrives, and what it answers when
// a limit ends it first.
type judge interface {
	step(*meter) (reply, bool)
	capped(*meter, Reason) reply
}

// legacyRule judges a check by evaluator alone, which a Watcher's check does.
// Its answers name no kind.
type legacyRule struct{ evaluator }

func (l legacyRule) step(m *meter) (reply, bool) {
	d, ok := l.evaluator.step(m)
	return answer(d, m), ok
}

func (l legacyRule) capped(m *meter, reason Reason) reply {
	return answer(l.undecided(m, reason), m)
}

func answer(d decision, m *meter) reply {
	return reply{Verdict: d.verdict, Reason: d.reason, Bps: int64(d.bps), Bytes: m.total, Duration: m.elapsed()}
}

// silent is the answer of a check whose link stopped for stallAfter, judged at
// now. It names no rate: one from before the stop says nothing about the link.
func silent(m *meter, now time.Time) reply {
	return reply{Verdict: VerdictUnknown, Reason: ReasonTimeout, Bytes: m.total, Duration: now.Sub(m.first)}
}

// eventRule cuts a transfer into blocks, each ending at the first arrival a
// floor after the block before it. The floor is the unloaded round trip, inside
// these bounds.
const (
	minBlock = 50 * time.Millisecond
	maxBlock = 250 * time.Millisecond
	// It estimates from minBlocks blocks on, over the newest minKept or more.
	minBlocks = 6
	minKept   = 4
	// An estimate has settled when half its 95% interval is within settledWidth
	// of its mean, it spans settledSpan, and it leaves out fewer than half the
	// blocks.
	settledWidth = 0.10
	settledSpan  = 300 * time.Millisecond
	// A full test has slowed when it keeps under slowedShare of its early rate.
	slowedShare = 0.80
	// unbounded is the width of blocks that bound no rate.
	unbounded = 9.0
)

// rateBlock is the payload that arrived in one block.
type rateBlock struct {
	span  time.Duration
	bytes int64
	bps   float64
}

// estimate is a rate over the newest blocks, in bit/s.
type estimate struct {
	mean, low, high float64 // low and high are 0 when the blocks bound nothing
	width           float64 // half the 95% interval, as a share of mean
	dropped         int     // blocks left out, from the first
	span            time.Duration
}

// t95 is Student's t for a two-sided 95% interval with df degrees of freedom.
func t95(df int) float64 {
	table := [...]float64{0, 12.7, 4.3, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23}
	if df < len(table) {
		return table[df]
	}
	return 2.0 + 2.3/float64(df)
}

// bestEstimate leaves out as many of the first blocks, up to half of them, as
// gives the rest the least standard error. That drops a slow start. It takes
// minBlocks blocks or more.
func bestEstimate(blocks []rateBlock) estimate {
	n := len(blocks)
	least, from := math.Inf(1), 0
	for d := 0; d <= n/2 && n-d >= minKept; d++ {
		var sum, squares float64
		for _, b := range blocks[d:] {
			sum += b.bps
		}
		avg := sum / float64(n-d)
		for _, b := range blocks[d:] {
			squares += (b.bps - avg) * (b.bps - avg)
		}
		if se := math.Sqrt(squares / float64(n-d-1) / float64(n-d)); se < least {
			least, from = se, d
		}
	}
	est := estimate{width: unbounded, dropped: from}
	var bytes int64
	for _, b := range blocks[from:] {
		est.span += b.span
		bytes += b.bytes
	}
	est.mean = float64(bytes) * 8 / est.span.Seconds()
	if est.mean > 0 {
		est.width = t95(n-from-1) * least / est.mean
		if est.width < unbounded {
			est.low, est.high = max(0, est.mean*(1-est.width)), est.mean*(1+est.width)
		}
	}
	return est
}

// eventRule decides an interactive check, and follows a full test. A check ends
// with a yes as soon as the arrivals carry the need, or with a rate as soon as
// one below the need has settled.
type eventRule struct {
	need    int64     // bit/s of a check, 0 for a full test
	guards  evaluator // a check's proxy guard and cumulative "yes"
	floor   time.Duration
	horizon time.Duration
	report  func(Progress) // when set, gets the live number

	edge      time.Duration // when the newest block ended
	edgeTotal int64
	blocks    []rateBlock
	latest    estimate
	early     int64 // the first settled rate of a full test, 0 until then
}

// newEventRule judges a check of needBps, or a full test when needBps is 0, on a
// route whose unloaded round trip is rtt.
func newEventRule(needBps int64, rtt time.Duration) *eventRule {
	horizon := checkHorizon
	if needBps == 0 {
		horizon = fullHorizon
	}
	return &eventRule{
		need: needBps, guards: newEvaluator(needBps, rtt),
		floor: min(max(rtt, minBlock), maxBlock), horizon: horizon,
		blocks: make([]rateBlock, 0, fullHorizon/minBlock),
	}
}

// step judges the arrivals up to the meter's last byte. It reports false while
// they decide nothing, which for a full test is always.
func (e *eventRule) step(m *meter) (reply, bool) {
	t := m.elapsed()
	if t <= 0 || t > e.horizon {
		return reply{}, false
	}
	if e.need > 0 {
		// The guards' "no" is not taken: a settled rate answers sooner.
		if d, ok := e.guards.step(m); ok && d.verdict != VerdictNo {
			out := reply{Verdict: d.verdict, Reason: d.reason, Bytes: m.total, Duration: t}
			if d.verdict == VerdictYes {
				out.Kind, out.Bps = EstimateAtLeast, e.need
			}
			return out, true
		}
	}
	span := t - e.edge
	if span < e.floor {
		return reply{}, false
	}
	n := m.total - e.edgeTotal
	e.edge, e.edgeTotal = t, m.total
	e.blocks = append(e.blocks, rateBlock{span: span, bytes: n, bps: float64(n) * 8 / span.Seconds()})
	if len(e.blocks) < minBlocks {
		return reply{}, false
	}
	e.latest = bestEstimate(e.blocks)
	est := e.latest
	settled := est.width <= settledWidth && est.span >= settledSpan && est.dropped < len(e.blocks)/2
	if e.need == 0 {
		if settled && e.early == 0 {
			e.early = int64(est.mean)
		}
		// The last second shows a drop at once, which a long estimate would not.
		e.emit(int64(m.rate(max(0, t-time.Second), t)), m.total, t)
		return reply{}, false
	}
	// A check never shows more than the need: its sender's pace bounds the rate.
	e.emit(min(int64(est.mean), e.need), m.total, t)
	if !settled || est.mean >= float64(e.need) {
		return reply{}, false
	}
	out := reply{
		Verdict: VerdictUnknown, Reason: ReasonNearThreshold, Kind: EstimateAbout,
		Bps: int64(est.mean), RangeLowBps: int64(est.low), RangeHighBps: int64(est.high),
		Bytes: m.total, Duration: t,
	}
	if out.RangeHighBps < e.need {
		out.Verdict, out.Reason = VerdictNo, ""
	}
	return out, true
}

// emit hands the live number to report.
func (e *eventRule) emit(bps, bytes int64, t time.Duration) {
	if e.report != nil && bps > 0 {
		e.report(Progress{Bps: bps, Bytes: bytes, Duration: t, Settled: e.early > 0})
	}
}

// capped is the answer of a check that its time or byte limit ended: the range
// of the latest estimate, or no rate when there is none to trust.
func (e *eventRule) capped(m *meter, reason Reason) reply {
	out := reply{Verdict: VerdictUnknown, Reason: reason, Bytes: m.total, Duration: m.elapsed()}
	est := e.latest
	// At the byte cap, a rate at or above the need may be the sender's pace.
	if est.high <= 0 || reason == ReasonBytesCap && est.mean >= float64(e.need) {
		return out
	}
	out.Kind = EstimateRange
	out.Bps, out.RangeLowBps, out.RangeHighBps = int64(est.mean), int64(est.low), int64(est.high)
	if out.RangeHighBps < e.need {
		out.Verdict, out.Reason = VerdictNo, ""
	}
	return out
}

// keep is the answer of a full test that the limit stop ended at the time at.
func (e *eventRule) keep(m *meter, at time.Time, stop StopReason) (reply, error) {
	bps, elapsed, err := kept(m, at)
	if err != nil {
		return reply{}, err
	}
	return reply{
		Stop: stop, Bps: bps, KeptSpan: keptSpan(elapsed),
		EarlyBps: e.early, Slowed: e.early > 0 && float64(bps) < slowedShare*float64(e.early),
		Bytes: m.total, Duration: elapsed,
	}, nil
}

// keptSpan is the window at the end of a full test of length t whose rate it
// keeps: its last quarter, but at least one second or half of a short test.
func keptSpan(t time.Duration) time.Duration { return max(t/4, min(time.Second, t/2)) }

// kept is the speed a full test keeps when it stops at stop: the rate over the
// last quarter of the time from the first byte, but over at least one second or
// half of a short test. It returns ErrStalled, never a speed, when nothing
// arrived in that span or in the last stallAfter.
func kept(m *meter, stop time.Time) (bps int64, elapsed time.Duration, err error) {
	if m.total == 0 {
		return 0, 0, ErrStalled
	}
	t := stop.Sub(m.first)
	if t >= stallAfter && m.bytesAt(t) == m.bytesAt(t-stallAfter) {
		return 0, t, ErrStalled
	}
	span := keptSpan(t)
	if span <= 0 {
		return 0, t, nil
	}
	if m.bytesAt(t) == m.bytesAt(t-span) {
		return 0, t, ErrStalled
	}
	return int64(m.rate(t-span, t)), t, nil
}

// pacedChunk is how much one write of a paced sender carries: about 15 ms of
// it, from 4 KiB to maxChunk.
func pacedChunk(pace float64) int {
	return int(min(max(pace/8*0.015, 4<<10), maxChunk))
}

// source is the payload of one test: the random block, repeated, at most left
// bytes and for at most span from the first Read. A pace above zero, in bit/s,
// holds it to that rate. Read is for one goroutine; Close may come from any.
type source struct {
	ctx   context.Context
	left  int64
	span  time.Duration
	pace  float64
	chunk int

	start time.Time
	sent  int64
	once  sync.Once
	done  chan struct{}

	// When the first and the newest payload were handed out, since created.
	// writeSpan reads them while the transport may still call Read.
	created     time.Time
	first, last atomic.Int64
}

func newSource(ctx context.Context, maxBytes int64, span time.Duration, pace float64) *source {
	chunk := maxChunk
	if pace > 0 {
		chunk = pacedChunk(pace)
	}
	return &source{ctx: ctx, left: maxBytes, span: span, pace: pace, chunk: chunk, done: make(chan struct{}), created: time.Now()}
}

// writeSpan is the time over which the payload was handed out.
func (s *source) writeSpan() time.Duration { return time.Duration(s.last.Load() - s.first.Load()) }

// Read hands out the next payload, after the wait the pace asks for.
func (s *source) Read(p []byte) (int, error) {
	if s.start.IsZero() {
		s.start = time.Now()
	}
	if s.pace > 0 && s.sent > 0 {
		due := time.Duration(float64(s.sent) * 8 / s.pace * float64(time.Second))
		if wait := min(due, s.span) - time.Since(s.start); wait > time.Millisecond {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-s.done:
			case <-s.ctx.Done():
			}
		}
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case <-s.done:
		return 0, io.EOF
	default:
	}
	if s.left <= 0 || time.Since(s.start) >= s.span {
		return 0, io.EOF
	}
	off := int(s.sent % blockSize)
	n := copy(p[:min(int64(len(p)), int64(s.chunk), s.left)], block()[off:])
	if n > 0 {
		at := int64(time.Since(s.created))
		if s.sent == 0 {
			s.first.Store(at)
		}
		s.last.Store(at)
	}
	s.sent += int64(n)
	s.left -= int64(n)
	return n, nil
}

// Close ends the payload, which also ends a Read's wait.
func (s *source) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}
