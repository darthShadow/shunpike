package speedtest

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/engine"
)

const (
	// A route is checked once the time it has fallen behind its need reaches
	// behindLimitRTTs round trips of the direct path, or minBehindLimit if that
	// is longer.
	minBehindLimit  = time.Second
	behindLimitRTTs = 3
	// The first reads of a path are not judged, since its connection is still
	// ramping: rampReadRTTs round trips of read time, at least minRampRead.
	minRampRead  = time.Second
	rampReadRTTs = 8
	// maxWatchRTT is the longest round trip the two bounds above grow with.
	maxWatchRTT = 2 * time.Second
	// rttPollEvery is the read time between two reads of the path's round trip.
	rttPollEvery = 250 * time.Millisecond
	// watchCooldown separates a Tester's checks, whichever Watcher asks, and is
	// how long a Watcher holds a yes that it has not acted on.
	watchCooldown = 60 * time.Second
)

// behindLimit is how far behind its need a route on a path of round trip rtt
// falls before the Watcher acts. An unknown rtt is zero or less.
func behindLimit(rtt time.Duration) time.Duration {
	return max(minBehindLimit, behindLimitRTTs*min(max(rtt, 0), maxWatchRTT))
}

// rampLimit is the read time a path of round trip rtt is not judged over.
func rampLimit(rtt time.Duration) time.Duration {
	return max(minRampRead, rampReadRTTs*min(max(rtt, 0), maxWatchRTT))
}

// directRTT is the round trip p shows of a direct path, or 0 when it shows none.
func directRTT(p engine.PathStatus) time.Duration {
	if p.Class != engine.PathDirect {
		return 0
	}
	return max(p.MinRTT, 0)
}

// WatchResult is what a Watcher says of a direct route that fell behind its
// need: the answer of a check of the regular route, or that an earlier yes now
// makes the route leave.
type WatchResult struct {
	Regular   CheckResult   // zero when a held yes makes the route leave
	Behind    time.Duration // how far behind its need the route was
	PathEpoch uint64
	Leave     bool // the caller should leave the direct path
}

// Watcher compares the regular route with a direct route that falls behind the
// rate it must carry. It does so at most once per slow spell, except after a
// held yes expires unused. A spell ends when the route has caught up in full or
// the direct path changes.
type Watcher struct {
	t        *Tester
	need     int64
	onResult func(WatchResult)
	probe    func(context.Context) CheckResult
	readPath func() engine.PathStatus // the direct path as it is now
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup // the link watch, a running check and a delivery

	// guarded by t.mu
	epoch      uint64
	rtt        time.Duration // the direct path's lowest round trip, or 0
	rttAge     time.Duration // read time since rtt was last read
	rampRead   time.Duration // read time of this path's ramp, which is not judged
	behind     time.Duration // read time the route is behind its need
	done       bool          // this slow spell gets no further check
	heldUntil  time.Time     // a yes not yet acted on counts until then
	delivering bool          // a held yes is on its way to onResult
	stopProbe  context.CancelFunc
	closed     bool
	calling    uint64 // the goroutine running onResult, or 0
}

// Watch makes a Watcher for a direct route that must carry neededBps in
// direction dir. The caller gives it what the route delivers with Report, and
// the Watcher counts how much time the route has fallen behind that rate,
// leaving out the first reads of a path, while its connection ramps up: one
// second of read time, or eight round trips of the path when that is longer. A
// round trip counts as at most 2 s, here and below.
//
// Once the route is one second behind, or three round trips when that is longer,
// the Watcher runs one check of the regular route, which sends data, and gives
// the answer to onResult. That check is slower than Check to say no, since a
// route just below the need may only be starting slowly. A download check uses
// one connection and sends no ping, so its answer has no round trip times; an
// upload check pings as Check does. A Tester runs one such check at a time and
// at most one a minute.
//
// A yes sets WatchResult.Leave when the route is still that far behind. When it
// is not, the Watcher holds the yes for a minute, or until the path changes, and
// calls onResult again, with Leave set and no check, if the route falls that far
// behind in that time. A slow spell ends when the route has caught up in full or
// the direct path changes. It gets at most one check, whatever the answer,
// except that after a held yes expires unused the route is checked again once it
// is that far behind. The Watcher switches no route itself.
//
// Watch needs Config.Engine and Config.RegularURL. The Watcher stops when ctx
// ends or at Close. The caller still calls Close after ctx ends, because Close
// releases the Watcher.
func (t *Tester) Watch(ctx context.Context, neededBps int64, dir Direction, onResult func(WatchResult)) (*Watcher, error) {
	if err := errors.Join(validDirection(dir), validNeed(neededBps)); err != nil {
		return nil, err
	}
	if onResult == nil {
		return nil, errors.New("speedtest: Watch needs onResult")
	}
	if t.cfg.Engine == nil || t.regular == nil {
		return nil, ErrUnsupported
	}
	ctx, cancel := context.WithCancel(ctx)
	// The watch starts before the link is read, so no change falls between.
	events := t.cfg.Engine.WatchLinks(ctx)
	readPath := func() engine.PathStatus { return t.cfg.Engine.Path(t.cfg.Peer) }
	probe := func(ctx context.Context) CheckResult {
		res, _ := t.checkLegacy(ctx, RouteRegular, dir, neededBps) // a failed check is an unknown verdict
		return res
	}
	return t.newWatcher(ctx, cancel, neededBps, t.cfg.Engine.Link(t.cfg.Peer), events, readPath, probe, onResult)
}

// newWatcher registers a Watcher of the direct path that link shows. It reads
// path changes from events and the round trip from readPath, and checks the
// regular route with probe.
func (t *Tester) newWatcher(ctx context.Context, cancel context.CancelFunc, need int64, link engine.Link, events <-chan engine.LinkEvent, readPath func() engine.PathStatus, probe func(context.Context) CheckResult, onResult func(WatchResult)) (*Watcher, error) {
	w := &Watcher{t: t, need: need, epoch: link.Epoch, rtt: directRTT(link.Path), readPath: readPath, probe: probe, onResult: onResult, ctx: ctx, cancel: cancel}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		cancel()
		return nil, net.ErrClosed
	}
	t.watchers[w] = struct{}{}
	w.wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}
				if ev.Peer == t.cfg.Peer {
					w.moved(ev.Epoch, ev.Path)
				}
			}
		}
	})
	return w, nil
}

// moved starts over on a new direct path, and drops the check of the old one.
func (w *Watcher) moved(epoch uint64, path engine.PathStatus) {
	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	if epoch == w.epoch {
		return
	}
	w.epoch, w.rtt = epoch, directRTT(path)
	w.rttAge, w.rampRead, w.behind, w.done, w.heldUntil = 0, 0, 0, false, time.Time{}
	if w.stopProbe != nil {
		w.stopProbe()
		w.stopProbe = nil
	}
}

// Report gives the Watcher the bytes the direct route delivered, and waited, the
// time spent waiting on the direct path for them. Count a wait only while the
// sender had data ready to send: not the gap between two requests, time blocked
// on a slow consumer, or time a quiet sender, such as a log tail, takes to
// produce more. Report as the data moves, in pieces of about 100 ms. A report
// with a negative value is ignored.
func (w *Watcher) Report(bytes int64, waited time.Duration) {
	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	if w.closed || w.ctx.Err() != nil || bytes < 0 || waited < 0 || bytes == 0 && waited == 0 {
		return
	}
	// A path's lowest round trip can fall while it stays up, which no LinkEvent
	// says. A path that is not direct for a moment leaves it as it was.
	w.rttAge += min(waited, rttPollEvery) // bounded, so the sum cannot wrap
	if w.rttAge >= rttPollEvery {
		w.rttAge = 0
		if rtt := directRTT(w.readPath()); rtt > 0 {
			w.rtt = rtt
		}
	}
	got, took := float64(bytes), waited
	if ramp := rampLimit(w.rtt); w.rampRead < ramp {
		rest := ramp - w.rampRead
		if waited <= rest {
			w.rampRead += waited
			return
		}
		// Only the part of this report past the ramp counts, at its own rate.
		w.rampRead, took = ramp, waited-rest
		got *= float64(took) / float64(waited)
	}
	// Clamped as a float64, since what many bytes carry can exceed a Duration.
	limit := behindLimit(w.rtt)
	carried := got * 8 / float64(w.need) * float64(time.Second)
	w.behind = time.Duration(min(max(float64(w.behind)+float64(took)-carried, 0), float64(limit+limit/2)))
	if w.behind == 0 {
		w.done = false
	}
	if w.behind < limit || w.delivering || w.calling != 0 {
		return
	}
	now := time.Now()
	if now.Before(w.heldUntil) && w.stopProbe == nil {
		w.heldUntil, w.done, w.delivering = time.Time{}, true, true
		// Made under the lock, so that a path change before it is delivered cannot
		// give it the new path's epoch.
		res := WatchResult{Behind: w.behind, PathEpoch: w.epoch, Leave: true}
		// On its own goroutine: onResult may take a lock that Report's caller holds.
		w.wg.Go(func() { w.deliver(res) })
		return
	}
	if w.done || w.stopProbe != nil || w.t.probing || now.Before(w.t.quiet) {
		return
	}
	w.done, w.t.probing = true, true
	ctx, stop := context.WithCancel(w.ctx)
	w.stopProbe = stop
	epoch := w.epoch
	w.wg.Go(func() { w.run(ctx, stop, epoch) })
}

// run checks the regular route and delivers the answer, unless the Watcher
// closed or the path changed meanwhile.
func (w *Watcher) run(ctx context.Context, stop context.CancelFunc, epoch uint64) {
	defer stop()
	regular := w.probe(ctx)
	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	now := time.Now()
	w.t.probing, w.t.quiet, w.stopProbe = false, now.Add(watchCooldown), nil
	if w.closed || ctx.Err() != nil || w.epoch != epoch {
		return
	}
	res := WatchResult{Regular: regular, Behind: w.behind, PathEpoch: epoch}
	if regular.Verdict == VerdictYes {
		if res.Leave = w.behind >= behindLimit(w.rtt); res.Leave {
			w.done = true
		} else {
			// Under the limit again, perhaps only for a burst: hold the yes, and
			// leave the spell open to another check should the yes expire unused.
			w.done, w.heldUntil = false, now.Add(watchCooldown)
		}
	}
	w.call(res)
}

// deliver gives a held yes to onResult, unless the Watcher closed or the path
// changed meanwhile.
func (w *Watcher) deliver(res WatchResult) {
	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	if !w.closed && w.ctx.Err() == nil && w.epoch == res.PathEpoch {
		w.call(res)
	}
	w.delivering = false
}

// call gives res to onResult. The caller holds t.mu, which call lets go of
// while onResult runs.
//
// +checklocks:w.t.mu
func (w *Watcher) call(res WatchResult) {
	w.calling = goroutineID()
	w.t.mu.Unlock()
	w.onResult(res)
	w.t.mu.Lock()
	w.calling = 0
}

// Close cancels a running check, and no onResult starts after it. It waits for
// a running check and onResult to return, except when onResult itself calls it.
func (w *Watcher) Close() {
	w.t.mu.Lock()
	w.closed = true
	delete(w.t.watchers, w)
	inside := w.calling != 0 && w.calling == goroutineID()
	w.t.mu.Unlock()
	w.cancel()
	if !inside {
		w.wg.Wait()
	}
}

// goroutineID names the calling goroutine, from the first line of its stack
// trace, "goroutine 7 [running]:". Close needs it to tell a call from inside
// onResult, which cannot wait for itself.
func goroutineID() uint64 {
	var buf [40]byte
	line := strings.TrimPrefix(string(buf[:runtime.Stack(buf[:], false)]), "goroutine ")
	number, _, _ := strings.Cut(line, " ")
	id, _ := strconv.ParseUint(number, 10, 64)
	return id
}
