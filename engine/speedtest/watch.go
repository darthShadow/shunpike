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
	// lowWindows in a row start a check.
	lowWindows = 2
	// watchCooldown separates a Tester's checks, whichever Watcher asks.
	watchCooldown = 60 * time.Second
)

// WatchResult is one check of the regular route, started because the direct
// route ran too slowly.
type WatchResult struct {
	DirectBps int64       // last low continuous-demand direct reading
	Regular   CheckResult // VerdictYes => regular fast enough; VerdictNo => regular also below need; VerdictUnknown => inconclusive
	PathEpoch uint64
}

// Watcher compares the regular route with a direct route that is too slow. It
// does so at most once per slow episode: an episode ends when the direct rate
// recovers or the direct path changes.
type Watcher struct {
	t        *Tester
	need     int64
	onResult func(WatchResult)
	probe    func(context.Context) CheckResult
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup // the link watch and a running check

	// guarded by t.mu
	epoch     uint64
	low       int
	done      bool // this episode had its check
	stopProbe context.CancelFunc
	closed    bool
	calling   uint64 // the goroutine running onResult, or 0
}

// Watch makes a Watcher for a direct route that must carry neededBps in
// direction dir. The caller gives it the route's rate with Report. After two
// slow windows in a row it runs one check of the regular route, which sends
// data, and gives the answer to onResult. That check is slower than Check to say
// no, since a route just below the need may only be starting slowly. A Tester
// runs one such check at a time and at most one a minute. The Watcher switches
// no route itself.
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
	probe := func(ctx context.Context) CheckResult {
		res, _ := t.checkLegacy(ctx, RouteRegular, dir, neededBps) // a failed check is an unknown verdict
		return res
	}
	return t.newWatcher(ctx, cancel, neededBps, t.cfg.Engine.Link(t.cfg.Peer).Epoch, events, probe, onResult)
}

// newWatcher registers a Watcher that reads path changes from events and checks
// the regular route with probe.
func (t *Tester) newWatcher(ctx context.Context, cancel context.CancelFunc, need int64, epoch uint64, events <-chan engine.LinkEvent, probe func(context.Context) CheckResult, onResult func(WatchResult)) (*Watcher, error) {
	w := &Watcher{t: t, need: need, epoch: epoch, probe: probe, onResult: onResult, ctx: ctx, cancel: cancel}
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
					w.moved(ev.Epoch)
				}
			}
		}
	})
	return w, nil
}

// moved starts over on a new direct path, and drops the check of the old one.
func (w *Watcher) moved(epoch uint64) {
	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	if epoch == w.epoch {
		return
	}
	w.epoch, w.low, w.done = epoch, 0, false
	if w.stopProbe != nil {
		w.stopProbe()
	}
}

// Report gives the Watcher the direct route's delivered rate over one window of
// at least a second. continuous says data was waiting for the whole window: a
// window without it says nothing about the path, unless it still reached the
// needed rate.
func (w *Watcher) Report(deliveredBps int64, continuous bool) {
	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	switch {
	case w.closed || w.ctx.Err() != nil:
		return
	case deliveredBps >= w.need:
		w.low, w.done = 0, false
		return
	case !continuous || deliveredBps <= 0:
		w.low = 0
		return
	}
	w.low++
	if w.low < lowWindows || w.done || w.calling != 0 || w.t.probing || time.Now().Before(w.t.quiet) {
		return
	}
	w.done, w.t.probing = true, true
	ctx, stop := context.WithCancel(w.ctx)
	w.stopProbe = stop
	res := WatchResult{DirectBps: deliveredBps, PathEpoch: w.epoch}
	w.wg.Go(func() { w.run(ctx, stop, res) })
}

// run checks the regular route and delivers the answer, unless the Watcher
// closed or the path changed meanwhile. It holds no lock around onResult.
func (w *Watcher) run(ctx context.Context, stop context.CancelFunc, res WatchResult) {
	defer stop()
	res.Regular = w.probe(ctx)
	w.t.mu.Lock()
	w.t.probing, w.t.quiet = false, time.Now().Add(watchCooldown)
	deliver := !w.closed && ctx.Err() == nil
	if deliver {
		w.calling = goroutineID()
	}
	w.t.mu.Unlock()
	if !deliver {
		return
	}
	w.onResult(res)
	w.t.mu.Lock()
	w.calling = 0
	w.t.mu.Unlock()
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
