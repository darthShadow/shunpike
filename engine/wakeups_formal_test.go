package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/internal/wakeuptest"
)

// The replay of the edges of formal/wakeups/WakeupsEdges.tla on this package's waits.

// wakeupDials is one engine with a peer whose relayed data is denied, and two dials to it.
type wakeupDials struct {
	t     *testing.T
	e     *Engine
	k     key.NodePublic
	disco key.DiscoPublic
	dial  [2]chan struct{} // the channel reserveDial gave, nil with no dial
}

func newWakeupDials(t *testing.T) wakeuptest.World {
	e, k := linkEngine(t)
	return &wakeupDials{t: t, e: e, k: k, disco: e.peer(k).DiscoKey()}
}

// publish is magicsock publishing addr for the peer, or a clear for an empty addr.
func (w *wakeupDials) publish(addr netip.AddrPort) {
	var p magicsock.DirectPath
	if addr.IsValid() {
		p = magicsock.DirectPath{Addr: addr, Disco: w.disco, ValidUntil: mono.Now().Add(time.Minute), Changed: true}
	}
	w.e.directPathPublished(w.k, p)
}

func (w *wakeupDials) stored() (netip.AddrPort, bool) {
	w.e.mu.RLock()
	defer w.e.mu.RUnlock()
	r, ok := w.e.paths[w.k]
	return r.addr, ok
}

func (w *wakeupDials) present() bool { return w.e.peer(w.k).Valid() }

func (w *wakeupDials) Do(call string) string {
	name, actor, _ := strings.Cut(call, ",")
	i := 0
	if actor != "" {
		i = int(actor[0] - '1')
	}
	switch strings.Trim(name, `"`) {
	case "StoReserve":
		if w.dial[i] != nil {
			return "-"
		}
		_, slot, stored, err := w.e.reserveDial(w.k)
		if errors.Is(err, ErrNoLease) {
			return "refused"
		}
		if err != nil || stored == nil {
			w.t.Fatalf("%s: reserveDial gives channel %v and error %v", call, stored, err)
		}
		slot.release()
		w.dial[i] = stored
	case "StoStore":
		addr := netip.MustParseAddrPort(linkAddrA)
		if old, ok := w.stored(); ok && old == addr {
			addr = netip.MustParseAddrPort(linkAddrB)
		}
		w.publish(addr)
	case "StoRenew":
		if old, ok := w.stored(); ok {
			w.publish(old)
		}
	case "StoClear":
		w.publish(netip.AddrPort{})
	case "StoTake":
		select {
		case <-w.dial[i]:
			return "value"
		default:
			return "nothing"
		}
	case "StoStop":
		if w.dial[i] != nil {
			w.e.stopAwaiting(w.k, w.dial[i])
			w.dial[i] = nil
		}
	case "StoLeave":
		if err := w.e.SetPeers(nil); err != nil {
			w.t.Fatal(err)
		}
	case "StoJoin":
		if !w.present() {
			rejoin(w.t, w.e, w.k, w.disco)
		}
	default:
		w.t.Fatalf("cannot drive %s", call)
	}
	return "-"
}

func (w *wakeupDials) See() []string {
	var reg, val []string
	for _, stored := range w.dial {
		state := "off"
		if stored != nil {
			state = "left"
			w.e.mu.RLock()
			if pl := w.e.links.peers[w.k]; pl != nil {
				if _, ok := pl.dials[stored]; ok {
					state = "on"
				}
			}
			w.e.mu.RUnlock()
		}
		reg, val = append(reg, strconv.Quote(state)), append(val, wakeuptest.Bool(len(stored) > 0))
	}
	_, path := w.stored()
	return []string{wakeuptest.Seq(reg...), wakeuptest.Seq(val...), wakeuptest.Bool(path), wakeuptest.Bool(w.present())}
}

// wakeupWatch is one engine with two peers that may be reached through a relay and no direct path, so its watcher reads
// magicsock's status for each event, where the read is held. A mark fills a channel of the test's own and the watcher
// waits on another, so a mark reaches it only at LnkWake. The reader waits only during LnkRecv.
type wakeupWatch struct {
	t           *testing.T
	e           *Engine
	peers       [2]key.NodePublic // in the order the watcher takes them
	events      <-chan LinkEvent
	watcher     *linkWatcher
	gate, marks chan struct{}
	release     chan struct{}
	reading     atomic.Bool
	cancel      context.CancelFunc
}

func newWakeupWatch(t *testing.T) wakeuptest.World {
	e, keys := linkEngineN(t, 2)
	slices.SortFunc(keys, func(a, b key.NodePublic) int {
		if a.Less(b) {
			return -1
		}
		return 1
	})
	e.config.RelayedDataAllowed = func(protocol.NodeKey) bool { return true }
	w := &wakeupWatch{t: t, e: e, peers: [2]key.NodePublic(keys), marks: make(chan struct{}, 1), release: make(chan struct{})}
	quit := make(chan struct{})
	e.disco.(*confirmationDisco).status = func(*ipnstate.StatusBuilder) {
		w.reading.Store(true)
		defer w.reading.Store(false)
		select {
		case <-w.release:
		case <-quit:
		}
	}
	var ctx context.Context
	ctx, w.cancel = context.WithCancel(context.Background())
	w.events = e.WatchLinks(ctx)
	synctest.Wait()
	for watcher := range e.links.watchers {
		w.watcher, w.gate = watcher, watcher.wake
	}
	t.Cleanup(func() {
		w.cancel()
		close(quit)
		for range w.events {
		}
	})
	return w
}

// aim makes ch the watcher's wake channel: what a mark fills, and what the watcher's next wait reads.
func (w *wakeupWatch) aim(ch chan struct{}) {
	w.e.mu.Lock()
	defer w.e.mu.Unlock()
	w.watcher.wake = ch
}

func (w *wakeupWatch) epoch(k key.NodePublic) uint64 {
	w.e.mu.RLock()
	defer w.e.mu.RUnlock()
	if pl := w.e.links.peers[k]; pl != nil {
		return pl.epoch
	}
	return 0
}

// marked returns whether the watcher is still registered and, if it is, which peers it has marked.
func (w *wakeupWatch) marked() (watching bool, dirty [2]bool) {
	w.e.mu.RLock()
	defer w.e.mu.RUnlock()
	if _, watching = w.e.links.watchers[w.watcher]; watching {
		for i, k := range w.peers {
			_, dirty[i] = w.watcher.dirty[k]
		}
	}
	return watching, dirty
}

func (w *wakeupWatch) Do(call string) string {
	name, actor, _ := strings.Cut(call, ",")
	watching, _ := w.marked()
	switch strings.Trim(name, `"`) {
	case "LnkChange":
		// A record that has already lapsed advances the epoch and leaves the path to the status read.
		w.aim(w.marks)
		linkPush(w.e, w.peers[actor[0]-'1'], linkAddrA, -time.Second, false)
		w.aim(w.gate)
	case "LnkWake":
		if watching && !w.reading.Load() && len(w.marks) > 0 {
			<-w.marks
			w.gate <- struct{}{}
		}
	case "LnkRead":
		if w.reading.Load() {
			w.release <- struct{}{}
		}
	case "LnkRecv":
		outcome := "nothing"
		select {
		case ev, ok := <-w.events:
			if !ok {
				outcome = "closed"
				break
			}
			i := slices.Index(w.peers[:], nodePublic(ev.Peer))
			outcome = "stale"
			if ev.Epoch == w.epoch(w.peers[i]) {
				outcome = "current"
			}
			outcome += strconv.Itoa(i + 1)
		default:
		}
		synctest.Wait()
		return outcome
	case "LnkCancel":
		if !w.reading.Load() {
			w.cancel()
		}
	case "LnkClose":
		if !w.reading.Load() {
			w.e.cancel()
		}
	default:
		w.t.Fatalf("cannot drive %s", call)
	}
	synctest.Wait()
	return "-"
}

func (w *wakeupWatch) See() []string {
	watching, dirty := w.marked()
	return []string{
		wakeuptest.Bool(w.reading.Load()),
		wakeuptest.Bool(!watching),
		wakeuptest.Seq(wakeuptest.Bool(dirty[0]), wakeuptest.Bool(dirty[1])),
		wakeuptest.Bool(watching && len(w.marks) > 0),
	}
}

// wakeupLoopContext holds the goroutine that calls Done, here the expiry loop as it enters its wait, until the test
// resumes it. The loop reads its signal channel only after Done returns.
type wakeupLoopContext struct {
	context.Context
	free, parked atomic.Bool
	resume       chan struct{}
}

func (c *wakeupLoopContext) Done() <-chan struct{} {
	if !c.free.Load() {
		c.parked.Store(true)
		<-c.resume
		c.parked.Store(false)
	}
	return c.Context.Done()
}

// wakeupLeases is one engine whose expiry loop runs over the leases of two peers, one unit of time a minute. The loop is
// held as it enters its wait and as its timer fires. A write's signal is kept from the loop until LeaseSignal.
type wakeupLeases struct {
	t     *testing.T
	e     *Engine
	peers [2]Peer
	loop  *wakeupLoopContext
	fire  chan struct{}
	fired atomic.Bool // the loop's timer fired, and it has not taken the apply lock
	// owed takes the signal of a write whose writer still holds the apply lock, nil with no such write.
	owed chan struct{}
}

func newWakeupLeases(t *testing.T) wakeuptest.World {
	e, keys := confirmationEngine(2)
	ctx, cancel := context.WithCancel(context.Background())
	w := &wakeupLeases{t: t, e: e, loop: &wakeupLoopContext{Context: ctx, resume: make(chan struct{})}, fire: make(chan struct{})}
	e.ctx, e.cancel = w.loop, cancel
	for i, k := range keys {
		w.peers[i] = e.peerConfig[k]
	}
	w.set(nil)
	// The loop starts with no signal pending. A receive that blocked would stop the replay before it compared anything.
	select {
	case <-e.leaseChanged:
	default:
	}
	e.timerWake = func() {
		w.fired.Store(true)
		<-w.fire
		w.fired.Store(false)
	}
	e.workers.Go(e.expiryLoop)
	synctest.Wait()
	w.Do(`"LeaseWait"`)
	t.Cleanup(func() {
		w.loop.free.Store(true)
		close(w.loop.resume)
		close(w.fire)
		e.cancel()
		e.workers.Wait()
	})
	return w
}

func (w *wakeupLeases) set(peers []Peer) {
	if err := w.e.SetPeers(peers); err != nil {
		w.t.Fatal(err)
	}
}

// held returns the lease the engine holds for peer i.
func (w *wakeupLeases) held(i int) (Peer, bool) {
	w.e.mu.RLock()
	defer w.e.mu.RUnlock()
	p, ok := w.e.peerConfig[nodePublic(w.peers[i].NodeKey)]
	return p, ok
}

// write gives SetPeers the other peer's held lease and, with units above zero, one of that length for peer i. The
// engine's signal for it goes to a channel the loop does not read.
func (w *wakeupLeases) write(i, units int) {
	var next []Peer
	if p, ok := w.held(1 - i); ok {
		next = append(next, p)
	}
	if units > 0 {
		p := w.peers[i]
		p.Expires = time.Now().Add(time.Duration(units) * time.Minute)
		next = append(next, p)
	}
	signals := w.e.leaseChanged
	w.owed = make(chan struct{}, 1)
	w.e.leaseChanged = w.owed
	w.set(next)
	w.e.leaseChanged = signals
}

// wait lets the loop enter its wait. It waits on a new signal channel, so that a timer already due fires whether or not
// a signal is pending. A pending signal then moves to that channel, where a loop that is still waiting takes it.
func (w *wakeupLeases) wait() {
	old := w.e.leaseChanged
	w.e.leaseChanged = make(chan struct{}, 1)
	w.loop.resume <- struct{}{}
	synctest.Wait()
	select {
	case <-old:
		w.e.leaseChanged <- struct{}{}
	default:
	}
}

func (w *wakeupLeases) Do(call string) string {
	parts := strings.Split(call, ",")
	switch name := strings.Trim(parts[0], `"`); name {
	case "LeaseSet", "LeaseDrop":
		if w.owed == nil {
			units := 0
			if name == "LeaseSet" {
				units = int(parts[2][0] - '0')
			}
			w.write(int(parts[1][0]-'1'), units)
		}
	case "LeaseSignal":
		select {
		case <-w.owed:
			signal(w.e.leaseChanged)
		default:
		}
		w.owed = nil
	case "LeaseWait":
		if w.loop.parked.Load() {
			w.wait()
		}
	case "LeaseExpire":
		if w.fired.Load() && w.owed == nil {
			w.fire <- struct{}{}
		}
	case "LeaseTick":
		time.Sleep(time.Minute)
	default:
		w.t.Fatalf("cannot drive %s", call)
	}
	synctest.Wait()
	return "-"
}

func (w *wakeupLeases) See() []string {
	var held, left []string
	for i := range w.peers {
		p, ok := w.held(i)
		units := 0
		if ok {
			units = max(0, int(time.Until(p.Expires)/time.Minute))
		}
		held, left = append(held, wakeuptest.Bool(ok)), append(left, strconv.Itoa(units))
	}
	at := "wait"
	switch {
	case w.loop.parked.Load():
		at = "read"
	case w.fired.Load():
		at = "fired"
	}
	return []string{
		wakeuptest.Seq(held...), wakeuptest.Seq(left...), strconv.Quote(at),
		wakeuptest.Bool(len(w.e.leaseChanged) > 0), wakeuptest.Bool(w.owed != nil),
	}
}

func TestWakeupsReplay(t *testing.T) {
	wakeuptest.Fields(t, reflect.TypeFor[linkState](), "next", "peers", "watchers")
	wakeuptest.Fields(t, reflect.TypeFor[peerLink](), "epoch", "epochStart", "cause", "refused", "dials")
	wakeuptest.Fields(t, reflect.TypeFor[linkWatcher](), "dirty", "wake")
	t.Run("dials", func(t *testing.T) {
		calls := []string{`"StoStore"`, `"StoRenew"`, `"StoClear"`, `"StoLeave"`, `"StoJoin"`}
		for _, dial := range []string{"1", "2"} {
			calls = append(calls, `"StoReserve",`+dial, `"StoTake",`+dial, `"StoStop",`+dial)
		}
		wakeuptest.Replay(t, "store", `<<"store",<<"off","off">>,<<FALSE,FALSE>>,FALSE,TRUE,<<FALSE,FALSE>>>>`, calls, newWakeupDials)
	})
	t.Run("watcher", func(t *testing.T) {
		const initial = `<<"link",FALSE,FALSE,<<FALSE,FALSE>>,FALSE,"idle",0,<<FALSE,FALSE>>,TRUE,<<TRUE,TRUE>>>>`
		wakeuptest.Replay(t, "link", initial,
			[]string{`"LnkChange",1`, `"LnkChange",2`, `"LnkWake"`, `"LnkRead"`, `"LnkRecv"`, `"LnkCancel"`, `"LnkClose"`},
			newWakeupWatch)
		// A change that races delivery: the reader takes the older event first, then the latest state.
		outcomes, _ := wakeuptest.Walk(t, "link", initial, newWakeupWatch,
			`"LnkChange",1`, `"LnkWake"`, `"LnkRead"`, `"LnkChange",1`, `"LnkRecv"`, `"LnkRead"`, `"LnkRecv"`)
		if first, last := outcomes[4], outcomes[6]; first != "stale1" || last != "current1" {
			t.Fatalf("a change racing delivery gave the reader %s and then %s, want stale1 and then current1", first, last)
		}
	})
	t.Run("expiry", func(t *testing.T) {
		const initial = `<<"expiry",<<FALSE,FALSE>>,<<0,0>>,"wait",FALSE,FALSE,3>>`
		wakeuptest.Replay(t, "expiry", initial,
			[]string{`"LeaseSet",1,1`, `"LeaseSet",1,2`, `"LeaseSet",2,1`, `"LeaseSet",2,2`, `"LeaseDrop",1`, `"LeaseDrop",2`,
				`"LeaseSignal"`, `"LeaseWait"`, `"LeaseExpire"`, `"LeaseTick"`},
			newWakeupLeases)
		for _, walk := range []struct {
			name, held string
			calls      []string
		}{
			{"a shortened lease ends at its new deadline", "<<FALSE,FALSE>>", []string{
				`"LeaseSet",1,2`, `"LeaseSignal"`, `"LeaseWait"`, `"LeaseSet",1,1`, `"LeaseSignal"`, `"LeaseWait"`,
				`"LeaseTick"`, `"LeaseExpire"`,
			}},
			{"a renewal under way when the old deadline fires is kept", "<<TRUE,FALSE>>", []string{
				`"LeaseSet",1,1`, `"LeaseSignal"`, `"LeaseWait"`, `"LeaseSet",1,2`, `"LeaseTick"`, `"LeaseExpire"`,
				`"LeaseSignal"`, `"LeaseExpire"`,
			}},
			{"a lease that lapses during another peer's write is removed after it", "<<FALSE,TRUE>>", []string{
				`"LeaseSet",1,1`, `"LeaseSignal"`, `"LeaseWait"`, `"LeaseSet",2,2`, `"LeaseTick"`, `"LeaseExpire"`,
				`"LeaseSignal"`, `"LeaseExpire"`,
			}},
		} {
			if _, last := wakeuptest.Walk(t, "expiry", initial, newWakeupLeases, walk.calls...); last[0] != walk.held {
				t.Errorf("%s: the engine holds %s, want %s", walk.name, last[0], walk.held)
			}
		}
	})
}
