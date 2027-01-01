package server

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/internal/wakeuptest"
)

// The replay of the edges of formal/wakeups/WakeupsEdges.tla on this package's waits.

type wakeupWaiterKey struct{}

// wakeupStore holds a held request at its read of the confirmations, the last store read of a view, so a write can
// land between the request's read and its sleep.
type wakeupStore struct{ Store }

func (s wakeupStore) Confirmations(ctx context.Context, ref DeviceRef, now time.Time) (map[string]protocol.Confirmation, error) {
	m, err := s.Store.Confirmations(ctx, ref, now)
	if w, ok := ctx.Value(wakeupWaiterKey{}).(*wakeupWaiter); ok {
		w.views++
		w.saw = w.world.writes
		w.gated.Store(true)
		defer w.gated.Store(false)
		select {
		case <-w.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return m, err
}

type wakeupWaiter struct {
	world   *wakeupNetmap
	release chan struct{}
	gated   atomic.Bool
	views   int // of the request in flight that reached the gate
	saw     int // the writes before its latest view
	version string
	done    <-chan netmapResult
	cancel  context.CancelFunc
}

// wakeupNetmap is one Server with two requests of one device.
type wakeupNetmap struct {
	t       *testing.T
	s       *Server
	p       Principal
	host    HostEntry
	writes  int
	waiters [2]*wakeupWaiter
}

func newWakeupNetmap(t *testing.T) wakeuptest.World {
	mem := NewMemoryStore()
	w := &wakeupNetmap{t: t, s: newTestServer(t, wakeupStore{mem}, Options{})}
	now := time.Now()
	w.p = enroll(t, w.s, "acct", 1, now.Add(time.Hour))
	w.host = addHost(t, mem, 2, now.Add(time.Hour), now)
	for i := range w.waiters {
		w.waiters[i] = &wakeupWaiter{world: w, release: make(chan struct{}), version: w.version()}
	}
	t.Cleanup(func() {
		for _, a := range w.waiters {
			if a.cancel != nil {
				a.cancel()
			}
		}
		synctest.Wait()
	})
	return w
}

// version is the store's netmap version now, read without watching or waiting.
func (w *wakeupNetmap) version() string {
	m, err := w.s.view(context.Background(), w.p)
	requireNoError(w.t, err)
	return m.Version
}

func (w *wakeupNetmap) Do(call string) string {
	name, actor, _ := strings.Cut(call, ",")
	name = strings.Trim(name, `"`)
	var a *wakeupWaiter
	if actor != "" {
		a = w.waiters[actor[0]-'1']
	}
	switch name {
	case "NetAsk":
		if a.done == nil {
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), wakeupWaiterKey{}, a))
			a.views, a.cancel = 0, cancel
			a.done = holdNetmap(w.s, ctx, w.p, a.version)
		}
	case "NetGo", "NetFinish":
		// The first view of a request is NetGo's to judge, the second is NetFinish's to return.
		views := map[string]int{"NetGo": 1, "NetFinish": 2}[name]
		if a.gated.Load() && a.views == views {
			a.release <- struct{}{}
		}
	case "NetCancel":
		if a.done != nil && !a.gated.Load() {
			a.cancel()
		}
	case "NetWrite":
		w.writes++
		w.host.Endpoints = []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 2}), uint16(2000+w.writes))}
		requireNoError(w.t, w.s.o.Store.PutHost(context.Background(), w.host, hostOwner(w.host.Label), time.Now()))
	case "NetWake":
		w.s.Wake(w.p.Ref)
	default:
		w.t.Fatalf("cannot drive %s", call)
	}
	synctest.Wait()
	for _, a := range w.waiters {
		select {
		case r := <-a.done:
			switch {
			case r.err == nil:
				a.version = r.m.Version
			case name != "NetCancel" || !errors.Is(r.err, context.Canceled):
				w.t.Fatalf("%s: the request failed: %v", call, r.err)
			}
			a.done = nil
		default:
		}
	}
	return "-"
}

func (w *wakeupNetmap) See() []string {
	var pc, current []string
	now, pending := w.version(), 0
	for _, a := range w.waiters {
		where, cur := "idle", a.version == now
		if a.done != nil {
			pending++
			cur = a.saw == w.writes
			switch {
			case !a.gated.Load():
				where = "asleep"
			case a.views == 1:
				where = "held"
			default:
				where = "again"
			}
		}
		pc, current = append(pc, strconv.Quote(where)), append(current, wakeuptest.Bool(cur))
	}
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	if pending == 0 && len(w.s.waiters) != 0 {
		w.t.Fatalf("no request is in flight, and the server still holds %d waiter entries", len(w.s.waiters))
	}
	return []string{wakeuptest.Seq(pc...), wakeuptest.Seq(current...)}
}

func TestWakeupsReplay(t *testing.T) {
	wakeuptest.Fields(t, reflect.TypeFor[Server](), "o", "mu", "waiters", "confirmationMu")
	wakeuptest.Fields(t, reflect.TypeFor[netmapWaiters](), "changed", "readers")
	wakeuptest.Replay(t, "netmap", `<<"netmap",<<"idle","idle">>,<<TRUE,TRUE>>,<<FALSE,FALSE>>,<<FALSE,FALSE>>,FALSE>>`,
		[]string{`"NetAsk",1`, `"NetAsk",2`, `"NetGo",1`, `"NetGo",2`, `"NetFinish",1`, `"NetFinish",2`,
			`"NetCancel",1`, `"NetCancel",2`, `"NetWrite"`, `"NetWake"`}, newWakeupNetmap)
}
