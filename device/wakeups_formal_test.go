package device

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/darthShadow/shunpike/internal/wakeuptest"
)

// The replay of the edges of formal/wakeups/WakeupsEdges.tla on this package's waits.

type wakeupResult struct {
	gen int64
	err error
}

type wakeupWaiter struct {
	after  int64
	done   chan wakeupResult // nil with no call in flight
	cancel context.CancelFunc
}

// wakeupChange is one Client with two callers of WaitChange.
type wakeupChange struct {
	t       *testing.T
	c       *Client
	local   bool
	waiters [2]wakeupWaiter
}

func newWakeupChange(t *testing.T) wakeuptest.World {
	t.Cleanup(resetPlatform)
	c, err := newClient(Config{}, clientOptions{noTick: true})
	if err != nil {
		t.Fatal(err)
	}
	w := &wakeupChange{t: t, c: c}
	for i := range w.waiters {
		w.waiters[i].after, _ = w.generation()
	}
	t.Cleanup(func() {
		for _, a := range w.waiters {
			if a.cancel != nil {
				a.cancel()
			}
		}
		synctest.Wait()
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return w
}

func (w *wakeupChange) generation() (int64, bool) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	return w.c.gen, w.c.closed
}

// returned takes the result of a's call, if it has returned.
func (a *wakeupWaiter) returned() (wakeupResult, bool) {
	select {
	case r := <-a.done:
		a.done = nil
		if r.err == nil {
			a.after = r.gen
		}
		return r, true
	default:
		return wakeupResult{}, false
	}
}

// collect takes every call that has returned, each of which must have returned with want.
func (w *wakeupChange) collect(call string, want error) {
	for i := range w.waiters {
		if r, ok := w.waiters[i].returned(); ok && !errors.Is(r.err, want) {
			w.t.Fatalf("%s: WaitChange returned %v, want %v", call, r.err, want)
		}
	}
}

func (w *wakeupChange) Do(call string) string {
	name, actor, _ := strings.Cut(call, ",")
	var a *wakeupWaiter
	if actor != "" {
		a = &w.waiters[actor[0]-'1']
	}
	switch strings.Trim(name, `"`) {
	case "ChgCall":
		if a.done != nil {
			return "-"
		}
		ctx, cancel := context.WithCancel(context.Background())
		done, after := make(chan wakeupResult, 1), a.after
		a.done, a.cancel = done, cancel
		go func() {
			gen, err := w.c.WaitChange(ctx, after)
			done <- wakeupResult{gen, err}
		}()
		synctest.Wait()
		r, ok := a.returned()
		switch {
		case !ok:
			return "sleeps"
		case errors.Is(r.err, ErrClosed):
			return "closed"
		case r.err != nil:
			w.t.Fatalf("%s: %v", call, r.err)
		}
		return "new"
	case "ChgChange":
		w.local = !w.local
		w.c.SetLocalRoute(w.local)
		synctest.Wait()
		w.collect(call, nil)
	case "ChgCancel":
		if a.done != nil {
			a.cancel()
			synctest.Wait()
			w.collect(call, context.Canceled)
		}
	case "ChgClose":
		if err := w.c.Close(); err != nil {
			w.t.Fatal(err)
		}
		synctest.Wait()
		w.collect(call, ErrClosed)
	default:
		w.t.Fatalf("cannot drive %s", call)
	}
	return "-"
}

func (w *wakeupChange) See() []string {
	gen, closed := w.generation()
	var pc, current []string
	for _, a := range w.waiters {
		where := "idle"
		if a.done != nil {
			where = "asleep"
		}
		pc, current = append(pc, strconv.Quote(where)), append(current, wakeuptest.Bool(a.after == gen))
	}
	return []string{wakeuptest.Seq(pc...), wakeuptest.Seq(current...), wakeuptest.Bool(closed)}
}

func TestWakeupsReplay(t *testing.T) {
	wakeuptest.Replay(t, "change", `<<"change",<<"idle","idle">>,<<TRUE,TRUE>>,FALSE>>`,
		[]string{`"ChgCall",1`, `"ChgCall",2`, `"ChgChange"`, `"ChgCancel",1`, `"ChgCancel",2`, `"ChgClose"`}, newWakeupChange)
}
