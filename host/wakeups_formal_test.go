package host

import (
	"context"
	"strconv"
	"testing"
	"testing/synctest"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/internal/wakeuptest"
)

// The replay of the edges of formal/wakeups/WakeupsEdges.tla on this package's waits.

// wakeupSweep is one Coordination whose region holds a stream the directory does not, so each sweep pass reads the
// store once for it, where the pass is held. A change is a device leaving the directory.
type wakeupSweep struct {
	t       *testing.T
	r       *rig
	g       *gate
	cached  []protocol.NodeKey // devices with no stream that the directory still holds
	passing bool
	changes int
	saw     int // the changes before the newest pass started
}

func newWakeupSweep(t *testing.T) wakeuptest.World {
	r := newRig(t)
	other := r.second(false)
	w := &wakeupSweep{t: t, r: r}
	// More devices than any path of the model changes the directory.
	for n, id := range []string{"tablet", "laptop", "desktop", "screen"} {
		p := r.enroll(other, deviceRef(id), byte(n+2))
		requireNoError(t, other.Register(context.Background(), p, registrationOf(p)))
		r.c.ReloadLocal(context.Background(), p.NodeKey)
		if !r.cached(p.NodeKey) {
			t.Fatalf("the directory does not hold %s after a reload", id)
		}
		w.cached = append(w.cached, p.NodeKey)
	}
	r.stream(r.enroll(other, deviceRef("phone"), 1))
	synctest.Wait()
	w.g = r.st.hold("DeviceByNodeKey")
	t.Cleanup(w.g.open)
	return w
}

func (w *wakeupSweep) Do(call string) string {
	switch call {
	case `"SwpChange"`:
		if len(w.cached) == 0 {
			w.t.Fatal("no device is left to leave the directory")
		}
		w.changes++
		w.r.c.InvalidateLocal(w.cached[0])
		w.cached = w.cached[1:]
	case `"SwpEnd"`:
		if w.passing {
			w.passing = false
			w.g.release <- struct{}{}
		}
	default:
		w.t.Fatalf("cannot drive %s", call)
	}
	synctest.Wait()
	select {
	case <-w.g.arrived:
		if w.passing {
			w.t.Fatalf("%s: a second pass started beside one in progress", call)
		}
		w.passing, w.saw = true, w.changes
	default:
	}
	return "-"
}

func (w *wakeupSweep) See() []string {
	where := "idle"
	if w.passing {
		where = "passing"
	}
	return []string{strconv.Quote(where), wakeuptest.Bool(w.saw == w.changes), wakeuptest.Bool(len(w.r.c.sweepWake) > 0)}
}

func TestWakeupsReplay(t *testing.T) {
	wakeuptest.Replay(t, "sweep", `<<"sweep","idle",TRUE,FALSE>>`, []string{`"SwpChange"`, `"SwpEnd"`}, newWakeupSweep)
}
