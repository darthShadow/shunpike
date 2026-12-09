package engine

import (
	"testing"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
)

func newMonitoredEngine(t *testing.T, static bool) *Engine {
	t.Helper()
	e, err := New(t.Context(), Config{PrivateKey: NodePrivateFromBytes(key.NewNode().Raw32()), StaticNetwork: static})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

// TestNetworkChangedDeliversAChange checks that NetworkChanged makes the
// engine's real monitor deliver a change to its callbacks, which is the event
// that drives the engine's own rebind. Linux reads its network state from the
// kernel, so no interface changes here.
func TestNetworkChangedDeliversAChange(t *testing.T) {
	e := newMonitoredEngine(t, false)
	changed := make(chan struct{}, 4)
	unregister := e.monitor.RegisterChangeCallback(func(*netmon.ChangeDelta) { changed <- struct{}{} })
	defer unregister()
	e.NetworkChanged()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("NetworkChanged did not deliver a change to the monitor's callbacks within 5s")
	}
}

func TestNetworkChangedIsSafeWhenIdle(t *testing.T) {
	t.Run("static", func(t *testing.T) {
		newMonitoredEngine(t, true).NetworkChanged()
	})
	t.Run("after Close", func(t *testing.T) {
		e := newMonitoredEngine(t, false)
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		e.NetworkChanged()
	})
}
