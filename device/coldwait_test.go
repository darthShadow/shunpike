package device

// The rig starts engines inline by default, so a wait there always finds the
// engine's start already done. These tests start the engine on its own goroutine
// and hold the start, as a slow start is on a phone: the wait sleeps while the
// engine is "starting", and a change that leaves Status as it was (a suspension,
// the end of a stage) must still end it.

import (
	"net"
	"testing"
	"testing/synctest"

	"tailscale.com/net/memnet"

	"github.com/darthShadow/shunpike/device/internal/gateway"
)

// newColdRig is a Client in a bubble whose engine start is held until the test
// closes the returned gate, which it must do before the test ends.
func newColdRig(t *testing.T) (*rig, chan struct{}) {
	t.Helper()
	restore := gateway.SetListenerForTest(func() (net.Listener, error) { return memnet.Listen("127.0.0.1:8080"), nil })
	t.Cleanup(restore)
	r := newRig(t, func(o *clientOptions) { o.budget = bubbleBudget; o.inline = false })
	r.startReady = false
	gate := make(chan struct{})
	r.mu.Lock()
	r.gate = gate
	r.mu.Unlock()
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	return r, gate
}

// wantStarting fails the test unless the engine is starting, and so Status has
// published that.
func (r *rig) wantStarting() {
	r.t.Helper()
	synctest.Wait()
	if got := r.c.Status().Engine; got != "starting" {
		r.t.Fatalf("engine = %q, want starting", got)
	}
}

// A wait that sleeps through an engine start ends within one tick of a
// suspension, and a probe's within one tick of the end of its stage.
func TestColdStartWaitsEndOnSuspensionAndTheEndOfTheStage(t *testing.T) {
	suspend := func(*rig) { SetPlatform(Platform{Foreground: false}) }
	t.Run("a strict start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, gate := newColdRig(t)
			defer close(gate)
			r.c.SetStrict(true)
			done := r.advise()
			r.credential()
			r.wantStarting()
			r.wantAdviseWaiting(done)
			suspend(r)
			r.step(tickEvery)
			r.wantAdviseReturned(done)
		})
	})
	t.Run("a probe and a suspension", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, gate := newColdRig(t)
			defer close(gate)
			done := r.startProbe("p")
			r.wantStarting()
			r.wantProbeWaiting(done)
			suspend(r)
			r.step(tickEvery)
			r.wantProbeEnded(done, ErrNotReady)
		})
	})
	t.Run("a probe and a change of host identity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, gate := newColdRig(t)
			defer close(gate)
			done := r.startProbe("p")
			r.wantStarting()
			r.wantProbeWaiting(done)
			h := testHost()
			h.NodeKey[0] = 2
			if err := r.c.SetHost(h); err != nil {
				t.Fatal(err)
			}
			r.step(tickEvery)
			r.wantProbeEnded(done, ErrNotReady)
		})
	})
}
