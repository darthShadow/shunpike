package device

// The rig starts engines inline by default, so a call there always finds the
// engine's start already done. These tests start the engine on its own goroutine
// and hold the start, as a slow start is on a phone: a wait sleeps while the
// engine is "starting", and a change or a Close can land before it ends.

import (
	"net"
	"slices"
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

// A knob change that arrives while the engine starts reaches that engine.
func TestKnobChangeDuringAStartReachesTheEngine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, gate := newColdRig(t)
		r.c.NoteIntent(IntentCommitted)
		r.wantStarting()
		h := testHost()
		h.ReceiveWindowMiB = 8
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		close(gate)
		synctest.Wait()
		s := r.session(1)
		s.mu.Lock()
		policies := slices.Clone(s.policies)
		s.mu.Unlock()
		if len(policies) != 1 || policies[0].MaxStreamReceiveWindow != 8<<20 {
			t.Fatalf("policies = %+v, want one with an 8 MiB receive window", policies)
		}
	})
}

// Close cancels a start under way, and returns, to every caller, only once that
// start has ended and its engine is closed.
func TestCloseWaitsForAStartUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, gate := newColdRig(t)
		r.mu.Lock()
		r.gateDeaf = true
		r.mu.Unlock()
		r.c.NoteIntent(IntentCommitted)
		r.wantStarting()
		closeClient := func() <-chan struct{} {
			done := make(chan struct{})
			go func() {
				_ = r.c.Close()
				close(done)
			}()
			synctest.Wait()
			return done
		}
		first, second := closeClient(), closeClient()
		for i, done := range []<-chan struct{}{first, second} {
			select {
			case <-done:
				t.Errorf("Close call %d returned with a start under way", i+1)
			default:
			}
		}
		r.mu.Lock()
		ctx := r.startCtx
		r.mu.Unlock()
		if ctx.Err() == nil {
			t.Error("Close left the start under way uncancelled")
		}
		close(gate)
		<-first
		<-second
		if !r.session(1).isClosed() {
			t.Fatal("Close returned with the engine still open")
		}
	})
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
