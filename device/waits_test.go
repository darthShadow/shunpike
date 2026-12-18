package device

// These tests run the real Client over the rig's fake engines inside a
// testing/synctest bubble, with wait budgets that are real timeouts on the
// bubble's clock: the plain rig's budget hook ignores the length it is given, so
// a 3 s wait and an 8 s wait look the same there. The tests share process-wide
// state (the gateway's listener hook, the platform), so none runs in parallel.

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/memnet"

	"github.com/darthShadow/shunpike/device/internal/gateway"
)

// bubbleBudget is a wait budget that ends after d on the bubble's clock.
func bubbleBudget(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}

// A probe that waits for a path gets policy.PathWaitBudget, 8 s, from its call:
// a path that is ready 6 s after the call still stages the probe.
func TestProbeWaitsThePathWaitBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		restore := gateway.SetListenerForTest(func() (net.Listener, error) { return memnet.Listen("127.0.0.1:8080"), nil })
		t.Cleanup(restore)
		r := newRig(t, func(o *clientOptions) { o.budget = bubbleBudget })
		r.startReady = false
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		rt := probeRoute("p")
		rt.Wait = true
		type staged struct {
			st  *Staged
			err error
		}
		done := make(chan staged, 1)
		go func() {
			st, err := r.c.StageRoute(context.Background(), rt)
			done <- staged{st, err}
		}()
		time.Sleep(6 * time.Second)
		r.session(1).makeReady()
		synctest.Wait()
		select {
		case got := <-done:
			if got.err != nil {
				t.Fatalf("the probe gave up before the path was ready at 6 s: %v", got.err)
			}
			got.st.Discard()
		default:
			t.Fatal("the probe was still waiting after the path was ready")
		}
	})
}

// The UDP probe delay counts from the engine's first coordination success, not
// from the engine's spawn: coordination that succeeds at 4 s, later than the 3 s
// delay, still gets its STUN probe, and a silent network writes udp_blocked.
func TestUDPBlockedAfterSlowCoordination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(o *clientOptions) { o.budget = bubbleBudget })
		r.startReady = false
		r.blocked = true
		r.coordDelay = 4 * time.Second
		h := testHost()
		h.STUNServers = []string{"stun.test:3478"}
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		r.credential()
		// Coordination succeeds at 4 s, the delay ends at 7 s, and the probe's answer
		// is at once.
		time.Sleep(8 * time.Second)
		synctest.Wait()
		if !hasFact(r.c.Status(), "udp_blocked") {
			t.Fatalf("a UDP-silent network with coordination up at 4 s wrote no udp_blocked: %+v", r.c.Status())
		}
		r.mu.Lock()
		probes := r.probes
		r.mu.Unlock()
		if probes != 1 {
			t.Fatalf("STUN probes = %d, want 1", probes)
		}
	})
}
