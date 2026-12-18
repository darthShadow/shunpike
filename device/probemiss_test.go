package device

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

// A probe that ends with no path clears the Direct reading it began with when the
// miss is final: it was not cancelled, the route is not Local, a credential
// counts, and either its whole wait ran out with the engine up or a udp_blocked
// fact holds. Comparison then no longer shows a Direct reading of a path that is
// gone. Any other end, and a newer reading recorded during the wait, leave it.
func TestAFinalProbeMissClearsTheDirectReading(t *testing.T) {
	cases := []struct {
		name         string
		noCredential bool
		end          func(r *rig, cancel context.CancelFunc)
		wantErr      error
		wantCleared  bool
	}{
		{name: "the whole wait ran out", end: func(r *rig, _ context.CancelFunc) {
			if got := r.c.Status().Engine; got != "active" {
				r.t.Fatalf("engine = %q while the probe waited, want active", got)
			}
			r.step(policy.PathWaitBudget)
		}, wantErr: ErrNotReady, wantCleared: true},
		{name: "udp_blocked holds", end: func(r *rig, _ context.CancelFunc) {
			r.noteUDPBlocked()
		}, wantErr: ErrNotReady, wantCleared: true},
		{name: "a newer Direct reading", end: func(r *rig, _ context.CancelFunc) {
			if err := r.c.RecordReading(r.reading(true, 2000, "h3", "quick", "")); err != nil {
				r.t.Fatal(err)
			}
			r.step(policy.PathWaitBudget)
		}, wantErr: ErrNotReady},
		{name: "the caller cancelled", end: func(r *rig, cancel context.CancelFunc) {
			cancel()
		}, wantErr: context.Canceled},
		{name: "the Local route", end: func(r *rig, _ context.CancelFunc) {
			r.c.SetLocalRoute(true)
		}, wantErr: ErrNotReady},
		{name: "no counting credential", noCredential: true, end: func(r *rig, _ context.CancelFunc) {
			r.step(policy.PathWaitBudget)
		}, wantErr: ErrNotReady},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSearchRig(t)
				if err := r.c.RecordReading(r.reading(true, 1500, "h3", "quick", "")); err != nil {
					t.Fatal(err)
				}
				if cmp := r.c.Comparison(); cmp.Direct == nil {
					t.Fatalf("comparison before the probe = %+v, want a Direct reading", cmp)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				rt := probeRoute("p")
				rt.Wait = true
				done := make(chan probeResult, 1)
				go func() {
					st, err := r.c.StageRoute(ctx, rt)
					done <- probeResult{st, err}
				}()
				r.wantProbeWaiting(done)
				if !tc.noCredential {
					r.credential()
					r.wantProbeWaiting(done)
				}
				tc.end(r, cancel)
				r.wantProbeEnded(done, tc.wantErr)
				cmp := r.c.Comparison()
				switch {
				case tc.wantCleared && cmp.Direct != nil:
					t.Fatalf("the final miss left the Direct reading: %+v", cmp.Direct)
				case !tc.wantCleared && cmp.Direct == nil:
					t.Fatal("the Direct reading was cleared, want it kept")
				}
				if tc.name == "a newer Direct reading" && cmp.Direct.Kbps != 2000 {
					t.Fatalf("the Direct reading = %+v, want the newer 2000 kbps one", cmp.Direct)
				}
			})
		})
	}
}
