package device

// A wait that calls Ready ends within one tick of the change that makes it
// pointless, and rides out an engine restart. Each case runs in a bubble whose
// budgets are real timeouts, so a wait that fails to notice a flip is still
// waiting after the flip, not ended by a budget the rig ignores.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

// advise starts Advise on its own goroutine and lets it run until it blocks or
// returns.
func (r *rig) advise() <-chan Advice {
	done := make(chan Advice, 1)
	go func() { done <- r.c.Advise(context.Background()) }()
	synctest.Wait()
	return done
}

// wantAdviseWaiting fails the test if Advise has returned.
func (r *rig) wantAdviseWaiting(done <-chan Advice) {
	r.t.Helper()
	synctest.Wait()
	select {
	case a := <-done:
		r.t.Fatalf("%v in, Advise returned %+v, want it waiting", r.now().Sub(rigStart), a)
	default:
	}
}

// wantAdviseReturned fails the test if Advise is still waiting, and returns its
// answer.
func (r *rig) wantAdviseReturned(done <-chan Advice) Advice {
	r.t.Helper()
	synctest.Wait()
	select {
	case a := <-done:
		return a
	default:
		r.t.Fatalf("%v in, Advise is still waiting", r.now().Sub(rigStart))
		return Advice{}
	}
}

// wantProbeWaiting fails the test if the probe has returned.
func (r *rig) wantProbeWaiting(done <-chan probeResult) {
	r.t.Helper()
	synctest.Wait()
	select {
	case got := <-done:
		r.t.Fatalf("%v in, the probe returned %v, want it waiting", r.now().Sub(rigStart), got.err)
	default:
	}
}

// wantProbeEnded fails the test unless the probe has returned want.
func (r *rig) wantProbeEnded(done <-chan probeResult, want error) {
	r.t.Helper()
	synctest.Wait()
	select {
	case got := <-done:
		if got.st != nil {
			got.st.Discard()
		}
		if !errors.Is(got.err, want) {
			r.t.Fatalf("%v in, the probe returned %v, want %v", r.now().Sub(rigStart), got.err, want)
		}
	default:
		r.t.Fatalf("%v in, the probe is still waiting, want it ended with %v", r.now().Sub(rigStart), want)
	}
}

// noteUDPBlocked writes the udp_blocked fact on the Client's epoch, as the UDP
// watch does.
func (r *rig) noteUDPBlocked() {
	r.c.mu.Lock()
	r.c.state.Note(r.c.state.Epoch(), policy.UDPBlocked, r.now())
	r.c.settleLocked()
	r.c.mu.Unlock()
}

// A strict start, a probe and a listed reopen each end as soon as the change
// that makes their wait pointless lands, without waiting for their budget.
func TestWaitsEndOnAFlip(t *testing.T) {
	type flip struct {
		name  string
		apply func(*rig)
	}
	local := flip{"the Local route", func(r *rig) { r.c.SetLocalRoute(true) }}
	lost := flip{"a lost host", func(r *rig) {
		if err := r.c.SetHost(Host{}); err != nil {
			r.t.Fatal(err)
		}
	}}
	blocked := flip{"a live udp_blocked", (*rig).noteUDPBlocked}
	suspended := flip{"suspension", func(*rig) { SetPlatform(Platform{Foreground: false}) }}
	closed := flip{"close", func(r *rig) { _ = r.c.Close() }}
	strict := flip{"a strict change", func(r *rig) { r.c.SetStrict(true) }}

	t.Run("a strict start", func(t *testing.T) {
		flips := []flip{local, lost, {"a change of strict mode", func(r *rig) { r.c.SetStrict(false) }}, blocked, suspended, closed}
		for _, f := range flips {
			t.Run(f.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := newSearchRig(t)
					r.c.SetStrict(true)
					done := r.advise()
					r.credential()
					r.wantAdviseWaiting(done)
					f.apply(r)
					r.wantAdviseReturned(done)
				})
			})
		}
	})

	t.Run("a probe", func(t *testing.T) {
		refused := flip{"a refusal", func(r *rig) {
			if err := r.c.RefuseCredential(r.find(ActionCredential)[0].RequestID, "device_limit"); err != nil {
				r.t.Fatal(err)
			}
		}}
		for _, f := range []flip{local, lost, refused, blocked, suspended, closed, strict} {
			t.Run(f.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := newSearchRig(t)
					done := r.startProbe("p")
					r.wantProbeWaiting(done)
					f.apply(r)
					want := ErrNotReady
					if f.name == "close" {
						want = ErrClosed
					}
					r.wantProbeEnded(done, want)
				})
			})
		}
	})

	t.Run("a listed reopen", func(t *testing.T) {
		dismissed := flip{"a dismissed plan", func(r *rig) {
			if err := r.c.DismissAction(r.find(ActionReopen)[0].ID, "a"); err != nil {
				r.t.Fatal(err)
			}
		}}
		for _, f := range []flip{dismissed, lost, local, strict} {
			t.Run(f.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := newSearchRig(t)
					done := r.startListedReopen(func() {})
					f.apply(r)
					r.wantReopenEnded(done)
				})
			})
		}
		// A strict change that leaves Status as it was ends the wait too: the reopen
		// began on Local with strict mode on, no ticket counts and an enrollment
		// back-off holds, so turning strict off changes nothing Status shows.
		t.Run("a strict change that leaves Status as it was", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSearchRig(t)
				// The flip wakes the reopen, which then drops its entry from the reopen
				// request and so changes Status itself. A wait releases its budget before
				// that, so holding the release shows Status as the flip alone left it.
				held := make(chan struct{})
				release := sync.OnceFunc(func() { close(held) })
				defer release()
				done := r.startListedReopen(func() {
					r.c.SetLocalRoute(true)
					r.c.SetStrict(true)
					if err := r.c.DeferCredential(r.find(ActionCredential)[0].RequestID); err != nil {
						t.Fatal(err)
					}
					r.c.budget = func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
						ctx, cancel := bubbleBudget(ctx, d)
						return ctx, func() { <-held; cancel() }
					}
				})
				before := r.c.Status().Generation
				r.c.SetStrict(false)
				synctest.Wait() // the woken reopen is now held at its budget's release
				if after := r.c.Status().Generation; after != before {
					t.Fatalf("the flip changed Status (generation %d to %d); the case needs one that leaves it as it was", before, after)
				}
				release()
				r.wantReopenEnded(done)
			})
		})
	})
}

// startListedReopen brings a Client to a listed reopen of route "a" that waits
// for an engine with no path, after before has run, and returns the open's result.
func (r *rig) startListedReopen(before func()) <-chan error {
	r.mu.Lock()
	r.startReady = true
	r.mu.Unlock()
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	r.open("a", 0)
	SetPlatform(Platform{}) // the app leaves: the plan is listed for reopen
	r.mu.Lock()
	r.startReady = false
	r.mu.Unlock()
	SetPlatform(Platform{Foreground: true})
	before()
	done := make(chan error, 1)
	go func() {
		_, err := r.c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/media/a.bin"}}})
		done <- err
	}()
	synctest.Wait()
	select {
	case err := <-done:
		r.t.Fatalf("the reopen returned %v before the flip", err)
	default:
	}
	return done
}

// wantReopenEnded fails the test unless the reopen has ended as one that is not
// ready.
func (r *rig) wantReopenEnded(done <-chan error) {
	r.t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotReady) && !errors.Is(err, ErrNotRunnable) {
			r.t.Fatalf("the reopen returned %v, want it not ready", err)
		}
	default:
		r.t.Fatal("the reopen is still waiting after the flip")
	}
}

// A wait that began in the mode a flip turns on is not ended by it: a probe that
// begins in strict mode waits for its path, for its whole budget, as it always did.
func TestAProbeBegunInStrictModeStillWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSearchRig(t)
		r.c.SetStrict(true)
		done := r.startProbe("p")
		r.step(policy.PathWaitBudget - tickEvery)
		r.wantProbeWaiting(done)
		r.step(tickEvery)
		r.wantProbeEnded(done, ErrNotReady)
	})
}

// A Ready wait that ends because its engine closed, as a key rotation or a
// rebind restart closes it, continues on the new engine within the same budget.
func TestWaitContinuesAcrossAnEngineRestart(t *testing.T) {
	t.Run("a probe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			r.readyClosed = true
			done := r.startProbe("p")
			r.step(2 * time.Second)
			r.c.warm.Restart()
			synctest.Wait()
			if n := r.sessionCount(); n != 2 {
				t.Fatalf("engines = %d after the restart, want 2", n)
			}
			r.wantProbeWaiting(done)
			r.step(3 * time.Second)
			r.session(2).makeReady()
			r.wantStaged(done)
		})
	})
	t.Run("a probe keeps its first deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			r.readyClosed = true
			done := r.startProbe("p")
			r.step(2 * time.Second)
			r.c.warm.Restart()
			r.step(policy.PathWaitBudget - 2*time.Second - tickEvery)
			r.wantProbeWaiting(done)
			r.step(tickEvery)
			r.wantProbeEnded(done, ErrNotReady)
		})
	})
	t.Run("a strict start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			r.readyClosed = true
			r.c.SetStrict(true)
			done := r.advise()
			r.credential()
			r.step(2 * time.Second)
			r.c.warm.Restart()
			synctest.Wait()
			r.wantAdviseWaiting(done)
			r.step(3 * time.Second)
			r.session(2).makeReady()
			if a := r.wantAdviseReturned(done); !a.Direct || a.Stop {
				t.Fatalf("advice = %+v, want Direct on the new engine", a)
			}
		})
	})
}
