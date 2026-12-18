package device

// These tests run in the same bubble rig as the search tests (see search_test.go),
// with the design's inputs as sequences.

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

// awaitPath starts AwaitPath on its own goroutine and lets it run until it
// blocks or returns.
func (r *rig) awaitPath(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() { done <- r.c.AwaitPath(ctx) }()
	synctest.Wait()
	return done
}

// latest is the engine the rig started last.
func (r *rig) latest() *fakeSession { return r.session(r.sessionCount()) }

// wantWaiting fails the test if the call has returned.
func (r *rig) wantWaiting(done <-chan error) {
	r.t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		r.t.Fatalf("%v in, AwaitPath returned %v, want it waiting", r.now().Sub(rigStart), err)
	default:
	}
}

// wantReturned fails the test unless the call has returned want.
func (r *rig) wantReturned(done <-chan error, want error) {
	r.t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			r.t.Fatalf("%v in, AwaitPath returned %v, want %v", r.now().Sub(rigStart), err, want)
		}
	default:
		r.t.Fatalf("%v in, AwaitPath is still waiting, want it returned with %v", r.now().Sub(rigStart), want)
	}
}

// The design's trace: a parked engine on an Automatic device with no ticket, and
// a tap at 0.
func TestAwaitPathTrace(t *testing.T) {
	ctx := context.Background()
	t.Run("a path returns within a tick of it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			done := r.awaitPath(ctx)
			r.step(500 * time.Millisecond)
			r.credential()
			r.step(500 * time.Millisecond)
			r.latest().answerCoordination()
			synctest.Wait()
			r.step(3 * time.Second)
			r.wantWaiting(done)
			r.latest().makeReady()
			r.step(tickEvery)
			r.wantReturned(done, nil)
			r.wantReason("")
		})
	})
	t.Run("no path returns at the deadline, the memo follows and a later tap returns at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			done := r.awaitPath(ctx)
			r.step(500 * time.Millisecond)
			r.credential()
			r.step(500 * time.Millisecond)
			r.latest().answerCoordination()
			synctest.Wait()
			// The evidence began at 1 s; the deadline is 8 s after the search began at 0.
			r.step(policy.PathSearchBound - time.Second - tickEvery)
			r.wantWaiting(done)
			r.step(tickEvery)
			r.wantReturned(done, nil)
			r.wantReason(policy.ReasonPathUnconfirmed)
			r.step(time.Second - tickEvery)
			r.wantReason(policy.ReasonPathUnconfirmed)
			r.step(tickEvery)
			r.wantReason(policy.ReasonPathNotFound)
			r.wantReturned(r.awaitPath(ctx), nil)
		})
	})
	t.Run("the Local route returns at once and asks for nothing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			r.c.SetLocalRoute(true)
			r.wantReturned(r.awaitPath(ctx), nil)
			if acts := r.find(ActionCredential); len(acts) != 0 {
				t.Fatalf("AwaitPath on the Local route raised %+v", acts)
			}
			if n := r.sessionCount(); n != 0 {
				t.Fatalf("AwaitPath on the Local route started %d engines", n)
			}
		})
	})
}

// A client whose warm path waits for a new ticket (after a switch from Direct
// only to Automatic, or after a 401) is still searching: AwaitPath waits for the
// ticket and returns on the Direct advice it brings.
func TestAwaitPathWaitsForATicketOnAWarmPath(t *testing.T) {
	for _, how := range []string{"a switch from Direct only", "a 401"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSearchRig(t)
				r.c.NoteIntent(IntentCommitted)
				r.credential()
				r.latest().answerCoordination()
				r.latest().makeReady()
				r.step(tickEvery)
				r.wantReason("")
				if how == "a 401" {
					r.c.mu.Lock()
					gen := r.c.coord.gen
					r.c.mu.Unlock()
					r.c.onCoordStatus(gen, "netmap", http.StatusUnauthorized, 0)
				} else {
					r.c.SetStrict(true)
					r.c.SetStrict(false)
				}
				done := r.awaitPath(context.Background())
				r.step(2 * time.Second)
				r.wantWaiting(done)
				r.credential()
				r.wantReturned(done, nil)
				r.wantReason("")
			})
		})
	}
}

// A device that hit its limit: after RetryEnrollment, AwaitPath raises a request
// and waits while it is out; a refusal ends the wait; a credential and a path
// let the next call reach Direct.
func TestAwaitPathAfterADeviceLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newSearchRig(t)
		r.c.NoteIntent(IntentCommitted)
		if err := r.c.RefuseCredential(r.find(ActionCredential)[0].RequestID, "device_limit"); err != nil {
			t.Fatal(err)
		}
		r.c.RetryEnrollment()
		done := r.awaitPath(ctx)
		acts := r.find(ActionCredential)
		if len(acts) != 1 || acts[0].Reason != "missing" {
			t.Fatalf("AwaitPath after RetryEnrollment raised %+v, want one missing request", acts)
		}
		r.step(3 * time.Second)
		r.wantWaiting(done)
		if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
			t.Fatal(err)
		}
		r.wantReturned(done, nil)

		r.c.RetryEnrollment()
		done = r.awaitPath(ctx)
		r.latest().makeReady()
		r.latest().answerCoordination()
		r.credential() // the settle that it makes sees the path
		r.wantReturned(done, nil)
		r.wantReason("")
	})
}

// A start that the server answered 503: deferred at 0, then RetryEnrollment and
// AwaitPath at 1 s return at once, since the floor still holds and no request
// is out.
func TestAwaitPathAfterAServerBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSearchRig(t)
		r.c.NoteIntent(IntentCommitted)
		if err := r.c.DeferCredential(r.find(ActionCredential)[0].RequestID); err != nil {
			t.Fatal(err)
		}
		r.step(time.Second)
		r.c.RetryEnrollment()
		r.wantReturned(r.awaitPath(context.Background()), nil)
		if acts := r.find(ActionCredential); len(acts) != 0 {
			t.Fatalf("AwaitPath inside the back-off raised %+v", acts)
		}
	})
}

// A restart of the search mid-wait does not move the deadline.
func TestAwaitPathKeepsItsFirstDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newSearchRig(t)
		done := r.awaitPath(context.Background())
		r.credential()
		r.latest().answerCoordination()
		synctest.Wait()
		r.step(3 * time.Second)
		SetPlatform(Platform{Foreground: true, RouteEpoch: 1}) // a new route epoch begins a new search
		r.step(policy.PathSearchBound - 3*time.Second - tickEvery)
		r.wantWaiting(done)
		r.step(tickEvery)
		r.wantReturned(done, nil)
	})
}

// On a strict client, whose Advise waits itself, and with the app in the
// background, AwaitPath returns at once and registers nothing.
func TestAwaitPathRegistersNothingOnAStrictClientOrInTheBackground(t *testing.T) {
	for _, how := range []string{"strict", "background"} {
		t.Run(how, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newSearchRig(t)
				if how == "strict" {
					r.c.SetStrict(true)
				} else {
					SetPlatform(Platform{Foreground: false})
				}
				asked := len(r.find(ActionCredential))
				r.wantReturned(r.awaitPath(context.Background()), nil)
				if got := len(r.find(ActionCredential)); got != asked {
					t.Fatalf("AwaitPath raised %d credential requests", got-asked)
				}
				if r.sessionCount() != 0 || r.c.warm.Wants() {
					t.Fatalf("AwaitPath registered demand: %d engines, wants = %v", r.sessionCount(), r.c.warm.Wants())
				}
			})
		})
	}
}

// AwaitPath ends with its context, with ctx's error, and with Close, with
// ErrClosed, which a call after Close gets too.
func TestAwaitPathEndsWithItsContextAndOnClose(t *testing.T) {
	t.Run("context", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := r.awaitPath(ctx)
			r.step(time.Second)
			r.wantWaiting(done)
			cancel()
			r.wantReturned(done, context.Canceled)
		})
	})
	t.Run("close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newSearchRig(t)
			done := r.awaitPath(context.Background())
			if err := r.c.Close(); err != nil {
				t.Fatal(err)
			}
			r.wantReturned(done, ErrClosed)
			r.wantReturned(r.awaitPath(context.Background()), ErrClosed)
		})
	})
}
