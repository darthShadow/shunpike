package device

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/engine/coordclient"
)

// secondErrContext runs then during its second call of Err, after that call has
// read the context and before the caller acts on the answer. coordLoop makes that
// call when a first registration has failed.
type secondErrContext struct {
	context.Context
	calls int
	then  func()
}

func (c *secondErrContext) Err() error {
	err := c.Context.Err()
	if c.calls++; c.calls == 2 {
		c.then()
	}
	return err
}

// A run that is replaced just after it saw its context live leaves the
// Retry-After of the run that replaced it in place.
func TestCoordinationRetryDelayStaysWithItsGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.holdCoord = true
		r.coordErr = errors.New("registration refused")
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		r.credential()
		synctest.Wait()

		r.c.mu.Lock()
		replaced := r.c.coord.gen
		r.c.mu.Unlock()
		base, cancel := context.WithCancel(context.Background())
		defer cancel()
		failing := &fakeSession{r: r, coordErr: r.coordErr}
		ctx := &secondErrContext{Context: base, then: func() {
			// The replacement must land after the registration failed, or the run
			// ends without reaching its back-off and the test proves nothing.
			if n := failing.coordinated(); n != 1 {
				t.Fatalf("registrations before the replacement = %d, want 1", n)
			}
			// A 401 ends the run, the new credential starts its successor, and the
			// service asks the successor to wait.
			a := r.launches[0]
			a.status(replaced, "signal", 401, 0)
			cancel()
			r.credential()
			_, gen, err := a.headers(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			a.status(gen, "signal", 429, 30*time.Second)
		}}
		r.c.coordLoop(ctx, replaced, failing, coordclient.Options{})

		r.session(1).answerCoordination()
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		if want := []time.Duration{30 * time.Second}; !slices.Equal(r.sleeps, want) {
			t.Fatalf("waits = %v, want %v: only the successor waits, for its Retry-After", r.sleeps, want)
		}
	})
}
