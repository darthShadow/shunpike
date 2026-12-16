package device

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

func TestCredentialRequestCarriesTheNodeKeyAndIsFenced(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	acts := r.find(ActionCredential)
	if len(acts) != 1 || acts[0].Reason != "missing" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	var priv [32]byte
	copy(priv[:], r.c.NodeKey())
	if want := engine.NodePrivateFromBytes(priv).Public().String(); acts[0].NodeKey != want || !strings.HasPrefix(want, "nodekey:") {
		t.Fatalf("action node key = %q, want %q", acts[0].NodeKey, want)
	}
	if err := r.c.SetCredential("r-never-made", http.Header{}, r.now().Add(time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("unknown request: %v", err)
	}
	if err := r.c.SetCredential(acts[0].RequestID, http.Header{}, r.now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired credential: %v", err)
	}
	if err := r.c.SetCredential(acts[0].RequestID, http.Header{"X-Token": {"t"}}, r.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(r.find(ActionCredential)) != 0 {
		t.Fatal("the answer left its action")
	}
	if err := r.c.SetCredential(acts[0].RequestID, http.Header{}, r.now().Add(time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("a second answer to one request: %v", err)
	}
}

func TestRequestSupersededByPolicyChangeOrRotationIsStale(t *testing.T) {
	r := newRig(t, nil)
	r.ready()

	r.c.SetStrict(true)
	id := r.find(ActionCredential)[0].RequestID
	r.c.SetStrict(false) // supersedes the policy_changed request
	next := r.find(ActionCredential)
	if len(next) != 1 || next[0].RequestID == id {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.SetCredential(id, http.Header{}, r.now().Add(time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("a request superseded by a policy change: %v", err)
	}

	oldKey, oldPub := r.c.NodeKey(), next[0].NodeKey
	if err := r.c.RotateKey(next[0].RequestID); err != nil {
		t.Fatal(err)
	}
	rotated := r.find(ActionCredential)
	if len(rotated) != 1 || rotated[0].Reason != "key_rotated" || rotated[0].NodeKey == oldPub || string(r.c.NodeKey()) == string(oldKey) {
		t.Fatalf("after rotation: %+v", r.c.Status().Actions)
	}
	if err := r.c.SetCredential(next[0].RequestID, http.Header{}, r.now().Add(time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("a request superseded by a rotation: %v", err)
	}
	if err := r.c.RotateKey(next[0].RequestID); !errors.Is(err, ErrStale) {
		t.Fatalf("a second rotation of one request: %v", err)
	}
	if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "no_credential" {
		t.Fatalf("the old key's credential still counts: %+v", a)
	}
	waitFor(t, func() bool { return r.sessionCount() == 2 })
	if got := r.launches[1].key.Public().String(); got != rotated[0].NodeKey {
		t.Fatalf("the engine restarted with key %q, want the new one", got)
	}
}

func TestCredentialIsRenewedAtHalfItsLife(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0) // keeps the engine
	r.advance(29 * time.Minute)
	if len(r.find(ActionCredential)) != 0 {
		t.Fatalf("early renewal: %+v", r.c.Status().Actions)
	}
	r.advance(2 * time.Minute)
	acts := r.find(ActionCredential)
	if len(acts) != 1 || acts[0].Reason != "renew" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("the old credential counts until it expires: %+v", a)
	}
}

// A refusal of the renewal holds: the valid ticket stays, and the app is not
// asked again every tick.
func TestRefusedRenewalIsNotAskedAgain(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	r.advance(31 * time.Minute)
	acts := r.find(ActionCredential)
	if len(acts) != 1 || acts[0].Reason != "renew" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.RefuseCredential(acts[0].RequestID, "signed_out"); err != nil {
		t.Fatal(err)
	}
	r.advance(5 * time.Second)
	if acts := r.find(ActionCredential); len(acts) != 0 {
		t.Fatalf("the refused renewal was asked again: %+v", acts)
	}
}

func TestCoordinationResumesAtOnceAfterA401(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.session(1).lastOpts().Status(coordclient.StatusEvent{Op: "netmap", Code: 401})
	acts := r.find(ActionCredential)
	if len(acts) != 1 || acts[0].Reason != "invalid_token" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "no_credential" {
		t.Fatalf("advice = %+v", a)
	}
	r.credential()
	waitFor(t, func() bool { return r.session(1).coordinated() == 2 })
	if n := r.sleepCount(); n != 0 {
		t.Fatalf("coordination waited %d times before it resumed", n)
	}
}

func TestStopOnStatusStopsOnlyTheCurrentGenerationAndNextHostRestarts(t *testing.T) {
	r := newRig(t, nil)
	h := testHost()
	h.StopOn = []int{403}
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(t, func() bool { return r.sessionCount() > 0 && r.session(1).coordinated() == 1 })
	old := r.session(1).lastOpts()

	old.Status(coordclient.StatusEvent{Op: "register", Code: 500, RetryAfter: 7 * time.Second})
	if len(r.find(ActionRefused)) != 0 {
		t.Fatal("a status outside StopOn stopped coordination")
	}

	old.Status(coordclient.StatusEvent{Op: "netmap", Code: 401}) // a new generation follows the new credential
	r.credential()
	waitFor(t, func() bool { return r.session(1).coordinated() == 2 })
	current := r.session(1).lastOpts()

	old.Status(coordclient.StatusEvent{Op: "register", Code: 403})
	if len(r.find(ActionRefused)) != 0 {
		t.Fatalf("an old generation's 403 changed the state: %+v", r.c.Status().Actions)
	}
	current.Status(coordclient.StatusEvent{Op: "netmap", Code: 403})
	acts := r.find(ActionRefused)
	if len(acts) != 1 || acts[0].Op != "netmap" || acts[0].Status != 403 {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}

	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	if len(r.find(ActionRefused)) != 0 {
		t.Fatal("SetHost left the refusal")
	}
	waitFor(t, func() bool { return r.session(1).coordinated() == 3 })
}

func TestFailedFirstRegistrationBacksOffAndNeverBelowRetryAfter(t *testing.T) {
	cases := []struct {
		attempt    int
		retryAfter time.Duration
		want       time.Duration
	}{
		{1, 0, time.Second},
		{2, 0, 2 * time.Second},
		{5, 0, 16 * time.Second},
		{6, 0, 30 * time.Second},
		{40, 0, 30 * time.Second},
		{1, 45 * time.Second, 45 * time.Second},
		{1, 10 * time.Minute, time.Minute},
	}
	for _, tc := range cases {
		if got := coordBackoff(tc.attempt, tc.retryAfter); got != tc.want {
			t.Fatalf("coordBackoff(%d, %v) = %v, want %v", tc.attempt, tc.retryAfter, got, tc.want)
		}
	}
	r := newRig(t, nil)
	r.coordErr = errors.New("registration refused")
	r.ready()
	waitFor(t, func() bool { return r.sleepCount() == 1 })
	r.mu.Lock()
	first := r.sleeps[0]
	r.mu.Unlock()
	if first != time.Second {
		t.Fatalf("first wait = %v, want 1s", first)
	}
}

func TestKnobChangeCallsSetPolicyAndKeepsTheEngine(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	s := r.session(1)

	h := testHost()
	off := false
	h.ACKDecimation = &off
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	h.ReceiveWindowMiB = 8
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	if err := r.c.SetHost(h); err != nil { // nothing changed
		t.Fatal(err)
	}
	s.mu.Lock()
	policies := append([]peerhttp3.Policy(nil), s.policies...)
	s.mu.Unlock()
	if len(policies) != 2 {
		t.Fatalf("SetPolicy calls = %d, want 2", len(policies))
	}
	if policies[0].ACKDecimation || policies[1].MaxStreamReceiveWindow != 8<<20 {
		t.Fatalf("policies = %+v", policies)
	}
	if r.sessionCount() != 1 || s.isClosed() {
		t.Fatal("a knob change restarted the engine")
	}

	// A new host identity is a new engine generation.
	h.TLSPin = base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1))
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	if r.sessionCount() != 2 || !s.isClosed() {
		t.Fatalf("engine generations = %d, first closed = %v", r.sessionCount(), s.isClosed())
	}
}

// A status from a signaling dial that read its headers before a new credential
// changes nothing; one from a dial under the current credential counts.
func TestSignalingStatusFromBeforeANewCredentialChangesNothing(t *testing.T) {
	r := newRig(t, nil)
	h := testHost()
	h.StopOn = []int{403}
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(t, func() bool { return r.sessionCount() > 0 && r.session(1).coordinated() == 1 })
	r.mu.Lock()
	a := r.launches[0]
	r.mu.Unlock()
	_, old, err := a.headers(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	r.session(1).lastOpts().Status(coordclient.StatusEvent{Op: "netmap", Code: 401})
	r.credential()
	waitFor(t, func() bool { return r.session(1).coordinated() == 2 })

	a.status(old, "signal", 401, 0)
	a.status(old, "signal", 403, 0)
	if len(r.find(ActionCredential)) != 0 || len(r.find(ActionRefused)) != 0 {
		t.Fatalf("a signaling status from before the new credential acted: %+v", r.c.Status().Actions)
	}
	_, cur, err := a.headers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a.status(cur, "signal", 403, 0)
	if acts := r.find(ActionRefused); len(acts) != 1 || acts[0].Op != "signal" {
		t.Fatalf("a signaling status of the current generation did not act: %+v", r.c.Status().Actions)
	}
}

// A Retry-After lengthens the one wait that follows it, not every later one.
func TestRetryAfterLengthensOnlyTheNextWait(t *testing.T) {
	gates := make(chan struct{})
	var r *rig
	r = newRig(t, func(o *clientOptions) {
		o.sleep = func(ctx context.Context, d time.Duration) bool {
			r.mu.Lock()
			r.sleeps = append(r.sleeps, d)
			r.mu.Unlock()
			select {
			case <-gates:
				return true
			case <-ctx.Done():
				return false
			}
		}
	})
	r.coordErr = errors.New("registration refused")
	r.ready()
	waitFor(t, func() bool { return r.sleepCount() == 1 })
	r.session(1).lastOpts().Status(coordclient.StatusEvent{Op: "register", Code: 500, RetryAfter: 45 * time.Second})
	gates <- struct{}{}
	waitFor(t, func() bool { return r.sleepCount() == 2 })
	gates <- struct{}{}
	waitFor(t, func() bool { return r.sleepCount() == 3 })
	r.mu.Lock()
	got := append([]time.Duration(nil), r.sleeps...)
	r.mu.Unlock()
	want := []time.Duration{time.Second, 45 * time.Second, 4 * time.Second}
	if !slices.Equal(got, want) {
		t.Fatalf("waits = %v, want %v", got, want)
	}
}
