package device

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/memnet"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

// errRefused is the error of a result for a request the service refused.
var errRefused = errors.New("refused")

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

// A refused renewal stops the held ticket counting for advice: when the refusal
// ends, advice is regular until a new credential answers, and the next demand
// asks for the renewal at once.
func TestARefusedRenewalStopsCounting(t *testing.T) {
	rows := []struct {
		name string
		end  func(r *rig) // ends the refusal and leaves the held ticket alone
	}{
		{"SetHost", func(r *rig) { _ = r.c.SetHost(testHost()) }},
		{"RetryEnrollment", func(r *rig) { r.c.RetryEnrollment() }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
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
			row.end(r)
			if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "no_credential" {
				t.Fatalf("the refused ticket still counts: %+v", a)
			}
			r.c.NoteIntent(IntentCommitted)
			again := r.find(ActionCredential)
			if len(again) != 1 || again[0].Reason != "renew" || again[0].RequestID == acts[0].RequestID {
				t.Fatalf("the renewal was not asked again at once: %+v", r.c.Status().Actions)
			}
			r.credential()
			if a := r.c.Advise(context.Background()); !a.Direct {
				t.Fatalf("advice after the new credential = %+v", a)
			}
		})
	}
}

// RetryEnrollment is the user's act: it ends a refusal and the doubling, the
// next demand asks once, and it does nothing after Close.
func TestRetryEnrollment(t *testing.T) {
	refuse := func(t *testing.T) *rig {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		acts := r.find(ActionCredential)
		if len(acts) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		if got := r.find(ActionCredential); len(got) != 0 {
			t.Fatalf("a refusal was asked again: %+v", got)
		}
		return r
	}
	t.Run("ends a refusal", func(t *testing.T) {
		r := refuse(t)
		r.c.RetryEnrollment()
		r.c.NoteIntent(IntentCommitted)
		if got := r.find(ActionCredential); len(got) != 1 || got[0].Reason != "missing" {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
	t.Run("ends the doubling", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		deferOnce := func() {
			t.Helper()
			r.c.NoteIntent(IntentCommitted)
			acts := r.find(ActionCredential)
			if len(acts) != 1 {
				t.Fatalf("actions = %+v", r.c.Status().Actions)
			}
			if err := r.c.DeferCredential(acts[0].RequestID); err != nil {
				t.Fatal(err)
			}
		}
		for range 4 { // waits of 5, 10, 20 and 40 s, each ended by the minute
			deferOnce()
			r.advance(policy.EnrollRetryMax)
		}
		deferOnce() // the fifth wait is the cap, a minute
		r.c.NoteIntent(IntentCommitted)
		r.c.RetryEnrollment()
		r.advance(policy.EnrollRetryMin)
		if got := r.find(ActionCredential); len(got) != 1 {
			t.Fatalf("the wait after RetryEnrollment is not the floor: %+v", r.c.Status().Actions)
		}
	})
	t.Run("does nothing after Close", func(t *testing.T) {
		r := refuse(t)
		_ = r.c.Close()
		r.c.RetryEnrollment() // must not panic or settle a closed Client
	})
}

// A credential the app answers ends a refusal: the 401 that follows a refusal
// raises a request, and the answer to it must not leave the refusal's reason.
func TestASuccessfulCredentialEndsARefusal(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	r.advance(31 * time.Minute)
	acts := r.find(ActionCredential)
	if len(acts) != 1 {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
		t.Fatal(err)
	}
	r.session(1).lastOpts().Result(coordclient.Result{Op: "netmap", Code: 401, Err: errRefused})
	if acts := r.find(ActionCredential); len(acts) != 1 || acts[0].Reason != "invalid_token" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if a := r.c.Advise(context.Background()); a.Reason != "device_limit" {
		t.Fatalf("advice during the refusal = %+v", a)
	}
	r.credential()
	if a := r.c.Advise(context.Background()); a.Reason == "device_limit" {
		t.Fatalf("the refusal outlived the credential: %+v", a)
	}
}

// RefreshHost is SetHost for a refetch: while the host's identity and
// availability hold, a refusal and the enrollment back-off hold; a changed
// identity ends both.
func TestRefreshHost(t *testing.T) {
	setup := func(t *testing.T) *rig {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		acts := r.find(ActionCredential)
		if len(acts) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Run("the same identity keeps the refusal", func(t *testing.T) {
		r := setup(t)
		h := testHost()
		h.StopOn = []int{403} // a refetch that changes only what the identity leaves out
		if err := r.c.RefreshHost(h); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		r.advance(5 * time.Second)
		if got := r.find(ActionCredential); len(got) != 0 {
			t.Fatalf("a refreshed host asked again: %+v", got)
		}
		if a := r.c.Advise(context.Background()); a.Reason != "device_limit" {
			t.Fatalf("advice = %+v, want the refusal to hold", a)
		}
	})
	t.Run("a changed identity ends the refusal", func(t *testing.T) {
		r := setup(t)
		h := testHost()
		h.Origin = "https://other.test"
		if err := r.c.RefreshHost(h); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		if got := r.find(ActionCredential); len(got) != 1 || got[0].Reason != "missing" {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
	t.Run("an invalid host is refused whole", func(t *testing.T) {
		r := setup(t)
		h := testHost()
		h.Origin = "http://insecure.test"
		if err := r.c.RefreshHost(h); !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v, want ErrInvalid", err)
		}
	})
}

// Status says what the advice cannot: the host is offered, a refusal holds and
// a credential counts, each apart from a Local route that wins the reason.
func TestStatusCarriesOfferedRefusalEnrolled(t *testing.T) {
	r := newRig(t, nil)
	if st := r.c.Status(); st.Offered || st.Refusal != "" || st.Enrolled {
		t.Fatalf("before a host: %+v", st)
	}
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	acts := r.find(ActionCredential)
	if len(acts) != 1 {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
		t.Fatal(err)
	}
	r.c.SetLocalRoute(true)
	st := r.c.Status()
	if st.AdviceReason != "local_route" || !st.Offered || st.Refusal != "device_limit" || st.Enrolled {
		t.Fatalf("refused on a Local route: %+v", st)
	}
	r.c.SetLocalRoute(false)
	r.c.RetryEnrollment()
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	if st := r.c.Status(); !st.Offered || st.Refusal != "" || !st.Enrolled {
		t.Fatalf("enrolled: %+v", st)
	}
	r.c.SetStrict(true)
	if st := r.c.Status(); st.Enrolled {
		t.Fatalf("a strict change leaves the credential counting: %+v", st)
	}
	if err := r.c.SetHost(Host{}); err != nil {
		t.Fatal(err)
	}
	if st := r.c.Status(); st.Offered {
		t.Fatalf("a lost host is still offered: %+v", st)
	}
}

func TestCoordinationResumesAtOnceAfterA401(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.session(1).lastOpts().Result(coordclient.Result{Op: "netmap", Code: 401, Err: errRefused})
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

	old.Result(coordclient.Result{Op: "register", Code: 500, RetryAfter: 7 * time.Second, Err: errRefused})
	if len(r.find(ActionRefused)) != 0 {
		t.Fatal("a status outside StopOn stopped coordination")
	}

	old.Result(coordclient.Result{Op: "netmap", Code: 401, Err: errRefused}) // a new generation follows the new credential
	r.credential()
	waitFor(t, func() bool { return r.session(1).coordinated() == 2 })
	current := r.session(1).lastOpts()

	old.Result(coordclient.Result{Op: "register", Code: 403, Err: errRefused})
	if len(r.find(ActionRefused)) != 0 {
		t.Fatalf("an old generation's 403 changed the state: %+v", r.c.Status().Actions)
	}
	current.Result(coordclient.Result{Op: "netmap", Code: 403, Err: errRefused})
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

// heldCloseListener holds its first Close until release, which stops a SetHost
// that revokes the last route between the Client's unlock and the rest of its
// work.
type heldCloseListener struct {
	net.Listener
	once             sync.Once
	entered, release chan struct{}
}

func (l *heldCloseListener) Close() error {
	l.once.Do(func() {
		close(l.entered)
		<-l.release
	})
	return l.Listener.Close()
}

// A host that goes away, and another that arrives before the first SetHost has
// returned, leave an engine running for the new one.
func TestOverlappingHostUpdatesLeaveTheNewHostsEngine(t *testing.T) {
	ln := &heldCloseListener{Listener: memnet.Listen("127.0.0.1:8080"), entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(gateway.SetListenerForTest(func() (net.Listener, error) { return ln, nil }))
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	gone := make(chan error, 1)
	go func() { gone <- r.c.SetHost(Host{}) }()
	<-ln.entered
	next := speedHost()
	next.NodeKey[0] = 2
	if err := r.c.SetHost(next); err != nil {
		t.Fatal(err)
	}
	close(ln.release)
	if err := <-gone; err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	if got := r.c.Status().Engine; got != "active" {
		t.Fatalf("engine = %q, want active", got)
	}
	if n := r.sessionCount(); n != 2 || !r.session(1).isClosed() || r.session(2).isClosed() {
		t.Fatalf("engine generations = %d, want the first closed and a second running", n)
	}
	r.mu.Lock()
	launched := r.launches[1].host.NodeKey
	r.mu.Unlock()
	if launched != next.NodeKey {
		t.Fatal("the running engine was started for the old host")
	}
}

// While a switch to another host is under way, the old host's late refusal, its
// engine's signaling headers and a knob change for the new host reach nothing of
// the other side.
func TestHostSwitchUnderWaySeparatesTheHosts(t *testing.T) {
	ln := &heldCloseListener{Listener: memnet.Listen("127.0.0.1:8080"), entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(gateway.SetListenerForTest(func() (net.Listener, error) { return ln, nil }))
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	old := r.session(1)
	result := old.lastOpts().Result
	r.mu.Lock()
	headers := r.launches[0].headers
	r.mu.Unlock()

	next := speedHost()
	next.NodeKey[0] = 2
	next.StopOn = []int{403}
	switched := make(chan error, 1)
	go func() { switched <- r.c.SetHost(next) }()
	<-ln.entered
	// Before anything restarts the engine, which would end the old run as well.
	result(coordclient.Result{Op: "netmap", Code: 403, Err: errRefused})
	if acts := r.find(ActionRefused); len(acts) != 0 {
		t.Errorf("the old host's refusal raised %+v", acts)
	}
	next.ReceiveWindowMiB = 8
	if err := r.c.SetHost(next); err != nil {
		t.Fatal(err)
	}
	if _, _, err := headers(context.Background()); !errors.Is(err, engine.ErrNoCredential) {
		t.Errorf("the old host's engine read headers: %v, want ErrNoCredential", err)
	}
	close(ln.release)
	if err := <-switched; err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)

	old.mu.Lock()
	policies := len(old.policies)
	old.mu.Unlock()
	if policies != 0 {
		t.Errorf("the old host's engine got %d of the new host's policies", policies)
	}
	waitFor(t, func() bool { return r.sessionCount() == 2 && r.session(2).coordinated() > 0 })
	r.mu.Lock()
	headers = r.launches[1].headers
	r.mu.Unlock()
	if _, _, err := headers(context.Background()); err != nil {
		t.Errorf("the new host's engine read headers: %v", err)
	}
}

// Two knob updates that overlap leave the engine with the later one's knobs.
func TestOverlappingKnobUpdatesKeepTheLatest(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	s := r.session(1)
	entered, release := make(chan struct{}), make(chan struct{})
	var held atomic.Bool
	s.onSetPolicy = func() {
		if held.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	update := func(windowMiB int) <-chan error {
		h := speedHost()
		h.ReceiveWindowMiB = windowMiB
		done := make(chan error, 1)
		go func() { done <- r.c.SetHost(h) }()
		return done
	}
	first := update(4)
	<-entered
	second := update(8)
	// Give the second update the chance to overtake the first; one that waits
	// for the first is still waiting when this ends.
	var secondErr error
	overtook := false
	select {
	case secondErr = <-second:
		overtook = true
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if !overtook {
		secondErr = <-second
	}
	if err := errors.Join(<-first, secondErr); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	policies := slices.Clone(s.policies)
	s.mu.Unlock()
	if len(policies) == 0 || policies[len(policies)-1].MaxStreamReceiveWindow != 8<<20 {
		t.Fatalf("policies = %+v, want the last with an 8 MiB receive window", policies)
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
	policies := append([]engine.Policy(nil), s.policies...)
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

	r.session(1).lastOpts().Result(coordclient.Result{Op: "netmap", Code: 401, Err: errRefused})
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

// A 401 for the old credential that arrives after an ordinary renewal, with no
// refusal before it, changes nothing, whether a signaling dial or a
// coordination request carried the credential.
func TestLate401ForARenewedCredentialChangesNothing(t *testing.T) {
	cases := []struct {
		name string
		// send makes a request with the held credential and returns the arrival
		// of its 401.
		send func(*testing.T, *rig) func()
	}{
		{"signaling", func(t *testing.T, r *rig) func() {
			r.mu.Lock()
			a := r.launches[0]
			r.mu.Unlock()
			_, gen, err := a.headers(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return func() { a.status(gen, "signal", 401, 0) }
		}},
		{"coordination", func(t *testing.T, r *rig) func() {
			o := r.session(1).lastOpts()
			_, tag, err := o.TaggedHeaders(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return func() { o.Result(coordclient.Result{Op: "netmap", Code: 401, Err: errRefused, Tag: tag}) }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.ready()
			r.open("a", 0) // keeps the engine
			late := tc.send(t, r)
			r.advance(31 * time.Minute)
			acts := r.find(ActionCredential)
			if len(acts) != 1 || acts[0].Reason != "renew" {
				t.Fatalf("actions = %+v", r.c.Status().Actions)
			}
			if err := r.c.SetCredential(acts[0].RequestID, http.Header{"X-Token": {"renewed"}}, r.now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}

			late()
			if acts := r.find(ActionCredential); len(acts) != 0 {
				t.Errorf("the late 401 asked for a credential: %+v", acts)
			}
			if a := r.c.Advise(context.Background()); !a.Direct {
				t.Errorf("advice = %+v", a)
			}
			h, _, err := r.session(1).lastOpts().TaggedHeaders(context.Background())
			if err != nil || h.Get("X-Token") != "renewed" {
				t.Errorf("headers = %v, %v; want the renewed credential", h, err)
			}
			if n := r.session(1).coordinated(); n != 1 {
				t.Errorf("coordination started %d times, want 1", n)
			}
			tc.send(t, r)() // the 401 of a request with the renewed credential
			if acts := r.find(ActionCredential); len(acts) != 1 || acts[0].Reason != "invalid_token" {
				t.Errorf("a 401 for the credential in use: actions = %+v", r.c.Status().Actions)
			}
		})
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
	r.session(1).lastOpts().Result(coordclient.Result{Op: "register", Code: 500, RetryAfter: 45 * time.Second, Err: errRefused})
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

// An enrollment the app cannot answer backs the bundle off: no demand raises a
// new request until the wait ends, and each deferral in a row doubles the wait.
func TestEnrollBackoffGatesEveryDemandAndDoubles(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	first := r.find(ActionCredential)
	if len(first) != 1 {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.DeferCredential(first[0].RequestID); err != nil {
		t.Fatal(err)
	}
	if left := r.find(ActionCredential); len(left) != 0 {
		t.Fatalf("the deferred request stayed: %+v", left)
	}
	if err := r.c.DeferCredential(first[0].RequestID); !errors.Is(err, ErrStale) {
		t.Fatalf("an answer to the retired request gave %v, want ErrStale", err)
	}

	// Each demand that would ask for a credential waits out the back-off.
	r.c.NoteIntent(IntentCommitted)
	if _, err := r.c.openRoute(Route{ID: "a", Wait: true, Resources: []Resource{{Path: "/media/a.bin"}}}); err != nil {
		t.Fatal(err)
	}
	r.advance(4 * time.Second)
	if got := r.find(ActionCredential); len(got) != 0 {
		t.Fatalf("a request was raised inside the back-off: %+v", got)
	}
	r.advance(time.Second)
	second := r.find(ActionCredential)
	if len(second) != 1 || second[0].RequestID == first[0].RequestID || second[0].Reason != "missing" {
		t.Fatalf("after the back-off: %+v", r.c.Status().Actions)
	}

	// A second deferral in a row waits twice as long.
	if err := r.c.DeferCredential(second[0].RequestID); err != nil {
		t.Fatal(err)
	}
	r.advance(9 * time.Second)
	if got := r.find(ActionCredential); len(got) != 0 {
		t.Fatalf("a request was raised inside the doubled back-off: %+v", got)
	}
	r.advance(time.Second)
	third := r.find(ActionCredential)
	if len(third) != 1 || third[0].RequestID == second[0].RequestID {
		t.Fatalf("after the doubled back-off: %+v", r.c.Status().Actions)
	}
}

// A renewal the app cannot answer keeps the valid ticket: advice stays Direct,
// and the renewal is asked again after the back-off.
func TestEnrollBackoffKeepsAValidTicketOnADeferredRenewal(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0)
	r.advance(31 * time.Minute)
	renew := r.find(ActionCredential)
	if len(renew) != 1 || renew[0].Reason != "renew" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.DeferCredential(renew[0].RequestID); err != nil {
		t.Fatal(err)
	}
	r.advance(4 * time.Second)
	if got := r.find(ActionCredential); len(got) != 0 {
		t.Fatalf("the renewal was asked again inside the back-off: %+v", got)
	}
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("a deferred renewal lost the valid ticket: %+v", a)
	}
	r.advance(2 * time.Second)
	again := r.find(ActionCredential)
	if len(again) != 1 || again[0].Reason != "renew" || again[0].RequestID == renew[0].RequestID {
		t.Fatalf("after the back-off: %+v", r.c.Status().Actions)
	}
}

// A deferral waits for its new request. A host or epoch change that ends the wait
// does not forget the request: the first tick after the floor raises it, with no
// new demand.
func TestEnrollBackoffKeepsTheScheduledRetryAcrossAReset(t *testing.T) {
	resets := map[string]func(r *rig){
		"host":  func(r *rig) { _ = r.c.SetHost(testHost()) },
		"epoch": func(*rig) { SetPlatform(Platform{Foreground: true, RouteEpoch: 1}) },
	}
	for name, reset := range resets {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			if err := r.c.SetHost(testHost()); err != nil {
				t.Fatal(err)
			}
			r.c.NoteIntent(IntentCommitted)
			first := r.find(ActionCredential)
			if len(first) != 1 {
				t.Fatalf("actions = %+v", r.c.Status().Actions)
			}
			if err := r.c.DeferCredential(first[0].RequestID); err != nil {
				t.Fatal(err)
			}
			reset(r)
			r.advance(4 * time.Second)
			if got := r.find(ActionCredential); len(got) != 0 {
				t.Fatalf("a request was raised inside the floor after the %s change: %+v", name, got)
			}
			r.advance(time.Second)
			if again := r.find(ActionCredential); len(again) != 1 || again[0].RequestID == first[0].RequestID {
				t.Fatalf("the scheduled request was forgotten after the %s change: %+v", name, r.c.Status().Actions)
			}
		})
	}
}

// A credential that was set ends the run of deferrals: the next deferral, however
// much later, waits the first wait again.
func TestEnrollBackoffRunEndsWhenACredentialIsSet(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	// Two deferrals in a row put the next wait at 10 s; the third request is answered.
	for _, wait := range []time.Duration{5 * time.Second, 10 * time.Second} {
		acts := r.find(ActionCredential)
		if len(acts) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if err := r.c.DeferCredential(acts[0].RequestID); err != nil {
			t.Fatal(err)
		}
		r.advance(wait)
	}
	r.credential()
	r.advance(31 * time.Minute) // the renewal falls due
	renew := r.find(ActionCredential)
	if len(renew) != 1 || renew[0].Reason != "renew" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.DeferCredential(renew[0].RequestID); err != nil {
		t.Fatal(err)
	}
	r.advance(5 * time.Second)
	if again := r.find(ActionCredential); len(again) != 1 || again[0].RequestID == renew[0].RequestID {
		t.Fatalf("the first wait after an answered request was not 5 s: %+v", r.c.Status().Actions)
	}
}

// SetHost, SetStrict and a new route epoch each end the back-off's doubling and
// any wait beyond the floor: demand asks again at the floor, 5 s after the last
// deferral, and the next deferral waits the first wait.
func TestEnrollBackoffEndsOnHostStrictAndEpochChange(t *testing.T) {
	resets := map[string]func(r *rig){
		"host":   func(r *rig) { _ = r.c.SetHost(testHost()) },
		"strict": func(r *rig) { r.c.SetStrict(true) },
		"epoch":  func(*rig) { SetPlatform(Platform{Foreground: true, RouteEpoch: 1}) },
	}
	for name, reset := range resets {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			if err := r.c.SetHost(testHost()); err != nil {
				t.Fatal(err)
			}
			r.c.NoteIntent(IntentCommitted)
			// Three deferrals in a row put the back-off at 20 s.
			for _, wait := range []time.Duration{5 * time.Second, 10 * time.Second, 0} {
				acts := r.find(ActionCredential)
				if len(acts) != 1 {
					t.Fatalf("actions = %+v", r.c.Status().Actions)
				}
				if err := r.c.DeferCredential(acts[0].RequestID); err != nil {
					t.Fatal(err)
				}
				r.advance(wait)
			}
			if got := r.find(ActionCredential); len(got) != 0 {
				t.Fatalf("a request was raised inside the back-off: %+v", got)
			}
			reset(r)
			r.c.NoteIntent(IntentCommitted)
			if got := r.find(ActionCredential); len(got) != 0 {
				t.Fatalf("the %s change raised %+v inside the floor", name, got)
			}
			r.advance(4 * time.Second)
			if got := r.find(ActionCredential); len(got) != 0 {
				t.Fatalf("a request was raised inside the floor after the %s change: %+v", name, got)
			}
			r.advance(time.Second)
			acts := r.find(ActionCredential)
			if len(acts) != 1 {
				t.Fatalf("at the floor after the %s change: %+v", name, r.c.Status().Actions)
			}
			if err := r.c.DeferCredential(acts[0].RequestID); err != nil {
				t.Fatal(err)
			}
			r.advance(5 * time.Second)
			if again := r.find(ActionCredential); len(again) != 1 || again[0].RequestID == acts[0].RequestID {
				t.Fatalf("the first wait after the %s change was not 5 s: %+v", name, r.c.Status().Actions)
			}
		})
	}
}

// No reset makes the next credential request earlier than policy.EnrollRetryMin
// after the last deferral, and the request that follows is the tick's own, not a
// policy change's.
func TestEveryResetKeepsTheEnrollFloor(t *testing.T) {
	rows := []struct {
		name  string
		setup func(r *rig) // runs before the first request
		reset func(r *rig)
	}{
		{"SetHost", nil, func(r *rig) { _ = r.c.SetHost(testHost()) }},
		{"SetStrict on", nil, func(r *rig) { r.c.SetStrict(true) }},
		{"SetStrict off", func(r *rig) { r.c.SetStrict(true) }, func(r *rig) { r.c.SetStrict(false) }},
		{"epoch change", nil, func(*rig) { SetPlatform(Platform{Foreground: true, RouteEpoch: 1}) }},
		{"RetryEnrollment", nil, func(r *rig) { r.c.RetryEnrollment() }},
		{"RefreshHost on a changed host", nil, func(r *rig) {
			h := testHost()
			h.Origin = "https://other.test"
			_ = r.c.RefreshHost(h)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t, nil)
			if row.setup != nil {
				row.setup(r)
			}
			if err := r.c.SetHost(testHost()); err != nil {
				t.Fatal(err)
			}
			r.c.NoteIntent(IntentCommitted)
			first := r.find(ActionCredential)
			if len(first) != 1 {
				t.Fatalf("actions = %+v", r.c.Status().Actions)
			}
			if err := r.c.DeferCredential(first[0].RequestID); err != nil {
				t.Fatal(err)
			}
			r.advance(time.Second)
			row.reset(r)
			r.c.NoteIntent(IntentCommitted)
			if got := r.find(ActionCredential); len(got) != 0 {
				t.Fatalf("1 s after the deferral, %s raised %+v", row.name, got)
			}
			r.advance(3 * time.Second)
			if got := r.find(ActionCredential); len(got) != 0 {
				t.Fatalf("4 s after the deferral, a request was raised: %+v", got)
			}
			r.advance(time.Second)
			got := r.find(ActionCredential)
			if len(got) != 1 || got[0].RequestID == first[0].RequestID || got[0].Reason == "policy_changed" {
				t.Fatalf("5 s after the deferral, want one request of the tick's own: %+v", r.c.Status().Actions)
			}
		})
	}
}

// A 401 inside the enrollment back-off stops the credential counting at once and
// raises nothing before the floor: the tick asks when it ends, while demand lasts.
func TestA401InsideTheBackoffWaitsForTheFloor(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 0) // the open route keeps coordination alive and demand going
	r.advance(31 * time.Minute)
	first := r.find(ActionCredential)
	if len(first) != 1 || first[0].Reason != "renew" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if err := r.c.DeferCredential(first[0].RequestID); err != nil {
		t.Fatal(err)
	}
	r.advance(time.Second)
	r.session(1).lastOpts().Result(coordclient.Result{Op: "netmap", Code: 401, Err: errRefused})
	if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "no_credential" {
		t.Fatalf("the invalid credential still counts: %+v", a)
	}
	if got := r.find(ActionCredential); len(got) != 0 {
		t.Fatalf("1 s after the deferral, a 401 raised %+v", got)
	}
	r.advance(3 * time.Second)
	if got := r.find(ActionCredential); len(got) != 0 {
		t.Fatalf("4 s after the deferral, a request was raised: %+v", got)
	}
	r.advance(time.Second)
	got := r.find(ActionCredential)
	if len(got) != 1 || got[0].RequestID == first[0].RequestID {
		t.Fatalf("5 s after the deferral, want one new request: %+v", r.c.Status().Actions)
	}
}

// A renewal leaves a run that has not answered yet alive: its first attempt
// still counts when it succeeds, and backs off to try again when it fails.
func TestARunNotYetAnsweredLivesThroughARenewal(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		arrived func(*rig) bool
	}{
		{"succeeds", nil, func(r *rig) bool {
			r.c.mu.Lock()
			defer r.c.mu.Unlock()
			return r.c.coord.ok
		}},
		{"fails", errRefused, func(r *rig) bool { return r.sleepCount() == 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.holdCoord, r.coordErr = true, tc.err
			if err := r.c.SetHost(testHost()); err != nil {
				t.Fatal(err)
			}
			r.c.NoteIntent(IntentCommitted)
			r.credential()
			waitFor(t, func() bool { return r.sessionCount() == 1 })
			r.open("a", 0) // keeps the engine
			r.advance(31 * time.Minute)
			r.credential()
			r.session(1).answerCoordination()
			waitFor(t, func() bool { return tc.arrived(r) })
		})
	}
}
