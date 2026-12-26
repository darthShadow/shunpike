package device

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

func TestRegularRouteReleasesAColdCommittedEngine(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if st := r.c.Status(); st.Engine != "active" {
		t.Fatalf("engine = %q", st.Engine)
	}
	if urls, err := r.c.openRoute(Route{ID: "r", NeedKbps: 4000, Regular: true}); urls != nil || err != nil {
		t.Fatalf("regular route: %v, %v", urls, err)
	}
	s := r.session(1)
	if !s.isClosed() {
		t.Fatal("a regular plan left the engine running")
	}
	s.mu.Lock()
	idle := s.idle
	s.mu.Unlock()
	if idle != 1 {
		t.Fatalf("idle connections were closed %d times before the release, want once", idle)
	}
	if st := r.c.Status(); st.Engine != "off" {
		t.Fatalf("engine = %q", st.Engine)
	}
}

func TestLikelyIntentWarmsOnceAndAsksForACredential(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentLikely)
	if r.sessionCount() != 1 {
		t.Fatalf("engine generations = %d, want 1", r.sessionCount())
	}
	if acts := r.find(ActionCredential); len(acts) != 1 || acts[0].Reason != "missing" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	r.advance(30 * time.Second)
	r.c.NoteIntent(IntentLikely) // a repeat does not extend the warm
	r.advance(warm.LikelyTTL - 29*time.Second)
	if !r.session(1).isClosed() {
		t.Fatal("a repeated likely intent extended the warm")
	}
}

func TestColdFitsColumnDoesNothingOnALikelyIntent(t *testing.T) {
	r := newRig(t, func(o *clientOptions) { o.column = warm.ColdFits })
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentLikely)
	if r.sessionCount() != 0 || len(r.find(ActionCredential)) != 0 {
		t.Fatalf("engines = %d, actions = %+v", r.sessionCount(), r.c.Status().Actions)
	}
}

func TestLowPowerEndsALikelyWarmAndBlocksANewOne(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentLikely)
	SetPlatform(Platform{Foreground: true, LowPower: true})
	if !r.session(1).isClosed() {
		t.Fatal("low power left a likely warm running")
	}
	r.c.NoteIntent(IntentLikely)
	if r.sessionCount() != 1 {
		t.Fatalf("a likely intent under low power started an engine")
	}
}

func TestBlockedNetworkIsProbedOnceAndKeepsTheEngineOff(t *testing.T) {
	r := newRig(t, nil)
	r.startReady = false
	r.blocked = true
	h := testHost()
	h.STUNServers = []string{"stun.test:3478"}
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(t, func() bool {
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		return r.c.coord.ok
	})
	r.expireBudgets()
	waitFor(t, func() bool { return hasFact(r.c.Status(), "udp_blocked") })
	if !r.session(1).isClosed() {
		t.Fatal("the engine kept running on a network that blocks UDP")
	}
	if a := r.c.Advise(context.Background()); a.Direct || !a.RequireHTTP11 || a.Reason != "udp_blocked" {
		t.Fatalf("advice = %+v", a)
	}
	// A new network lifts the block and the demand starts the engine again.
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
	waitFor(t, func() bool { return r.sessionCount() == 2 })
	if hasFact(r.c.Status(), "udp_blocked") {
		t.Fatal("the fact outlived its network")
	}
}

// A STUN probe that finds no reply writes udp_blocked only while the engine it
// began on still runs without a direct path.
func TestProbeAnswerAfterTheDirectPathIsConfirmedWritesNoBlock(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	r := newRig(t, func(o *clientOptions) {
		o.probe = func(context.Context, *slog.Logger, []string) bool {
			entered <- struct{}{}
			<-gate
			return true
		}
	})
	r.startReady = false
	h := testHost()
	h.STUNServers = []string{"stun.test:3478"}
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	r.c.NoteIntent(IntentCommitted)
	r.credential()
	waitFor(t, func() bool {
		r.c.mu.Lock()
		defer r.c.mu.Unlock()
		return r.c.coord.ok
	})
	r.expireBudgets()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the STUN probe never ran")
	}
	r.session(1).setClass(engine.PathDirect)
	close(gate)
	// The write, if it happens, follows the probe at once; watch for it briefly.
	for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if hasFact(r.c.Status(), "udp_blocked") {
			t.Fatal("a probe answered after the direct path was confirmed wrote udp_blocked")
		}
	}
	if r.session(1).isClosed() {
		t.Fatal("the engine was closed on a confirmed direct path")
	}
}

// A committed intent starts no engine and asks for no credential while the Client
// cannot use the direct path: without a host, on the Local route, under a refusal,
// or after a status the host lists in StopOn stopped coordination. The engine starts
// when the Client can use it inside the intent's time limit.
func TestCommittedIntentObeysTheGate(t *testing.T) {
	t.Run("local route", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.SetLocalRoute(true)
		r.c.NoteIntent(IntentCommitted)
		if n := r.sessionCount(); n != 0 || len(r.find(ActionCredential)) != 0 {
			t.Fatalf("on the Local route: engines = %d, actions = %+v", n, r.c.Status().Actions)
		}
		r.c.SetLocalRoute(false)
		r.advance(time.Second)
		if n := r.sessionCount(); n != 1 {
			t.Fatalf("engines = %d after the Local route ended, want 1", n)
		}
	})
	t.Run("refusal", func(t *testing.T) {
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
		r.advance(time.Second)
		if !r.session(1).isClosed() {
			t.Fatal("a refusal left the committed engine running")
		}
		r.c.NoteIntent(IntentCommitted)
		if n := r.sessionCount(); n != 1 || len(r.find(ActionCredential)) != 0 {
			t.Fatalf("under a refusal: engines = %d, actions = %+v", n, r.c.Status().Actions)
		}
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		if n := r.sessionCount(); n != 2 {
			t.Fatalf("engines = %d after the refusal ended, want 2", n)
		}
	})
	t.Run("coordination stopped", func(t *testing.T) {
		r := newRig(t, nil)
		h := testHost()
		h.StopOn = []int{403}
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		r.credential()
		waitFor(t, func() bool { return r.session(1).coordinated() == 1 })
		r.session(1).lastOpts().Result(coordclient.Result{Op: "netmap", Code: 403, Err: errRefused})
		r.advance(time.Second)
		if !r.session(1).isClosed() {
			t.Fatal("a stopped coordination left the committed engine running")
		}
		r.c.NoteIntent(IntentCommitted)
		if n := r.sessionCount(); n != 1 {
			t.Fatalf("under a stopped coordination: engines = %d, want 1", n)
		}
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		if n := r.sessionCount(); n != 2 {
			t.Fatalf("engines = %d after SetHost, want 2", n)
		}
	})
	t.Run("no host yet", func(t *testing.T) {
		r := newRig(t, nil)
		r.c.NoteIntent(IntentCommitted)
		if n := r.sessionCount(); n != 0 || len(r.find(ActionCredential)) != 0 {
			t.Fatalf("without a host: engines = %d, actions = %+v", n, r.c.Status().Actions)
		}
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		if n := r.sessionCount(); n != 1 || len(r.find(ActionCredential)) != 1 {
			t.Fatalf("after the host came: engines = %d, actions = %+v, want one of each", n, r.c.Status().Actions)
		}
	})
}

// A likely warm parks within a tick when the Local route begins or a refusal
// holds, and a likely intent under either starts nothing and asks for nothing.
func TestLikelyIntentObeysTheGate(t *testing.T) {
	t.Run("local route begins", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentLikely)
		if r.sessionCount() != 1 {
			t.Fatalf("engines = %d, want 1", r.sessionCount())
		}
		r.c.SetLocalRoute(true)
		r.advance(time.Second)
		if !r.session(1).isClosed() {
			t.Fatal("the Local route left a likely warm running")
		}
	})
	t.Run("refusal", func(t *testing.T) {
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
		r.advance(time.Second)
		r.c.NoteIntent(IntentLikely)
		if n := r.sessionCount(); n != 1 || len(r.find(ActionCredential)) != 0 {
			t.Fatalf("a likely intent under a refusal: engines = %d, actions = %+v", n, r.c.Status().Actions)
		}
	})
}

// The hold keeps the engine while the Client can use it: each gate that stops it
// applying parks the engine within one tick, and lifting the gate brings the
// engine back with no app call, after the intents' own lives are over.
func TestKeepWarm(t *testing.T) {
	host := testHost()
	host.StopOn = []int{403}
	rows := []struct {
		name string
		on   func(r *rig)
		off  func(r *rig)
	}{
		{"Local route", func(r *rig) { r.c.SetLocalRoute(true) }, func(r *rig) { r.c.SetLocalRoute(false) }},
		{"low power",
			func(*rig) { SetPlatform(Platform{Foreground: true, LowPower: true}) },
			func(*rig) { SetPlatform(Platform{Foreground: true}) }},
		{"refusal",
			func(r *rig) {
				r.c.SetStrict(true) // raises a request to refuse, whatever the credential in hand
				acts := r.find(ActionCredential)
				if len(acts) != 1 {
					r.t.Fatalf("actions = %+v", r.c.Status().Actions)
				}
				if err := r.c.RefuseCredential(acts[0].RequestID, "device_limit"); err != nil {
					r.t.Fatal(err)
				}
			},
			func(r *rig) { r.c.RetryEnrollment() }},
		{"StopOn",
			func(r *rig) {
				r.session(1).lastOpts().Result(coordclient.Result{Op: "netmap", Code: 403, Err: errRefused})
			},
			func(r *rig) { _ = r.c.SetHost(host) }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t, nil)
			if err := r.c.SetHost(host); err != nil {
				t.Fatal(err)
			}
			r.c.NoteIntent(IntentCommitted)
			r.credential()
			waitFor(t, func() bool { return r.sessionCount() > 0 && r.session(1).coordinated() > 0 })
			r.c.SetKeepWarm(true)
			r.advance(warm.CommittedTTL + time.Second)
			if r.session(1).isClosed() {
				t.Fatal("the hold let the engine go with the committed intent")
			}
			row.on(r)
			r.advance(time.Second)
			if !r.session(1).isClosed() {
				t.Fatalf("the hold kept the engine under %s", row.name)
			}
			row.off(r)
			r.advance(time.Second)
			waitFor(t, func() bool { return r.sessionCount() == 2 })
		})
	}
	t.Run("udp_blocked", func(t *testing.T) {
		r := newRig(t, nil)
		r.startReady = false
		r.blocked = true
		h := testHost()
		h.STUNServers = []string{"stun.test:3478"}
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		r.c.SetKeepWarm(true)
		r.c.NoteIntent(IntentCommitted)
		r.credential()
		waitFor(t, func() bool {
			r.c.mu.Lock()
			defer r.c.mu.Unlock()
			return r.c.coord.ok
		})
		r.expireBudgets()
		waitFor(t, func() bool { return hasFact(r.c.Status(), "udp_blocked") })
		r.advance(warm.CommittedTTL + time.Second)
		if !r.session(1).isClosed() {
			t.Fatal("the hold kept the engine on a network that blocks UDP")
		}
		SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
		r.advance(time.Second)
		waitFor(t, func() bool { return r.sessionCount() == 2 })
	})
}

// The hold asks for a credential only while it applies: a hidden Client asks
// for none, and the same Client asks once it is visible.
func TestKeepWarmAsksForACredentialOnlyWhileItApplies(t *testing.T) {
	r := newRig(t, nil)
	SetPlatform(Platform{Foreground: false})
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.SetKeepWarm(true)
	r.advance(time.Second)
	if got := r.find(ActionCredential); len(got) != 0 {
		t.Fatalf("a hidden Client asked: %+v", got)
	}
	SetPlatform(Platform{Foreground: true})
	r.advance(time.Second)
	if got := r.find(ActionCredential); len(got) != 1 || got[0].Reason != "missing" {
		t.Fatalf("a visible Client did not ask once: %+v", r.c.Status().Actions)
	}
}

// A Client created while the app is in the background is hidden from the start:
// with keep-warm on it asks for no credential and starts no engine until the app
// is visible.
func TestAClientCreatedHiddenHoldsNothing(t *testing.T) {
	SetPlatform(Platform{Foreground: false})
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.SetKeepWarm(true)
	r.advance(time.Second)
	if got := r.find(ActionCredential); len(got) != 0 || r.sessionCount() != 0 {
		t.Fatalf("a hidden Client: engines = %d, actions = %+v", r.sessionCount(), r.c.Status().Actions)
	}
	SetPlatform(Platform{Foreground: true})
	r.advance(time.Second)
	if got := r.find(ActionCredential); len(got) != 1 || got[0].Reason != "missing" {
		t.Fatalf("a visible Client did not ask once: %+v", r.c.Status().Actions)
	}
	waitFor(t, func() bool { return r.sessionCount() == 1 })
}

// engine_failed is a Status fact from a failed engine start until an engine is
// kept. It stays while a retry runs. A start that the Client replaced writes
// nothing, and a new host, a lost host, the end of demand and Close clear it.
func TestAFailedEngineStartIsAStatusFact(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, gate := newColdRig(t)
		failStarts := func(err error) { r.mu.Lock(); r.launchErr = err; r.mu.Unlock() }
		setHost := func(h Host) {
			t.Helper()
			if err := r.c.SetHost(h); err != nil {
				t.Fatal(err)
			}
		}
		keyed := func(k byte) Host { h := testHost(); h.NodeKey[0] = k; return h }
		want := func(failed bool, when string) Status {
			t.Helper()
			synctest.Wait()
			st := r.c.Status()
			if hasFact(st, "engine_failed") != failed {
				t.Fatalf("%s: facts = %v, want engine_failed present: %t", when, st.Facts, failed)
			}
			return st
		}
		retry := func() { r.advance(warm.StartRetry + time.Second) }
		// holdStarts holds every start that begins from now on until the returned
		// channel closes.
		holdStarts := func() chan struct{} {
			held := make(chan struct{})
			r.mu.Lock()
			r.gate = held
			r.mu.Unlock()
			return held
		}

		r.c.SetKeepWarm(true)
		r.wantStarting()
		setHost(keyed(2))
		failStarts(errors.New("no sockets"))
		successor := holdStarts()
		close(gate)
		before := want(false, "a replaced start failed")
		r.wantStarting() // with no retry wait after the replaced start
		close(successor)
		st := want(true, "a start failed")
		if st.Generation <= before.Generation || st.Advice != before.Advice || st.AdviceReason != before.AdviceReason {
			t.Fatalf("status %+v after %+v: want a new generation and the same advice", st, before)
		}

		held := holdStarts()
		retry()
		r.wantStarting()
		shown := want(true, "a retry under way")
		setHost(keyed(3))
		// The engine is starting before and after, so only the fact has changed.
		if st := want(false, "a new host"); st.Generation <= shown.Generation {
			t.Fatalf("generation %d after %d: dropping the fact woke no watcher", st.Generation, shown.Generation)
		}
		successor = holdStarts()
		close(held)
		want(false, "the old host's retry failed")
		r.wantStarting()
		close(successor)
		want(true, "the new host's start failed")

		setHost(Host{})
		want(false, "a lost host")
		setHost(testHost())
		retry()
		want(true, "a start failed again")

		r.c.SetKeepWarm(false)
		want(false, "demand ended")
		r.c.SetKeepWarm(true)
		want(false, "demand is back and no start has failed since")
		retry()
		want(true, "the next start failed")

		failStarts(nil)
		retry()
		if st := want(false, "an engine was kept"); st.Engine != "active" {
			t.Fatalf("engine = %q, want active", st.Engine)
		}

		failStarts(errors.New("no sockets"))
		setHost(keyed(4))
		want(true, "the next host's start failed")
		if err := r.c.Close(); err != nil {
			t.Fatal(err)
		}
		want(false, "the Client closed")
	})
}

// A failed start belongs to the demand it served: demand that returns does not
// show it again, and a watcher is woken when a regular route ends the demand.
func TestAFailedStartIsForgottenWithItsDemand(t *testing.T) {
	// begin leaves a Client whose engine start waits on gate and then fails.
	begin := func(t *testing.T, demand func(*Client)) (r *rig, gate chan struct{}) {
		t.Helper()
		r, gate = newColdRig(t)
		r.mu.Lock()
		r.launchErr = errors.New("no sockets")
		r.mu.Unlock()
		demand(r.c)
		r.wantStarting()
		return r, gate
	}
	keepWarm := func(c *Client) { c.SetKeepWarm(true) }
	want := func(t *testing.T, r *rig, failed bool, when string) Status {
		t.Helper()
		synctest.Wait()
		st := r.c.Status()
		if hasFact(st, FactEngineFailed) != failed {
			t.Fatalf("%s: facts = %v, want %s present: %t", when, st.Facts, FactEngineFailed, failed)
		}
		return st
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"demand ends and returns between two ticks", func(t *testing.T) {
			r, gate := begin(t, keepWarm)
			close(gate)
			want(t, r, true, "a start failed")
			r.c.SetLocalRoute(true)
			r.c.SetLocalRoute(false)
			want(t, r, false, "demand is back")
		}},
		{"the start fails after its demand ended", func(t *testing.T) {
			r, gate := begin(t, keepWarm)
			r.c.SetLocalRoute(true)
			close(gate)
			synctest.Wait()
			r.c.SetLocalRoute(false)
			want(t, r, false, "demand is back")
		}},
		{"a regular route ends the demand", func(t *testing.T) {
			r, gate := begin(t, func(c *Client) { c.NoteIntent(IntentCommitted) })
			close(gate)
			want(t, r, true, "a start failed")
			if err := r.stage(Route{ID: "a", Regular: true}).Activate(); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			// What a watcher has been told, read without settling as Status does.
			told, err := r.c.WaitChange(context.Background(), -1)
			if err != nil {
				t.Fatal(err)
			}
			if st := want(t, r, false, "playback is regular"); st.Generation != told {
				t.Fatalf("generation %d told after Activate, %d once Status settled: the watcher was not woken", told, st.Generation)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { synctest.Test(t, tc.run) })
	}
}
