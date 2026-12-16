package device

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
)

func mediaRoute(id string) Route {
	return Route{ID: id, Resources: []Resource{{Path: "/media/a.bin"}}}
}

// stage stages a route and fails the test when it cannot.
func (r *rig) stage(rt Route) *Staged {
	r.t.Helper()
	st, err := r.c.StageRoute(context.Background(), rt)
	if err != nil {
		r.t.Fatalf("StageRoute(%s): %v", rt.ID, err)
	}
	return st
}

// liveRef returns the ref of the live open of route id.
func (r *rig) liveRef(id string) RouteRef {
	r.t.Helper()
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	rt := r.c.routes[id]
	if rt == nil {
		r.t.Fatalf("route %s is not open", id)
	}
	return RouteRef{ID: id, Serial: rt.serial}
}

// idle advances past every demand's end, so a session still open is held by one.
func (r *rig) idle() { r.advance(warm.CommittedTTL + warm.LikelyTTL + warm.Grace + 2*time.Second) }

func (r *rig) expectServing(u string, what string) {
	r.t.Helper()
	if rec := r.get(u); rec.Code != http.StatusOK {
		r.t.Fatalf("%s: status %d, want 200", what, rec.Code)
	}
}

func (r *rig) expectGone(u string, what string) {
	r.t.Helper()
	if rec := r.get(u); rec.Code != http.StatusNotFound {
		r.t.Fatalf("%s: status %d, want 404", what, rec.Code)
	}
}

func TestStageSequence(t *testing.T) {
	t.Run("a stage serves nothing and changes no live route", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		before := r.c.routes["a"].serial
		st := r.stage(mediaRoute("a"))
		if len(st.URLs()) != 1 || st.Ref().ID != "a" || st.Ref().Serial == before {
			t.Fatalf("stage = %v, %+v; live serial %d", st.URLs(), st.Ref(), before)
		}
		r.expectGone(st.URLs()[0], "the staged token")
		r.expectServing(live, "the live token while a same-ID stage waits")
		if r.c.routes["a"].serial != before {
			t.Fatal("staging replaced the live route")
		}
	})

	t.Run("a discarded same-ID stage leaves the live route serving", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		st := r.stage(mediaRoute("a"))
		st.Discard()
		st.Discard()
		r.expectGone(st.URLs()[0], "the discarded token")
		r.expectServing(live, "the live token after a discard")
		if err := st.Activate(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("Activate after Discard: %v, want ErrNotReady", err)
		}
		r.expectServing(live, "the live token after a refused activation")
	})

	t.Run("a same-ID stage cancelled during its wait leaves the live route serving", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		r.mu.Lock()
		r.startReady = false
		r.mu.Unlock()
		r.c.warm.Restart()
		waitFor(t, func() bool { return r.sessionCount() == 2 })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rt := mediaRoute("a")
		rt.Wait = true
		done := make(chan error, 1)
		go func() {
			_, err := r.c.StageRoute(ctx, rt)
			done <- err
		}()
		waitFor(t, func() bool { return len(r.session(2).entered) >= 2 }) // the readiness watch and the stage's wait
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("StageRoute did not return after its context ended")
		}
		r.expectServing(live, "the live token after a cancelled stage")
		if acts := r.find(ActionFallback); len(acts) != 0 {
			t.Fatalf("a cancelled stage raised %+v", acts)
		}
		r.c.mu.Lock()
		left := len(r.c.stages)
		r.c.mu.Unlock()
		if left != 0 {
			t.Fatalf("%d stages left after the cancel", left)
		}
	})

	t.Run("an expired same-ID stage leaves the live route serving", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		st := r.stage(mediaRoute("a"))
		r.advance(gateway.StageLife + time.Second)
		r.expectGone(st.URLs()[0], "the expired token")
		r.expectServing(live, "the live token after a stage expired")
		if err := st.Activate(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("Activate after expiry: %v, want ErrNotReady", err)
		}
	})

	t.Run("a discarded new-ID stage leaves no token, no demand and no route", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(mediaRoute("b"))
		u := st.URLs()[0]
		st.Discard()
		r.expectGone(u, "the discarded token")
		if r.c.gw.Has("b") || len(r.c.routes) != 0 || r.c.gw.Addr() != "" {
			t.Fatalf("after the discard: gateway route %v, routes %d, listener %q", r.c.gw.Has("b"), len(r.c.routes), r.c.gw.Addr())
		}
		r.idle()
		if !r.session(1).isClosed() {
			t.Fatal("the discarded stage still held the engine")
		}
	})

	t.Run("a stage holds the engine until it ends, and its route keeps the hold", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(mediaRoute("a"))
		r.advance(gateway.StageLife - 5*time.Second)
		if r.session(1).isClosed() {
			t.Fatal("the engine was released while a stage waited to be activated")
		}
		if err := st.Activate(); err != nil {
			t.Fatal(err)
		}
		r.advance(warm.Grace + 2*time.Second)
		if r.session(1).isClosed() {
			t.Fatal("the engine was released while the route it activated was open")
		}
		r.c.CloseRoute(st.Ref())
		r.idle()
		if !r.session(1).isClosed() {
			t.Fatal("the closed route still held the engine")
		}
	})

	t.Run("activation replaces the live route of the same ID only then", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		st := r.stage(mediaRoute("a"))
		r.expectServing(live, "the live token before Activate")
		r.expectGone(st.URLs()[0], "the staged token before Activate")
		if err := st.Activate(); err != nil {
			t.Fatal(err)
		}
		r.expectGone(live, "the replaced token")
		r.expectServing(st.URLs()[0], "the activated token")
		if rt := r.c.routes["a"]; rt == nil || rt.serial != st.Ref().Serial {
			t.Fatalf("route a = %+v, want serial %d", rt, st.Ref().Serial)
		}
		if err := st.Activate(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("second Activate: %v, want ErrNotReady", err)
		}
	})

	t.Run("a stage made before the app hides is refused after it returns", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(mediaRoute("a"))
		u := st.URLs()[0]
		SetPlatform(Platform{})
		SetPlatform(Platform{Foreground: true})
		if err := st.Activate(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("Activate after Resume: %v, want ErrNotReady", err)
		}
		r.expectGone(u, "the stage's token on the new port")
		if r.c.gw.Has("a") || len(r.c.routes) != 0 {
			t.Fatal("a stage from before the suspension became a route")
		}
		r.advance(warm.Grace + time.Second)
		if r.c.warm.Wants() {
			t.Fatal("the stage's demand outlived the suspension")
		}
	})

	t.Run("a stage made for another host identity is refused", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(mediaRoute("a"))
		h := testHost()
		h.NodeKey[1] = 9
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		if err := st.Activate(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("Activate after a new node key: %v, want ErrNotReady", err)
		}
		if r.c.gw.Has("a") || len(r.c.routes) != 0 {
			t.Fatal("a stage for the old host became a route")
		}
	})

	t.Run("a stage survives a host that keeps its identity", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(mediaRoute("a"))
		h := testHost()
		h.ReceiveWindowMiB = 8
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		if err := st.Activate(); err != nil {
			t.Fatalf("Activate after a knob change: %v", err)
		}
	})

	t.Run("Activate after Close returns ErrClosed", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(mediaRoute("a"))
		if err := r.c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := st.Activate(); !errors.Is(err, ErrClosed) {
			t.Fatalf("Activate after Close: %v, want ErrClosed", err)
		}
	})

	t.Run("a probe's stage is refused once the Local route is active", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(probeRoute("p"))
		r.c.SetLocalRoute(true)
		if err := st.Activate(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("Activate under Local: %v, want ErrNotReady", err)
		}
		if acts := r.find(ActionFallback); len(acts) != 0 {
			t.Fatalf("a refused probe raised %+v", acts)
		}
	})

	t.Run("a Regular stage records nothing until it is activated", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 8000)
		st := r.stage(Route{ID: "a", NeedKbps: 3000, Regular: true})
		if st.URLs() != nil {
			t.Fatalf("a Regular stage has URLs %v", st.URLs())
		}
		r.expectServing(live, "the live token under a Regular stage")
		if err := st.Activate(); err != nil {
			t.Fatal(err)
		}
		r.expectGone(live, "the token after a Regular activation")
		r.c.mu.Lock()
		serial, ok := r.c.regular["a"]
		_, direct := r.c.routes["a"]
		r.c.mu.Unlock()
		if !ok || serial != st.Ref().Serial || direct {
			t.Fatalf("regular = %d, %v; direct route present %v", serial, ok, direct)
		}
	})
}

func TestStageFailure(t *testing.T) {
	t.Run("a failed stage raises a fallback under its own serial and the live route keeps serving", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		liveSerial := r.c.routes["a"].serial
		r.session(1).setClass(engine.PathNone) // no confirmed path any more
		_, err := r.c.StageRoute(context.Background(), mediaRoute("a"))
		var oe *OpenError
		if !errors.As(err, &oe) || !errors.Is(err, ErrNotRunnable) {
			t.Fatalf("err = %v, want an *OpenError wrapping ErrNotRunnable", err)
		}
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].RouteID != "a" || acts[0].serial != oe.Ref.Serial || oe.Ref.Serial == liveSerial {
			t.Fatalf("actions = %+v, error ref = %+v, live serial %d", r.c.Status().Actions, oe.Ref, liveSerial)
		}
		r.expectServing(live, "the live token after a failed stage")
		if r.c.routes["a"].failed {
			t.Fatal("the failed stage marked the live route failed")
		}
	})

	t.Run("a strict client gets a stop", func(t *testing.T) {
		r := strictRig(t)
		_, err := r.c.StageRoute(context.Background(), mediaRoute("a"))
		var oe *OpenError
		if !errors.As(err, &oe) || !errors.Is(err, ErrNotRunnable) {
			t.Fatalf("err = %v, want an *OpenError wrapping ErrNotRunnable", err)
		}
		acts := r.find(ActionStop)
		if len(acts) != 1 || acts[0].serial != oe.Ref.Serial || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("actions = %+v, error ref = %+v", r.c.Status().Actions, oe.Ref)
		}
	})

	t.Run("a failed stage releases its own demand and no one else's", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 0)
		r.session(1).setClass(engine.PathNone)
		if _, err := r.c.StageRoute(context.Background(), mediaRoute("a")); !errors.Is(err, ErrNotRunnable) {
			t.Fatalf("err = %v", err)
		}
		r.idle()
		if r.session(1).isClosed() {
			t.Fatal("a failed stage released the live route's demand")
		}
	})

	t.Run("FailOpen raises the failure action and revokes nothing", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		ref := r.c.FailOpen("a", "plan_needs_extra_resource")
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].Reason != "plan_needs_extra_resource" || acts[0].serial != ref.Serial || ref.Serial == r.c.routes["a"].serial {
			t.Fatalf("actions = %+v, ref = %+v", r.c.Status().Actions, ref)
		}
		r.expectServing(live, "the live token after FailOpen")
	})
}
