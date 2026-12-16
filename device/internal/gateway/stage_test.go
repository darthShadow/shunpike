package gateway

import (
	"errors"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func okUpstream() *upstream {
	return &upstream{fn: func(r *http.Request) (*http.Response, error) { return reply(r, 200, "x") }}
}

// clocked is a gateway whose clock the test sets, in nanoseconds from zero.
func clocked(t *testing.T, up *upstream) (*Gateway, *atomic.Int64) {
	t.Helper()
	var now atomic.Int64
	g := newGateway(t, up, func(c *Config) { c.Now = func() time.Time { return time.Unix(0, now.Load()) } })
	return g, &now
}

func plain(id string, serial uint64) Spec {
	return Spec{ID: id, Serial: serial, Host: "files.test", Resources: []Resource{{Path: "/files/" + id}}}
}

// A stage names its port, serves nothing and holds the listener until it is
// activated or discarded.
func TestStageServesNothingUntilActivated(t *testing.T) {
	up := okUpstream()
	g := newGateway(t, up, nil)
	st, err := g.Stage(plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	if g.Addr() == "" || g.Has("p1") {
		t.Fatalf("after Stage: listener %q, route live %v; want a listener and no route", g.Addr(), g.Has("p1"))
	}
	if rec := do(g, "GET", st.URLs[0], nil); rec.Code != 404 || up.count() != 0 {
		t.Fatalf("staged token: status %d, upstream calls %d; want 404 and none", rec.Code, up.count())
	}
	if err := g.Activate(st); err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", st.URLs[0], nil); rec.Code != 200 {
		t.Fatalf("activated token: status %d, want 200", rec.Code)
	}
	if err := g.Activate(st); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("second Activate: err = %v, want ErrNotStaged", err)
	}
}

// A Staged value holds the token and the URLs, so it reaches none of the
// gateway's state: Activate and Discard look the stage up by token.
func TestStagedHoldsOnlyValues(t *testing.T) {
	typ := reflect.TypeOf(Staged{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if k := f.Type.Kind(); k != reflect.String && f.Type != reflect.TypeOf([]string(nil)) {
			t.Errorf("Staged.%s is a %s; want a string or a []string", f.Name, f.Type)
		}
	}
}

func TestDiscardReleasesTheListenerUnlessARouteIsLive(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	st, err := g.Stage(plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	g.Discard(st)
	if g.Addr() != "" {
		t.Fatal("the listener stayed bound with a discarded stage and no route")
	}
	if err := g.Activate(st); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("Activate after Discard: err = %v, want ErrNotStaged", err)
	}
	if _, err := open(g, plain("live", 1)); err != nil {
		t.Fatal(err)
	}
	other, err := g.Stage(plain("p2", 2))
	if err != nil {
		t.Fatal(err)
	}
	g.Discard(other)
	if g.Addr() == "" || !g.Has("live") {
		t.Fatal("discarding a stage closed the listener of a live route")
	}
}

// Replacing a live route happens at Activate: until then the old token serves.
func TestActivateReplacesTheLiveRouteOfTheSameID(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	old, err := open(g, plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	st, err := g.Stage(plain("p1", 2))
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", old[0], nil); rec.Code != 200 {
		t.Fatalf("old token while the replacement is staged: status %d, want 200", rec.Code)
	}
	if err := g.Activate(st); err != nil {
		t.Fatal(err)
	}
	if rec := do(g, "GET", old[0], nil); rec.Code != 404 {
		t.Fatalf("old token after Activate: status %d, want 404", rec.Code)
	}
	if rec := do(g, "GET", st.URLs[0], nil); rec.Code != 200 {
		t.Fatalf("new token: status %d, want 200", rec.Code)
	}
}

func TestStageExpiresAfterItsLife(t *testing.T) {
	g, now := clocked(t, okUpstream())
	st, err := g.Stage(plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	now.Store(int64(StageLife) - 1)
	g.Sweep()
	if g.Addr() == "" {
		t.Fatal("a sweep before the stage's life ended closed the listener")
	}
	now.Store(int64(StageLife))
	g.Sweep()
	if g.Addr() != "" {
		t.Fatal("the listener stayed bound after the stage's life ended")
	}
	if err := g.Activate(st); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("Activate after the life: err = %v, want ErrNotStaged", err)
	}
}

// A stage no sweep has reached still refuses Activate once its life is over.
func TestActivateRefusesAnExpiredStage(t *testing.T) {
	g, now := clocked(t, okUpstream())
	st, err := g.Stage(plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	now.Store(int64(StageLife))
	if err := g.Activate(st); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("Activate after the life: err = %v, want ErrNotStaged", err)
	}
	if g.Has("p1") {
		t.Fatal("an expired stage became a live route")
	}
}

// A one-shot route's life starts when it goes live, not when it was staged.
func TestOneShotLifeStartsAtActivate(t *testing.T) {
	g, now := clocked(t, okUpstream())
	st, err := g.Stage(Spec{ID: "probe", Host: "files.test", Resources: []Resource{{Path: "/probe", OneShot: true}}})
	if err != nil {
		t.Fatal(err)
	}
	now.Store(int64(StageLife) - int64(time.Second))
	if err := g.Activate(st); err != nil {
		t.Fatal(err)
	}
	now.Store(int64(StageLife) - int64(time.Second) + int64(OneShotLife) - 1)
	g.Sweep()
	if !g.Has("probe") {
		t.Fatal("the probe ended before OneShotLife counted from Activate")
	}
	now.Store(int64(StageLife) - int64(time.Second) + int64(OneShotLife))
	g.Sweep()
	if g.Has("probe") {
		t.Fatal("the probe outlived OneShotLife counted from Activate")
	}
}

func TestShutdownEndsEveryStage(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	st, err := g.Stage(plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	g.Shutdown()
	if err := g.Activate(st); !errors.Is(err, ErrSuspended) {
		t.Fatalf("Activate while suspended: err = %v, want ErrSuspended", err)
	}
	g.Resume()
	if err := g.Activate(st); !errors.Is(err, ErrNotStaged) {
		t.Fatalf("Activate after Resume: err = %v, want ErrNotStaged", err)
	}
	if _, err := g.Stage(plain("p2", 2)); err != nil {
		t.Fatalf("Stage after Resume: %v", err)
	}
}

func TestStopRefusesStageAndActivate(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	st, err := g.Stage(plain("p1", 1))
	if err != nil {
		t.Fatal(err)
	}
	g.Stop()
	if err := g.Activate(st); err == nil {
		t.Fatal("Activate succeeded after Stop")
	}
	if _, err := g.Stage(plain("p2", 2)); err == nil {
		t.Fatal("Stage succeeded after Stop")
	}
}

// A close that a retired generation raised late must not revoke its successor.
func TestCloseIgnoresAnotherGeneration(t *testing.T) {
	g := newGateway(t, okUpstream(), nil)
	urls, err := open(g, plain("p1", 2))
	if err != nil {
		t.Fatal(err)
	}
	g.Close(RouteRef{ID: "p1", Serial: 1})
	if rec := do(g, "GET", urls[0], nil); rec.Code != 200 {
		t.Fatalf("after a close of serial 1: status %d, want 200", rec.Code)
	}
	g.Close(RouteRef{ID: "p1", Serial: 2})
	if rec := do(g, "GET", urls[0], nil); rec.Code != 404 {
		t.Fatalf("after a close of serial 2: status %d, want 404", rec.Code)
	}
}
