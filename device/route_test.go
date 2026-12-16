package device

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/device/internal/warm"
	"github.com/darthShadow/shunpike/engine"
)

func TestRouteURLsSurviveAnEngineGenerationSwap(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)
	addr := r.c.gw.Addr()
	if addr == "" {
		t.Fatal("the gateway is not listening with a route open")
	}
	if got := r.get(u).Header().Get("X-Engine"); got != "1" {
		t.Fatalf("served by engine %q, want 1", got)
	}
	r.c.warm.Restart()
	if r.sessionCount() != 2 {
		t.Fatalf("engine generations = %d, want 2", r.sessionCount())
	}
	if got := r.get(u).Header().Get("X-Engine"); got != "2" {
		t.Fatalf("served by engine %q after the swap, want 2", got)
	}
	if now := r.c.gw.Addr(); now != addr {
		t.Fatalf("gateway port changed from %s to %s across the swap", addr, now)
	}
}

func TestRouteWithoutAConfirmedPathRaisesTheFailureAction(t *testing.T) {
	open := func(r *rig) error {
		_, err := r.c.OpenRoute(Route{ID: "a", Resources: []Resource{{Path: "/media/a.bin"}}})
		return err
	}
	t.Run("fallback", func(t *testing.T) {
		r := newRig(t, nil)
		r.startReady = false
		r.ready()
		if err := open(r); !errors.Is(err, ErrNotRunnable) {
			t.Fatalf("err = %v, want ErrNotRunnable", err)
		}
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].RouteID != "a" || acts[0].Reason != "no_path" || acts[0].RequireHTTP11 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		r.c.CloseRoute("a")
		if left := r.find(ActionFallback); len(left) != 0 {
			t.Fatalf("CloseRoute left %+v", left)
		}
	})
	t.Run("stop when strict", func(t *testing.T) {
		r := strictRig(t)
		if err := open(r); !errors.Is(err, ErrNotRunnable) {
			t.Fatalf("err = %v, want ErrNotRunnable", err)
		}
		if len(r.find(ActionStop)) != 1 || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
	t.Run("nothing when the local route covers it", func(t *testing.T) {
		r := newRig(t, nil)
		r.startReady = false
		r.ready()
		r.c.SetLocalRoute(true)
		if err := open(r); !errors.Is(err, ErrNotRunnable) {
			t.Fatalf("err = %v", err)
		}
		if len(r.find(ActionStop))+len(r.find(ActionFallback)) != 0 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
	t.Run("an app that rejects the plan abandons the route", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 0)
		r.c.Abandon("a", "plan_needs_extra_resource")
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].Reason != "plan_needs_extra_resource" {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if r.c.gw.Has("a") {
			t.Fatal("the abandoned route's token still works")
		}
	})
}

func TestOpenRouteRefusesAnInvalidRoute(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if _, err := r.c.OpenRoute(Route{Resources: []Resource{{Path: "/a"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no ID: %v", err)
	}
	if _, err := r.c.OpenRoute(Route{ID: "a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no resource: %v", err)
	}
	if _, err := r.c.OpenRoute(Route{ID: "a", Resources: []Resource{{Path: "/a/../b"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-canonical path: %v", err)
	}
}

// blockedUpstream parks every upstream request until release closes or the
// request is canceled.
func blockedUpstream(r *rig) (entered chan struct{}, release chan struct{}) {
	entered, release = make(chan struct{}, 4), make(chan struct{})
	r.setUpstream(func(id int, req *http.Request) (*http.Response, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return okResponse(id, req), nil
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	})
	return entered, release
}

func startGet(r *rig, target string) chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- r.get(target) }()
	return done
}

func TestStalledReadOnALostPathFallsBackWithinTheWindowPlusOneTick(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)
	entered, _ := blockedUpstream(r)
	done := startGet(r, u)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached upstream")
	}
	r.session(1).setClass(engine.PathNone)

	r.advance(policy.ProgressWindow - time.Millisecond)
	select {
	case <-done:
		t.Fatal("the read was canceled before the progress window ended")
	default:
	}
	if len(r.find(ActionFallback)) != 0 {
		t.Fatalf("early action: %+v", r.c.Status().Actions)
	}

	r.advance(tickEvery)
	select {
	case rec := <-done:
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("canceled read answered %d", rec.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled read was not canceled")
	}
	acts := r.find(ActionFallback)
	if len(acts) != 1 || acts[0].RouteID != "a" || acts[0].Reason != "path_lost" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if !hasFact(r.c.Status(), "direct_unavailable") {
		t.Fatalf("facts = %v", r.c.Status().Facts)
	}
}

func TestStalledReadOnADirectPathKeepsPlaying(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)
	entered, release := blockedUpstream(r)
	done := startGet(r, u)
	<-entered
	r.advance(10 * time.Second) // late pongs, but the path is still direct
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("a read on a direct path was canceled: %+v", acts)
	}
	select {
	case <-done:
		t.Fatal("a read on a direct path was canceled")
	default:
	}
	close(release)
	if rec := <-done; rec.Code != http.StatusOK {
		t.Fatalf("read answered %d", rec.Code)
	}
}

func TestMisdirectedPassesToThePlayerAndAsksForTheRightAction(t *testing.T) {
	misdirected := func(r *rig) {
		r.setUpstream(func(_ int, req *http.Request) (*http.Response, error) {
			return statusResponse(http.StatusMisdirectedRequest, req), nil
		})
	}
	t.Run("fallback", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		u := r.open("a", 0)
		misdirected(r)
		if rec := r.get(u); rec.Code != http.StatusMisdirectedRequest {
			t.Fatalf("the player got %d", rec.Code)
		}
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].Reason != "direct_unavailable" || acts[0].RequireHTTP11 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if !hasFact(r.c.Status(), "direct_unavailable") {
			t.Fatalf("facts = %v", r.c.Status().Facts)
		}
	})
	t.Run("stop when strict", func(t *testing.T) {
		r := strictRig(t)
		r.startReady = true
		u := r.open("a", 0)
		misdirected(r)
		r.get(u)
		if len(r.find(ActionStop)) != 1 || len(r.find(ActionFallback)) != 0 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
	})
	t.Run("regular advice and no action with a local route", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		u := r.open("a", 0)
		r.c.SetLocalRoute(true)
		misdirected(r)
		r.get(u)
		if len(r.find(ActionStop))+len(r.find(ActionFallback)) != 0 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "local_route" {
			t.Fatalf("advice = %+v", a)
		}
	})
}

// sampled brings a client to a direct route "a" that needs 8000 kbps, whose
// direct goodput window read 1000 kbps and raised a sample action.
func sampled(t *testing.T) (*rig, Action) {
	t.Helper()
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	r.window("a", 1000)
	acts := r.find(ActionSample)
	if len(acts) != 1 {
		t.Fatalf("sample actions = %+v", r.c.Status().Actions)
	}
	return r, acts[0]
}

func TestSlowGoodputRaisesOneBoundedSamplePerRoute(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	r.window("a", 9000)
	if len(r.find(ActionSample)) != 0 {
		t.Fatal("a window that met the need raised a sample")
	}
	r.window("a", 1000)
	r.window("a", 900)
	acts := r.find(ActionSample)
	if len(acts) != 1 {
		t.Fatalf("sample actions = %+v", r.c.Status().Actions)
	}
	if a := acts[0]; a.RouteID != "a" || a.SampleID == "" || a.MaxBytes != policy.SampleMaxBytes || a.MaxMs != policy.SampleMaxMs || !a.RequireHTTP11 {
		t.Fatalf("sample = %+v", a)
	}
}

func TestPacedAndUnknownNeedRoutesAreNotJudged(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if _, err := r.c.OpenRoute(Route{ID: "paced", NeedKbps: 8000, Paced: true, Resources: []Resource{{Path: "/a"}}}); err != nil {
		t.Fatal(err)
	}
	r.window("paced", 100)
	if _, err := r.c.OpenRoute(Route{ID: "unknown", Resources: []Resource{{Path: "/b"}}}); err != nil {
		t.Fatal(err)
	}
	r.window("unknown", 100)
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("actions = %+v", acts)
	}
}

func TestSampleFromAnOldEpochIsStale(t *testing.T) {
	r, s := sampled(t)
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
	if len(r.find(ActionSample)) != 0 {
		t.Fatal("the epoch change left the sample action")
	}
	err := r.c.RecordReading(r.reading(false, 20000, "h2", "sample", s.SampleID))
	if !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
	if err := r.c.RecordReading(Reading{Kbps: 1, Bytes: 1, Ms: 1, StartedUnixMs: rigStart.UnixMilli() - 1000, Lanes: 1, Source: "manual", Protocol: "h2"}); !errors.Is(err, ErrStale) {
		t.Fatalf("a reading from before the epoch gave %v, want ErrStale", err)
	}
}

func TestH3SampleEndsTheRuleWithoutADemotion(t *testing.T) {
	r, s := sampled(t)
	if err := r.c.RecordReading(r.reading(false, 20000, "h3", "sample", s.SampleID)); err != nil {
		t.Fatal(err)
	}
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("actions = %+v", acts)
	}
	r.window("a", 800)
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("the rule did not end: %+v", acts)
	}
	if a := r.c.Advise(context.Background()); !a.Direct {
		t.Fatalf("advice = %+v", a)
	}
}

func TestRegularReadingBeatingDirectByTheMarginDemotes(t *testing.T) {
	// 1000 kbps direct; the margin is 125 percent: 1250 beats it, 1249 does not.
	t.Run("beats", func(t *testing.T) {
		r, s := sampled(t)
		if err := r.c.RecordReading(r.reading(false, 1250, "h2", "sample", s.SampleID)); err != nil {
			t.Fatal(err)
		}
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].Reason != "udp_slow" || !acts[0].RequireHTTP11 || acts[0].RouteID != "a" {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if a := r.c.Advise(context.Background()); a.Direct || !a.RequireHTTP11 || a.Reason != "udp_slow" {
			t.Fatalf("advice = %+v", a)
		}
		if cmp := r.c.Comparison(); cmp.Regular == nil || cmp.Regular.Kbps != 1250 {
			t.Fatalf("comparison = %+v", cmp)
		}
	})
	t.Run("short of the margin", func(t *testing.T) {
		r, s := sampled(t)
		if err := r.c.RecordReading(r.reading(false, 1249, "h2", "sample", s.SampleID)); err != nil {
			t.Fatal(err)
		}
		if acts := r.c.Status().Actions; len(acts) != 0 {
			t.Fatalf("actions = %+v", acts)
		}
	})
}

func TestReadingsAreValidatedAndCompared(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	bad := []Reading{
		{Kbps: -1, Bytes: 1, Ms: 1, Lanes: 1, Source: "manual", Protocol: "h2"},
		{Kbps: 1, Bytes: 1, Ms: 0, Lanes: 1, Source: "manual", Protocol: "h2"},
		{Kbps: 1, Bytes: 1, Ms: 1, Lanes: 0, Source: "manual", Protocol: "h2"},
		{Kbps: 1, Bytes: 1, Ms: 1, Lanes: 1, Source: "other", Protocol: "h2"},
		{Kbps: 1, Bytes: 1, Ms: 1, Lanes: 1, Source: "manual", Protocol: "h4"},
		{Direct: true, Kbps: 1, Bytes: 1, Ms: 1, Lanes: 1, Source: "sample", Protocol: "h3"},
	}
	for i, rd := range bad {
		if err := r.c.RecordReading(rd); !errors.Is(err, ErrInvalid) {
			t.Fatalf("reading %d: %v, want ErrInvalid", i, err)
		}
	}
	if cmp := r.c.Comparison(); cmp.Comparable || cmp.Reason != "no_readings" {
		t.Fatalf("comparison = %+v", cmp)
	}
	if err := r.c.RecordReading(r.reading(true, 4000, "h3", "quick", "")); err != nil {
		t.Fatal(err)
	}
	if err := r.c.RecordReading(r.reading(false, 3000, "h2", "quick", "")); err != nil {
		t.Fatal(err)
	}
	r.advance(30 * time.Second)
	cmp := r.c.Comparison()
	if !cmp.Comparable || cmp.Direct == nil || cmp.Regular == nil || cmp.Direct.AgeS != 30 || cmp.Regular.Kbps != 3000 {
		t.Fatalf("comparison = %+v", cmp)
	}
	r.advance(policy.ReadingTTL)
	if cmp := r.c.Comparison(); cmp.Comparable || cmp.Direct != nil {
		t.Fatalf("stale readings compared: %+v", cmp)
	}
}

func TestWaitRouteHoldsDemandFromTheWaitToTheOpenRoute(t *testing.T) {
	r := newRig(t, nil)
	r.startReady = false
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	type result struct {
		urls []string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		urls, err := r.c.OpenRoute(Route{ID: "a", Wait: true, Resources: []Resource{{Path: "/media/a.bin"}}})
		done <- result{urls, err}
	}()
	awaitReadyCalls(t, r, 2) // the readiness watch and the route's wait
	r.advance(warm.CommittedTTL + warm.LikelyTTL + warm.Grace)
	if r.session(1).isClosed() || r.sessionCount() != 1 {
		t.Fatal("the engine was released while a route waited for it")
	}
	r.session(1).makeReady()
	select {
	case res := <-done:
		if res.err != nil || len(res.urls) != 1 {
			t.Fatalf("OpenRoute = %v, %v", res.urls, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OpenRoute did not return")
	}
	if r.session(1).isClosed() || r.sessionCount() != 1 {
		t.Fatal("the engine was released between the wait and the open route")
	}
}

func TestTimedOutWaitRouteReturnsNotReadyWithNoActionAndDropsItsDemand(t *testing.T) {
	r := newRig(t, nil)
	r.startReady = false
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.c.OpenRoute(Route{ID: "a", Wait: true, Resources: []Resource{{Path: "/media/a.bin"}}})
		done <- err
	}()
	awaitReadyCalls(t, r, 2)
	r.expireBudgets()
	if err := <-done; !errors.Is(err, ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	for _, a := range r.c.Status().Actions {
		if a.Kind != ActionCredential {
			t.Fatalf("a timed-out wait raised %+v", a)
		}
	}
	r.advance(warm.Grace + 2*time.Second)
	if !r.session(1).isClosed() {
		t.Fatal("the dropped demand still held the engine")
	}
}

func probeRoute(id string) Route {
	return Route{ID: id, Resources: []Resource{{Path: "/probe", Query: QueryExact, RawQuery: "size=1", OneShot: true}}}
}

// A probe that ended with its GET leaves no listener and holds no demand.
func TestEndedProbeReleasesTheListenerAndItsDemand(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	urls, err := r.c.OpenRoute(probeRoute("p"))
	if err != nil || len(urls) != 1 {
		t.Fatalf("OpenRoute = %v, %v", urls, err)
	}
	if rec := r.get(urls[0]); rec.Code != http.StatusOK {
		t.Fatalf("the probe's GET answered %d", rec.Code)
	}
	if addr := r.c.gw.Addr(); addr != "" {
		t.Fatalf("the listener %q stayed bound after the probe's GET", addr)
	}
	r.advance(warm.CommittedTTL + warm.LikelyTTL + warm.Grace + 2*time.Second)
	if !r.session(1).isClosed() {
		t.Fatal("the ended probe still held the engine")
	}
}

// A probe nobody fetched ends with its life: the listener closes and the demand ends.
func TestUnfetchedProbeEndsWhenItsLifeDoes(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if _, err := r.c.OpenRoute(probeRoute("p")); err != nil {
		t.Fatal(err)
	}
	r.advance(gateway.OneShotLife - 2*time.Second)
	if !r.c.gw.Has("p") {
		t.Fatal("the probe ended before its life did")
	}
	r.advance(3 * time.Second)
	if r.c.gw.Has("p") || r.c.gw.Addr() != "" {
		t.Fatalf("after its life: route open %v, listener %q; want neither", r.c.gw.Has("p"), r.c.gw.Addr())
	}
	r.advance(warm.CommittedTTL + warm.LikelyTTL + warm.Grace + 2*time.Second)
	if !r.session(1).isClosed() {
		t.Fatal("the expired probe still held the engine")
	}
}

// An open that is between its path check and the gateway, or between the gateway
// and the Client's record, when the app goes to the background binds nothing and
// is not runnable.
func TestOpenInFlightAcrossABackgroundTransitionBindsNothing(t *testing.T) {
	for _, stage := range []string{"bind", "publish"} {
		t.Run(stage, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			r := newRig(t, func(o *clientOptions) {
				o.openHook = func(s string) {
					if s == stage {
						entered <- struct{}{}
						<-release
					}
				}
			})
			r.ready()
			done := make(chan error, 1)
			go func() {
				_, err := r.c.OpenRoute(Route{ID: "a", Resources: []Resource{{Path: "/media/a.bin"}}})
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("OpenRoute never reached its " + stage + " stage")
			}
			SetPlatform(Platform{})
			close(release)
			if err := <-done; !errors.Is(err, ErrNotRunnable) {
				t.Fatalf("err = %v, want ErrNotRunnable", err)
			}
			if addr := r.c.gw.Addr(); addr != "" || r.c.gw.Has("a") {
				t.Fatalf("the gateway holds listener %q and route a = %v while suspended", addr, r.c.gw.Has("a"))
			}
			SetPlatform(Platform{Foreground: true})
			if len(r.find(ActionReopen)) != 0 {
				t.Fatalf("a route that never opened was listed for reopen: %+v", r.c.Status().Actions)
			}
		})
	}
}

// A host whose origin, node key or pin differs from the one a route opened for
// revokes it; a change of knobs does not.
func TestNewHostIdentityRevokesOpenRoutes(t *testing.T) {
	changes := map[string]func(*Host){
		"pin":      func(h *Host) { h.TLSPin = base64.StdEncoding.EncodeToString(append(make([]byte, 31), 1)) },
		"node key": func(h *Host) { h.NodeKey[1] = 9 },
		"origin":   func(h *Host) { h.Origin = "https://other.test" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.ready()
			u := r.open("a", 0)
			h := testHost()
			h.ReceiveWindowMiB = 8
			if err := r.c.SetHost(h); err != nil {
				t.Fatal(err)
			}
			if rec := r.get(u); rec.Code != http.StatusOK {
				t.Fatalf("a changed knob revoked the route: status %d", rec.Code)
			}
			change(&h)
			if err := r.c.SetHost(h); err != nil {
				t.Fatal(err)
			}
			if rec := r.get(u); rec.Code != http.StatusNotFound {
				t.Fatalf("after a new %s the old token answered %d, want 404", name, rec.Code)
			}
			if r.c.gw.Has("a") {
				t.Fatalf("route a is still open after a new %s", name)
			}
		})
	}
}

// A Wait route that finds no host is not ready; it raises no action.
func TestWaitRouteWithNoHostReturnsNotReadyAndRaisesNoAction(t *testing.T) {
	r := newRig(t, nil)
	rt := probeRoute("p")
	rt.Wait = true
	if _, err := r.c.OpenRoute(rt); !errors.Is(err, ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("a Wait route raised %+v", acts)
	}
}

// A recovery plan can keep the Direct plan's ID. The regular open then ends the
// Direct route: its token, its route and its demand.
func TestRegularRouteWithTheSameIDRetiresTheDirectRoute(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 8000)
	if urls, err := r.c.OpenRoute(Route{ID: "a", NeedKbps: 3000, Regular: true}); err != nil || len(urls) != 0 {
		t.Fatalf("regular open = %v, %v", urls, err)
	}
	if rec := r.get(u); rec.Code != http.StatusNotFound {
		t.Fatalf("the replaced direct route's token answered %d", rec.Code)
	}
	if r.c.gw.Has("a") {
		t.Fatal("the direct route is still open")
	}
	r.advance(warm.CommittedTTL + warm.LikelyTTL + warm.Grace + 2*time.Second)
	if !r.session(1).isClosed() {
		t.Fatal("the replaced direct route still holds the engine")
	}
	SetPlatform(Platform{})
	SetPlatform(Platform{Foreground: true})
	if acts := r.find(ActionReopen); len(acts) != 0 {
		t.Fatalf("the regular plan was listed for reopen: %+v", acts)
	}
}

// A host that is gone revokes the routes, and the player that lost its URL gets
// the action any other dead path raises. A probe is not a plan and gets none.
func TestUnavailableHostRaisesTheFallbackOfEachRevokedPlanRoute(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)
	if _, err := r.c.OpenRoute(probeRoute("p")); err != nil {
		t.Fatal(err)
	}
	if err := r.c.SetHost(Host{}); err != nil {
		t.Fatal(err)
	}
	if rec := r.get(u); rec.Code != http.StatusNotFound {
		t.Fatalf("the revoked token answered %d", rec.Code)
	}
	acts := r.find(ActionFallback)
	if len(acts) != 1 || acts[0].RouteID != "a" || acts[0].Reason != "no_path" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
}

// A 421 on a probe passes to the caller and writes the cooldown, but no replan
// or stop names a plan that does not exist.
func TestMisdirectedProbeRaisesNoPlanAction(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	urls, err := r.c.OpenRoute(probeRoute("p"))
	if err != nil {
		t.Fatal(err)
	}
	r.setUpstream(func(_ int, req *http.Request) (*http.Response, error) {
		return statusResponse(http.StatusMisdirectedRequest, req), nil
	})
	if rec := r.get(urls[0]); rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("the probe's GET answered %d", rec.Code)
	}
	r.advance(time.Second) // the tick that removes the ended probe
	if acts := r.c.Status().Actions; len(acts) != 0 {
		t.Fatalf("actions = %+v", acts)
	}
	if !hasFact(r.c.Status(), "direct_unavailable") {
		t.Fatalf("facts = %v, want the direct_unavailable cooldown", r.c.Status().Facts)
	}
}

// A route that survives a network change measures the new network: the window
// that spans the change is discarded, the next one counts.
func TestNetworkChangeRestartsTheSlowRuleOnOpenRoutes(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.open("a", 8000)
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
	r.window("a", 1000)
	if len(r.find(ActionSample)) != 0 {
		t.Fatalf("the window that spans the change raised %+v", r.c.Status().Actions)
	}
	r.window("a", 1000)
	acts := r.find(ActionSample)
	if len(acts) != 1 || acts[0].RouteID != "a" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	// The regular reading that beats the new network's window demotes the route,
	// and the fact it writes reaches the next play's advice.
	if err := r.c.RecordReading(r.reading(false, 1250, "h2", "sample", acts[0].SampleID)); err != nil {
		t.Fatal(err)
	}
	if fb := r.find(ActionFallback); len(fb) != 1 || fb[0].Reason != "udp_slow" {
		t.Fatalf("actions = %+v", r.c.Status().Actions)
	}
	if a := r.c.Advise(context.Background()); a.Direct || a.Reason != "udp_slow" || !hasFact(r.c.Status(), "udp_slow") {
		t.Fatalf("advice = %+v, facts = %v; want regular for udp_slow", a, r.c.Status().Facts)
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("stream reset") }
func (failingBody) Close() error             { return nil }

// A request that dies on a lost path, whether the round trip fails or the body
// does after the response began, leaves no open read for the stall watch. The
// route still falls back once the path has stayed lost for the progress window.
func TestFailedUpstreamRequestOnALostPathFallsBack(t *testing.T) {
	fails := map[string]func(int, *http.Request) (*http.Response, error){
		"round trip": func(int, *http.Request) (*http.Response, error) { return nil, errors.New("path closed") },
		"body": func(_ int, req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: failingBody{}, Request: req}, nil
		},
	}
	get := func(r *rig, u string) {
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				panic(v)
			}
		}()
		r.get(u)
	}
	for name, fail := range fails {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.ready()
			u := r.open("a", 0)
			r.setUpstream(fail)
			get(r, u)
			r.session(1).setClass(engine.PathNone)
			r.advance(policy.ProgressWindow - time.Millisecond)
			if acts := r.c.Status().Actions; len(acts) != 0 {
				t.Fatalf("early action: %+v", acts)
			}
			r.advance(tickEvery)
			acts := r.find(ActionFallback)
			if len(acts) != 1 || acts[0].RouteID != "a" || acts[0].Reason != "path_lost" {
				t.Fatalf("actions = %+v", r.c.Status().Actions)
			}
		})
		t.Run(name+" on a direct path", func(t *testing.T) {
			r := newRig(t, nil)
			r.ready()
			u := r.open("a", 0)
			r.setUpstream(fail)
			get(r, u)
			r.advance(10 * time.Second)
			if acts := r.c.Status().Actions; len(acts) != 0 {
				t.Fatalf("a failure on a direct path raised %+v", acts)
			}
		})
	}
}

// A 421 that a route raised after it ended, because a regular plan of the same ID
// replaced it, a new route of that ID opened, or a probe's life ran out, belongs
// to nobody: it changes nothing.
func TestLateMisdirectedFromARetiredRouteChangesNothing(t *testing.T) {
	retire := map[string]func(r *rig){
		"regular plan of the same ID": func(r *rig) {
			if _, err := r.c.OpenRoute(Route{ID: "a", Regular: true}); err != nil {
				r.t.Fatal(err)
			}
		},
		"new route of the same ID": func(r *rig) { r.open("a", 0) },
		"probe expired": func(r *rig) {
			r.advance(gateway.OneShotLife + time.Second)
		},
	}
	for name, end := range retire {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.ready()
			var target string
			if name == "probe expired" {
				urls, err := r.c.OpenRoute(probeRoute("a"))
				if err != nil {
					t.Fatal(err)
				}
				target = urls[0]
			} else {
				target = r.open("a", 0)
			}
			entered, release := make(chan struct{}, 1), make(chan struct{})
			r.setUpstream(func(_ int, req *http.Request) (*http.Response, error) {
				entered <- struct{}{}
				<-release // the request outlives its route: this fake ignores the cancel
				return statusResponse(http.StatusMisdirectedRequest, req), nil
			})
			done := startGet(r, target)
			<-entered
			end(r)
			close(release)
			if rec := <-done; rec.Code != http.StatusMisdirectedRequest {
				t.Fatalf("the player got %d", rec.Code)
			}
			if st := r.c.Status(); len(st.Actions) != 0 || len(st.Facts) != 0 {
				t.Fatalf("a late 421 changed the state: actions %+v, facts %v", st.Actions, st.Facts)
			}
		})
	}
}

// A probe is never served while the app's Local route is active, however the two
// calls overlap.
func TestProbeIsNeverServedWhileTheLocalRouteIsActive(t *testing.T) {
	t.Run("open while active", func(t *testing.T) {
		for _, wait := range []bool{false, true} {
			r := newRig(t, nil)
			if err := r.c.SetHost(testHost()); err != nil {
				t.Fatal(err)
			}
			r.c.SetLocalRoute(true)
			rt := probeRoute("p")
			rt.Wait = wait
			if _, err := r.c.OpenRoute(rt); !errors.Is(err, ErrNotReady) {
				t.Fatalf("wait=%v: err = %v, want ErrNotReady", wait, err)
			}
			if r.c.gw.Has("p") || r.c.gw.Addr() != "" || len(r.find(ActionFallback))+len(r.find(ActionStop)) != 0 {
				t.Fatalf("wait=%v: the refused probe left a route, a listener or an action: %+v", wait, r.c.Status().Actions)
			}
			if n := r.sessionCount(); n != 0 {
				t.Fatalf("wait=%v: the refused probe started %d engines", wait, n)
			}
		}
	})
	t.Run("active during the readiness wait", func(t *testing.T) {
		r := newRig(t, nil)
		r.startReady = false
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		rt := probeRoute("p")
		rt.Wait = true
		done := make(chan error, 1)
		go func() {
			_, err := r.c.OpenRoute(rt)
			done <- err
		}()
		awaitReadyCalls(t, r, 2)
		r.c.SetLocalRoute(true)
		r.session(1).makeReady()
		if err := <-done; !errors.Is(err, ErrNotReady) {
			t.Fatalf("err = %v, want ErrNotReady", err)
		}
		if r.c.gw.Has("p") || r.c.gw.Addr() != "" {
			t.Fatal("a probe was bound after the Local route became active")
		}
	})
	t.Run("active after it opened", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		plan := r.open("a", 0)
		urls, err := r.c.OpenRoute(probeRoute("p"))
		if err != nil {
			t.Fatal(err)
		}
		r.c.SetLocalRoute(true)
		if rec := r.get(urls[0]); rec.Code != http.StatusNotFound {
			t.Fatalf("the probe's token answered %d with Local active, want 404", rec.Code)
		}
		if rec := r.get(plan); rec.Code != http.StatusOK {
			t.Fatalf("a plan route answered %d, want it untouched", rec.Code)
		}
	})
}
