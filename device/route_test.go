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
		_, err := r.c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/media/a.bin"}}})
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
		if err := r.c.DismissAction(acts[0].ID, ""); err != nil {
			t.Fatal(err)
		}
		if left := r.find(ActionFallback); len(left) != 0 {
			t.Fatalf("DismissAction left %+v", left)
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
	t.Run("an app that rejects the plan fails the open and revokes nothing", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		u := r.open("a", 0)
		ref := r.c.FailOpen("a", "plan_needs_extra_resource")
		acts := r.find(ActionFallback)
		if len(acts) != 1 || acts[0].Reason != "plan_needs_extra_resource" {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if ref.ID != "a" || ref.Serial == 0 || ref.Serial == r.c.routes["a"].serial {
			t.Fatalf("FailOpen ref = %+v, want a new serial of route a", ref)
		}
		if rec := r.get(u); rec.Code != http.StatusOK {
			t.Fatalf("the live route stopped serving after a failed open: status %d", rec.Code)
		}
	})
}

func TestOpenRouteRefusesAnInvalidRoute(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	if _, err := r.c.openRoute(Route{Resources: []Resource{{Path: "/a"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no ID: %v", err)
	}
	if _, err := r.c.openRoute(Route{ID: "a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no resource: %v", err)
	}
	if _, err := r.c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/a/../b"}}}); !errors.Is(err, ErrInvalid) {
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

// The player retries a failed route's URL while the path is still lost: the retry
// read stalls and is cancelled like the first, and the route's action is not
// raised a second time.
func TestAFailedRouteRetryStillStalls(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	u := r.open("a", 0)
	entered, _ := blockedUpstream(r)
	first := startGet(r, u)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached upstream")
	}
	r.session(1).setClass(engine.PathNone)
	r.advance(policy.ProgressWindow + tickEvery)
	if rec := <-first; rec.Code != http.StatusBadGateway {
		t.Fatalf("the first read answered %d, want it canceled", rec.Code)
	}
	if acts := r.find(ActionFallback); len(acts) != 1 {
		t.Fatalf("actions = %+v, want one fallback", r.c.Status().Actions)
	}

	retry := startGet(r, u)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry never reached upstream")
	}
	r.advance(policy.ProgressWindow - time.Millisecond)
	select {
	case <-retry:
		t.Fatal("the retry was canceled before the progress window ended")
	default:
	}
	r.advance(tickEvery)
	select {
	case rec := <-retry:
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("the retry answered %d, want it canceled", rec.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the failed route's retry read was never canceled")
	}
	if acts := r.find(ActionFallback); len(acts) != 1 {
		t.Fatalf("actions = %+v, want the one fallback", r.c.Status().Actions)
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
	if _, err := r.c.openRoute(Route{ID: "paced", NeedKbps: 8000, Paced: true, Resources: []Resource{{Path: "/a"}}}); err != nil {
		t.Fatal(err)
	}
	r.window("paced", 100)
	if _, err := r.c.openRoute(Route{ID: "unknown", Resources: []Resource{{Path: "/b"}}}); err != nil {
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
		urls, err := r.c.openRoute(Route{ID: "a", Wait: true, Resources: []Resource{{Path: "/media/a.bin"}}})
		done <- result{urls, err}
	}()
	awaitReadyCalls(t, r, 1) // the route's wait; no credential, so no UDP watch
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
		_, err := r.c.openRoute(Route{ID: "a", Wait: true, Resources: []Resource{{Path: "/media/a.bin"}}})
		done <- err
	}()
	awaitReadyCalls(t, r, 1)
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
	urls, err := r.c.openRoute(probeRoute("p"))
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
	if _, err := r.c.openRoute(probeRoute("p")); err != nil {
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

// An open that is between its path check and the gateway, or between the stage
// and its activation, when the app goes to the background binds nothing: before
// the gateway stages it, it is not runnable; before it activates, it is not ready.
func TestOpenInFlightAcrossABackgroundTransitionBindsNothing(t *testing.T) {
	for stage, want := range map[string]error{"bind": ErrNotRunnable, "publish": ErrNotReady} {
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
				_, err := r.c.openRoute(Route{ID: "a", Resources: []Resource{{Path: "/media/a.bin"}}})
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("OpenRoute never reached its " + stage + " stage")
			}
			SetPlatform(Platform{})
			close(release)
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("err = %v, want %v", err, want)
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
	if _, err := r.c.openRoute(rt); !errors.Is(err, ErrNotReady) {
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
	if urls, err := r.c.openRoute(Route{ID: "a", NeedKbps: 3000, Regular: true}); err != nil || len(urls) != 0 {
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
	if _, err := r.c.openRoute(probeRoute("p")); err != nil {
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
	urls, err := r.c.openRoute(probeRoute("p"))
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
			if _, err := r.c.openRoute(Route{ID: "a", Regular: true}); err != nil {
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
				urls, err := r.c.openRoute(probeRoute("a"))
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
			if _, err := r.c.openRoute(rt); !errors.Is(err, ErrNotReady) {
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
			_, err := r.c.openRoute(rt)
			done <- err
		}()
		awaitReadyCalls(t, r, 1)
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
		urls, err := r.c.openRoute(probeRoute("p"))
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

// A probe on the Local route is refused before it asks for a credential: it
// would never be served, so no enrollment is worth a round trip.
func TestProbeOnLocalAsksNoCredential(t *testing.T) {
	r := newRig(t, nil)
	if err := r.c.SetHost(testHost()); err != nil {
		t.Fatal(err)
	}
	r.c.SetLocalRoute(true)
	rt := probeRoute("p")
	rt.Wait = true
	if _, err := r.c.openRoute(rt); !errors.Is(err, ErrNotReady) {
		t.Fatalf("err = %v, want ErrNotReady", err)
	}
	if acts := r.find(ActionCredential); len(acts) != 0 {
		t.Fatalf("a probe on the Local route asked for a credential: %+v", acts)
	}
}

// A close names one open. After the app opens a plan again under the same ID, a
// close of the first open reaches nothing of the second.
func TestCloseRef(t *testing.T) {
	t.Run("a retired open's close leaves its successor serving", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 0)
		first := r.liveRef("a")
		SetPlatform(Platform{})
		SetPlatform(Platform{Foreground: true})
		waitFor(t, func() bool { return r.sessionCount() == 2 })
		second := r.open("a", 0)
		r.c.CloseRoute(first)
		r.expectServing(second, "the second open after a close of the first")
		if got := r.liveRef("a"); got == first {
			t.Fatalf("the reopen kept serial %d", got.Serial)
		}
	})
	t.Run("the live open's close revokes it and satisfies only its own actions", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		u := r.open("a", 8000)
		live := r.liveRef("a")
		r.window("a", 1000)
		if len(r.find(ActionSample)) != 1 {
			t.Fatalf("actions = %+v, want the open's sample", r.c.Status().Actions)
		}
		r.c.FailOpen("a", "plan_needs_extra_resource") // another open's action
		r.c.CloseRoute(live)
		r.expectGone(u, "the closed open's token")
		if len(r.find(ActionSample)) != 0 {
			t.Fatalf("the closed open's sample stayed: %+v", r.c.Status().Actions)
		}
		if acts := r.find(ActionFallback); len(acts) != 1 || acts[0].Reason != "plan_needs_extra_resource" {
			t.Fatalf("the other open's action = %+v, want it kept", r.c.Status().Actions)
		}
	})
	t.Run("a close never drops a reopen entry", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 0)
		ref := r.liveRef("a")
		SetPlatform(Platform{})
		SetPlatform(Platform{Foreground: true})
		r.c.CloseRoute(ref)
		if acts := r.find(ActionReopen); len(acts) != 1 || len(acts[0].RouteIDs) != 1 {
			t.Fatalf("actions = %+v, want the reopen request kept", r.c.Status().Actions)
		}
	})
	t.Run("a Regular open closes by its serial", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		st := r.stage(Route{ID: "a", Regular: true})
		if err := st.Activate(); err != nil {
			t.Fatal(err)
		}
		r.c.CloseRoute(RouteRef{ID: "a", Serial: st.Ref().Serial + 1})
		r.c.mu.Lock()
		kept := r.c.regular["a"]
		r.c.mu.Unlock()
		if kept != st.Ref().Serial {
			t.Fatal("another serial's close dropped the Regular open")
		}
		r.c.CloseRoute(st.Ref())
		r.c.mu.Lock()
		_, still := r.c.regular["a"]
		r.c.mu.Unlock()
		if still {
			t.Fatal("the Regular open's own close left it recorded")
		}
	})
}

// A close satisfies the actions of the open it names even when that open is not
// live: a stage that failed, or a route that a host change revoked.
func TestCloseRefClearsItsOwnActions(t *testing.T) {
	t.Run("a failed stage", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		live := r.open("a", 0)
		r.session(1).setClass(engine.PathNone)
		_, err := r.c.StageRoute(context.Background(), mediaRoute("a"))
		var oe *OpenError
		if !errors.As(err, &oe) {
			t.Fatalf("err = %v, want an *OpenError", err)
		}
		if len(r.find(ActionFallback)) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		r.c.CloseRoute(oe.Ref)
		if left := r.find(ActionFallback); len(left) != 0 {
			t.Fatalf("the failed stage's action stayed: %+v", left)
		}
		r.expectServing(live, "the live route after closing a failed stage's ref")
	})
	t.Run("a route that a host change revoked", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 0)
		old := r.liveRef("a")
		h := testHost()
		h.NodeKey[1] = 9
		if err := r.c.SetHost(h); err != nil {
			t.Fatal(err)
		}
		if len(r.find(ActionFallback)) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		r.c.CloseRoute(old)
		if left := r.find(ActionFallback); len(left) != 0 {
			t.Fatalf("the revoked route's action stayed: %+v", left)
		}
	})
	t.Run("another open's action stays", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		first := r.c.FailOpen("a", "one")
		second := r.c.FailOpen("a", "two")
		r.c.CloseRoute(first)
		left := r.find(ActionFallback)
		if len(left) != 1 || left[0].Reason != "two" || left[0].serial != second.Serial {
			t.Fatalf("actions = %+v, want only the second open's", r.c.Status().Actions)
		}
	})
}

// An action leaves with the call that handles it; a gone one is stale.
func TestDismiss(t *testing.T) {
	t.Run("a retired action is stale and changes nothing", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		u := r.open("a", 0)
		r.c.FailOpen("a", "")
		id := r.find(ActionFallback)[0].ID
		if err := r.c.DismissAction(id, ""); err != nil {
			t.Fatal(err)
		}
		if err := r.c.DismissAction(id, ""); !errors.Is(err, ErrStale) {
			t.Fatalf("second dismissal: %v, want ErrStale", err)
		}
		if err := r.c.DismissAction("a-never-raised", ""); !errors.Is(err, ErrStale) {
			t.Fatalf("an unknown action: %v, want ErrStale", err)
		}
		r.expectServing(u, "the live route after a dismissal")
	})
	t.Run("one plan of a reopen request leaves the other listed", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		r.open("a", 0)
		r.open("b", 0)
		SetPlatform(Platform{})
		SetPlatform(Platform{Foreground: true})
		act := r.find(ActionReopen)[0]
		if err := r.c.DismissAction(act.ID, "a"); err != nil {
			t.Fatal(err)
		}
		if err := r.c.DismissAction(act.ID, "a"); !errors.Is(err, ErrStale) {
			t.Fatalf("the same entry again: %v, want ErrStale", err)
		}
		left := r.find(ActionReopen)
		if len(left) != 1 || len(left[0].RouteIDs) != 1 || left[0].RouteIDs[0] != "b" {
			t.Fatalf("actions = %+v, want the request to list b", r.c.Status().Actions)
		}
		if err := r.c.DismissAction(act.ID, "b"); err != nil {
			t.Fatal(err)
		}
		if len(r.find(ActionReopen)) != 0 {
			t.Fatalf("the emptied request stayed: %+v", r.c.Status().Actions)
		}
	})
	t.Run("an action with its own answering call is refused", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.c.SetHost(testHost()); err != nil {
			t.Fatal(err)
		}
		r.c.NoteIntent(IntentCommitted)
		acts := r.find(ActionCredential)
		if len(acts) != 1 {
			t.Fatalf("actions = %+v", r.c.Status().Actions)
		}
		if err := r.c.DismissAction(acts[0].ID, ""); !errors.Is(err, ErrInvalid) {
			t.Fatalf("a credential request: %v, want ErrInvalid", err)
		}
		if len(r.find(ActionCredential)) != 1 {
			t.Fatal("the credential request was dropped")
		}
	})
}
