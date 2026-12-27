package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

func setCost(n NetworkCost) { SetPlatform(Platform{Foreground: true, NetworkCost: n}) }

// setForeground moves the app to the foreground or out of it, on the network it
// is on.
func setForeground(on bool) {
	p := currentPlatform()
	p.Foreground = on
	SetPlatform(p)
}

// lastCall returns the state, number and cost generation of the latest
// SetPlatform call, for a test that delivers calls to a Client itself.
func lastCall() (Platform, uint64, uint64) {
	plat.mu.Lock()
	defer plat.mu.Unlock()
	return plat.cur, plat.seq, plat.costGen
}

// activeRun stands for one active test: its registration and whether the Client
// cancelled it.
type activeRun struct {
	id        uint64
	cancelled bool
	err       error
}

func startRun(c *Client, allowMetered bool) *activeRun {
	a := &activeRun{}
	c.mu.Lock()
	defer c.mu.Unlock()
	a.id, _, a.err = c.startActiveLocked(allowMetered, func() { a.cancelled = true })
	return a
}

// counts ends the run and reports whether its result counts.
func (a *activeRun) counts(c *Client) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.endActiveLocked(a.id)
}

func TestNetworkCostReadsBackNormalized(t *testing.T) {
	r := newRig(t, nil)
	for _, tc := range []struct {
		name, state string
		want        NetworkCost
	}{
		{"empty", `{"network_cost":""}`, ""},
		{"unknown", `{"network_cost":"unknown"}`, ""},
		{"garbage", `{"network_cost":"garbage"}`, ""},
		{"omitted", `{}`, ""},
		{"null", `{"network_cost":null}`, ""},
		{"metered", `{"network_cost":"metered"}`, "metered"},
		{"unmetered", `{"network_cost":"unmetered"}`, "unmetered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setCost(NetworkCostUnmetered) // an omitted field must not keep this
			if tc.want == NetworkCostUnmetered {
				setCost(NetworkCostMetered)
			}
			gen := r.c.Status().Generation
			if err := SetPlatformJSON(tc.state); err != nil {
				t.Fatal(err)
			}
			if got := currentPlatform().NetworkCost; got != tc.want {
				t.Errorf("platform cost = %q, want %q", got, tc.want)
			}
			st := r.c.Status()
			if st.NetworkCost != tc.want {
				t.Errorf("status cost = %q, want %q", st.NetworkCost, tc.want)
			}
			if st.Generation <= gen {
				t.Errorf("a cost change left Status.Generation at %d", st.Generation)
			}
			var p Platform
			if err := json.Unmarshal([]byte(tc.state), &p); err != nil {
				t.Fatal(err)
			}
			if p.NetworkCost != tc.want {
				t.Errorf("unmarshalled cost = %q, want %q", p.NetworkCost, tc.want)
			}
		})
	}
	t.Run("unrecognized Go value", func(t *testing.T) {
		setCost("garbage")
		if got := currentPlatform().NetworkCost; got != "" {
			t.Fatalf("platform cost = %q, want unknown", got)
		}
	})
}

// A change that keeps the network unmetered, and a change after a test has
// ended, cancel nothing.
func TestNetworkCostGatesActiveTests(t *testing.T) {
	r := newRig(t, nil)
	setCost(NetworkCostUnmetered)
	a := startRun(r.c, false)
	if a.err != nil {
		t.Fatalf("start on an unmetered network: %v", a.err)
	}
	SetPlatform(Platform{Foreground: true, LowPower: true, NetworkCost: NetworkCostUnmetered})
	if a.cancelled {
		t.Fatal("a change that kept the network unmetered cancelled the test")
	}

	setCost(NetworkCostUnmetered)
	done := startRun(r.c, false)
	if done.err != nil || !done.counts(r.c) {
		t.Fatalf("an undisturbed test: err = %v, or its result does not count", done.err)
	}
	setCost(NetworkCostMetered)
	if done.cancelled {
		t.Fatal("a finished test was cancelled")
	}
}

// SetPlatform stores the new state before it tells the clients. A test that
// starts, or ends, in between must already see the new cost, unless it may use
// paid data.
func TestSetPlatformOrderRefusesBeforeDelivery(t *testing.T) {
	for _, allowMetered := range []bool{false, true} {
		t.Run(fmt.Sprintf("allowMetered %v", allowMetered), func(t *testing.T) {
			r := newRig(t, nil)
			setCost(NetworkCostUnmetered)
			running := startRun(r.c, allowMetered)

			r.c.mu.Lock()
			unlock := sync.OnceFunc(r.c.mu.Unlock)
			defer unlock()
			delivered := make(chan struct{})
			go func() {
				defer close(delivered)
				setCost(NetworkCostMetered) // blocks in platformChanged on the Client's lock
			}()
			waitFor(t, func() bool { return currentPlatform().NetworkCost == NetworkCostMetered })
			_, _, err := r.c.startActiveLocked(allowMetered, func() {})
			counts := r.c.endActiveLocked(running.id)
			unlock()
			<-delivered

			if refused := errors.Is(err, ErrMetered); refused == allowMetered || allowMetered && err != nil {
				t.Errorf("start between the store and the delivery: err = %v", err)
			}
			if counts != allowMetered {
				t.Errorf("a result that ended after the cost turned metered counts = %v", counts)
			}
		})
	}
}

// A metered state that arrives after the unmetered state that followed it still
// cancels what ran before it and may not use paid data, and nothing that
// started later.
func TestSetPlatformOrderOvertakenMetered(t *testing.T) {
	for _, allowMetered := range []bool{false, true} {
		t.Run(fmt.Sprintf("allowMetered %v", allowMetered), func(t *testing.T) {
			r := newRig(t, nil)
			setCost(NetworkCostUnmetered)
			before := startRun(r.c, allowMetered)
			_, _, genBefore := lastCall()
			unregisterClient(r.c) // the test delivers the two calls itself
			setCost(NetworkCostMetered)
			metered, meteredSeq, _ := lastCall()
			setCost(NetworkCostUnmetered)
			unmetered, unmeteredSeq, gen := lastCall()
			if gen != genBefore+1 {
				t.Fatalf("cost generation = %d, want %d", gen, genBefore+1)
			}

			r.c.platformChanged(metered, unmetered, false, unmeteredSeq)
			if before.cancelled == allowMetered {
				t.Fatalf("a test started before the metered interval cancelled = %v", before.cancelled)
			}
			if r.c.costGen != gen {
				t.Fatalf("the Client's cost generation = %d, want %d", r.c.costGen, gen)
			}
			after := startRun(r.c, allowMetered)
			if after.err != nil {
				t.Fatal(after.err)
			}
			r.c.platformChanged(unmetered, metered, false, meteredSeq)
			if after.cancelled || !after.counts(r.c) {
				t.Fatal("the late metered call cancelled a test that started after its interval")
			}
			if before.counts(r.c) != allowMetered {
				t.Fatalf("the result of the test from before the interval counts = %v", !allowMetered)
			}
		})
	}
}

// A cost change ends a route's watcher, and the reads that follow it make a new
// one.
func TestSpeedWatchReturnsAfterACostChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, s := newWatchRig(t)
		r.c.SetSpeedWatch(true, false)
		u := r.open("a", 8000)
		r.stream(u, 1000, 2*time.Second) // the route has its watcher, not yet a second behind
		setCost(NetworkCostUnknown)
		setCost(NetworkCostUnmetered)
		r.slow(u)
		settle(3 * time.Second)
		if n := s.downloads.Load(); n != 1 {
			t.Fatalf("downloads = %d, want 1", n)
		}
	})
}

func TestSpeedWatchCheckEndsWithItsPermissionOrRoute(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(r *rig)
	}{
		{"allowMetered withdrawn on an unmetered network", func(r *rig) { r.c.SetSpeedWatch(true, false) }},
		{"the route closed", func(r *rig) { r.c.CloseRoute(r.liveRef("a")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, s := newWatchRig(t)
				r.c.SetSpeedWatch(true, true)
				u := r.open("a", 8000)
				s.hold(t, 0)
				r.slow(u)
				s.awaitHeld(t)
				tc.stop(r)
				settle(500 * time.Millisecond)
				if n := len(s.ended); n != 1 {
					t.Fatalf("%d checks ended, want the running one", n)
				}
			})
		})
	}
}

// A call that a later one overtook gives the Client no state, but its network
// change still reaches the engine.
func TestSetPlatformOrderStaleCall(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	unregisterClient(r.c) // the test delivers the calls itself
	start := currentPlatform()
	SetPlatform(Platform{Foreground: true, RouteEpoch: 1})
	first, firstSeq, _ := lastCall()
	SetPlatform(Platform{Foreground: true, RouteEpoch: 2})
	second := currentPlatform()
	SetPlatform(Platform{Foreground: true, RouteEpoch: 2, NetworkCost: NetworkCostMetered})
	third, thirdSeq, _ := lastCall()

	r.c.platformChanged(second, third, false, thirdSeq)
	r.c.mu.Lock()
	r.c.state.Note(2, policy.UDPSlow, r.c.now())
	r.c.mu.Unlock()
	r.c.platformChanged(start, first, true, firstSeq)

	r.c.mu.Lock()
	epoch := r.c.state.Epoch()
	r.c.mu.Unlock()
	if epoch != 2 {
		t.Fatalf("route epoch = %d after a late call, want 2", epoch)
	}
	if !hasFact(r.c.Status(), "udp_slow") {
		t.Fatal("a late call dropped the current epoch's fact")
	}
	if n := r.session(1).changes(); n != 1 {
		t.Fatalf("network changes told to the engine = %d, want 1", n)
	}
}

func TestSetPlatformOrderNewClient(t *testing.T) {
	t.Cleanup(resetPlatform)
	SetPlatform(Platform{Foreground: true, RouteEpoch: 3, NetworkCost: NetworkCostMetered})
	_, seq, gen := lastCall()
	r := newRig(t, nil)
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if r.c.platSeq != seq || r.c.costGen != gen || r.c.state.Epoch() != 3 {
		t.Fatalf("a new Client read call %d, cost generation %d, epoch %d; want %d, %d, 3",
			r.c.platSeq, r.c.costGen, r.c.state.Epoch(), seq, gen)
	}
}

// Concurrent calls, with Clients made among them, leave every Client on the
// latest call's state and the highest cost generation.
func TestSetPlatformOrderConcurrent(t *testing.T) {
	rigs := []*rig{newRig(t, nil)}
	costs := []NetworkCost{NetworkCostUnknown, NetworkCostMetered, NetworkCostUnmetered}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 200 {
				SetPlatform(Platform{Foreground: true, RouteEpoch: int64(g*1000 + i), NetworkCost: costs[(g+i)%len(costs)]})
			}
		})
	}
	for range 4 {
		rigs = append(rigs, newRig(t, nil))
	}
	wg.Wait()

	cur, seq, gen := lastCall()
	for i, r := range rigs {
		r.c.mu.Lock()
		platSeq, costGen, epoch := r.c.platSeq, r.c.costGen, r.c.state.Epoch()
		r.c.mu.Unlock()
		if platSeq != seq || costGen != gen || epoch != cur.RouteEpoch {
			t.Errorf("client %d: call %d, cost generation %d, epoch %d; want %d, %d, %d",
				i, platSeq, costGen, epoch, seq, gen, cur.RouteEpoch)
		}
	}
}
