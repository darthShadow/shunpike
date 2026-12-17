package engine

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"
)

// rttFixture is one peer on a confirmationEngine whose path follows cur: each
// pong first publishes its endpoint, as magicsock's pong handler does, so Path
// says direct on the endpoint of the latest pong.
type rttFixture struct {
	t   *testing.T
	e   *Engine
	k   key.NodePublic
	cur string
}

func newRTTFixture(t *testing.T) *rttFixture {
	f := &rttFixture{t: t, cur: "192.0.2.1:41641"}
	e, keys := confirmationEngine(1)
	f.e, f.k = e, keys[0]
	return f
}

// pong delivers a direct pong from endpoint with round trip rtt, to a probe sent
// at generation gen.
func (f *rttFixture) pong(endpoint string, rtt time.Duration, gen uint64) {
	pushDirect(f.e, f.k, endpoint)
	f.e.recordPong(f.k, f.e.peer(f.k).DiscoKey(), &ipnstate.PingResult{Endpoint: endpoint, LatencySeconds: rtt.Seconds()}, gen)
}

func (f *rttFixture) minRTT(want time.Duration) {
	f.t.Helper()
	if got := f.e.Path(nodeKey(f.k)).MinRTT; got != want {
		f.t.Fatalf("Path MinRTT=%s, want %s", got, want)
	}
}

func (f *rttFixture) reset() {
	f.e.mu.Lock()
	f.e.resetRTTLocked()
	f.e.mu.Unlock()
}

// MinRTT is the lowest direct round trip on the peer's current endpoint. It
// ignores non-direct pongs, survives a confirmation lapse, restarts on a new
// endpoint, a rebind and a new disco key, and is not reported off a direct path.
func TestMinRTTLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRTTFixture(t)
		const ep = "192.0.2.1:41641"
		f.minRTT(0) // no pong yet

		for _, rtt := range []time.Duration{360 * time.Millisecond, 350 * time.Millisecond, 900 * time.Millisecond} {
			f.pong(ep, rtt, 0)
		}
		f.minRTT(350 * time.Millisecond)

		// A DERP reply or an error reply is no direct round trip.
		f.e.recordPong(f.k, f.e.peer(f.k).DiscoKey(), &ipnstate.PingResult{DERPRegionID: 1, LatencySeconds: 0.001}, 0)
		f.e.recordPong(f.k, f.e.peer(f.k).DiscoKey(), &ipnstate.PingResult{Endpoint: ep, Err: "timeout", LatencySeconds: 0.001}, 0)
		f.minRTT(350 * time.Millisecond)

		// The confirmation lapses, as it does when a throttled link queues the
		// pongs; the late pong that ends the lapse must not set the minimum.
		time.Sleep(2 * confirmationLifetime)
		f.e.mu.Lock()
		_, confirmed := f.e.liveDirectLocked(f.k)
		f.e.mu.Unlock()
		if confirmed {
			t.Fatal("the confirmation did not lapse")
		}
		f.pong(ep, 2*time.Second, 0)
		f.minRTT(350 * time.Millisecond)

		// A direct pong from another endpoint restarts the minimum at its value.
		f.cur = "192.0.2.2:41641"
		f.pong(f.cur, 500*time.Millisecond, 0)
		f.minRTT(500 * time.Millisecond)

		// A rebind forgets it, a pong to a probe sent before the rebind reports no
		// round trip, and the next probe's pong sets it again.
		f.reset()
		f.minRTT(0)
		f.pong(f.cur, 100*time.Millisecond, 0)
		f.minRTT(0)
		f.pong(f.cur, 400*time.Millisecond, 1)
		f.minRTT(400 * time.Millisecond)

		// Off a direct path Path reports none, though the engine keeps it: a clear
		// ends the path and the next push on the same endpoint brings it back.
		f.e.directPathPublished(f.k, magicsock.DirectPath{})
		f.minRTT(0)
		pushDirect(f.e, f.k, f.cur)
		f.minRTT(400 * time.Millisecond)

		// A peer that returns with a new disco key starts over.
		p := f.e.peerConfig[f.k]
		p.DiscoKey = discoKey(key.NewDisco().Public())
		if err := f.e.SetPeers([]Peer{p}); err != nil {
			t.Fatal(err)
		}
		if got := f.e.discovery[f.k].minRTT; got != 0 {
			t.Fatalf("minRTT after a new disco key=%s, want 0", got)
		}
	})
}

// MinRTT belongs to the endpoint it was measured on. A path validated on another
// endpoint carries no round trip, so Path reports none for it until a pong from
// that endpoint measures one, not the previous endpoint's minimum.
func TestMinRTTIsNotReportedForAnotherEndpoint(t *testing.T) {
	const other = "192.0.2.1:55527"
	f := newRTTFixture(t)
	f.pong(f.cur, 350*time.Millisecond, 0)
	f.minRTT(350 * time.Millisecond)

	f.cur = other
	pushDirect(f.e, f.k, other)
	if got := f.e.Path(nodeKey(f.k)); got.Class != PathDirect || got.Endpoint != netip.MustParseAddrPort(other) {
		t.Fatalf("Path=%+v, want direct on %s", got, other)
	}
	f.minRTT(0)
	f.pong(other, 400*time.Millisecond, 0)
	f.minRTT(400 * time.Millisecond)
}
