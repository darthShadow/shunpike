package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// readyEndpoint is where every pong in these tests comes from.
const readyEndpoint = "192.0.2.1:41641"

// readyEngine is a confirmationEngine with one peer, whose disco key it returns.
func readyEngine(t *testing.T, confirmed bool) (*Engine, key.NodePublic, key.DiscoPublic) {
	e, keys := confirmationEngine(1)
	e.ctx = t.Context()
	disco := e.peer(keys[0]).DiscoKey()
	leasePeer(t, e, keys[0], disco, confirmed)
	return e, keys[0], disco
}

// leasePeer applies a peer update holding k, with k's confirmation of e when
// confirmed is set.
func leasePeer(t *testing.T, e *Engine, k key.NodePublic, disco key.DiscoPublic, confirmed bool) {
	p := Peer{NodeKey: nodeKey(k), DiscoKey: discoKey(disco), Expires: time.Now().Add(time.Minute)}
	if confirmed {
		p.Confirmation = &protocol.Confirmation{Peer: e.PublicKey(), DiscoKey: e.DiscoKey(), Endpoint: netip.MustParseAddrPort("192.0.2.2:41641")}
	}
	if err := e.SetPeers([]Peer{p}); err != nil {
		t.Error(err)
	}
}

// recordPings makes answer the disco layer's reaction to the n-th ping and
// returns when each ping left, counted from now.
func recordPings(e *Engine, answer func(n int, cb func(*ipnstate.PingResult))) *[]time.Duration {
	start, sent := time.Now(), new([]time.Duration)
	e.disco.(*confirmationDisco).ping = func(_ tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
		*sent = append(*sent, time.Since(start))
		answer(len(*sent), cb)
	}
	return sent
}

// Ready returns on a direct pong of this call, one later than the next ping
// included, and on nothing else.
func TestReadyWaitsForAPongOfThisCall(t *testing.T) {
	const wait, ms = 1250 * time.Millisecond, time.Millisecond
	for _, c := range []struct {
		name    string
		earlier bool          // a pong published before the call
		rtt     time.Duration // from a ping to its answer; zero: no answer
		relayed bool          // the answer publishes no direct path
		lag     time.Duration // from the answer to the publication of its path
		ready   time.Duration // when Ready returns nil; zero: it does not
		every   time.Duration // the time between pings
		pings   int
	}{
		{name: "fast path", rtt: 20 * ms, ready: 20 * ms, pings: 1},
		{name: "path published after the answer", rtt: 20 * ms, lag: ms, ready: 21 * ms, pings: 1},
		{name: "round trip over 500 ms", rtt: 700 * ms, ready: 700 * ms, every: 500 * ms, pings: 2},
		{name: "only an earlier pong", earlier: true, every: 500 * ms, pings: 3},
		{name: "answers over a relay", rtt: 10 * ms, relayed: true, every: 100 * ms, pings: 13},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, k, _ := readyEngine(t, true)
				if c.earlier {
					pushDirect(e, k, readyEndpoint)
					time.Sleep(ms)
				}
				sent := recordPings(e, func(n int, cb func(*ipnstate.PingResult)) {
					// The first ping leaves while nothing else runs, so a lock
					// held here is Ready's.
					if n == 1 {
						if !e.mu.TryLock() {
							t.Error("Ready pings while it holds e.mu")
						} else {
							e.mu.Unlock()
						}
						if !e.applyMu.TryLock() {
							t.Error("Ready pings while it holds e.applyMu")
						} else {
							e.applyMu.Unlock()
						}
					}
					if c.rtt == 0 {
						return
					}
					time.AfterFunc(c.rtt, func() {
						pong := &ipnstate.PingResult{Endpoint: readyEndpoint}
						switch {
						case c.relayed:
							cb(pong)
						case c.lag > 0:
							// magicsock can run the callback before it
							// publishes the path.
							cb(pong)
							time.Sleep(c.lag)
							pushDirect(e, k, readyEndpoint)
						default:
							answerDirect(e, k, readyEndpoint, cb)
						}
					})
				})
				ctx, cancel := context.WithTimeout(t.Context(), wait)
				defer cancel()
				start := time.Now()
				err := e.Ready(ctx, nodeKey(k))
				got := time.Since(start)
				if c.ready == 0 {
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("Ready = %v after %v, want the deadline", err, got)
					}
				} else if err != nil || got != c.ready {
					t.Errorf("Ready = %v after %v, want nil after %v", err, got, c.ready)
				}
				var want []time.Duration
				for i := range c.pings {
					want = append(want, time.Duration(i)*c.every)
				}
				if !slices.Equal(*sent, want) {
					t.Errorf("pings left at %v, want %v", *sent, want)
				}
				time.Sleep(time.Second) // the answers still due
			})
		})
	}
}

// State that changes while Ready waits is judged as it then is: a pong that a
// Rebind or a removed peer dropped does not count, a confirmation that a lease
// renewal brings does, with no new pong, and a peer whose first lease arrives
// during the call is pinged at the next check.
func TestReadyJudgesTheStateOfTheEngineNow(t *testing.T) {
	const ms = time.Millisecond
	dropped := func(t *testing.T, e *Engine, _ key.NodePublic, _ key.DiscoPublic) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.dropConfirmationsLocked() // what Rebind does to paths and confirmations
	}
	removed := func(t *testing.T, e *Engine, _ key.NodePublic, _ key.DiscoPublic) {
		if err := e.SetPeers(nil); err != nil {
			t.Error(err)
		}
	}
	for _, c := range []struct {
		name     string
		unleased bool // the peer holds no lease when Ready is called
		change   func(*testing.T, *Engine, key.NodePublic, key.DiscoPublic)
		at       time.Duration // when the change and the peer's confirmation arrive
		answered int           // how many pings get a direct pong, 20 ms after each
		ready    time.Duration
	}{
		{name: "Rebind", change: dropped, at: 50 * ms, answered: 2, ready: 120 * ms},
		{name: "peer removed and added again", change: removed, at: 50 * ms, answered: 2, ready: 120 * ms},
		{name: "lease renewal brings the confirmation", at: 150 * ms, answered: 1, ready: 200 * ms},
		{name: "lease arrives during the call", unleased: true, at: 50 * ms, answered: 1, ready: 120 * ms},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, k, disco := readyEngine(t, false)
				if c.unleased {
					removed(t, e, k, disco)
				}
				sent := recordPings(e, func(n int, cb func(*ipnstate.PingResult)) {
					if n <= c.answered {
						time.AfterFunc(20*ms, func() { answerDirect(e, k, readyEndpoint, cb) })
					}
				})
				time.AfterFunc(c.at, func() {
					if c.change != nil {
						c.change(t, e, k, disco)
					}
					leasePeer(t, e, k, disco, true)
				})
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				start := time.Now()
				err := e.Ready(ctx, nodeKey(k))
				if got := time.Since(start); err != nil || got != c.ready {
					t.Errorf("Ready = %v after %v, want nil after %v (pings left at %v)", err, got, c.ready, *sent)
				}
			})
		})
	}
}
