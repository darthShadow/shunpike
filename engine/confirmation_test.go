package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// Only the disco network boundary is replaced; Engine.Ping and the direct-path
// record use their real implementation, with synctest's virtual clock.
type confirmationDisco struct {
	ping   func(tailcfg.NodeView, *ipnstate.PingResult, int, func(*ipnstate.PingResult))
	key    key.DiscoPublic
	status func(*ipnstate.StatusBuilder)
}

func (d *confirmationDisco) Ping(n tailcfg.NodeView, r *ipnstate.PingResult, size int, cb func(*ipnstate.PingResult)) {
	d.ping(n, r, size, cb)
}
func (d *confirmationDisco) DiscoPublicKey() key.DiscoPublic { return d.key }
func (d *confirmationDisco) UpdateStatus(sb *ipnstate.StatusBuilder) {
	if d.status != nil {
		d.status(sb)
	}
}

// trustWindow is how long magicsock trusts a direct address after a pong
// (trustUDPAddrDuration in the fork): the ValidUntil the helpers below push.
const trustWindow = 6500 * time.Millisecond

// pushDirect is magicsock publishing a trusted direct pong from endpoint for k,
// under the disco key the engine holds for it. It returns the number of
// connections the engine probed.
func pushDirect(e *Engine, k key.NodePublic, endpoint string) int {
	return e.directPathPublished(k, magicsock.DirectPath{
		Addr:       netip.MustParseAddrPort(endpoint),
		Disco:      e.peer(k).DiscoKey(),
		ValidUntil: mono.Now().Add(trustWindow),
		Changed:    true,
	})
}

// answerDirect is magicsock answering a probe with a direct pong: the pong handler
// publishes the path first, then runs the ping callback.
func answerDirect(e *Engine, k key.NodePublic, endpoint string, cb func(*ipnstate.PingResult)) {
	pushDirect(e, k, endpoint)
	cb(&ipnstate.PingResult{Endpoint: endpoint})
}

func confirmationEngine(count int) (*Engine, []key.NodePublic) {
	e := newEngineState(Config{PrivateKey: NodePrivateFromBytes(key.NewNode().Raw32())})
	e.disco = &confirmationDisco{key: key.NewDisco().Public()}
	var keys []key.NodePublic
	for range count {
		n := &tailcfg.Node{Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public()}
		e.peers[n.Key] = n.View()
		e.peerConfig[n.Key] = Peer{NodeKey: nodeKey(n.Key), DiscoKey: discoKey(n.DiscoKey), Expires: time.Now().Add(time.Minute)}
		e.discovery[n.Key] = directDiscovery{first: time.Now()}
		keys = append(keys, n.Key)
	}
	return e, keys
}

func TestSlowPeerDoesNotDelayConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(2)
		e.disco.(*confirmationDisco).ping = func(n tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
			if n.Key() == keys[1] {
				answerDirect(e, keys[1], "192.0.2.1:41641", cb)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); e.probePeers(ctx, keys) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		if confirmationStatus(e, keys[1]).Pong == nil {
			t.Fatal("responsive peer has no confirmation while the first peer waits")
		}
	})
}

func TestConfirmationProbeConcurrencyIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(80)
		started := make(chan key.NodePublic, len(keys))
		e.disco.(*confirmationDisco).ping = func(n tailcfg.NodeView, _ *ipnstate.PingResult, _ int, _ func(*ipnstate.PingResult)) {
			started <- n.Key()
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); e.probePeers(ctx, keys) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		if got := len(started); got != 32 {
			t.Fatalf("in-flight probes=%d, want bounded pool of 32", got)
		}
		cancel()
		<-done
		if got := len(started); got != 32 {
			t.Fatalf("probes after cancellation=%d, want 32", got)
		}
	})
}

func TestLiveConfirmationsKeepEveryPeerAndItsPongTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const peers = 65
		e, keys := confirmationEngine(peers)
		endpoint := netip.MustParseAddrPort("192.0.2.1:41641")
		pongAt := map[protocol.NodeKey]time.Time{}
		var last time.Time
		for _, k := range keys {
			pushDirect(e, k, endpoint.String())
			last = time.Now()
			pongAt[nodeKey(k)] = last
			time.Sleep(10 * time.Millisecond)
		}
		got := e.LiveConfirmations()
		if len(got) != peers {
			t.Fatalf("LiveConfirmations() holds %d entries, want %d", len(got), peers)
		}
		for _, c := range got {
			want, ok := pongAt[c.Peer]
			if !ok || !c.LastPong.Equal(want) || c.Endpoint != endpoint {
				t.Fatalf("LiveConfirmations() entry peer=%x endpoint=%v lastPong=%v, want endpoint %v and the pong at %v", c.Peer, c.Endpoint, c.LastPong, endpoint, want)
			}
			delete(pongAt, c.Peer)
		}
		time.Sleep(time.Until(last.Add(confirmationLifetime)))
		if got := e.LiveConfirmations(); len(got) != 0 {
			t.Fatalf("LiveConfirmations() holds %d entries %v after the last pong, want none", len(got), confirmationLifetime)
		}
	})
}

func TestConfirmationSurvivesSingleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(1)
		k := keys[0]
		pushDirect(e, k, "192.0.2.1:41641")
		e.disco.(*confirmationDisco).ping = func(tailcfg.NodeView, *ipnstate.PingResult, int, func(*ipnstate.PingResult)) {}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		if _, err := e.ping(ctx, k); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Ping error=%v, want deadline exceeded", err)
		}
		if confirmationStatus(e, k).Pong == nil {
			t.Fatal("one 500 ms timeout erased a fresh direct confirmation")
		}
	})
}

// A confirmation lapses at the earlier of its two bounds with no reader, and the
// expiry loop wakes registration at that instant. Here the lifetime is earlier.
func TestConfirmationExpiresByAge(t *testing.T) {
	for _, observer := range []string{"path", "registration"} {
		t.Run(observer, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, keys := confirmationEngine(1)
				k := keys[0]
				ctx, cancel := context.WithCancel(t.Context())
				e.ctx = ctx
				done := make(chan struct{})
				go func() { defer close(done); e.expiryLoop() }()
				defer func() { cancel(); <-done }()
				pushDirect(e, k, "192.0.2.1:41641")
				time.Sleep(confirmationLifetime - time.Millisecond)
				synctest.Wait()
				if confirmationStatus(e, k).Pong == nil {
					t.Fatalf("confirmation expired before its %v lifetime", confirmationLifetime)
				}
				<-e.endpointChanged // the push's own wake
				time.Sleep(time.Millisecond)
				synctest.Wait()
				if observer == "path" {
					if confirmationStatus(e, k).Pong != nil {
						t.Fatal("aged confirmation still appears in path status")
					}
				} else {
					r, err := e.Registration()
					if err != nil {
						t.Fatal(err)
					}
					if slices.ContainsFunc(r.Confirmations, func(c protocol.Confirmation) bool { return c.Peer == nodeKey(k) }) {
						t.Fatal("aged confirmation still published to the peer")
					}
				}
				select {
				case <-e.endpointChanged:
				default:
					t.Fatal("expiration did not wake registration")
				}
			})
		})
	}
}

func TestConfirmationRetriesAndKeepsLiveness(t *testing.T) {
	e, keys := confirmationEngine(1)
	calls := 0
	e.disco.(*confirmationDisco).ping = func(_ tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
		calls++
		if calls == 1 {
			cb(&ipnstate.PingResult{Endpoint: "192.0.2.1:41641", DERPRegionID: 1})
			return
		}
		answerDirect(e, keys[0], "192.0.2.1:41641", cb)
	}
	e.probePeers(t.Context(), keys)
	if confirmationStatus(e, keys[0]).Pong != nil {
		t.Fatal("non-direct reply confirmed a direct path")
	}
	e.probePeers(t.Context(), keys)
	if confirmationStatus(e, keys[0]).Pong == nil {
		t.Fatal("retry failed to confirm direct path")
	}
	e.probePeers(t.Context(), keys)
	if calls != 3 {
		t.Fatalf("probes=%d, want 3 including liveness after confirmation", calls)
	}
}

func TestConfirmationKeepsHealthyPathDirect(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, keys := confirmationEngine(1)
				// The same confirmation rule applies to either role.
				k := keys[0]
				d := e.disco.(*confirmationDisco)
				d.ping = func(_ tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
					answerDirect(e, k, "192.0.2.20:41641", cb)
				}
				e.probePeers(t.Context(), keys)
				for sample := 0; sample <= 120; sample++ {
					if got := confirmationStatus(e, k).ObservedPath(); got != "direct" {
						t.Fatalf("healthy %s path at %s=%q, want direct", role, time.Duration(sample)*25*time.Millisecond, got)
					}
					if sample%20 == 0 {
						e.probePeers(t.Context(), keys)
					}
					time.Sleep(25 * time.Millisecond)
				}
			})
		})
	}
}

func TestConfirmationRevokesLostReplies(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, keys := confirmationEngine(1)
				// The same confirmation rule applies to either role.
				k := keys[0]
				d := e.disco.(*confirmationDisco)
				d.ping = func(_ tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
					answerDirect(e, k, "192.0.2.20:41641", cb)
				}
				e.probePeers(t.Context(), keys)
				if got := confirmationStatus(e, k).ObservedPath(); got != "direct" {
					t.Fatalf("initial path=%q, want direct", got)
				}
				d.ping = func(tailcfg.NodeView, *ipnstate.PingResult, int, func(*ipnstate.PingResult)) {}
				time.Sleep(500 * time.Millisecond)
				e.probePeers(t.Context(), keys)
				time.Sleep(500 * time.Millisecond)
				e.probePeers(t.Context(), keys)
				if got := confirmationStatus(e, k).ObservedPath(); got != "none" {
					t.Fatalf("%s path after lost replies=%q, want unknown within 2 seconds", role, got)
				}
			})
		})
	}
}

// scriptedProbes runs the engine's real probe loop against one peer on the
// direct path. Ping n, counted from 0, is answered after rtt(n); a negative
// round trip loses the ping or its pong. It returns the time of the latest
// pong and a stop function.
func scriptedProbes(t *testing.T, e *Engine, k key.NodePublic, rtt func(n int) time.Duration) (lastPong func() time.Time, stop func()) {
	t.Helper()
	const endpoint = "192.0.2.20:41641"
	var mu sync.Mutex
	var pings int
	var last time.Time
	d := e.disco.(*confirmationDisco)
	d.ping = func(_ tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
		mu.Lock()
		n := pings
		pings++
		mu.Unlock()
		r := rtt(n)
		if r < 0 {
			return
		}
		time.AfterFunc(r, func() {
			mu.Lock()
			last = time.Now()
			mu.Unlock()
			answerDirect(e, k, endpoint, cb)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); e.probeLoop(ctx) }()
	lastPong = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
	stop = func() {
		cancel()
		<-done
	}
	return lastPong, stop
}

// One lost probe must not clear a direct confirmation, even when the pong
// after the loss takes longer than the last good one. The loop probes every
// probePeriod, so a lost probe leaves 2*probePeriod between two pongs plus
// the change in round trip; the sampler reads the path every 20 ms.
func TestConfirmationSurvivesOneLostProbeWithRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(1)
		k := keys[0]
		_, stop := scriptedProbes(t, e, k, func(n int) time.Duration {
			switch n {
			case 4:
				return -1
			case 5:
				return 60 * time.Millisecond
			}
			return 10 * time.Millisecond
		})
		defer stop()
		time.Sleep(probePeriod + 100*time.Millisecond)
		const sample = 20 * time.Millisecond
		for at := time.Duration(0); at < 6*time.Second; at += sample {
			if got := confirmationStatus(e, k).ObservedPath(); got != "direct" {
				t.Fatalf("path=%q at %v after sampling began, want direct across one lost probe", got, at)
			}
			time.Sleep(sample)
		}
	})
}

// Real loss of every reply still clears the confirmation: no earlier than its
// lifetime and within the 2 seconds TestConfirmationRevokesLostReplies states.
func TestConfirmationClearsWhenRepliesStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(1)
		k := keys[0]
		lastPong, stop := scriptedProbes(t, e, k, func(n int) time.Duration {
			if n < 4 {
				return 10 * time.Millisecond
			}
			return -1
		})
		defer stop()
		time.Sleep(probePeriod + 100*time.Millisecond)
		const sample = 20 * time.Millisecond
		for at := time.Duration(0); at < 5*time.Second; at += sample {
			if confirmationStatus(e, k).ObservedPath() != "direct" {
				lapse := time.Since(lastPong())
				if lapse < confirmationLifetime || lapse > 2*time.Second {
					t.Fatalf("path cleared %v after the last pong, want within [%v, 2s]", lapse, confirmationLifetime)
				}
				return
			}
			time.Sleep(sample)
		}
		t.Fatal("path stayed direct for 5 s after every reply stopped")
	})
}

// magicsock sends one probe over DERP and UDP together and reports the first
// answer, so a DERP reply that beats the direct reply says nothing against the
// direct path. Such a reply, which a burst on the UDP path makes likely right
// after the peer registers a new address, must not clear the confirmation.
// When direct replies never return, the confirmation still ends at its
// lifetime, and DERP replies do not extend it.
func TestConfirmationSurvivesDERPReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(1)
		k := keys[0]
		disco := e.peer(k).DiscoKey()
		derp := &ipnstate.PingResult{DERPRegionID: 1}
		pushDirect(e, k, "192.0.2.20:41641")
		e.recordPong(k, disco, derp, 0)
		if got := confirmationStatus(e, k).ObservedPath(); got != "direct" {
			t.Fatalf("path after a DERP reply=%q, want direct", got)
		}
		time.Sleep(confirmationLifetime - time.Millisecond)
		e.recordPong(k, disco, derp, 0)
		if got := confirmationStatus(e, k).ObservedPath(); got != "direct" {
			t.Fatalf("path just inside the lifetime=%q, want direct", got)
		}
		time.Sleep(time.Millisecond)
		if got := confirmationStatus(e, k).ObservedPath(); got != "none" {
			t.Fatalf("path at the lifetime with only DERP replies=%q, want none", got)
		}
	})
}

// A direct pong answered to the ping callback is no path truth: only the push
// is. recordPong keeps the round trip and nothing else.
func TestRecordPongAloneConfirmsNoPath(t *testing.T) {
	e, keys := confirmationEngine(1)
	k := keys[0]
	e.recordPong(k, e.peer(k).DiscoKey(), &ipnstate.PingResult{Endpoint: "192.0.2.1:41641", LatencySeconds: 0.01}, 0)
	if got := confirmationStatus(e, k); got.Pong != nil || got.class != string(PathNone) {
		t.Fatalf("after a pong with no push: pong=%v class=%q, want none", got.Pong, got.class)
	}
	if len(e.paths) != 0 || e.discovery[k].minRTT != 10*time.Millisecond {
		t.Fatalf("after a pong with no push: %d records, minRTT=%s, want 0 and 10ms", len(e.paths), e.discovery[k].minRTT)
	}
}

func TestConfirmationRejectsStaleCallbacks(t *testing.T) {
	for _, invalidate := range []string{"disco", "removal", "lease", "close"} {
		t.Run(invalidate, func(t *testing.T) {
			e, keys := confirmationEngine(1)
			k := keys[0]
			disco := e.peer(k).DiscoKey()
			switch invalidate {
			case "disco":
				n := e.peer(k).AsStruct()
				n.DiscoKey = key.NewDisco().Public()
				e.peers[k] = n.View()
			case "removal":
				delete(e.peers, k)
			case "lease":
				p := e.peerConfig[k]
				p.Expires = time.Now()
				e.peerConfig[k] = p
			case "close":
				e.closed = true
			}
			e.directPathPublished(k, magicsock.DirectPath{Addr: netip.MustParseAddrPort("192.0.2.1:41641"), Disco: disco, ValidUntil: mono.Now().Add(trustWindow), Changed: true})
			if confirmationStatus(e, k).Pong != nil {
				t.Fatal("stale callback restored direct confirmation")
			}
		})
	}
}

// confirmationStatus retains the original confirmation assertions while using
// the public path enum and the engine's live direct record.
func confirmationStatus(e *Engine, k key.NodePublic) confirmationObservation {
	s := e.Path(nodeKey(k))
	e.mu.Lock()
	p, ok := e.liveDirectLocked(k)
	e.mu.Unlock()
	o := confirmationObservation{class: string(s.Class)}
	if ok {
		o.Pong = &ipnstate.PingResult{Endpoint: p.addr.String()}
	}
	return o
}

type confirmationObservation struct {
	Pong  *ipnstate.PingResult
	class string
}

func (o confirmationObservation) ObservedPath() string { return o.class }

func TestRegistrationKeepsFirstSixtyFourConfirmations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(65)
		var want []protocol.NodeKey
		for i, k := range keys {
			pushDirect(e, k, fmt.Sprintf("192.0.2.1:%d", 41641+i))
			want = append(want, nodeKey(k))
		}
		slices.SortFunc(want, func(a, b protocol.NodeKey) int { return slices.Compare(a[:], b[:]) })
		r, err := e.Registration()
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Confirmations) != 64 {
			t.Fatalf("confirmations=%d, want 64", len(r.Confirmations))
		}
		for i, c := range r.Confirmations {
			if c.Peer != want[i] {
				t.Fatalf("confirmation %d peer=%v, want %v", i, c.Peer, want[i])
			}
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("Registration fails its wire validator: %v", err)
		}
	})
}
