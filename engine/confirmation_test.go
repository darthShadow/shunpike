package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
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

const (
	// trustWindow is how long magicsock trusts a direct address after a pong
	// (trustUDPAddrDuration in the fork). Tests that need a record that will not
	// lapse while they run use it as an explicit ValidUntil.
	trustWindow = 6500 * time.Millisecond
	// silenceWindow is how long magicsock keeps a direct path published after a
	// direct pong (directPathSilenceWindow in the fork): the ValidUntil a pong
	// carries when nothing else bounds it.
	silenceWindow = 2500 * time.Millisecond
)

// pushDirect is magicsock publishing a trusted direct pong from endpoint for k,
// under the disco key the engine holds for it, valid for the silence window. It
// returns the number of connections the engine probed.
func pushDirect(e *Engine, k key.NodePublic, endpoint string) int {
	return pushDirectRTT(e, k, endpoint, 0)
}

// pushDirectRTT is pushDirect for a pong whose round trip was rtt. Zero reports
// none.
func pushDirectRTT(e *Engine, k key.NodePublic, endpoint string, rtt time.Duration) int {
	return e.directPathPublished(k, magicsock.DirectPath{
		Addr:       netip.MustParseAddrPort(endpoint),
		Disco:      e.peer(k).DiscoKey(),
		ValidUntil: mono.Now().Add(silenceWindow),
		Latency:    rtt,
		Changed:    true,
	})
}

// answerDirect is magicsock answering a ping with a direct pong: the pong handler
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
		time.Sleep(time.Until(last.Add(silenceWindow)))
		if got := e.LiveConfirmations(); len(got) != 0 {
			t.Fatalf("LiveConfirmations() holds %d entries %v after the last pong, want none", len(got), silenceWindow)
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

// A confirmation lapses at its ValidUntil with no reader: the expiry loop prunes
// the record there, records the lapse as the cause, advances the peer's epoch
// once and wakes registration at that instant. A later pong moves that instant
// without waking the loop, which finds the new one when its timer fires.
func TestConfirmationExpiresAtValidUntil(t *testing.T) {
	for _, observer := range []string{"path", "registration", "extended"} {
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
				pushed := e.Link(nodeKey(k)).Epoch
				if observer == "extended" {
					time.Sleep(time.Second)
					pushDirect(e, k, "192.0.2.1:41641")
				}
				time.Sleep(silenceWindow - time.Millisecond)
				synctest.Wait()
				if confirmationStatus(e, k).Pong == nil {
					t.Fatalf("confirmation expired before its %v ValidUntil", silenceWindow)
				}
				<-e.endpointChanged // the push's own wake
				time.Sleep(time.Millisecond)
				synctest.Wait()
				if observer == "path" {
					if confirmationStatus(e, k).Pong != nil {
						t.Fatal("lapsed confirmation still appears in path status")
					}
				} else {
					r, err := e.Registration()
					if err != nil {
						t.Fatal(err)
					}
					if slices.ContainsFunc(r.Confirmations, func(c protocol.Confirmation) bool { return c.Peer == nodeKey(k) }) {
						t.Fatal("lapsed confirmation still published to the peer")
					}
				}
				select {
				case <-e.endpointChanged:
				default:
					t.Fatal("expiration did not wake registration")
				}
				e.mu.RLock()
				cause := e.links.peers[k].cause
				e.mu.RUnlock()
				if cause != causeLapsed {
					t.Fatalf("removal cause=%d, want causeLapsed (%d)", cause, causeLapsed)
				}
				if got := e.Link(nodeKey(k)).Epoch; got != pushed+1 {
					t.Fatalf("epoch after the lapse=%d, want one advance from %d", got, pushed)
				}
			})
		})
	}
}

// A direct path stays direct for any gap between pongs under the silence window
// and keeps its epoch, however long the gap runs past the old 1.5 s bound. A
// pong after the gap renews the same record without advancing the epoch.
func TestDirectPathSurvivesSilenceUnderTheWindow(t *testing.T) {
	for _, gap := range []time.Duration{1310 * time.Millisecond, 2 * time.Second, silenceWindow - time.Millisecond} {
		t.Run(gap.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, keys := confirmationEngine(1)
				k := keys[0]
				pushDirect(e, k, "192.0.2.1:41641")
				epoch := e.Link(nodeKey(k)).Epoch
				time.Sleep(gap)
				if got := confirmationStatus(e, k).ObservedPath(); got != "direct" {
					t.Fatalf("path %v after the last pong=%q, want direct", gap, got)
				}
				pushDirect(e, k, "192.0.2.1:41641")
				if got := e.Link(nodeKey(k)).Epoch; got != epoch {
					t.Fatalf("epoch after a renewing pong=%d, want %d: the path never lapsed", got, epoch)
				}
			})
		})
	}
}

// A push that FromProgress marks extends a path on acknowledged data. It is no
// pong: the confirmation keeps its last pong's time and round trip, and the epoch
// stays. A pong with no measured round trip, as on loopback, still moves
// LastPong.
func TestProgressPushKeepsLastPong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(1)
		k := keys[0]
		push := func(rtt time.Duration, progress bool) {
			e.directPathPublished(k, magicsock.DirectPath{Addr: netip.MustParseAddrPort("192.0.2.1:41641"), Disco: e.peer(k).DiscoKey(), ValidUntil: mono.Now().Add(silenceWindow), Latency: rtt, FromProgress: progress})
		}
		wantPong := func(when string, pong time.Time) {
			t.Helper()
			if got := e.LiveConfirmations(); len(got) != 1 || !got[0].LastPong.Equal(pong) {
				t.Fatalf("%s: LiveConfirmations()=%v, want one with LastPong %v", when, got, pong)
			}
		}
		push(20*time.Millisecond, false)
		pong, epoch := time.Now(), e.Link(nodeKey(k)).Epoch
		time.Sleep(2 * time.Second)
		push(time.Millisecond, true)
		// Past the pong's own window, so only the progress push holds the path.
		time.Sleep(2 * time.Second)
		wantPong("after a progress push", pong)
		if got := e.Path(nodeKey(k)); got.Class != PathDirect || got.MinRTT != 20*time.Millisecond {
			t.Fatalf("after a progress push: Path=%+v, want direct with MinRTT 20ms", got)
		}
		if got := e.Link(nodeKey(k)).Epoch; got != epoch {
			t.Fatalf("after a progress push: epoch=%d, want %d", got, epoch)
		}
		push(0, false)
		wantPong("after a pong with no round trip", time.Now())
	})
}

func TestDirectPushWakesExpiryOnlyForAnEarlierDeadline(t *testing.T) {
	e, keys := confirmationEngine(1)
	k := keys[0]
	for _, step := range []struct {
		name  string
		valid time.Duration
		want  bool
	}{
		{"a new record", silenceWindow, true},
		{"a later ValidUntil", trustWindow, false},
		{"an earlier ValidUntil", time.Second, true},
	} {
		e.directPathPublished(k, magicsock.DirectPath{Addr: netip.MustParseAddrPort("192.0.2.1:41641"), Disco: e.peer(k).DiscoKey(), ValidUntil: mono.Now().Add(step.valid)})
		woke := false
		select {
		case <-e.leaseChanged:
			woke = true
		default:
		}
		if woke != step.want {
			t.Errorf("%s: expiry loop woken=%t, want %t", step.name, woke, step.want)
		}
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
