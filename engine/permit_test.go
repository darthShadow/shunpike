package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

// permitAt is a Config.PacketPermitDeadline whose end instant a test moves.
type permitAt struct {
	mu  sync.Mutex
	end time.Time
}

func (w *permitAt) set(end time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.end = end
}

func (w *permitAt) until() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.end
}

// The expiry loop removes every peer at the permission's end instant without
// polling, and an extension made before the instant keeps the peers until the
// new instant.
func TestPacketPermitEndRemovesPeersAtItsInstant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, keys := confirmationEngine(2)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.ctx = ctx
		w := &permitAt{end: time.Now().Add(200 * time.Millisecond)}
		e.config.PacketPermitDeadline = w.until
		var wakes atomic.Int64
		e.timerWake = func() { wakes.Add(1) }
		peers := func() int {
			e.mu.RLock()
			defer e.mu.RUnlock()
			return len(e.peers)
		}
		done := make(chan struct{})
		go func() { defer close(done); e.expiryLoop() }()
		time.Sleep(199 * time.Millisecond)
		synctest.Wait()
		if got := peers(); got != 2 || wakes.Load() != 0 {
			t.Fatalf("1 ms before the permission ends: peers=%d wakes=%d, want 2 and 0", got, wakes.Load())
		}
		w.set(time.Now().Add(201 * time.Millisecond)) // the permission now ends at 400 ms
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if got := peers(); got != 2 || wakes.Load() != 1 {
			t.Fatalf("at the old instant after an extension: peers=%d wakes=%d, want 2 and 1", got, wakes.Load())
		}
		time.Sleep(199 * time.Millisecond)
		synctest.Wait()
		if got := peers(); got != 2 {
			t.Fatalf("1 ms before the extended permission ends: peers=%d, want 2", got)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if got := peers(); got != 0 || wakes.Load() != 2 {
			t.Fatalf("at the extended instant: peers=%d wakes=%d, want 0 and 2", got, wakes.Load())
		}
		for _, k := range keys {
			if e.IsPeer(nodeKey(k)) {
				t.Fatalf("peer %s keeps its lease after the permission ended", k.ShortString())
			}
		}
		cancel()
		<-done
	})
}

// A permission that ends earlier than the instant it last returned is found
// within permitRecheckInterval. No peer state reads the permission by itself
// here: not a live path, a lapsed one, or a peer magicsock never reached.
func TestShortenedPacketPermitRemovesPeersWithinTheRecheck(t *testing.T) {
	for _, state := range []string{"live", "silent", "unestablished"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, keys := confirmationEngine(1)
				k := keys[0]
				ctx, cancel := context.WithCancel(t.Context())
				e.ctx = ctx
				w := &permitAt{end: time.Now().Add(time.Hour)}
				e.config.PacketPermitDeadline = w.until
				if state != "unestablished" {
					pushDirect(e, k, "192.0.2.1:41641")
				}
				done := make(chan struct{})
				go func() { defer close(done); e.expiryLoop() }()
				defer func() { cancel(); <-done }()
				elapsed := 100 * time.Millisecond
				if state == "silent" {
					elapsed += silenceWindow // the path has lapsed
				}
				time.Sleep(elapsed)
				synctest.Wait()
				w.set(time.Time{})
				time.Sleep(permitRecheckInterval)
				synctest.Wait()
				if e.peer(k).Valid() {
					t.Fatalf("a %s peer is still held %v after the permission ended", state, permitRecheckInterval)
				}
			})
		})
	}
}

// Once the permission has ended the engine sends no ping, records and publishes no
// confirmation, reports no lease and installs no peer, and a later instant does
// not reopen it.
func TestEndedPacketPermitRefusesDiscovery(t *testing.T) {
	e, keys := confirmationEngine(1)
	k := keys[0]
	w := &permitAt{end: time.Now().Add(time.Hour)}
	e.config.PacketPermitDeadline = w.until
	var pings atomic.Int64
	e.disco.(*confirmationDisco).ping = func(_ tailcfg.NodeView, _ *ipnstate.PingResult, _ int, cb func(*ipnstate.PingResult)) {
		pings.Add(1)
		answerDirect(e, k, "192.0.2.1:41641", cb)
	}
	if _, err := e.ping(t.Context(), k); err != nil {
		t.Fatalf("ping inside the permission: %v", err)
	}
	if r, err := e.Registration(); err != nil || len(r.Confirmations) != 1 {
		t.Fatalf("registration inside the permission: confirmations=%v err=%v, want one confirmation", r.Confirmations, err)
	}
	peer := e.peerConfig[k]
	w.set(time.Time{})
	if _, err := e.ping(t.Context(), k); err == nil || pings.Load() != 1 {
		t.Fatalf("ping after the permission ended: err=%v pings=%d, want an error and still 1 ping", err, pings.Load())
	}
	pushDirect(e, k, "192.0.2.1:41641")
	if r, err := e.Registration(); err != nil || len(r.Confirmations) != 0 {
		t.Fatalf("registration after the permission ended: confirmations=%v err=%v, want none", r.Confirmations, err)
	}
	if e.IsPeer(peer.NodeKey) {
		t.Fatal("the peer keeps its lease after the permission ended")
	}
	if err := e.SetPeers([]Peer{peer}); err != nil {
		t.Fatal(err)
	}
	if e.peer(k).Valid() {
		t.Fatal("a peer update after the permission ended installed the peer")
	}
	w.set(time.Now().Add(time.Hour))
	if err := e.SetPeers([]Peer{peer}); err != nil {
		t.Fatal(err)
	}
	if e.IsPeer(peer.NodeKey) || e.peer(k).Valid() {
		t.Fatal("a later instant reopened an ended permission")
	}
}

// Once an engine's permission ends it leaves magicsock's peer map, so magicsock
// answers no ping from a peer that still lists it.
func TestEndedPacketPermitStopsAnsweringPings(t *testing.T) {
	w := &permitAt{end: time.Now().Add(time.Hour)}
	a := testEngine(t, Config{PacketPermitDeadline: w.until})
	b := testEngine(t, Config{})
	pair(t, a, b)
	w.set(time.Time{})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	// The expiry loop's next recheck finds the permission ended and removes the
	// peer.
	poll(t, ctx, func() bool { return !a.peer(nodePublic(b.PublicKey())).Valid() })
	pingCtx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if r, err := b.ping(pingCtx, nodePublic(a.PublicKey())); err == nil {
		t.Fatalf("an engine whose permission ended answered a ping: %+v", r)
	}
}
