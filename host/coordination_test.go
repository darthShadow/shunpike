package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

// The directory refresh interval and the revocation sweep interval every test
// coordinator runs with. A key deleted on another replica closes within their sum.
// A stream whose ClientInfo never arrives is closed by the DERP handshake deadline
// after 10 s, so each wait on such a stream must stay well below that: with longer
// intervals the stream would end by itself and the sweep would prove nothing.
const (
	refreshInterval = 2 * time.Second
	sweepInterval   = time.Second
)

// node and disco put n in byte 31 with byte 30 set: a key with n in byte 0 can be a
// low-order X25519 point, which protocol validation refuses.
func node(n byte) protocol.NodeKey   { return protocol.NodeKey{30: 1, 31: n} }
func disco(n byte) protocol.DiscoKey { return protocol.DiscoKey{30: 1, 31: n} }

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func deviceRef(name string) server.DeviceRef {
	return server.DeviceRef{Account: "acct", Device: server.DeviceID(name)}
}

// policyOf is the policy a device with key n enrolls with.
func policyOf(n byte) []byte { return []byte{'p', n} }

func principalOf(ref server.DeviceRef, n byte) server.Principal {
	return server.Principal{Ref: ref, NodeKey: node(n), Expires: time.Now().Add(time.Hour)}
}

func registrationOf(p server.Principal) protocol.Registration {
	n := p.NodeKey[31]
	return protocol.Registration{NodeKey: p.NodeKey, DiscoKey: disco(n), Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, n}), 1234)}}
}

// gate holds the calls of one store operation before they apply, until open.
type gate struct {
	arrived chan struct{} // one token per call that reached the gate
	release chan struct{}
	once    sync.Once
}

func newGate() *gate { return &gate{arrived: make(chan struct{}, 16), release: make(chan struct{})} }

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

// faultStore wraps a store and counts, holds and fails the operations the tests
// steer. The operations it does not wrap pass through uncounted.
type faultStore struct {
	server.Store
	mu    sync.Mutex
	calls map[string]int
	holds map[string]*gate
	fails map[string]error // returned instead of applying the operation
	lost  error            // PutDeviceReplacing applies, then returns this
	late  map[string]*gate // hold the answer of an applied read
}

func newFaultStore(inner server.Store) *faultStore {
	return &faultStore{Store: inner, calls: map[string]int{}, holds: map[string]*gate{}, fails: map[string]error{}, late: map[string]*gate{}}
}

// holdAnswers makes each later call of op read the store at once and return
// only when the returned gate opens.
func (s *faultStore) holdAnswers(op string) *gate {
	g := newGate()
	s.mu.Lock()
	s.late[op] = g
	s.mu.Unlock()
	return g
}

func (s *faultStore) answer(ctx context.Context, op string) error {
	s.mu.Lock()
	g := s.late[op]
	s.mu.Unlock()
	if g == nil {
		return nil
	}
	select {
	case g.arrived <- struct{}{}:
	default:
	}
	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *faultStore) count(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[op]
}

// total is the number of calls to every wrapped operation.
func (s *faultStore) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		n += c
	}
	return n
}

// hold makes each later call of op wait at the returned gate.
func (s *faultStore) hold(op string) *gate {
	g := newGate()
	s.mu.Lock()
	s.holds[op] = g
	s.mu.Unlock()
	return g
}

// failWith makes each later call of op return err without applying; nil clears it.
func (s *faultStore) failWith(op string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.fails, op)
	} else {
		s.fails[op] = err
	}
}

// loseReplies makes each later PutDeviceReplacing apply and then return err; nil clears it.
func (s *faultStore) loseReplies(err error) {
	s.mu.Lock()
	s.lost = err
	s.mu.Unlock()
}

func (s *faultStore) enter(ctx context.Context, op string) error {
	s.mu.Lock()
	s.calls[op]++
	g, err := s.holds[op], s.fails[op]
	s.mu.Unlock()
	if g != nil {
		select {
		case g.arrived <- struct{}{}:
		default:
		}
		select {
		case <-g.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func (s *faultStore) PutDeviceReplacing(ctx context.Context, d server.Device, replacing []byte, maxPerAccount int, now time.Time) (protocol.NodeKey, error) {
	if err := s.enter(ctx, "PutDeviceReplacing"); err != nil {
		return protocol.NodeKey{}, err
	}
	displaced, err := s.Store.PutDeviceReplacing(ctx, d, replacing, maxPerAccount, now)
	s.mu.Lock()
	lost := s.lost
	s.mu.Unlock()
	if err == nil && lost != nil {
		return protocol.NodeKey{}, lost
	}
	return displaced, err
}

func (s *faultStore) DeleteDeviceIf(ctx context.Context, ref server.DeviceRef, nodeKey protocol.NodeKey, policy []byte, now time.Time) (bool, error) {
	if err := s.enter(ctx, "DeleteDeviceIf"); err != nil {
		return false, err
	}
	return s.Store.DeleteDeviceIf(ctx, ref, nodeKey, policy, now)
}

func (s *faultStore) Device(ctx context.Context, ref server.DeviceRef, now time.Time) (server.Device, error) {
	if err := s.enter(ctx, "Device"); err != nil {
		return server.Device{}, err
	}
	return s.Store.Device(ctx, ref, now)
}

func (s *faultStore) DeviceByNodeKey(ctx context.Context, k protocol.NodeKey, now time.Time) (server.Device, error) {
	if err := s.enter(ctx, "DeviceByNodeKey"); err != nil {
		return server.Device{}, err
	}
	d, err := s.Store.DeviceByNodeKey(ctx, k, now)
	if late := s.answer(ctx, "DeviceByNodeKey"); late != nil {
		return server.Device{}, late
	}
	return d, err
}

func (s *faultStore) ListDevices(ctx context.Context, a server.AccountID, now time.Time) ([]server.Device, error) {
	ds, err := s.Store.ListDevices(ctx, a, now)
	if late := s.answer(ctx, "ListDevices"); late != nil {
		return nil, late
	}
	return ds, err
}

// fakeHost stands in for the Host a Coordination serves. It records each peer set
// applied to it, and can hold the next apply to model a slow engine.
type fakeHost struct {
	mu      sync.Mutex
	applied [][]protocol.NodeKey
	hold    chan struct{}
	entered chan struct{} // receives a token when a held apply starts waiting
}

func (h *fakeHost) applyPeers(devices []server.PeerEntry) {
	keys := make([]protocol.NodeKey, len(devices))
	for i, d := range devices {
		keys[i] = d.NodeKey
	}
	h.mu.Lock()
	hold := h.hold
	h.hold = nil
	h.mu.Unlock()
	if hold != nil {
		h.entered <- struct{}{}
		<-hold
	}
	h.mu.Lock()
	h.applied = append(h.applied, keys)
	h.mu.Unlock()
}

// holdNext makes the next applyPeers wait until the returned channel closes.
func (h *fakeHost) holdNext() chan struct{} {
	hold := make(chan struct{})
	h.mu.Lock()
	h.hold = hold
	h.mu.Unlock()
	return hold
}

func (h *fakeHost) applies() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.applied)
}

func (h *fakeHost) last() []protocol.NodeKey {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.applied) == 0 {
		return nil
	}
	return h.applied[len(h.applied)-1]
}

func (h *fakeHost) history() [][]protocol.NodeKey {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.applied)
}

func newCoordinationOn(t *testing.T, st server.Store, signalingOn bool) *Coordination {
	t.Helper()
	cfg := CoordinationConfig{
		Server:    server.Options{Store: st},
		Directory: server.DirectoryOptions{RefreshInterval: refreshInterval},
	}
	if signalingOn {
		cfg.Signaling = &SignalingConfig{RevocationSweepInterval: sweepInterval}
	}
	c, err := NewCoordination(cfg)
	requireNoError(t, err)
	t.Cleanup(func() { requireNoError(t, c.Close()) })
	return c
}

// rig is a Coordination with signaling on and a fake Host attached, over a store
// that other coordinators can share.
type rig struct {
	t    *testing.T
	st   *faultStore
	mem  server.Store // the store under st, for writes that bypass it
	c    *Coordination
	host *fakeHost
	att  *attachment
}

func newRig(t *testing.T) *rig {
	t.Helper()
	mem := server.NewMemoryStore()
	st := newFaultStore(mem)
	c := newCoordinationOn(t, st, true)
	h := &fakeHost{entered: make(chan struct{}, 1)}
	a, err := c.attach(h)
	requireNoError(t, err)
	t.Cleanup(func() { c.detach(a) })
	return &rig{t: t, st: st, mem: mem, c: c, host: h, att: a}
}

// bubble runs fn on a fresh rig inside a synctest bubble, where fake time and
// durable blocking make each sequence deterministic.
func bubble(t *testing.T, name string, fn func(t *testing.T, r *rig)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { fn(t, newRig(t)) })
	})
}

// second returns another coordinator on the same store.
func (r *rig) second(signalingOn bool) *Coordination {
	return newCoordinationOn(r.t, r.st, signalingOn)
}

func (r *rig) enroll(c *Coordination, ref server.DeviceRef, n byte) server.Principal {
	r.t.Helper()
	p := principalOf(ref, n)
	_, err := c.Enroll(context.Background(), ref, p.NodeKey, policyOf(n), nil, p.Expires)
	requireNoError(r.t, err)
	return p
}

// stream opens a signaling stream for p on r.c, as Serve does for an accepted
// connection, and returns the channel that receives Serve's result.
func (r *rig) stream(p server.Principal) <-chan error {
	r.t.Helper()
	a, b := net.Pipe()
	r.t.Cleanup(func() { _ = a.Close() })
	done := make(chan error, 1)
	go func() { done <- r.c.region.Serve(context.Background(), b, p) }()
	synctest.Wait()
	return done
}

// join enrolls device n under ref on r.c, registers it, which loads it into the
// directory, applies the peers to the fake Host and opens its stream.
func (r *rig) join(ref server.DeviceRef, n byte) server.Principal {
	r.t.Helper()
	p := r.enroll(r.c, ref, n)
	requireNoError(r.t, r.c.Register(context.Background(), p, registrationOf(p)))
	r.sync()
	r.stream(p)
	if !r.cached(p.NodeKey) || !r.open(p.NodeKey) {
		r.t.Fatalf("join: key %v is cached %v and has a stream %v, want both", p.NodeKey, r.cached(p.NodeKey), r.open(p.NodeKey))
	}
	return p
}

// bypassReplace writes device n under ref straight to the store, behind the
// coordinator's back, as another replica would.
func (r *rig) bypassReplace(ref server.DeviceRef, n byte) server.Principal {
	r.t.Helper()
	p := principalOf(ref, n)
	_, err := r.mem.PutDeviceReplacing(context.Background(), server.Device{Ref: ref, NodeKey: p.NodeKey, Policy: policyOf(n), LeaseExpires: p.Expires}, nil, 32, time.Now())
	requireNoError(r.t, err)
	return p
}

// blindSweep makes the revocation sweep unable to read the store, so only an
// explicit eviction closes a stream.
func (r *rig) blindSweep() { r.st.failWith("DeviceByNodeKey", server.ErrUnavailable) }

func (r *rig) sync() { r.c.syncPeers(r.att) }

func (r *rig) open(k protocol.NodeKey) bool { return slices.Contains(r.c.region.StreamKeys(), k) }

func (r *rig) cached(k protocol.NodeKey) bool {
	return slices.ContainsFunc(r.c.dir.Devices(), func(e server.PeerEntry) bool { return e.NodeKey == k })
}

func (r *rig) entry(ref server.DeviceRef) (server.Device, error) {
	return r.mem.Device(context.Background(), ref, time.Now())
}

// wantGone requires that k is out of the directory, the Host's peers and the
// signaling streams.
func (r *rig) wantGone(k protocol.NodeKey) {
	r.t.Helper()
	if r.open(k) {
		r.t.Errorf("key %v still has a signaling stream", k)
	}
	if r.cached(k) {
		r.t.Errorf("key %v is still in the directory", k)
	}
	if slices.Contains(r.host.last(), k) {
		r.t.Errorf("key %v is still in the Host's peers", k)
	}
}

// wantOpen requires that k keeps its signaling stream.
func (r *rig) wantOpen(k protocol.NodeKey) {
	r.t.Helper()
	if !r.open(k) {
		r.t.Errorf("the stream of key %v was evicted although the store still holds it", k)
	}
}

// wantSwept requires that the sweep window has closed k's stream.
func (r *rig) wantSwept(k protocol.NodeKey) {
	r.t.Helper()
	if r.open(k) {
		r.t.Errorf("the stream of key %v is still open after the sweep window", k)
	}
}

func TestEnrollEvicts(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	bubble(t, "displaced_key", func(t *testing.T, r *rig) {
		a := r.join(phone, 1)
		r.blindSweep()
		p2 := principalOf(phone, 2)
		displaced, err := r.c.Enroll(ctx, phone, p2.NodeKey, policyOf(2), nil, p2.Expires)
		requireNoError(t, err)
		if displaced != a.NodeKey {
			t.Fatalf("displaced = %v, want %v", displaced, a.NodeKey)
		}
		r.wantGone(a.NodeKey)
	})
	// The store holds K1 while the directory caches K2 for the device: the key the
	// store displaces is not the one this process holds, and both must go.
	bubble(t, "stale_cache", func(t *testing.T, r *rig) {
		k2 := r.join(phone, 2)
		k1 := r.bypassReplace(phone, 1)
		r.stream(k1)
		r.blindSweep()
		p3 := principalOf(phone, 3)
		displaced, err := r.c.Enroll(ctx, phone, p3.NodeKey, policyOf(3), nil, p3.Expires)
		requireNoError(t, err)
		if displaced != k1.NodeKey {
			t.Fatalf("displaced = %v, want the store's key %v", displaced, k1.NodeKey)
		}
		r.wantGone(k1.NodeKey)
		r.wantGone(k2.NodeKey)
	})
	// A write the store refused leaves the entry alone, but whether it applied is
	// unknown on an error, so every cached key goes. A reconnect re-admits the
	// key the store still holds.
	bubble(t, "failed_write_fails_closed", func(t *testing.T, r *rig) {
		a := r.join(phone, 1)
		r.blindSweep()
		r.st.failWith("PutDeviceReplacing", server.ErrUnavailable)
		p2 := principalOf(phone, 2)
		_, err := r.c.Enroll(ctx, phone, p2.NodeKey, policyOf(2), nil, p2.Expires)
		if !errors.Is(err, server.ErrUnavailable) {
			t.Fatalf("Enroll = %v, want an error matching ErrUnavailable", err)
		}
		r.wantGone(a.NodeKey)
		r.st.failWith("PutDeviceReplacing", nil)
		r.stream(a)
		r.wantOpen(a.NodeKey)
	})
	// An argument refused before any store call changed nothing.
	bubble(t, "refused_argument_evicts_nothing", func(t *testing.T, r *rig) {
		a := r.join(phone, 1)
		r.blindSweep()
		_, err := r.c.Enroll(ctx, phone, protocol.NodeKey{}, policyOf(2), nil, a.Expires)
		if !errors.Is(err, protocol.ErrInvalid) {
			t.Fatalf("Enroll with a zero key = %v, want ErrInvalid", err)
		}
		r.wantOpen(a.NodeKey)
		if !r.cached(a.NodeKey) {
			t.Fatal("a refused argument evicted the cached key")
		}
	})
}

func TestWithdrawEvicts(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	bubble(t, "plain", func(t *testing.T, r *rig) {
		a := r.join(phone, 1)
		r.blindSweep()
		requireNoError(t, r.c.Withdraw(ctx, phone))
		r.wantGone(a.NodeKey)
		if _, err := r.entry(phone); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("entry after Withdraw = %v, want ErrNotFound", err)
		}
		done := r.stream(a)
		select {
		case err := <-done:
			if !errors.Is(err, server.ErrUnauthorized) {
				t.Fatalf("a withdrawn key's stream ended with %v, want ErrUnauthorized", err)
			}
		default:
			t.Fatal("a withdrawn key's stream is still being served")
		}
	})
	bubble(t, "stale_cache", func(t *testing.T, r *rig) {
		k2 := r.join(phone, 2)
		k1 := r.bypassReplace(phone, 1)
		r.stream(k1)
		r.blindSweep()
		requireNoError(t, r.c.Withdraw(ctx, phone))
		r.wantGone(k1.NodeKey)
		r.wantGone(k2.NodeKey)
	})
	bubble(t, "store_error", func(t *testing.T, r *rig) {
		a := r.join(phone, 1)
		r.blindSweep()
		r.st.failWith("DeleteDeviceIf", server.ErrUnavailable)
		err := r.c.Withdraw(ctx, phone)
		if !errors.Is(err, server.ErrUnavailable) {
			t.Fatalf("Withdraw = %v, want an error matching ErrUnavailable", err)
		}
		r.wantGone(a.NodeKey)
		if _, err := r.entry(phone); err != nil {
			t.Fatalf("the entry after a failed delete: %v, want it kept", err)
		}
		r.st.failWith("DeleteDeviceIf", nil)
		r.stream(a)
		r.wantOpen(a.NodeKey)
	})
}

func TestLostWriteReply(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	lost := func(t *testing.T, r *rig, n byte, policy []byte) server.Principal {
		t.Helper()
		r.st.loseReplies(server.ErrUnavailable)
		p := principalOf(phone, n)
		_, err := r.c.Enroll(ctx, phone, p.NodeKey, policy, nil, p.Expires)
		r.st.loseReplies(nil)
		if !errors.Is(err, server.ErrUnavailable) {
			t.Fatalf("Enroll = %v, want an error matching ErrUnavailable", err)
		}
		return p
	}
	bubble(t, "evicts_cached_keys", func(t *testing.T, r *rig) {
		a := r.join(phone, 1)
		r.blindSweep()
		lost(t, r, 2, policyOf(2))
		r.wantGone(a.NodeKey)
	})
	bubble(t, "withdraw_if_removes_what_was_written", func(t *testing.T, r *rig) {
		r.join(phone, 1)
		r.blindSweep()
		b := lost(t, r, 2, []byte("wrote"))
		r.stream(b)
		removed, err := r.c.WithdrawIf(ctx, phone, b.NodeKey, []byte("wrote"))
		requireNoError(t, err)
		if !removed {
			t.Fatal("WithdrawIf with the written bytes removed nothing")
		}
		r.wantGone(b.NodeKey)
		if _, err := r.entry(phone); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("entry after WithdrawIf = %v, want ErrNotFound", err)
		}
	})
	bubble(t, "replaced_bytes_remove_nothing", func(t *testing.T, r *rig) {
		r.join(phone, 1)
		r.blindSweep()
		b := lost(t, r, 2, []byte("wrote"))
		_, err := r.c.Enroll(ctx, phone, b.NodeKey, []byte("later"), nil, b.Expires)
		requireNoError(t, err)
		r.stream(b)
		removed, err := r.c.WithdrawIf(ctx, phone, b.NodeKey, []byte("wrote"))
		requireNoError(t, err)
		if removed {
			t.Fatal("WithdrawIf removed an entry that a later Enroll replaced")
		}
		r.wantOpen(b.NodeKey)
		if d, err := r.entry(phone); err != nil || string(d.Policy) != "later" {
			t.Fatalf("entry after WithdrawIf = %q, %v, want the later policy kept", d.Policy, err)
		}
	})
}

// TestRenewalRacingLogout runs a renewal on one coordinator against a logout on
// another, with each order forced at a store barrier.
func TestRenewalRacingLogout(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	bubble(t, "renewal_first", func(t *testing.T, r *rig) {
		c2 := r.second(false)
		a := r.join(phone, 1)
		g := r.st.hold("DeleteDeviceIf")
		defer g.open()
		type result struct {
			removed bool
			err     error
		}
		logout := make(chan result, 1)
		go func() {
			removed, err := r.c.WithdrawIf(ctx, phone, a.NodeKey, policyOf(1))
			logout <- result{removed, err}
		}()
		<-g.arrived
		_, err := c2.Enroll(ctx, phone, a.NodeKey, []byte("renewed"), nil, a.Expires)
		requireNoError(t, err)
		g.open()
		res := <-logout
		requireNoError(t, res.err)
		if res.removed {
			t.Fatal("a logout with the old policy removed the renewed entry")
		}
		r.wantOpen(a.NodeKey)
		if !r.cached(a.NodeKey) {
			t.Fatal("the logout evicted the renewed key from the directory")
		}
		if d, err := r.entry(phone); err != nil || string(d.Policy) != "renewed" {
			t.Fatalf("entry = %q, %v, want the renewed policy", d.Policy, err)
		}
	})
	bubble(t, "logout_first", func(t *testing.T, r *rig) {
		c2 := r.second(false)
		a := r.join(phone, 1)
		g := r.st.hold("PutDeviceReplacing")
		defer g.open()
		type result struct {
			displaced protocol.NodeKey
			err       error
		}
		renewal := make(chan result, 1)
		go func() {
			displaced, err := c2.Enroll(ctx, phone, a.NodeKey, []byte("renewed"), nil, a.Expires)
			renewal <- result{displaced, err}
		}()
		<-g.arrived
		removed, err := r.c.WithdrawIf(ctx, phone, a.NodeKey, policyOf(1))
		requireNoError(t, err)
		if !removed {
			t.Fatal("the logout removed nothing")
		}
		r.wantGone(a.NodeKey)
		g.open()
		res := <-renewal
		requireNoError(t, res.err)
		if !res.displaced.IsZero() {
			t.Fatalf("the renewal displaced %v after the logout, want no key", res.displaced)
		}
		if d, err := r.entry(phone); err != nil || d.NodeKey != a.NodeKey || string(d.Policy) != "renewed" {
			t.Fatalf("entry = %+v, %v, want a fresh entry for the key with the renewed policy", d, err)
		}
	})
}

// TestTwoCoordinators changes a device on coordinator 2 while coordinator 1 holds
// its peer and stream. Only the sweep, after the directory refresh drops the key,
// closes the stream.
func TestTwoCoordinators(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, c2 *Coordination)
	}{
		{"enroll_replaces", func(t *testing.T, c2 *Coordination) {
			_, err := c2.Enroll(ctx, phone, node(2), policyOf(2), nil, time.Now().Add(time.Hour))
			requireNoError(t, err)
			removed, err := c2.WithdrawIf(ctx, phone, node(1), policyOf(1))
			requireNoError(t, err)
			if removed {
				t.Fatal("a WithdrawIf with the replaced key's policy removed the new entry")
			}
			if d, err := c2.srv.Authorize(ctx, server.Principal{Ref: phone, NodeKey: node(2), Expires: time.Now().Add(time.Hour)}); err != nil || d.NodeKey != node(2) {
				t.Fatalf("the new entry after the refused WithdrawIf: %+v, %v", d, err)
			}
		}},
		{"withdraw", func(t *testing.T, c2 *Coordination) {
			requireNoError(t, c2.Withdraw(ctx, phone))
		}},
	} {
		bubble(t, tc.name, func(t *testing.T, r *rig) {
			c2 := r.second(false)
			a := r.join(phone, 1)
			tc.change(t, c2)
			r.wantOpen(a.NodeKey) // coordinator 2 cannot reach coordinator 1's stream
			time.Sleep(refreshInterval + sweepInterval)
			synctest.Wait()
			r.sync()
			r.wantSwept(a.NodeKey)
			r.wantGone(a.NodeKey)
		})
	}
}

// TestOneRefreshDropsRemovedDevice removes a device on another replica and lets
// one directory refresh meet what could keep it: a read from before the removal
// that lands during the pass, and a Recheck during the pass. That pass, the
// reads it needs and the sweep that follows leave nothing of the device.
func TestOneRefreshDropsRemovedDevice(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	// olderRead starts a read of p's key shortly before the first refresh, removes
	// the device while the read holds its answer, and lands it while the pass
	// holds its own read, when the pass makes one.
	olderRead := func(t *testing.T, r *rig, p server.Principal) {
		t.Helper()
		c2 := r.second(false)
		time.Sleep(refreshInterval - refreshInterval/4)
		read := r.st.holdAnswers("DeviceByNodeKey")
		go r.c.ReloadLocal(ctx, p.NodeKey)
		inFlight(t, read)
		requireNoError(t, c2.Withdraw(ctx, phone))
		pass := r.st.holdAnswers("ListDevices")
		time.Sleep(refreshInterval / 4)
		synctest.Wait()
		read.open()
		synctest.Wait()
		pass.open()
		synctest.Wait()
		r.sync()
		r.wantGone(p.NodeKey)
	}
	bubble(t, "older_read_of_a_held_key", func(t *testing.T, r *rig) {
		olderRead(t, r, r.join(phone, 1))
	})
	// The pass holds no entry for the key, so it has no answer of its own.
	bubble(t, "older_read_of_an_uncached_key", func(t *testing.T, r *rig) {
		p := r.join(phone, 1)
		r.c.InvalidateLocal(p.NodeKey)
		synctest.Wait()
		olderRead(t, r, p)
	})
	// A WithdrawIf that removes nothing rechecks the device, and a sweep pass
	// runs before the read that settles the key has landed.
	bubble(t, "recheck_and_an_early_sweep", func(t *testing.T, r *rig) {
		c2 := r.second(false)
		p := r.join(phone, 1)
		requireNoError(t, c2.Withdraw(ctx, phone))
		pass := r.st.holdAnswers("ListDevices")
		time.Sleep(refreshInterval)
		inFlight(t, pass)
		removed, err := r.c.WithdrawIf(ctx, phone, p.NodeKey, policyOf(1))
		requireNoError(t, err)
		if removed {
			t.Fatal("WithdrawIf removed an entry that was already gone")
		}
		read := r.st.holdAnswers("DeviceByNodeKey")
		pass.open()
		time.Sleep(sweepInterval)
		synctest.Wait()
		read.open()
		synctest.Wait()
		r.sync()
		r.wantGone(p.NodeKey)
	})
}

func TestSweep(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	// A stream held before ClientInfo is in the region but never in the directory.
	bubble(t, "held_before_client_info", func(t *testing.T, r *rig) {
		c2 := r.second(false)
		p := r.enroll(c2, phone, 1)
		r.stream(p)
		r.wantOpen(p.NodeKey)
		requireNoError(t, c2.Withdraw(ctx, phone))
		time.Sleep(2 * sweepInterval)
		synctest.Wait()
		r.wantSwept(p.NodeKey)
	})
	bubble(t, "transient_error_closes_nothing", func(t *testing.T, r *rig) {
		c2 := r.second(false)
		p := r.enroll(c2, phone, 1)
		r.stream(p)
		requireNoError(t, c2.Withdraw(ctx, phone))
		r.blindSweep()
		time.Sleep(2 * sweepInterval)
		synctest.Wait()
		if r.st.count("DeviceByNodeKey") == 0 {
			t.Fatal("no sweep pass read the store while it failed")
		}
		r.wantOpen(p.NodeKey)
		r.st.failWith("DeviceByNodeKey", nil)
		time.Sleep(2 * sweepInterval)
		synctest.Wait()
		r.wantSwept(p.NodeKey)
	})
	// The store still holds the key, so the stream stays although the directory does not.
	bubble(t, "store_still_holds_the_key", func(t *testing.T, r *rig) {
		c2 := r.second(false)
		p := r.enroll(c2, phone, 1)
		r.stream(p)
		time.Sleep(2 * sweepInterval)
		synctest.Wait()
		if r.st.count("DeviceByNodeKey") == 0 {
			t.Fatal("no sweep pass read the store for the uncached key")
		}
		r.wantOpen(p.NodeKey)
	})
}

// TestRefLockSerializesWrites holds one device's store write at a barrier. A
// second write for the same device waits for the first, and its wait ends with its
// context.
func TestRefLockSerializesWrites(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		a := r.join(phone, 1)
		r.blindSweep()
		g := r.st.hold("PutDeviceReplacing")
		writesBefore := r.st.count("PutDeviceReplacing")
		defer g.open()
		type result struct {
			displaced protocol.NodeKey
			err       error
		}
		first := make(chan result, 1)
		go func() {
			p := principalOf(phone, 2)
			displaced, err := r.c.Enroll(ctx, phone, p.NodeKey, policyOf(2), nil, p.Expires)
			first <- result{displaced, err}
		}()
		<-g.arrived
		secondCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		second := make(chan result, 1)
		go func() {
			p := principalOf(phone, 3)
			displaced, err := r.c.Enroll(secondCtx, phone, p.NodeKey, policyOf(3), nil, p.Expires)
			second <- result{displaced, err}
		}()
		synctest.Wait()
		if n := r.st.count("PutDeviceReplacing") - writesBefore; n != 1 {
			t.Fatalf("a second write reached the store while the first held the device: %d writes since the barrier", n)
		}
		cancel()
		synctest.Wait()
		if res := <-second; !errors.Is(res.err, context.Canceled) {
			t.Fatalf("the waiting Enroll returned %v, want its context's cancellation", res.err)
		}
		if n := r.st.count("PutDeviceReplacing") - writesBefore; n != 1 {
			t.Fatalf("the canceled Enroll reached the store: %d writes since the barrier", n)
		}
		g.open()
		res := <-first
		requireNoError(t, res.err)
		if res.displaced != a.NodeKey {
			t.Fatalf("the first Enroll displaced %v, want %v", res.displaced, a.NodeKey)
		}
		r.wantGone(a.NodeKey)
		// The lock is free again, and the next write displaces the first one's key.
		p3 := principalOf(phone, 3)
		displaced, err := r.c.Enroll(ctx, phone, p3.NodeKey, policyOf(3), nil, p3.Expires)
		requireNoError(t, err)
		if displaced != node(2) {
			t.Fatalf("the next Enroll displaced %v, want %v", displaced, node(2))
		}
	})
}

// TestConcurrentEnrollsOneDevice starts Enroll(ref, B) and Enroll(ref, C) together
// with A cached. The first write is held at a store barrier, so the other waits for
// the device lock. A is displaced by the first write and the first write's key by
// the second, and the process holds none of the three afterwards.
func TestConcurrentEnrollsOneDevice(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		a := r.join(phone, 1)
		r.blindSweep()
		g := r.st.hold("PutDeviceReplacing")
		writesBefore := r.st.count("PutDeviceReplacing")
		defer g.open()
		type result struct {
			n         byte
			displaced protocol.NodeKey
			err       error
		}
		results := make(chan result, 2)
		for _, n := range []byte{2, 3} {
			go func() {
				p := principalOf(phone, n)
				displaced, err := r.c.Enroll(ctx, phone, p.NodeKey, policyOf(n), nil, p.Expires)
				results <- result{n, displaced, err}
			}()
		}
		<-g.arrived
		synctest.Wait()
		if n := r.st.count("PutDeviceReplacing") - writesBefore; n != 1 {
			t.Fatalf("a second write reached the store while the first held the device: %d writes since the barrier", n)
		}
		g.open()
		first, second := <-results, <-results
		requireNoError(t, first.err)
		requireNoError(t, second.err)
		if second.displaced == a.NodeKey {
			first, second = second, first
		}
		if first.displaced != a.NodeKey || second.displaced != node(first.n) {
			t.Fatalf("displaced keys = %v and %v, want %v and then %v", first.displaced, second.displaced, a.NodeKey, node(first.n))
		}
		for _, k := range []protocol.NodeKey{a.NodeKey, node(first.n), node(second.n)} {
			r.wantGone(k)
		}
		if d, err := r.entry(phone); err != nil || d.NodeKey != node(second.n) {
			t.Fatalf("entry = %+v, %v, want the key of the write that went last", d, err)
		}
	})
}

// TestStoreCallsHoldNoGlobalLock holds a store write at a barrier and runs the
// Host's peer sync meanwhile: the sync must not wait for store I/O.
func TestStoreCallsHoldNoGlobalLock(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.join(phone, 1)
		r.blindSweep()
		g := r.st.hold("PutDeviceReplacing")
		defer g.open()
		enrolled := make(chan error, 1)
		go func() {
			p := principalOf(phone, 2)
			_, err := r.c.Enroll(ctx, phone, p.NodeKey, policyOf(2), nil, p.Expires)
			enrolled <- err
		}()
		<-g.arrived
		before := r.host.applies()
		go r.sync()
		synctest.Wait()
		if got := r.host.applies(); got != before+1 {
			t.Fatalf("the peer sync waited for a store call to finish: %d applies, want %d", got, before+1)
		}
		g.open()
		requireNoError(t, <-enrolled)
	})
}

// TestWithdrawNeverReappliesRemovedKey stalls one peer sync inside the Host with
// a snapshot that holds the key, and withdraws the device meanwhile. The
// withdrawal waits for the sync, so the last peer set applied is the one without
// the key.
func TestWithdrawNeverReappliesRemovedKey(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		a := r.join(phone, 1)
		r.blindSweep()
		hold := r.host.holdNext()
		syncDone := make(chan struct{})
		go func() {
			r.sync()
			close(syncDone)
		}()
		<-r.host.entered // the sync holds the snapshot [a] and waits inside the Host
		withdrawn := make(chan error, 1)
		go func() { withdrawn <- r.c.Withdraw(ctx, phone) }()
		synctest.Wait() // the withdrawal has removed the entry and waits for the sync, or has finished
		close(hold)
		requireNoError(t, <-withdrawn)
		<-syncDone
		if got := r.host.last(); slices.Contains(got, a.NodeKey) {
			t.Fatalf("the peer set applied last ends with the withdrawn key: applied sets %v", r.host.history())
		}
		r.wantGone(a.NodeKey)
	})
}

func TestFanOutReachesHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		select {
		case <-r.att.changed:
		default:
			t.Fatal("attach left no signal for the Host's first sync")
		}
		p := r.enroll(r.c, deviceRef("phone"), 1)
		requireNoError(t, r.c.Register(context.Background(), p, registrationOf(p)))
		synctest.Wait()
		select {
		case <-r.att.changed:
		default:
			t.Fatal("a directory change did not reach the attached Host")
		}
	})
}

func TestAttach(t *testing.T) {
	c := newCoordinationOn(t, server.NewMemoryStore(), true)
	first, second := &fakeHost{entered: make(chan struct{}, 1)}, &fakeHost{entered: make(chan struct{}, 1)}
	a, err := c.attach(first)
	requireNoError(t, err)
	if _, err := c.attach(second); !errors.Is(err, errHostAttached) {
		t.Fatalf("attach beside an attached Host = %v, want errHostAttached", err)
	}
	c.beginStop(a)
	if _, err := c.attach(second); !errors.Is(err, errHostAttached) {
		t.Fatalf("attach beside a stopping Host = %v, want errHostAttached", err)
	}
	if err := c.signalingReady(); !errors.Is(err, server.ErrUnavailable) {
		t.Fatalf("signalingReady with a stopping Host = %v, want ErrUnavailable", err)
	}
	c.detach(a)
	c.syncPeers(a)
	if n := first.applies(); n != 0 {
		t.Fatalf("a detached Host's peers were applied %d times", n)
	}
	b, err := c.attach(second)
	requireNoError(t, err)
	if err := c.signalingReady(); err != nil {
		t.Fatalf("signalingReady with a running Host = %v", err)
	}
	c.detach(b)
	requireNoError(t, c.Close())
	if _, err := c.attach(second); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("attach after Close = %v, want net.ErrClosed", err)
	}
}

func TestCloseJoinsLoopsAndStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		a := r.join(deviceRef("phone"), 1)
		requireNoError(t, r.c.Close())
		synctest.Wait() // the stream's goroutine has left the region
		if r.open(a.NodeKey) {
			t.Fatal("Close left a signaling stream open")
		}
		requireNoError(t, r.c.Close())
		rec := httptest.NewRecorder()
		err := r.c.ServeWebSocket(rec, wsRequest(true), a)
		if !errors.Is(err, net.ErrClosed) || rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("ServeWebSocket after Close = %d, %v, want 503 and net.ErrClosed", rec.Code, err)
		}
	})
}

func wsRequest(offerDERP bool) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/signal", nil)
	if offerDERP {
		req.Header.Set("Sec-WebSocket-Protocol", "derp")
	}
	return req
}

// TestAdmissionRefusals pins the order of Protected Text 1: every cheap refusal
// comes before any store read, and a refused caller starts no directory read.
func TestAdmissionRefusals(t *testing.T) {
	phone := deviceRef("phone")
	for _, tc := range []struct {
		name       string
		signaling  bool
		host       string // "", "running" or "stopping"
		closed     bool
		offerDERP  bool
		principal  server.Principal
		failDevice error
		status     int
		retryAfter bool
		err        error
		deviceRead int // Server.Authorize's read of the device
	}{
		{name: "signaling_off", offerDERP: true, principal: principalOf(phone, 1), status: http.StatusNotFound, err: errSignalingOff},
		{name: "closed", signaling: true, host: "running", closed: true, offerDERP: true, principal: principalOf(phone, 1), status: http.StatusServiceUnavailable, retryAfter: true, err: net.ErrClosed},
		{name: "no_host", signaling: true, offerDERP: true, principal: principalOf(phone, 1), status: http.StatusServiceUnavailable, retryAfter: true, err: server.ErrUnavailable},
		{name: "host_stopping", signaling: true, host: "stopping", offerDERP: true, principal: principalOf(phone, 1), status: http.StatusServiceUnavailable, retryAfter: true, err: server.ErrUnavailable},
		{name: "no_derp_offer", signaling: true, host: "running", principal: principalOf(phone, 1), status: http.StatusBadRequest, err: protocol.ErrInvalid},
		{name: "expired_credential", signaling: true, host: "running", offerDERP: true, principal: server.Principal{Ref: phone, NodeKey: node(1), Expires: time.Now().Add(-time.Second)}, status: http.StatusUnauthorized, err: server.ErrUnauthorized},
		{name: "no_enrollment", signaling: true, host: "running", offerDERP: true, principal: principalOf(phone, 1), status: http.StatusUnauthorized, err: server.ErrUnauthorized, deviceRead: 1},
		{name: "store_outage", signaling: true, host: "running", offerDERP: true, principal: principalOf(phone, 1), failDevice: server.ErrUnavailable, status: http.StatusServiceUnavailable, retryAfter: true, err: server.ErrUnavailable, deviceRead: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newFaultStore(server.NewMemoryStore())
			st.failWith("Device", tc.failDevice)
			c := newCoordinationOn(t, st, tc.signaling)
			if tc.host != "" {
				a, err := c.attach(&fakeHost{entered: make(chan struct{}, 1)})
				requireNoError(t, err)
				if tc.host == "stopping" {
					c.beginStop(a)
				}
			}
			if tc.closed {
				requireNoError(t, c.Close())
			}
			rec := httptest.NewRecorder()
			err := c.ServeWebSocket(rec, wsRequest(tc.offerDERP), tc.principal)
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := rec.Header().Get("Retry-After") != ""; got != tc.retryAfter {
				t.Errorf("Retry-After set = %v, want %v", got, tc.retryAfter)
			}
			if !errors.Is(err, tc.err) {
				t.Errorf("error = %v, want %v", err, tc.err)
			}
			if got := st.count("Device"); got != tc.deviceRead {
				t.Errorf("device reads = %d, want %d", got, tc.deviceRead)
			}
			// No refusal reads the store for a directory entry, writes or reloads.
			if got := st.total() - st.count("Device"); got != 0 {
				t.Errorf("%d other store calls (reload or write) before the refusal, want none", got)
			}
		})
	}
}

// TestSignalChecksBeforeAuth pins that GET /signal makes its cheap refusals before
// it calls the application's AuthorizeFunc, which may read a credential store.
func TestSignalChecksBeforeAuth(t *testing.T) {
	phone := deviceRef("phone")
	p := principalOf(phone, 1)
	for _, tc := range []struct {
		name       string
		host       string // "", "running" or "stopping"
		offerDERP  bool
		authErr    error
		status     int
		retryAfter bool
		authCalls  int
	}{
		{name: "no_host", offerDERP: true, status: http.StatusServiceUnavailable, retryAfter: true},
		{name: "host_stopping", host: "stopping", offerDERP: true, status: http.StatusServiceUnavailable, retryAfter: true},
		{name: "no_derp_offer", host: "running", status: http.StatusBadRequest},
		{name: "running_unauthorized", host: "running", offerDERP: true, authErr: server.ErrUnauthorized, status: http.StatusUnauthorized, authCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCoordinationOn(t, server.NewMemoryStore(), true)
			if tc.host != "" {
				a, err := c.attach(&fakeHost{entered: make(chan struct{}, 1)})
				requireNoError(t, err)
				if tc.host == "stopping" {
					c.beginStop(a)
				}
			}
			calls := 0
			h := c.Handler(func(*http.Request) (server.Principal, error) {
				calls++
				return p, tc.authErr
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, wsRequest(tc.offerDERP))
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := rec.Header().Get("Retry-After") != ""; got != tc.retryAfter {
				t.Errorf("Retry-After set = %v, want %v", got, tc.retryAfter)
			}
			if calls != tc.authCalls {
				t.Errorf("the AuthorizeFunc ran %d times, want %d: a refusal that needs no credential must come first", calls, tc.authCalls)
			}
		})
	}
}

// TestSignalAdmissionEndsWithItsHost holds a /signal request in its store read
// while the Host it was admitted for stops or is replaced: the request answers 503
// and never reaches the upgrade, so no stream is left on a replica without a Host.
func TestSignalAdmissionEndsWithItsHost(t *testing.T) {
	phone := deviceRef("phone")
	for _, tc := range []struct {
		name string
		end  func(t *testing.T, c *Coordination, a *attachment)
	}{
		// The stop has begun, and the attachment's life is not yet over: the request
		// finds the stop at its last check.
		{"stopping_before_the_sweep", func(_ *testing.T, c *Coordination, a *attachment) { c.beginStop(a) }},
		{"stopped", func(_ *testing.T, c *Coordination, a *attachment) { c.beginStop(a); a.cancel() }},
		{"replaced", func(t *testing.T, c *Coordination, a *attachment) {
			c.detach(a)
			_, err := c.attach(&fakeHost{entered: make(chan struct{}, 1)})
			requireNoError(t, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := newFaultStore(server.NewMemoryStore())
				c := newCoordinationOn(t, st, true)
				a, err := c.attach(&fakeHost{entered: make(chan struct{}, 1)})
				requireNoError(t, err)
				p := principalOf(phone, 1)
				_, err = c.Enroll(context.Background(), phone, p.NodeKey, policyOf(1), nil, p.Expires)
				requireNoError(t, err)
				g := st.hold("Device")
				t.Cleanup(g.open)
				rec := httptest.NewRecorder()
				done := make(chan error, 1)
				go func() { done <- c.ServeWebSocket(rec, wsRequest(true), p) }()
				<-g.arrived
				tc.end(t, c, a)
				// Ending the attachment's life cancels the request's context from a
				// goroutine of its own, and a held read that sees both its gate open
				// and its context canceled picks either. Settle the cancellation first,
				// so each case takes one path: stopped and replaced end in the canceled
				// read, and only stopping_before_the_sweep, whose life is still live,
				// reaches the recheck after the read.
				synctest.Wait()
				g.open()
				err = <-done
				if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
					t.Errorf("a request admitted for a Host that then ended answered %d (Retry-After %q), want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
				}
				if !errors.Is(err, server.ErrUnavailable) {
					t.Errorf("error = %v, want one matching ErrUnavailable", err)
				}
			})
		})
	}
}

// TestSignalStreamEndsWithItsHost upgrades a real stream, then ends the Host's
// attachment, as the last step of a stop does after it sweeps the region's streams:
// a stream the sweep missed must still close.
func TestSignalStreamEndsWithItsHost(t *testing.T) {
	st := server.NewMemoryStore()
	c := newCoordinationOn(t, st, true)
	a, err := c.attach(&fakeHost{entered: make(chan struct{}, 1)})
	requireNoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	phone := deviceRef("phone")
	p := principalOf(phone, 1)
	_, err = c.Enroll(ctx, phone, p.NodeKey, policyOf(1), nil, p.Expires)
	requireNoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = c.ServeWebSocket(w, r, p) }))
	t.Cleanup(srv.Close)
	conn, _, err := websocket.Dial(ctx, srv.URL, &websocket.DialOptions{Subprotocols: []string{"derp"}})
	requireNoError(t, err)
	t.Cleanup(func() { _ = conn.CloseNow() })

	c.beginStop(a)
	a.cancel()
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			break
		}
	}
	if ctx.Err() != nil {
		t.Fatal("the stream outlived the attachment of its Host")
	}
}

// TestRefuseCanceled pins that a canceled request answers nothing only when the
// caller is gone. A cancellation the authorizer returns while the caller waits
// answers 503, not an empty 200.
func TestRefuseCanceled(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		status int
	}{
		{"caller_connected", context.Background(), http.StatusServiceUnavailable},
		{"caller_gone", gone, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			refuse(rec, httptest.NewRequest(http.MethodGet, "/netmap", nil).WithContext(tc.ctx), fmt.Errorf("auth: %w", context.Canceled))
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
		})
	}
}

// TestServeWebSocketAdmitsAfterReload sends a device that registered on coordinator
// 2 to coordinator 1, whose directory is cold: the upgrade completes, and
// coordinator 1's directory holds the key by then.
func TestServeWebSocketAdmitsAfterReload(t *testing.T) {
	st := newFaultStore(server.NewMemoryStore())
	c1 := newCoordinationOn(t, st, true)
	c2 := newCoordinationOn(t, st, false)
	a, err := c1.attach(&fakeHost{entered: make(chan struct{}, 1)})
	requireNoError(t, err)
	t.Cleanup(func() { c1.detach(a) })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	phone := deviceRef("phone")
	p := principalOf(phone, 1)
	_, err = c2.Enroll(ctx, phone, p.NodeKey, policyOf(1), nil, p.Expires)
	requireNoError(t, err)
	requireNoError(t, c2.Register(ctx, p, registrationOf(p)))
	if n := len(c1.dir.Devices()); n != 0 {
		t.Fatalf("coordinator 1's directory holds %d devices before the upgrade, want a cold cache", n)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = c1.ServeWebSocket(w, r, p) }))
	t.Cleanup(srv.Close)
	conn, _, err := websocket.Dial(ctx, srv.URL, &websocket.DialOptions{Subprotocols: []string{"derp"}})
	requireNoError(t, err)
	t.Cleanup(func() { _ = conn.CloseNow() })
	if got := conn.Subprotocol(); got != "derp" {
		t.Fatalf("selected subprotocol = %q, want derp", got)
	}
	if _, ok := c1.LookupLocal(ctx, p.NodeKey); !ok {
		t.Fatal("coordinator 1's directory lacks the key after the upgrade")
	}
}

func TestHandlerRoutes(t *testing.T) {
	phone := deviceRef("phone")
	st := server.NewMemoryStore()
	c := newCoordinationOn(t, st, true)
	p := principalOf(phone, 1)
	_, err := c.Enroll(context.Background(), phone, p.NodeKey, policyOf(1), nil, p.Expires)
	requireNoError(t, err)
	body, err := json.Marshal(registrationOf(p))
	requireNoError(t, err)

	var authErr error
	authCalls := 0
	h := c.Handler(func(*http.Request) (server.Principal, error) {
		authCalls++
		return p, authErr
	})
	do := func(method, target string, body []byte, header http.Header) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(string(body)))
		for k, v := range header {
			req.Header[k] = v
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	check := func(name string, rec *httptest.ResponseRecorder, status int, retryAfter bool) {
		t.Helper()
		if rec.Code != status {
			t.Errorf("%s: status = %d, want %d", name, rec.Code, status)
		}
		if got := rec.Header().Get("Retry-After") != ""; got != retryAfter {
			t.Errorf("%s: Retry-After set = %v, want %v", name, got, retryAfter)
		}
	}

	authErr = server.ErrUnauthorized
	check("registration without a credential", do(http.MethodPost, "/registration", body, nil), http.StatusUnauthorized, false)
	check("netmap without a credential", do(http.MethodGet, "/netmap", nil, nil), http.StatusUnauthorized, false)
	// No Host is attached, so /signal refuses before it asks who the caller is;
	// TestSignalChecksBeforeAuth pins the order.
	check("signal without a host or a credential", do(http.MethodGet, "/signal", nil, nil), http.StatusServiceUnavailable, true)
	authErr = fmt.Errorf("token service: %w", server.ErrUnavailable)
	check("netmap while the credential check is down", do(http.MethodGet, "/netmap", nil, nil), http.StatusServiceUnavailable, true)

	authErr = nil
	check("registration", do(http.MethodPost, "/registration", body, nil), http.StatusNoContent, false)
	rec := do(http.MethodGet, "/netmap", nil, nil)
	check("netmap", rec, http.StatusOK, false)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("netmap Cache-Control = %q, want no-store", got)
	}
	if _, err := protocol.DecodeNetmap(rec.Body); err != nil {
		t.Errorf("netmap body: %v", err)
	}
	check("malformed registration", do(http.MethodPost, "/registration", []byte("{"), nil), http.StatusBadRequest, false)
	// The engine refuses a peer set that holds one of its two reserved addresses, so
	// the wire rule refuses them before a registration can reach it.
	for _, addr := range []string{"127.3.3.40:1234", "127.3.3.41:1234"} {
		reg := registrationOf(p)
		reg.Endpoints = append(reg.Endpoints, netip.MustParseAddrPort(addr))
		reserved, err := json.Marshal(reg)
		requireNoError(t, err)
		check("registration naming "+addr, do(http.MethodPost, "/registration", reserved, nil), http.StatusBadRequest, false)
	}
	check("oversized registration", do(http.MethodPost, "/registration", []byte(strings.Repeat(" ", 70<<10)+"{}"), nil), http.StatusRequestEntityTooLarge, false)
	check("signal without a host", do(http.MethodGet, "/signal", nil, http.Header{"Sec-Websocket-Protocol": {"derp"}}), http.StatusServiceUnavailable, true)

	// A cross-site browser POST is refused before the credential check runs.
	before := authCalls
	check("cross-site registration", do(http.MethodPost, "/registration", body, http.Header{"Sec-Fetch-Site": {"cross-site"}}), http.StatusForbidden, false)
	if authCalls != before {
		t.Errorf("a cross-site POST reached the AuthorizeFunc")
	}

	// A nil AuthorizeFunc refuses everything, and signaling off mounts no /signal.
	refusing := c.Handler(nil)
	rec = httptest.NewRecorder()
	refusing.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/netmap", nil))
	check("nil AuthorizeFunc", rec, http.StatusUnauthorized, false)
	quiet := newCoordinationOn(t, st, false)
	rec = httptest.NewRecorder()
	quiet.Handler(func(*http.Request) (server.Principal, error) { return p, nil }).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/signal", nil))
	check("signaling off", rec, http.StatusNotFound, false)
}

// registered writes device n under ref straight to the store with its
// registration, so no coordinator holds it yet.
func (r *rig) registered(ref server.DeviceRef, n byte) server.Principal {
	r.t.Helper()
	p := r.bypassReplace(ref, n)
	requireNoError(r.t, r.mem.PutRegistration(context.Background(), ref, registrationOf(p), p.Expires, time.Now()))
	return p
}

// bypassPolicy gives p's entry policy straight in the store, as another replica
// would.
func (r *rig) bypassPolicy(p server.Principal, policy string) {
	r.t.Helper()
	_, err := r.mem.PutDeviceReplacing(context.Background(), server.Device{Ref: p.Ref, NodeKey: p.NodeKey, Policy: []byte(policy), LeaseExpires: p.Expires}, nil, 32, time.Now())
	requireNoError(r.t, err)
}

// held returns the directory's entry for k.
func (r *rig) held(k protocol.NodeKey) server.PeerEntry {
	r.t.Helper()
	for _, e := range r.c.dir.Devices() {
		if e.NodeKey == k {
			return e
		}
	}
	r.t.Fatalf("key %v is not in the directory", k)
	return server.PeerEntry{}
}

func (r *rig) wantPolicy(k protocol.NodeKey, policy []byte) {
	r.t.Helper()
	if got := r.held(k).Policy; !bytes.Equal(got, policy) {
		r.t.Errorf("directory policy of %v = %q, want %q", k, got, policy)
	}
}

// inFlight fails unless a held call has arrived at g.
func inFlight(t *testing.T, g *gate) {
	t.Helper()
	synctest.Wait()
	select {
	case <-g.arrived:
	default:
		t.Fatal("no store read in flight")
	}
}

// TestOlderReadsNeverRestore starts a directory read before a write of this
// replica and lands it afterwards.
func TestOlderReadsNeverRestore(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	bubble(t, "withdraw_finding_nothing", func(t *testing.T, r *rig) {
		p := r.registered(phone, 1)
		g := r.st.holdAnswers("DeviceByNodeKey")
		r.c.LookupLocal(ctx, p.NodeKey)
		inFlight(t, g)
		removed, err := r.mem.DeleteDeviceIf(ctx, phone, p.NodeKey, policyOf(1), time.Now())
		requireNoError(t, err)
		if !removed {
			t.Fatal("the other replica's delete removed nothing")
		}
		requireNoError(t, r.c.Withdraw(ctx, phone))
		g.open()
		synctest.Wait()
		r.sync()
		r.wantGone(p.NodeKey)
	})
	bubble(t, "lost_enroll_reply", func(t *testing.T, r *rig) {
		old := r.registered(phone, 1)
		g := r.st.holdAnswers("DeviceByNodeKey")
		r.c.LookupLocal(ctx, old.NodeKey)
		inFlight(t, g)
		r.st.loseReplies(server.ErrUnavailable)
		p2 := principalOf(phone, 2)
		if _, err := r.c.Enroll(ctx, phone, p2.NodeKey, policyOf(2), nil, p2.Expires); !errors.Is(err, server.ErrUnavailable) {
			t.Fatalf("Enroll = %v, want an error matching ErrUnavailable", err)
		}
		g.open()
		synctest.Wait()
		r.sync()
		r.wantGone(old.NodeKey)
	})
	bubble(t, "withdraw_if_removing_nothing", func(t *testing.T, r *rig) {
		p := r.registered(phone, 1)
		g := r.st.holdAnswers("DeviceByNodeKey")
		r.c.LookupLocal(ctx, p.NodeKey)
		inFlight(t, g)
		r.bypassPolicy(p, "newer")
		removed, err := r.c.WithdrawIf(ctx, phone, p.NodeKey, policyOf(1))
		requireNoError(t, err)
		if removed {
			t.Fatal("WithdrawIf removed an entry that holds another policy")
		}
		g.open()
		synctest.Wait()
		r.wantPolicy(p.NodeKey, []byte("newer"))
	})
	bubble(t, "renewal_of_an_uncached_key", func(t *testing.T, r *rig) {
		p := r.registered(phone, 1)
		g := r.st.holdAnswers("DeviceByNodeKey")
		r.c.LookupLocal(ctx, p.NodeKey)
		inFlight(t, g)
		_, err := r.c.Enroll(ctx, phone, p.NodeKey, []byte("narrow"), nil, p.Expires)
		requireNoError(t, err)
		g.open()
		synctest.Wait()
		r.wantPolicy(p.NodeKey, []byte("narrow"))
	})
	// The held entry already has the renewal's rights, so Enroll reads nothing,
	// while a refresh pass holds older ones.
	bubble(t, "renewal_that_reads_nothing", func(t *testing.T, r *rig) {
		p := r.join(phone, 1)
		r.bypassPolicy(p, "wide")
		g := r.st.holdAnswers("ListDevices")
		time.Sleep(refreshInterval)
		inFlight(t, g)
		_, err := r.c.Enroll(ctx, phone, p.NodeKey, policyOf(1), nil, p.Expires.Add(time.Minute))
		requireNoError(t, err)
		g.open()
		synctest.Wait()
		r.wantPolicy(p.NodeKey, policyOf(1))
	})
}

func TestRenewalFollowsAtOnce(t *testing.T) {
	ctx := context.Background()
	phone := deviceRef("phone")
	bubble(t, "narrower_policy", func(t *testing.T, r *rig) {
		p := r.join(phone, 1)
		before := r.host.applies()
		_, err := r.c.Enroll(ctx, phone, p.NodeKey, []byte("narrow"), nil, p.Expires)
		requireNoError(t, err)
		r.wantPolicy(p.NodeKey, []byte("narrow"))
		r.wantOpen(p.NodeKey)
		if r.host.applies() == before {
			t.Error("Enroll returned before the Host's peers followed")
		}
	})
	bubble(t, "shorter_lease", func(t *testing.T, r *rig) {
		p := r.join(phone, 1)
		lease := time.Now().Add(time.Minute)
		_, err := r.c.Enroll(ctx, phone, p.NodeKey, policyOf(1), nil, lease)
		requireNoError(t, err)
		if got := r.held(p.NodeKey).Expires; !got.Equal(lease) {
			t.Errorf("directory deadline = %v, want the new lease %v", got, lease)
		}
	})
	bubble(t, "old_rights_written_back", func(t *testing.T, r *rig) {
		p := r.join(phone, 1)
		g := r.st.hold("DeviceByNodeKey")
		enrolled := make(chan error, 1)
		go func() {
			_, err := r.c.Enroll(ctx, phone, p.NodeKey, []byte("narrow"), nil, p.Expires)
			enrolled <- err
		}()
		inFlight(t, g)
		r.bypassPolicy(p, string(policyOf(1))) // another replica, before the renewal's read
		g.open()
		requireNoError(t, <-enrolled)
		r.wantPolicy(p.NodeKey, policyOf(1))
		r.wantOpen(p.NodeKey)
	})
	bubble(t, "read_fails", func(t *testing.T, r *rig) {
		p := r.join(phone, 1)
		r.blindSweep() // fails the renewal's read too
		_, err := r.c.Enroll(ctx, phone, p.NodeKey, []byte("narrow"), nil, p.Expires)
		requireNoError(t, err)
		r.wantGone(p.NodeKey)
	})
}

// TestMovedKeyDropsItsFormerAccount lets another replica withdraw a device, then
// enrolls its node key here for a device of another account. Once Enroll returns,
// this replica must not show the first device under that key.
func TestMovedKeyDropsItsFormerAccount(t *testing.T) {
	ctx := context.Background()
	former := deviceRef("phone")
	next := server.DeviceRef{Account: "acct2", Device: "phone"}
	move := func(t *testing.T, r *rig, p server.Principal) {
		t.Helper()
		removed, err := r.mem.DeleteDeviceIf(ctx, former, p.NodeKey, policyOf(1), time.Now())
		requireNoError(t, err)
		if !removed {
			t.Fatal("the other replica's delete removed nothing")
		}
		_, err = r.c.Enroll(ctx, next, p.NodeKey, []byte("next"), nil, p.Expires)
		requireNoError(t, err)
	}
	wantMoved := func(t *testing.T, r *rig, p server.Principal) {
		t.Helper()
		if e, ok := r.c.LookupLocal(ctx, p.NodeKey); ok && e.Ref != next {
			t.Errorf("LookupLocal shows %+v with policy %q after Enroll gave the key to %+v", e.Ref, e.Policy, next)
		}
		if slices.Contains(r.host.last(), p.NodeKey) {
			t.Error("the Host's peers still hold the key under its former registration")
		}
	}
	bubble(t, "cached", func(t *testing.T, r *rig) {
		p := r.join(former, 1)
		move(t, r, p)
		wantMoved(t, r, p)
	})
	bubble(t, "lookup_in_flight", func(t *testing.T, r *rig) {
		p := r.registered(former, 1)
		g := r.st.holdAnswers("DeviceByNodeKey")
		r.c.LookupLocal(ctx, p.NodeKey)
		inFlight(t, g)
		move(t, r, p)
		g.open()
		synctest.Wait()
		r.sync()
		wantMoved(t, r, p)
	})
}

// TestServerAndEngineAcceptTheSameRegions feeds each region list to a server and
// to an engine.
func TestServerAndEngineAcceptTheSameRegions(t *testing.T) {
	region := func(id int, url string) protocol.Region { return protocol.Region{ID: id, URL: url} }
	const good = "https://region.invalid/signal"
	for _, tc := range []struct {
		name    string
		regions []protocol.Region
		ok      bool
	}{
		{"https", []protocol.Region{region(0, good)}, true},
		{"port_path_query", []protocol.Region{region(1, "https://region.invalid:8443/a?b=c")}, true},
		{"negative_id", []protocol.Region{region(-1, good)}, false},
		{"duplicate_id", []protocol.Region{region(1, good), region(1, good)}, false},
		{"http", []protocol.Region{region(0, "http://region.invalid/signal")}, false},
		{"no_host", []protocol.Region{region(0, "https:///signal")}, false},
		{"user_information", []protocol.Region{region(0, "https://user@region.invalid/signal")}, false},
		{"fragment", []protocol.Region{region(0, good+"#top")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := server.New(server.Options{Store: server.NewMemoryStore(), Regions: tc.regions})
			if (err == nil) != tc.ok {
				t.Errorf("server.New = %v, want accepted %v", err, tc.ok)
			}
			e, err := engine.New(t.Context(), engine.Config{PrivateKey: engine.NodePrivateFromBytes([32]byte{1}), Regions: tc.regions, StaticNetwork: true})
			if (err == nil) != tc.ok {
				t.Errorf("engine.New = %v, want accepted %v", err, tc.ok)
			}
			if err == nil {
				requireNoError(t, e.Close())
			}
		})
	}
}

// A lease must outlast two netmap holds and the client's wait of one second
// between them, in the whole seconds a netmap carries.
func TestServerRefusesShortLeases(t *testing.T) {
	for _, tc := range []struct {
		lease, hold time.Duration
		ok          bool
	}{
		{52 * time.Second, 25 * time.Second, true},
		{51 * time.Second, 25 * time.Second, false},
		{51*time.Second + 999*time.Millisecond, 25 * time.Second, false},
		{11 * time.Second, 4999 * time.Millisecond, true},
		{10 * time.Second, 4999 * time.Millisecond, false},
	} {
		_, err := server.New(server.Options{Store: server.NewMemoryStore(), LeaseDuration: tc.lease, HoldTimeout: tc.hold, RefreshInterval: time.Second})
		if (err == nil) != tc.ok {
			t.Errorf("lease %v with hold %v: New = %v, want accepted %v", tc.lease, tc.hold, err, tc.ok)
		}
	}
}
