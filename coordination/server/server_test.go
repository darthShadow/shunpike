package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// node and disco put n in byte 31 with byte 30 set: a key with n in byte 0 can be a
// low-order X25519 point (n = 1 is u = 1), which protocol validation refuses.
func node(n byte) protocol.NodeKey   { return protocol.NodeKey{30: 1, 31: n} }
func disco(n byte) protocol.DiscoKey { return protocol.DiscoKey{30: 1, 31: n} }
func endpoint(n byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, n}), 1234)
}
func registration(n byte) protocol.Registration {
	return protocol.Registration{NodeKey: node(n), DiscoKey: disco(n), Endpoints: []netip.AddrPort{endpoint(n)}}
}
func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func newTestServer(t *testing.T, st Store, o Options) *Server {
	t.Helper()
	o.Store = st
	s, err := New(o)
	requireNoError(t, err)
	return s
}
func enroll(t *testing.T, s *Server, account string, n byte, expiry time.Time) Principal {
	t.Helper()
	p := Principal{Ref: DeviceRef{Account: AccountID(account), Device: DeviceID(fmt.Sprint(n))}, NodeKey: node(n), Expires: expiry}
	_, err := s.Enroll(context.Background(), p.Ref, p.NodeKey, []byte("direct_only"), nil, expiry)
	requireNoError(t, err)
	return p
}

// hostOwner is the owner under which these tests claim label.
func hostOwner(label string) HostOwner { return HostOwner("owner of " + label) }
func addHost(t *testing.T, st Store, n byte, expiry, now time.Time) HostEntry {
	t.Helper()
	h := HostEntry{Label: fmt.Sprintf("host-%d", n), NodeKey: node(n), DiscoKey: disco(n), Endpoints: []netip.AddrPort{endpoint(n)}, PresenceExpires: expiry}
	requireNoError(t, st.ClaimHost(context.Background(), h, "", hostOwner(h.Label), now))
	return h
}
func snapshot(t *testing.T, s *Server, p Principal) protocol.Netmap {
	t.Helper()
	m, err := s.Netmap(context.Background(), p, "")
	requireNoError(t, err)
	return m
}

type netmapResult struct {
	m   protocol.Netmap
	err error
}

func holdNetmap(s *Server, ctx context.Context, p Principal, version string) <-chan netmapResult {
	ch := make(chan netmapResult, 1)
	go func() { m, err := s.Netmap(ctx, p, version); ch <- netmapResult{m, err} }()
	return ch
}
func assertHeld(t *testing.T, ch <-chan netmapResult) {
	t.Helper()
	synctest.Wait()
	select {
	case r := <-ch:
		t.Fatalf("netmap returned before HoldTimeout: %+v %v", r.m, r.err)
	default:
	}
}
func awaitNetmap(t *testing.T, ch <-chan netmapResult) protocol.Netmap {
	t.Helper()
	select {
	case r := <-ch:
		requireNoError(t, r.err)
		return r.m
	case <-time.After(time.Second):
		t.Fatal("netmap did not return within 1 s")
		return protocol.Netmap{}
	}
}
func advance(d time.Duration) { <-time.After(d) }

func TestEnrollDeviceLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		s := newTestServer(t, st, Options{Clock: time.Now})
		now := time.Now()
		for i := byte(1); i <= 32; i++ {
			expiry := now.Add(time.Hour)
			if i == 1 {
				expiry = now.Add(time.Second)
			}
			enroll(t, s, "a", i, expiry)
		}
		ref := DeviceRef{"a", "33"}
		if _, err := s.Enroll(t.Context(), ref, node(33), nil, nil, now.Add(time.Hour)); !errors.Is(err, ErrDeviceLimit) {
			t.Fatalf("33rd enrollment: %v", err)
		}
		advance(time.Second)
		_, err := s.Enroll(t.Context(), ref, node(33), nil, nil, now.Add(time.Hour))
		requireNoError(t, err)
	})
}
func TestEnrollNodeKeyConflict(t *testing.T) {
	st := NewMemoryStore()
	s := newTestServer(t, st, Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	if _, err := s.Enroll(t.Context(), DeviceRef{"b", "other"}, p.NodeKey, nil, nil, p.Expires); !errors.Is(err, ErrNodeKeyConflict) {
		t.Fatalf("cross-account enrollment: %v", err)
	}
}
func TestRegisterRefusesOtherNodeKey(t *testing.T) {
	st := NewMemoryStore()
	s := newTestServer(t, st, Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	if err := s.Register(t.Context(), p, registration(2)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("body key differs: %v", err)
	}
	d, err := st.Device(t.Context(), p.Ref, time.Now())
	requireNoError(t, err)
	if d.Registration != nil {
		t.Fatal("unauthorized registration persisted")
	}
}

type switchStore struct {
	Store
	mu      sync.RWMutex
	current Store
}

func (s *switchStore) Device(ctx context.Context, ref DeviceRef, now time.Time) (Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current.Device(ctx, ref, now)
}
func TestAuthorizeAfterStoreLoss(t *testing.T) {
	original := NewMemoryStore()
	st := &switchStore{Store: original, current: original}
	s := newTestServer(t, st, Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	requireNoError(t, s.Register(t.Context(), p, registration(1)))
	st.mu.Lock()
	st.current = NewMemoryStore()
	st.mu.Unlock()
	if err := s.Register(t.Context(), p, registration(1)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Register after store loss: %v", err)
	}
	if _, err := s.Netmap(t.Context(), p, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Netmap after store loss: %v", err)
	}
}
func TestNetmapShowsHostsOnly(t *testing.T) {
	st := NewMemoryStore()
	s := newTestServer(t, st, Options{Regions: []protocol.Region{{ID: 3, Code: "one", URL: "https://example.org/signal"}}})
	expiry := time.Now().Add(time.Hour)
	p1 := enroll(t, s, "a", 1, expiry)
	p2 := enroll(t, s, "b", 2, expiry)
	requireNoError(t, s.Register(t.Context(), p1, registration(1)))
	requireNoError(t, s.Register(t.Context(), p2, registration(2)))
	addHost(t, st, 100, expiry, time.Now())
	addHost(t, st, 101, expiry, time.Now())
	for _, p := range []Principal{p1, p2} {
		m := snapshot(t, s, p)
		if len(m.Hosts) != 2 || len(m.Regions) != 1 || m.LeaseSeconds != 90 || m.RefreshSeconds != 30 {
			t.Fatalf("netmap: %+v", m)
		}
		for _, h := range m.Hosts {
			if h.NodeKey != node(100) && h.NodeKey != node(101) {
				t.Fatalf("device leaked: %+v", h)
			}
			if h.HomeRegion != 3 {
				t.Fatalf("home region=%d want 3", h.HomeRegion)
			}
		}
		requireNoError(t, m.Validate())
	}
}
func TestNetmapLongPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		s := newTestServer(t, st, Options{Clock: time.Now})
		p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		h := addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
		m := snapshot(t, s, p)
		held := holdNetmap(s, t.Context(), p, m.Version)
		assertHeld(t, held)
		advance(24 * time.Second)
		assertHeld(t, held)
		advance(time.Second)
		got := awaitNetmap(t, held)
		if got.Version != m.Version {
			t.Fatal("unchanged hold changed version")
		}
		held = holdNetmap(s, t.Context(), p, m.Version)
		assertHeld(t, held)
		h.Endpoints = []netip.AddrPort{endpoint(99)}
		requireNoError(t, s.PutHost(t.Context(), h, hostOwner(h.Label)))
		got = awaitNetmap(t, held)
		if got.Version == m.Version {
			t.Fatal("host change did not change version")
		}
		// Run also observes host writes made through another store user.
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		synctest.Wait()
		held = holdNetmap(s, t.Context(), p, got.Version)
		assertHeld(t, held)
		h.Endpoints = []netip.AddrPort{endpoint(98)}
		requireNoError(t, st.PutHost(t.Context(), h, hostOwner(h.Label), time.Now()))
		advance(5 * time.Second)
		got = awaitNetmap(t, held)
		if got.Hosts[0].Endpoints[0] != endpoint(98) {
			t.Fatalf("reconciled hosts: %+v", got.Hosts)
		}
		cancel()
		requireNoError(t, <-done)
	})
}
func TestPutHostWakesOnlyOnChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		s := newTestServer(t, st, Options{Clock: time.Now})
		p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		h := HostEntry{Label: "host-100", NodeKey: node(100), DiscoKey: disco(100), Endpoints: []netip.AddrPort{endpoint(100)}, Origin: "origin-a"}
		m := snapshot(t, s, p)
		held := holdNetmap(s, t.Context(), p, m.Version)
		assertHeld(t, held)
		requireNoError(t, s.ClaimHost(t.Context(), h, "", hostOwner(h.Label)))
		if got := awaitNetmap(t, held); len(got.Hosts) != 1 {
			t.Fatalf("new host did not wake with the host: %+v", got)
		}
		m = snapshot(t, s, p)
		held = holdNetmap(s, t.Context(), p, m.Version)
		assertHeld(t, held)
		for range 2 {
			requireNoError(t, s.PutHost(t.Context(), h, hostOwner(h.Label)))
			assertHeld(t, held)
			advance(10 * time.Second)
		}
		// The renewed presence outlives the first deadline.
		advance(70 * time.Second)
		if got := snapshot(t, s, p); len(got.Hosts) != 1 || got.Version != m.Version {
			t.Fatalf("renewed host view: %+v", got)
		}
		for name, change := range map[string]func(*HostEntry){
			"node key":  func(h *HostEntry) { h.NodeKey = node(101) },
			"disco key": func(h *HostEntry) { h.DiscoKey = disco(101) },
			"endpoints": func(h *HostEntry) { h.Endpoints = []netip.AddrPort{endpoint(101)} },
			"origin":    func(h *HostEntry) { h.Origin = "origin-b" },
		} {
			m = snapshot(t, s, p)
			held = holdNetmap(s, t.Context(), p, m.Version)
			assertHeld(t, held)
			change(&h)
			requireNoError(t, s.PutHost(t.Context(), h, hostOwner(h.Label)))
			if got := awaitNetmap(t, held); got.Version == m.Version {
				t.Fatalf("%s change did not change the view", name)
			}
		}
	})
}
func TestServerOptionsHoldBelowClientTimeout(t *testing.T) {
	for _, hold := range []time.Duration{25 * time.Second, 34 * time.Second, 35 * time.Second, 36 * time.Second} {
		t.Run(hold.String(), func(t *testing.T) {
			_, err := New(Options{Store: NewMemoryStore(), HoldTimeout: hold})
			if hold < protocol.NetmapRequestTimeout && err != nil {
				t.Fatalf("valid hold refused: %v", err)
			}
			if hold >= protocol.NetmapRequestTimeout && err == nil {
				t.Fatal("unsafe hold accepted")
			}
		})
	}
}

type hostReadStore struct {
	Store
	read chan struct{}
}

func (s *hostReadStore) Hosts(ctx context.Context, now time.Time) ([]HostEntry, error) {
	hs, err := s.Store.Hosts(ctx, now)
	select {
	case s.read <- struct{}{}:
	default:
	}
	return hs, err
}
func TestSetConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		endpoint netip.AddrPort
	}{
		{"zero-endpoint", netip.AddrPort{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewMemoryStore()
			s := newTestServer(t, st, Options{})
			p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
			requireNoError(t, s.Register(t.Context(), p, registration(1)))
			h := addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
			c := protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: tc.endpoint}
			if err := s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c); !errors.Is(err, protocol.ErrInvalid) {
				t.Errorf("SetConfirmation error = %v, want protocol.ErrInvalid", err)
			}
			requireNoError(t, snapshot(t, s, p).Validate())
		})
	}
}

func TestConfirmationWakesHeldNetmap(t *testing.T) {
	st := &hostReadStore{Store: NewMemoryStore(), read: make(chan struct{}, 1)}
	s := newTestServer(t, st, Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	requireNoError(t, s.Register(t.Context(), p, registration(1)))
	h := addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
	m := snapshot(t, s, p)
	<-st.read
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	held := holdNetmap(s, ctx, p, m.Version)
	<-st.read
	c := protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: endpoint(1)}
	start := time.Now()
	requireNoError(t, s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c))
	got := awaitNetmap(t, held)
	if time.Since(start) >= time.Second || len(got.Hosts) != 1 || got.Hosts[0].Confirmation == nil || *got.Hosts[0].Confirmation != c {
		t.Fatalf("confirmation wake: %+v", got)
	}
	c.DiscoKey = disco(2)
	requireNoError(t, s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c))
	got = snapshot(t, s, p)
	if got.Hosts[0].Confirmation != nil {
		t.Fatal("old disco key confirmation visible")
	}
}
func TestConfirmationRenewalNoWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		s := newTestServer(t, st, Options{Clock: time.Now})
		p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		h := addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
		c := protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: endpoint(1)}
		requireNoError(t, s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c))
		version := snapshot(t, s, p).Version
		for range 12 {
			held := holdNetmap(s, t.Context(), p, version)
			assertHeld(t, held)
			requireNoError(t, s.Register(t.Context(), p, registration(1)))
			// Register wakes the device; begin a new hold for the renewal assertion.
			awaitNetmap(t, held)
			held = holdNetmap(s, t.Context(), p, version)
			assertHeld(t, held)
			requireNoError(t, s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c))
			assertHeld(t, held)
			advance(25 * time.Second)
			got := awaitNetmap(t, held)
			if got.Version != version || got.Hosts[0].Confirmation == nil {
				t.Fatalf("renewal changed view: %+v", got)
			}
			advance(5 * time.Second)
		}
		// Last renewal was at 330 s. Presence registration has the same deadline.
		advance(59 * time.Second)
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		if snapshot(t, s, p).Hosts[0].Confirmation == nil {
			t.Fatal("confirmation expired before 90 s")
		}
		advance(time.Second)
		if snapshot(t, s, p).Hosts[0].Confirmation != nil {
			t.Fatal("confirmation remained at expiry")
		}
		requireNoError(t, s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c))
		m := snapshot(t, s, p)
		held := holdNetmap(s, t.Context(), p, m.Version)
		assertHeld(t, held)
		c.Endpoint = endpoint(2)
		requireNoError(t, s.SetConfirmation(t.Context(), h.Label, hostOwner(h.Label), c))
		got := awaitNetmap(t, held)
		if got.Hosts[0].Confirmation == nil || got.Hosts[0].Confirmation.Endpoint != c.Endpoint {
			t.Fatal("endpoint change did not wake with new identity")
		}
	})
}
func TestNetmapVersionAcrossInstances(t *testing.T) {
	st := NewMemoryStore()
	s := newTestServer(t, st, Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	requireNoError(t, s.Register(t.Context(), p, registration(1)))
	addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
	other := newTestServer(t, st, Options{})
	if snapshot(t, s, p).Version != snapshot(t, other, p).Version {
		t.Fatal("versions depend on server instance")
	}
}
func TestExpiredPresenceHidden(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		s := newTestServer(t, st, Options{Clock: time.Now})
		p := enroll(t, s, "a", 1, time.Now().Add(180*time.Second))
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		addHost(t, st, 100, time.Now().Add(90*time.Second), time.Now())
		if len(snapshot(t, s, p).Hosts) != 1 {
			t.Fatal("live host absent")
		}
		advance(90 * time.Second)
		if len(snapshot(t, s, p).Hosts) != 0 {
			t.Fatal("expired host visible")
		}
		advance(90 * time.Second)
		if _, err := s.Netmap(t.Context(), p, ""); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expired lease authorized: %v", err)
		}
	})
}
func TestWithdrawRefusesFurtherRequests(t *testing.T) {
	st := NewMemoryStore()
	s := newTestServer(t, st, Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	requireNoError(t, s.Register(t.Context(), p, registration(1)))
	_, err := s.Withdraw(t.Context(), p.Ref)
	requireNoError(t, err)
	if _, err := s.Authorize(t.Context(), p); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("withdrawn authorization: %v", err)
	}
	if err := s.Register(t.Context(), p, registration(1)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("withdrawn registration: %v", err)
	}
}

func TestEnrollReturnsDisplacedKey(t *testing.T) {
	st := NewMemoryStore()
	s := newTestServer(t, st, Options{})
	ref := DeviceRef{"a", "one"}
	expiry := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name   string
		key    protocol.NodeKey
		policy string
		want   protocol.NodeKey
	}{
		{"new entry", node(1), "first", protocol.NodeKey{}},
		{"renewal", node(1), "renewed", protocol.NodeKey{}},
		{"new key", node(2), "second", node(1)},
	} {
		displaced, err := s.Enroll(t.Context(), ref, tc.key, []byte(tc.policy), []byte("fallback"), expiry)
		requireNoError(t, err)
		if displaced != tc.want {
			t.Fatalf("%s: displaced %v, want %v", tc.name, displaced, tc.want)
		}
	}
	d, err := st.Device(t.Context(), ref, time.Now())
	requireNoError(t, err)
	if d.NodeKey != node(2) || string(d.Policy) != "fallback" {
		t.Fatalf("entry = key %v policy %q; want %v and the replacing policy", d.NodeKey, d.Policy, node(2))
	}
}

// changingStore runs change before each DeleteDeviceIf, so a writer lands between
// Withdraw's read and its delete.
type changingStore struct {
	Store
	change func(call int)
	calls  int
}

func (s *changingStore) DeleteDeviceIf(ctx context.Context, ref DeviceRef, k protocol.NodeKey, policy []byte, now time.Time) (bool, error) {
	s.calls++
	s.change(s.calls)
	return s.Store.DeleteDeviceIf(ctx, ref, k, policy, now)
}
func TestWithdrawReadsAgainWhenTheEntryChanged(t *testing.T) {
	inner := NewMemoryStore()
	ref := DeviceRef{"a", "one"}
	expiry := time.Now().Add(time.Hour)
	st := &changingStore{Store: inner}
	st.change = func(call int) {
		if call == 1 {
			_, err := inner.PutDeviceReplacing(t.Context(), Device{Ref: ref, NodeKey: node(2), Policy: []byte("two"), LeaseExpires: expiry}, nil, 32, time.Now())
			requireNoError(t, err)
		}
	}
	s := newTestServer(t, st, Options{})
	_, err := s.Enroll(t.Context(), ref, node(1), []byte("one"), nil, expiry)
	requireNoError(t, err)
	keys, err := s.Withdraw(t.Context(), ref)
	requireNoError(t, err)
	if !slices.Equal(keys, []protocol.NodeKey{node(1), node(2)}) || st.calls != 2 {
		t.Fatalf("Withdraw = %v after %d deletes; want both keys it read after 2", keys, st.calls)
	}
	for _, k := range []protocol.NodeKey{node(1), node(2)} {
		if _, err := inner.DeviceByNodeKey(t.Context(), k, time.Now()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("key %v still enrolled: %v", k, err)
		}
	}
}
func TestWithdrawGivesUpWhenTheEntryKeepsChanging(t *testing.T) {
	inner := NewMemoryStore()
	ref := DeviceRef{"a", "one"}
	expiry := time.Now().Add(time.Hour)
	st := &changingStore{Store: inner}
	st.change = func(call int) {
		_, err := inner.PutDeviceReplacing(t.Context(), Device{Ref: ref, NodeKey: node(1), Policy: []byte(fmt.Sprint("policy ", call)), LeaseExpires: expiry}, nil, 32, time.Now())
		requireNoError(t, err)
	}
	s := newTestServer(t, st, Options{})
	_, err := s.Enroll(t.Context(), ref, node(1), []byte("one"), nil, expiry)
	requireNoError(t, err)
	keys, err := s.Withdraw(t.Context(), ref)
	if !errors.Is(err, ErrUnavailable) || st.calls != 3 || !slices.Equal(keys, []protocol.NodeKey{node(1)}) {
		t.Fatalf("Withdraw = %v, %v after %d deletes; want key 1 and ErrUnavailable after 3", keys, err, st.calls)
	}
	if _, err := inner.Device(t.Context(), ref, time.Now()); err != nil {
		t.Fatalf("an entry that kept changing was deleted: %v", err)
	}
}
func TestWithdrawMissingEntry(t *testing.T) {
	st := &changingStore{Store: NewMemoryStore(), change: func(int) {}}
	s := newTestServer(t, st, Options{})
	keys, err := s.Withdraw(t.Context(), DeviceRef{"a", "none"})
	if err != nil || len(keys) != 0 || st.calls != 0 {
		t.Fatalf("Withdraw of a missing entry = %v, %v after %d deletes; want no keys, no error, no delete", keys, err, st.calls)
	}
}
func TestWithdrawWakesHeldNetmapOnRemoval(t *testing.T) {
	removals := map[string]func(s *Server, p Principal) error{
		"Withdraw": func(s *Server, p Principal) error { _, err := s.Withdraw(context.Background(), p.Ref); return err },
		"WithdrawIf": func(s *Server, p Principal) error {
			removed, err := s.WithdrawIf(context.Background(), p.Ref, p.NodeKey, []byte("direct_only"))
			if err == nil && !removed {
				return errors.New("WithdrawIf with the enrolled bytes removed nothing")
			}
			return err
		},
	}
	for name, remove := range removals {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestServer(t, NewMemoryStore(), Options{Clock: time.Now})
				p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
				requireNoError(t, s.Register(t.Context(), p, registration(1)))
				held := holdNetmap(s, t.Context(), p, snapshot(t, s, p).Version)
				assertHeld(t, held)
				requireNoError(t, remove(s, p))
				synctest.Wait()
				select {
				case r := <-held:
					if !errors.Is(r.err, ErrUnauthorized) {
						t.Fatalf("woken netmap = %v; want ErrUnauthorized", r.err)
					}
				default:
					t.Fatal("removal did not wake the held netmap")
				}
			})
		})
	}
}
func TestWithdrawIfRefusesAChangedEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		s := newTestServer(t, st, Options{Clock: time.Now})
		p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		held := holdNetmap(s, t.Context(), p, snapshot(t, s, p).Version)
		assertHeld(t, held)
		for name, args := range map[string]struct {
			k      protocol.NodeKey
			policy string
		}{"changed policy": {p.NodeKey, "other"}, "changed key": {node(9), "direct_only"}} {
			removed, err := s.WithdrawIf(t.Context(), p.Ref, args.k, []byte(args.policy))
			if err != nil || removed {
				t.Fatalf("%s: WithdrawIf = %v, %v; want nothing removed", name, removed, err)
			}
		}
		assertHeld(t, held)
		if _, err := s.Authorize(t.Context(), p); err != nil {
			t.Fatalf("a refused WithdrawIf withdrew the entry: %v", err)
		}
	})
}

type hungHostStore struct {
	Store
	hung atomic.Bool // Hosts waits for its context to end
}

func (s *hungHostStore) Hosts(ctx context.Context, now time.Time) ([]HostEntry, error) {
	if s.hung.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.Store.Hosts(ctx, now)
}

func TestRunHungHostReadDoesNotStopLaterReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &hungHostStore{Store: NewMemoryStore()}
		s := newTestServer(t, st, Options{Clock: time.Now})
		p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
		requireNoError(t, s.Register(t.Context(), p, registration(1)))
		st.hung.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		defer func() { cancel(); requireNoError(t, <-done) }()
		// Run's first read hangs from 0 s to 2 s. Its ticker starts then, so the
		// read at 7 s hangs too, and the one at 12 s answers.
		advance(8 * time.Second)
		st.hung.Store(false)
		advance(5 * time.Second)
		m := snapshot(t, s, p)
		held := holdNetmap(s, ctx, p, m.Version)
		assertHeld(t, held)
		addHost(t, st, 100, time.Now().Add(time.Hour), time.Now()) // another replica's write wakes nothing here
		advance(5 * time.Second)                                   // the read at 17 s sees it, long before the hold ends
		if got := awaitNetmap(t, held); len(got.Hosts) != 1 {
			t.Fatalf("hosts=%+v", got.Hosts)
		}
	})
}

func TestNetmapDecodesAfterTwoLabelsClaimOneKey(t *testing.T) {
	s := newTestServer(t, NewMemoryStore(), Options{})
	p := enroll(t, s, "a", 1, time.Now().Add(time.Hour))
	requireNoError(t, s.Register(t.Context(), p, registration(1)))
	for _, label := range []string{"old", "new"} {
		requireNoError(t, s.ClaimHost(t.Context(), HostEntry{Label: label, NodeKey: node(100), DiscoKey: disco(100), Endpoints: []netip.AddrPort{endpoint(100)}}, "", hostOwner(label)))
	}
	body, err := json.Marshal(snapshot(t, s, p))
	requireNoError(t, err)
	m, err := protocol.DecodeNetmap(bytes.NewReader(body))
	requireNoError(t, err)
	if len(m.Hosts) != 1 || m.Hosts[0].Label != "new" {
		t.Fatalf("hosts=%+v, want only the last label", m.Hosts)
	}
}

// The store suite cannot see the memory store's records.
func TestMemoryStoreForgetsIdleOwners(t *testing.T) {
	st := NewMemoryStore()
	m := st.(*memoryStore)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := directoryDevice(t, st, 1, now.Add(4*HostOwnerRetention), now)
	c := protocol.Confirmation{Peer: d.NodeKey, DiscoKey: disco(1), Endpoint: endpoint(1)}
	lapsed := addHost(t, st, 100, now.Add(time.Minute), now)
	deleted := addHost(t, st, 101, now.Add(time.Minute), now)
	live := addHost(t, st, 102, now.Add(2*HostOwnerRetention), now)
	for _, h := range []HostEntry{lapsed, deleted, live} {
		requireNoError(t, st.PutConfirmation(t.Context(), h.Label, hostOwner(h.Label), d.Ref, &c, h.PresenceExpires, now))
	}
	requireNoError(t, st.DeleteHost(t.Context(), deleted.Label, hostOwner(deleted.Label)))
	// A read that names no label forgets the idle ones and keeps the live one.
	_, err := st.Hosts(t.Context(), now.Add(time.Minute+HostOwnerRetention))
	requireNoError(t, err)
	if _, ok := m.owners[live.Label]; !ok || len(m.owners) != 1 || len(m.hosts) != 1 || len(m.confirmations[d.Ref]) != 1 {
		t.Fatalf("idle owners remain or the live one went: %d owners, %d hosts, %d confirmations", len(m.owners), len(m.hosts), len(m.confirmations[d.Ref]))
	}
	_, err = st.Hosts(t.Context(), now.Add(3*HostOwnerRetention))
	requireNoError(t, err)
	if len(m.owners) != 0 || len(m.hosts) != 0 || len(m.confirmations) != 0 {
		t.Fatalf("idle owners remain: %d owners, %d hosts, %d devices with confirmations", len(m.owners), len(m.hosts), len(m.confirmations))
	}
}
