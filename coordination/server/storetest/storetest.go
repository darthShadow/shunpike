// Package storetest supplies a clock-independent Store conformance suite.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
)

// Run tests atomic storage semantics against a fresh store for each case.
// Every deadline is evaluated with an explicit now; no case waits on time.
func Run(t *testing.T, newStore func(t *testing.T) server.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	key := func(n byte) protocol.NodeKey { return protocol.NodeKey{n} }
	device := func(account, id string, n byte) server.Device {
		return server.Device{Ref: server.DeviceRef{Account: server.AccountID(account), Device: server.DeviceID(id)}, NodeKey: key(n), Policy: []byte("direct"), LeaseExpires: now.Add(time.Minute)}
	}
	put := func(t *testing.T, st server.Store, d server.Device, cap int, at time.Time) protocol.NodeKey {
		t.Helper()
		displaced, err := st.PutDeviceReplacing(ctx, d, nil, cap, at)
		if err != nil {
			t.Fatalf("PutDeviceReplacing: %v", err)
		}
		return displaced
	}
	del := func(t *testing.T, st server.Store, d server.Device, at time.Time) {
		t.Helper()
		removed, err := st.DeleteDeviceIf(ctx, d.Ref, d.NodeKey, d.Policy, at)
		if err != nil || !removed {
			t.Fatalf("DeleteDeviceIf = %v, %v; want removed", removed, err)
		}
	}
	reg := func(d server.Device) protocol.Registration {
		return protocol.Registration{NodeKey: d.NodeKey, DiscoKey: protocol.DiscoKey{1}, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1234")}}
	}
	hostOn := func(label string, d server.Device) server.HostEntry {
		return server.HostEntry{Label: label, NodeKey: d.NodeKey, DiscoKey: protocol.DiscoKey{8}, PresenceExpires: now.Add(30 * time.Second)}
	}
	t.Run("PutGetAndOwnership", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		if displaced := put(t, st, d, 32, now); !displaced.IsZero() {
			t.Fatalf("new device displaced %v", displaced)
		}
		got, err := st.Device(ctx, d.Ref, now)
		if err != nil || !reflect.DeepEqual(got, d) {
			t.Fatalf("Device = %+v, %v; want %+v", got, err, d)
		}
		d.Policy[0] = 'x'
		got.Policy[0] = 'y'
		again, err := st.DeviceByNodeKey(ctx, d.NodeKey, now)
		if err != nil || string(again.Policy) != "direct" {
			t.Fatalf("stored policy aliases caller: %+v %v", again, err)
		}
	})
	t.Run("ExpiryBoundary", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 32, now)
		for _, at := range []time.Time{d.LeaseExpires, d.LeaseExpires.Add(time.Second)} {
			if _, err := st.Device(ctx, d.Ref, at); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("expired Device: %v", err)
			}
			if _, err := st.DeviceByNodeKey(ctx, d.NodeKey, at); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("expired index: %v", err)
			}
		}
	})
	t.Run("ReplacementClearsRegistrationAndIndex", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 1, now)
		r := reg(d)
		if err := st.PutRegistration(ctx, d.Ref, r, now.Add(time.Second), now); err != nil {
			t.Fatal(err)
		}
		d.NodeKey = key(2)
		if displaced := put(t, st, d, 1, now); displaced != key(1) {
			t.Fatalf("replacement displaced %v, want %v", displaced, key(1))
		}
		if _, err := st.DeviceByNodeKey(ctx, key(1), now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("old index: %v", err)
		}
		got, err := st.DeviceByNodeKey(ctx, key(2), now)
		if err != nil || got.Registration != nil || !got.PresenceExpires.IsZero() {
			t.Fatalf("replacement: %+v %v", got, err)
		}
	})
	t.Run("ConflictAcrossAccounts", func(t *testing.T) {
		st := newStore(t)
		put(t, st, device("a", "one", 1), 32, now)
		if _, err := st.PutDeviceReplacing(ctx, device("b", "two", 1), nil, 32, now); !errors.Is(err, server.ErrNodeKeyConflict) {
			t.Fatalf("conflict: %v", err)
		}
	})
	t.Run("CapIgnoresLapsedLease", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 1, now)
		next := device("a", "two", 2)
		next.LeaseExpires = d.LeaseExpires.Add(time.Minute)
		if _, err := st.PutDeviceReplacing(ctx, next, nil, 1, now); !errors.Is(err, server.ErrDeviceLimit) {
			t.Fatalf("cap: %v", err)
		}
		put(t, st, next, 1, d.LeaseExpires)
	})
	t.Run("RegistrationIdentityAndPresence", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		r := reg(d)
		if err := st.PutRegistration(ctx, d.Ref, r, now.Add(time.Second), now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("missing lease: %v", err)
		}
		put(t, st, d, 32, now)
		wrong := r
		wrong.NodeKey = key(2)
		if err := st.PutRegistration(ctx, d.Ref, wrong, now.Add(time.Second), now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("wrong key: %v", err)
		}
		expiry := now.Add(time.Second)
		if err := st.PutRegistration(ctx, d.Ref, r, expiry, now); err != nil {
			t.Fatal(err)
		}
		r.Endpoints[0] = netip.MustParseAddrPort("192.0.2.2:1234")
		live, err := st.Device(ctx, d.Ref, now)
		if err != nil || live.Registration == nil || live.Registration.Endpoints[0] == r.Endpoints[0] {
			t.Fatalf("registration ownership: %+v %v", live, err)
		}
		got, err := st.Device(ctx, d.Ref, expiry)
		if err != nil || got.Registration != nil {
			t.Fatalf("presence expiry must keep lease only: %+v %v", got, err)
		}
		if err := st.PutRegistration(ctx, d.Ref, r, expiry, d.LeaseExpires); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("expired lease registration: %v", err)
		}
	})
	t.Run("Hosts", func(t *testing.T) {
		st := newStore(t)
		h := server.HostEntry{Label: "host", NodeKey: key(8), DiscoKey: protocol.DiscoKey{8}, Endpoints: reg(device("a", "x", 8)).Endpoints, PresenceExpires: now.Add(time.Minute)}
		owner := claim(t, st, h, now)
		got, err := st.Hosts(ctx, now)
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], h) {
			t.Fatalf("Hosts: %+v %v", got, err)
		}
		got[0].Endpoints[0] = netip.MustParseAddrPort("192.0.2.9:9")
		again, err := st.Hosts(ctx, now)
		if err != nil || again[0].Endpoints[0] != h.Endpoints[0] {
			t.Fatalf("host aliases caller: %+v %v", again, err)
		}
		got, err = st.Hosts(ctx, h.PresenceExpires)
		if err != nil || len(got) != 0 {
			t.Fatalf("expired host: %+v %v", got, err)
		}
		putHost(t, st, h, owner, now)
		if err := st.DeleteHost(ctx, h.Label, owner); err != nil {
			t.Fatal(err)
		}
		got, err = st.Hosts(ctx, now)
		if err != nil || len(got) != 0 {
			t.Fatalf("deleted host: %+v %v", got, err)
		}
		// A deleted host releases its key.
		put(t, st, device("a", "after", 8), 32, now)
	})
	t.Run("Confirmations", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 32, now)
		c := protocol.Confirmation{Peer: d.NodeKey, DiscoKey: protocol.DiscoKey{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:1")}
		owner := claim(t, st, hostOn("host", device("a", "host", 8)), now)
		expiry := now.Add(time.Second)
		if err := st.PutConfirmation(ctx, "host", owner, d.Ref, &c, expiry, now); err != nil {
			t.Fatal(err)
		}
		got, err := st.Confirmations(ctx, d.Ref, now)
		if err != nil || got["host"] != c {
			t.Fatalf("Confirmations: %+v %v", got, err)
		}
		got["host"] = protocol.Confirmation{}
		got, err = st.Confirmations(ctx, d.Ref, now)
		if err != nil || got["host"] != c {
			t.Fatalf("confirmation aliases caller: %+v %v", got, err)
		}
		got, err = st.Confirmations(ctx, d.Ref, expiry)
		if err != nil || len(got) != 0 {
			t.Fatalf("expired confirmation: %+v %v", got, err)
		}
		if err := st.PutConfirmation(ctx, "host", owner, d.Ref, &c, expiry, now); err != nil {
			t.Fatal(err)
		}
		if err := st.PutConfirmation(ctx, "host", owner, d.Ref, nil, time.Time{}, now); err != nil {
			t.Fatal(err)
		}
		got, err = st.Confirmations(ctx, d.Ref, now)
		if err != nil || len(got) != 0 {
			t.Fatalf("nil deletion: %+v %v", got, err)
		}
		if err := st.PutConfirmation(ctx, "host", owner, d.Ref, &c, expiry, now); err != nil {
			t.Fatal(err)
		}
		del(t, st, d, now)
		got, err = st.Confirmations(ctx, d.Ref, now)
		if err != nil || len(got) != 0 {
			t.Fatalf("deleted confirmations: %+v %v", got, err)
		}
	})
	t.Run("DeleteDeviceIndices", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 1, now)
		del(t, st, d, now)
		if _, err := st.DeviceByNodeKey(ctx, d.NodeKey, now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("deleted index: %v", err)
		}
		put(t, st, device("b", "two", 1), 1, now)
	})
	t.Run("ListDevicesSortedAndLive", func(t *testing.T) {
		st := newStore(t)
		b := device("a", "b", 1)
		a := device("a", "a", 2)
		expired := device("a", "expired", 3)
		expired.LeaseExpires = now
		for _, d := range []server.Device{b, a, expired, device("b", "other", 4)} {
			put(t, st, d, 32, now)
		}
		got, err := st.ListDevices(ctx, "a", now)
		if err != nil || len(got) != 2 || got[0].Ref != a.Ref || got[1].Ref != b.Ref {
			t.Fatalf("ListDevices: %+v %v", got, err)
		}
		got, err = st.ListDevices(ctx, "empty", now)
		if err != nil || len(got) != 0 {
			t.Fatalf("empty list: %+v %v", got, err)
		}
		expiry := now.Add(time.Second)
		if err := st.PutRegistration(ctx, a.Ref, reg(a), expiry, now); err != nil {
			t.Fatal(err)
		}
		got, err = st.ListDevices(ctx, "a", now)
		if err != nil || len(got) != 2 || got[0].Registration == nil || !reflect.DeepEqual(*got[0].Registration, reg(a)) || !got[0].PresenceExpires.Equal(expiry) || got[1].Registration != nil {
			t.Fatalf("ListDevices must return the live registration: %+v %v", got, err)
		}
		got, err = st.ListDevices(ctx, "a", expiry)
		if err != nil || len(got) != 2 || got[0].Registration != nil {
			t.Fatalf("ListDevices must drop an expired registration: %+v %v", got, err)
		}
	})
	t.Run("WithdrawPreservesSiblingsAndCap", func(t *testing.T) {
		st := newStore(t)
		var devices []server.Device
		for i := range 32 {
			d := device("a", fmt.Sprintf("%02d", i), byte(i+1))
			put(t, st, d, 32, now)
			devices = append(devices, d)
		}
		del(t, st, devices[0], now)
		for _, d := range devices[1:] {
			if _, err := st.Device(ctx, d.Ref, now); err != nil {
				t.Fatalf("sibling lost: %v", err)
			}
		}
		listed, err := st.ListDevices(ctx, "a", now)
		if err != nil || len(listed) != 31 {
			t.Fatalf("siblings listed=%d err=%v", len(listed), err)
		}
		put(t, st, device("a", "first", 33), 32, now)
		if _, err := st.PutDeviceReplacing(ctx, device("a", "second", 34), nil, 32, now); !errors.Is(err, server.ErrDeviceLimit) {
			t.Fatalf("second new enrollment: %v", err)
		}
	})
	t.Run("ConcurrentAdmissionAtomic", func(t *testing.T) {
		st := newStore(t)
		results := make(chan error, 64)
		for i := range 64 {
			go func() {
				_, err := st.PutDeviceReplacing(ctx, device("a", fmt.Sprint(i), byte(i+1)), nil, 32, now)
				results <- err
			}()
		}
		successes := 0
		for range 64 {
			err := <-results
			if err == nil {
				successes++
			} else if !errors.Is(err, server.ErrDeviceLimit) {
				t.Fatal(err)
			}
		}
		if successes != 32 {
			t.Fatalf("admitted %d, want 32", successes)
		}
	})
	t.Run("ReplacingKeptOnlyOnDisplacement", func(t *testing.T) {
		st := newStore(t)
		replacing := []byte("replacing")
		write := func(d server.Device, policy string) protocol.NodeKey {
			t.Helper()
			d.Policy = []byte(policy)
			displaced, err := st.PutDeviceReplacing(ctx, d, replacing, 32, now)
			if err != nil {
				t.Fatalf("PutDeviceReplacing: %v", err)
			}
			return displaced
		}
		policyOf := func(d server.Device) string {
			t.Helper()
			got, err := st.Device(ctx, d.Ref, now)
			if err != nil {
				t.Fatalf("Device: %v", err)
			}
			return string(got.Policy)
		}
		d := device("a", "one", 1)
		if displaced := write(d, "first"); !displaced.IsZero() || policyOf(d) != "first" {
			t.Fatalf("new entry: displaced %v, policy %q; want the zero key and %q", displaced, policyOf(d), "first")
		}
		if displaced := write(d, "renewed"); !displaced.IsZero() || policyOf(d) != "renewed" {
			t.Fatalf("same key: displaced %v, policy %q; want the zero key and %q", displaced, policyOf(d), "renewed")
		}
		d.NodeKey = key(2)
		if displaced := write(d, "second"); displaced != key(1) || policyOf(d) != "replacing" {
			t.Fatalf("new key: displaced %v, policy %q; want %v and %q", displaced, policyOf(d), key(1), "replacing")
		}
		replacing[0] = 'x'
		if got := policyOf(d); got != "replacing" {
			t.Fatalf("stored policy aliases the caller's replacing: %q", got)
		}
		d.NodeKey = key(3)
		displaced, err := st.PutDeviceReplacing(ctx, d, nil, 32, now)
		if err != nil || displaced != key(2) || policyOf(d) != "direct" {
			t.Fatalf("empty replacing: displaced %v, policy %q, err %v; want %v and the entry's own %q", displaced, policyOf(d), err, key(2), "direct")
		}
		// A lapsed entry is no live entry: a write at its deadline displaces nothing.
		lapsed := device("a", "lapsed", 4)
		lapsed.LeaseExpires = now.Add(time.Second)
		put(t, st, lapsed, 32, now)
		lapsed.NodeKey = key(5)
		lapsed.LeaseExpires = now.Add(time.Minute)
		displaced, err = st.PutDeviceReplacing(ctx, lapsed, replacing, 32, now.Add(time.Second))
		if err != nil || !displaced.IsZero() {
			t.Fatalf("lapsed entry: displaced %v, err %v; want the zero key", displaced, err)
		}
		if got, err := st.Device(ctx, lapsed.Ref, now.Add(time.Second)); err != nil || string(got.Policy) != "direct" {
			t.Fatalf("lapsed entry: %+v, %v; want the write's own policy %q", got, err, "direct")
		}
	})
	t.Run("DisplacedKeyUnderConcurrentWriters", func(t *testing.T) {
		for round := range 16 {
			st := newStore(t)
			first := device("a", "one", 1)
			put(t, st, first, 32, now)
			type outcome struct {
				displaced protocol.NodeKey
				err       error
			}
			results := make([]outcome, 2)
			done := make(chan struct{}, 2)
			for i := range results {
				go func() {
					defer func() { done <- struct{}{} }()
					displaced, err := st.PutDeviceReplacing(ctx, device("a", "one", byte(i+2)), []byte("replacing"), 32, now)
					results[i] = outcome{displaced, err}
				}()
			}
			<-done
			<-done
			for _, r := range results {
				if r.err != nil {
					t.Fatalf("round %d: PutDeviceReplacing: %v", round, r.err)
				}
			}
			// Each write displaces the key the entry held when it applied: one writer
			// displaces the original key, the other displaces the first writer's key.
			b, c := results[0].displaced, results[1].displaced
			var last protocol.NodeKey
			switch {
			case b == key(1) && c == key(2):
				last = key(3)
			case c == key(1) && b == key(3):
				last = key(2)
			default:
				t.Fatalf("round %d: the writers' displaced keys are %v and %v; want one to displace %v and the other the first writer's key", round, b, c, key(1))
			}
			got, err := st.Device(ctx, first.Ref, now)
			if err != nil || got.NodeKey != last || string(got.Policy) != "replacing" {
				t.Fatalf("round %d: entry = %+v, %v; want key %v and policy %q", round, got, err, last, "replacing")
			}
		}
	})
	t.Run("LiveHostKeyRefusesDeviceWrite", func(t *testing.T) {
		st := newStore(t)
		moving := device("a", "moving", 2)
		put(t, st, moving, 32, now)
		if err := st.PutRegistration(ctx, moving.Ref, reg(moving), now.Add(time.Minute), now); err != nil {
			t.Fatal(err)
		}
		claimed := device("b", "claim", 1)
		h := hostOn("host", claimed)
		owner := claim(t, st, h, now)
		if _, err := st.PutDeviceReplacing(ctx, claimed, nil, 32, now); !errors.Is(err, server.ErrNodeKeyConflict) {
			t.Fatalf("new device under a live host's key: %v, want ErrNodeKeyConflict", err)
		}
		if _, err := st.Device(ctx, claimed.Ref, now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("refused device was written: %v", err)
		}
		rekey := moving
		rekey.NodeKey = h.NodeKey
		if _, err := st.PutDeviceReplacing(ctx, rekey, nil, 32, now); !errors.Is(err, server.ErrNodeKeyConflict) {
			t.Fatalf("rekey to a live host's key: %v, want ErrNodeKeyConflict", err)
		}
		if got, err := st.Device(ctx, moving.Ref, now); err != nil || got.NodeKey != moving.NodeKey || got.Registration == nil {
			t.Fatalf("a refused renewal changed the entry: %+v, %v", got, err)
		}
		// The key is free from the instant the host's presence lapses.
		lapsed := h.PresenceExpires
		put(t, st, claimed, 32, lapsed)
		// The same host written live again takes the key back.
		h.PresenceExpires = lapsed.Add(10 * time.Second)
		putHost(t, st, h, owner, lapsed)
		if _, err := st.DeviceByNodeKey(ctx, claimed.NodeKey, lapsed); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("a lapsed host written live again left the device: %v", err)
		}
		if _, err := st.Device(ctx, claimed.Ref, lapsed); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("a lapsed host written live again left the enrollment: %v", err)
		}
		put(t, st, claimed, 32, h.PresenceExpires)
		// A host write that is already lapsed takes no key back.
		putHost(t, st, h, owner, h.PresenceExpires)
		if got, err := st.DeviceByNodeKey(ctx, claimed.NodeKey, h.PresenceExpires); err != nil || got.Ref != claimed.Ref {
			t.Fatalf("a lapsed host write removed the device: %+v, %v", got, err)
		}
	})
	t.Run("HostWriteDisplacesDevice", func(t *testing.T) {
		st := newStore(t)
		held := device("a", "held", 1)
		sibling := device("a", "sibling", 2)
		// A claim whose entry has already expired lists no host and displaces
		// nothing, and its owner may confirm.
		owners := map[string]server.HostOwner{}
		for n, label := range []string{"host", "other"} {
			expired := hostOn(label, device("a", label, byte(20+n)))
			expired.PresenceExpires = now
			owners[label] = claim(t, st, expired, now)
		}
		for _, d := range []server.Device{held, sibling} {
			put(t, st, d, 2, now)
			if err := st.PutRegistration(ctx, d.Ref, reg(d), now.Add(time.Minute), now); err != nil {
				t.Fatal(err)
			}
			c := protocol.Confirmation{Peer: d.NodeKey, DiscoKey: protocol.DiscoKey{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:1")}
			for _, label := range []string{"host", "other"} {
				if err := st.PutConfirmation(ctx, label, owners[label], d.Ref, &c, now.Add(time.Minute), now); err != nil {
					t.Fatal(err)
				}
			}
		}
		h := hostOn("host", held)
		// The second write is a renewal.
		for range 2 {
			putHost(t, st, h, owners[h.Label], now)
			if hosts, err := st.Hosts(ctx, now); err != nil || len(hosts) != 1 || hosts[0].NodeKey != h.NodeKey {
				t.Fatalf("Hosts: %+v, %v; want the host under the key", hosts, err)
			}
			if _, err := st.Device(ctx, held.Ref, now); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("displaced enrollment: %v, want ErrNotFound", err)
			}
			if _, err := st.DeviceByNodeKey(ctx, held.NodeKey, now); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("displaced key index: %v, want ErrNotFound", err)
			}
			if err := st.PutRegistration(ctx, held.Ref, reg(held), now.Add(time.Minute), now); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("displaced registration: %v, want ErrNotFound", err)
			}
			if cs, err := st.Confirmations(ctx, held.Ref, now); err != nil || len(cs) != 0 {
				t.Fatalf("displaced confirmations: %+v, %v", cs, err)
			}
			listed, err := st.ListDevices(ctx, "a", now)
			if err != nil || len(listed) != 1 || listed[0].Ref != sibling.Ref || listed[0].Registration == nil {
				t.Fatalf("ListDevices: %+v, %v; want only the registered sibling", listed, err)
			}
			if cs, err := st.Confirmations(ctx, sibling.Ref, now); err != nil || len(cs) != 2 {
				t.Fatalf("sibling confirmations: %+v, %v", cs, err)
			}
		}
		// The displaced enrollment no longer counts against its account's cap.
		put(t, st, device("a", "next", 3), 2, now)
		if err := st.DeleteHost(ctx, h.Label, owners[h.Label]); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Device(ctx, held.Ref, now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("the displaced enrollment came back with the host gone: %v", err)
		}
	})
	t.Run("RenewalKeepsRegistration", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 32, now)
		presence := now.Add(30 * time.Second)
		if err := st.PutRegistration(ctx, d.Ref, reg(d), presence, now); err != nil {
			t.Fatal(err)
		}
		d.Policy, d.LeaseExpires = []byte("renewed"), now.Add(2*time.Minute)
		put(t, st, d, 32, now)
		got, err := st.Device(ctx, d.Ref, now)
		if err != nil || string(got.Policy) != "renewed" || got.Registration == nil || !reflect.DeepEqual(*got.Registration, reg(d)) || !got.PresenceExpires.Equal(presence) {
			t.Fatalf("renewed entry: %+v, %v; want the new policy and the same registration", got, err)
		}
	})
	t.Run("LiveHostKeyHasOneLabel", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		put(t, st, d, 32, now)
		c := protocol.Confirmation{Peer: d.NodeKey, DiscoKey: protocol.DiscoKey{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:1")}
		old := hostOn("old", device("a", "host", 8))
		other := hostOn("other", device("a", "host", 9))
		owners := map[string]server.HostOwner{"old": claim(t, st, old, now), "other": claim(t, st, other, now)}
		for _, label := range []string{"old", "other"} {
			if err := st.PutConfirmation(ctx, label, owners[label], d.Ref, &c, now.Add(time.Minute), now); err != nil {
				t.Fatal(err)
			}
		}
		moved := old
		moved.Label = "new"
		claim(t, st, moved, now)
		hosts, err := st.Hosts(ctx, now)
		if err != nil || len(hosts) != 2 || hosts[0].Label != "new" || hosts[1].Label != "other" {
			t.Fatalf("Hosts: %+v, %v; want new and other", hosts, err)
		}
		if cs, err := st.Confirmations(ctx, d.Ref, now); err != nil || len(cs) != 1 || cs["other"] != c {
			t.Fatalf("confirmations: %+v, %v; want only the other label's", cs, err)
		}
	})
	t.Run("ConcurrentHostLabelClaim", func(t *testing.T) {
		// Two labels without a record claim one key, and then two claimed
		// labels move to one key.
		for round := range 64 {
			st := newStore(t)
			d := device("a", "host", 8)
			labels := []string{"one", "two"}
			owners := []server.HostOwner{server.NewHostOwner(), server.NewHostOwner()}
			write := func(i int) error {
				return st.ClaimHost(ctx, hostOn(labels[i], d), "", owners[i], now)
			}
			if round%2 == 1 {
				for i, label := range labels {
					owners[i] = claim(t, st, hostOn(label, device("a", label, byte(20+i))), now)
				}
				write = func(i int) error { return st.PutHost(ctx, hostOn(labels[i], d), owners[i], now) }
			}
			errs := make(chan error, 2)
			for i := range labels {
				go func() { errs <- write(i) }()
			}
			for range labels {
				if err := <-errs; err != nil {
					t.Fatalf("round %d: host write: %v", round, err)
				}
			}
			hosts, err := st.Hosts(ctx, now)
			if err != nil {
				t.Fatalf("round %d: Hosts: %v", round, err)
			}
			listed := 0
			for i, label := range labels {
				held := ownerOf(t, st, label, now)
				if slices.ContainsFunc(hosts, func(h server.HostEntry) bool { return h.Label == label && h.NodeKey == d.NodeKey }) {
					listed++
					if held != owners[i] {
						t.Fatalf("round %d: the listed label %q lost its owner", round, label)
					}
				} else if held == owners[i] || held == "" {
					t.Fatalf("round %d: the displaced label %q has owner %q, want a released one", round, label, held)
				}
			}
			if listed != 1 {
				t.Fatalf("round %d: Hosts: %+v; want one label for the key", round, hosts)
			}
		}
	})
	t.Run("ConcurrentHostAndDeviceClaim", func(t *testing.T) {
		for round := range 64 {
			st := newStore(t)
			d := device("a", "one", 1)
			h := hostOn("host", d)
			owner := server.NewHostOwner()
			write := func() error { return st.ClaimHost(ctx, h, "", owner, now) }
			if round%2 == 1 {
				owner = claim(t, st, hostOn("host", device("a", "host", 20)), now)
				write = func() error { return st.PutHost(ctx, h, owner, now) }
			}
			hostErr := make(chan error, 1)
			deviceErr := make(chan error, 1)
			go func() { hostErr <- write() }()
			go func() {
				_, err := st.PutDeviceReplacing(ctx, d, nil, 32, now)
				deviceErr <- err
			}()
			if err := <-hostErr; err != nil {
				t.Fatalf("round %d: host write: %v", round, err)
			}
			if err := <-deviceErr; err != nil && !errors.Is(err, server.ErrNodeKeyConflict) {
				t.Fatalf("round %d: PutDeviceReplacing: %v", round, err)
			}
			if _, err := st.DeviceByNodeKey(ctx, d.NodeKey, now); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("round %d: the device holds the host's key: %v", round, err)
			}
			if _, err := st.Device(ctx, d.Ref, now); !errors.Is(err, server.ErrNotFound) {
				t.Fatalf("round %d: the device's enrollment outlived the host write: %v", round, err)
			}
			if hosts, err := st.Hosts(ctx, now); err != nil || len(hosts) != 1 {
				t.Fatalf("round %d: Hosts: %+v, %v", round, hosts, err)
			}
		}
	})
	t.Run("DeleteDeviceIfRemovesOnlyAnUnchangedEntry", func(t *testing.T) {
		st := newStore(t)
		d := device("a", "one", 1)
		sibling := device("a", "two", 2)
		put(t, st, d, 32, now)
		put(t, st, sibling, 32, now)
		c := protocol.Confirmation{Peer: d.NodeKey, DiscoKey: protocol.DiscoKey{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:1")}
		owner := claim(t, st, hostOn("host", device("a", "host", 30)), now)
		if err := st.PutConfirmation(ctx, "host", owner, d.Ref, &c, now.Add(time.Second), now); err != nil {
			t.Fatal(err)
		}
		missing := device("a", "missing", 9)
		for _, tc := range []struct {
			name   string
			ref    server.DeviceRef
			key    protocol.NodeKey
			policy []byte
			at     time.Time
		}{
			{"changed key", d.Ref, key(7), d.Policy, now},
			{"changed policy", d.Ref, d.NodeKey, []byte("other"), now},
			{"nil policy", d.Ref, d.NodeKey, nil, now},
			{"missing entry", missing.Ref, missing.NodeKey, missing.Policy, now},
		} {
			removed, err := st.DeleteDeviceIf(ctx, tc.ref, tc.key, tc.policy, tc.at)
			if err != nil || removed {
				t.Fatalf("%s: DeleteDeviceIf = %v, %v; want nothing removed", tc.name, removed, err)
			}
		}
		// A Store may purge a lapsed entry when it sees one, so the expiry case runs on
		// an entry of its own: nothing below reads it.
		lapsed := device("a", "lapsed", 8)
		put(t, st, lapsed, 32, now)
		if removed, err := st.DeleteDeviceIf(ctx, lapsed.Ref, lapsed.NodeKey, lapsed.Policy, lapsed.LeaseExpires); err != nil || removed {
			t.Fatalf("expired entry: DeleteDeviceIf = %v, %v; want nothing removed", removed, err)
		}
		if got, err := st.Device(ctx, d.Ref, now); err != nil || got.NodeKey != d.NodeKey || string(got.Policy) != string(d.Policy) {
			t.Fatalf("a refused delete changed the entry: %+v, %v", got, err)
		}
		if got, err := st.Confirmations(ctx, d.Ref, now); err != nil || got["host"] != c {
			t.Fatalf("a refused delete removed the confirmation: %+v, %v", got, err)
		}
		removed, err := st.DeleteDeviceIf(ctx, d.Ref, d.NodeKey, d.Policy, now)
		if err != nil || !removed {
			t.Fatalf("matching delete = %v, %v; want removed", removed, err)
		}
		if _, err := st.Device(ctx, d.Ref, now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("deleted entry: %v", err)
		}
		if _, err := st.DeviceByNodeKey(ctx, d.NodeKey, now); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("deleted key index: %v", err)
		}
		if got, err := st.Confirmations(ctx, d.Ref, now); err != nil || len(got) != 0 {
			t.Fatalf("deleted confirmations: %+v, %v", got, err)
		}
		if _, err := st.Device(ctx, sibling.Ref, now); err != nil {
			t.Fatalf("sibling lost: %v", err)
		}
		if removed, err := st.DeleteDeviceIf(ctx, d.Ref, d.NodeKey, d.Policy, now); err != nil || removed {
			t.Fatalf("second delete = %v, %v; want nothing removed", removed, err)
		}
	})
	runHostOwnership(t, newStore, now)
}

// ownerOf returns the owner of label at at.
func ownerOf(t *testing.T, st server.Store, label string, at time.Time) server.HostOwner {
	t.Helper()
	owner, err := st.HostOwner(t.Context(), label, at)
	if err != nil {
		t.Fatalf("HostOwner %q: %v", label, err)
	}
	return owner
}

// claim claims h.Label under a new owner from whatever holds it at at.
func claim(t *testing.T, st server.Store, h server.HostEntry, at time.Time) server.HostOwner {
	t.Helper()
	owner := server.NewHostOwner()
	if err := st.ClaimHost(t.Context(), h, ownerOf(t, st, h.Label, at), owner, at); err != nil {
		t.Fatalf("ClaimHost %q: %v", h.Label, err)
	}
	return owner
}

func putHost(t *testing.T, st server.Store, h server.HostEntry, owner server.HostOwner, at time.Time) {
	t.Helper()
	if err := st.PutHost(t.Context(), h, owner, at); err != nil {
		t.Fatalf("PutHost %q: %v", h.Label, err)
	}
}

type namedWrite struct {
	name  string
	write func() error
}

// ownerWrites is every write that owner can make to h.Label at at once it holds
// the label, apart from DeleteHost, which takes no time.
func ownerWrites(t *testing.T, st server.Store, h server.HostEntry, owner server.HostOwner, ref server.DeviceRef, at time.Time) []namedWrite {
	ctx := t.Context()
	live, expired := h, h
	live.PresenceExpires, expired.PresenceExpires = at.Add(30*time.Second), at
	c := protocol.Confirmation{Peer: protocol.NodeKey{100}, DiscoKey: protocol.DiscoKey{9}, Endpoint: netip.MustParseAddrPort("192.0.2.9:9")}
	return []namedWrite{
		{"PutHost", func() error { return st.PutHost(ctx, live, owner, at) }},
		{"expired PutHost", func() error { return st.PutHost(ctx, expired, owner, at) }},
		{"live PutConfirmation", func() error {
			return st.PutConfirmation(ctx, h.Label, owner, ref, &c, at.Add(time.Minute), at)
		}},
		{"clearing PutConfirmation", func() error { return st.PutConfirmation(ctx, h.Label, owner, ref, nil, time.Time{}, at) }},
		{"expired PutConfirmation", func() error { return st.PutConfirmation(ctx, h.Label, owner, ref, &c, at, at) }},
	}
}

// runHostOwnership tests that only the current owner of a label changes its
// entry, confirmations and record, and how long that record lasts.
func runHostOwnership(t *testing.T, newStore func(t *testing.T) server.Store, now time.Time) {
	t.Helper()
	ref := server.DeviceRef{Account: "a", Device: "viewer"}
	// fresh returns a store with the one device that confirmations are about.
	fresh := func(t *testing.T) server.Store {
		t.Helper()
		st := newStore(t)
		viewer := server.Device{Ref: ref, NodeKey: protocol.NodeKey{100}, Policy: []byte("direct"), LeaseExpires: now.Add(4 * server.HostOwnerRetention)}
		if _, err := st.PutDeviceReplacing(t.Context(), viewer, nil, 32, now); err != nil {
			t.Fatalf("PutDeviceReplacing: %v", err)
		}
		return st
	}
	// entry is a host that is live for 30 s. Its port tells one write of it from
	// another.
	entry := func(label string, key byte, port uint16) server.HostEntry {
		return server.HostEntry{Label: label, NodeKey: protocol.NodeKey{key}, DiscoKey: protocol.DiscoKey{key}, Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), port)}, PresenceExpires: now.Add(30 * time.Second)}
	}
	confirmation := func(port uint16) protocol.Confirmation {
		return protocol.Confirmation{Peer: protocol.NodeKey{100}, DiscoKey: protocol.DiscoKey{1}, Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 2}), port)}
	}
	confirm := func(t *testing.T, st server.Store, label string, owner server.HostOwner, c protocol.Confirmation, expires, at time.Time) {
		t.Helper()
		if err := st.PutConfirmation(t.Context(), label, owner, ref, &c, expires, at); err != nil {
			t.Fatalf("PutConfirmation %q: %v", label, err)
		}
	}
	wantErr := func(t *testing.T, name string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
	}
	wantOwner := func(t *testing.T, st server.Store, label string, at time.Time, want server.HostOwner, when string) {
		t.Helper()
		if got := ownerOf(t, st, label, at); got != want {
			t.Fatalf("%s: HostOwner = %q, want %q", when, got, want)
		}
	}
	// enrolled checks that the viewer keeps its enrollment: a refused host write
	// under the viewer's key takes nothing from it.
	enrolled := func(t *testing.T, st server.Store, when string) {
		t.Helper()
		if d, err := st.Device(t.Context(), ref, now); err != nil || d.NodeKey != (protocol.NodeKey{100}) {
			t.Fatalf("%s: Device = %+v, %v; want the viewer under its key", when, d, err)
		}
	}
	sameHosts := func(a, b []server.HostEntry) bool {
		return slices.EqualFunc(a, b, func(x, y server.HostEntry) bool { return reflect.DeepEqual(x, y) })
	}
	// wantView checks the listed hosts and the viewer's confirmations at at.
	wantView := func(t *testing.T, st server.Store, at time.Time, when string, confirmations map[string]protocol.Confirmation, hosts ...server.HostEntry) {
		t.Helper()
		got, err := st.Hosts(t.Context(), at)
		if err != nil || !sameHosts(got, hosts) {
			t.Fatalf("%s: Hosts = %+v, %v; want %+v", when, got, err, hosts)
		}
		cs, err := st.Confirmations(t.Context(), ref, at)
		if err != nil || !maps.Equal(cs, confirmations) {
			t.Fatalf("%s: Confirmations = %+v, %v; want %+v", when, cs, err, confirmations)
		}
	}
	// released returns the value that replaced owner on label, which must not
	// read as unclaimed.
	released := func(t *testing.T, st server.Store, label string, at time.Time, owner server.HostOwner) server.HostOwner {
		t.Helper()
		got := ownerOf(t, st, label, at)
		if got == "" || got == owner {
			t.Fatalf("label %q was not released: HostOwner = %q", label, got)
		}
		return got
	}

	t.Run("UnclaimedLabel", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		h, stranger := entry("host", 1, 1), server.NewHostOwner()
		// The refused writes are under the viewer's key.
		refused := entry("host", 100, 1)
		wantOwner(t, st, h.Label, now, "", "unclaimed label")
		for _, w := range ownerWrites(t, st, refused, stranger, ref, now) {
			wantErr(t, w.name+" of an unclaimed label", w.write(), server.ErrHostUnclaimed)
			enrolled(t, st, w.name+" of an unclaimed label")
		}
		wantErr(t, "DeleteHost of an unclaimed label", st.DeleteHost(ctx, h.Label, stranger), server.ErrStaleHost)
		wantErr(t, "claim from an owner the label never had", st.ClaimHost(ctx, refused, server.NewHostOwner(), stranger, now), server.ErrStaleHost)
		enrolled(t, st, "claim from an owner the label never had")
		wantView(t, st, now, "after refused writes", nil)
		// Neither the read nor a refused write made a record.
		wantErr(t, "first claim", st.ClaimHost(ctx, h, "", stranger, now), nil)
		wantOwner(t, st, h.Label, now, stranger, "first claim")
		wantView(t, st, now, "first claim", nil, h)
	})
	t.Run("EmptyOwnerChangesNothing", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		h := entry("host", 1, 1)
		// The refused writes are under the viewer's key.
		refused := entry("host", 100, 2)
		writes := func() []namedWrite {
			return append(ownerWrites(t, st, refused, "", ref, now),
				namedWrite{"DeleteHost", func() error { return st.DeleteHost(ctx, h.Label, "") }},
				namedWrite{"claim", func() error { return st.ClaimHost(ctx, refused, "", "", now) }})
		}
		for _, w := range writes() {
			wantErr(t, "empty owner "+w.name+" of an unclaimed label", w.write(), server.ErrStaleHost)
			enrolled(t, st, "empty owner "+w.name+" of an unclaimed label")
			wantOwner(t, st, h.Label, now, "", w.name)
			wantView(t, st, now, w.name, nil)
		}
		owner := claim(t, st, h, now)
		c := confirmation(1)
		confirm(t, st, h.Label, owner, c, now.Add(time.Minute), now)
		for _, w := range writes() {
			wantErr(t, "empty owner "+w.name+" of a claimed label", w.write(), server.ErrStaleHost)
			enrolled(t, st, "empty owner "+w.name+" of a claimed label")
			wantOwner(t, st, h.Label, now, owner, w.name)
			wantView(t, st, now, w.name, map[string]protocol.Confirmation{h.Label: c}, h)
		}
	})
	t.Run("StaleOwnerChangesNothing", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		first, second := entry("host", 1, 1), entry("host", 2, 2)
		old := claim(t, st, first, now)
		confirm(t, st, first.Label, old, confirmation(1), now.Add(time.Minute), now)
		owner := server.NewHostOwner()
		wantErr(t, "claim over the current owner", st.ClaimHost(ctx, second, old, owner, now), nil)
		wantView(t, st, now, "a claim hides what the earlier owner wrote", nil, second)
		c := confirmation(2)
		confirm(t, st, second.Label, owner, c, now.Add(time.Minute), now)
		// The refused writes are under the viewer's key.
		refused := entry("host", 100, 1)
		writes := ownerWrites(t, st, refused, old, ref, now)
		writes = append(writes,
			namedWrite{"DeleteHost", func() error { return st.DeleteHost(ctx, first.Label, old) }},
			// The reply to the first claim was lost, and the caller tries it again.
			namedWrite{"repeated claim", func() error { return st.ClaimHost(ctx, refused, "", old, now) }},
			namedWrite{"claim from no owner", func() error { return st.ClaimHost(ctx, refused, "", server.NewHostOwner(), now) }},
			namedWrite{"claim from an earlier owner", func() error { return st.ClaimHost(ctx, refused, old, server.NewHostOwner(), now) }})
		for _, w := range writes {
			wantErr(t, "stale "+w.name, w.write(), server.ErrStaleHost)
			enrolled(t, st, "stale "+w.name)
			wantOwner(t, st, second.Label, now, owner, "stale "+w.name)
			wantView(t, st, now, "stale "+w.name, map[string]protocol.Confirmation{second.Label: c}, second)
		}
	})
	t.Run("RepeatedClaimChangesNothing", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		first, moved := entry("host", 1, 1), entry("host", 1, 2)
		owner := server.NewHostOwner()
		wantErr(t, "claim", st.ClaimHost(ctx, first, "", owner, now), nil)
		putHost(t, st, moved, owner, now)
		c, confirmedUntil := confirmation(1), now.Add(time.Minute)
		confirm(t, st, first.Label, owner, c, confirmedUntil, now)
		// The repeat comes later and asks for a longer life.
		at, repeat := now.Add(10*time.Second), first
		repeat.PresenceExpires = now.Add(2 * time.Minute)
		wantErr(t, "repeated claim", st.ClaimHost(ctx, repeat, "", owner, at), nil)
		wantOwner(t, st, first.Label, at, owner, "repeated claim")
		both := map[string]protocol.Confirmation{first.Label: c}
		wantView(t, st, at, "repeated claim", both, moved)
		// Every deadline stays where the writes before the repeat left it.
		wantView(t, st, moved.PresenceExpires, "at the entry's expiry", both)
		wantView(t, st, confirmedUntil, "at the confirmation's expiry", nil)
		end := confirmedUntil.Add(server.HostOwnerRetention)
		wantOwner(t, st, first.Label, end.Add(-time.Second), owner, "before the retention ends")
		wantOwner(t, st, first.Label, end, "", "at the end of the retention")
	})
	t.Run("ExpiredWritesListNoHost", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		h := entry("host", 1, 1)
		old := claim(t, st, h, now)
		confirm(t, st, h.Label, old, confirmation(1), now.Add(time.Minute), now)
		// The viewer's key is taken only by a live entry.
		expired := entry("host", 100, 2)
		expired.PresenceExpires = now
		owner := server.NewHostOwner()
		wantErr(t, "claim with an expired entry", st.ClaimHost(ctx, expired, old, owner, now), nil)
		wantOwner(t, st, h.Label, now, owner, "claim with an expired entry")
		wantView(t, st, now, "claim with an expired entry", nil)
		if _, err := st.Device(ctx, ref, now); err != nil {
			t.Fatalf("an expired claim removed the device under its key: %v", err)
		}
		c := confirmation(2)
		confirm(t, st, h.Label, owner, c, now.Add(time.Minute), now)
		live := entry("host", 1, 3)
		putHost(t, st, live, owner, now)
		wantView(t, st, now, "live write", map[string]protocol.Confirmation{h.Label: c}, live)
		live.PresenceExpires = now
		putHost(t, st, live, owner, now)
		wantOwner(t, st, h.Label, now, owner, "expired write")
		if hosts, err := st.Hosts(ctx, now); err != nil || len(hosts) != 0 {
			t.Fatalf("expired write: Hosts = %+v, %v; want none", hosts, err)
		}
	})
	t.Run("RemovingWhatIsAbsent", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		h := entry("host", 1, 1)
		h.PresenceExpires = now
		owner := claim(t, st, h, now)
		wantErr(t, "clearing no confirmation", st.PutConfirmation(ctx, h.Label, owner, ref, nil, time.Time{}, now), nil)
		wantOwner(t, st, h.Label, now, owner, "clearing no confirmation")
		wantErr(t, "deleting no entry", st.DeleteHost(ctx, h.Label, owner), nil)
		released(t, st, h.Label, now, owner)
	})
	t.Run("DeleteReleasesLabel", func(t *testing.T) {
		st, ctx := fresh(t), t.Context()
		h := entry("host", 1, 1)
		owner := claim(t, st, h, now)
		confirm(t, st, h.Label, owner, confirmation(1), now.Add(time.Minute), now)
		wantErr(t, "DeleteHost", st.DeleteHost(ctx, h.Label, owner), nil)
		wantView(t, st, now, "delete", nil)
		free := released(t, st, h.Label, now, owner)
		writes := append(ownerWrites(t, st, h, owner, ref, now),
			namedWrite{"DeleteHost", func() error { return st.DeleteHost(ctx, h.Label, owner) }},
			namedWrite{"claim from no owner", func() error { return st.ClaimHost(ctx, h, "", server.NewHostOwner(), now) }})
		for _, w := range writes {
			wantErr(t, w.name+" after the delete", w.write(), server.ErrStaleHost)
			wantOwner(t, st, h.Label, now, free, w.name)
			wantView(t, st, now, w.name, nil)
		}
		next := server.NewHostOwner()
		wantErr(t, "claim of the released label", st.ClaimHost(ctx, h, free, next, now), nil)
		wantView(t, st, now, "claim of the released label", nil, h)
		// A second release stores a value of its own, so a claim that read the
		// first one stays refused.
		wantErr(t, "second DeleteHost", st.DeleteHost(ctx, h.Label, next), nil)
		if again := released(t, st, h.Label, now, next); again == free {
			t.Fatalf("two releases stored one owner value %q", again)
		}
		wantErr(t, "claim from the first release's value", st.ClaimHost(ctx, h, free, server.NewHostOwner(), now), server.ErrStaleHost)
	})
	// takeKey writes h as a claim of an unused label, or as a later write of a
	// label that was claimed under another key.
	takeKey := map[string]func(t *testing.T, st server.Store, h server.HostEntry, at time.Time){
		"claim": func(t *testing.T, st server.Store, h server.HostEntry, at time.Time) { claim(t, st, h, at) },
		"put": func(t *testing.T, st server.Store, h server.HostEntry, at time.Time) {
			t.Helper()
			other := h
			other.NodeKey = protocol.NodeKey{50}
			putHost(t, st, h, claim(t, st, other, at), at)
		},
	}
	t.Run("KeyMoveReleasesTheOtherLabel", func(t *testing.T) {
		for name, take := range takeKey {
			t.Run(name, func(t *testing.T) {
				st, ctx := fresh(t), t.Context()
				old, next := entry("old", 1, 1), entry("new", 1, 2)
				owner := claim(t, st, old, now)
				confirm(t, st, old.Label, owner, confirmation(1), old.PresenceExpires, now)
				take(t, st, next, now)
				wantView(t, st, now, "key move", nil, next)
				free := released(t, st, old.Label, now, owner)
				writes := append(ownerWrites(t, st, old, owner, ref, now),
					namedWrite{"DeleteHost", func() error { return st.DeleteHost(ctx, old.Label, owner) }})
				for _, w := range writes {
					wantErr(t, w.name+" after the key moved", w.write(), server.ErrStaleHost)
					wantView(t, st, now, w.name, nil, next)
				}
				// A second release stores a value of its own, so a claim that read
				// the first one stays refused.
				second := claim(t, st, old, now)
				take(t, st, next, now)
				again := released(t, st, old.Label, now, second)
				if again == free {
					t.Fatalf("two releases stored one owner value %q", again)
				}
				wantErr(t, "claim from the first release's value", st.ClaimHost(ctx, old, free, server.NewHostOwner(), now), server.ErrStaleHost)
				// The release keeps the label's retention.
				end := old.PresenceExpires.Add(server.HostOwnerRetention)
				wantOwner(t, st, old.Label, end.Add(-time.Second), again, "before the retention ends")
				wantOwner(t, st, old.Label, end, "", "at the end of the retention")
			})
		}
	})
	t.Run("LapsedHostKeepsItsLabel", func(t *testing.T) {
		for name, take := range takeKey {
			t.Run(name, func(t *testing.T) {
				st := fresh(t)
				old := entry("old", 1, 1)
				owner := claim(t, st, old, now)
				c := confirmation(1)
				confirm(t, st, old.Label, owner, c, now.Add(time.Minute), now)
				at := old.PresenceExpires
				next := entry("new", 1, 2)
				next.PresenceExpires = at.Add(30 * time.Second)
				take(t, st, next, at)
				wantOwner(t, st, old.Label, at, owner, "a lapsed host's key moved")
				wantView(t, st, at, "a lapsed host's key moved", map[string]protocol.Confirmation{old.Label: c}, next)
				// A read at a time before the entry lapsed lists the key once too.
				before := at.Add(-time.Millisecond)
				if hosts, err := st.Hosts(t.Context(), before); err != nil || !sameHosts(hosts, []server.HostEntry{next}) {
					t.Fatalf("a read before the lapse: Hosts = %+v, %v; want %+v alone", hosts, err, next)
				}
				old.NodeKey, old.PresenceExpires = protocol.NodeKey{3}, at.Add(30*time.Second)
				putHost(t, st, old, owner, at)
			})
		}
	})
	// The record of a label outlives its entry, listed or deleted, by
	// HostOwnerRetention.
	h := entry("host", 1, 1)
	end := h.PresenceExpires.Add(server.HostOwnerRetention)
	for name, deleted := range map[string]bool{"Deleted": true, "Lapsed": false} {
		// recorded returns a store whose label has passed through one host, the
		// owner that host used, and the owner the store records.
		recorded := func(t *testing.T) (server.Store, server.HostOwner, server.HostOwner) {
			t.Helper()
			st := fresh(t)
			owner := claim(t, st, h, now)
			if deleted {
				wantErr(t, "DeleteHost", st.DeleteHost(t.Context(), h.Label, owner), nil)
			}
			return st, owner, ownerOf(t, st, h.Label, now)
		}
		t.Run(name+"OwnerHeldUntilRetention", func(t *testing.T) {
			st, _, held := recorded(t)
			ctx, at := t.Context(), end.Add(-time.Second)
			wantOwner(t, st, h.Label, at, held, "before the retention ends")
			writes := append(ownerWrites(t, st, h, server.NewHostOwner(), ref, at),
				namedWrite{"claim from no owner", func() error { return st.ClaimHost(ctx, h, "", server.NewHostOwner(), at) }})
			for _, w := range writes {
				wantErr(t, w.name+" before the retention ends", w.write(), server.ErrStaleHost)
			}
		})
		t.Run(name+"OwnerForgottenAtRetention", func(t *testing.T) {
			for _, at := range []time.Time{end, end.Add(time.Second)} {
				// Each call is the first to see the store after the retention.
				st, _, _ := recorded(t)
				wantOwner(t, st, h.Label, at, "", "after the retention")
				st, _, held := recorded(t)
				wantErr(t, "claim from the forgotten owner", st.ClaimHost(t.Context(), h, held, server.NewHostOwner(), at), server.ErrStaleHost)
				st, _, _ = recorded(t)
				wantErr(t, "claim of a forgotten label", st.ClaimHost(t.Context(), h, "", server.NewHostOwner(), at), nil)
				for i := range ownerWrites(t, st, h, "", ref, at) {
					st, owner, _ := recorded(t)
					w := ownerWrites(t, st, h, owner, ref, at)[i]
					wantErr(t, w.name+" after the retention", w.write(), server.ErrHostUnclaimed)
				}
			}
		})
	}
	t.Run("WritesExtendRetention", func(t *testing.T) {
		later := now.Add(10 * time.Minute)
		t.Run("live_host", func(t *testing.T) {
			st := fresh(t)
			owner := claim(t, st, h, now)
			next := h
			next.PresenceExpires = later.Add(30 * time.Second)
			putHost(t, st, next, owner, later)
			wantOwner(t, st, h.Label, next.PresenceExpires.Add(server.HostOwnerRetention-time.Second), owner, "renewed label")
		})
		t.Run("expired_host", func(t *testing.T) {
			st := fresh(t)
			owner := claim(t, st, h, now)
			putHost(t, st, h, owner, later)
			wantOwner(t, st, h.Label, later.Add(server.HostOwnerRetention-time.Second), owner, "label written with an expired entry")
		})
		t.Run("replacing_claim", func(t *testing.T) {
			st := fresh(t)
			old := claim(t, st, h, now)
			next := h
			next.PresenceExpires = later.Add(30 * time.Second)
			owner := server.NewHostOwner()
			wantErr(t, "claim over the owner", st.ClaimHost(t.Context(), next, old, owner, later), nil)
			wantOwner(t, st, h.Label, next.PresenceExpires.Add(server.HostOwnerRetention-time.Second), owner, "label claimed again")
		})
		t.Run("shorter_writes", func(t *testing.T) {
			st := fresh(t)
			long := h
			long.PresenceExpires = now.Add(time.Hour)
			owner := claim(t, st, long, now)
			putHost(t, st, h, owner, now)
			confirm(t, st, h.Label, owner, confirmation(1), now.Add(time.Second), now)
			wantOwner(t, st, h.Label, long.PresenceExpires.Add(server.HostOwnerRetention-time.Second), owner, "shorter writes cut the retention")
		})
		t.Run("confirmation", func(t *testing.T) {
			st := fresh(t)
			expired := h
			expired.PresenceExpires = now
			owner := claim(t, st, expired, now)
			expires := now.Add(30 * time.Minute)
			confirm(t, st, h.Label, owner, confirmation(1), expires, now)
			wantOwner(t, st, h.Label, expires.Add(server.HostOwnerRetention-time.Second), owner, "confirmed label")
			wantOwner(t, st, h.Label, expires.Add(server.HostOwnerRetention), "", "after the confirmation's retention")
		})
	})
	t.Run("DeleteAfterRetention", func(t *testing.T) {
		st := fresh(t)
		owner := claim(t, st, h, now)
		confirm(t, st, h.Label, owner, confirmation(1), h.PresenceExpires, now)
		wantOwner(t, st, h.Label, end, "", "after the retention")
		// A store may still hold the record or may have dropped it.
		if err := st.DeleteHost(t.Context(), h.Label, owner); err != nil {
			wantErr(t, "DeleteHost after the retention", err, server.ErrStaleHost)
		}
		wantOwner(t, st, h.Label, end, "", "delete after the retention")
		wantView(t, st, end, "delete after the retention", nil)
		wantErr(t, "PutHost after that delete", st.PutHost(t.Context(), h, owner, end), server.ErrHostUnclaimed)
	})
	t.Run("ConcurrentClaimsFromOneOwner", func(t *testing.T) {
		for round := range 64 {
			st, ctx := fresh(t), t.Context()
			// Every other round is a label's first claim, where there is no record
			// to lock yet.
			var prev server.HostOwner
			if round%2 == 1 {
				prev = claim(t, st, h, now)
			}
			owners := []server.HostOwner{server.NewHostOwner(), server.NewHostOwner()}
			entries := []server.HostEntry{entry("host", 2, 2), entry("host", 3, 3)}
			errs := make([]error, 2)
			start := make(chan struct{})
			done := make(chan struct{}, 2)
			for i := range owners {
				go func() {
					defer func() { done <- struct{}{} }()
					<-start
					errs[i] = st.ClaimHost(ctx, entries[i], prev, owners[i], now)
				}()
			}
			close(start)
			<-done
			<-done
			winner := 0
			if errs[0] != nil {
				winner = 1
			}
			if errs[winner] != nil || !errors.Is(errs[1-winner], server.ErrStaleHost) {
				t.Fatalf("round %d: claims from one owner won %v and %v, want exactly one", round, errs[0], errs[1])
			}
			wantOwner(t, st, h.Label, now, owners[winner], "after two claims")
			wantView(t, st, now, "after two claims", nil, entries[winner])
		}
	})
	t.Run("DeleteRacingAClaim", func(t *testing.T) {
		for round := range 64 {
			st, ctx := fresh(t), t.Context()
			old := claim(t, st, h, now)
			confirm(t, st, h.Label, old, confirmation(1), now.Add(time.Minute), now)
			next, owner := entry("host", 2, 2), server.NewHostOwner()
			var deleted, claimed error
			calls := []func(){
				func() { deleted = st.DeleteHost(ctx, h.Label, old) },
				func() { claimed = st.ClaimHost(ctx, next, old, owner, now) },
			}
			// Every other round starts them the other way round, so that either
			// can apply first, also on one processor.
			if round%2 == 1 {
				slices.Reverse(calls)
			}
			start := make(chan struct{})
			var done sync.WaitGroup
			for _, call := range calls {
				done.Go(func() {
					<-start
					call()
				})
			}
			close(start)
			done.Wait()
			when := fmt.Sprintf("round %d: the delete returned %v and the claim %v", round, deleted, claimed)
			switch {
			case deleted == nil && errors.Is(claimed, server.ErrStaleHost):
				released(t, st, h.Label, now, old)
				wantView(t, st, now, when, nil)
			case claimed == nil && errors.Is(deleted, server.ErrStaleHost):
				wantOwner(t, st, h.Label, now, owner, when)
				wantView(t, st, now, when, nil, next)
			default:
				t.Fatalf("%s; want one accepted and the other refused as stale", when)
			}
		}
	})
	t.Run("WritesRacingARelease", func(t *testing.T) {
		for round := range 64 {
			st, ctx := fresh(t), t.Context()
			old := claim(t, st, h, now)
			next := entry("host", 2, 2)
			release := func() error { return st.ClaimHost(ctx, next, old, server.NewHostOwner(), now) }
			want := []server.HostEntry{next}
			if round%2 == 1 {
				release = func() error { return st.DeleteHost(ctx, h.Label, old) }
				want = nil
			}
			// Each write of the old owner repeats until one that began after the
			// release returned, and the release starts once every write has been
			// accepted, so writes are under way when it runs.
			writes := ownerWrites(t, st, h, old, ref, now)
			errs := make([]error, len(writes))
			var returned atomic.Bool
			var started, done sync.WaitGroup
			for i, w := range writes {
				started.Add(1)
				done.Go(func() {
					for first := true; ; first = false {
						after := returned.Load()
						err := w.write()
						if first {
							started.Done()
						}
						switch {
						case first && err != nil:
							// The release has not started: the old owner holds the label.
							errs[i] = fmt.Errorf("%s before the release: %w", w.name, err)
							return
						case err != nil && !errors.Is(err, server.ErrStaleHost):
							errs[i] = fmt.Errorf("%s: %w", w.name, err)
							return
						case after && err == nil:
							errs[i] = fmt.Errorf("%s began after the release and was accepted", w.name)
							return
						case after:
							return
						}
						// On one processor the writers would otherwise each run out a
						// time slice before the release gets a turn.
						runtime.Gosched()
					}
				})
			}
			started.Wait()
			err := release()
			returned.Store(true)
			done.Wait()
			if err := errors.Join(append(errs, err)...); err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
			released(t, st, h.Label, now, old)
			wantView(t, st, now, fmt.Sprintf("round %d", round), nil, want...)
		}
	})
	// crowd is a claimed label with more confirmations than one batch of a
	// store's cleanup is likely to hold.
	crowd := func(t *testing.T) (server.Store, server.HostOwner, []server.DeviceRef) {
		t.Helper()
		st := newStore(t)
		owner := claim(t, st, h, now)
		refs := make([]server.DeviceRef, 128)
		for i := range refs {
			refs[i] = server.DeviceRef{Account: server.AccountID(fmt.Sprint(i)), Device: "viewer"}
			viewer := server.Device{Ref: refs[i], NodeKey: protocol.NodeKey{100, byte(i)}, Policy: []byte("direct"), LeaseExpires: now.Add(time.Minute)}
			if _, err := st.PutDeviceReplacing(t.Context(), viewer, nil, 32, now); err != nil {
				t.Fatalf("PutDeviceReplacing: %v", err)
			}
			c := confirmation(1)
			c.Peer = viewer.NodeKey
			if err := st.PutConfirmation(t.Context(), h.Label, owner, refs[i], &c, now.Add(time.Minute), now); err != nil {
				t.Fatalf("PutConfirmation: %v", err)
			}
		}
		return st, owner, refs
	}
	confirmed := func(t *testing.T, st server.Store, refs []server.DeviceRef) int {
		t.Helper()
		n := 0
		for _, r := range refs {
			cs, err := st.Confirmations(t.Context(), r, now)
			if err != nil {
				t.Fatalf("Confirmations: %v", err)
			}
			n += len(cs)
		}
		return n
	}
	t.Run("ReadersSeeNothingOfAnEarlierOwner", func(t *testing.T) {
		for round := range 16 {
			st, old, refs := crowd(t)
			ctx := t.Context()
			next := entry("host", 2, 2)
			release := func() error { return st.ClaimHost(ctx, next, old, server.NewHostOwner(), now) }
			want := []server.HostEntry{next}
			if round%2 == 1 {
				release = func() error { return st.DeleteHost(ctx, h.Label, old) }
				want = nil
			}
			var returned atomic.Bool
			reading := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				<-reading
				err := release()
				returned.Store(true)
				result <- err
			}()
			// Read while the release runs, and once more after it returned. A read
			// of the hosts shows the state before it or after it, and once one
			// shows the latter, no confirmation of the earlier owner follows.
			for i := 0; ; i++ {
				after := returned.Load()
				hosts, err := st.Hosts(ctx, now)
				if err != nil {
					t.Fatalf("round %d: Hosts: %v", round, err)
				}
				applied := sameHosts(hosts, want)
				if !applied && (after || !sameHosts(hosts, []server.HostEntry{h})) {
					t.Fatalf("round %d: a read of the hosts saw %+v, want %+v after the release or %+v before it returns", round, hosts, want, h)
				}
				cs, err := st.Confirmations(ctx, refs[i%len(refs)], now)
				if err != nil {
					t.Fatalf("round %d: Confirmations: %v", round, err)
				}
				if applied && len(cs) != 0 {
					t.Fatalf("round %d: a read saw the earlier owner's %+v once the hosts showed the release", round, cs)
				}
				if i == 0 {
					close(reading)
				}
				if after {
					break
				}
			}
			if err := <-result; err != nil {
				t.Fatalf("round %d: release: %v", round, err)
			}
			if n := confirmed(t, st, refs); n != 0 {
				t.Fatalf("round %d: %d confirmations of the earlier owner remain", round, n)
			}
		}
	})
	// The cancel races the delete and may land before the store looks at it or
	// after the delete applied, so a pass samples few of the points inside one.
	// Only a store's own tests can force a cancel at each of its steps.
	t.Run("CanceledDeleteLeavesOneState", func(t *testing.T) {
		for round := range 16 {
			st, owner, refs := crowd(t)
			ctx, cancel := context.WithCancel(t.Context())
			go cancel()
			err := st.DeleteHost(ctx, h.Label, owner)
			cancel()
			hosts, listErr := st.Hosts(t.Context(), now)
			if listErr != nil {
				t.Fatalf("round %d: Hosts: %v", round, listErr)
			}
			n := confirmed(t, st, refs)
			if ownerOf(t, st, h.Label, now) == owner {
				if err == nil || len(hosts) != 1 || n != len(refs) {
					t.Fatalf("round %d: the delete (%v) kept the owner but left %d hosts and %d of %d confirmations", round, err, len(hosts), n, len(refs))
				}
				continue
			}
			released(t, st, h.Label, now, owner)
			if len(hosts) != 0 || n != 0 {
				t.Fatalf("round %d: the delete (%v) released the label but left %d hosts and %d confirmations", round, err, len(hosts), n)
			}
		}
	})
}
