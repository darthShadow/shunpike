// Package storetest supplies a clock-independent Store conformance suite.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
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
		if err := st.PutHost(ctx, h, now); err != nil {
			t.Fatal(err)
		}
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
		if err := st.PutHost(ctx, h, now); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteHost(ctx, h.Label); err != nil {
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
		expiry := now.Add(time.Second)
		if err := st.PutConfirmation(ctx, "host", d.Ref, &c, expiry, now); err != nil {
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
		if err := st.PutConfirmation(ctx, "host", d.Ref, &c, expiry, now); err != nil {
			t.Fatal(err)
		}
		if err := st.PutConfirmation(ctx, "host", d.Ref, nil, time.Time{}, now); err != nil {
			t.Fatal(err)
		}
		got, err = st.Confirmations(ctx, d.Ref, now)
		if err != nil || len(got) != 0 {
			t.Fatalf("nil deletion: %+v %v", got, err)
		}
		if err := st.PutConfirmation(ctx, "host", d.Ref, &c, expiry, now); err != nil {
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
	putHost := func(t *testing.T, st server.Store, h server.HostEntry, at time.Time) {
		t.Helper()
		if err := st.PutHost(ctx, h, at); err != nil {
			t.Fatalf("PutHost: %v", err)
		}
	}
	hostOn := func(label string, d server.Device) server.HostEntry {
		return server.HostEntry{Label: label, NodeKey: d.NodeKey, DiscoKey: protocol.DiscoKey{8}, PresenceExpires: now.Add(30 * time.Second)}
	}
	t.Run("LiveHostKeyRefusesDeviceWrite", func(t *testing.T) {
		st := newStore(t)
		moving := device("a", "moving", 2)
		put(t, st, moving, 32, now)
		if err := st.PutRegistration(ctx, moving.Ref, reg(moving), now.Add(time.Minute), now); err != nil {
			t.Fatal(err)
		}
		claim := device("b", "claim", 1)
		h := hostOn("host", claim)
		putHost(t, st, h, now)
		if _, err := st.PutDeviceReplacing(ctx, claim, nil, 32, now); !errors.Is(err, server.ErrNodeKeyConflict) {
			t.Fatalf("new device under a live host's key: %v, want ErrNodeKeyConflict", err)
		}
		if _, err := st.Device(ctx, claim.Ref, now); !errors.Is(err, server.ErrNotFound) {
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
		put(t, st, claim, 32, lapsed)
		// The same host written live again takes the key back.
		h.PresenceExpires = lapsed.Add(10 * time.Second)
		putHost(t, st, h, lapsed)
		if _, err := st.DeviceByNodeKey(ctx, claim.NodeKey, lapsed); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("a lapsed host written live again left the device: %v", err)
		}
		if _, err := st.Device(ctx, claim.Ref, lapsed); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("a lapsed host written live again left the enrollment: %v", err)
		}
		put(t, st, claim, 32, h.PresenceExpires)
		// A host write that is already lapsed takes no key back.
		putHost(t, st, h, h.PresenceExpires)
		if got, err := st.DeviceByNodeKey(ctx, claim.NodeKey, h.PresenceExpires); err != nil || got.Ref != claim.Ref {
			t.Fatalf("a lapsed host write removed the device: %+v, %v", got, err)
		}
	})
	t.Run("HostWriteDisplacesDevice", func(t *testing.T) {
		st := newStore(t)
		held := device("a", "held", 1)
		sibling := device("a", "sibling", 2)
		for _, d := range []server.Device{held, sibling} {
			put(t, st, d, 2, now)
			if err := st.PutRegistration(ctx, d.Ref, reg(d), now.Add(time.Minute), now); err != nil {
				t.Fatal(err)
			}
			c := protocol.Confirmation{Peer: d.NodeKey, DiscoKey: protocol.DiscoKey{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:1")}
			for _, label := range []string{"host", "other"} {
				if err := st.PutConfirmation(ctx, label, d.Ref, &c, now.Add(time.Minute), now); err != nil {
					t.Fatal(err)
				}
			}
		}
		h := hostOn("host", held)
		// The second write is a renewal.
		for range 2 {
			putHost(t, st, h, now)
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
		if err := st.DeleteHost(ctx, h.Label); err != nil {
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
		putHost(t, st, old, now)
		putHost(t, st, other, now)
		for _, label := range []string{"old", "other"} {
			if err := st.PutConfirmation(ctx, label, d.Ref, &c, now.Add(time.Minute), now); err != nil {
				t.Fatal(err)
			}
		}
		moved := old
		moved.Label = "new"
		putHost(t, st, moved, now)
		hosts, err := st.Hosts(ctx, now)
		if err != nil || len(hosts) != 2 || hosts[0].Label != "new" || hosts[1].Label != "other" {
			t.Fatalf("Hosts: %+v, %v; want new and other", hosts, err)
		}
		if cs, err := st.Confirmations(ctx, d.Ref, now); err != nil || len(cs) != 1 || cs["other"] != c {
			t.Fatalf("confirmations: %+v, %v; want only the other label's", cs, err)
		}
	})
	t.Run("ConcurrentHostLabelClaim", func(t *testing.T) {
		for round := range 64 {
			st := newStore(t)
			d := device("a", "host", 8)
			errs := make(chan error, 2)
			for _, label := range []string{"one", "two"} {
				go func() { errs <- st.PutHost(ctx, hostOn(label, d), now) }()
			}
			for range 2 {
				if err := <-errs; err != nil {
					t.Fatalf("round %d: PutHost: %v", round, err)
				}
			}
			if hosts, err := st.Hosts(ctx, now); err != nil || len(hosts) != 1 {
				t.Fatalf("round %d: Hosts: %+v, %v; want one label for the key", round, hosts, err)
			}
		}
	})
	t.Run("ConcurrentHostAndDeviceClaim", func(t *testing.T) {
		for round := range 64 {
			st := newStore(t)
			d := device("a", "one", 1)
			h := hostOn("host", d)
			hostErr := make(chan error, 1)
			deviceErr := make(chan error, 1)
			go func() { hostErr <- st.PutHost(ctx, h, now) }()
			go func() {
				_, err := st.PutDeviceReplacing(ctx, d, nil, 32, now)
				deviceErr <- err
			}()
			if err := <-hostErr; err != nil {
				t.Fatalf("round %d: PutHost: %v", round, err)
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
		if err := st.PutConfirmation(ctx, "host", d.Ref, &c, now.Add(time.Second), now); err != nil {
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
}
