package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

type directoryStore struct {
	Store
	mu           sync.Mutex
	reads, lists int
	down         bool
	hung         bool // ListDevices and Hosts wait for their context to end
	release      <-chan struct{}
	releaseList  <-chan struct{} // holds a ListDevices answer
}

func (s *directoryStore) DeviceByNodeKey(ctx context.Context, k protocol.NodeKey, now time.Time) (Device, error) {
	s.mu.Lock()
	s.reads++
	down := s.down
	release := s.release
	s.mu.Unlock()
	if down {
		return Device{}, ErrUnavailable
	}
	d, err := s.Store.DeviceByNodeKey(ctx, k, now)
	if release != nil {
		select {
		case <-ctx.Done():
			return Device{}, ctx.Err()
		case <-release:
		}
	}
	return d, err
}
func (s *directoryStore) ListDevices(ctx context.Context, a AccountID, now time.Time) ([]Device, error) {
	s.mu.Lock()
	s.lists++
	down, hung, release := s.down, s.hung, s.releaseList
	s.mu.Unlock()
	if down {
		return nil, ErrUnavailable
	}
	if hung {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ds, err := s.Store.ListDevices(ctx, a, now)
	if release != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
		}
	}
	return ds, err
}
func (s *directoryStore) Hosts(ctx context.Context, now time.Time) ([]HostEntry, error) {
	s.mu.Lock()
	down, hung := s.down, s.hung
	s.mu.Unlock()
	if down {
		return nil, ErrUnavailable
	}
	if hung {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.Store.Hosts(ctx, now)
}
func (s *directoryStore) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.reads }
func (s *directoryStore) setDown()   { s.mu.Lock(); defer s.mu.Unlock(); s.down = true }
func (s *directoryStore) setHung(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hung = v
}
func (s *directoryStore) setRelease(read, list <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.release, s.releaseList = read, list
}
func directoryDevice(t *testing.T, st Store, n byte, expiry, now time.Time) Device {
	t.Helper()
	d := Device{Ref: DeviceRef{"a", DeviceID(node(n).String())}, NodeKey: node(n), Policy: []byte("direct_only"), LeaseExpires: expiry}
	_, err := st.PutDeviceReplacing(t.Context(), d, nil, 32, now)
	requireNoError(t, err)
	requireNoError(t, st.PutRegistration(t.Context(), d.Ref, registration(n), expiry, now))
	return d
}

// deleteDirectoryDevice removes ref's entry as it stands now, whatever its policy.
func deleteDirectoryDevice(t *testing.T, st Store, ref DeviceRef) {
	t.Helper()
	d, err := st.Device(t.Context(), ref, time.Now())
	requireNoError(t, err)
	removed, err := st.DeleteDeviceIf(t.Context(), ref, d.NodeKey, d.Policy, time.Now())
	requireNoError(t, err)
	if !removed {
		t.Fatal("entry changed during its test delete")
	}
}
func directoryHit(t *testing.T, d *Directory, k protocol.NodeKey) PeerEntry {
	t.Helper()
	p, ok := d.Lookup(t.Context(), k)
	if !ok {
		synctest.Wait()
		p, ok = d.Lookup(t.Context(), k)
	}
	if !ok {
		t.Fatal("live entry was not loaded")
	}
	return p
}
func takeChanged(t *testing.T, d *Directory) {
	t.Helper()
	synctest.Wait()
	select {
	case <-d.Changed():
	default:
		t.Fatal("missing Changed event")
	}
}
func noChanged(t *testing.T, d *Directory) {
	t.Helper()
	synctest.Wait()
	select {
	case <-d.Changed():
		t.Fatal("unexpected Changed event")
	default:
	}
}
func runDirectory(t *testing.T, d *Directory) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	synctest.Wait()
	return func() { cancel(); requireNoError(t, <-done) }
}

func TestDirectoryMissCoalesced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		st := &directoryStore{Store: NewMemoryStore(), release: release}
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				if _, ok := d.Lookup(t.Context(), node(1)); ok {
					t.Error("unknown key hit")
				}
			})
		}
		wg.Wait()
		synctest.Wait()
		if st.count() != 1 {
			t.Fatalf("reads=%d, want 1", st.count())
		}
		close(release)
		synctest.Wait()
		for range 100 {
			d.Lookup(t.Context(), node(1))
		}
		synctest.Wait()
		if st.count() != 1 {
			t.Fatalf("miss not remembered: reads=%d", st.count())
		}
		advance(2 * time.Second)
		d.Lookup(t.Context(), node(1))
		synctest.Wait()
		if st.count() != 2 {
			t.Fatalf("miss did not expire: reads=%d", st.count())
		}
	})
}
func TestDirectoryRefreshDropsRevoked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &directoryStore{Store: NewMemoryStore()}
		entry := directoryDevice(t, st, 1, time.Now().Add(time.Hour), time.Now())
		directoryDevice(t, st, 2, time.Now().Add(time.Hour), time.Now())
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		directoryHit(t, d, node(1))
		directoryHit(t, d, node(2))
		takeChanged(t, d)
		stop := runDirectory(t, d)
		defer stop()
		deleteDirectoryDevice(t, st, entry.Ref)
		advance(10 * time.Second)
		synctest.Wait()
		got := d.Devices()
		if len(got) != 1 || got[0].NodeKey != node(2) {
			t.Fatalf("revoked device retained or sibling lost: %+v", got)
		}
		takeChanged(t, d)
		st.mu.Lock()
		lists := st.lists
		st.mu.Unlock()
		if lists != 1 {
			t.Fatalf("refresh reads=%d, want one batch for account", lists)
		}
	})
}
func TestDirectoryStoreDownKeepsUntilExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &directoryStore{Store: NewMemoryStore()}
		directoryDevice(t, st, 1, time.Now().Add(30*time.Second), time.Now())
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		directoryHit(t, d, node(1))
		takeChanged(t, d)
		stop := runDirectory(t, d)
		defer stop()
		st.setDown()
		advance(10 * time.Second)
		synctest.Wait()
		if len(d.Devices()) != 1 {
			t.Fatal("outage removed live entry")
		}
		noChanged(t, d)
		d.Lookup(t.Context(), node(2))
		synctest.Wait()
		if len(d.Devices()) != 1 {
			t.Fatal("outage added an entry")
		}
		advance(20 * time.Second)
		synctest.Wait()
		if len(d.Devices()) != 0 {
			t.Fatal("expired entry survived outage")
		}
		takeChanged(t, d)
	})
}
func TestDirectoryBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		for i := byte(1); i <= 3; i++ {
			directoryDevice(t, st, i, time.Now().Add(time.Hour), time.Now())
		}
		d := NewDirectory(st, DirectoryOptions{MaxEntries: 2, Clock: time.Now})
		directoryHit(t, d, node(1))
		directoryHit(t, d, node(2))
		directoryHit(t, d, node(1))
		directoryHit(t, d, node(3))
		got := d.Devices()
		if len(got) != 2 {
			t.Fatalf("bound: %d entries", len(got))
		}
		for _, p := range got {
			if p.NodeKey == node(2) {
				t.Fatal("LRU kept least recently used key")
			}
		}
	})
}
func TestDirectoryChangedEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := NewMemoryStore()
		entry := directoryDevice(t, st, 1, time.Now().Add(time.Hour), time.Now())
		h := addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		if cap(d.Changed()) != 1 {
			t.Fatalf("Changed cap=%d", cap(d.Changed()))
		}
		p := directoryHit(t, d, node(1))
		if string(p.Policy) != "direct_only" {
			t.Fatalf("Policy=%q", p.Policy)
		}
		takeChanged(t, d)
		hp := directoryHit(t, d, h.NodeKey)
		if !hp.IsHost || hp.Policy != nil {
			t.Fatalf("host policy: %+v", hp)
		}
		takeChanged(t, d)
		stop := runDirectory(t, d)
		defer stop()
		advance(10 * time.Second)
		synctest.Wait()
		noChanged(t, d)
		for _, change := range []string{"disco", "endpoints", "policy", "expiry"} {
			current, err := st.Device(t.Context(), entry.Ref, time.Now())
			requireNoError(t, err)
			r := *current.Registration
			switch change {
			case "disco":
				r.DiscoKey = disco(9)
			case "endpoints":
				r.Endpoints = []netip.AddrPort{endpoint(9)}
			case "policy":
				current.Policy = []byte("allow")
				_, err = st.PutDeviceReplacing(t.Context(), current, nil, 32, time.Now())
				requireNoError(t, err)
			case "expiry":
				current.LeaseExpires = current.LeaseExpires.Add(time.Hour)
				_, err = st.PutDeviceReplacing(t.Context(), current, nil, 32, time.Now())
				requireNoError(t, err)
				current.PresenceExpires = current.PresenceExpires.Add(time.Hour)
			}
			requireNoError(t, st.PutRegistration(t.Context(), entry.Ref, r, current.PresenceExpires, time.Now()))
			advance(10 * time.Second)
			synctest.Wait()
			select {
			case <-d.Changed():
			default:
				t.Errorf("%s: missing Changed event", change)
			}
			p = directoryHit(t, d, node(1))
			if p.DiscoKey != r.DiscoKey || p.Endpoints[0] != r.Endpoints[0] || string(p.Policy) != string(current.Policy) {
				t.Fatalf("%s not reflected: %+v", change, p)
			}
			if change == "expiry" && !p.Expires.Equal(current.LeaseExpires) {
				t.Fatalf("expiry=%v want %v", p.Expires, current.LeaseExpires)
			}
		}
		// Two unread events coalesce into one receive.
		d.Invalidate(node(1))
		directoryHit(t, d, node(1))
		takeChanged(t, d)
		noChanged(t, d)
		deleteDirectoryDevice(t, st, entry.Ref)
		advance(10 * time.Second)
		synctest.Wait()
		takeChanged(t, d)
		if len(d.Devices()) != 0 {
			t.Fatal("deleted entry visible")
		}
	})
}

func TestDirectoryInvalidationDuringRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		st := &directoryStore{Store: NewMemoryStore(), release: release}
		entry := directoryDevice(t, st, 1, time.Now().Add(time.Hour), time.Now())
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		d.Lookup(t.Context(), node(1))
		synctest.Wait()
		d.Invalidate(node(1))
		deleteDirectoryDevice(t, st, entry.Ref)
		close(release)
		synctest.Wait()
		if len(d.Devices()) != 0 {
			t.Fatal("invalidated read repopulated cache")
		}
		if _, err := st.Device(t.Context(), entry.Ref, time.Now()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("device still present: %v", err)
		}
	})
}

func TestDirectoryReloadReplacesInPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &directoryStore{Store: NewMemoryStore()}
		now := time.Now()
		entry := directoryDevice(t, st, 1, now.Add(time.Hour), now)
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		directoryHit(t, d, node(1))
		takeChanged(t, d)
		next := registration(1)
		next.Endpoints = []netip.AddrPort{endpoint(9)}
		requireNoError(t, st.PutRegistration(t.Context(), entry.Ref, next, now.Add(time.Hour), now))
		release := make(chan struct{})
		st.mu.Lock()
		st.release = release
		st.mu.Unlock()
		go d.Reload(t.Context(), node(1))
		synctest.Wait()
		if got := d.Devices(); len(got) != 1 {
			t.Errorf("device missing while the reload is in flight: %+v", got)
		}
		select {
		case <-d.Changed():
			t.Error("Changed fired before the reload landed")
		default:
		}
		close(release)
		synctest.Wait()
		got := d.Devices()
		if len(got) != 1 || len(got[0].Endpoints) != 1 || got[0].Endpoints[0] != endpoint(9) {
			t.Fatalf("reload did not replace the entry: %+v", got)
		}
		takeChanged(t, d)
		d.Reload(t.Context(), node(1))
		noChanged(t, d)
	})
}

func TestDirectoryHungReadDoesNotStopRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &directoryStore{Store: NewMemoryStore()}
		entry := directoryDevice(t, st, 1, time.Now().Add(time.Hour), time.Now())
		h := addHost(t, st, 100, time.Now().Add(time.Hour), time.Now())
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		directoryHit(t, d, node(1))
		directoryHit(t, d, h.NodeKey)
		stop := runDirectory(t, d)
		defer stop()
		st.setHung(true)
		advance(15 * time.Second) // the pass at 10 s hangs in both reads
		st.setHung(false)
		deleteDirectoryDevice(t, st, entry.Ref)
		requireNoError(t, st.DeleteHost(t.Context(), h.Label, hostOwner(h.Label)))
		advance(10 * time.Second)
		synctest.Wait()
		if got := d.Devices(); len(got) != 0 {
			t.Fatalf("no refresh after a hung read: %+v", got)
		}
		if _, ok := d.Lookup(t.Context(), h.NodeKey); ok {
			t.Fatal("no refresh after a hung host read")
		}
	})
}

// A pass is over only when the reads in flight at its start have landed. One
// that the next pass met again would go back to the store once more, and a read
// slower than the refresh interval would never land.
func TestDirectoryRefreshWaitsForEarlierReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		st := &directoryStore{Store: NewMemoryStore(), release: release}
		directoryDevice(t, st, 1, time.Now().Add(time.Hour), time.Now())
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
		d.Lookup(t.Context(), node(1))
		synctest.Wait()
		ended := make(chan struct{})
		go func() { d.refresh(t.Context()); close(ended) }()
		synctest.Wait()
		select {
		case <-ended:
			t.Error("the pass ended while a read from before it was in flight")
		default:
		}
		close(release)
		<-ended
		if got := d.Devices(); len(got) != 1 {
			t.Fatalf("the read the pass waited for left %+v", got)
		}
	})
}

// TestDirectoryOverlappingReadsKeepNewest lands reads of one key in the order
// that would put an older state over a newer one.
func TestDirectoryOverlappingReadsKeepNewest(t *testing.T) {
	setup := func(t *testing.T) (*directoryStore, *Directory, func(n byte)) {
		t.Helper()
		st := &directoryStore{Store: NewMemoryStore()}
		now := time.Now()
		entry := directoryDevice(t, st, 1, now.Add(time.Hour), now)
		d := NewDirectory(st, DirectoryOptions{Clock: time.Now, RefreshInterval: time.Second})
		return st, d, func(n byte) {
			t.Helper()
			r := registration(1)
			r.Endpoints = []netip.AddrPort{endpoint(n)}
			requireNoError(t, st.PutRegistration(t.Context(), entry.Ref, r, now.Add(time.Hour), now))
		}
	}
	want := func(t *testing.T, d *Directory, n byte) {
		t.Helper()
		got := d.Devices()
		if len(got) != 1 || got[0].Endpoints[0] != endpoint(n) {
			t.Fatalf("directory holds %+v, want endpoint %v", got, endpoint(n))
		}
	}
	t.Run("equal_reload_against_older_refresh", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st, d, move := setup(t)
			directoryHit(t, d, node(1))
			release := make(chan struct{})
			st.setRelease(nil, release)
			move(9)
			stop := runDirectory(t, d)
			defer stop()
			advance(time.Second)
			synctest.Wait() // the refresh holds an answer with endpoint 9
			move(1)
			d.Reload(t.Context(), node(1))
			close(release)
			synctest.Wait()
			want(t, d, 1)
		})
	})
	t.Run("refresh_against_older_reload", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st, d, move := setup(t)
			directoryHit(t, d, node(1))
			release := make(chan struct{})
			st.setRelease(release, nil)
			go d.Reload(t.Context(), node(1))
			synctest.Wait() // the reload holds an answer with endpoint 1
			move(9)
			stop := runDirectory(t, d)
			defer stop()
			advance(time.Second)
			synctest.Wait()
			want(t, d, 9)
			close(release)
			synctest.Wait()
			want(t, d, 9)
		})
	})
	// A signaling admission waits for a read that found no device yet.
	t.Run("registration_during_admission", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st := &directoryStore{Store: NewMemoryStore()}
			d := NewDirectory(st, DirectoryOptions{Clock: time.Now})
			release := make(chan struct{})
			st.setRelease(release, nil)
			admitted := make(chan error, 1)
			go func() { _, err := d.LookupWait(t.Context(), node(1)); admitted <- err }()
			synctest.Wait()
			directoryDevice(t, st, 1, time.Now().Add(time.Hour), time.Now())
			go d.Reload(t.Context(), node(1))
			synctest.Wait()
			release <- struct{}{}
			synctest.Wait()
			select {
			case err := <-admitted:
				t.Fatalf("admission ended before the registration's read: %v", err)
			default:
			}
			release <- struct{}{}
			if err := <-admitted; err != nil {
				t.Fatalf("a registered device was refused: %v", err)
			}
		})
	})
	t.Run("two_registrations", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st, d, move := setup(t)
			release := make(chan struct{})
			st.setRelease(release, nil)
			reload := func() <-chan struct{} {
				done := make(chan struct{})
				go func() { d.Reload(t.Context(), node(1)); close(done) }()
				synctest.Wait()
				return done
			}
			first := reload()
			move(9)
			second := reload()
			release <- struct{}{}
			synctest.Wait()
			select {
			case <-first:
				if len(d.Devices()) != 1 {
					t.Fatal("the first registration's read returned without the device")
				}
			default:
			}
			release <- struct{}{}
			<-first
			<-second
			want(t, d, 9)
		})
	})
}
