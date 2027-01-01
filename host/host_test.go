package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

// hostTTL is the presence TTL of the lifecycle tests. A Host rewrites its host
// entry and confirmations every third of it, 4 s.
const hostTTL = 12 * time.Second

// hostStore wraps a store and counts, orders, holds and fails a Host's operations
// (HostOwner, ClaimHost, Hosts, PutHost, DeleteHost and PutConfirmation) and the
// directory's DeviceByNodeKey. The rest pass through. The host records, meaning
// owners, entries and confirmations, are kept apart so that a test can lose them.
type hostStore struct {
	server.Store
	mu      sync.Mutex
	records server.Store // the backend of the host records
	calls   map[string]int
	holds   map[string]*gate
	blind   map[string]bool // a held call ignores the cancellation of its context
	replies map[string]*gate
	fails   map[string]error
	losses  map[string]error
	hooks   map[string]func()
	trail   []string      // "Op" when a call starts, "Op:done" when it returns
	delayed *func() error // takes the claim delayClaim holds back
}

func newHostStore(inner server.Store) *hostStore {
	return &hostStore{Store: inner, records: inner, calls: map[string]int{}, holds: map[string]*gate{}, blind: map[string]bool{},
		replies: map[string]*gate{}, fails: map[string]error{}, losses: map[string]error{}, hooks: map[string]func(){}}
}

func (s *hostStore) backend() server.Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records
}

// wipe loses every host record, as a store does that restarts without saved data.
func (s *hostStore) wipe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = server.NewMemoryStore()
}

func (s *hostStore) count(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[op]
}

func (s *hostStore) trace() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.trail)
}

// hold makes each later call of op wait at the returned gate. A blind hold models
// a store that ignores cancellation: the call waits for the gate whatever its
// context does, and then applies its write.
func (s *hostStore) hold(op string, blind bool) *gate {
	g := newGate()
	s.mu.Lock()
	s.holds[op], s.blind[op] = g, blind
	s.mu.Unlock()
	return g
}

// holdReply makes each later call of op apply and then wait at the returned gate
// before it answers, whatever its context does.
func (s *hostStore) holdReply(op string) *gate {
	g := newGate()
	s.mu.Lock()
	s.replies[op] = g
	s.mu.Unlock()
	return g
}

// failWith makes each later call of op return err without applying; nil clears it.
func (s *hostStore) failWith(op string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.fails, op)
	} else {
		s.fails[op] = err
	}
}

// loseReply makes each later call of op apply and then return err; nil clears it.
func (s *hostStore) loseReply(op string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.losses, op)
	} else {
		s.losses[op] = err
	}
}

// on runs fn once, at the next trail entry named at: "Op" runs it before the call
// applies and "Op:done" after it. fn runs on the caller's goroutine.
func (s *hostStore) on(at string, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hooks[at] = fn
}

// delayClaim makes the next claim fail without applying. The returned func then
// applies it, as a store does with a request that arrives late.
func (s *hostStore) delayClaim() (arrive func() error) {
	late := new(func() error)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delayed = late
	return func() error { return (*late)() }
}

// mark adds at to the trail and runs its hook.
func (s *hostStore) mark(at string) {
	s.mu.Lock()
	s.trail = append(s.trail, at)
	fn := s.hooks[at]
	delete(s.hooks, at)
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *hostStore) enter(ctx context.Context, op string) (context.Context, error) {
	s.mu.Lock()
	s.calls[op]++
	g, blind, err := s.holds[op], s.blind[op], s.fails[op]
	s.mu.Unlock()
	s.mark(op)
	if err != nil {
		return ctx, err
	}
	if g == nil {
		return ctx, nil
	}
	select {
	case g.arrived <- struct{}{}:
	default:
	}
	if blind {
		<-g.release
		return context.WithoutCancel(ctx), nil
	}
	select {
	case <-g.release:
	case <-ctx.Done():
		return ctx, ctx.Err()
	}
	return ctx, nil
}

// leave ends a call of op that applied: it holds the reply at holdReply's gate and
// puts loseReply's error in *err.
func (s *hostStore) leave(op string, err *error) {
	s.mu.Lock()
	g := s.replies[op]
	s.mu.Unlock()
	if g != nil {
		select {
		case g.arrived <- struct{}{}:
		default:
		}
		<-g.release
	}
	s.mu.Lock()
	lost := s.losses[op]
	s.mu.Unlock()
	if lost != nil {
		*err = lost
	}
	s.mark(op + ":done")
}

// DeviceByNodeKey reads before it waits, so a held call returns what the store
// held when it arrived.
func (s *hostStore) DeviceByNodeKey(ctx context.Context, k protocol.NodeKey, now time.Time) (d server.Device, err error) {
	d, readErr := s.Store.DeviceByNodeKey(ctx, k, now)
	if _, err := s.enter(ctx, "DeviceByNodeKey"); err != nil {
		return server.Device{}, err
	}
	defer s.leave("DeviceByNodeKey", &err)
	return d, readErr
}

func (s *hostStore) HostOwner(ctx context.Context, label string, now time.Time) (owner server.HostOwner, err error) {
	ctx, err = s.enter(ctx, "HostOwner")
	if err != nil {
		return "", err
	}
	defer s.leave("HostOwner", &err)
	return s.backend().HostOwner(ctx, label, now)
}

func (s *hostStore) ClaimHost(ctx context.Context, h server.HostEntry, prev, owner server.HostOwner, now time.Time) (err error) {
	ctx, err = s.enter(ctx, "ClaimHost")
	if err != nil {
		return err
	}
	defer s.leave("ClaimHost", &err)
	s.mu.Lock()
	late := s.delayed
	s.delayed = nil
	s.mu.Unlock()
	if late != nil {
		*late = func() error { return s.backend().ClaimHost(context.Background(), h, prev, owner, now) }
		return server.ErrUnavailable
	}
	return s.backend().ClaimHost(ctx, h, prev, owner, now)
}

func (s *hostStore) Hosts(ctx context.Context, now time.Time) (hosts []server.HostEntry, err error) {
	ctx, err = s.enter(ctx, "Hosts")
	if err != nil {
		return nil, err
	}
	defer s.leave("Hosts", &err)
	return s.backend().Hosts(ctx, now)
}

func (s *hostStore) PutHost(ctx context.Context, h server.HostEntry, owner server.HostOwner, now time.Time) (err error) {
	ctx, err = s.enter(ctx, "PutHost")
	if err != nil {
		return err
	}
	defer s.leave("PutHost", &err)
	return s.backend().PutHost(ctx, h, owner, now)
}

func (s *hostStore) DeleteHost(ctx context.Context, label string, owner server.HostOwner) (err error) {
	ctx, err = s.enter(ctx, "DeleteHost")
	if err != nil {
		return err
	}
	defer s.leave("DeleteHost", &err)
	return s.backend().DeleteHost(ctx, label, owner)
}

func (s *hostStore) PutConfirmation(ctx context.Context, hostLabel string, owner server.HostOwner, ref server.DeviceRef, c *protocol.Confirmation, expires, now time.Time) (err error) {
	ctx, err = s.enter(ctx, "PutConfirmation")
	if err != nil {
		return err
	}
	defer s.leave("PutConfirmation", &err)
	return s.backend().PutConfirmation(ctx, hostLabel, owner, ref, c, expires, now)
}

func (s *hostStore) Confirmations(ctx context.Context, ref server.DeviceRef, now time.Time) (map[string]protocol.Confirmation, error) {
	return s.backend().Confirmations(ctx, ref, now)
}

// nopCloser is the mounted server of a fake engine.
type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// fakeEngine is a hostEngine with no sockets, so a Host's lifecycle runs under
// synctest. It records what the Host asks of it.
type fakeEngine struct {
	key       protocol.NodeKey
	disco     protocol.DiscoKey
	endpoints []netip.AddrPort

	regChanged chan struct{} // capacity 1, as the engine's
	events     chan engine.LinkEvent
	closed     chan struct{}
	closeOnce  sync.Once

	mu          sync.Mutex
	cfg         engine.Config
	opened      int
	confirms    []protocol.Confirmation
	peerSets    [][]engine.Peer
	advertised  [][]netip.AddrPort
	protocols   []string
	counters    engine.Counters
	drain       bool // Shutdown waits for its context or Close, as a drain that never ends
	closeCalls  int
	shutdownRun int
}

func newFakeEngine(n byte) *fakeEngine {
	return &fakeEngine{
		key:        node(n),
		disco:      disco(n),
		endpoints:  []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, n}), 4242)},
		regChanged: make(chan struct{}, 1),
		events:     make(chan engine.LinkEvent, 8),
		closed:     make(chan struct{}),
	}
}

func (f *fakeEngine) opener() engineOpener {
	return func(_ context.Context, cfg engine.Config) (hostEngine, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.cfg = cfg
		f.opened++
		return f, nil
	}
}

func (f *fakeEngine) config() engine.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg
}

func (f *fakeEngine) opens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opened
}

func (f *fakeEngine) setConfirmations(cs ...protocol.Confirmation) {
	f.mu.Lock()
	f.confirms = cs
	f.mu.Unlock()
}

func (f *fakeEngine) setDrain(on bool) {
	f.mu.Lock()
	f.drain = on
	f.mu.Unlock()
}

func (f *fakeEngine) lastPeers() []engine.Peer {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.peerSets) == 0 {
		return nil
	}
	return f.peerSets[len(f.peerSets)-1]
}

func (f *fakeEngine) protocolNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.protocols)
}

func (f *fakeEngine) advertisedSets() [][]netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.advertised)
}

func (f *fakeEngine) closes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closeCalls
}

func (f *fakeEngine) shutdowns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shutdownRun
}

func (f *fakeEngine) PublicKey() protocol.NodeKey { return f.key }
func (f *fakeEngine) LocalPort() uint16           { return 4242 }
func (f *fakeEngine) LocalPort6() uint16          { return 4343 }

func (f *fakeEngine) Registration() (protocol.Registration, error) {
	select {
	case <-f.closed:
		return protocol.Registration{}, net.ErrClosed
	default:
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// The real engine's Registration keeps the first MaxConfirmations by peer key.
	cs := slices.SortedFunc(slices.Values(f.confirms), func(a, b protocol.Confirmation) int { return slices.Compare(a.Peer[:], b.Peer[:]) })
	cs = cs[:min(len(cs), protocol.MaxConfirmations)]
	return protocol.Registration{NodeKey: f.key, DiscoKey: f.disco, Endpoints: slices.Clone(f.endpoints), Confirmations: cs}, nil
}

func (f *fakeEngine) RegistrationChanged() <-chan struct{}               { return f.regChanged }
func (f *fakeEngine) WatchLinks(context.Context) <-chan engine.LinkEvent { return f.events }
func (f *fakeEngine) Link(protocol.NodeKey) engine.Link                  { return engine.Link{} }

// Path reports a direct path to each peer the fake holds a confirmation for.
func (f *fakeEngine) Path(k protocol.NodeKey) engine.PathStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.confirms {
		if c.Peer == k {
			return engine.PathStatus{Class: engine.PathDirect, Endpoint: c.Endpoint}
		}
	}
	return engine.PathStatus{Class: engine.PathNone}
}

func (f *fakeEngine) Counters() engine.Counters {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counters
}

func (f *fakeEngine) SetPeers(ps []engine.Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peerSets = append(f.peerSets, slices.Clone(ps))
	return nil
}

func (f *fakeEngine) SetAdvertisedEndpoints(eps []netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.advertised = append(f.advertised, slices.Clone(eps))
	return nil
}

func (f *fakeEngine) Handle(p engine.Protocol, _ func(*engine.Conn)) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.protocols = append(f.protocols, p.Name)
	return func() {}, nil
}

func (f *fakeEngine) Shutdown(ctx context.Context) error {
	f.mu.Lock()
	f.shutdownRun++
	drain := f.drain
	f.mu.Unlock()
	if !drain {
		return f.Close()
	}
	select {
	case <-ctx.Done():
		_ = f.Close()
		return ctx.Err()
	case <-f.closed:
		return nil
	}
}

func (f *fakeEngine) Close() error {
	f.mu.Lock()
	f.closeCalls++
	f.mu.Unlock()
	f.closeOnce.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

func (f *fakeEngine) serveHTTP3(http.Handler) (io.Closer, error) { return nopCloser{}, nil }

// hostRig is a Coordination with signaling on, over a store that records a Host's
// writes. Each test starts its own Host on it.
type hostRig struct {
	t   *testing.T
	st  *hostStore
	mem server.Store // the store under st, for reads and writes that bypass it
	c   *Coordination
}

// newHostRig builds the rig. A zero ttl keeps the server's default presence TTL.
func newHostRig(t *testing.T, ttl time.Duration, regions ...protocol.Region) *hostRig {
	t.Helper()
	return newHostRigRefreshing(t, ttl, refreshInterval, regions...)
}

// newHostRigRefreshing builds the rig with the directory's refresh interval.
func newHostRigRefreshing(t *testing.T, ttl, refresh time.Duration, regions ...protocol.Region) *hostRig {
	t.Helper()
	mem := server.NewMemoryStore()
	st := newHostStore(mem)
	c, err := NewCoordination(CoordinationConfig{
		Server:    server.Options{Store: st, PresenceTTL: ttl, Regions: regions},
		Directory: server.DirectoryOptions{RefreshInterval: refresh},
		Signaling: &SignalingConfig{RevocationSweepInterval: sweepInterval},
	})
	requireNoError(t, err)
	t.Cleanup(func() { requireNoError(t, c.Close()) })
	return &hostRig{t: t, st: st, mem: mem, c: c}
}

// start starts a Host on a new fake engine and closes it when the test ends.
func (r *hostRig) start(cfg Config) (*Host, *fakeEngine) {
	r.t.Helper()
	f := newFakeEngine(200)
	h, err := start(context.Background(), r.c, cfg, f.opener())
	requireNoError(r.t, err)
	r.t.Cleanup(func() { _ = h.Close() })
	return h, f
}

// hosts reads the live host entries straight from the store.
func (r *hostRig) hosts() []server.HostEntry {
	r.t.Helper()
	hs, err := r.st.backend().Hosts(context.Background(), time.Now())
	requireNoError(r.t, err)
	return hs
}

// otherKey is the node key of the host that takeOver lists.
var otherKey = node(100)

// claimAs claims the default label for owner with another host's entry under key,
// over whatever owner the store records. It is safe in a store hook.
func (r *hostRig) claimAs(key protocol.NodeKey, owner server.HostOwner) {
	ctx := context.Background()
	records := r.st.backend()
	prev, err := records.HostOwner(ctx, defaultLabel, time.Now())
	if err != nil {
		r.t.Error(err)
	}
	e := server.HostEntry{Label: defaultLabel, NodeKey: key, DiscoKey: disco(100), PresenceExpires: time.Now().Add(time.Hour)}
	if err := records.ClaimHost(ctx, e, prev, owner, time.Now()); err != nil {
		r.t.Error(err)
	}
}

// takeOver claims the default label for another host and returns its new owner.
func (r *hostRig) takeOver() server.HostOwner {
	owner := server.NewHostOwner()
	r.claimAs(otherKey, owner)
	return owner
}

// requireOtherHost requires that the only entry is the one takeOver listed.
func (r *hostRig) requireOtherHost() {
	r.t.Helper()
	if hs := r.hosts(); len(hs) != 1 || hs[0].NodeKey != otherKey {
		r.t.Errorf("host entries = %v, want only the other host's", hs)
	}
}

// stream opens a signaling stream for p, as Serve does for an accepted
// connection.
func (r *hostRig) stream(p server.Principal) {
	r.t.Helper()
	a, b := net.Pipe()
	r.t.Cleanup(func() { _ = a.Close() })
	go func() { _ = r.c.region.Serve(context.Background(), b, p) }()
	synctest.Wait()
}

// join enrolls device n under ref, registers it, which loads it into the
// directory, and opens its signaling stream.
func (r *hostRig) join(ref server.DeviceRef, n byte) server.Principal {
	r.t.Helper()
	ctx := context.Background()
	p := principalOf(ref, n)
	_, err := r.c.Enroll(ctx, ref, p.NodeKey, policyOf(n), nil, p.Expires)
	requireNoError(r.t, err)
	requireNoError(r.t, r.c.Register(ctx, p, registrationOf(p)))
	synctest.Wait()
	r.stream(p)
	return p
}

// hasStream reports whether the region holds a signaling stream for k.
func (r *hostRig) hasStream(k protocol.NodeKey) bool {
	return slices.Contains(r.c.region.StreamKeys(), k)
}

func TestDialLocalWaitsForFirstEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		g := r.st.hold("ClaimHost", false)
		f := newFakeEngine(200)
		type result struct {
			h   *Host
			err error
		}
		started := make(chan result, 1)
		go func() {
			h, err := start(context.Background(), r.c, Config{}, f.opener())
			started <- result{h, err}
		}()
		var res result
		collected := false
		collect := func() {
			if !collected {
				collected = true
				res = <-started
			}
		}
		// However the test ends, the gate opens and the Host Start made stops.
		t.Cleanup(func() {
			g.open()
			collect()
			if res.h != nil {
				_ = res.h.Close()
			}
		})
		synctest.Wait()
		select {
		case <-g.arrived:
		default:
			t.Fatal("Start never reached its first claim")
		}
		dial := f.config().Signaling.Dial
		dialed := make(chan error, 1)
		go func() {
			conn, err := dial(context.Background(), "")
			if conn != nil {
				_ = conn.Close()
			}
			dialed <- err
		}()
		synctest.Wait()
		select {
		case err := <-dialed:
			t.Fatalf("DialLocal returned (%v) before the first claim finished", err)
		default:
		}
		g.open()
		synctest.Wait()
		collect()
		requireNoError(t, res.err)
		select {
		case err := <-dialed:
			requireNoError(t, err)
		default:
			t.Fatal("DialLocal is still blocked after the first claim succeeded")
		}
	})
}

func TestStartClearsPredecessor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRig(t, hostTTL)
		ref := deviceRef("phone")
		p := principalOf(ref, 1)
		_, err := r.c.Enroll(ctx, ref, p.NodeKey, policyOf(1), nil, p.Expires)
		requireNoError(t, err)
		now := time.Now()
		old := server.HostEntry{Label: defaultLabel, NodeKey: node(100), DiscoKey: disco(100), Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.100:4242")}, PresenceExpires: now.Add(time.Hour)}
		oldOwner := server.NewHostOwner()
		requireNoError(t, r.mem.ClaimHost(ctx, old, "", oldOwner, now))
		conf := protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: netip.MustParseAddrPort("192.0.2.1:1234")}
		requireNoError(t, r.mem.PutConfirmation(ctx, defaultLabel, oldOwner, ref, &conf, now.Add(time.Hour), now))
		r.c.ReloadLocal(ctx, old.NodeKey)
		if _, ok := r.c.LookupLocal(ctx, old.NodeKey); !ok {
			t.Fatal("the predecessor's host entry is not in the directory before Start")
		}

		h, _ := r.start(Config{})

		tr := r.st.trace()
		owner, claim := slices.Index(tr, "HostOwner"), slices.Index(tr, "ClaimHost")
		if owner < 0 || claim < owner || slices.Contains(tr, "DeleteHost") || slices.Contains(tr, "PutHost") {
			t.Fatalf("Start did not replace the previous host entry with one claim: %v", tr)
		}
		hosts := r.hosts()
		if len(hosts) != 1 || hosts[0].NodeKey != h.Status().NodeKey {
			t.Fatalf("host entries = %v, want only this Host's", hosts)
		}
		cs, err := r.mem.Confirmations(ctx, ref, time.Now())
		requireNoError(t, err)
		if _, held := cs[defaultLabel]; held {
			t.Fatal("the previous host's confirmation of the device is still stored")
		}
		if _, ok := r.c.LookupLocal(ctx, old.NodeKey); ok {
			t.Fatal("the predecessor's key is still in the directory")
		}
	})
}

// A device may take the key while the Host's entry is lapsed. The next
// publication takes it back, and this process drops the device without waiting
// for a directory refresh, which the rig puts out of reach.
func TestRepublishDisplacesDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRigRefreshing(t, hostTTL, time.Hour)
		h, _ := r.start(Config{})
		key := h.Status().NodeKey
		r.st.failWith("PutHost", server.ErrUnavailable)
		time.Sleep(hostTTL + time.Second)
		synctest.Wait()

		p := r.join(deviceRef("phone"), key[31])
		if e, ok := r.c.LookupLocal(ctx, key); !ok || e.IsHost || !r.hasStream(key) {
			t.Fatalf("setup: entry = %+v, %v, stream %v; want the device with a stream", e, ok, r.hasStream(key))
		}

		r.st.failWith("PutHost", nil)
		time.Sleep(hostTTL / 3)
		synctest.Wait()

		if _, err := r.mem.Device(ctx, p.Ref, time.Now()); !errors.Is(err, server.ErrNotFound) {
			t.Fatalf("Device = %v, want the device displaced", err)
		}
		if r.hasStream(key) {
			t.Error("the displaced device's signaling stream is still open")
		}
		r.c.LookupLocal(ctx, key) // a miss starts the read
		synctest.Wait()
		if e, ok := r.c.LookupLocal(ctx, key); !ok || !e.IsHost {
			t.Fatalf("entry = %+v, %v; want the Host", e, ok)
		}

		// A further publication finds the Host cached: it reads no key and the
		// entry stays in place.
		reads := r.st.count("DeviceByNodeKey")
		requireNoError(t, h.putHost(ctx))
		if e, ok := r.c.LookupLocal(ctx, key); !ok || !e.IsHost {
			t.Fatalf("a publication hid the cached Host: entry = %+v, %v", e, ok)
		}
		synctest.Wait()
		if n := r.st.count("DeviceByNodeKey") - reads; n != 0 {
			t.Fatalf("a publication of a cached Host read the key %d times", n)
		}
	})
}

// A directory read that saw the device before the Host's publication lands after
// it. The directory must not keep the device, and a lookup that waits on the read,
// as the Host's own signaling admission does, gets the Host.
func TestPublicationOvertakesDeviceRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRigRefreshing(t, hostTTL, time.Hour)
		h, _ := r.start(Config{})
		key := h.Status().NodeKey
		// An expired write removes the entry and keeps the Host's claim on the label.
		requireNoError(t, r.mem.PutHost(ctx, server.HostEntry{Label: defaultLabel, PresenceExpires: time.Now()}, h.owner, time.Now()))
		p := principalOf(deviceRef("phone"), key[31])
		_, err := r.c.Enroll(ctx, p.Ref, p.NodeKey, policyOf(key[31]), nil, p.Expires)
		requireNoError(t, err)
		requireNoError(t, r.c.Register(ctx, p, registrationOf(p)))
		r.c.InvalidateLocal(key)
		synctest.Wait()

		g := r.st.hold("DeviceByNodeKey", false)
		t.Cleanup(g.open)
		type result struct {
			e   server.PeerEntry
			err error
		}
		waited := make(chan result, 1)
		go func() {
			e, err := r.c.dir.LookupWait(ctx, key)
			waited <- result{e, err}
		}()
		synctest.Wait()

		requireNoError(t, h.putHost(ctx))
		g.open()
		synctest.Wait()

		if got := <-waited; got.err != nil || !got.e.IsHost {
			t.Fatalf("the waiting lookup = %+v, %v; want the Host", got.e, got.err)
		}
		if e, ok := r.c.LookupLocal(ctx, key); !ok || !e.IsHost {
			t.Fatalf("entry = %+v, %v; want the Host", e, ok)
		}
	})
}

func TestStartUnwinds(t *testing.T) {
	t.Run("store_outage_until_context_ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newHostRig(t, hostTTL)
			r.st.failWith("ClaimHost", server.ErrUnavailable)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			f := newFakeEngine(200)
			_, err := start(ctx, r.c, Config{}, f.opener())
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Start = %v, want the context's deadline error", err)
			}
			if got := r.st.count("ClaimHost"); got < 3 {
				t.Errorf("Start tried ClaimHost %d times in 3 s, want it to retry", got)
			}
			if f.closes() == 0 || r.c.currentHost() != nil {
				t.Error("a failed Start left its engine open or its Host attached")
			}
			r.st.failWith("ClaimHost", nil)
			r.start(Config{})
		})
	})
	t.Run("closed_coordination", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newHostRig(t, hostTTL)
			requireNoError(t, r.c.Close())
			f := newFakeEngine(200)
			if _, err := start(context.Background(), r.c, Config{}, f.opener()); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Start on a closed Coordination = %v, want net.ErrClosed", err)
			}
			if f.opens() != 0 {
				t.Error("Start opened an engine on a closed Coordination")
			}
		})
	})
}

func TestStartRefusesBadConfig(t *testing.T) {
	serve := &engine.ServeConfig{}
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"invalid_label", Config{Label: "Not A Label"}},
		{"engine_signaling_set", Config{Engine: engine.Config{Signaling: &engine.Signaling{}}}},
		{"http3_without_serve", Config{HTTP3: http.NotFoundHandler()}},
		{"protocol_without_handler", Config{Engine: engine.Config{Serve: serve}, Protocols: []ProtocolBinding{{Protocol: engine.Protocol{Name: "app/1"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newHostRig(t, hostTTL)
				// The Coordination's own server reads the host entries once when it
				// starts. Let that read finish, so the count below is Start's alone.
				synctest.Wait()
				reads := func() int {
					return r.st.count("HostOwner") + r.st.count("Hosts") + r.st.count("ClaimHost") + r.st.count("PutHost") + r.st.count("DeleteHost")
				}
				before := reads()
				f := newFakeEngine(200)
				_, err := start(context.Background(), r.c, tc.cfg, f.opener())
				if !errors.Is(err, protocol.ErrInvalid) {
					t.Fatalf("Start = %v, want an error matching ErrInvalid", err)
				}
				if f.opens() != 0 || r.c.currentHost() != nil || reads() != before {
					t.Errorf("a refused Config opened an engine (%d), attached a Host or reached the store (%d calls)", f.opens(), reads()-before)
				}
			})
		})
	}
}

// TestStartDefaultsAndStatus pins what a Host with a bare Config publishes and
// reports, including the presence TTL default that Coordination repeats.
func TestStartDefaultsAndStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, 0)
		eps := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.77:9000")}
		h, f := r.start(Config{
			Origin:              "https://example.test",
			AdvertisedEndpoints: eps,
			Engine:              engine.Config{Serve: &engine.ServeConfig{}},
			Protocols:           []ProtocolBinding{{Protocol: engine.Protocol{Name: "app/1"}, Handler: func(*engine.Conn) {}}},
		})
		st := h.Status()
		if !st.Ready || st.Label != "host" || st.NodeKey != f.key || st.LocalPort != 4242 || st.LocalPort6 != 4343 || st.PublishErr != nil || st.LastPublish.IsZero() {
			t.Errorf("Status = %+v, want a ready host labeled host with the engine's key and ports", st)
		}
		hosts := r.hosts()
		if len(hosts) != 1 {
			t.Fatalf("host entries = %v, want one", hosts)
		}
		e := hosts[0]
		if e.Label != "host" || e.Origin != "https://example.test" || e.NodeKey != f.key || e.DiscoKey != f.disco || !slices.Equal(e.Endpoints, f.endpoints) {
			t.Errorf("host entry = %+v, want the label, origin and registration of the engine", e)
		}
		if got := time.Until(e.PresenceExpires); got != defaultPresenceTTL {
			t.Errorf("presence TTL = %v, want the server default %v that Coordination repeats", got, defaultPresenceTTL)
		}
		if got := f.advertisedSets(); len(got) != 1 || !slices.Equal(got[0], eps) {
			t.Errorf("advertised endpoints applied = %v, want %v once", got, eps)
		}
		if got := f.protocolNames(); !slices.Equal(got, []string{"app/1"}) {
			t.Errorf("registered protocols = %v, want [app/1]", got)
		}
		requireNoError(t, h.SetAdvertisedEndpoints(nil))
		if got := f.advertisedSets(); len(got) != 2 {
			t.Errorf("SetAdvertisedEndpoints reached the engine %d times, want 2 with Start's", len(got))
		}
	})
}

// TestPeersFollowTheDirectory ties the Host to its Coordination: the engine's
// peers are the directory's devices with the Host's home region, an Enroll that
// replaces a key removes the old one, and a Withdraw removes the last.
func TestPeersFollowTheDirectory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRig(t, hostTTL, protocol.Region{ID: 3, Code: "r3", URL: "https://example.test/signal"})
		if r.c.home != 3 {
			t.Fatalf("home region = %d, want the first listed region, 3", r.c.home)
		}
		_, f := r.start(Config{})
		ref := deviceRef("phone")
		a := r.join(ref, 1)
		peers := f.lastPeers()
		if len(peers) != 1 || peers[0].NodeKey != a.NodeKey || peers[0].HomeRegion != 3 || !slices.Equal(peers[0].Endpoints, registrationOf(a).Endpoints) {
			t.Fatalf("peers = %+v, want device A in home region 3 with its registered endpoints", peers)
		}

		b := principalOf(ref, 2)
		_, err := r.c.Enroll(ctx, ref, b.NodeKey, policyOf(2), nil, b.Expires)
		requireNoError(t, err)
		synctest.Wait()
		if got := f.lastPeers(); len(got) != 0 {
			t.Fatalf("peers after Enroll(B) = %+v, want none: A is evicted and B has not registered", got)
		}
		if r.hasStream(a.NodeKey) {
			t.Error("A's signaling stream survived Enroll(B)")
		}

		requireNoError(t, r.c.Register(ctx, b, registrationOf(b)))
		synctest.Wait()
		r.stream(b)
		if got := f.lastPeers(); len(got) != 1 || got[0].NodeKey != b.NodeKey {
			t.Fatalf("peers after B registered = %+v, want B only", got)
		}

		requireNoError(t, r.c.Withdraw(ctx, ref))
		synctest.Wait()
		if got := f.lastPeers(); len(got) != 0 {
			t.Errorf("peers after Withdraw = %+v, want none", got)
		}
		if r.hasStream(b.NodeKey) {
			t.Error("B's signaling stream survived Withdraw")
		}
	})
}

// TestShutdownDeletesAfterDrainUsesContext is the drain check: the drain uses
// Shutdown's context up, and the host entry is still deleted under its own
// timeout. The signaling streams close and the Region stays open for the next
// Host.
func TestShutdownDeletesAfterDrainUsesContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		h, f := r.start(Config{})
		a := r.join(deviceRef("phone"), 1)
		f.setDrain(true)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := h.Shutdown(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v, want the drain's deadline error", err)
		}
		if hosts := r.hosts(); len(hosts) != 0 {
			t.Fatalf("host entry still stored after Shutdown whose context the drain used up: %v", hosts)
		}
		if r.hasStream(a.NodeKey) {
			t.Error("a signaling stream survived Shutdown")
		}
		if r.c.currentHost() != nil {
			t.Error("Shutdown left the Host attached")
		}
		_, f2 := r.start(Config{})
		conn, err := f2.config().Signaling.Dial(context.Background(), "")
		requireNoError(t, err)
		_ = conn.Close()
	})
}

// TestRestartWaitsForShutdown is the overlapping-restart check: a second Start
// refuses while the first Host is still deleting its entry, and succeeds once
// Shutdown has detached.
func TestRestartWaitsForShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		h, _ := r.start(Config{})
		g := r.st.hold("DeleteHost", false)
		t.Cleanup(g.open)
		done := make(chan error, 1)
		go func() { done <- h.Shutdown(context.Background()) }()
		synctest.Wait()
		select {
		case <-g.arrived:
		default:
			t.Fatal("Shutdown never reached DeleteHost")
		}
		// The second Start runs on its own goroutine: if Shutdown had detached
		// early, it would wait on the DeleteHost the test holds, and the test must
		// report that instead of waiting with it.
		type result struct {
			h   *Host
			err error
		}
		second := make(chan result, 1)
		go func() {
			h, err := start(context.Background(), r.c, Config{}, newFakeEngine(201).opener())
			second <- result{h, err}
		}()
		synctest.Wait()
		select {
		case res := <-second:
			if res.h != nil {
				t.Cleanup(func() { _ = res.h.Close() })
			}
			if !errors.Is(res.err, errHostAttached) {
				t.Fatalf("Start during Shutdown = %v, want errHostAttached", res.err)
			}
		default:
			// Runs first at cleanup: open the gate, then stop the Host the late Start made.
			t.Cleanup(func() {
				g.open()
				synctest.Wait()
				if res := <-second; res.h != nil {
					_ = res.h.Close()
				}
			})
			t.Fatal("Start during Shutdown = (still running after Shutdown began), want errHostAttached")
		}
		if err := r.c.signalingReady(); !errors.Is(err, server.ErrUnavailable) {
			t.Errorf("signaling during Shutdown = %v, want ErrUnavailable", err)
		}
		g.open()
		synctest.Wait()
		requireNoError(t, <-done)
		r.start(Config{})
		if err := r.c.signalingReady(); err != nil {
			t.Errorf("signaling after the restart = %v, want it admitted", err)
		}
	})
}

// TestShutdownWaitsForStalledRefresh is the stalled-refresh check: a PutHost that
// the store holds when Shutdown starts must return before DeleteHost runs, and no
// host entry may remain.
func TestShutdownWaitsForStalledRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		h, _ := r.start(Config{})
		g := r.st.hold("PutHost", true)
		t.Cleanup(g.open)
		time.Sleep(hostTTL/3 + time.Second)
		synctest.Wait()
		select {
		case <-g.arrived:
		default:
			t.Fatal("the publication loop's refresh never reached PutHost")
		}
		deletes := r.st.count("DeleteHost")
		done := make(chan error, 1)
		go func() { done <- h.Shutdown(context.Background()) }()
		synctest.Wait()
		if got := r.st.count("DeleteHost") - deletes; got != 0 {
			t.Fatalf("DeleteHost ran %d times while a refresh was stalled in PutHost, want 0 until it ends", got)
		}
		g.open()
		synctest.Wait()
		requireNoError(t, <-done)
		if got := r.st.count("DeleteHost") - deletes; got != 1 {
			t.Errorf("DeleteHost ran %d times, want once", got)
		}
		if hosts := r.hosts(); len(hosts) != 0 {
			t.Errorf("the stalled refresh wrote the host entry back after the delete: %v", hosts)
		}
	})
}

// TestReadyEndsWithHostEntry covers a store outage: the Host stays ready while
// its entry is live, stops being ready once the entry has expired, and is ready
// again after one accepted write.
func TestReadyEndsWithHostEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		h, _ := r.start(Config{})
		r.st.failWith("PutHost", errors.New("store refuses writes"))
		time.Sleep(hostTTL - time.Second)
		synctest.Wait()
		if !h.Status().Ready {
			t.Error("not ready while the host entry is still live")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if h.Status().Ready || len(r.hosts()) != 0 {
			t.Errorf("Ready = %v with host entries %v after the entry's presence TTL, want neither", h.Status().Ready, r.hosts())
		}
		r.st.failWith("PutHost", nil)
		time.Sleep(hostTTL / 3) // the next retry
		synctest.Wait()
		if !h.Status().Ready {
			t.Error("not ready after the store accepted a write")
		}
	})
}

// TestConfirmationStaysLive is the steady-link check: a confirmation of a link
// that never changes still lives after three presence TTLs, because the loop
// rewrites it every third of one. The host entry is rewritten likewise.
func TestConfirmationStaysLive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRig(t, hostTTL)
		ref := deviceRef("phone")
		p := principalOf(ref, 1)
		_, err := r.c.Enroll(ctx, ref, p.NodeKey, policyOf(1), nil, p.Expires)
		requireNoError(t, err)
		f := newFakeEngine(200)
		f.setConfirmations(protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: netip.MustParseAddrPort("192.0.2.1:1234")})
		h, err := start(ctx, r.c, Config{}, f.opener())
		requireNoError(t, err)
		t.Cleanup(func() { _ = h.Close() })
		synctest.Wait()
		live := func() (confirmation, host bool) {
			cs, err := r.mem.Confirmations(ctx, ref, time.Now())
			requireNoError(t, err)
			_, confirmation = cs[defaultLabel]
			return confirmation, len(r.hosts()) == 1
		}
		for i := range 19 {
			if c, hst := live(); !c || !hst {
				t.Fatalf("after %v: confirmation live %v, host entry live %v, want both: a steady link needs no event to stay confirmed", time.Duration(i)*2*time.Second, c, hst)
			}
			time.Sleep(2 * time.Second)
		}
	})
}

// TestRenewalSurvivesEventStorm is the starvation check: a change signal or a link
// event every sixth of the presence TTL, faster than the refresh period of a
// third, must not postpone the rewrite that keeps the host entry and a steady
// link's confirmation live. Each subtest sends the events of one loop only.
func TestRenewalSurvivesEventStorm(t *testing.T) {
	storm := func(t *testing.T, fire func(f *fakeEngine, other protocol.NodeKey), want func(confirmation, host bool) bool, what string) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			r := newHostRig(t, hostTTL)
			ref := deviceRef("phone")
			p := principalOf(ref, 1)
			_, err := r.c.Enroll(ctx, ref, p.NodeKey, policyOf(1), nil, p.Expires)
			requireNoError(t, err)
			f := newFakeEngine(200)
			f.setConfirmations(protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: netip.MustParseAddrPort("192.0.2.1:1234")})
			h, err := start(ctx, r.c, Config{}, f.opener())
			requireNoError(t, err)
			t.Cleanup(func() { _ = h.Close() })
			synctest.Wait()
			for i := range 18 { // three presence TTLs
				cs, err := r.mem.Confirmations(ctx, ref, time.Now())
				requireNoError(t, err)
				_, confirmation := cs[defaultLabel]
				if host := len(r.hosts()) == 1; !want(confirmation, host) {
					t.Fatalf("after %v of events every %v: confirmation live %v, host entry live %v; %s", time.Duration(i)*hostTTL/6, hostTTL/6, confirmation, host, what)
				}
				fire(f, node(2))
				synctest.Wait()
				time.Sleep(hostTTL / 6)
			}
		})
	}
	t.Run("host_entry", func(t *testing.T) {
		storm(t, func(f *fakeEngine, _ protocol.NodeKey) {
			select {
			case f.regChanged <- struct{}{}:
			default:
			}
		}, func(_, host bool) bool { return host }, "change signals must not postpone the host entry's rewrite")
	})
	t.Run("confirmation", func(t *testing.T) {
		storm(t, func(f *fakeEngine, other protocol.NodeKey) {
			f.events <- engine.LinkEvent{Peer: other}
		}, func(confirmation, _ bool) bool { return confirmation }, "link events must not postpone the confirmation's rewrite")
	})
}

// TestConfirmationsPastTheWireLimit publishes a confirmation for every live direct
// path, though the engine's Registration carries only the first 64 by peer key: a
// 65th link is confirmed, and a lower key joining a full set of 64 clears no
// confirmation.
func TestConfirmationsPastTheWireLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRig(t, hostTTL)
		_, f := r.start(Config{})
		const devices = protocol.MaxConfirmations + 1
		refs := make([]server.DeviceRef, devices+1) // refs[k] is device k, for k in 1..devices
		for k := byte(1); k <= devices; k++ {
			// One account per device keeps the per-account enrollment cap out of the way.
			refs[k] = server.DeviceRef{Account: server.AccountID(fmt.Sprintf("acct%02d", k)), Device: "phone"}
			p := principalOf(refs[k], k)
			_, err := r.c.Enroll(ctx, refs[k], p.NodeKey, policyOf(k), nil, p.Expires)
			requireNoError(t, err)
			requireNoError(t, r.c.Register(ctx, p, registrationOf(p)))
		}
		synctest.Wait()
		confirmation := func(k byte) protocol.Confirmation {
			return protocol.Confirmation{Peer: node(k), DiscoKey: disco(k), Endpoint: netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:1234", k))}
		}
		held := func() (n int) {
			for k := byte(1); k <= devices; k++ {
				cs, err := r.mem.Confirmations(ctx, refs[k], time.Now())
				requireNoError(t, err)
				if _, ok := cs[defaultLabel]; ok {
					n++
				}
			}
			return n
		}

		// Devices 2 to 65: 64 direct links, the most a Registration holds.
		var live []protocol.Confirmation
		for k := byte(2); k <= devices; k++ {
			live = append(live, confirmation(k))
		}
		f.setConfirmations(live...)
		f.events <- engine.LinkEvent{Peer: node(2)}
		synctest.Wait()
		if got := held(); got != protocol.MaxConfirmations {
			t.Fatalf("confirmations held with 64 direct links = %d, want %d", got, protocol.MaxConfirmations)
		}

		// Device 1 gets a direct path. It sorts first, so a Registration now drops
		// device 65's confirmation; the host still confirms all 65.
		f.setConfirmations(append(live, confirmation(1))...)
		f.events <- engine.LinkEvent{Peer: node(1)}
		synctest.Wait()
		if got := held(); got != devices {
			t.Fatalf("confirmations held with 65 direct links = %d, want %d: a link past the first 64 by key must stay confirmed", got, devices)
		}
	})
}

// TestStartSkipsClaimWhenPermitEndsDuringRead holds Start's read of the host
// entries while the packet permit ends: the claim that follows the read would
// mutate the store after the permit ended, so Start must refuse it.
func TestStartSkipsClaimWhenPermitEndsDuringRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		// Let the Coordination's own first read of the host entries finish, so the
		// hold below catches Start's read and no other.
		synctest.Wait()
		var ended atomic.Bool
		open := time.Now().Add(24 * time.Hour)
		cfg := Config{Engine: engine.Config{PacketPermitDeadline: func() time.Time {
			if ended.Load() {
				return time.Now().Add(-time.Second)
			}
			return open
		}}}
		g := r.st.hold("Hosts", false)
		t.Cleanup(g.open)
		result := make(chan error, 1)
		go func() {
			h, err := start(context.Background(), r.c, cfg, newFakeEngine(200).opener())
			if h != nil {
				_ = h.Close()
			}
			result <- err
		}()
		synctest.Wait()
		select {
		case <-g.arrived:
		default:
			t.Fatal("Start never reached its read of the host entries")
		}
		ended.Store(true)
		g.open()
		synctest.Wait()
		if err := <-result; !errors.Is(err, errPermitEnded) {
			t.Fatalf("Start = %v, want errPermitEnded", err)
		}
		if claims, deletes := r.st.count("ClaimHost"), r.st.count("DeleteHost"); claims != 0 || deletes != 0 {
			t.Fatalf("Start made %d claims and %d deletes after the permit ended, want none", claims, deletes)
		}
	})
}

// TestRegistrationReachesHostWithSignalingOff registers a device on a Coordination
// whose signaling is off, where nothing else loads a device into the directory:
// the attached Host must install it as a peer at once.
func TestRegistrationReachesHostWithSignalingOff(t *testing.T) {
	for _, via := range []string{"register", "handler"} {
		t.Run(via, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				c := newCoordinationOn(t, server.NewMemoryStore(), false)
				f := newFakeEngine(200)
				h, err := start(ctx, c, Config{}, f.opener())
				requireNoError(t, err)
				t.Cleanup(func() { _ = h.Close() })
				ref := deviceRef("phone")
				p := principalOf(ref, 1)
				_, err = c.Enroll(ctx, ref, p.NodeKey, policyOf(1), nil, p.Expires)
				requireNoError(t, err)
				synctest.Wait()
				if got := f.lastPeers(); len(got) != 0 {
					t.Fatalf("peers before registration = %+v, want none", got)
				}
				if via == "register" {
					requireNoError(t, c.Register(ctx, p, registrationOf(p)))
				} else {
					body, err := json.Marshal(registrationOf(p))
					requireNoError(t, err)
					rec := httptest.NewRecorder()
					c.Handler(func(*http.Request) (server.Principal, error) { return p, nil }).
						ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/registration", bytes.NewReader(body)))
					if rec.Code != http.StatusNoContent {
						t.Fatalf("POST /registration = %d, want 204", rec.Code)
					}
				}
				synctest.Wait()
				if got := f.lastPeers(); len(got) != 1 || got[0].NodeKey != p.NodeKey {
					t.Fatalf("peers after registration = %+v, want device 1: Register must load the device into the directory", got)
				}
			})
		})
	}
}

// TestConfirmationsFollowLinkEvents publishes a confirmation when the engine
// reports a new direct path and clears it when the path goes.
func TestConfirmationsFollowLinkEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRig(t, hostTTL)
		ref := deviceRef("phone")
		p := principalOf(ref, 1)
		_, err := r.c.Enroll(ctx, ref, p.NodeKey, policyOf(1), nil, p.Expires)
		requireNoError(t, err)
		_, f := r.start(Config{})
		held := func() bool {
			cs, err := r.mem.Confirmations(ctx, ref, time.Now())
			requireNoError(t, err)
			_, ok := cs[defaultLabel]
			return ok
		}
		if held() {
			t.Fatal("a confirmation is stored before the engine has a direct path")
		}
		f.setConfirmations(protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: netip.MustParseAddrPort("192.0.2.1:1234")})
		f.events <- engine.LinkEvent{Peer: p.NodeKey, Path: engine.PathStatus{Class: engine.PathDirect}, Leased: true}
		synctest.Wait()
		if !held() {
			t.Fatal("a new direct path published no confirmation")
		}
		f.setConfirmations()
		f.events <- engine.LinkEvent{Peer: p.NodeKey, Leased: true}
		synctest.Wait()
		if held() {
			t.Fatal("a lost direct path left its confirmation stored")
		}
	})
}

// TestPermitLatch covers permit loss: the first closed read is final for the
// engine and for the Host's writes, whichever reads first, and Close leaves the
// host entry for whoever holds the label next.
func TestPermitLatch(t *testing.T) {
	for _, tc := range []struct {
		name        string
		engineFirst bool
	}{
		{"engine_reads_first", true},
		{"host_reads_first", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newHostRig(t, 0) // the 90 s default: a refresh every 30 s
				var until atomic.Pointer[time.Time]
				open := time.Now().Add(24 * time.Hour)
				until.Store(&open)
				h, f := r.start(Config{Engine: engine.Config{PacketPermitDeadline: func() time.Time { return *until.Load() }}})
				deadline := f.config().PacketPermitDeadline
				if deadline == nil {
					t.Fatal("the engine got no permit deadline")
				}
				if got := deadline(); !got.After(time.Now()) {
					t.Fatalf("the engine's deadline = %v while the permit is open, want a later instant", got)
				}
				if !h.Status().Ready {
					t.Fatal("the Host is not ready while the permit is open")
				}
				puts := r.st.count("PutHost")

				past := time.Now().Add(-time.Second)
				until.Store(&past)
				if tc.engineFirst {
					if got := deadline(); !got.IsZero() {
						t.Fatalf("the engine's deadline = %v after the permit ended, want the zero time", got)
					}
				}
				time.Sleep(31 * time.Second) // one refresh period passes
				synctest.Wait()
				future := time.Now().Add(24 * time.Hour)
				until.Store(&future)
				if got := deadline(); !got.IsZero() {
					t.Fatalf("the engine saw the permit reopen: deadline = %v after the first closed read", got)
				}
				if h.Status().Ready {
					t.Error("the Host is ready after the permit ended and the wrapped function reopened")
				}
				if got := r.st.count("PutHost"); got != puts {
					t.Errorf("the Host wrote its entry %d times after the permit ended, want none", got-puts)
				}

				deletes, shutdowns := r.st.count("DeleteHost"), f.shutdowns()
				requireNoError(t, h.Close())
				if got := r.st.count("DeleteHost"); got != deletes {
					t.Errorf("Close deleted the host entry after permit loss (%d calls)", got-deletes)
				}
				if f.shutdowns() != shutdowns || f.closes() == 0 {
					t.Errorf("Close drained the engine (%d) or never closed it (%d)", f.shutdowns()-shutdowns, f.closes())
				}
				if hosts := r.hosts(); len(hosts) != 1 {
					t.Errorf("host entries after Close = %v, want the Host's own left for its successor", hosts)
				}
				if r.c.currentHost() != nil {
					t.Error("Close left the Host attached")
				}
				r.start(Config{})
			})
		})
	}
}

// TestCloseCancelsHeldEntryRemoval lets Close cut a Shutdown whose removal of
// the host entry the store is still holding.
func TestCloseCancelsHeldEntryRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		h, _ := r.start(Config{})
		g := r.st.hold("DeleteHost", false)
		done := make(chan error, 1)
		go func() { done <- h.Shutdown(context.Background()) }()
		synctest.Wait()
		select {
		case <-g.arrived:
		default:
			t.Fatal("Shutdown is not removing the host entry")
		}
		requireNoError(t, h.Close())
		requireNoError(t, <-done)
		if hosts := r.hosts(); len(hosts) != 1 {
			t.Errorf("host entries after Close = %v, want the Host's own left for its successor", hosts)
		}
	})
}

// TestCloseEndsDrainingShutdown lets Close cut a drain that never ends.
func TestCloseEndsDrainingShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		h, f := r.start(Config{})
		deletes := r.st.count("DeleteHost")
		f.setDrain(true)
		done := make(chan error, 1)
		go func() { done <- h.Shutdown(context.Background()) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Shutdown returned (%v) although the drain never ends", err)
		default:
		}
		requireNoError(t, h.Close())
		synctest.Wait()
		requireNoError(t, <-done)
		if r.c.currentHost() != nil {
			t.Error("the Host is still attached")
		}
		if got := r.st.count("DeleteHost") - deletes; got != 0 {
			t.Errorf("the Shutdown that Close cut deleted the host entry (%d calls), want Close's promise kept: no delete", got)
		}
		if hosts := r.hosts(); len(hosts) != 1 {
			t.Errorf("host entries after Close = %v, want the Host's own left for its successor", hosts)
		}
	})
}

// TestStartAgainstAnotherClaim moves the label's owner under a starting Host.
// Start reads the owner and then the entries, so a claim between the two reads
// is seen: a live entry of another host ends Start, and a label that nobody
// holds live is claimed over the owner read last.
func TestStartAgainstAnotherClaim(t *testing.T) {
	// claimBetweenReads lets another host claim after Start's next read, whichever
	// of the two comes first.
	claimBetweenReads := func(r *hostRig) {
		claim := sync.OnceFunc(func() { r.takeOver() })
		r.st.on("HostOwner:done", claim)
		r.st.on("Hosts:done", claim)
	}
	// claimAndLeave changes the owner before the claim applies and lists nothing.
	claimAndLeave := func(r *hostRig) {
		r.st.on("ClaimHost", func() {
			if err := r.st.backend().DeleteHost(context.Background(), defaultLabel, r.takeOver()); err != nil {
				r.t.Error(err)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		setup func(r *hostRig)
	}{
		{"between_the_first_reads", claimBetweenReads},
		{"between_the_reads_after_a_refusal", func(r *hostRig) {
			claimAndLeave(r)
			r.st.on("ClaimHost:done", func() { claimBetweenReads(r) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newHostRig(t, hostTTL)
				synctest.Wait() // the Coordination's own first read of the entries
				tc.setup(r)
				h, err := start(context.Background(), r.c, Config{}, newFakeEngine(200).opener())
				if h != nil {
					t.Cleanup(func() { _ = h.Close() })
				}
				if !errors.Is(err, server.ErrStaleHost) {
					t.Fatalf("Start = %v, want ErrStaleHost: another host is live under the label", err)
				}
				r.requireOtherHost()
			})
		})
	}
	t.Run("predecessor_leaves_before_the_claim", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newHostRig(t, hostTTL)
			synctest.Wait()
			claimAndLeave(r)
			h, _ := r.start(Config{})
			if hs := r.hosts(); len(hs) != 1 || hs[0].NodeKey != h.Status().NodeKey {
				t.Errorf("host entries = %v, want only this Host's", hs)
			}
			if n := r.st.count("ClaimHost"); n != 2 {
				t.Errorf("Start claimed %d times, want 2", n)
			}
		})
	})
	t.Run("another_host_with_the_same_node_key", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newHostRig(t, hostTTL)
			synctest.Wait()
			f, other := newFakeEngine(200), server.NewHostOwner()
			r.st.on("ClaimHost", func() { r.claimAs(f.key, other) })
			h, err := start(context.Background(), r.c, Config{}, f.opener())
			if h != nil {
				t.Cleanup(func() { _ = h.Close() })
			}
			if !errors.Is(err, server.ErrStaleHost) {
				t.Fatalf("Start = %v, want ErrStaleHost: another host is live under the label", err)
			}
			if hs := r.hosts(); len(hs) != 1 || hs[0].DiscoKey != disco(100) {
				t.Errorf("host entries = %v, want only the other host's", hs)
			}
		})
	})
}

// TestStartWithItsOwnLateClaim delays Start's first claim past the refusal of its
// repeat: the store lost its records and the old host claimed the label again. A
// live entry that Start then reads may be its own, so the owner recorded after
// that read decides.
func TestStartWithItsOwnLateClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		// refused runs once the repeat was refused and the old host claimed again.
		refused func(r *hostRig, arrive func())
	}{
		{"arrives_before_the_reads", func(_ *hostRig, arrive func()) { arrive() }},
		{"arrives_between_the_reads", func(r *hostRig, arrive func()) { r.st.on("HostOwner:done", arrive) }},
		{"store_wiped_after_the_entries_read", func(r *hostRig, _ func()) { r.st.on("Hosts:done", r.st.wipe) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newHostRig(t, hostTTL)
				synctest.Wait() // the Coordination's own first read of the entries
				old := server.NewHostOwner()
				r.claimAs(otherKey, old)
				late := r.st.delayClaim()
				arrive := func() {
					if err := late(); err != nil {
						t.Error(err)
					}
				}
				r.st.on("ClaimHost:done", func() { // the delayed claim
					r.st.wipe()
					r.st.on("ClaimHost:done", func() { // its refused repeat
						r.claimAs(otherKey, old)
						tc.refused(r, arrive)
					})
				})
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				h, err := start(ctx, r.c, Config{}, newFakeEngine(200).opener())
				if err != nil {
					t.Fatalf("Start = %v, want nil: no other host holds the label", err)
				}
				t.Cleanup(func() { _ = h.Close() })
				if hs := r.hosts(); len(hs) != 1 || hs[0].NodeKey != h.Status().NodeKey || !h.Status().Ready {
					t.Errorf("host entries = %v, ready %v; want only this Host's and ready", hs, h.Status().Ready)
				}
			})
		})
	}
}

// TestStartWithALateClaim delays the store's answer to the first claim by more
// than a refresh period. The claim then no longer shows that the entry stands, so
// Start writes it once more before it is ready.
func TestStartWithALateClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		// during runs while the claim's answer is held.
		during func(r *hostRig)
		claims int
		want   error
	}{
		{"repeated_claim_writes_again", func(r *hostRig) {
			// The held answer is lost, and the repeat is answered.
			r.st.loseReply("ClaimHost", server.ErrUnavailable)
			r.st.on("ClaimHost", func() { r.st.loseReply("ClaimHost", nil) })
		}, 2, nil},
		{"wiped_store_is_claimed_again", func(r *hostRig) { r.st.wipe() }, 2, nil},
		{"successor_ends_start", func(r *hostRig) { r.takeOver() }, 1, server.ErrStaleHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newHostRig(t, hostTTL)
				g := r.st.holdReply("ClaimHost")
				t.Cleanup(g.open)
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				type result struct {
					h   *Host
					err error
				}
				started := make(chan result, 1)
				go func() {
					h, err := start(ctx, r.c, Config{}, newFakeEngine(200).opener())
					started <- result{h, err}
				}()
				time.Sleep(hostTTL/3 + time.Second)
				synctest.Wait()
				tc.during(r)
				g.open()
				res := <-started
				if res.h != nil {
					t.Cleanup(func() { _ = res.h.Close() })
				}
				if !errors.Is(res.err, tc.want) {
					t.Fatalf("Start = %v, want %v", res.err, tc.want)
				}
				if n := r.st.count("ClaimHost"); n != tc.claims {
					t.Errorf("Start claimed %d times, want %d", n, tc.claims)
				}
				if tc.want != nil {
					r.requireOtherHost()
					return
				}
				hs := r.hosts()
				if len(hs) != 1 || hs[0].NodeKey != res.h.Status().NodeKey || time.Until(hs[0].PresenceExpires) != hostTTL {
					t.Errorf("host entries = %v, want this Host's, written for a full presence TTL", hs)
				}
				if !res.h.Status().Ready {
					t.Error("the Host is not ready")
				}
			})
		})
	}
}

// TestFailedStartRemovesItsEntry loses the answer of every claim: the store
// applies them, so the failed Start must remove the entry it left.
func TestFailedStartRemovesItsEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newHostRig(t, hostTTL)
		r.st.loseReply("ClaimHost", server.ErrUnavailable)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := start(ctx, r.c, Config{}, newFakeEngine(200).opener())
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Start = %v, want the context's deadline error", err)
		}
		if hs := r.hosts(); len(hs) != 0 {
			t.Fatalf("host entries after a failed Start = %v, want none", hs)
		}
		r.st.loseReply("ClaimHost", nil)
		r.start(Config{})
	})
}

// TestReplacedHost covers a Host whose label another host claimed: it stops
// publishing for good and keeps serving its connections.
func TestReplacedHost(t *testing.T) {
	// replacedRig starts a Host with one enrolled device, whose confirmation the
	// returned func makes the Host write.
	replacedRig := func(t *testing.T) (*hostRig, *Host, *fakeEngine, func()) {
		r := newHostRig(t, hostTTL)
		p := principalOf(deviceRef("phone"), 1)
		_, err := r.c.Enroll(context.Background(), p.Ref, p.NodeKey, policyOf(1), nil, p.Expires)
		requireNoError(t, err)
		h, f := r.start(Config{})
		confirm := func() {
			f.setConfirmations(protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: netip.MustParseAddrPort("192.0.2.1:1234")})
			f.events <- engine.LinkEvent{Peer: p.NodeKey}
			synctest.Wait()
		}
		return r, h, f, confirm
	}
	requireReplaced := func(t *testing.T, h *Host) {
		t.Helper()
		h.mu.Lock()
		until, err := h.liveUntil, h.publishErr
		h.mu.Unlock()
		if !until.IsZero() || !errors.Is(err, server.ErrStaleHost) || h.Status().Ready {
			t.Errorf("liveUntil = %v, publish error = %v, ready %v; want a replaced Host", until, err, h.Status().Ready)
		}
	}

	t.Run("stops_publishing_and_keeps_serving", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, h, f, _ := replacedRig(t)
			r.takeOver()
			time.Sleep(hostTTL/3 + time.Second)
			synctest.Wait()
			requireReplaced(t, h)
			r.requireOtherHost()
			if f.closes() != 0 || f.shutdowns() != 0 {
				t.Error("a replaced Host stopped its engine")
			}

			// Not even a store that lost its records brings it back.
			r.st.wipe()
			writes := r.st.count("PutHost") + r.st.count("ClaimHost")
			time.Sleep(hostTTL)
			synctest.Wait()
			if n := r.st.count("PutHost") + r.st.count("ClaimHost") - writes; n != 0 || len(r.hosts()) != 0 {
				t.Errorf("a replaced Host wrote %d times, entries %v; want no write", n, r.hosts())
			}
			requireNoError(t, h.Shutdown(context.Background()))
			if n := r.st.count("DeleteHost"); n != 0 {
				t.Errorf("a replaced Host removed an entry %d times", n)
			}
		})
	})

	t.Run("shutdown_before_it_learns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, h, _, _ := replacedRig(t)
			r.takeOver()
			requireNoError(t, h.Shutdown(context.Background()))
			r.requireOtherHost()
		})
	})

	t.Run("late_success_changes_nothing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, h, _, confirm := replacedRig(t)
			g := r.st.holdReply("PutHost")
			t.Cleanup(g.open)
			time.Sleep(hostTTL/3 + time.Second) // a refresh applies; its answer waits
			synctest.Wait()
			r.takeOver()
			confirm()
			g.open()
			synctest.Wait()
			requireReplaced(t, h)
		})
	})

	t.Run("no_claim_after_it_learns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, h, _, confirm := replacedRig(t)
			g := r.st.hold("PutHost", true)
			t.Cleanup(g.open)
			time.Sleep(hostTTL/3 + time.Second)
			synctest.Wait()
			r.takeOver()
			confirm()
			r.st.wipe()
			// A claim reads the entries before it writes.
			calls := r.st.count("Hosts") + r.st.count("ClaimHost")
			g.open() // the held refresh finds no record of the label
			synctest.Wait()
			if n := r.st.count("Hosts") + r.st.count("ClaimHost") - calls; n != 0 {
				t.Errorf("a replaced Host made %d store calls of a claim, want none", n)
			}
			requireReplaced(t, h)
		})
	})

	// A refusal that a claim of this Host has overtaken marks nothing: the store
	// lost its records, and the claim recorded this Host again.
	requireListed := func(t *testing.T, r *hostRig, h *Host) {
		t.Helper()
		if hs := r.hosts(); len(hs) != 1 || hs[0].NodeKey != h.Status().NodeKey || !h.Status().Ready {
			t.Errorf("host entries = %v, ready %v; want this Host listed and ready", hs, h.Status().Ready)
		}
	}

	t.Run("refusal_older_than_its_claim", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, h, _, confirm := replacedRig(t)
			r.takeOver()
			g := r.st.holdReply("PutConfirmation")
			t.Cleanup(g.open)
			confirm() // refused for the other owner; the answer waits
			r.st.wipe()
			time.Sleep(hostTTL/3 + time.Second) // the refresh finds no record and claims
			synctest.Wait()
			g.open()
			synctest.Wait()
			requireListed(t, r, h)
		})
	})

	t.Run("refusal_while_its_claim_is_under_way", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, h, _, confirm := replacedRig(t)
			r.st.wipe()
			g := r.st.hold("ClaimHost", true)
			t.Cleanup(g.open)
			time.Sleep(hostTTL/3 + time.Second) // the refresh finds no record; its claim waits
			synctest.Wait()
			r.takeOver()
			confirm() // refused for the other owner
			r.st.wipe()
			g.open() // the claim lands
			synctest.Wait()
			requireListed(t, r, h)
		})
	})
}

// TestWipedStoreListsHostAgain loses the store's records under a running Host.
// The refused confirmation makes it claim its label again at once, though its
// entry did not change.
func TestWipedStoreListsHostAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		r := newHostRig(t, hostTTL)
		p := principalOf(deviceRef("phone"), 1)
		_, err := r.c.Enroll(ctx, p.Ref, p.NodeKey, policyOf(1), nil, p.Expires)
		requireNoError(t, err)
		h, f := r.start(Config{})
		time.Sleep(hostTTL/3 + time.Second) // the loop has now written the entry itself
		synctest.Wait()

		r.st.wipe()
		f.setConfirmations(protocol.Confirmation{Peer: p.NodeKey, DiscoKey: disco(1), Endpoint: netip.MustParseAddrPort("192.0.2.1:1234")})
		f.events <- engine.LinkEvent{Peer: p.NodeKey}
		synctest.Wait()
		if hs := r.hosts(); len(hs) != 1 || hs[0].NodeKey != h.Status().NodeKey {
			t.Fatalf("host entries after the refused confirmation = %v, want the Host's again", hs)
		}
		time.Sleep(hostTTL / 3) // the confirmation's retry
		synctest.Wait()
		cs, err := r.st.backend().Confirmations(ctx, p.Ref, time.Now())
		requireNoError(t, err)
		if _, ok := cs[defaultLabel]; !ok || !h.Status().Ready {
			t.Errorf("confirmation listed %v, ready %v; want both", ok, h.Status().Ready)
		}
	})
}
