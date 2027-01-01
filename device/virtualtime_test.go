package device

// The virtual-time rig runs real engines (magicsock, quic-go, the HTTP/3
// transport) and the device Client in one testing/synctest bubble. Packets cross
// a simulated UDP network built here, and the gateway, the coordination service
// and signaling use in-memory connections, so no real socket exists in the
// bubble and time passes only when every goroutine in it is blocked. A test that
// sweeps a window in 1 ms steps costs CPU, not wall time.
//
// The tests share process-wide state (the gateway's listener hook, the
// platform), so none of them runs in parallel.

import (
	"container/heap"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"
	"tailscale.com/net/memnet"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/coordination/signaling"
	"github.com/darthShadow/shunpike/device/internal/gateway"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
	"github.com/darthShadow/shunpike/internal/testcoord"
)

// virtualTime runs f in a synctest bubble whose clock starts at the real
// wall-clock time: magicsock's monotonic clock takes its epoch at process start,
// outside the bubble, and the bubble's clock starts in 2000.
func virtualTime(t *testing.T, f func(*testing.T)) {
	t.Helper()
	now := time.Now()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(now))
		start := time.Now()
		f(t)
		t.Logf("bubble ran %v of virtual time", time.Since(start).Round(time.Millisecond))
	})
}

// ---- The simulated UDP network ----

type vpacket struct {
	from netip.AddrPort
	data []byte
}

// vfabric is a UDP network of hosts with fixed addresses and one fixed one-way
// latency. One goroutine delivers every packet in the order of its arrival time,
// and packets due at one instant in the order they were sent. A test can shape
// each direction between two addresses. The goroutine uses one timer and
// channels only, so inside a bubble it runs on the bubble's clock.
type vfabric struct {
	latency time.Duration
	wake    chan struct{} // holds one token when the next arrival moved earlier

	mu    sync.Mutex
	hosts map[netip.Addr]*vhost
	links map[vdirection]*vlink
	queue vqueue
	seq   uint64
	rng   *rand.Rand
}

type vdirection struct{ from, to netip.Addr }

// vshape is what one direction does to its packets. The zero value delivers
// every packet after the fabric's latency, in the order sent. The percentages
// run from 0 to 100.
type vshape struct {
	jitter       time.Duration // a packet takes up to this much longer, and stays in order
	reorderPct   float64       // this share takes reorderDelay longer, so later packets pass it
	reorderDelay time.Duration
	dupPct       float64 // this share arrives a second time, 1 ms later
	corruptPct   float64 // this share arrives with its last byte changed
	burstStart   uint64  // packets burstStart to burstStart+burstLen-1 are lost,
	burstLen     uint64  // counted from 0 at the call to shape
	mtu          int     // a longer datagram is lost
	// From the call to shape, the first freezeFor of each freezeEvery is a
	// freeze: the packets due in it arrive together at its end.
	freezeEvery, freezeFor time.Duration
	// dropHook, when set, loses the packets it returns true for. It runs under
	// the fabric's lock, so it must not call the fabric.
	dropHook func(src, dst netip.AddrPort, data []byte) bool
}

// vcounts is what one direction's shape did.
type vcounts struct {
	maxBatch     int // the most packets one freeze released together
	reordered    int
	duplicated   int
	corrupted    int
	burstDropped int
	jittered     int
	mtuDropped   int
	hookDropped  int
}

type vlink struct {
	shape  vshape
	since  time.Time // when shape was set
	sent   uint64    // packets sent since then
	last   time.Time // the latest arrival given to a jittered packet
	batch  int       // packets of a freeze in the delivery now being counted
	counts vcounts
}

type vdelivery struct {
	at     time.Time
	seq    uint64
	to     *vhost
	port   uint16
	p      vpacket
	frozen *vlink // the link whose freeze held the packet, or nil
}

// vqueue is a heap of deliveries, the earliest first.
type vqueue []*vdelivery

func (q vqueue) Len() int { return len(q) }

func (q vqueue) Less(i, j int) bool {
	if c := q[i].at.Compare(q[j].at); c != 0 {
		return c < 0
	}
	return q[i].seq < q[j].seq
}

func (q vqueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }

func (q *vqueue) Push(x any) { *q = append(*q, x.(*vdelivery)) }

func (q *vqueue) Pop() any {
	old := *q
	d := old[len(old)-1]
	old[len(old)-1] = nil
	*q = old[:len(old)-1]
	return d
}

func newVFabric(latency time.Duration) *vfabric {
	return &vfabric{
		latency: latency,
		wake:    make(chan struct{}, 1),
		hosts:   map[netip.Addr]*vhost{},
		links:   map[vdirection]*vlink{},
		rng:     rand.New(rand.NewPCG(1, 2)),
	}
}

func (f *vfabric) host(ip string) *vhost {
	h := &vhost{f: f, ip: netip.MustParseAddr(ip), conns: map[uint16]*vconn{}, next: 40000}
	f.mu.Lock()
	f.hosts[h.ip] = h
	f.mu.Unlock()
	return h
}

// shape sets what the direction from one address to another does from now on.
// Its counts carry over; its packet numbers and freeze periods start again.
func (f *vfabric) shape(from, to netip.Addr, s vshape) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := vdirection{from, to}
	l := f.links[d]
	if l == nil {
		l = &vlink{}
		f.links[d] = l
	}
	l.shape, l.since, l.sent = s, time.Now(), 0
}

func (f *vfabric) counts(from, to netip.Addr) vcounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l := f.links[vdirection{from, to}]; l != nil {
		return l.counts
	}
	return vcounts{}
}

func (f *vfabric) send(src, dst netip.AddrPort, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.hosts[dst.Addr().Unmap()]
	if h == nil {
		return
	}
	now := time.Now()
	d := vdelivery{at: now.Add(f.latency), to: h, port: dst.Port(), p: vpacket{from: src, data: slices.Clone(data)}}
	duplicate := false
	if l := f.links[vdirection{src.Addr(), dst.Addr().Unmap()}]; l != nil {
		s := l.shape
		if s.dropHook != nil && s.dropHook(src, dst, data) {
			l.counts.hookDropped++
			return
		}
		if s.mtu > 0 && len(data) > s.mtu {
			l.counts.mtuDropped++
			return
		}
		n := l.sent
		l.sent++
		if n >= s.burstStart && n-s.burstStart < s.burstLen {
			l.counts.burstDropped++
			return
		}
		if s.jitter > 0 {
			if extra := time.Duration(f.rng.Int64N(int64(s.jitter) + 1)); extra > 0 {
				d.at = d.at.Add(extra)
				l.counts.jittered++
			}
			if d.at.Before(l.last) {
				d.at = l.last
			}
			l.last = d.at
		}
		if f.rng.Float64()*100 < s.reorderPct {
			d.at = d.at.Add(s.reorderDelay)
			l.counts.reordered++
		}
		if f.rng.Float64()*100 < s.corruptPct && len(d.p.data) > 0 {
			d.p.data[len(d.p.data)-1] ^= 0x55
			l.counts.corrupted++
		}
		if f.rng.Float64()*100 < s.dupPct {
			duplicate = true
			l.counts.duplicated++
		}
		if s.freezeEvery > 0 {
			if into := d.at.Sub(l.since) % s.freezeEvery; into < s.freezeFor {
				d.at = d.at.Add(s.freezeFor - into)
				d.frozen = l
			}
		}
	}
	f.push(d)
	if duplicate {
		d.at = d.at.Add(time.Millisecond)
		f.push(d)
	}
}

// push queues one delivery and wakes run if it is now the next one. The caller
// holds f.mu.
func (f *vfabric) push(d vdelivery) {
	f.seq++
	d.seq = f.seq
	heap.Push(&f.queue, &d)
	if f.queue[0] != &d {
		return
	}
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// run delivers queued packets until ctx ends.
func (f *vfabric) run(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var due []*vdelivery
	for {
		f.mu.Lock()
		now := time.Now()
		due = due[:0]
		for len(f.queue) > 0 && !f.queue[0].at.After(now) {
			due = append(due, heap.Pop(&f.queue).(*vdelivery))
		}
		for _, d := range due {
			if d.frozen != nil {
				d.frozen.batch++
			}
		}
		for _, d := range due {
			if l := d.frozen; l != nil {
				l.counts.maxBatch = max(l.counts.maxBatch, l.batch)
				l.batch = 0
			}
		}
		var next <-chan time.Time
		if len(f.queue) > 0 {
			timer.Reset(f.queue[0].at.Sub(now))
			next = timer.C
		}
		f.mu.Unlock()
		for _, d := range due {
			d.to.deliver(d.port, d.p)
		}
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
		case <-next:
		}
	}
}

// vhost is one machine with one public address. Its NAT maps a socket's port to
// the same port plus shift on the way out; remap changes the shift, so the old
// external ports stop reaching it and its sockets appear at new ones.
type vhost struct {
	f  *vfabric
	ip netip.Addr

	mu    sync.Mutex
	shift int
	next  uint16
	conns map[uint16]*vconn
	// listenHook, when set, runs at the start of every bind. It may block, and an
	// error refuses the bind.
	listenHook func(network string) error
}

func (h *vhost) remap(delta int) {
	h.mu.Lock()
	h.shift += delta
	h.mu.Unlock()
}

func (h *vhost) setListenHook(f func(network string) error) {
	h.mu.Lock()
	h.listenHook = f
	h.mu.Unlock()
}

// only returns the host's one open socket.
func (h *vhost) only(t *testing.T) *vconn {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.conns) != 1 {
		t.Fatalf("host %v has %d open sockets, want 1", h.ip, len(h.conns))
	}
	for _, c := range h.conns {
		return c
	}
	return nil
}

func (h *vhost) deliver(extPort uint16, p vpacket) {
	h.mu.Lock()
	var c *vconn
	if internal := int(extPort) - h.shift; internal > 0 && internal < 1<<16 {
		c = h.conns[uint16(internal)]
	}
	h.mu.Unlock()
	if c != nil {
		c.push(p)
	}
}

// ListenPacket binds an IPv4 socket. The network has no IPv6.
func (h *vhost) ListenPacket(_ context.Context, network, address string) (net.PacketConn, error) {
	h.mu.Lock()
	hook := h.listenHook
	h.mu.Unlock()
	if hook != nil {
		if err := hook(network); err != nil {
			return nil, err
		}
	}
	if network != "udp4" {
		return nil, fmt.Errorf("virtual network: no %s", network)
	}
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if port == 0 {
		for h.conns[h.next] != nil {
			h.next++
		}
		port = uint64(h.next)
		h.next++
	}
	if h.conns[uint16(port)] != nil {
		return nil, errors.New("virtual network: address in use")
	}
	c := &vconn{h: h, port: uint16(port), in: make(chan vpacket, 4096), done: make(chan struct{}), dlWake: make(chan struct{})}
	h.conns[c.port] = c
	return c, nil
}

// vconn is one UDP socket. It is a net.PacketConn and a nettype.PacketConn.
type vconn struct {
	h    *vhost
	port uint16
	in   chan vpacket
	done chan struct{}
	once sync.Once
	// drops counts the packets lost to a full receive queue.
	drops atomic.Int64

	mu     sync.Mutex
	closed bool
	// linger keeps a reader that Close finds blocked waiting: Close frees the
	// port and refuses writes, but the reader still returns packets that reach it
	// until finish. A read racing a close can behave like this.
	linger bool
	hold   bool // inbound packets wait in held
	held   []vpacket
	rdl    time.Time
	dlWake chan struct{}
	// readNote is closed when a read next returns a packet; watchRead sets it.
	readNote chan struct{}
}

var _ nettype.PacketConn = (*vconn)(nil)

// watchRead returns a channel that closes when a reader next gets a packet from
// this socket, so a test can wait for that receipt instead of polling for it.
func (c *vconn) watchRead() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readNote = make(chan struct{})
	return c.readNote
}

func (c *vconn) noteRead() {
	c.mu.Lock()
	if c.readNote != nil {
		close(c.readNote)
		c.readNote = nil
	}
	c.mu.Unlock()
}

func (c *vconn) push(p vpacket) {
	c.mu.Lock()
	if c.hold {
		c.held = append(c.held, p)
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	select {
	case c.in <- p:
	default: // a full receive queue drops, as a kernel does
		c.drops.Add(1)
	}
}

func (c *vconn) setHold(on bool) {
	c.mu.Lock()
	c.hold = on
	c.mu.Unlock()
}

func (c *vconn) setLinger() {
	c.mu.Lock()
	c.linger = true
	c.mu.Unlock()
}

func (c *vconn) heldCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.held)
}

// discoPongLen is the wire length of a disco pong: the magic, the sender's disco
// key, the nonce, and the sealed pong (its message header and body, plus the 16
// bytes nacl box adds).
var discoPongLen = len(disco.Magic) + key.DiscoPublicRawLen + disco.NonceLen + len((&disco.Pong{}).AppendMarshal(nil)) + 16

// heldLengths summarizes the held packets as "length x count" pairs, with a
// marker on the disco ones, so a log shows what the hold kept.
func (c *vconn) heldLengths() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := map[string]int{}
	for _, p := range c.held {
		tag := "other"
		if disco.LooksLikeDiscoWrapper(p.data) {
			tag = "disco"
		}
		counts[fmt.Sprintf("%s/%d", tag, len(p.data))]++
	}
	keys := slices.Sorted(maps.Keys(counts))
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%s x%d", k, counts[k]))
	}
	return strings.Join(out, ", ")
}

// releasePong ends the hold and queues one held packet for the reader: the latest
// disco packet whose length is a pong's. The rest are dropped. It returns the
// packet's length, the number of packets held and whether it found one.
func (c *vconn) releasePong() (length, held int, ok bool) {
	c.mu.Lock()
	c.hold = false
	all := c.held
	c.held = nil
	c.mu.Unlock()
	for i := len(all) - 1; i >= 0; i-- {
		if p := all[i]; len(p.data) == discoPongLen && disco.LooksLikeDiscoWrapper(p.data) {
			select {
			case c.in <- p:
			default:
			}
			return len(p.data), len(all), true
		}
	}
	return 0, len(all), false
}

// finish wakes every reader with a closed error.
func (c *vconn) finish() { c.once.Do(func() { close(c.done) }) }

func (c *vconn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	linger := c.linger
	c.mu.Unlock()
	c.h.mu.Lock()
	if c.h.conns[c.port] == c {
		delete(c.h.conns, c.port)
	}
	c.h.mu.Unlock()
	if !linger {
		c.finish()
	}
	return nil
}

func (c *vconn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		c.mu.Lock()
		dl, wake := c.rdl, c.dlWake
		c.mu.Unlock()
		var expire <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			expire = timer.C
		}
		select {
		case p := <-c.in:
			if timer != nil {
				timer.Stop()
			}
			c.noteRead()
			return copy(b, p.data), p.from, nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-expire:
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *vconn) WriteToUDPAddrPort(b []byte, dst netip.AddrPort) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	c.h.mu.Lock()
	shift := c.h.shift
	c.h.mu.Unlock()
	src := netip.AddrPortFrom(c.h.ip, uint16(int(c.port)+shift))
	c.h.f.send(src, dst, b)
	return len(b), nil
}

func (c *vconn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromUDPAddrPort(p)
	return n, net.UDPAddrFromAddrPort(ap), err
}

func (c *vconn) WriteTo(p []byte, a net.Addr) (int, error) {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("virtual network: %T is not a UDP address", a)
	}
	return c.WriteToUDPAddrPort(p, u.AddrPort())
}

func (c *vconn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: c.h.ip.AsSlice(), Port: int(c.port)}
}

func (c *vconn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *vconn) SetWriteDeadline(time.Time) error { return nil }

func (c *vconn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	close(c.dlWake)
	c.dlWake = make(chan struct{})
	c.mu.Unlock()
	return nil
}

// ---- Engines on the simulated network ----

type vnet struct {
	f      *vfabric
	stun   netip.AddrPort
	ctx    context.Context
	cancel context.CancelFunc
}

func newVNet(t *testing.T, latency time.Duration) *vnet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	v := &vnet{f: newVFabric(latency), ctx: ctx, cancel: cancel}
	var wg sync.WaitGroup
	wg.Go(func() { v.f.run(ctx) })
	// Registered first, so it runs last: the engines and the STUN server close
	// while the network still delivers.
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	addr, closeSTUN := stuntest.ServeWithPacketListener(t, v.f.host("203.0.113.9"))
	v.stun = addr.AddrPort()
	t.Cleanup(closeSTUN)
	return v
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// virtualLogger logs engine messages when VIRTUALTIME_LOG is set.
func virtualLogger(t *testing.T) *slog.Logger {
	if os.Getenv("VIRTUALTIME_LOG") == "" {
		return nil
	}
	return slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func (v *vnet) engine(t *testing.T, h *vhost, mod func(*engine.Config)) *engine.Engine {
	t.Helper()
	cfg := engine.Config{
		PrivateKey:             engine.NodePrivateFromBytes(key.NewNode().Raw32()),
		StaticNetwork:          true,
		STUNServers:            []string{v.stun.String()},
		TestOnlyPacketListener: h,
		Logger:                 virtualLogger(t),
	}
	if mod != nil {
		mod(&cfg)
	}
	e, err := engine.New(v.ctx, cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func samePeer(a, b engine.Peer) bool {
	if a.NodeKey != b.NodeKey || a.DiscoKey != b.DiscoKey || !slices.Equal(a.Endpoints, b.Endpoints) || (a.Confirmation == nil) != (b.Confirmation == nil) {
		return false
	}
	return a.Confirmation == nil || *a.Confirmation == *b.Confirmation
}

// linkEngines does in process what a coordination service does between two
// engines: each learns the other's registered endpoints and the other's
// confirmation of it. It runs until stop.
func linkEngines(ctx context.Context, a, b *engine.Engine) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	expires := time.Now().Add(24 * time.Hour)
	last := map[*engine.Engine]engine.Peer{}
	refresh := func(self, other *engine.Engine) {
		reg, err := other.Registration()
		if err != nil {
			return
		}
		peer := engine.Peer{NodeKey: other.PublicKey(), DiscoKey: other.DiscoKey(), Expires: expires}
		for _, ep := range reg.Endpoints {
			if ep.IsValid() && ep.Port() != 0 && !ep.Addr().IsUnspecified() {
				peer.Endpoints = append(peer.Endpoints, ep)
			}
		}
		for _, c := range reg.Confirmations {
			if c.Peer == self.PublicKey() {
				peer.Confirmation = &c
			}
		}
		if prev, ok := last[self]; ok && samePeer(prev, peer) {
			return
		}
		if self.SetPeers([]engine.Peer{peer}) == nil {
			last[self] = peer
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			refresh(a, b)
			refresh(b, a)
			select {
			case <-ctx.Done():
				return
			case <-a.RegistrationChanged():
			case <-b.RegistrationChanged():
			case <-tick.C:
			}
		}
	})
	return func() {
		cancel()
		wg.Wait()
	}
}

// ---- Coordination on in-memory connections ----

// vcoordAddr is where the coordination service listens. The certificate hostTLS
// makes names host.test, so the service shares the host's name.
const vcoordAddr = "host.test:8443"

// vcoord is a real coordination server and signaling region on the bubble's clock.
// Its HTTPS listener and every signaling connection are in memory, and its
// goroutines end with the test.
type vcoord struct {
	ctx    context.Context
	srv    *server.Server
	dir    *server.Directory
	region *signaling.Region
	ln     *memnet.Listener
	roots  *x509.CertPool
	secret []byte
	// ready closes once the host's first registration is in the directory: the
	// region admits the host's signaling connection only for a host it knows.
	ready chan struct{}
}

// newVCoord starts the service; ctx ends its background loops.
func newVCoord(ctx context.Context, t *testing.T) *vcoord {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	store := server.NewMemoryStore()
	srv, err := server.New(server.Options{Store: store, LeaseDuration: 10 * time.Second, RefreshInterval: 3 * time.Second, HoldTimeout: time.Second, ReconcileInterval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	dir := server.NewDirectory(store, server.DirectoryOptions{RefreshInterval: time.Second})
	region, err := signaling.NewRegion(signaling.RegionOptions{Server: srv, Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	tc, _ := hostTLS(t)
	cert, err := x509.ParseCertificate(tc.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	vc := &vcoord{ctx: ctx, srv: srv, dir: dir, region: region, ln: memnet.Listen(vcoordAddr), roots: x509.NewCertPool(), secret: []byte("rig secret"), ready: make(chan struct{})}
	vc.roots.AddCert(cert)
	hs := &http.Server{Handler: testcoord.New(srv, region, vc.secret), TLSConfig: tc}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Run(ctx) })
	wg.Go(func() { _ = dir.Run(ctx) })
	wg.Go(func() { _ = hs.ServeTLS(vc.ln, "", "") })
	t.Cleanup(func() {
		cancel()
		_ = hs.Close()
		_ = region.Close()
		wg.Wait()
	})
	return vc
}

// dial opens a connection to the service's HTTPS listener.
func (vc *vcoord) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return vc.ln.Dial(ctx, network, addr)
}

// hostSignaling is the host engine's signaling: the region's local entry.
func (vc *vcoord) hostSignaling() *engine.Signaling {
	return &engine.Signaling{Dial: func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case <-vc.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return vc.region.DialLocal(vc.ctx)
	}}
}

// deviceSignaling is a device engine's signaling: a connection the region serves
// for the enrolled device, in place of the WebSocket the service's handler upgrades.
func (vc *vcoord) deviceSignaling(ref server.DeviceRef, self protocol.NodeKey) *engine.Signaling {
	return &engine.Signaling{Dial: func(context.Context, string) (net.Conn, error) {
		client, serverSide := memnet.NewConn("signaling", 64<<10)
		p := server.Principal{Ref: ref, NodeKey: self, Expires: time.Now().Add(time.Hour)}
		go func() { _ = vc.region.Serve(vc.ctx, serverSide, p) }()
		return client, nil
	}}
}

// serveHost does what a server that embeds the host engine does: it publishes the
// engine's registration and confirmations to the service and feeds the service's
// devices back to the engine as peers. It stops with the test.
func (vc *vcoord) serveHost(t *testing.T, hostEng *engine.Engine) {
	t.Helper()
	owner := server.NewHostOwner()
	if err := vc.srv.ClaimHost(vc.ctx, server.HostEntry{Label: "host", NodeKey: hostEng.PublicKey(), DiscoKey: hostEng.DiscoKey()}, "", owner); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(vc.ctx)
	publish := func() {
		reg, err := hostEng.Registration()
		if err != nil {
			return
		}
		_ = vc.srv.PutHost(ctx, server.HostEntry{Label: "host", NodeKey: hostEng.PublicKey(), DiscoKey: hostEng.DiscoKey(), Endpoints: reg.Endpoints}, owner)
		for _, c := range reg.Confirmations {
			_ = vc.srv.SetConfirmation(ctx, "host", owner, c)
		}
	}
	feed := func() {
		var peers []engine.Peer
		for _, p := range vc.dir.Devices() {
			peers = append(peers, engine.Peer{NodeKey: p.NodeKey, DiscoKey: p.DiscoKey, Endpoints: p.Endpoints, Expires: p.Expires})
		}
		_ = hostEng.SetPeers(peers)
	}
	publish()
	close(vc.ready)
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hostEng.RegistrationChanged():
				publish()
			case <-vc.dir.Changed():
				feed()
			case <-tick.C:
				publish()
				feed()
			}
		}
	})
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
}

// vpair is two engines, a (on 198.51.100.10) and b (on 198.51.100.20), linked.
type vpair struct {
	v      *vnet
	ha, hb *vhost
	a, b   *engine.Engine
}

func newVPair(t *testing.T, latency time.Duration, modA func(*engine.Config)) *vpair {
	t.Helper()
	v := newVNet(t, latency)
	p := &vpair{v: v, ha: v.f.host("198.51.100.10"), hb: v.f.host("198.51.100.20")}
	p.a = v.engine(t, p.ha, modA)
	p.b = v.engine(t, p.hb, nil)
	t.Cleanup(linkEngines(v.ctx, p.a, p.b))
	return p
}

// settle lets the bubble run for d of virtual time, then waits until every
// goroutine in it is blocked.
func settle(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func (p *vpair) waitDirect(t *testing.T, limit time.Duration) {
	t.Helper()
	for waited := time.Duration(0); waited < limit; waited += 50 * time.Millisecond {
		settle(50 * time.Millisecond)
		if p.a.Path(p.b.PublicKey()).Class == engine.PathDirect && p.b.Path(p.a.PublicKey()).Class == engine.PathDirect {
			t.Logf("both engines read a direct path after %v of virtual time", waited+50*time.Millisecond)
			return
		}
	}
	t.Fatalf("no direct path in both directions after %v of virtual time\na reads %+v\nb reads %+v", limit, p.a.Path(p.b.PublicKey()), p.b.Path(p.a.PublicKey()))
}

// ---- Stack inspection, to know when a goroutine has blocked on a mutex ----

func allStacks() string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return string(buf[:n])
		}
		buf = make([]byte, 2*len(buf))
	}
}

// blockedOnMutex counts the goroutines whose stack names fn and that wait on a
// sync primitive. A goroutine blocked on a mutex is not durably blocked, so
// synctest.Wait cannot tell a test that it has arrived; its stack can.
func blockedOnMutex(fn string) int {
	var n int
	for _, g := range strings.Split(allStacks(), "\n\n") {
		header, _, _ := strings.Cut(g, "\n")
		if strings.Contains(g, fn) && (strings.Contains(header, "sync.") || strings.Contains(header, "semacquire")) {
			n++
		}
	}
	return n
}

// waitBlockedOnMutex waits until a goroutine is blocked on a mutex inside fn.
func waitBlockedOnMutex(t *testing.T, fn string) {
	t.Helper()
	for range 4000 {
		if blockedOnMutex(fn) > 0 {
			return
		}
		for range 50 {
			runtime.Gosched()
		}
	}
	t.Fatalf("no goroutine blocked on a mutex inside %s\n%s", fn, allStacks())
}

// ---- Tests ----

// TestVirtualTimeDeviceFetch is the rig's feasibility bar 1: a host engine, the
// device Client with its own engine, magicsock, quic-go, the coordination client
// and service, signaling and the gateway run in one bubble. Coordination and
// signaling cross in-memory connections; the Client opens a route, a player-style
// GET crosses the gateway and the direct path, and every goroutine is gone at the
// end (synctest fails the test otherwise).
func TestVirtualTimeDeviceFetch(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		v := newVNet(t, 20*time.Millisecond)
		vc := newVCoord(v.ctx, t)
		tc, pin := hostTLS(t)
		hostEng := v.engine(t, v.f.host("198.51.100.10"), func(cfg *engine.Config) {
			cfg.Signaling = vc.hostSignaling()
			cfg.Serve = &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy()}
		})
		vc.serveHost(t, hostEng)

		mux := http.NewServeMux()
		mux.HandleFunc("/quick", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "quick") })
		h3, err := peerhttp3.NewServer(hostEng, peerhttp3.H3(), mux)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h3.Close() })

		// The gateway listens on an in-memory network.
		var current atomic.Pointer[memnet.Listener]
		restore := gateway.SetListenerForTest(func() (net.Listener, error) {
			ln := memnet.Listen("127.0.0.1:8080")
			current.Store(ln)
			return ln, nil
		})
		t.Cleanup(restore)
		player := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				ln := current.Load()
				if ln == nil {
					return nil, errors.New("the gateway is not listening")
				}
				return ln.Dial(ctx, network, addr)
			},
		}}
		t.Cleanup(player.CloseIdleConnections)

		// The Client's engine runs on the simulated network. Its coordination client
		// and signaling reach the service through in-memory connections.
		devHost := v.f.host("198.51.100.20")
		ref := server.DeviceRef{Account: "account", Device: "phone"}
		var devEng atomic.Pointer[engine.Engine]
		c, err := newClient(Config{}, clientOptions{
			tlsBase: &tls.Config{RootCAs: vc.roots, MinVersion: tls.VersionTLS12},
			budget: func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
				return context.WithTimeout(ctx, 40*time.Second)
			},
			probe: func(context.Context, *slog.Logger, []string) bool { return false },
			launch: func(ctx context.Context, a launchArgs) (session, error) {
				s, err := launchWith(ctx, a, func(cfg *engine.Config) {
					cfg.StaticNetwork = true
					cfg.Signaling = vc.deviceSignaling(ref, a.key.Public())
					cfg.TestOnlyPacketListener = devHost
					cfg.Logger = virtualLogger(t)
				})
				if err != nil {
					return nil, err
				}
				live := s.(*liveSession)
				devEng.Store(live.eng)
				return &virtualSession{liveSession: live, dial: vc.dial}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		host := Host{Available: true, Origin: "https://host.test", CoordinationURL: "https://" + vcoordAddr, NodeKey: hostEng.PublicKey(), TLSPin: pin, STUNServers: []string{v.stun.String()}}
		if err := c.SetHost(host); err != nil {
			t.Fatal(err)
		}
		c.NoteIntent(IntentCommitted)
		var req Action
		for _, a := range c.Status().Actions {
			if a.Kind == ActionCredential {
				req = a
			}
		}
		if req.RequestID == "" {
			t.Fatalf("no credential request: %+v", c.Status().Actions)
		}
		var devKey protocol.NodeKey
		if err := devKey.UnmarshalText([]byte(req.NodeKey)); err != nil {
			t.Fatal(err)
		}
		expires := time.Now().Add(time.Hour)
		if _, err := vc.srv.Enroll(vc.ctx, ref, devKey, nil, nil, expires); err != nil {
			t.Fatal(err)
		}
		hdr := http.Header{testcoord.Header: {testcoord.Sign(vc.secret, server.Principal{Ref: ref, NodeKey: devKey, Expires: expires})}}
		if err := c.SetCredential(req.RequestID, hdr, expires); err != nil {
			t.Fatal(err)
		}

		urls, err := c.openRoute(Route{ID: "fetch", Wait: true, Resources: []Resource{{Path: "/quick"}}})
		if err != nil {
			t.Fatalf("openRoute: %v", err)
		}
		resp, err := player.Get(urls[0])
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "quick" {
			t.Fatalf("GET %s: %q, %v", urls[0], body, err)
		}
		dev := devEng.Load()
		if got := hostEng.Path(dev.PublicKey()); got.Class != engine.PathDirect {
			t.Errorf("host reads %+v for the device, want a direct path", got)
		}
		if got := dev.Path(hostEng.PublicKey()); got.Class != engine.PathDirect {
			t.Errorf("device reads %+v for the host, want a direct path", got)
		}
	})
}

// virtualSession is a live session whose coordination client dials through dial.
type virtualSession struct {
	*liveSession
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (s *virtualSession) Coordinate(ctx context.Context, o coordclient.Options) error {
	o.DialContext = s.dial
	return coordclient.Run(ctx, o, s.eng)
}

// TestVirtualTimeRemapKeepsPath is the rig's cell 6 case, the bar 2 fault: a NAT
// remaps one peer's port while a direct path is up. The old address is dead from
// then on and the new one is not preferred by magicsock's betterAddr, so
// magicsock keeps the old path until its silence window ends (2.5 s after the
// last accepted pong, published as the record's ValidUntil). At that instant
// magicsock publishes a clear and pings the peer's candidates, though the rig's
// peers are idle, and switches on the first pong from the new address. Between
// those two points the path honestly reads none: no hold keeps a dead address
// published.
//
// The test pins that contract. After the remap, a reads a direct path to the
// new endpoint, and any gap without a direct path starts no earlier than the
// old record's ValidUntil and ends within 2.75 s of the last accepted pong (the
// 2.5 s window plus 250 ms of scheduling margin) plus one discovery round trip
// on the rig's link.
func TestVirtualTimeRemapKeepsPath(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		const (
			link          = 20 * time.Millisecond // one way, so a discovery round trip is 2*link
			silenceWindow = 2500 * time.Millisecond
			margin        = 250 * time.Millisecond
		)
		p := newVPair(t, link, nil)
		p.waitDirect(t, 30*time.Second)
		settle(2 * time.Second)
		bKey := p.b.PublicKey()
		before := p.a.Path(bKey)
		if before.Class != engine.PathDirect {
			t.Fatalf("before the remap a reads %+v", before)
		}
		remapped := time.Now()
		p.hb.remap(1000)
		const steps = 3000
		var none int
		var firstNone, lastNone time.Duration
		// The last accepted pong on the old address. A pong b sent before the remap
		// reaches a up to one link delay after it. a's pings still in flight are
		// lost, and a pong from the new address takes at least three link delays, so
		// the record just past one link delay holds the last old-address pong.
		var lastPong time.Time
		for i := 1; i <= steps; i++ {
			settle(time.Millisecond)
			if time.Duration(i)*time.Millisecond == link+time.Millisecond {
				for _, c := range p.a.LiveConfirmations() {
					if c.Peer == bKey {
						lastPong = c.LastPong
					}
				}
			}
			if got := p.a.Path(bKey); got.Class != engine.PathDirect {
				if none == 0 {
					firstNone = time.Duration(i) * time.Millisecond
				}
				lastNone = time.Duration(i) * time.Millisecond
				none++
			}
		}
		if lastPong.IsZero() {
			t.Fatalf("%v after the remap a had no live confirmation for b", link+time.Millisecond)
		}
		endOfOldRecord := lastPong.Add(silenceWindow).Sub(remapped) // the old record's ValidUntil, after the remap
		latestSwitch := lastPong.Add(silenceWindow + margin + 2*link).Sub(remapped)
		after := p.a.Path(bKey)
		if after.Class != engine.PathDirect || after.Endpoint == before.Endpoint {
			t.Errorf("after the remap a reads %+v, want a direct path to a new endpoint (before: %v)", after, before.Endpoint)
		}
		if none > 0 && firstNone < endOfOldRecord-time.Millisecond {
			t.Errorf("a read no direct path at +%v, before the old record's ValidUntil at +%v (%d of %d 1 ms samples had none)", firstNone, endOfOldRecord, none, steps)
		}
		if none > 0 && lastNone > latestSwitch {
			t.Errorf("a read no direct path until +%v, past the bound +%v (2.75 s after the last accepted pong plus a discovery round trip; %d of %d samples had none)", lastNone, latestSwitch, none, steps)
		}
	})
}

// TestVirtualTimeSilenceUnderTheWindowKeepsPath holds back every packet to a's
// socket for 1.7 s of virtual time, so a hears no pong for 1.7 s plus up to one
// jittered ping interval before it and one retry after it: past the 1.5 s the
// engine once allowed, under magicsock's 2.5 s silence window. Half way through, a's peer list gains an endpoint for b, as a
// coordination update does mid-session. The path must read direct at every 1 ms
// sample from the start of the silence to 2 s after it ends, on the same epoch:
// the update pings the new endpoint and leaves the working path alone.
func TestVirtualTimeSilenceUnderTheWindowKeepsPath(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		p := newVPair(t, 20*time.Millisecond, nil)
		p.waitDirect(t, 30*time.Second)
		settle(2 * time.Second)
		bKey := p.b.PublicKey()
		before := p.a.Link(bKey)
		if before.Path.Class != engine.PathDirect || before.Epoch == 0 {
			t.Fatalf("before the silence a reads %+v", before)
		}

		var samples, none int
		var firstNone time.Duration
		var elapsed time.Duration
		sample := func(d time.Duration) {
			for range int(d / time.Millisecond) {
				settle(time.Millisecond)
				elapsed += time.Millisecond
				samples++
				if p.a.Path(bKey).Class != engine.PathDirect {
					if none == 0 {
						firstNone = elapsed
					}
					none++
				}
			}
		}

		in := p.ha.only(t)
		in.setHold(true)
		sample(850 * time.Millisecond)
		if err := p.a.SetPeers([]engine.Peer{peerWithEndpoint(t, p.a, p.b, netip.MustParseAddrPort("192.0.2.77:41641"))}); err != nil {
			t.Fatalf("SetPeers with a new endpoint: %v", err)
		}
		sample(850 * time.Millisecond)
		in.setHold(false)
		sample(2 * time.Second)

		if none > 0 {
			t.Errorf("a read no direct path at %d of %d 1 ms samples (first at +%v after the silence began)", none, samples, firstNone)
		}
		if after := p.a.Link(bKey); after.Path.Class != engine.PathDirect || after.Epoch != before.Epoch {
			t.Errorf("after the silence a reads %+v, want a direct path on epoch %d", after, before.Epoch)
		}
	})
}

// peerWithEndpoint is what linkEngines hands self for other, with extra added to
// the endpoints other registered.
func peerWithEndpoint(t *testing.T, self, other *engine.Engine, extra netip.AddrPort) engine.Peer {
	t.Helper()
	reg, err := other.Registration()
	if err != nil {
		t.Fatalf("Registration: %v", err)
	}
	peer := engine.Peer{NodeKey: other.PublicKey(), DiscoKey: other.DiscoKey(), Expires: time.Now().Add(24 * time.Hour), Endpoints: []netip.AddrPort{extra}}
	for _, ep := range reg.Endpoints {
		if ep.IsValid() && ep.Port() != 0 && !ep.Addr().IsUnspecified() {
			peer.Endpoints = append(peer.Endpoints, ep)
		}
	}
	for _, c := range reg.Confirmations {
		if c.Peer == self.PublicKey() {
			peer.Confirmation = &c
		}
	}
	return peer
}

// permitGate holds one call of Config.PacketPermitDeadline made from
// Engine.IsPeer, which reads the permit while it holds the engine's read lock.
type permitGate struct {
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newPermitGate() *permitGate {
	return &permitGate{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (g *permitGate) deadline() time.Time {
	if g.armed.Load() && calledFromIsPeer() && g.armed.CompareAndSwap(true, false) {
		g.entered <- struct{}{}
		<-g.release
	}
	return time.Now().Add(240 * time.Hour)
}

func calledFromIsPeer() bool {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, "(*Engine).IsPeer") {
			return true
		}
		if !more {
			return false
		}
	}
}

// TestVirtualTimeRebindStaleRecord drives the ordering named in the charter: a
// direct-path publication that was in flight before a rebind is recorded after
// Engine.Rebind's second drop, while the rebind's IPv4 bind fails. The fork's
// Conn.Rebind must then still reset its endpoints, so a pong to a ping sent
// before the rebind is stale. After Rebind returns the engine must not report
// the pre-rebind direct path. The ordering needs these at once, and the rig
// provides each without a hook inside the engine:
//
//   - every trusted pong publishes, so the rig holds a's inbound packets for 8 s
//     of virtual time, past magicsock's 6.5 s of trust and the engine's record,
//     and then hands over one pong whose publication could revive the path;
//   - the engine's lock is held by a caller of Engine.IsPeer stopped in
//     Config.PacketPermitDeadline, so Rebind's second drop waits for the lock;
//   - the old socket's reader is still blocked in its read, as one that raced the
//     close is (vconn linger); it returns the one packet that reaches it, then
//     reads the new socket, so the rig hands it one pong, only after Rebind's
//     second drop has queued. The drop is a pending writer on the engine's
//     lock, so a publication the pong causes stores after it, whenever it
//     arrives. The test waits for the reader's receipt of the pong, which both
//     forks give, and then for the bubble to go quiet.
//
// The control case hands the pong over before the rebind starts and first checks
// that the pong does validate the path, so the late case's pong is known to
// publish.
func TestVirtualTimeRebindStaleRecord(t *testing.T) {
	for _, late := range []bool{false, true} {
		name := "control_pong_before_rebind"
		if late {
			name = "pong_after_second_drop"
		}
		t.Run(name, func(t *testing.T) {
			virtualTime(t, func(t *testing.T) { rebindStaleRecord(t, late) })
		})
	}
}

func rebindStaleRecord(t *testing.T, late bool) {
	gate := newPermitGate()
	p := newVPair(t, 20*time.Millisecond, func(c *engine.Config) { c.PacketPermitDeadline = gate.deadline })
	// A test that fails while Rebind waits in the bind hook must not leave it
	// there: Close waits for the engine's apply lock, which Rebind holds. Cleanups
	// run last-in first-out, so this one runs before the engines close.
	bindRelease := make(chan struct{})
	var releaseBind, releaseGate sync.Once
	var old *vconn
	t.Cleanup(func() {
		releaseBind.Do(func() { close(bindRelease) })
		releaseGate.Do(func() { close(gate.release) })
		if old != nil {
			old.finish()
		}
	})
	p.waitDirect(t, 30*time.Second)
	settle(2 * time.Second)
	bKey := p.b.PublicKey()
	if got := p.a.Path(bKey); got.Class != engine.PathDirect {
		t.Fatalf("before the rebind a reads %+v", got)
	}

	// a hears nothing for 8 s: its trust in the path lapses (6.5 s), while the
	// pongs to the pings of the last 5 s wait in the socket.
	old = p.ha.only(t)
	old.setHold(true)
	settle(8 * time.Second)
	if old.heldCount() == 0 {
		t.Fatal("no packet reached a's socket during the hold")
	}

	if !late {
		t.Logf("control: held packets: %s", old.heldLengths())
		size, n, found := old.releasePong()
		if !found {
			t.Fatalf("control: none of the %d held packets is a %d-byte disco pong", n, discoPongLen)
		}
		synctest.Wait()
		got := p.a.Path(bKey)
		t.Logf("control: handed 1 of %d held packets (%d bytes) over; a reads %+v", n, size, got)
		if got.Class != engine.PathDirect {
			t.Fatalf("control: the one held pong did not validate the path (a reads %+v), so the late case cannot publish", got)
		}
		p.ha.setListenHook(func(network string) error {
			if network == "udp4" {
				return errors.New("virtual network: bind refused")
			}
			return nil
		})
		p.a.Rebind()
		synctest.Wait()
		if got := p.a.Path(bKey); got.Class == engine.PathDirect {
			t.Errorf("control: after a rebind whose IPv4 bind failed, a reads %+v", got)
		}
		return
	}

	// The IPv4 bind waits at its first attempt, then every attempt fails.
	bindEntered := make(chan struct{})
	var first sync.Once
	p.ha.setListenHook(func(network string) error {
		if network != "udp4" {
			return nil
		}
		first.Do(func() {
			close(bindEntered)
			<-bindRelease
		})
		return errors.New("virtual network: bind refused")
	})
	old.setLinger()
	rebound := make(chan struct{})
	go func() {
		defer close(rebound)
		p.a.Rebind()
	}()
	<-bindEntered // Rebind's first drop is done; the old socket is closed.

	// A caller of Engine.IsPeer takes the engine's read lock and stops inside the permit.
	gate.armed.Store(true)
	isPeerDone := make(chan bool, 1)
	go func() { isPeerDone <- p.a.IsPeer(bKey) }()
	select {
	case <-gate.entered:
	case got := <-isPeerDone:
		t.Fatalf("IsPeer returned %v without reaching the permit check", got)
	}

	// The bind fails; Rebind goes on to its second drop and queues for the lock.
	releaseBind.Do(func() { close(bindRelease) })
	waitBlockedOnMutex(t, "(*Engine).Rebind")

	// The old socket's reader gets the pong. Wait for the read to return, the
	// receipt that the reader has the pong, and no further: what it does next
	// differs with the fork. Without the failed-bind reset it publishes the path
	// and queues for the engine's lock behind Rebind (a pending writer, so the
	// publication stores after the second drop); with the reset magicsock drops
	// the pong as stale and publishes nothing. The final Wait covers both.
	t.Logf("held packets: %s", old.heldLengths())
	read := old.watchRead()
	size, n, found := old.releasePong()
	if !found {
		t.Fatalf("none of the %d held packets is a %d-byte disco pong", n, discoPongLen)
	}
	<-read
	t.Logf("handed 1 of %d held packets (%d bytes) to the old socket's reader, which read it", n, size)

	releaseGate.Do(func() { close(gate.release) })
	<-rebound
	<-isPeerDone
	synctest.Wait()
	got := p.a.Path(bKey)
	old.finish()
	if got.Class == engine.PathDirect {
		t.Errorf("after Rebind returned, a reads %+v: the pre-rebind direct path, recorded after Rebind's second drop", got)
	}
}

// longHeader reports whether data is a QUIC long header packet, as every packet
// of a handshake is.
func longHeader(data []byte) bool { return len(data) > 0 && data[0]&0x80 != 0 }

// dialPair is a vpair whose a serves one protocol on maxConns connections per
// peer, zero meaning the default. accepted counts the connections a hands to
// the protocol's handler, and flight is when b's first handshake packet left.
type dialPair struct {
	*vpair
	config   engine.DialConfig
	accepted atomic.Int64
	flight   atomic.Int64
}

func newDialPair(t *testing.T, maxConns int) *dialPair {
	t.Helper()
	tc, pin := hostTLS(t)
	p := &dialPair{vpair: newVPair(t, 20*time.Millisecond, func(c *engine.Config) {
		c.Serve = &engine.ServeConfig{TLS: tc, Policy: engine.DefaultAcceptPolicy(), MaxConnsPerPeer: maxConns}
	})}
	p.config = engine.DialConfig{Protocol: engine.Protocol{Name: "dial-test"}, Pin: pin, Policy: engine.DefaultDialPolicy()}
	if _, err := p.a.Handle(p.config.Protocol, func(c *engine.Conn) {
		p.accepted.Add(1)
		<-c.Context().Done()
	}); err != nil {
		t.Fatal(err)
	}
	p.v.f.shape(p.hb.ip, p.ha.ip, vshape{dropHook: func(_, _ netip.AddrPort, data []byte) bool {
		if longHeader(data) {
			p.flight.CompareAndSwap(0, time.Now().UnixNano())
		}
		return false
	}})
	return p
}

// dialOne dials a from b and checks that a hands its handler one connection.
func (p *dialPair) dialOne(t *testing.T) {
	t.Helper()
	c, err := p.b.Dial(t.Context(), p.a.PublicKey(), p.config)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	settle(time.Second)
	if n := p.accepted.Load(); n != 1 {
		t.Errorf("a handed %d connections to the handler, want 1", n)
	}
	_ = c.Close(0, "")
}

// TestVirtualTimeDialSendsWhenThePathComesUp dials a peer whose relayed data is
// denied before the dialer has a direct path to it. Every flight sent until then
// is discarded, so the dial must send one the instant the path is recorded, not
// when QUIC's retry timer next fires.
func TestVirtualTimeDialSendsWhenThePathComesUp(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		p := newDialPair(t, 0)
		settle(0) // the engines hold each other's lease; no packet has arrived
		a := p.a.PublicKey()
		if got := p.b.Path(a); got.Class != engine.PathNone {
			t.Fatalf("before the dial b reads %+v, want no path", got)
		}
		up := make(chan time.Time, 1)
		links := p.b.WatchLinks(t.Context())
		go func() {
			for ev := range links {
				if ev.Path.Class == engine.PathDirect {
					up <- time.Now()
					return
				}
			}
		}()

		p.dialOne(t)
		if wait := time.Unix(0, p.flight.Load()).Sub(<-up); wait != 0 {
			t.Errorf("the dial's first flight left %v after the path came up, want 0s", wait)
		}
	})
}

// TestVirtualTimeDialKeepsOneHandshake dials a peer with one connection slot
// from an engine that has no direct path to it but whose magicsock still sends to
// the address it held. The first flight arrives and takes the slot, and the path
// comes up while the handshake is still running, so the dial must finish that
// handshake: the peer refuses a second one.
func TestVirtualTimeDialKeepsOneHandshake(t *testing.T) {
	virtualTime(t, func(t *testing.T) {
		p := newDialPair(t, 1)
		p.waitDirect(t, 30*time.Second)
		settle(2 * time.Second)
		p.b.Rebind() // drops the record; magicsock keeps the address, untrusted
		if got := p.b.Path(p.a.PublicKey()); got.Class != engine.PathNone {
			t.Fatalf("after the rebind b reads %+v, want no path", got)
		}
		// a's first flight is lost, so the handshake outlasts the path's return.
		start := time.Now()
		p.v.f.shape(p.ha.ip, p.hb.ip, vshape{dropHook: func(_, _ netip.AddrPort, data []byte) bool {
			return longHeader(data) && time.Since(start) < 100*time.Millisecond
		}})
		p.flight.Store(0)

		p.dialOne(t)
		if wait := time.Unix(0, p.flight.Load()).Sub(start); wait != 0 {
			t.Errorf("the dial's first flight left %v after the dial, want 0s: b held no address", wait)
		}
	})
}
