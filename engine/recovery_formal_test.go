package engine

// Two engines on an in-memory UDP network, in a testing/synctest bubble. Each
// engine sits behind a NAT whose mapping a run can move without telling either
// side, and a run can cut the two engines from each other while both still
// reach the STUN server and signaling. TestPathRecoveryUnderFaults requires the
// direct path back after the faults stop. TestPathRecoveryTrace records what
// one run showed for formal/path_recovery to accept.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/stun/stuntest"
)

const (
	recoveryNetLatency = 10 * time.Millisecond
	// recoveryNetBound is how long after the faults stop both paths must be
	// direct again. A moved mapping is learned from a STUN answer at most 27 s
	// old, and a CallMeMaybe that carries it is repeated every 5 s.
	recoveryNetBound = 60 * time.Second
	// recoveryNetStep is how often a run looks at the two paths.
	recoveryNetStep = 10 * time.Millisecond
)

// recoveryNet delivers a datagram one latency after it is sent.
type recoveryNet struct {
	mu    sync.Mutex
	hosts map[netip.Addr]*recoveryHost
	cut   bool // the two engines' hosts cannot reach each other
}

// recoveryHost is one machine. Its NAT shows a socket's port as that port plus
// shift.
type recoveryHost struct {
	net    *recoveryNet
	ip     netip.Addr
	engine bool

	// Guarded by net.mu.
	shift int
	next  uint16
	socks map[uint16]*recoverySocket
}

func (n *recoveryNet) host(ip string, engine bool) *recoveryHost {
	h := &recoveryHost{net: n, ip: netip.MustParseAddr(ip), engine: engine, next: 40000,
		socks: map[uint16]*recoverySocket{}}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hosts[h.ip] = h
	return h
}

// mapped is the address the rest of the network sees for h's socket on port.
func (h *recoveryHost) mapped(port uint16) netip.AddrPort {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	return netip.AddrPortFrom(h.ip, uint16(int(port)+h.shift))
}

// ListenPacket binds an IPv4 socket. The network has no IPv6.
func (h *recoveryHost) ListenPacket(_ context.Context, network, address string) (net.PacketConn, error) {
	if network != "udp4" {
		return nil, fmt.Errorf("test network: no %s", network)
	}
	_, text, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("test network: %w", err)
	}
	port64, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("test network: %w", err)
	}
	port := uint16(port64)
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	if port == 0 {
		for h.socks[h.next] != nil {
			h.next++
		}
		port = h.next
		h.next++
	}
	if h.socks[port] != nil {
		return nil, errors.New("test network: address in use")
	}
	s := &recoverySocket{host: h, port: port, in: make(chan recoveryDatagram, 1024),
		done: make(chan struct{}), deadlineSet: make(chan struct{})}
	h.socks[port] = s
	return s, nil
}

type recoveryDatagram struct {
	from netip.AddrPort
	data []byte
}

type recoverySocket struct {
	host *recoveryHost
	port uint16
	in   chan recoveryDatagram
	done chan struct{}
	once sync.Once

	mu          sync.Mutex
	deadline    time.Time
	deadlineSet chan struct{} // closed and replaced when deadline changes
}

func (s *recoverySocket) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	select {
	case <-s.done:
		return 0, net.ErrClosed
	default:
	}
	n := s.host.net
	n.mu.Lock()
	defer n.mu.Unlock()
	dst := n.hosts[to.Addr()]
	if dst == nil || n.cut && s.host.engine && dst.engine {
		return len(b), nil
	}
	d := recoveryDatagram{netip.AddrPortFrom(s.host.ip, uint16(int(s.port)+s.host.shift)), bytes.Clone(b)}
	time.AfterFunc(recoveryNetLatency, func() { dst.deliver(to.Port(), d) })
	return len(b), nil
}

// deliver hands d to the socket that h's NAT maps to port, if any.
func (h *recoveryHost) deliver(port uint16, d recoveryDatagram) {
	h.net.mu.Lock()
	var s *recoverySocket
	if internal := int(port) - h.shift; internal > 0 && internal <= 0xffff {
		s = h.socks[uint16(internal)]
	}
	h.net.mu.Unlock()
	if s == nil {
		return
	}
	select {
	case s.in <- d:
	default: // a full receive queue drops, as a kernel does
	}
}

func (s *recoverySocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		s.mu.Lock()
		deadline, changed := s.deadline, s.deadlineSet
		s.mu.Unlock()
		var expired <-chan time.Time
		if !deadline.IsZero() {
			if time.Until(deadline) <= 0 {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			expired = time.After(time.Until(deadline))
		}
		select {
		case d := <-s.in:
			return copy(b, d.data), d.from, nil
		case <-s.done:
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-expired:
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case <-changed:
		}
	}
}

func (s *recoverySocket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := s.ReadFromUDPAddrPort(b)
	return n, net.UDPAddrFromAddrPort(from), err
}

func (s *recoverySocket) WriteTo(b []byte, to net.Addr) (int, error) {
	u, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("test network: %T is not a UDP address", to)
	}
	return s.WriteToUDPAddrPort(b, u.AddrPort())
}

func (s *recoverySocket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: s.host.ip.AsSlice(), Port: int(s.port)}
}

func (s *recoverySocket) SetDeadline(t time.Time) error { return s.SetReadDeadline(t) }

func (*recoverySocket) SetWriteDeadline(time.Time) error { return nil }

func (s *recoverySocket) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = t
	close(s.deadlineSet)
	s.deadlineSet = make(chan struct{})
	return nil
}

func (s *recoverySocket) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.host.net.mu.Lock()
		defer s.host.net.mu.Unlock()
		delete(s.host.socks, s.port)
	})
	return nil
}

var recoveryNames = [2]string{"a", "b"}

// recoveryRig is two engines and what their paths to each other have shown.
type recoveryRig struct {
	net     *recoveryNet
	hosts   [2]*recoveryHost
	engines [2]*Engine
	saw     [2]string
	events  []string
}

// recoveryRun runs f on two engines that list each other's current address. The
// bubble's clock starts at the wall clock, past the epoch magicsock took
// outside it.
func recoveryRun(t *testing.T, f func(*testing.T, *recoveryRig)) {
	t.Helper()
	now := time.Now()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(now))
		n := &recoveryNet{hosts: map[netip.Addr]*recoveryHost{}}
		stunAddr, closeSTUN := stuntest.ServeWithPacketListener(t, n.host("203.0.113.9", false))
		t.Cleanup(closeSTUN)
		_, dial := signalingFixture(t)
		r := &recoveryRig{net: n, saw: [2]string{"down", "down"}}
		for i, ip := range [2]string{"198.51.100.1", "198.51.100.2"} {
			r.hosts[i] = n.host(ip, true)
			r.engines[i] = testEngine(t, Config{
				STUNServers:            []string{stunAddr.String()},
				TestOnlyPacketListener: r.hosts[i],
				Signaling:              &Signaling{Dial: dial},
			})
		}
		for i, e := range r.engines {
			other := r.engines[1-i]
			err := e.SetPeers([]Peer{{
				NodeKey: other.PublicKey(), DiscoKey: other.DiscoKey(),
				Endpoints: []netip.AddrPort{r.hosts[1-i].mapped(other.LocalPort())},
				Expires:   time.Now().Add(24 * time.Hour),
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
		f(t, r)
	})
}

// see is what engine i's path to the other is: the other's current address, an
// old one of it, or no direct path.
func (r *recoveryRig) see(i int) string {
	other := r.engines[1-i]
	switch s := r.engines[i].Path(other.PublicKey()); {
	case s.Class != PathDirect:
		return "down"
	case s.Endpoint == r.hosts[1-i].mapped(other.LocalPort()):
		return "cur"
	default:
		return "old"
	}
}

func (r *recoveryRig) record(event ...string) {
	for i, s := range event {
		event[i] = strconv.Quote(s)
	}
	r.events = append(r.events, "<<"+strings.Join(event, ", ")+">>")
}

// watch records each change of a path.
func (r *recoveryRig) watch() {
	for i := range r.engines {
		if s := r.see(i); s != r.saw[i] {
			r.saw[i] = s
			r.record(s, recoveryNames[i])
		}
	}
}

// pass lets d go by, watching the paths.
func (r *recoveryRig) pass(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); {
		time.Sleep(recoveryNetStep)
		r.watch()
	}
}

// await watches the paths until both show want, for no longer than
// recoveryNetBound after from.
func (r *recoveryRig) await(t *testing.T, from time.Time, want string) {
	t.Helper()
	for end := from.Add(recoveryNetBound); ; {
		r.watch()
		if r.saw[0] == want && r.saw[1] == want {
			return
		}
		if !time.Now().Before(end) {
			t.Fatalf("after %v the paths show %v, want both %q; events %v", recoveryNetBound, r.saw, want, r.events)
		}
		time.Sleep(recoveryNetStep)
	}
}

// move changes engine i's NAT mapping. The other engine's path, if it was on
// i's current address, is now on an old one: the move itself shows that, so it
// is not recorded as a change of the path.
func (r *recoveryRig) move(i int) {
	r.net.mu.Lock()
	r.hosts[i].shift += 1000
	r.net.mu.Unlock()
	if r.saw[1-i] == "cur" {
		r.saw[1-i] = "old"
	}
	r.record("rebind", recoveryNames[i])
}

func (r *recoveryRig) setCut(cut bool) {
	r.net.mu.Lock()
	r.net.cut = cut
	r.net.mu.Unlock()
	r.record(map[bool]string{true: "cut", false: "heal"}[cut])
}

// bothMoveUnseen cuts the engines apart and moves both mappings, waits for both
// paths to lapse and heals. Neither engine can then reach the other except by
// an address that only a later CallMeMaybe can tell it.
func (r *recoveryRig) bothMoveUnseen(t *testing.T) {
	t.Helper()
	r.await(t, time.Now(), "cur")
	r.setCut(true)
	r.move(0)
	r.move(1)
	r.await(t, time.Now(), "down")
	r.setCut(false)
	r.await(t, time.Now(), "cur")
}

func TestPathRecoveryUnderFaults(t *testing.T) {
	t.Run("both mappings move unseen", func(t *testing.T) {
		recoveryRun(t, func(t *testing.T, r *recoveryRig) { r.bothMoveUnseen(t) })
	})
	for seed := range uint64(4) {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			recoveryRun(t, func(t *testing.T, r *recoveryRig) {
				rng := rand.New(rand.NewPCG(seed, 1))
				r.await(t, time.Now(), "cur")
				cut := false
				for range 8 {
					switch rng.IntN(4) {
					case 0:
						cut = !cut
						r.setCut(cut)
					case 1:
						r.move(rng.IntN(2))
					default: // only time passes
					}
					r.pass(time.Duration(rng.IntN(8000)) * time.Millisecond)
				}
				r.setCut(false)
				healed := time.Now()
				// A path still on an old address lapses within its window.
				r.pass(5 * time.Second)
				r.await(t, healed, "cur")
				t.Logf("both paths direct %v after the heal", time.Since(healed))
			})
		})
	}
}

// TestPathRecoveryTrace records one run for formal/path_recovery: both paths
// come up, both engines move while cut apart, both paths lapse, and both come
// back after the heal.
func TestPathRecoveryTrace(t *testing.T) {
	dir := os.Getenv("SHUNPIKE_FORMAL_TRACES")
	if dir == "" {
		t.Skip("SHUNPIKE_FORMAL_TRACES is unset: scripts/verify-formal.sh runs this test")
	}
	const planned = 10 // TraceRecovery.cfg has the same number
	var events []string
	recoveryRun(t, func(t *testing.T, r *recoveryRig) {
		r.bothMoveUnseen(t)
		events = r.events
	})
	if len(events) != planned {
		t.Fatalf("the run showed %d events, want %d: %v", len(events), planned, events)
	}
	out := filepath.Join(dir, "TraceRecovery")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	module := "---- MODULE TraceData ----\nTrace == <<\n" + strings.Join(events, ",\n") + "\n>>\n====\n"
	if err := os.WriteFile(filepath.Join(out, "TraceData.tla"), []byte(module), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("recorded %v", events)
}
