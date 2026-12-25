package engine

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/engine/internal/quicconn"
)

func newMonitoredEngine(t *testing.T, static bool) *Engine {
	t.Helper()
	e, err := New(t.Context(), Config{PrivateKey: NodePrivateFromBytes(key.NewNode().Raw32()), StaticNetwork: static})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

// TestNetworkChangedDeliversAChange checks that NetworkChanged makes the
// engine's real monitor deliver a change to its callbacks, which is the event
// that drives the engine's own rebind. Linux reads its network state from the
// kernel, so no interface changes here.
func TestNetworkChangedDeliversAChange(t *testing.T) {
	e := newMonitoredEngine(t, false)
	changed := make(chan struct{}, 4)
	unregister := e.monitor.RegisterChangeCallback(func(*netmon.ChangeDelta) { changed <- struct{}{} })
	defer unregister()
	e.NetworkChanged()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("NetworkChanged did not deliver a change to the monitor's callbacks within 5s")
	}
}

// A change rebinds only when the default route sees it. An address that only
// another interface gains, as when a container starts, keeps the sockets and the
// direct paths, and dials the relay again: the old connection may be dead.
func TestNetworkChangeRebindsForTheDefaultRoute(t *testing.T) {
	state := func(defaultRoute string, addrs map[string]string) *netmon.State {
		s := &netmon.State{DefaultRouteInterface: defaultRoute, HaveV4: true, Interface: map[string]netmon.Interface{}, InterfaceIPs: map[string][]netip.Prefix{}}
		for name, addr := range addrs {
			s.Interface[name] = netmon.Interface{Interface: &net.Interface{Name: name, Flags: net.FlagUp}}
			s.InterfaceIPs[name] = []netip.Prefix{netip.MustParsePrefix(addr)}
		}
		return s
	}
	base := state("eth0", map[string]string{"eth0": "192.0.2.10/24"})
	withBridge := state("eth0", map[string]string{"eth0": "192.0.2.10/24", "br-new": "10.99.0.1/24"})
	for _, tt := range []struct {
		name     string
		old, new *netmon.State
		slept    time.Duration
		want     bool
	}{
		{"another interface appears", base, withBridge, 0, false},
		{"another interface goes", withBridge, base, 0, false},
		{"the default interface changes address", base, state("eth0", map[string]string{"eth0": "192.0.2.20/24"}), 0, true},
		{"the default route moves", withBridge, state("br-new", map[string]string{"eth0": "192.0.2.10/24", "br-new": "10.99.0.1/24"}), 0, true},
		{"a long sleep", base, base, time.Hour, true},
		// An Android VPN can be named the default before its interface is listed.
		{"the named default interface appears", state("tun0", map[string]string{"eth0": "192.0.2.10/24"}), state("tun0", map[string]string{"eth0": "192.0.2.10/24", "tun0": "10.99.0.1/24"}), 0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, relay := signalingFixture(t)
			dialed := make(chan struct{}, 8)
			e := testEngine(t, Config{Signaling: &Signaling{Dial: func(ctx context.Context, url string) (net.Conn, error) {
				defer func() {
					select {
					case dialed <- struct{}{}:
					default:
					}
				}()
				return relay(ctx, url)
			}}})
			relayDialed := func() {
				t.Helper()
				select {
				case <-dialed:
				case <-time.After(5 * time.Second):
					t.Fatal("the relay was not dialed within 5s")
				}
			}
			relayDialed()
			peer := key.NewNode().Public()
			e.mu.Lock()
			e.paths[peer] = directPath{}
			e.mu.Unlock()
			d, err := netmon.NewChangeDelta(tt.old, tt.new, tt.slept, false)
			if err != nil {
				t.Fatal(err)
			}
			before := quicconn.Network(e)
			e.networkChanged(tt.old, d)
			if before.Err() == nil {
				t.Error("the connections opened before the change were not left")
			}
			e.mu.RLock()
			_, kept := e.paths[peer]
			e.mu.RUnlock()
			if rebound := !kept; rebound != tt.want {
				t.Fatalf("rebound = %v, want %v", rebound, tt.want)
			}
			if !tt.want {
				relayDialed()
			}
		})
	}
}

func TestNetworkChangedIsSafeWhenIdle(t *testing.T) {
	t.Run("static", func(t *testing.T) {
		newMonitoredEngine(t, true).NetworkChanged()
	})
	t.Run("after Close", func(t *testing.T) {
		e := newMonitoredEngine(t, false)
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		e.NetworkChanged()
	})
}
