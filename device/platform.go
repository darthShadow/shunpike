package device

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"tailscale.com/net/netmon"
)

// plat is the process-wide platform state and the clients that read it. The
// OS's switches, its network and the engine's interface getter are per
// process, not per client.
var plat = struct {
	mu      sync.Mutex
	cur     Platform
	clients map[*Client]struct{}
}{
	// Until the glue pushes a state, the app is in the foreground.
	cur:     Platform{Foreground: true},
	clients: map[*Client]struct{}{},
}

// netHooks are the process-wide network inputs that SetPlatform installs. Tests
// replace them to run the Android path on any platform.
var netHooks = struct {
	registerInterfaces func(func() ([]netmon.Interface, error))
	// setDefaultRoute is nil where the engine reads the default route itself.
	setDefaultRoute func(name string)
}{
	registerInterfaces: netmon.RegisterInterfaceGetter,
}

// interfaceSnapshot is the interface list the registered getter returns. A
// snapshot is never changed after it is stored. interfaceGetterRegistered says
// the getter is registered; plat.mu guards it.
var (
	interfaceSnapshot         atomic.Pointer[[]netmon.Interface]
	interfaceGetterRegistered bool
)

func currentPlatform() Platform {
	plat.mu.Lock()
	defer plat.mu.Unlock()
	return plat.cur
}

func registerClient(c *Client) {
	plat.mu.Lock()
	plat.clients[c] = struct{}{}
	plat.mu.Unlock()
}

func unregisterClient(c *Client) {
	plat.mu.Lock()
	delete(plat.clients, c)
	plat.mu.Unlock()
}

// SetPlatformJSON installs the platform state that the platform glue encodes
// (spec's PlatformState). Fields it omits keep their defaults: in the
// foreground, not in low power. A malformed value leaves the previous state.
func SetPlatformJSON(state string) error {
	p := Platform{Foreground: true}
	if err := json.Unmarshal([]byte(state), &p); err != nil {
		return fmt.Errorf("%w: platform state does not parse", ErrInvalid)
	}
	SetPlatform(p)
	return nil
}

// SetPlatform installs the process-wide platform state. It installs the
// interface snapshot and the default-route name first, then tells every live
// engine to read the network again, so an engine that reads the snapshot sees
// the new one. A new route epoch drops the evidence of the old one.
func SetPlatform(p Platform) {
	plat.mu.Lock()
	old := plat.cur
	plat.cur = p
	netChanged := p.RouteEpoch != old.RouteEpoch || p.DefaultRouteInterface != old.DefaultRouteInterface || !slices.EqualFunc(p.Interfaces, old.Interfaces, equalInterface)
	if netChanged && (p.Interfaces != nil || p.DefaultRouteInterface != "") {
		installInterfaces(p)
	}
	clients := make([]*Client, 0, len(plat.clients))
	for c := range plat.clients {
		clients = append(clients, c)
	}
	plat.mu.Unlock()
	for _, c := range clients {
		c.platformChanged(old, p, netChanged)
	}
}

func equalInterface(a, b Interface) bool {
	return a.Name == b.Name && a.Index == b.Index && a.MTU == b.MTU && a.Up == b.Up && slices.Equal(a.Addrs, b.Addrs)
}

// installInterfaces makes the snapshot the engine's interface list and names
// the default-route interface. The engine's monitors read the getter without a
// lock, so it is registered once, at the first snapshot, and later snapshots
// replace what it returns through an atomic pointer. Android's glue pushes the
// first one when the process starts, before any engine does.
func installInterfaces(p Platform) {
	snap := interfaceList(p.Interfaces)
	interfaceSnapshot.Store(&snap)
	if !interfaceGetterRegistered {
		interfaceGetterRegistered = true
		netHooks.registerInterfaces(func() ([]netmon.Interface, error) { return *interfaceSnapshot.Load(), nil })
	}
	if netHooks.setDefaultRoute != nil {
		netHooks.setDefaultRoute(p.DefaultRouteInterface)
	}
}

// interfaceList converts the snapshot to the engine's interface type. Every
// interface carries its own address list, so the engine never asks the OS for
// one, which Android denies to app processes.
func interfaceList(in []Interface) []netmon.Interface {
	out := make([]netmon.Interface, 0, len(in))
	for _, i := range in {
		ni := &net.Interface{Index: i.Index, MTU: i.MTU, Name: i.Name}
		if i.Up {
			ni.Flags |= net.FlagUp | net.FlagRunning
		}
		addrs := make([]net.Addr, 0, len(i.Addrs))
		for _, a := range i.Addrs {
			pfx, err := netip.ParsePrefix(a)
			if err != nil {
				continue
			}
			if pfx.Addr().IsLoopback() {
				ni.Flags |= net.FlagLoopback
			}
			addrs = append(addrs, &net.IPNet{IP: pfx.Addr().AsSlice(), Mask: net.CIDRMask(pfx.Bits(), pfx.Addr().BitLen())})
		}
		out = append(out, netmon.Interface{Interface: ni, AltAddrs: addrs})
	}
	return out
}
