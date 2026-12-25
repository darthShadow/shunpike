package engine

import (
	"slices"

	"tailscale.com/net/netmon"
)

// networkChanged acts on d, the change from the state old. The monitor asks for
// new sockets when any interface gains or loses an address, as when a container
// starts. The UDP sockets are bound to no address, so such a change on an
// interface other than the default route's keeps them, and the caller's ReSTUN
// finds the new endpoints. A TCP connection keeps the source address it was
// opened with, so after the same change it may be dead with nothing to say so,
// and the engine replaces its relay and coordination connections. Any other
// change that asks for new sockets rebinds.
func (e *Engine) networkChanged(old *netmon.State, d *netmon.ChangeDelta) {
	if !d.RebindLikelyRequired {
		return
	}
	otherInterfaceOnly := d.InterfaceIPsChanged && old != nil &&
		!d.DefaultInterfaceChanged && !d.IsLessExpensive && !d.HasPACOrProxyConfigChanged &&
		!d.AvailableProtocolsChanged && !d.TimeJumped()
	if otherInterfaceOnly {
		name, now := d.DefaultRouteInterface, d.CurrentState()
		if old.Interface[name].IsUp() == now.Interface[name].IsUp() && slices.Equal(old.InterfaceIPs[name], now.InterfaceIPs[name]) {
			e.reconnect()
			return
		}
	}
	e.Rebind()
}

// reconnect leaves the TCP connections built on the engine and keeps the UDP
// sockets. The relay connections close, the home one dials again once the old one
// has closed and any other on its next use, and a coordination client opens new
// ones.
func (e *Engine) reconnect() {
	e.mu.Lock()
	e.renewNetworkLocked()
	e.mu.Unlock()
	// The fork's exported call that closes every relay connection. It returns no
	// error.
	_ = e.magic.DebugBreakDERPConns()
}

// NetworkChanged asks the engine's network monitor to re-read the network
// now. Callers that learn of a change before the monitor does (a platform
// callback) call it after installing the new interface state.
//
// The monitor coalesces changes that arrive close together, so a change can
// wait up to about a second for delivery to its callbacks; the engine then
// rebinds when the new state calls for it: when the default route moves or its
// interface changes, when the network gets cheaper or its proxy or IP versions
// change, or on a wake from a long sleep. For an address that only another
// interface gains or loses it keeps its sockets and replaces its relay and
// coordination connections. It is safe to call after Close, and does nothing for
// an engine with StaticNetwork, except that it always forgets a local-network
// denial (LocalNetworkDenied), since the network or the permission may differ
// now.
func (e *Engine) NetworkChanged() {
	e.magic.ClearLocalSendDenied()
	e.monitor.InjectEvent()
}

// LocalNetworkDenied reports whether the operating system denied a send to a
// local-network address since the last rebind or NetworkChanged. Android does so
// for an app that lacks its local-network permission; no other platform reports
// it. A local-network address is a private IPv4, carrier-grade NAT
// (100.64.0.0/10), unique local or link-local unicast one, or an IPv6 one inside
// a prefix of an interface that is up and is neither loopback nor a VPN's. While
// it is true the engine sends no discovery ping to a local-network candidate, so
// a host reachable only on the local network stays unreachable; other candidates
// are unaffected. A timeout or any other error never sets it.
func (e *Engine) LocalNetworkDenied() bool { return e.magic.LocalSendDenied() }
