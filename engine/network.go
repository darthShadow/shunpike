package engine

// NetworkChanged asks the engine's network monitor to re-read the network
// now. Callers that learn of a change before the monitor does (a platform
// callback) call it after installing the new interface state.
//
// The monitor coalesces changes that arrive close together, so a change can
// wait up to about a second for delivery to its callbacks; the engine then
// rebinds when the new state calls for it. It is safe
// to call after Close, and does nothing for an engine with StaticNetwork,
// except that it always forgets a local-network denial (LocalNetworkDenied),
// since the network or the permission may differ now.
func (e *Engine) NetworkChanged() {
	e.magic.ClearLocalSendDenied()
	e.monitor.InjectEvent()
}

// LocalNetworkDenied reports whether the operating system denied a send to a
// local-network address (a private, unique local or link-local unicast one)
// since the last rebind or NetworkChanged. Android does so for an app that
// lacks its local-network permission; no other platform reports it. While it is true the engine sends no
// discovery ping to a local-network candidate, so a host reachable only on the
// local network stays unreachable; public candidates are unaffected. A timeout
// or any other error never sets it.
func (e *Engine) LocalNetworkDenied() bool { return e.magic.LocalSendDenied() }
