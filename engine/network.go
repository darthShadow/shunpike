package engine

// NetworkChanged asks the engine's network monitor to re-read the network
// now. Callers that learn of a change before the monitor does (a platform
// callback) call it after installing the new interface state.
//
// The monitor coalesces changes that arrive close together, so a change can
// wait up to about a second for delivery to its callbacks; the engine then
// rebinds when the new state calls for it. It is safe
// to call after Close, and does nothing for an engine with StaticNetwork.
func (e *Engine) NetworkChanged() { e.monitor.InjectEvent() }
