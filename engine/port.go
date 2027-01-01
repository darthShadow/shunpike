package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"tailscale.com/tailcfg"
)

// ErrPortUnavailable means the requested fixed UDP port could not be bound on IPv4.
var ErrPortUnavailable = errors.New("requested UDP port unavailable")

func (e *Engine) checkPort(start bool) error {
	bound := e.LocalPort()
	e.mu.Lock()
	changed := bound != e.lastPort
	e.lastPort = bound
	drift := e.config.Port != 0 && bound != e.config.Port
	logDrift := drift && !start && !e.portDriftLogged
	if logDrift {
		e.portDriftLogged = true
	}
	e.mu.Unlock()
	if drift && start {
		return fmt.Errorf("%w: requested %d, bound %d", ErrPortUnavailable, e.config.Port, bound)
	}
	if logDrift && e.config.Logger != nil {
		e.config.Logger.Error("engine port changed", "requested", e.config.Port, "bound", bound)
	}
	if changed || logDrift {
		e.notifyRegistration()
	}
	return nil
}

func (e *Engine) endpointsUpdated(eps []tailcfg.Endpoint) {
	e.mu.Lock()
	changed := !endpointsEqual(e.endpoints, eps)
	e.endpoints = append([]tailcfg.Endpoint(nil), eps...)
	magic := e.magic
	e.mu.Unlock()
	if changed {
		e.notifyRegistration()
	}
	if magic != nil {
		_ = e.checkPort(false)
	}
}

func endpointsEqual(a, b []tailcfg.Endpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Rebind resets mappings and the direct paths, then signals port drift. A
// coordination client built on the engine then opens new connections and sends
// again a request it had in flight. An HTTP/3 transport built on the engine
// leaves the connections it opened before at its next request.
func (e *Engine) Rebind() {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.dropConfirmationsLocked()
	// Before the registration signal, so a registration it wakes is sent over a
	// new connection.
	e.renewNetworkLocked()
	e.endRebound()
	e.rebound, e.endRebound = context.WithCancel(context.Background())
	e.mu.Unlock()
	e.notifyRegistration()
	e.magic.Rebind()
	// Again after the socket rebinds, so a path, and its round trip, that
	// magicsock published on the old socket after the first drop is dropped too.
	// A path published after the rebind is dropped as well, and the next push
	// brings it back.
	e.mu.Lock()
	reconfirmed := len(e.paths) > 0
	e.dropConfirmationsLocked()
	e.resetRTTLocked()
	e.mu.Unlock()
	if reconfirmed {
		e.notifyRegistration()
	}
	_ = e.checkPort(false)
	e.magic.ReSTUN("engine-explicit-rebind")
}

// renewNetworkLocked ends the network context and starts the next one. The
// caller holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) renewNetworkLocked() {
	e.endNetwork()
	e.network, e.endNetwork = context.WithCancel(context.Background())
}

// dropConfirmationsLocked forgets every direct path the engine holds, which
// advances the epoch of each peer that had one, and the peers' leased
// confirmations.
//
// +checklocks:e.mu
func (e *Engine) dropConfirmationsLocked() {
	for k := range e.paths {
		e.writePathLocked(k, pathRemove, directPath{}, causeRebind)
	}
	for k, p := range e.peerConfig {
		p.Confirmation = nil
		e.peerConfig[k] = p
	}
}

// resetRTTLocked forgets every peer's minimum round trip: the socket changed, so
// the old minimum describes a path that is gone.
//
// +checklocks:e.mu
func (e *Engine) resetRTTLocked() {
	for k, d := range e.discovery {
		d.minRTT, d.rttAt = 0, netip.AddrPort{}
		e.discovery[k] = d
	}
}
