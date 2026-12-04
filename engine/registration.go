package engine

import (
	"net"
	"net/netip"
	"slices"

	"tailscale.com/tailcfg"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// maxRegisteredEndpoints is the most endpoints Registration and Endpoints return.
const maxRegisteredEndpoints = 64

// Endpoint is one address the engine registers, with the source that found it.
type Endpoint struct {
	Addr   netip.AddrPort
	Source EndpointSource
}

// EndpointSource names how the engine found an address.
type EndpointSource uint8

const (
	// SourceUnknown is any source this package does not name.
	SourceUnknown EndpointSource = iota
	// SourceLocal is an address of a local network interface.
	SourceLocal
	// SourceSTUN is the public address a STUN server observed.
	SourceSTUN
	// SourcePortMapped is an address a UPnP, NAT-PMP or PCP gateway mapped.
	SourcePortMapped
	// SourceSTUNLocalPort is a STUN-observed IPv4 address paired with the local fixed port.
	SourceSTUNLocalPort
	// SourceAdvertised is an address configured through SetStaticEndpoints.
	SourceAdvertised
)

// Endpoints returns the addresses Registration registers, in the same order,
// each with the source that found it, or returns net.ErrClosed.
func (e *Engine) Endpoints() ([]Endpoint, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, net.ErrClosed
	}
	capped := magicsock.CapEndpoints(e.endpoints, maxRegisteredEndpoints)
	out := make([]Endpoint, 0, len(capped))
	for _, ep := range capped {
		out = append(out, Endpoint{Addr: ep.Addr, Source: endpointSource(ep.Type)})
	}
	return out, nil
}

func endpointSource(t tailcfg.EndpointType) EndpointSource {
	switch t {
	case tailcfg.EndpointLocal:
		return SourceLocal
	case tailcfg.EndpointSTUN:
		return SourceSTUN
	case tailcfg.EndpointPortmapped:
		return SourcePortMapped
	case tailcfg.EndpointSTUN4LocalPort:
		return SourceSTUNLocalPort
	case tailcfg.EndpointExplicitConf:
		return SourceAdvertised
	}
	return SourceUnknown
}

// Registration returns at most 64 endpoints, preferring explicitly configured,
// STUN and port-mapped addresses, then IPv4, then IPv6. It includes at most 64
// live confirmations, the first by peer key, or returns net.ErrClosed.
func (e *Engine) Registration() (protocol.Registration, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return protocol.Registration{}, net.ErrClosed
	}
	r := protocol.Registration{NodeKey: e.PublicKey(), DiscoKey: e.DiscoKey(), Endpoints: []netip.AddrPort{}}
	for _, ep := range magicsock.CapEndpoints(e.endpoints, maxRegisteredEndpoints) {
		r.Endpoints = append(r.Endpoints, ep.Addr)
	}
	for k := range e.pongs {
		if c, ok := e.confirmedPongLocked(k); ok {
			r.Confirmations = append(r.Confirmations, c)
		}
	}
	slices.SortFunc(r.Confirmations, func(a, b protocol.Confirmation) int { return slices.Compare(a.Peer[:], b.Peer[:]) })
	// The wire limit is 64 confirmations; keep the first 64 by peer key.
	r.Confirmations = r.Confirmations[:min(len(r.Confirmations), 64)]
	return r, nil
}
