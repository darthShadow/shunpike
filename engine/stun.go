package engine

import (
	"maps"
	"net/netip"
	"slices"

	"tailscale.com/net/netcheck"
	"tailscale.com/types/opt"
)

// STUNMapping returns the engine socket's STUN result from the last netcheck
// as one sample: every public endpoint a STUN server reported, IPv4 then IPv6,
// each once and sorted, and whether the IPv4 mapping varied by destination.
//
// Unlike STUNEndpoints it keeps an endpoint seen only once. Behind a NAT that
// maps the socket differently for each destination, each STUN server usually
// answers once, so STUNEndpoints shows one endpoint while the mapping varies.
// Unlike the published endpoint list, whose cache keeps an address for minutes
// after a report stops showing it, the verdict comes from that one report.
//
// The verdict is TriUnknown until a report has two IPv4 replies. Before the
// first report, and after Close, it returns no endpoints and TriUnknown.
func (e *Engine) STUNMapping() ([]netip.AddrPort, Tri) {
	e.mu.RLock()
	closed, magic := e.closed, e.magic
	e.mu.RUnlock()
	if closed || magic == nil {
		return nil, TriUnknown
	}
	return stunMapping(magic.GetLastNetcheckReport(e.ctx))
}

func stunMapping(report *netcheck.Report) ([]netip.AddrPort, Tri) {
	if report == nil {
		return nil, TriUnknown
	}
	endpoints := slices.SortedFunc(maps.Keys(report.GlobalV4Counters), netip.AddrPort.Compare)
	endpoints = append(endpoints, slices.SortedFunc(maps.Keys(report.GlobalV6Counters), netip.AddrPort.Compare)...)
	return endpoints, tri(report.MappingVariesByDestIP)
}

// tri is b as a Tri: TriUnknown when b is unset.
func tri(b opt.Bool) Tri {
	v, ok := b.Get()
	switch {
	case !ok:
		return TriUnknown
	case v:
		return TriYes
	default:
		return TriNo
	}
}
