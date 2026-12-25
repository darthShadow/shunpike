package engine

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"tailscale.com/net/netcheck"
	"tailscale.com/types/opt"
)

// STUNReport is the engine socket's STUN result from one completed netcheck.
type STUNReport struct {
	At                  time.Time        // UTC time the netcheck finished; zero without one
	Endpoints           []netip.AddrPort // every public endpoint a STUN server reported, IPv4 then IPv6, each once and sorted
	MappingVariesByDest Tri              // IPv4 mapping variation; TriUnknown when unmeasured
}

// STUNReport returns the engine socket's STUN result from the last netcheck
// as one sample.
//
// Unlike STUNEndpoints it keeps an endpoint seen only once. netcheck stops
// retrying a STUN server once it answers, so behind a NAT that maps the socket
// differently for each destination an endpoint is often seen only once, and
// STUNEndpoints shows one endpoint while the mapping varies.
//
// MappingVariesByDest is TriYes when two IPv4 replies named different
// endpoints. It is TriNo when the replies matched and came from at least two
// destination IP addresses. Otherwise it is TriUnknown.
//
// At is when the netcheck finished. It does not show that the report belongs to
// the current socket or network: after a rebind, a port change, a lost network,
// a failed netcheck, or while periodic netchecks pause because the engine has
// no peers or is idle, the earlier report stays until a later netcheck
// completes. A netcheck that spans a rebind finishes after it and can hold
// replies to both sockets.
//
// Before the first completed netcheck, and after Close, it returns the zero
// STUNReport. A non-zero At with no Endpoints is a netcheck that learned no
// public address. STUNReport sends nothing, and the caller owns Endpoints.
func (e *Engine) STUNReport() STUNReport {
	e.mu.RLock()
	closed, magic := e.closed, e.magic
	e.mu.RUnlock()
	if closed || magic == nil {
		return STUNReport{}
	}
	return stunReport(magic.GetLastNetcheckReport(e.ctx))
}

func stunReport(report *netcheck.Report) STUNReport {
	if report == nil {
		return STUNReport{}
	}
	endpoints := slices.SortedFunc(maps.Keys(report.GlobalV4Counters), netip.AddrPort.Compare)
	endpoints = append(endpoints, slices.SortedFunc(maps.Keys(report.GlobalV6Counters), netip.AddrPort.Compare)...)
	return STUNReport{At: report.Now, Endpoints: endpoints, MappingVariesByDest: tri(report.MappingVariesByDestIP)}
}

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
