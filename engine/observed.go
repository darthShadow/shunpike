package engine

import (
	"net/netip"
	"slices"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// STUNEndpoints returns the engine socket's own STUN result from the last
// netcheck: the IPv4 addresses, then the IPv6 addresses. It never returns the
// published endpoint list or the local-port guess magicsock adds behind a hard
// NAT. Within each family the best-latency address comes first and the rest are
// sorted, so reads of one report agree. Before the first report, and after
// Close, it returns an empty result.
func (e *Engine) STUNEndpoints() []netip.AddrPort {
	e.mu.RLock()
	closed, magic := e.closed, e.magic
	e.mu.RUnlock()
	if closed || magic == nil {
		return nil
	}
	report := magic.GetLastNetcheckReport(e.ctx)
	if report == nil {
		return nil
	}
	v4, v6 := report.GetGlobalAddrs()
	// GetGlobalAddrs puts the best-latency address first, when there is one,
	// and appends the rest in map order.
	if report.GlobalV4.IsValid() {
		slices.SortFunc(v4[1:], netip.AddrPort.Compare)
	} else {
		slices.SortFunc(v4, netip.AddrPort.Compare)
	}
	if report.GlobalV6.IsValid() {
		slices.SortFunc(v6[1:], netip.AddrPort.Compare)
	} else {
		slices.SortFunc(v6, netip.AddrPort.Compare)
	}
	return append(v4, v6...)
}

// LiveConfirmation is one live direct confirmation: the peer, the device
// address the host pinged, and LastPong, the time of the last direct pong. It can
// be over 2.5 s old while acknowledged QUIC data keeps the path live. If that
// data renews a path the engine has no record of, LastPong is the renewal time.
type LiveConfirmation struct {
	Peer     protocol.NodeKey
	Endpoint netip.AddrPort
	LastPong time.Time
}

// LiveConfirmations returns every direct confirmation that is live now, in no
// particular order and with no count limit; Registration sends at most 64.
// It returns nil after Close, and while the packet permission has ended.
func (e *Engine) LiveConfirmations() []LiveConfirmation {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	var live []LiveConfirmation
	for k := range e.paths {
		if p, ok := e.liveDirectLocked(k); ok {
			live = append(live, LiveConfirmation{Peer: nodeKey(k), Endpoint: p.addr, LastPong: p.lastPong})
		}
	}
	return live
}
