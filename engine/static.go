package engine

import (
	"fmt"
	"net"
	"net/netip"
	"slices"

	"tailscale.com/types/views"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// SetAdvertisedEndpoints replaces the explicitly configured endpoints the engine
// adds to its registration, for a host that announces addresses it cannot
// discover itself, such as a forwarded port. It copies endpoints and refuses
// the whole list, with an error wrapping protocol.ErrInvalid, when any entry
// is not a unicast address with a nonzero port, or is 127.3.3.40 or
// 127.3.3.41, the two addresses the engine reserves ([protocol.ValidEndpoint]);
// the last accepted list then
// stays in place. A nil or empty list clears the endpoints. It sets no count
// limit; Registration still sends at most 64 endpoints and prefers explicitly
// configured ones. After Close it returns net.ErrClosed, whatever the list
// holds.
//
// The update is asynchronous: the new list reaches Registration after the next
// endpoint refresh, and the first registration after a start may lack the list.
func (e *Engine) SetAdvertisedEndpoints(endpoints []netip.AddrPort) error {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	e.mu.RLock()
	closed := e.closed
	e.mu.RUnlock()
	// A closed engine answers net.ErrClosed whatever the list holds, so the
	// closed state is read before the entries are checked.
	if closed {
		return net.ErrClosed
	}
	for _, endpoint := range endpoints {
		if !protocol.ValidEndpoint(endpoint) {
			return fmt.Errorf("%w: static endpoint %v is not a unicast address with a port", protocol.ErrInvalid, endpoint)
		}
	}
	// A zero view for an empty list keeps magicsock's equality check true for
	// repeated clears.
	var view views.Slice[netip.AddrPort]
	if len(endpoints) > 0 {
		view = views.SliceOf(slices.Clone(endpoints))
	}
	e.magic.SetStaticEndpoints(view)
	return nil
}
