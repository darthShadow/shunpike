package engine

import (
	"context"
	"net"
	"net/netip"

	"github.com/quic-go/quic-go"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

func (e *Engine) relayedDataAllowed(k protocol.NodeKey) bool {
	return e.config.RelayedDataAllowed != nil && e.config.RelayedDataAllowed(k)
}

func (e *Engine) configurePolicy(o *magicsock.Options) {
	o.RelayedDataAllowed = func(k key.NodePublic) bool { return e.relayedDataAllowed(nodeKey(k)) }
	o.QUICDontFragment = dontFragmentControl
	o.DirectPathRecovery = true
	o.DirectPathValidatedFunc = func(k key.NodePublic, addr netip.AddrPort, disco key.DiscoPublic) {
		n := e.directPathValidated(k, addr, disco)
		o.Logf("engine: path validated peer=%s probe_now=%d", k.ShortString(), n)
	}
	o.MaxCallMeMaybeEndpoints = protocol.MaxEndpoints
	if s := e.config.Signaling; s != nil {
		id := e.regionIDLocked(s.RegionID)
		o.SignalingRegions = map[int]magicsock.SignalingRegion{int(id): {Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			e.mu.RLock()
			url := ""
			for _, r := range e.regions {
				if r.ID == s.RegionID {
					url = r.URL
					break
				}
			}
			e.mu.RUnlock()
			return s.Dial(ctx, url)
		}}}
	}
}

// directPathValidated is magicsock's DirectPathValidatedFunc. magicsock calls it
// from inside its pong handler, after it switches a peer to a direct address and
// before any status reader can see that address, holding its Conn and endpoint
// locks. It confirms addr and probes the peer's connections.
//
// Lock order: magicsock's Conn lock, then its endpoint lock, then e.mu. So no
// code may hold e.mu while it calls into magicsock (a Conn method, Ping, or a
// callback that does), and this function takes only e.mu, never e.applyMu, and
// calls no magicsock method. Every function here is cheap and never blocks:
// the registration signal is a non-blocking send, and ProbeNow is one too.
// Config.PacketPermitDeadline, which recordPong calls, is documented not to
// call the engine or magicsock.
func (e *Engine) directPathValidated(k key.NodePublic, addr netip.AddrPort, disco key.DiscoPublic) int {
	e.confirmValidatedPath(k, addr, disco)
	e.mu.RLock()
	var cs []*quic.Conn
	for c, peer := range e.connections {
		if peer == k {
			cs = append(cs, c)
		}
	}
	e.mu.RUnlock()
	for _, c := range cs {
		c.ProbeNow()
	}
	return len(cs)
}

// confirmValidatedPath records a direct pong from addr, the address magicsock
// just validated for k under disco. Path reports a direct path only while the
// confirmation names magicsock's current address, and magicsock switches its
// address on a fresh direct pong before the engine's next probe pong confirms
// it; recording the confirmation before magicsock's status shows the new address
// leaves no window where Path reports none and a media request is refused. The
// pong goes through recordPong, so it needs the same peer, disco key, lease and
// packet permit as any pong, and directPong rejects an unusable address. The key
// comes from magicsock with the address, so a peer update that installs a new
// key cannot pair a stale address with it. The pong carries no round trip, so it
// sets no minimum (recordPong reads its generation only for a positive round
// trip): the next probe round measures it.
func (e *Engine) confirmValidatedPath(k key.NodePublic, addr netip.AddrPort, disco key.DiscoPublic) {
	e.recordPong(k, disco, &ipnstate.PingResult{Endpoint: addr.String()}, 0)
}
