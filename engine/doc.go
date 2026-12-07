// Package engine is a transport engine for a host and its devices: one
// Tailscale magicsock bind behind a net.PacketConn that quic-go can use.
//
// An Engine registers its endpoints, takes a leased peer graph from its caller,
// probes each peer for direct UDP evidence, and reports the path class of every
// peer. Relayed data stays denied unless Config.RelayedDataAllowed permits the
// peer. Engine.PacketConn carries QUIC; the engine has no TCP client, so
// HTTP/1.1 runs on each platform's own stack.
//
// The package also holds explicit probes of the local machine: ProbeCapabilities
// reads local UDP socket facilities, ProbeNAT observes the NAT through STUN
// servers the caller supplies, and ProbePortMapping discovers UPnP, NAT-PMP and
// PCP gateways. Each probe runs only when called and disables Tailscale network
// namespace binding for the process.
package engine
