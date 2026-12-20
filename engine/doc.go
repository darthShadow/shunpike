// Package engine is a transport engine for a host and its devices: one
// Tailscale magicsock bind and one QUIC endpoint that dials and accepts.
//
// An Engine registers its endpoints, takes a leased peer graph from its caller,
// probes each peer for direct UDP evidence, and reports the path class of every
// peer. Relayed data stays denied unless Config.RelayedDataAllowed permits the
// peer. The engine has no TCP client, so HTTP/1.1 runs on each platform's own
// stack.
//
// The QUIC endpoint carries every application protocol. Engine.Handle
// registers a handler for a protocol name, and an engine accepts connections
// from leased peers when Config.Serve is set. Engine.Dial opens a connection to
// a leased peer and holds it to the certificate key the caller pinned.
// Engine.Shutdown drains the
// connections before it closes the engine, and Engine.Close ends them at once.
// Engine.Link reports one peer's path epoch, why it has no direct path, the
// relayed packets counted for it and the statistics of each of its connections,
// and Engine.WatchLinks reports when a link may have changed.
//
// The package also holds explicit probes of the local machine: ProbeCapabilities
// reads local UDP socket facilities, ProbeNAT observes the NAT through STUN
// servers the caller supplies, and ProbePortMapping discovers UPnP, NAT-PMP and
// PCP gateways. Each probe runs only when called and disables Tailscale network
// namespace binding for the process.
package engine
