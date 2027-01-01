// Package peerhttp3 serves and dials HTTP/3 as one protocol on a Shunpike
// engine's QUIC endpoint.
//
// A Server registers a protocol on an engine and re-checks each peer's lease on
// every incoming request, answering 403 once the lease is revoked for any
// request handled before the engine closes the peer's connections. A Transport
// dials resolved peer identities through the engine and authenticates each peer
// by its pinned SPKI SHA-256 digest.
//
// On a direct path, ConnFromContext returns the admitted connection whose peer
// key is attributed by source IP and port. Admission and a live lease do not
// cryptographically prove the caller holds Conn.Peer(), so handlers must verify
// an application credential before serving protected requests.
package peerhttp3
