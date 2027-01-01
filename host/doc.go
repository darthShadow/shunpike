// Package host embeds a shunpike coordinator, and the engine that serves the
// direct paths, in a Go server. This package changes in v0.5; pin a version.
//
// Two pieces compose the server side:
//
//   - A Coordination is the control plane: enrollment, device registration,
//     netmaps and signaling. It opens no UDP socket, so every replica of a cluster
//     can run one over a shared [server.Store].
//   - A Host is one running engine generation. [Start] attaches it to a
//     Coordination on the replica that owns the UDP endpoint, and [Host.Shutdown]
//     or [Host.Close] detaches it.
//
// # Enrollment and Eviction
//
// [Coordination.Enroll], [Coordination.Withdraw] and [Coordination.WithdrawIf]
// write the store and then evict the keys they displace or remove: from the local
// directory, from the attached Host's peers and from the signaling streams. A
// per-device lock serializes one device's store write and its eviction within a
// process. The two conditional store operations make a write that races another
// replica's write lose rather than overwrite it.
//
// Once Withdraw returns success, this process does not show the removed
// enrollment again until a later Enroll on any replica, whatever store read was
// in flight and whoever deleted the entry. When Enroll renews a key with another
// policy or a shorter lease, the directory and the Host's peers have the new one
// before it returns, or the key is evicted until its next registration or lookup.
// These cover a store write that applied before its call returned; a write the
// store commits later is outside them. A store error evicts what this process
// shows, and the device comes back at its next registration or lookup.
//
// A live host key has one label. A Host that publishes under a key another label
// holds replaces that entry, and the server logs a warning when its read before
// the write shows the other label. The Host under the other label is then
// replaced, as the Label Ownership section describes.
//
// A live host outranks a device for a node key ([server.Store]). Enroll refuses a
// key that a live host holds with [server.ErrNodeKeyConflict]. A Host that
// publishes under a key a device holds removes that device from the store. Once
// the store acknowledges the write, the Host also removes it from this process's
// directory, and the device's signaling streams close at once when the directory
// had a device, a miss or a read in flight for the key, and at the next
// revocation sweep otherwise.
//
// Eviction reaches only this process. Another replica sees a change after its own
// [server.Directory] refresh (a [server.DirectoryOptions] RefreshInterval, 10 s by
// default) plus one revocation sweep (a [SignalingConfig] RevocationSweepInterval,
// 15 s by default). The sweep closes every device stream whose key neither the
// directory nor the store holds for a device. That sum bounds the closure when
// the store answers promptly. The sweep reads the store once per such key, one
// key after the other and each read bounded to 10 s, so a degraded store can
// stretch one pass to N times 10 s for N such keys; a stream's credential expiry
// is the backstop.
//
// # Label Ownership
//
// Each [Start] claims its label, and every later write of that Host carries the
// claim ([server.Store.ClaimHost]). A Start under the same label, on this or
// another replica, replaces the Host that held it: the store refuses the older
// Host's writes and its removal, so a slow old process cannot overwrite or remove
// its successor's entry, but for a claim that the store applies late, described
// below. A replaced Host learns this only from a write the store refuses. Until
// then both Hosts may serve and report ready. It then reports not ready, writes
// nothing more and keeps serving its connections until the program stops it or
// its packet permit ends ([Host]). To prevent overlap, a program stops the old
// Host before it starts the next, or gives each Host a packet permit such that no
// two are open at once. Ready does not ensure this.
//
// A Host that gets no answer to a claim in time gives up on it and goes on, and a
// store can still apply that claim later. Nothing withdraws it, and the store
// takes it whenever the previous owner it names is the one the store then
// records, however old the claim is. It can then take the label from the Host
// that holds it, for a Host that is replaced, was refused, has stopped or never
// published. It can also record its own Host just before that Host acts on an
// older refusal, so that the Host takes itself for replaced, or its Start fails,
// although the store records it. In either case no Host publishes the label
// afterwards. The entry of a Host that does not publish can stay listed for one
// presence TTL, a running Host that takes itself for replaced reports not ready
// and logs "host: another host owns the label, publication ends", a refused Start
// returns an error that wraps [server.ErrStaleHost], and devices already
// connected stay connected. Other harm from such a claim is not ruled out. None
// of this ends by itself: starting a Host again under the label ends it. It takes
// a store that can apply a claim after its caller stopped waiting, such as one
// reached over a network. The memory store applies a claim before its call
// returns.
//
// # Directory Capacity
//
// The Host's peers are the devices the Coordination's [server.Directory] holds.
// The directory keeps at most [server.DirectoryOptions] MaxEntries entries (4096
// by default) and drops the least recently used one beyond that, so with more live
// devices than that, a device the directory dropped is no peer of the Host until a
// registration or a signaling admission loads it again. Size MaxEntries above the
// number of live devices.
//
// # Store Scope and Netmap Limits
//
// One [server.Store] is one trust domain. [Coordination.Netmap] returns every
// live host in the store to every authorized device, without filtering by
// account or room, and the directory and attached Host share that store's
// devices. Isolating tenants requires separate stores and separate application
// authorization checks.
//
// Each netmap is subject to two separate limits: at most 256 live hosts, and at
// most 1 MiB of encoded JSON ([protocol.DecodeNetmap]). Large host origins,
// region fields or region lists can reach the 1 MiB limit with fewer than 256
// hosts.
//
// # Signaling Belongs to the Host Replica
//
// A signaling stream lives in the process that serves it, so /signal is useful
// only where a Host is attached. Every other replica answers 503 with a
// Retry-After before it upgrades the request. A request is refused before the
// upgrade, and before any store read, when signaling is off, the Coordination is
// closed, no Host is attached or the Host is stopping, or the request does not
// offer the derp subprotocol.
//
// /netmap runs on any replica, and with signaling on, /registration runs on any
// replica because /signal loads the device on the host replica. When signaling
// is off, /registration loads the device only into the handling process's
// directory, and a cold host replica's periodic refresh rereads only keys it
// already holds. Route /registration to the replica with the attached Host, or
// call [Coordination.ReloadLocal] on the host replica, including after a host
// owner change.
//
// # Authorization
//
// The application supplies an [AuthorizeFunc] for the HTTPS coordination routes.
// It verifies the credential, such as a token or a client certificate, and
// returns the [server.Principal] it proves. The handler refuses a cross-site
// browser POST before it calls the AuthorizeFunc ([http.CrossOriginProtection]),
// so an application that authenticates by cookie or HTTP authentication is safe
// on the one route that changes state. Clients that are not browsers send no
// Origin or Sec-Fetch-Site header and pass.
//
// AuthorizeFunc does not cover accepted direct QUIC or HTTP/3 connections. On a
// direct connection, admission and a live lease do not prove the caller holds
// Conn.Peer(), so application handlers must verify their own credential before
// serving protected requests.
package host
