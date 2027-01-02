# What Your Program Must Handle

Shunpike handles UDP path discovery, NAT traversal, and QUIC transport. It leaves fallback routing, STUN server choice, user authentication, storage, and application retry rules to the embedding program.

Read this checklist before shipping a program that embeds Shunpike. Where a package's Go doc carries the full contract, this page summarizes the rule and links to the source.

## Core Requirements

### Keep a Regular Fallback Route

Shunpike has no engine TCP client and no built-in data relay. On networks that block UDP, use hard NAT pairs that cannot punch, or drop 1,200-byte UDP packets, no direct path will form. Your program must keep its own regular HTTPS or TCP route and fall back to it whenever Direct is unavailable, slow, or reports an unknown `protocol.Revision`.

### Give Both Ends a STUN Server

Shunpike ships no default STUN servers and omits Tailscale's default relay regions (`engine/regions.go`), and `engine.Config.PortMapping` defaults to `false` (`engine/engine.go`). Ordinary regions also have STUN disabled.

- On a LAN, or when the host already has a reachable public address announced via `host.Config.AdvertisedEndpoints` / `SetAdvertisedEndpoints` (`host/host.go`), peers can connect without STUN. Enabling `engine.Config.PortMapping` can also discover a public address when the local router supports port mapping (UPnP, NAT-PMP, or PCP).
- Whenever neither end already has a reachable or advertised public address, configure one or more `host:port` STUN servers on both ends: set `engine.Config.STUNServers` on the host (or raw `engine`) and `device.Host.STUNServers` on the client (`engine/nat.go`, `device/session.go`). Without STUN, a peer behind NAT announces only local addresses and cannot punch through to a peer on another network.

### Authenticate Protected Direct Requests Yourself

On a direct path, `engine.Conn.Peer()` and `peerhttp3.ConnFromContext` attribute incoming packets to a leased peer by source IP and port. Admission and a live lease do not cryptographically prove who sent the request. Authenticate protected requests in your own handlers (for example, with an application token or session credential), not by trusting `Conn.Peer()` alone. See [`host/doc.go`](../host/doc.go) and [`engine/peerhttp3/doc.go`](../engine/peerhttp3/doc.go).

### Validate Peer Keys Before Calling `Engine.SetPeers` Directly (v0.4.0 Limit)

In v0.4.0, `Engine.SetPeers` checks that `NodeKey` is nonzero, unique, and not the engine's own key, and checks only that `DiscoKey` is nonzero (`engine/peers.go`). It does not reject low-order X25519 points, and a low-order `DiscoKey` can panic inside magicsock's NaCl key precomputation.

- If your peers arrive through `coordination/protocol` (`DecodeRegistration`, `DecodeNetmap`, `Registration.Validate`, `Netmap.Validate`) or `engine/coordclient`, low-order keys are already rejected for you.
- If your program calls `Engine.SetPeers` directly with untrusted peer keys, reject low-order X25519 `NodeKey` and `DiscoKey` values yourself before calling `SetPeers` by running an `ecdh.X25519()` scalar multiplication against a non-zero test scalar and rejecting any error (see `rejectLowOrder` in [Getting Started](GETTING-STARTED.md#option-3-custom-quic-protocol-directly-on-engine)).

### Give Relay Regions by Hostname, Not IP Address (v0.4.0 Limit)

Give every listed relay region (`protocol.Region` URL in `Config.Regions` or `Engine.SetRegions`) a DNS hostname rather than a raw IPv4 or IPv6 address.

In v0.4.0, dialing an ordinary relay region by IP address leaves TLS server name indication (SNI) empty, and the pinned Tailscale TLS verifier skips checking that the relay's certificate matches that address. Any certificate signed by a trusted certificate authority is accepted, so another server on the network path could pose as your relay, observe which peers are communicating, and drop packets (the host's SPKI pin still protects direct QUIC content). Using a DNS hostname restores normal certificate hostname checking.

The engine's own signaling stream (`engine.Config.Signaling`) uses the dialer your program supplies (`engine/magicsock_options.go`), so this limit applies to ordinary listed relay regions.

### Persist Your Node Identity Yourself

`engine.GenerateNodePrivate` returns a non-exportable `NodePrivate`. If your server or client needs a stable node key across restarts, generate and store 32 random bytes yourself and load them with `engine.NodePrivateFromBytes` (`engine/engine.go`). On Android and Apple platforms, `NodeKeyStore` in [`device/android`](../device/android/README.md) and [`device/apple`](../device/apple/README.md) handles this for `device.Client`.

## Transport and HTTP/3 Rules

### Decide Which Mid-Transfer Retries Are Safe

`peerhttp3.Transport.RoundTrip` does not wait for `Resolve` to return a new host key or TLS pin when a host changes identity, and a request can fail mid-transfer after path loss. Your caller must decide which requests are safe to retry (such as idempotent reads) and retry them itself (`engine/peerhttp3/transport.go`).

### Handle Datagram Limits and Blocking

If you enable QUIC datagrams (`Policy.Datagrams`), handle `*engine.DatagramTooLargeError`. Usable payload starts below 1,200 bytes and can drop back to that floor temporarily after a brief outage or path MTU shrink until discovery re-probes; retry smaller using `MaxPayload`. Also note that `Conn.SendDatagram` blocks without a context once 32 datagrams are queued, so do not call it on a fixed-rate loop (`engine/conn.go`).

### Leave `Policy.BlockReceiveQueue` Off on Serving Engines

`Policy.BlockReceiveQueue` makes the receive path wait instead of dropping packets when a connection's 256-packet queue fills. That pause stops packet delivery and path discovery for every sibling peer on the same socket. It is allowed only on dial-only engines (`Config.Serve == nil`); `engine.New` refuses it in `ServeConfig.Policy` (`engine/policy.go`).

## Server, Store, and Multi-Replica Rules

### One Store Is One Trust Domain

One `server.Store` is a single trust domain: `Coordination.Netmap` returns every live host in the store to every authorized device without filtering by account or room, and the directory and attached `Host` share that store's devices. Isolate separate tenants with separate stores and application authorization checks (`host/doc.go`).

Each netmap is capped at 256 live hosts and 1 MiB of encoded JSON (`coordination/protocol/validate.go`). `Server.ClaimHost` and `Server.PutHost` do not refuse a 257th live host, after which `protocol.DecodeNetmap` rejects the netmap for every `coordclient` and decoder reading that store (existing connections stay open until leases expire). Keep live hosts below 256 and watch encoded netmap size.

### Custom `server.Store` Implementations

A custom `server.Store` must fence `PutHost`, `PutConfirmation`, and `DeleteHost` by a per-label `HostOwner` record, hold owner and tombstone records for `HostOwnerRetention` (1 hour) past the latest presence or confirmation deadline on a shared clock across processes, serialize writes per label and per live node key, and ensure live hosts outrank devices (`PutDeviceReplacing` returns `ErrNodeKeyConflict`, and a live host evicts devices or other labels holding its key). Read the full contract in [`coordination/server/store.go`](../coordination/server/store.go) and verify your implementation with `storetest.Run` (`coordination/server/storetest`).

### Host Replacement and Overlap

Each `host.Start` claims its label. When another host claims that label (or takes its node key under another label), the replaced host discovers this only when the store next refuses a write with `ErrStaleHost`, because `Status()` does not query the store. Until then, both hosts can serve and report `Status().Ready == true`.

Once marked replaced, the old host reports `Ready == false`, stops publishing, skips deleting the label on `Shutdown`, and keeps serving existing connections until you stop it or its `PacketPermitDeadline` ends. If overlap is not allowed, stop the old host before starting the new one or use non-overlapping `PacketPermitDeadline` functions. See [`host/doc.go`](../host/doc.go) for late-applied claims on networked stores.

### Multi-Replica Registration Without Signaling

With signaling on, `/signal` runs only on the replica with the attached `Host` (other replicas return `503` with `Retry-After`), and `/signal` loads the device into that replica's directory. When signaling is off, `/registration` loads a device only into the replica that handled the HTTP request. Route `/registration` to the host replica or call `Coordination.ReloadLocal` on it (`host/doc.go`).

## Client (`device`) and Speed Test Rules

### `device` Scope and Network Cost Gating

- `device.Client` targets one host over direct GET and HEAD requests only, through a token-scoped loopback gateway whose upstream request headers stay in memory (`device/doc.go`).
- When your coordination service lists explicit signaling regions, `device` expects signaling region ID `0`.
- `device` refuses speed tests with `device.ErrMetered` unless `allowMetered` is true whenever the process has never called `SetPlatform` or `SetPlatformJSON` (leaving network cost `unknown`) or the network is reported `metered`.

### Speed Test Byte Budgets and Slot Reuse

`engine/speedtest` moves up to 200 MB per `FullSpeed` run. Its transfer measurement windows are up to 5 s (`Check`) or 8 s (`FullSpeed`), and a whole test including setup ends within a 10 s (`Check`) or 15 s (`FullSpeed`) ceiling (`engine/speedtest/wire.go`, `engine/speedtest/tester.go`). It imposes no cumulative per-caller byte cap over time; add your own rate limit on the server if you need a byte budget per caller.

The default handler allows one test per device at a time across both routes, and at most 4 checks and 1 full-speed test concurrently on the server. An early-stopped HTTP/3 download check can leave its slot occupied for a few seconds, so retry briefly after an `ErrBusy` refusal.
