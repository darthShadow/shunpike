# Shunpike

Shunpike lets two programs on different networks talk to each other directly, even when both sit behind home routers, instead of sending all traffic through a server in the middle. Direct connections avoid relay bandwidth costs and extra network hops.

Shunpike is a Go library that you embed in your own programs -- it is not a standalone app, a VPN, or a hosted relay service. You still run a small server of your own to introduce the two sides (behind your own login and permissions), and your program keeps a normal HTTPS or TCP route for networks where a direct connection cannot work.

## Start Here

- **Evaluating Shunpike?** Read [How It Works](#how-it-works), [What to Expect](#what-to-expect), and [Performance and Reliability](docs/PERFORMANCE.md).
- **Using an app or server powered by Shunpike?** Read [What to Expect](#what-to-expect) and [Networks, Limits, and Troubleshooting](docs/NETWORKS.md).
- **Embedding Shunpike in a program?** Jump to [Using Shunpike](#using-shunpike), [Packages](#packages), [Getting Started](docs/GETTING-STARTED.md), and [What Your Program Must Handle](docs/INTEGRATION.md).
- **Working on Shunpike itself?** Read [CONTRIBUTING.md](CONTRIBUTING.md) and [Forks](#forks).

## Status

Shunpike is pre-1.0. Both the exported Go API and the coordination wire format can change before 1.0, so pin a release version.

Two library-wide limits apply today:

- **No built-in data relay or TCP fallback:** Shunpike does not ship a data relay or a TCP fallback path. Your program must keep its own regular HTTPS or TCP route for networks where a direct connection cannot work.
- **Not tested on real phones:** Automated checks run on Linux, macOS, and simulated networks, not on physical Android or iOS devices.

## How It Works

Two programs behind home routers or firewalls usually cannot open a direct connection on their own because each router hides internal addresses behind NAT (Network Address Translation). Shunpike coordinates the introduction over HTTPS, punches a direct UDP (User Datagram Protocol) path between the two machines, and runs encrypted QUIC (a UDP-based transport that carries HTTP/3 or custom protocols) across that path:

```text
                HTTPS (your existing server)
          +--------------------------------------+
          |  Coordination  +  Optional Signaling |
          |  (keys, leases, endpoints, discovery)|
          +-------------------+------------------+
                     ^                 ^
            netmap & |                 | discovery pings
          signaling  |                 | (when needed)
                     v                 v
        +----------------+         +----------------+
        |   Host Engine  | <=====> |  Client Engine |
        |   (UDP / QUIC) |  direct |   (UDP / QUIC) |
        +----------------+  HTTP/3 +----------------+
               |                               |
               +--- regular HTTPS fallback ----+
                    (owned by your program)
```

1. **Coordination (HTTPS):** Your server embeds `host.Coordination` (or implements `coordination/server`) behind your own login and authorization. Authorized clients register their public keys and candidate UDP addresses, and fetch a netmap (peer directory) listing the live hosts in that store.
2. **Discovery and NAT traversal (UDP, STUN, and optional signaling):** Each peer runs an `engine.Engine`, which uses Tailscale's magicsock to discover local and public addresses, exchange discovery pings, and punch a direct UDP path through NAT. Because Shunpike ships no default STUN servers (small lookup servers that tell a program its router's public address), peers that do not already have a reachable or advertised public address need STUN servers configured on both ends. An optional discovery-only signaling WebSocket (`coordination/signaling`) helps peers find each other when both sit behind NAT; it carries small discovery messages, not bulk data.
3. **Transport (QUIC + TLS 1.3):** Once a direct UDP path is up, the engine runs one QUIC endpoint over it. Clients verify the host using an SPKI pin (the SHA-256 hash of the host's TLS public key). On top of QUIC, `engine/peerhttp3` carries HTTP/3, or you can register any custom protocol by its ALPN (Application-Layer Protocol Negotiation) name with `Engine.Handle`.

## What to Expect

**What works well:**

- Peers behind typical home routers, as well as destination-dependent NAT pairs exercised in lab suites, punch direct UDP paths without manual port forwarding when STUN servers are configured.
- If a router rebinds a UDP port mid-transfer, the engine follows the new address without dropping the QUIC connection.
- The default congestion controller (adaptive BBRv3) learns steady independent or few-packet-burst link loss instead of collapsing throughput the way fixed low loss thresholds can.
- After a link cut or a drop in the path's maximum packet size (MTU), the engine probes immediately to resume the connection and resets packet sizes instead of waiting out long backoffs.
- Direct QUIC connections require TLS 1.3 and check the host's pinned public key.

**What to watch out for:**

- On networks that block UDP, no direct path forms. A network that throttles UDP may still form a slow path; the application decides when to use its regular route.
- On clean short links, plain HTTPS over TCP is slightly faster than Shunpike and sends no background liveness pings. On a long 350 ms link with packet loss, Shunpike climbs slowly in the first 10 seconds and trails HTTPS tuned with BBR and 128 MiB buffers on both ends.
- On links with repeated short outages (tens of milliseconds, as seen on some satellite lines), some transfers can settle far below post-loss speed even though steady random loss and few-packet bursts hold up. See [Performance and Reliability](docs/PERFORMANCE.md#steady-loss-bursts-jitter-and-shallow-queues).
- Active direct paths exchange roughly 4 pings and 4 pongs per second in each direction (about 2 per second when idle). See [Networks, Limits, and Troubleshooting](docs/NETWORKS.md#path-liveness-and-ping-costs).
- Real phones and several network shapes (including carrier-grade NAT, VPNs, IPv6-to-IPv4 translation, and external data relays) do not have automated verification yet. See [Networks, Limits, and Troubleshooting](docs/NETWORKS.md#ordinary-networks).

## Goals

On a clean, short path, a transfer over Shunpike should cost as close as possible to a single HTTP/1.1 or HTTP/2 stream over TCP: wire bytes, requests, connections, and CPU per second of transfer. On a lossy or long path, it should deliver better throughput, startup, and seek times than that stream. Every change to `engine`, `peerhttp3`, or the forks is judged against both goals.

Shunpike prefers sensible defaults over configuration knobs. Each option needs a concrete use case. Generic opt-in transport features belong in `engine`, and generic client features belong in `device`.

## Using Shunpike

Add Shunpike to your Go module and copy the same two `replace` lines into your own `go.mod`. Go ignores `replace` directives inside dependencies, so the lines in this repository do not carry over automatically.

```
replace github.com/quic-go/quic-go => github.com/darthShadow/quic-go v0.66.0-shunpike.9

replace tailscale.com => github.com/darthShadow/tailscale v1.106.7-shunpike.4
```

Two v0.4.0 integration limits apply when you embed Shunpike:

- If you pass untrusted peer keys straight to `Engine.SetPeers` outside the coordination protocol decoders, validate them yourself first.
- Give any listed relay region a DNS hostname rather than an IP address, because dialing a relay by IP skips checking that its certificate matches that address.

To run a complete host and client locally in a few minutes, follow [Getting Started](docs/GETTING-STARTED.md) or [`examples/README.md`](examples/README.md). Before shipping an integration, read [What Your Program Must Handle](docs/INTEGRATION.md).

## Packages

Start with `host` and `device` to add direct HTTP/3 to a server and its clients, `engine` for custom QUIC protocols, or `coordination` to build a custom coordination service or storage backend.

| Package | What It Does |
|---|---|
| `host` | Server kit combining a coordinator (`Coordination`, no UDP socket, runs on any replica) and one running engine generation (`Host`) over a `server.Store`. |
| `device` | Client core for reaching one host over direct GET and HEAD requests through a token-scoped loopback gateway, managing warm-up and fallback advice, and running speed tests (`CheckSpeed`, `FullSpeed`, `PlaybackSpeed`, `SetSpeedWatch`). Platform glue lives in [`device/android`](device/android/README.md) and [`device/apple`](device/apple/README.md). |
| `engine` | Owns one magicsock UDP bind and one QUIC endpoint (`SetPeers`, `Handle`, `Dial`, `Ready`, `Path`, `Link`, `WatchLinks`, `Shutdown`, `Close`), plus local probes (`ProbeCapabilities`, `ProbeNAT`, `ProbePortMapping`, which disable Tailscale network namespace binding for the whole process). |
| `engine/peerhttp3` | Serves and dials HTTP/3 over an engine's QUIC endpoint, re-checking peer leases on every server request and pinning the peer's SPKI SHA-256 digest on the client. |
| `engine/speedtest` | Checks whether direct HTTP/3 or regular HTTP/1.1 meets a needed rate (`Check`, `Watch`; 5 s transfer window / 10 s total ceiling) or measures sustained throughput (`FullSpeed`; 8 s transfer window / 15 s total ceiling, up to 200 MB). |
| `engine/coordclient` | Registers an engine with a coordination service and keeps its peers and regions synced to the netmap. |
| `engine/cmd/peerhttp3` | Standalone binary for serving or timing `/bench` and `/media` over `peerhttp3` with a static peer graph. |
| `coordination/protocol` | Standard-library-only wire types, strict JSON decoders, canonical `NetmapVersion` hashing, and signaling `CheckFrame` rules. See [`coordination/SPEC.md`](coordination/SPEC.md). |
| `coordination/server` | `Store` interface (including host label ownership), an in-memory store, `Server`, and `Directory` cache. Imports no Tailscale packages. |
| `coordination/signaling` | Discovery-only DERP `Region` for a `Server` and its `Directory`. |
| `coordination/server/storetest` | Clock-independent conformance suite (`storetest.Run`) for custom `Store` implementations. |
| `examples` | Separate Go module with runnable `examples/host`, `examples/device`, and end-to-end tests. See [`examples/README.md`](examples/README.md). |

Authentication and account policy stay in your application, not in Shunpike.

## Performance and Reliability

On an emulated Linux link (single connection, both ends on one machine, not the open internet), Shunpike `v0.4.0-rc.1` holds over 900 Mbit/s on a 40 ms 1 Gbit/s link even at 4% packet loss, where plain HTTPS with stock Linux CUBIC drops near 1 Mbit/s, and resumes in under half a second after a 3 s or 12 s link cut. Plain HTTPS with stock CUBIC is slightly faster on clean short and 100 Mbit/s links, and BBR HTTPS with 128 MiB buffers on both ends beats Shunpike on long 350 ms lossy links, where Shunpike climbs slowly in the first 10 seconds.

See [Performance and Reliability](docs/PERFORMANCE.md) for the full tables, conditions, formal verification, and gaps, and [Networks, Limits, and Troubleshooting](docs/NETWORKS.md) for network behavior and diagnostics.

## Versions and Tags

Shunpike releases use `vX.Y.Z` tags. Pre-releases use `vX.Y.Z-rc.N`, which Go's `latest` ignores. Fork tags follow `<upstream-version>-shunpike.<N>` (for example, `v0.66.0-shunpike.9` is the ninth fork release on top of quic-go `v0.66.0`). Shunpike's `main` branch and every release pin fork tags only, never raw commits.

Pin a version before depending on Shunpike. v0.5 is the planned overhaul of the Go and wire surfaces. A v0.5 server is planned to still accept the v0.2--v0.4 coordination format while v0.6 will not, so plan to upgrade clients to v0.5 before moving servers to v0.6, and fall back to your regular route whenever a server reports an unknown `protocol.Revision`.

Future work focuses on simplifying the public Go and wire surfaces, reducing fork maintenance, broadening reach across restrictive networks and platforms, and expanding automated network coverage and documentation. None of this direction carries a committed schedule or fixed order.

## Forks

Shunpike builds against maintained forks of `quic-go` and `tailscale` because it needs transport and path-recovery changes that are not in upstream releases. Because Go applies module `replace` directives across your whole module, those forks also apply their default behavior changes to any other code in your module that imports `quic-go` or `tailscale`, even if it sets no Shunpike option. Each fork documents every patch, opt-in boundary, default change, and test in its `PATCHES.md`.

- **[github.com/darthShadow/quic-go](https://github.com/darthShadow/quic-go)** (on `v0.66.0`, [`PATCHES.md`](https://github.com/darthShadow/quic-go/blob/main/PATCHES.md)): adds opt-in adaptive BBRv3 congestion control with a quiche-based pacer, ACK decimation, PMTU black-hole recovery, non-UDP DF/GSO adapters, scaled stream gap limits, a blocking receive queue for dial-only engines, connection delivery-rate/MTU/ACK stats, immediate probing (`Conn.ProbeNow`), handshake resend on direct-path discovery, and several HTTP/3 and stream fixes.
- **[github.com/darthShadow/tailscale](https://github.com/darthShadow/tailscale)** (on `v1.106.7`, [`PATCHES.md`](https://github.com/darthShadow/tailscale/blob/main/PATCHES.md)): adds per-peer relayed-data policy and accounting, authenticated WebSocket DERP signaling streams, socket Don't Fragment / IPv6 port / receive-buffer reporting, CallMeMaybe endpoint capping, `DirectPathRecovery` (including liveness extension from acknowledged QUIC data), Android local-network `EPERM` handling, and UDP GSO packet trains.

## Working on Shunpike

See [CONTRIBUTING.md](CONTRIBUTING.md) for the repository layout, build requirements, and the full list of checks CI runs. Contributor design rules live in [`CLAUDE.md`](CLAUDE.md).

## License

Shunpike is licensed under BSD-3-Clause. See [`LICENSE`](LICENSE). Third-party module licenses are listed in [`NOTICE`](NOTICE).
