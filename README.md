# Shunpike

Shunpike is a Go library that connects peers over a direct UDP path and runs QUIC across it, carrying HTTP/3 and any protocol an application registers. A coordination service tells each device which peers it may contact. The engine turns that peer list into direct QUIC connections.

## Status

Shunpike is pre-1.0. The exported Go API and the coordination wire protocol can change in any release before 1.0. It is a general transport engine for direct connections between a host and its devices: one QUIC endpoint per engine that dials and accepts, carrying HTTP/3 and any protocol an application registers, and it builds against forks of quic-go and Tailscale (see [Forks](#forks)). The engine carries QUIC only: it has no TCP client, and HTTP/1.1 runs on each platform's own stack.

## Goals

On a clean, short path, a transfer over Shunpike should cost as close as possible to a single HTTP/1.1 or HTTP/2 stream over TCP: bytes on the wire, requests, connections and CPU per second of transfer. On a lossy or long path it should deliver better throughput, startup and seek times than that stream. Judge each change to the engine, `peerhttp3` or the forks against both conditions.

## Packages

| Package | What it does |
|---|---|
| `engine` | Owns one Tailscale magicsock bind and the one QUIC endpoint on it. `Engine.SetPeers` replaces the peer graph, `Engine.SetAdvertisedEndpoints` replaces the explicitly configured endpoints the engine registers, `Engine.RegistrationChanged` signals a change to the registration, `Engine.Ready` waits for direct evidence in both directions, `Engine.Path` reports each peer's path class, and `Engine.Endpoints` lists the registered endpoints with the source that found each. Relayed data stays denied unless `Config.RelayedDataAllowed` permits the peer. `Engine.Handle` registers a protocol by its ALPN name, `Engine.Dial` opens a connection to a leased peer, `Engine.Shutdown` drains every protocol before closing, and `Engine.Link` and `Engine.WatchLinks` report each peer's path epoch, the reason it has no direct path, its relayed packets and its connection statistics. |
| `engine` probes | `ProbeCapabilities` reads local UDP socket facilities and sends no packets. `ProbeNAT` observes the NAT through the STUN servers you supply. `ProbePortMapping` discovers UPnP, NAT-PMP and PCP without creating a mapping. Each probe runs only when called and disables Tailscale network namespace binding. |
| `engine/peerhttp3` | Serves and dials HTTP/3 as one protocol on an engine's QUIC endpoint. A server checks the peer's lease again on every request. A client authenticates the peer by a pinned SPKI SHA-256 digest. |
| `engine/peersvc` | Opt-in peer services: an index, ping, link statistics, and download and upload tests, mounted on their own protocol, under a prefix of an app's HTTP/3 handler, or on a regular HTTPS listener. Active tests need a byte budget. |
| `engine/coordclient` | `Run` keeps an engine registered with a coordination service and follows its netmap. |
| `engine/cmd/peerhttp3` | A command that runs a server or a timed client over a static peer graph: the server serves a file over `peerhttp3` and serves the `engine/peersvc` tests, and a throughput client dials those tests. |
| `device` | The core a mobile or desktop app embeds to reach a host directly. A `Client` advises whether to play on the direct path, serves routes through a token-scoped loopback gateway, watches the path and raises fallback or stop actions, keeps the engine warm only while demand lasts, and follows the platform's low power, foreground and network state. It holds no app names, and a route keeps the media headers the app gives it in memory only. |
| `coordination/protocol` | The wire types and their validation. It uses only the standard library and reads no environment variables. Documents decode strictly and `NetmapVersion` hashes a canonical encoding. `CheckFrame` decides whether to accept, drop or close each signaling frame. |
| `coordination/server` | The `Store` interface with an in-memory implementation, a `Server` for enrollment, registration, presence and held netmap requests, and a `Directory` cache. Importing it compiles no Tailscale package. |
| `coordination/signaling` | A `Region` that serves discovery-only DERP streams for a `Server` and its `Directory`. It is a separate package because it needs the DERP server and Tailscale's key types. |
| `coordination/server/storetest` | A conformance suite for `Store` implementations. |

`coordination/SPEC.md` states the wire rules and limits. The files in `coordination/vectors/` pin them with accepted and refused inputs. Authentication and account policy belong to the application that embeds the server.

## Forks

Shunpike needs behavior that upstream quic-go and Tailscale do not offer. The two forks carry that behavior as patch series on the `main` branch of each fork. Each patch is opt-in unless noted, so a build that sets no option keeps the upstream behavior. `PATCHES.md` in each fork lists every patch with its tests.

### quic-go

[github.com/darthShadow/quic-go](https://github.com/darthShadow/quic-go) patches `v0.66.0`.

- An opt-in BBRv3 congestion sender, chosen with `Config.CongestionControl`. The zero value keeps upstream's sender. Per-connection loss settings select the loss policy.
- A BBRv3 pacer that releases 0.5 ms lumps per wakeup, capped by one GSO buffer and a quarter of the congestion window. The default sender keeps upstream's pacer.
- Optional ACK decimation, set with `Config.ACKDecimation`.
- BBRv3 fixes for paths longer than 100 ms and for receivers that run out of stream credit.
- Path MTU black-hole recovery, set with `Config.PMTUBlackHoleDetection`. Packet connections that are not UDP sockets can opt in to Don't Fragment and GSO through methods.
- A stream gap limit that scales with the receive window, set with `Config.ScaledStreamGapLimit`. Both engine default policies enable it; an engine admits only peers with a live lease.
- `Conn.ProbeNow`, which sends PING-only probes while a connection is in PTO backoff.
- A receive subscription: a packet connection that opts in hands each datagram to the `Transport` on its own receive goroutine, with no listen goroutine. The engine's endpoint always uses it.
- `Config.BlockReceiveQueue`, which makes a full connection queue wait instead of dropping, pausing the goroutine that delivered the packet, and every connection it delivers to, meanwhile. The engine sets it only on an engine that does not serve.
- A `shunpike_research` build tag that compiles tuning controls and diagnostic counters. Default builds exclude them.
- Each connection's delivery-rate estimate and path MTU in `ConnectionStats`.

### Tailscale

[github.com/darthShadow/tailscale](https://github.com/darthShadow/tailscale) patches `v1.106.7`.

- `Options.RelayedDataAllowed` decides for each peer whether non-disco data may go over DERP, and `Conn.DERPDataSuppressed` counts refused copies.
- `Options.RelayedDataSent` reports each data packet queued to a relay, by peer, so the engine counts relayed sends.
- `Options.QUICDontFragment` sets Don't Fragment on every UDP bind, including the socket that replaces one after a rebind.
- `derphttp.Client.StreamDial` and `magicsock.Options.SignalingRegions` let the caller authenticate DERP signaling streams. A region with no nodes returns an error instead of panicking.
- `Options.MaxCallMeMaybeEndpoints` caps the endpoints in each CallMeMaybe message, and the exported `CapEndpoints` makes the same selection.
- `Options.DirectPathRecovery` keeps the best direct address while the endpoint revalidates it after an endpoint change, and never deletes that address. `Options.DirectPathFunc` publishes the peer's direct path, once at the end of each change to it, with the endpoint lock held: each trusted direct pong for the best address (`Changed` is true for a first validation or a switch), each hold set for a new endpoint (`Hold`, no fresh evidence), and each clear. It gets the address, the peer's disco key and the instant the address stops counting as direct (`ValidUntil`). The engine keeps that record and classifies direct paths from it alone; it never reads `PeerStatus.CurAddr`.
- A bind fix for every caller: a receive function from a closed `Open` never reads a replaced socket.

## Using Shunpike

A consumer module must add the same two `replace` lines to its own `go.mod`. Go ignores `replace` directives in a dependency's `go.mod`, so the lines in this repository do not reach the consumer.

```
replace github.com/quic-go/quic-go => github.com/darthShadow/quic-go v0.66.0-shunpike.7

replace tailscale.com => github.com/darthShadow/tailscale v1.106.7-shunpike.1
```

## Versions and Tags

Shunpike releases use `vX.Y.Z` tags. A fork tag is `<upstream version>-shunpike.<N>`: `v0.64.1-shunpike.1` is the first release over quic-go `v0.64.1`. `N` numbers the fork's releases over that upstream version. Between releases, Shunpike's `main` may pin a commit of a fork's `main` by pseudo-version. At a release, the `replace` lines name the fork tags that the release builds against, except for a fork under its fallback: its `main` sits on an upstream head commit that no upstream release carries yet, its `PATCHES.md` names that commit in its `Base:` line, and the release pins it by pseudo-version with no fork tag. Each fork's `PATCHES.md` says when its `main` may do that. Before tagging a release, run `bash scripts/check-ci.sh --release`; CI runs the same rule when it builds a tag.

## Checks

CI runs these checks from the repository root with `GOTOOLCHAIN=local` and `GOWORK=off`.

```
go vet ./...
go build ./...
go test -race ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run
bash scripts/check-ci.sh
go run scripts/checkapi.go
bash scripts/verify-formal.sh
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

`scripts/check-ci.sh` checks both fork pins: `go.mod` requires quic-go and Tailscale and replaces each with its fork, at a fork tag built on the required version or at a pseudo-version, and the `replace` lines in [Using Shunpike](#using-shunpike) match `go.mod`. It also checks that `NOTICE` covers every Linux module license. With `--release`, it applies the release rule in [Versions and Tags](#versions-and-tags). `scripts/verify-formal.sh` runs the TLA+ model of the direct-path publication in `formal/path_publication` and fails when the code it models has changed since the model was last checked; its README names the covered files and the resync steps. `govulncheck` fails only when the code calls a vulnerable symbol. CI runs the full workflow on each push and pull request, and every Monday so that a new advisory shows up without a code change.

## License

Shunpike is licensed under BSD-3-Clause. See `LICENSE`. `NOTICE` lists the licenses of third-party modules.
