# Shunpike

Shunpike is a Go library that connects peers over a direct UDP path and runs QUIC across it, carrying HTTP/3 and any protocol an application registers. A coordination service tells each device which peers it may contact. The engine turns that peer list into direct QUIC connections.

## Status

Shunpike is pre-1.0. The exported Go API and the coordination wire protocol can change in any release before 1.0. It is a general transport engine for direct connections between a host and its devices: one QUIC endpoint per engine that dials and accepts, carrying HTTP/3 and any protocol an application registers, and it builds against forks of quic-go and Tailscale (see [Forks](#forks)). The engine carries QUIC only: it has no TCP client. HTTP/1.1 runs on each platform's own stack, except in `engine/speedtest`, whose regular-route tests use Go's `net/http`.

## Goals

On a clean, short path, a transfer over Shunpike should cost as close as possible to a single HTTP/1.1 or HTTP/2 stream over TCP: bytes on the wire, requests, connections and CPU per second of transfer. On a lossy or long path it should deliver better throughput, startup and seek times than that stream. Judge each change to the engine, `peerhttp3` or the forks against both conditions.

## Packages

| Package | What it does |
|---|---|
| `engine` | Owns one Tailscale magicsock bind and the one QUIC endpoint on it. `Engine.SetPeers` replaces the peer graph, `Engine.SetAdvertisedEndpoints` replaces the explicitly configured endpoints the engine registers, `Engine.RegistrationChanged` signals a change to the registration, `Engine.Ready` waits for direct evidence in both directions, `Engine.Path` reports each peer's path class, and `Engine.Endpoints` lists the registered endpoints with the source that found each. Relayed data stays denied unless `Config.RelayedDataAllowed` permits the peer. `Engine.Handle` registers a protocol by its ALPN name, `Engine.Dial` opens a connection to a leased peer, `Engine.Shutdown` drains every protocol before closing, and `Engine.Link` and `Engine.WatchLinks` report each peer's path epoch, the reason it has no direct path, its relayed packets and its connection statistics. |
| `engine` probes | `ProbeCapabilities` reads local UDP socket facilities and sends no packets. `ProbeNAT` observes the NAT through the STUN servers you supply. `ProbePortMapping` discovers UPnP, NAT-PMP and PCP without creating a mapping. Each probe runs only when called and disables Tailscale network namespace binding. |
| `engine/peerhttp3` | Serves and dials HTTP/3 as one protocol on an engine's QUIC endpoint. A server checks the peer's lease again on every request. A client authenticates the peer by a pinned SPKI SHA-256 digest. |
| `engine/speedtest` | Tests whether a route is fast enough for a needed rate, and measures the speed a route keeps. `NewHandler(authorize)` is one `http.Handler` that a host mounts on its direct HTTP/3 server and on its HTTPS server. A `Tester` runs `Check` and `FullSpeed` over direct HTTP/3 or over HTTPS with HTTP/1.1, never over HTTP/2 or a relayed path. `Check` answers yes, no or unknown, and its `Kind` says how to read the rate: at least the need, about a rate below it, a range when the time or byte limit ended the check first, or no rate. `FullSpeed` (about 8 s, at most 200 MB) reports the speed the route keeps, the first speed that settled, if any, and whether the kept speed fell under 80% of it. `speedtest.WithProgress` on a test's context reports live numbers while it runs; a short test may give none. `Watch` checks the regular route when a direct route stays too slow. A test sends data and knows nothing about metered networks. One caller runs one test at a time, which has two catches. The handler caps no caller's bytes over time, so a caller can still run full tests of 200 MB back to back, and a server that needs a byte cap adds its own rate limit. A download check over HTTP/3 that stops early can leave its slot taken for a few seconds, so a caller whose next test is refused as busy retries shortly. On a link that starts fast and then slows down, a `Check` answer of yes means right now; only `FullSpeed` reports the speed the link keeps. |
| `engine/coordclient` | `Run` keeps an engine registered with a coordination service and follows its netmap. |
| `engine/cmd/peerhttp3` | A command that runs a server or a timed client over a static peer graph: the server serves a file at `/media` and random bytes at `/bench` over `peerhttp3`, and the client times a download of those bytes or requests a byte range of the file. |
| `device` | The core a mobile or desktop app embeds to reach a host directly. A `Client` advises whether to use the direct path, serves routes through a token-scoped loopback gateway (keeping the app's request headers in memory only), watches the path and raises fallback or stop actions, keeps the engine warm only while demand lasts, and follows the platform's low power, foreground (or per-client `SetBackgroundActive`), network and `NetworkCost` state. `CheckSpeed` and `FullSpeed` run an `engine/speedtest` test against the host's speed test handler, over the direct path or over regular HTTPS. A test runs only on `NetworkCostUnmetered`, unless the call says that the user agreed to that one test, and returns `ErrMetered` otherwise (a process that never calls `SetPlatform` leaves the cost unknown and has every such test refused). A direct test starts no engine and returns `ErrNotReady` without one (`NoteIntent(IntentCommitted)` asks for one, and `AwaitPath` also waits for the path on a non-strict foreground client). A host identity change cancels running tests with `ErrStale`. A test also needs a visible app, one in the foreground or active in the background: while it is hidden no test starts, and hiding it ends a running one, both with `ErrNotReady` (`ErrClosed` and `ErrMetered` come first). `PlaybackSpeed` sends nothing: it returns, with its age, the newest lower bound that a download through a route showed for the current direct path, for up to 30 s. `SetSpeedWatch`, off until the app calls it, checks the regular route when a direct route stays below its needed rate, and takes the route off the direct path if the check passes. Platform glue lives in [`device/android`](device/android/README.md) and [`device/apple`](device/apple/README.md). |
| `host` | The server kit a Go application embeds to serve direct paths. A `Coordination` runs enrollment, registration, netmaps, optional signaling, local eviction and a revocation sweep over a `server.Store` with no UDP socket, so any cluster replica can run one and mount `Handler`. `Start` attaches one `Host` engine generation to publish its host entry and path confirmations, sync peers, serve HTTP/3 and raw QUIC protocols, and stop cleanly with `Shutdown` or immediately on permit loss with `Close`. To serve speed tests, the application mounts `speedtest.NewHandler` in its HTTP/3 handler and on its HTTPS server. |
| `coordination/protocol` | The wire types and their validation. It uses only the standard library and reads no environment variables. Documents decode strictly and `NetmapVersion` hashes a canonical encoding. `CheckFrame` decides whether to accept, drop or close each signaling frame. |
| `coordination/server` | The `Store` interface with an in-memory implementation, a `Server` for enrollment, registration, presence and held netmap requests, and a `Directory` cache. Importing it compiles no Tailscale package. |
| `coordination/signaling` | A `Region` that serves discovery-only DERP streams for a `Server` and its `Directory`. It is a separate package because it needs the DERP server and Tailscale's key types. |
| `coordination/server/storetest` | A conformance suite for `Store` implementations. |
| `examples` | A separate Go module with runnable `examples/host` and `examples/device` commands and end-to-end tests in `examples/e2e`. Both commands embed Shunpike's `host` and `device` packages (including the speed test and its refusal on a metered network) without importing the forks directly. See [`examples/README.md`](examples/README.md). |

`coordination/SPEC.md` states the wire rules and limits. The files in `coordination/vectors/` pin them with accepted and refused inputs. Authentication and account policy belong to the application that embeds the server.

The Tailscale fork pings each leased peer's path from one timer per peer, so no peer waits for another and the number of peers has no cap. A direct path ends 2.5 s after the newest proof that it works: an accepted direct pong, or the arrival of a QUIC acknowledgment of data sent on it. While it holds, the timer fires every 250 ms if this end has sent the peer data in the last 5 s and every 500 ms if not, each moved by up to a fifth either way, and every 150 ms once no pong has come for one interval plus 250 ms. A pong counts up to 15 s after its ping. At the 150 ms rate, each tick also asks the engine whether a connection to the peer has had data on that address acknowledged. An acknowledgment extends a path that still holds and never opens or reopens one, and only a pong validates an address, picks a better one or measures `MinRTT`. Only data sent after this end last exchanged data with the peer over a relay or another address counts. When a path ends, magicsock pings the peer's candidate addresses at once, and until one answers `Engine.Path` reports the relay or no path.

Each end pings on its own, so between two engines the link carries the figures below twice, once for each end. They count one end's pings to one peer, where C is the number of candidate addresses and M is 1, or 6 with Tailscale's peer path MTU discovery on:

| Peer state | One end's pings |
|---|---|
| Direct, carrying data | About 4 pings and 4 pongs a second; up to 8.3 of each while retrying. |
| Direct, idle | About 2 pings and 2 pongs a second, and about 2 timer wakeups a second, which a battery device pays for every leased peer. |
| No direct path, data being sent | About 2 x C x M pings a second, and one CallMeMaybe over the relay about every 5 s. |
| No direct path, idle | The delay doubles from 500 ms to 5 s: about 0.2 x C x M pings and at most 0.2 CallMeMaybe messages a second. |

A peer with no candidate address (C = 0) gets no ping or CallMeMaybe from the timer, `Engine.Dial` or a data send until an address arrives from coordination or from the peer itself, and only `Engine.Ready` pings it, over the relay.

A working path can still be lost. No ping schedule keeps a path through a round trip of 15 s or more, or through a burst that drops everything when the burst, any jump in queue delay and the wait for the next ping add up to 2.5 s. With pings alone, lab runs behind a deep queue with round trips of 6 to 8.5 s came within 264 to 351 ms of losing a working path. Acknowledged data keeps the path of a busy connection whose pongs wait in a queue, but not in these cases:

- A peer with little or no traffic of its own has only its pongs, so on a link that other peers saturate it can still lose its path briefly.
- When a transfer behind a very deep queue (5 s in lab runs) stops sending, nothing new is acknowledged while the queue drains, so the path can end briefly until a pong arrives.
- A connection that only receives sends its peer something to acknowledge only about once in every 20 of its own acknowledgments. At about 500 kbit/s or less these are more than 2.5 s apart, so the path rests on pongs.
- When the two ends settle on different direct addresses, data arrives from an address other than the one this end sends to, acknowledgments do not count, and the path rests on pongs.

After an outage of more than 10 s, a peer that sends nothing is direct again about 1.7 to 3.1 s after the network heals (about 6.6 s plus two round trips at worst), because both ends have backed off. Sending data, `Engine.Dial` or `Engine.Ready` starts discovery within 0.6 s plus a round trip.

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
- The send and receipt times of the newest acknowledged 1-RTT data on the current path, in `ConnectionStats`.

### Tailscale

[github.com/darthShadow/tailscale](https://github.com/darthShadow/tailscale) patches `v1.106.7`.

- `Options.RelayedDataAllowed` decides for each peer whether non-disco data may go over DERP, and `Conn.DERPDataSuppressed` counts refused copies.
- `Options.RelayedDataSent` reports each data packet queued to a relay, by peer, so the engine counts relayed sends.
- `Options.QUICDontFragment` sets Don't Fragment on every UDP bind, including the socket that replaces one after a rebind.
- `derphttp.Client.StreamDial` and `magicsock.Options.SignalingRegions` let the caller authenticate DERP signaling streams. A region with no nodes returns an error instead of panicking.
- `Options.MaxCallMeMaybeEndpoints` caps the endpoints in each CallMeMaybe message, and the exported `CapEndpoints` makes the same selection.
- `Options.DirectPathRecovery` keeps a direct best address trusted for 2.5 s after its last accepted direct pong or acknowledgment, whatever the round trip, accepts a pong up to 15 s after its ping, and pings a new peer endpoint without ending the trust in the path in use. One jittered timer per peer sends every periodic ping for as long as the peer may be probed, and backs off for a peer with no direct path and no data. `Options.DirectPathProgress` is asked, while a trusted path has had no pong for longer than its cadence, for the send and receipt times of newer acknowledged data; an accepted pair extends the window from the receipt time and never opens one. `Options.DirectPathFunc` publishes the peer's direct path, once at the end of each change to it, with the endpoint lock held: each trusted direct pong for the best address (`Changed` is true for a first validation or a switch), each accepted pair (`FromProgress` is true) and each clear, including the one at the end of the 2.5 s window. It gets the address, the peer's disco key, the pong's round trip (zero for a pair) and the instant the address stops counting as direct (`ValidUntil`, the end of that window). The engine keeps that record, expires it at `ValidUntil` alone, and classifies direct paths from it alone; it never reads `PeerStatus.CurAddr`.
- A bind fix for every caller: a receive function from a closed `Open` never reads a replaced socket.

## Using Shunpike

A consumer module must add the same two `replace` lines to its own `go.mod`. Go ignores `replace` directives in a dependency's `go.mod`, so the lines in this repository do not reach the consumer.

```
replace github.com/quic-go/quic-go => github.com/darthShadow/quic-go v0.0.0-20261225150728-d0b6e09602ee

replace tailscale.com => github.com/darthShadow/tailscale v0.0.0-20261226165144-cfed4e35ab90
```

With `Config.GSO` on Linux, the engine sends several packets in one call and the kernel splits them (UDP GSO). Some kernel versions can damage the packets they split: Linux 7.0.0 to 7.0.10, and builds 254 to 298 of the 6.12 kernel in CentOS Stream 10, RHEL 10 and their rebuilds. On these versions the engine keeps the kernel split off, and logs a warning if `Config.Logger` is set. It reads the release of the running kernel, and on Ubuntu the version in `/proc/version_signature`. A container shares its host's kernel, so it is covered. A virtual machine reports its own kernel, so a fault in the host's kernel is not detected.

If uploads are slow while downloads are normal, set `TS_DEBUG_DISABLE_UDP_GSO=true` and restart the process. Use `true` or `1`: a value that is not a boolean stops the process. On a hypervisor, use `ethtool -K <nic> tx-udp-segmentation off`.

## Versions and Tags

Shunpike releases use `vX.Y.Z` tags. A fork tag is `<upstream version>-shunpike.<N>`: `v0.64.1-shunpike.1` is the first release over quic-go `v0.64.1`. `N` numbers the fork's releases over that upstream version. Between releases, Shunpike's `main` may pin a commit of a fork's `main` by pseudo-version. At a release, the `replace` lines name the fork tags that the release builds against, except for a fork under its fallback: its `main` sits on an upstream head commit that no upstream release carries yet, its `PATCHES.md` names that commit in its `Base:` line, and the release pins it by pseudo-version with no fork tag. Each fork's `PATCHES.md` says when its `main` may do that. Before tagging a release, run `bash scripts/check-ci.sh --release`; CI runs the same rule when it builds a tag.

Pin a version. The Go API changes in v0.5, including `host` and `device`. The v0.5 server also accepts the coordination wire format used by v0.2 through v0.4 clients. Upgrade those clients before moving the server to v0.6, which drops that format.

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
