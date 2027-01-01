# Shunpike

Shunpike is a Go library that connects peers over a direct UDP path and runs QUIC across it, carrying HTTP/3 and any protocol an application registers. A coordination service tells each device which peers it may contact. The engine turns that peer list into direct QUIC connections.

If a direct connection is slow or drops, see [`docs/NETWORKS.md`](docs/NETWORKS.md) for known causes, limits, and what to collect.

## Status

Shunpike is pre-1.0. The exported Go API and the coordination wire protocol can change in any release before 1.0. It is a general-purpose Go transport library for direct connections between a host and its devices: one QUIC endpoint per engine that dials and accepts HTTP/3 and any registered ALPN protocol, with no engine TCP client and no built-in data relay. HTTP/1.1 runs on each platform's own stack, except in `engine/speedtest`, whose regular-route tests use Go's `net/http`. Shunpike builds against forks of quic-go and Tailscale (see [Forks](#forks)).

## Goals

On a clean, short path, a transfer over Shunpike should cost as close as possible to a single HTTP/1.1 or HTTP/2 stream over TCP: bytes on the wire, requests, connections and CPU per second of transfer. On a lossy or long path it should deliver better throughput, startup and seek times than that stream. Judge each change to the engine, `peerhttp3` or the forks against both conditions.

Shunpike picks reasonable defaults rather than adding options, and every kept option must justify itself. Generic opt-in transport features belong in `engine`, and generic client features belong in `device`.

## Using Shunpike

A consumer module must add the same two `replace` lines to its own `go.mod`. Go ignores `replace` directives in a dependency's `go.mod`, so the lines in this repository do not reach the consumer.

```
replace github.com/quic-go/quic-go => github.com/darthShadow/quic-go v0.66.0-shunpike.9

replace tailscale.com => github.com/darthShadow/tailscale v1.106.7-shunpike.4
```

## Packages

Start with `host` and `device` to embed direct connections, `engine` for custom protocols, or `coordination` to run a coordination service or store.

| Package | What it does |
|---|---|
| `host` | Server kit for embedding a coordinator (`Coordination`, no UDP socket, runs on any replica) and one running engine generation (`Host`) over a `server.Store`. Mount `speedtest.NewHandler` on both HTTP/3 and HTTPS to serve speed tests. |
| `device` | Client core for embedding in an app to reach one host over direct GET and HEAD requests through a token-scoped loopback gateway (headers stay in memory), manage engine warm-up and fallback actions, and run `CheckSpeed`, `FullSpeed`, `PlaybackSpeed`, and opt-in `SetSpeedWatch`. Platform glue lives in [`device/android`](device/android/README.md) and [`device/apple`](device/apple/README.md). |
| `engine` | Owns one Tailscale magicsock bind and one QUIC endpoint (`SetPeers`, `SetAdvertisedEndpoints`, `Handle`, `Dial`, `Ready`, `Path`, `Endpoints`, `Link`, `WatchLinks`, `Shutdown`, `Close`). Relayed data stays denied unless `Config.RelayedDataAllowed` permits the peer. Also provides explicit local probes (`ProbeCapabilities`, `ProbeNAT`, `ProbePortMapping`), which disable Tailscale network namespace binding for the process. |
| `engine/peerhttp3` | Serves and dials HTTP/3 as one protocol on an engine's QUIC endpoint. Servers re-check peer leases on every request; clients pin the peer's SPKI SHA-256 digest. |
| `engine/speedtest` | Tests whether direct HTTP/3 or regular HTTP/1.1 carries a needed rate (`Check`, `Watch`) or measures kept speed (`FullSpeed`, about 8 s, at most 200 MB; live updates via `WithProgress`). Never uses HTTP/2 or a relayed path, and knows nothing about metered networks. |
| `engine/coordclient` | Keeps an engine registered with a coordination service and follows its netmap (`Run`). |
| `engine/cmd/peerhttp3` | Standalone command serving or timing `/media` and `/bench` over `peerhttp3` with a static peer graph. |
| `coordination/protocol` | Standard-library wire types, strict decoding, canonical `NetmapVersion` hashing, and signaling `CheckFrame`. |
| `coordination/server` | `Store` interface (including per-label host ownership), an in-memory store, `Server`, and `Directory` cache; imports no Tailscale packages. |
| `coordination/signaling` | Discovery-only DERP `Region` for a `Server` and its `Directory`. |
| `coordination/server/storetest` | Clock-independent conformance test suite (`storetest.Run`) for `Store` implementations, covering device admission, key uniqueness, host label ownership, retention, and concurrent writes. |
| `examples` | Separate Go module with `examples/host`, `examples/device`, and `examples/e2e`, importing only Shunpike packages. See [`examples/README.md`](examples/README.md). |

`coordination/SPEC.md` states the wire rules and limits, and `coordination/vectors/` pins them. Authentication and account policy belong to the embedding application.

## What Your Program Must Handle

- **Fallback route:** Keep an external fallback route. Shunpike has no built-in data relay and no engine TCP client.
- **Caller authentication:** `Conn.Peer()` and `peerhttp3.ConnFromContext` map incoming packets by source IP and port and do not cryptographically prove who called. Authenticate protected requests in your application handlers (`host/doc.go`).
- **Mid-transfer retries:** Decide which requests are safe to retry after path loss or key changes (`peerhttp3.Transport`).
- **Datagram size and blocking:** Handle `*engine.DatagramTooLargeError` (usable payload starts below 1,200 bytes and can drop temporarily after a brief outage) and note that `SendDatagram` blocks without a context once 32 datagrams are queued (`engine/conn.go`).
- **Store trust domain and netmap caps:** One `server.Store` is one trust domain capped at 256 live hosts and 1 MiB per encoded netmap (`host/doc.go`, `coordination/protocol/validate.go`). `Server.ClaimHost` and `Server.PutHost` do not refuse a 257th live host, after which `protocol.DecodeNetmap` rejects the netmap for every `DecodeNetmap` and `coordclient` client of that store (existing connections do not drop immediately).
- **Store host ownership:** A custom `server.Store` keeps one `HostOwner` record per label and fences `PutHost`, `PutConfirmation`, and `DeleteHost` by it (`coordination/server/store.go`). `HostOwner` reads the active owner without creating a record; `ClaimHost` atomically replaces `prev` (`""` matches only an absent or expired record; repeating the current `owner` is a no-op; empty `owner` or mismatched `prev` returns `ErrStaleHost`) and immediately hides any earlier owner's entry and confirmations from `Hosts` and `Confirmations`. `PutHost` and `PutConfirmation` return `ErrStaleHost` for an empty or mismatched owner and `ErrHostUnclaimed` when a non-empty owner finds no active record; `DeleteHost` hides the entry and confirmations and rotates the owner to a fresh unheld random value (never `""`), returning `ErrStaleHost` when `owner` is empty or does not match the recorded owner (including an absent record). Owner and tombstone records stay held until the greatest retention deadline since the current claim (`HostOwnerRetention`, 1 hour, past `max(deadline, now)` of the claim, each `PutHost`, and each live `PutConfirmation` write; no later shorter write or deletion lowers it), and multi-process stores must use one clock for that retention. Concurrent writes serialize per label and live node key, and a live host outranks devices (`PutDeviceReplacing` returns `ErrNodeKeyConflict`) and evicts any device or other label holding its key (rotating a displaced live host's owner; a lapsed entry goes alone). Verify custom stores with `storetest.Run` (`coordination/server/storetest`).
- **Host replacement:** Each `host.Start` claims its label (`host/doc.go`, `host/host.go`). When another host claims the label or takes its node key under another label, the replaced host learns this only after the store refuses a write (`ErrStaleHost`), because `Status()` does not read the store; until then both hosts may serve and report `Status().Ready` true. Once marked replaced, `Status().Ready` stays false, `Status().PublishErr` keeps the `ErrStaleHost` error, both publication loops stop, it makes no further host or confirmation writes, and `Shutdown` does not delete the label's host entry -- yet it keeps serving existing connections until you stop it or its packet permit ends. Stop the old host before starting the next, or use non-overlapping `PacketPermitDeadline` functions, if overlap is not allowed. A claim replaces the prior host for good: it stays replaced even if the `Start` that claimed the label then fails. (If a store loses all records and holds no owner, a host that has not learned it was replaced reclaims its label on its next write; on a networked store, a timed-out claim applied late can still take the label and stop publication until a new `Start` runs.)
- **Device scope and platform state:** `device` serves one host over GET and HEAD only, expects signaling region ID 0 when explicit regions are listed (`device/doc.go`), and refuses speed tests with `ErrMetered` unless the call sets `allowMetered` whenever the process never calls `SetPlatform` (leaving network cost unknown).
- **Blocking receive queue:** `Policy.BlockReceiveQueue` applies only to non-serving engines and pauses sibling peers on the same socket while waiting (`engine/policy.go`).
- **Speed test byte budgets and slots:** `engine/speedtest` moves up to 200 MB per full run with no cumulative per-caller byte cap (add a server rate limit if needed). An early-stopped HTTP/3 download check can leave its slot taken for a few seconds, so retry shortly after a busy refusal.
- **Persistent node identity:** `engine.GenerateNodePrivate` is non-exportable; generate and save 32 random bytes yourself and pass them to `NodePrivateFromBytes` (`engine/engine.go`).
- **Multi-replica registration without signaling:** When signaling is off, route `/registration` to the replica with the attached `Host` or call `Coordination.ReloadLocal` (`host/doc.go`).

## Networks

See [`docs/NETWORKS.md`](docs/NETWORKS.md) for ordinary and damaged network coverage, outage recovery behavior, path liveness and ping costs, Linux UDP GSO kernel faults and workarounds, and what to collect when Direct is slow.

## Versions and Tags

Shunpike releases use `vX.Y.Z` tags. A release candidate `vX.Y.Z-rc.N` comes before a release for programs that test it, and Go's `latest` skips it. A fork tag is `<upstream version>-shunpike.<N>`: `v0.64.1-shunpike.1` is the first release over quic-go `v0.64.1`, where `N` numbers the fork's releases over that upstream version. Shunpike's `main` and every release pin fork tags only, never commits, including when a fork sits on an unreleased upstream commit under its fallback (each fork's `PATCHES.md` states when that fallback applies).

Pin a version. v0.5 is the planned overhaul; its server is planned to accept the v0.2--v0.4 format and v0.6 is not, so move every client to v0.5 before any server to v0.6, and use your regular route whenever the revision you receive is not one you know.

## What Is Planned

Future work focuses on simplifying the public Go and wire surfaces, reducing fork maintenance, broadening reach across restrictive networks and additional platforms, and expanding automated network coverage and documentation. None of this direction carries a committed schedule or fixed order.

## Forks

Shunpike carries required transport and path-recovery changes as patch series on the `main` branch of two forks. `PATCHES.md` in each fork lists every patch, opt-in boundary, and test.

### quic-go

[github.com/darthShadow/quic-go](https://github.com/darthShadow/quic-go) patches `v0.66.0` for opt-in BBRv3 with a quiche-based pacer and a self-adjusting loss limit (`Config.BBRLossThresholdPercent = BBRLossThresholdAutomatic`), ACK decimation, PMTU black-hole recovery, non-UDP DF/GSO adapters and scaled stream gap limits, receive subscriptions, a waiting receive queue (`Config.BlockReceiveQueue`), connection delivery-rate/MTU/ack stats, `Conn.ProbeNow`, and handshake resend (`Config.ResendHandshake`).

Changes affecting callers setting no option or recovery limits to know:

- `Conn.ProbeNow` requests up to two PING-only 1-RTT probes in PTO backoff with outstanding data and, after handshake confirmation, queues a 1-RTT ACK whenever the highest-numbered received application-data packet arrived within the last 1 s. If that highest-numbered packet is older than 1 s (for example, when the two ends return more than about 1 s apart and no higher-numbered packet arrived in that window), no ACK is queued. If that single ACK is lost, recovery still waits for the next PTO or hits the idle timeout (10 s by default).
- Three upstream stream fixes apply to all callers: concurrent `AcceptStream` calls no longer miss a wake-up (#6457), and stream-limit errors no longer race on the limit (#6456). After a connection close or a peer reset, a stream whose data and FIN have all arrived still delivers the remaining bytes and `io.EOF` (#6535); incomplete streams still fail and `CancelRead` still stops reads at once.
- Always-on runtime and HTTP/3 changes: the 42,000-packet congestion-window ceiling, an app-limited signal (ignored by the default sender), non-UDP value-address comparisons, timer-reset deduplication, buffer release for refused packets, full first HTTP/3 DATA packets with stream resets after cut-off responses, 128 KiB `io.ReaderFrom` copies, `EnableFullDuplex`, closing each HTTP/3 `Transport` request body exactly once on every path (including request end, failed `RoundTrip`, and failed header writes even when a response arrives), HTTP/3 header encoding, `100 Continue`, and `http.NoBody` fixes, HTTP/3 connection-pool cleanup, and loss-timer, packet-number decode, and client first-RTT handshake PTO backoff fixes (see the fork's `PATCHES.md`).

### Tailscale

[github.com/darthShadow/tailscale](https://github.com/darthShadow/tailscale) patches `v1.106.7` for per-peer relayed-data policy and accounting, authenticated DERP signaling streams, socket Don't Fragment (`SupportsDF`), IPv6 port (`Conn.LocalPort6`), and granted UDP receive buffer (`Conn.ReceiveBufferBytes`) reporting, CallMeMaybe endpoint capping, `DirectPathRecovery` (with `DirectPathProgress` and `DirectPathFunc`), Android local-network `EPERM` handling, and UDP GSO packet trains (`SendSegments`).

Changes affecting callers setting no option include the DERP connect watchdog (a connect whose watchdog fired fails, over TCP too), single-heartbeat-timer enforcement per peer, the closed-bind receive lifetime fix, static-endpoint and home-region locking, QUIC handshake-retry mirror filtering, Android-only local-network `EPERM` handling, netcheck and local IPv6 endpoint port fixes, avoiding repeated batches after a rebind retry without UDP GSO, reading `AssumeNetworkUp` once, separate relay discovery queues, and `wsconn` wrong-type `CloseNow` and deadline fixes (see the fork's `PATCHES.md`).

## Working on Shunpike

Read [`CLAUDE.md`](CLAUDE.md) for contributor rules, [`coordination/SPEC.md`](coordination/SPEC.md) for the wire contract, [`examples/README.md`](examples/README.md) for runnable examples, and the `README.md` in each folder under [`formal/`](formal/) for what that model checks.

### Checks

Before a commit, run the checks CI runs on pushes and pull requests from the repository root with `GOTOOLCHAIN=local` and `GOWORK=off`:

```sh
go vet ./...
go build ./...
for goos in android ios; do
  pkgs=$(CGO_ENABLED=0 GOOS=$goos GOARCH=arm64 go list -e -f '{{if ne .Name "main"}}{{.ImportPath}}{{end}}' ./...)
  CGO_ENABLED=0 GOOS=$goos GOARCH=arm64 go build $pkgs
done
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
go test -race ./...
go test -run '^$' -fuzz '^FuzzDecodeRegistration$' -fuzztime 10s ./coordination/protocol/
go test -run '^$' -fuzz '^FuzzDecodeNetmap$' -fuzztime 10s ./coordination/protocol/
go test -run '^$' -fuzz '^FuzzParseAndDecode$' -fuzztime 10s ./engine/speedtest/
go test -count=1 -timeout 18m -run 'Explore|^TestEnvelopeSequences$' -skip '^TestExploreInlineController$' ./...
go test -count=1 -timeout 18m -run Explore ./device/internal/warm/
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run
bash scripts/check-ci.sh
bash scripts/check-names.sh
go run scripts/checkapi.go
(cd examples && go vet ./... && go test -race -count=1 ./...)
bash scripts/verify-formal.sh
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
swift build --product ShunpikeDevice
swift test
(cd device/androidtest && ./gradlew --no-daemon test)
```

`go test -race ./...` skips the six explorer test files that build only without `-race` (`//go:build !race`) and runs `TestEnvelopeSequences` at reduced depth, so the two `Explore` commands run those walks without the race detector. `scripts/check-ci.sh` verifies that both fork pins in `go.mod` are fork tags ([Versions and Tags](#versions-and-tags)), that `examples/go.mod` and [Using Shunpike](#using-shunpike) match them, third-party license coverage in `NOTICE`, that `examples` import no fork packages, and `go tool checklocks -test=false -inferred=false ./...`. `checklocks` checks only `+checklocks` annotations in product code built for the current target and build tags. It does not catch unlocked access to unmarked fields or packages, fields reached through a pointer or helper struct guarded by another struct's lock, code in test files (`-test=false`) or on `+checklocksignore` lines, files built only for other operating systems or build tags, state guarded by a channel, or lock-ordering mistakes. `scripts/check-names.sh` refuses product-specific names in tracked and unignored Go, Markdown, JSON, shell, Kotlin, Swift, XML, and `go.mod` files (excluding `NOTICE`, `.github/workflows/ci.yml`, and `scripts/testdata/names-bad.*`; other file types such as `.tla` and `.cfg` are not scanned). `scripts/checkapi.go` fails if any exported API leaks a fork type on the current target platform. `scripts/verify-formal.sh` (requiring Java 11 or newer) checks every TLA+ model under `formal/`: it verifies each model's `Fingerprint:` against its `Covered Code` files, runs TLC with step-coverage and witness checks for each configuration in `configs`, and runs the Go edge-replay and trace tests (`--model NAME` checks one model; `--model NAME --fingerprint` recomputes its fingerprint). `swift build --product ShunpikeDevice` and `swift test` run on macOS; `device/androidtest` requires JDK 21 or newer.

CI runs all of these on every push and pull request (`apple-glue` on macOS, the rest on Linux, with `formal` split into parallel matrix jobs from `scripts/verify-formal.sh --list-jobs-json`, each with `-Xmx10g -XX:+UseParallelGC`). In [`.github/workflows/ci.yml`](.github/workflows/ci.yml), the `apple-glue` job also compiles the Swift package for iOS and tvOS unsigned (step "Compile for iOS and tvOS"). A weekly run (Mondays at 05:23 UTC), a pushed tag, or a manual run (`workflow_dispatch`) adds a `formal` job for every release search listed in `wide_configs` across `formal/*/model.conf` (60-minute job timeout). Start a release run in CI by hand from the GitHub Actions tab for the `CI` workflow or with `gh workflow run ci.yml --ref <branch>`, or run one model's release searches locally with `bash scripts/verify-formal.sh --model NAME --wide`.

## License

Shunpike is licensed under BSD-3-Clause. See `LICENSE`. `NOTICE` lists the licenses of third-party modules.
