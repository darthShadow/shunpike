# Performance and Reliability

## Performance

Unless marked as simulator runs, the numbers below used the real Linux network stack on an emulated link, with both ends on one machine, one connection, and packet loss in the payload's direction only -- not the open internet. Plain HTTPS is HTTP/1.1 over TLS 1.3 on one connection with three TCP setups: CUBIC with Linux's stock buffers, BBR with a 32 MiB send buffer (receive buffer left to the kernel; on uploads, the client is the sender), and BBR with 128 MiB buffers on both ends (measured at 350 ms only). No CPU comparison is made across transports because kernel work cannot be separated on a virtual link, and wire bytes are counted after drops, so no overhead comparison is given under loss.

### When Plain HTTPS Wins and When Shunpike Wins

- **Clean short and 100 Mbit/s links (plain HTTPS wins):** With stock CUBIC, plain HTTPS is slightly faster on the clean 1 ms 1 Gbit/s link (~953 vs ~920--940 Mbit/s) and clean 100 Mbit/s link (~95 vs ~93--94 Mbit/s) and sends no background liveness pings.
- **Long lossy links with large buffers (BBR HTTPS wins):** At 350 ms with 1% or 4% loss, BBR with 128 MiB buffers on both ends beats Shunpike in sustained speed (~770--790 vs ~485--530 Mbit/s at 1%; ~600 vs ~385--395 Mbit/s at 4%) and far outpaces it in the first 10 seconds (~270--365 vs ~47--75 Mbit/s). Shunpike's slow climb on long lossy links is a real weakness.
- **Blocked or throttled UDP (keep a regular HTTPS route):** Where a network blocks UDP, no direct path forms and traffic needs your regular HTTPS route. Where UDP is throttled, a slow path may still connect and the application decides when to fall back.
- **Stock TCP, lossy 40 ms links, and link cuts (Shunpike wins):** Without 128 MiB buffers on both ends, Shunpike outpaces stock CUBIC and BBR (32 MiB send buffer) on 40 ms and 350 ms 1 Gbit/s links, and resumes much faster after 3 s or 12 s cuts. Measure both routes on your network.

### Shunpike `v0.4.0-rc.1` Versus Plain HTTPS (Linux Emulated Link)

Rounded medians on a single bulk stream (`v0.4.0-rc.1`, whose code matches `v0.4.0-rc.2`, using default adaptive loss control):

| Link (Down / Up) | Shunpike `v0.4.0-rc.1` | HTTPS CUBIC (Stock) | HTTPS BBR (32 MiB Send) | HTTPS BBR (128 MiB Both) |
|---|---|---|---|---|
| 1 Gbit/s, 1 ms, 0% loss | ~920 / ~940 Mbit/s | ~953 / ~953 Mbit/s | ~937 / ~937 Mbit/s | -- |
| 1 Gbit/s, 40 ms, 0% loss | ~935 / ~930 Mbit/s | ~560 / ~560 Mbit/s | ~720 / ~730 Mbit/s | -- |
| 1 Gbit/s, 40 ms, 1% loss | ~935 / ~935 Mbit/s | ~3 / ~3 Mbit/s | ~295 / ~290 Mbit/s | -- |
| 1 Gbit/s, 40 ms, 4% loss | ~905 / ~910 Mbit/s | ~1.3 / ~1.3 Mbit/s | ~210 / ~210 Mbit/s | -- |
| 1 Gbit/s, 350 ms, 0% loss | ~920 / ~925 Mbit/s | ~69 / ~69 Mbit/s | ~82 / ~82 Mbit/s | ~905 / ~905 Mbit/s |
| 1 Gbit/s, 350 ms, 1% loss | ~530 / ~485 Mbit/s (1st 10 s: ~75 / ~74) | ~0.5 / ~0.7 Mbit/s | ~30 / ~32 Mbit/s | ~770 / ~790 Mbit/s (1st 10 s: ~365 / ~365) |
| 1 Gbit/s, 350 ms, 4% loss | ~385 / ~395 Mbit/s (1st 10 s: ~47 / ~53) | ~0.25 / ~0.18 Mbit/s | ~24 / ~24 Mbit/s | ~600 / ~600 Mbit/s (1st 10 s: ~270 / ~305) |
| 100 Mbit/s, 61 ms, 0% loss | ~94 / ~93 Mbit/s | ~95 / ~95 Mbit/s | ~93 / ~92 Mbit/s | -- |
| 100 Mbit/s, 61 ms, 1% loss | ~93 / ~93 Mbit/s | ~2 / ~2 Mbit/s | ~91 / ~91 Mbit/s | -- |
| 100 Mbit/s, 61 ms, 4% loss | ~91 / ~91 Mbit/s | ~0.8 / ~0.8 Mbit/s | ~89 / ~89 Mbit/s | -- |

At 350 ms without loss, stock CUBIC (~69 Mbit/s) and BBR with a 32 MiB send buffer (~82 Mbit/s) are limited by socket buffers: the same BBR setup with 128 MiB buffers on both ends reaches ~905 Mbit/s.

Across the 1 Gbit/s runs, Shunpike's own processes used about 4.5 to 9.4 CPU-s/GB on the sender and 7.3 to 11.2 CPU-s/GB on the receiver. In an earlier Linux lab run on an idle 40 ms link (development build `de1695da956c`, with `DefaultDialPolicy`'s 3 s keepalive), each side sent about 1,000 packets per minute and spent about 130 ms of CPU per minute.

### Repeated Requests, Link Cuts, and Upgrading from `v0.2`

| Scenario (100 Mbit/s Down) | Shunpike `v0.4.0-rc.1` | Shunpike `v0.2.1` | HTTPS BBR (32 MiB Send) |
|---|---|---|---|
| Repeated 32 MiB ranges, 61 ms, 0% loss | ~92.5 Mbit/s | ~93 Mbit/s | ~93 Mbit/s |
| Repeated 32 MiB ranges, 61 ms, 4% loss | ~86 Mbit/s (slowest ~82) | ~27--30 Mbit/s | ~86.5 Mbit/s (slowest ~78) |
| 3 s link cut, 40 ms (time to first byte) | ~0.17 s (same request) | ~0.33 s (same request) | ~1.0 s (same request) |
| 12 s link cut, 40 ms (time to first byte) | ~0.33 s (new connection) | ~1.2 s (new connection) | ~7.9 s (same request) |

All repeated-range runs finished with zero failed requests on one reused connection, with or without a 1 s pause between ranges. In the cut runs, the client retried only after a transport error: on the 12 s cut, Shunpike hit its 10 s idle timeout and reconnected, while HTTPS stayed on the same request until data resumed.

Compared with `v0.2.1` and `v0.2.2`, `v0.4.0-rc.1` lifts 350 ms lossless uploads from ~106 to ~925 Mbit/s and prevents 4% loss collapses (~905--910 vs ~33--44 Mbit/s at 40 ms; ~91 vs ~22--71 Mbit/s at 100 Mbit/s). It also cuts cold first-byte latency on 1 ms downloads from ~608 to ~11 ms. On clean 1 ms and 100 Mbit/s 1% loss downloads, `v0.2.1` was about 1% to 1.5% faster in bulk goodput (~935 vs ~920 Mbit/s and ~94 vs ~93 Mbit/s).

### Steady Loss, Bursts, Jitter, and Shallow Queues

Shunpike's default congestion control (`LossAutomatic`) uses adaptive BBRv3: it learns steady path loss from unqueued rounds and adjusts its probe gain and loss tolerance instead of collapsing when steady loss exceeds a fixed 5% threshold. The table below compares the shipped default adaptive sender against the older fixed-5% BBRv3 sender on 120-second single-flow downloads (in-memory virtual-clock simulator unless marked Linux namespaces).

| Condition | Metric | Adaptive (Default) | Older Fixed-5% BBRv3 | Environment |
|---|---|---|---|---|
| 100 Mbit/s, 61 ms RTT, 0% loss, 1 BDP queue | Worst goodput / drops | ~93 Mbit/s / 0.01% | ~94 Mbit/s / 0.02% | Simulator |
| 100 Mbit/s, 61 ms RTT, 0% loss, 0.1 BDP shallow queue | Worst goodput / drops | ~92 Mbit/s / ~0.5% | ~91 Mbit/s / ~0.5% | Simulator |
| 100 Mbit/s, 61 ms RTT, 0% loss, CoDel queue | Median sustained / drops | ~93 Mbit/s / ~0.05% | ~94 Mbit/s / ~0.1% | Linux namespaces |
| 100 Mbit/s, 61 ms RTT, 4% random loss | Worst last-30s goodput | ~87 Mbit/s | ~2 Mbit/s | Simulator |
| 100 Mbit/s, 120 ms RTT, 5% random loss | Worst last-30s goodput | ~85 Mbit/s | <1 Mbit/s | Simulator |
| 100 Mbit/s, 61 ms RTT, 4% loss in 5-packet bursts | Worst last-30s goodput | ~88 Mbit/s | ~23 Mbit/s | Simulator |
| 100 Mbit/s, 100 ms RTT, 5% loss + 30 ms jitter | Worst last-30s goodput | ~88 Mbit/s | <1 Mbit/s | Simulator |
| 100 Mbit/s, 61 ms RTT, 12% random loss | Worst last-30s goodput | ~74 Mbit/s | <1 Mbit/s | Simulator |
| 100 Mbit/s, 61 ms RTT, 18% random loss | Median last-30s goodput | ~65 Mbit/s | <1 Mbit/s | Simulator |
| 100 Mbit/s, 61 ms RTT, 25% random loss | Median last-30s goodput | ~55 Mbit/s | <1 Mbit/s | Simulator |
| 200 Mbit/s behind 60 Mbit/s policer, 61 ms RTT | Worst goodput / drops | ~55 Mbit/s / ~2.4% | ~55 Mbit/s / ~2.8% | Simulator |

On shallow queues without loss, adaptive BBRv3 stayed near the ~0.5% drop level of a fixed 5% limit rather than inflating queue drops like a fixed 15% limit (~1.2% worst drops). Known adaptive limits (such as app-limited flows and paths above 37.5% loss) are listed in [Networks, Limits, and Troubleshooting](NETWORKS.md#bad-links).

Repeated short outages are a known limit of `v0.4.0`: independent random loss and bursts of a few packets hold up as in the table above, but on simulated 120 to 1,000 Mbit/s links with a 55 ms base round trip losing 8% to 15% of packets in repeated short outages (20 ms or 60 ms, plus a mixed 2 ms/30 ms profile), roughly one in five 40-second downloads averaged below 60% of post-loss line capacity (median ~70%, worst ~10%). Slow runs of this kind were also seen in user testing of `v0.4.0-rc.1` on a satellite line, though not every satellite line is shown to behave this way.

### What Has Not Been Measured

- **Cross-transport CPU cost and pre-drop wire overhead under loss:** Kernel work cannot be attributed per transport on a virtual link, and wire bytes were counted after drops.
- **Open-internet paths and real phones:** All numbers above are from emulated local links and simulators; no throughput, CPU, thermal, or battery measurements exist on physical Android or iOS devices.
- **Untested network shapes:** See [Networks, Limits, and Troubleshooting](NETWORKS.md#ordinary-networks).

## Reliability and Testing

### What Is Tested

- **Unit, race, and end-to-end Go tests:** Every push runs `go vet`, `go test -race ./...`, and the process-level `examples/e2e` suite on Linux, covering enrollment, direct HTTP/3 fetches, speed tests, metered-network refusal, withdrawal, and key replacement.
- **Deterministic virtual-time network tests:** `device/virtualtime_test.go` runs real engines, magicsock, QUIC, HTTP/3, coordination, and `device.Client` inside Go's `testing/synctest` bubble on an in-memory UDP network, exercising outages, path switches, and fallback decisions without flaky wall clocks.
- **Exhaustive state-space explorers:** Six Go explorer suites (`//go:build !race`) plus `TestEnvelopeSequences` walk real code through every event ordering within their bounds (device warm-up, gateway, advice, credentials, memory store, and engine network changes).
- **17 TLA+ formal models:** The [`formal/`](../formal/) directory holds 17 TLA+ specifications checked by TLC in CI on every push and pull request (with wider release searches run weekly and on tags). They cover adaptive BBRv3 decisions, coordination client retries, device lifecycle, directory revocation, engine admission, host handover, HTTP/3 pooling and request handling, magicsock send errors, MTU recovery, path publication and recovery, receive lifecycle, relay queues, signaling streams, stats snapshots, and goroutine wake-ups. Each model's fingerprint is verified against its covered Go files in CI, and Go trace/edge-replay tests hold the models to the implementation.
- **Fuzzing and wire vectors:** CI fuzzes registration decoding, netmap decoding, and speed-test request parsing, and validates the coordination decoders against the JSON test vectors in `coordination/vectors/`.
- **Static checks and security:** CI runs `checklocks` (on `+checklocks` annotations in production code), `scripts/checkapi.go` (ensuring no exported API leaks a fork type), `scripts/check-ci.sh` (fork tag pins and `NOTICE` license coverage), `scripts/check-names.sh`, `golangci-lint`, and `govulncheck`.
- **Platform glue and cross-compilation:** CI cross-compiles Go library packages for Android, iOS, and Windows (without cgo), runs Android Kotlin unit tests on Linux under Robolectric (API levels 24 and 36), and compiles and tests the Apple Swift package (`ShunpikeDevice`) on macOS (plus unsigned iOS and tvOS builds).

### What Is Not Tested

- **Real phones:** Nothing in Shunpike has been tested on physical Android or iOS devices. CI runs no Android emulator and no iOS or tvOS simulator tests.
- **Windows runtime:** CI compiles Shunpike for Windows, but runs no Go tests on Windows.
- **Untested network shapes:** See [Networks, Limits, and Troubleshooting](NETWORKS.md#ordinary-networks).
