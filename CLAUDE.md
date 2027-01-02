# Shunpike

## Related Docs

- [README.md](README.md) -- read `Goals` before speed changes and `Versions and Tags` before breaking changes; read [CONTRIBUTING.md](CONTRIBUTING.md) (`Checks`) before commits.
- [docs/NETWORKS.md](docs/NETWORKS.md) -- read before editing path liveness, probing, recovery, or MTU handling.
- [coordination/SPEC.md](coordination/SPEC.md) -- read before editing wire types, limits, or decoders.
- `formal/<model>/README.md` -- each lists the files its TLA+ model covers. Search them for a file's path before editing it, and read the README of each model that covers it.
- [device/android/README.md](device/android/README.md) and [device/apple/README.md](device/apple/README.md) -- read before editing Kotlin or Swift glue.
- `PATCHES.md` in the `quic-go` and `tailscale` forks -- read before editing either fork.

## Design

- **General-purpose library:** Never shape APIs, defaults, or docs for one consumer. `bash scripts/check-names.sh` enforces consumer-neutral naming across tracked files.
- **Defaults over options:** Keep server and app integration simple. Pick reasonable defaults instead of adding knobs or options, and justify every kept knob or option with a named case.
- **Self-adjusting network limits:** Let network-dependent limits adjust to observed link conditions; never tune a fixed constant per slow-link report.
- **Feature placement:** Put generic opt-in transport features in `engine` and generic client features in `device`, not in each server's or app's own implementation.
- **No leaked fork types:** No exported API or error may name or unwrap to a `quic-go` or `tailscale` fork type (`go run scripts/checkapi.go` checks the current target platform).

## Performance

- **Judge against both goals:** Every change to `engine`, `peerhttp3`, or the forks must meet both clean-path cost and lossy/long-path goals in `README.md`.
- **Measure both directions:** Measure upload and download separately on the same link, recording speed, CPU at both ends, wire bytes, run count, and the active limiter.
- **Inspect every run and seed:** Never rely on averages alone; averages hide single-seed collapses.
- **Cost order:** Cut work per packet, idle timers, and per-connection memory before batching, and batch before adding concurrency.
- **Receive path:** Never block the single-worker receive path on serving engines (`Policy.BlockReceiveQueue` stays off whenever `Config.Serve` is set).

## Public Surfaces and Compatibility

- **Surfaces to protect:** Exported Go APIs of packages in `README.md`, defaults, errors; `server.Store` (`storetest` contract); wire format (`coordination/SPEC.md`, `coordination/vectors/`, `protocol.Revision`) and the unversioned `engine/speedtest/wire.go` HTTP form; app-parsed strings and JSON (platform JSON, `Status`, `Action`, `LossProfile`); Android and Apple stored key names; lowest supported OS versions, consumer `replace` lines, and pinned fork tags.
- **Wire revisions:** `coordination/SPEC.md` decides when a new `protocol.Revision` is required. Exact-equality clients turn Direct off on unknown revisions; test wire changes across all four old/new client-server pairs.
- **Removals and release notes:** Deprecate before removing (keep the old behavior and name the replacement), and ask the user in a direct question before removing a public name. Release notes state breaks, upgrade order, and what older peers lose.

## Network Tests and Commits

- **Deterministic regressions:** Add deterministic network-fault regressions to Shunpike's simulated suite (`device/virtualtime_test.go`). Use a Linux lab for kernel GSO, socket buffers, router queues, CPU cost, and real sleep.
- **CI platform limits:** CI cross-compiles Go for Android, iOS, and Windows, runs the Android glue tests under Robolectric on Linux (`device/androidtest`), and builds and tests the Apple glue on macOS (`swift test`); it runs no Go tests on Windows and no tests on an Android emulator or mobile device.
- **Formal checks:** Watch any new check that runs Go code fail once for the right reason on a bug or one throwaway break in the code; keep no planted faults, lists of them, or reruns. Review model-only rules by reading instead.
- **Commits:** Make one commit per feature or fix with its tests (combine very small ones). Any edit to code covered by a model under `formal/` updates that model and its `Fingerprint:` in the same commit; never make a sync-only follow-up commit.
