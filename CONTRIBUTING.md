# Contributing to Shunpike

## Before You Start

Read these files first so your change fits the repository's rules:

- [`CLAUDE.md`](CLAUDE.md) -- design rules, performance goals, public surface compatibility, and commit conventions.
- [`coordination/SPEC.md`](coordination/SPEC.md) -- wire types, limits, and decoder contract.
- `formal/<model>/README.md` -- before editing any Go file, search `formal/*/README.md` for its path; if a TLA+ model covers that file, read that model's README and update the model and its `Fingerprint:` in the same commit.
- [`device/android/README.md`](device/android/README.md) and [`device/apple/README.md`](device/apple/README.md) -- before editing Kotlin or Swift glue.
- `PATCHES.md` in the `quic-go` and `tailscale` forks -- before editing either fork.

## Repository Layout

| Path | Contents |
|---|---|
| `engine/`, `engine/peerhttp3/`, `engine/speedtest/`, `engine/coordclient/` | Core transport engine, HTTP/3 layer, speed tests, and coordination client. |
| `host/` | Server-side coordinator and host engine lifecycle. |
| `device/` | Client core, warm-up controller, loopback gateway, and virtual-time network tests (`device/virtualtime_test.go`). |
| `device/android/`, `device/androidtest/` | Android Kotlin glue and Robolectric test project. |
| `device/apple/`, `device/appletest/`, `Package.swift` | Apple SwiftPM package (`ShunpikeDevice`) and Swift unit tests. |
| `coordination/` | Wire protocol (`protocol`), server/store (`server`, `server/storetest`), signaling (`signaling`), `SPEC.md`, and `vectors/`. |
| `examples/` | Standalone Go module (`examples/host`, `examples/device`, `examples/e2e`) importing only public Shunpike packages. |
| `formal/` | 17 TLA+ formal models checked by TLC and tied to Go code via fingerprints and trace/edge-replay tests. |
| `scripts/` | CI verification scripts (`check-ci.sh`, `check-names.sh`, `checkapi.go`, `verify-formal.sh`, `licenses.go`). |

## Requirements

- **Go:** Matches the version in [`go.mod`](go.mod) (`go 1.27.5`). Run commands with `GOTOOLCHAIN=local` and `GOWORK=off` so workspaces do not override pinned modules.
- **Formal checks:** Java 11 or newer (`scripts/verify-formal.sh` fetches the pinned TLC jar).
- **Android glue tests:** JDK 21 or newer (`device/androidtest`).
- **Apple glue tests:** macOS with Swift (`swift build` / `swift test`).

## Checks

Before committing, run the checks CI runs on pushes and pull requests from the repository root with `GOTOOLCHAIN=local` and `GOWORK=off`:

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

### What Each Check Covers and Its Limits

- **Explorer walks:** `go test -race ./...` skips the six explorer test files that build only without `-race` (`//go:build !race`) and runs `TestEnvelopeSequences` at reduced depth. The two `Explore` commands run the full state-space walks without the race detector.
- **`scripts/check-ci.sh`:** Verifies that both fork pins in `go.mod` are fork tags ([Versions and Tags](README.md#versions-and-tags)), that `examples/go.mod` and [Using Shunpike](README.md#using-shunpike) match them, that `NOTICE` covers third-party licenses, that `examples` import no fork packages, and runs `go tool checklocks -test=false -inferred=false ./...`. Note that `checklocks` checks only `+checklocks` annotations in production code built for the current target OS and build tags; it does not catch unmarked fields, fields reached via a pointer guarded by another struct's lock, test files (`-test=false`), `+checklocksignore` lines, other OS/build-tag files, channel-guarded state, or lock-ordering bugs.
- **`scripts/check-names.sh`:** Refuses consumer-specific names in tracked and unignored Go, Markdown, JSON, shell, Kotlin, Swift, XML, and `go.mod` files (excluding `NOTICE`, `.github/workflows/ci.yml`, and `scripts/testdata/names-bad.*`; `.tla` and `.cfg` files are not scanned).
- **`scripts/checkapi.go`:** Fails if any exported Go API or error leaks a `quic-go` or `tailscale` fork type on the current target platform.
- **`scripts/verify-formal.sh`:** Checks every TLA+ model under `formal/` (requires Java 11+). It verifies each model's `Fingerprint:` against its `Covered Code` files, runs TLC with step-coverage and witness checks for each config in `configs`, and runs the Go edge-replay and trace tests. Use `--model NAME` to run one model, or `--model NAME --fingerprint` to recompute its fingerprint.
- **Platform glue:** `swift build --product ShunpikeDevice` and `swift test` run on macOS; `device/androidtest` runs on Linux or macOS with JDK 21+.

### How CI Runs These Checks

In [`.github/workflows/ci.yml`](.github/workflows/ci.yml), every push and pull request runs all of the checks above (`apple-glue` on macOS, the rest on Linux, with `formal` split into parallel matrix jobs from `scripts/verify-formal.sh --list-jobs-json` using `-Xmx10g -XX:+UseParallelGC`). The `apple-glue` job also compiles the Swift package unsigned for iOS and tvOS.

A weekly schedule (Mondays at 05:23 UTC), a pushed tag, or a manual run (`workflow_dispatch`) also runs every release search listed in `wide_configs` across `formal/*/model.conf` (60-minute job timeout). Start a release run manually from the GitHub Actions tab for the `CI` workflow, with `gh workflow run ci.yml --ref <branch>`, or run one model's wide searches locally with:

```sh
bash scripts/verify-formal.sh --model NAME --wide
```

## Working with Forks

Shunpike pins fork tags (`<upstream-version>-shunpike.<N>`) rather than raw commits. Whenever you bump a fork tag, update all three places together so `scripts/check-ci.sh` stays green:

1. `go.mod` (and `go.sum`)
2. `examples/go.mod` (and `examples/go.sum`)
3. The two `replace` lines under `## Using Shunpike` in [`README.md`](README.md#using-shunpike)

## Submitting Changes

- Keep one commit per feature or fix together with its tests.
- If you edit code covered by a model under `formal/`, update that model and its `Fingerprint:` in the same commit rather than in a follow-up commit.
- Keep all code, comments, and public docs consumer-neutral (no specific consumer names or program kinds).
- If you add or update dependencies, verify `NOTICE` still covers all third-party modules via `scripts/check-ci.sh`.
