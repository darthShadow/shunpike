# Shunpike Examples

This directory is a standalone Go module (`github.com/darthShadow/shunpike/examples`) with two runnable binaries and an end-to-end test suite:

- `examples/host`: an example server embedding `host.Coordination` and `host.Host`. It serves coordination and signaling under `/direct`, serves two synthetic resources (`/meta` and a 4 MiB `/stream`) over both direct HTTP/3 and HTTPS, and mounts `speedtest.NewHandler` at `/speedtest` on both.
- `examples/device`: an example CLI client embedding `device.Client`. It enrolls with the host, answers `ActionCredential` requests via `/enroll`, fetches `/meta` and `/stream` over the direct path (falling back to regular HTTPS if Direct is unavailable), checks byte length and SHA-256 against `/meta`, and runs speed tests when the network is reported unmetered.
- `examples/e2e`: process-level tests that build and run both binaries against an ephemeral certificate authority.

Both commands import only public Shunpike packages (`host`, `device`, `engine`, `engine/peerhttp3`, `engine/speedtest`, `coordination/protocol`, `coordination/server`), never the `quic-go` or `tailscale` forks. `examples/go.mod` replaces `github.com/darthShadow/shunpike` with `../` so everything builds against this checkout. Run every `go` command below from the `examples/` directory.

Before embedding Shunpike in a production program, read [What Your Program Must Handle](../docs/INTEGRATION.md).

## Example-Only Authentication

Do not reuse `examples/host`'s authentication in a real server:

- `/enroll`, `/withdraw`, and `/state` are guarded by one shared dev token (`--dev-token` or `SHUNPIKE_EXAMPLE_TOKEN`), compared in constant time. With no token set, all three routes answer `401`.
- Device credentials are HMAC-SHA256 tokens signed with a random 32-byte in-memory secret generated at startup. `/enroll` returns `Bearer <credential>` in `credential_header`, which the device sends in `Authorization` on `/direct/*`. Restarting the host invalidates every issued credential.
- `GET /state?node_key=<key>` exposes direct, regular, and speed-test request counts, active QUIC connection counts, and signaling stream state so tests can verify withdrawal, key replacement, and metered-network refusal.

A real server authenticates users with its own identity system and calls `Coordination.Enroll`, `Coordination.Withdraw`, and `Coordination.WithdrawIf` from its login, session, and logout flows.

## Create a Local Development Certificate

Both the HTTPS listener and the direct QUIC path require TLS 1.3 and share one leaf certificate (TLS 1.2-only clients cannot connect). `examples/device` verifies HTTPS against trusted roots and authenticates direct QUIC using the leaf's SPKI SHA-256 pin (`tls_pin`), returned by `/enroll`.

Generate a local certificate for `localhost` and loopback addresses with [mkcert](https://github.com/FiloSottile/mkcert):

```sh
mkcert -install
mkcert -cert-file cert.pem -key-file key.pem localhost 127.0.0.1 ::1
```

If you prefer not to install the CA into your system trust store, skip `mkcert -install` and pass `SSL_CERT_FILE="$(mkcert -CAROOT)/rootCA.pem"` when running `examples/device`. Go 1.27 reads `SSL_CERT_FILE` on Linux, macOS, and Windows (overriding the platform trust store while set).

## Run the Host

From `examples/`, start the host with your certificate, a dev token, and `--advertise-ip 127.0.0.1` so a loopback-only run announces a direct UDP address:

```sh
go run ./host \
  --listen 127.0.0.1:8443 \
  --hostname localhost \
  --tls-cert cert.pem \
  --tls-key key.pem \
  --dev-token dev-secret \
  --advertise-ip 127.0.0.1
```

You can also export `SHUNPIKE_EXAMPLE_TOKEN=dev-secret` and omit `--dev-token` (and `--token` on the device). Pass `--listen 127.0.0.1:0` to pick a free TCP port.

Once ready, the host prints connection details to standard output and logs diagnostics to standard error:

```text
origin=https://localhost:8443
coordination_url=https://localhost:8443/direct
tls_pin=<base64-spki-sha256>
udp_port=<ipv4-port>
ready
```

`udp_port` is the IPv4 UDP socket port. The host binds separate UDP sockets for IPv4 and IPv6, and IPv6 can bind a different port even when `--udp-port` is set.

## Run the Device

In a second terminal from `examples/`, fetch the example resources over the direct path:

```sh
go run ./device \
  --host-url https://localhost:8443 \
  --token dev-secret \
  --account example-account \
  --device example-device \
  --timeout 60s \
  fetch
```

If you skipped `mkcert -install`, prefix the command with `SSL_CERT_FILE="$(mkcert -CAROOT)/rootCA.pem"`:

```sh
SSL_CERT_FILE="$(mkcert -CAROOT)/rootCA.pem" go run ./device \
  --host-url https://localhost:8443 \
  --token dev-secret \
  --account example-account \
  --device example-device \
  --timeout 60s \
  fetch
```

The device prints one JSON line for startup enrollment and one per command on standard output, exiting `1` if any command fails:

```json
{"cmd":"enroll","ok":true,"node_key":"..."}
{"cmd":"fetch","ok":true,"direct":true,"bytes":4194304,"sha256":"a117210941a0b00dcb2d8577e680d84b6fa0eaf760d2afc654c953b9859d54fa"}
```

### Run Speed Tests

Pass `check check-regular full` to test download speed over Direct and regular HTTPS (the default simulated cost is unmetered; pass `--metered` before the commands to see all three refused without sending speed-test requests to the host):

```sh
go run ./device \
  --host-url https://localhost:8443 \
  --token dev-secret \
  --account example-account \
  --device example-device \
  --timeout 60s \
  check check-regular full
```

Example output (rates are in bits per second):

```json
{"cmd":"check","ok":true,"verdict":"yes","kind":"at_least","bps":25000000,"bytes":1900000,"elapsed_ms":512}
{"cmd":"check-regular","ok":true,"verdict":"yes","kind":"at_least","bps":25000000,"bytes":1900000,"elapsed_ms":515}
{"cmd":"full","ok":true,"bps":900000000,"early_bps":910000000,"bytes":200000000,"elapsed_ms":1780,"stop":"bytes"}
```

With `--metered`, each prints `"ok":false` and `"error":"metered"` and the process exits `1`:

```json
{"cmd":"check","ok":false,"error":"metered"}
```

A check's `verdict` is `yes`, `no`, or `unknown` (with `reason` explaining `unknown`). Read its rate fields by `kind`:

| `kind` | Meaning |
|---|---|
| `at_least` | The route carried the 25 Mbit/s target. `bps` is that target, not the route's full capacity. |
| `about` | A rate below 25 Mbit/s settled at `bps`, between `low_bps` and `high_bps`. |
| `range` | The check hit its time or byte limit before settling. The span runs from `low_bps` (omitted when zero) to `high_bps`, with `bps` as its mean. |
| `unknown` | No usable rate to report. |

For `full`, `bps` is the sustained speed kept at the end of the test, `early_bps` is the first speed that settled (omitted when none did), `slowed` is `true` when `bps` drops under 80% of `early_bps` (omitted otherwise), and `stop` records whether the test ended on `time` or `bytes`. While a test runs, live progress prints to standard error.

`examples/device` calls `device.SetPlatform` directly (`NetworkCostUnmetered` by default, or `NetworkCostMetered` with `--metered`); a process that never calls `SetPlatform` leaves network cost unknown and gets `device.ErrMetered`. Before `check` or `full`, it signals `NoteIntent(IntentCommitted)` and waits for `Path == "direct"`. For `check-regular`, it passes an empty `*http.Transport` (so system roots or `SSL_CERT_FILE` decide trust) and a `RegularAuth` callback. It does not enable `SetSpeedWatch`.

### Test Withdrawal and HTTPS Fallback

Pass `fetch withdraw fetch` to watch a device start on Direct, withdraw its enrollment, and fall back to regular HTTPS (`"direct":false` with `direct_error`):

```sh
go run ./device \
  --host-url https://localhost:8443 \
  --token dev-secret \
  --account example-account \
  --device example-device \
  --timeout 60s \
  fetch withdraw fetch
```

## Host Flags and Routes

| Flag | Default | Meaning |
|---|---|---|
| `--listen` | `127.0.0.1:8443` | Address of the HTTPS listener; port `0` picks a free port. |
| `--hostname` | `localhost` | Hostname in the printed `origin` URL; the certificate must cover it. |
| `--tls-cert` | (required) | PEM leaf certificate for both the HTTPS listener and direct QUIC. |
| `--tls-key` | (required) | PEM private key matching `--tls-cert`. |
| `--dev-token` | `$SHUNPIKE_EXAMPLE_TOKEN` | Shared dev token required by `/enroll`, `/withdraw`, and `/state`. |
| `--udp-port` | `0` | Requested UDP port for IPv4 and IPv6; `0` picks a free port for each. Startup fails if IPv4 cannot bind a nonzero port; IPv6 falls back to a free port. |
| `--advertise-ip` | `""` | Comma-separated IP addresses to announce besides engine-discovered endpoints, each paired with its family's UDP port. An IPv6 address fails startup if the host has no IPv6 UDP socket. |
| `--credential-ttl` | `1h` | Lifetime of issued device credentials; must be positive. |

Routes served by `examples/host`:

| Route | Transport | Auth | Purpose |
|---|---|---|---|
| `GET /meta` | Direct HTTP/3 and HTTPS | None | Synthetic JSON metadata (`name`, `stream_path`, `stream_bytes`, `stream_sha256`). |
| `GET /stream` | Direct HTTP/3 and HTTPS | None | Deterministic 4 MiB payload (byte `i` is `i mod 251`). |
| `GET /speedtest/ping`, `GET /speedtest/down`, `PUT /speedtest/up` | Direct HTTP/3 and HTTPS over HTTP/1.1 | Direct: source-attributed peer key for slot accounting (lease checked; does not prove who called). HTTPS: `Authorization: Bearer <credential>` (checked via `Coordination.Authorize`). Every request needs `Shunpike-Test: 1`. | One `speedtest.NewHandler` mounted at `/speedtest` in both muxes. Refuses HTTP/2 with `505`. Once shutdown begins, the HTTPS mount answers `503` with `Retry-After`. |
| `POST /direct/registration`, `GET /direct/netmap`, `GET /direct/signal` | HTTPS | `Authorization: Bearer <credential>` | `host.Coordination.Handler` mounted under `/direct` (`/signal` requires the `derp` WebSocket subprotocol). |
| `POST /enroll` | HTTPS | `Authorization: Bearer <dev-token>` | Example-only enrollment; returns `host_node_key`, `host_origin`, `coordination_url`, `speed_test_url`, `tls_pin`, `credential_header`, and `expires_unix_ms`. |
| `POST /withdraw` | HTTPS | `Authorization: Bearer <dev-token>` | Example-only withdrawal; calls `Coordination.Withdraw` and closes the device's connections. |
| `GET /state?node_key=<key>` | HTTPS | `Authorization: Bearer <dev-token>` | Example-only inspection of direct, regular, and `test_requests` counts, active QUIC connections, and signaling stream state. |

Speed test limits use the handler's defaults; see [Speed Test Byte Budgets and Slot Reuse](../docs/INTEGRATION.md#speed-test-byte-budgets-and-slot-reuse).

## Device Flags and Commands

| Flag | Default | Meaning |
|---|---|---|
| `--host-url` | (required) | `https://` origin printed by `examples/host`. |
| `--token` | `$SHUNPIKE_EXAMPLE_TOKEN` | Dev token matching the host's `--dev-token`. |
| `--account` | `example-account` | Account name to enroll under. |
| `--device` | `example-device` | Device name to enroll under; re-enrolling from another process replaces the earlier key. |
| `--metered` | `false` | Report a metered network, refusing `check`, `check-regular`, and `full` with `metered`. |
| `--timeout` | `30s` | Time limit for startup enrollment and each command except `wait` (`fetch` gives half to the direct attempt). |

Positional commands run in order (with no command given, `device` runs `fetch`):

| Command | Behavior |
|---|---|
| `fetch` | Calls `AwaitPath` (within half of `--timeout`), stages a route for `/meta` and `/stream`, verifies length and SHA-256, and falls back to HTTPS if Direct fails or is not direct. |
| `check` | Waits up to 20 s for Direct, then runs `CheckSpeed` for 25 Mbit/s download. |
| `check-regular` | Runs `CheckSpeed` for 25 Mbit/s download over regular HTTPS. |
| `full` | Waits up to 20 s for Direct, then runs `FullSpeed` (8 s transfer window, 15 s total ceiling, up to 200 MB) and prints sustained speed, early settled speed, and whether the route slowed down. |
| `withdraw` | Calls `POST /withdraw` for `--account` and `--device` and refuses later credential requests. |
| `wait` | Prints `{"cmd":"wait","ok":true,"state":"waiting"}` and blocks until one line arrives on standard input, EOF/error, or process cancellation (`--timeout` does not apply). |

## End-to-End Tests

From `examples/`:

```sh
GOWORK=off go vet ./... && GOWORK=off go test -race -count=1 ./...
```

`examples/e2e/e2e_test.go` builds both binaries into a temporary directory, creates an ephemeral CA and leaf certificate for `localhost`, starts `examples/host` with `--listen 127.0.0.1:0 --hostname localhost --advertise-ip 127.0.0.1`, and runs `examples/device` with `SSL_CERT_FILE` pointing at that CA. It tests direct enrollment and SHA-256-verified fetches (`TestEnrollAndFetch`), speed checks and full-speed tests (`TestSpeedTests`), metered-network refusal (`TestMeteredNetworkRefusesTests`), withdrawal closing QUIC and signaling (`TestWithdraw`), and key replacement evicting the earlier key (`TestKeyReplacement`).
