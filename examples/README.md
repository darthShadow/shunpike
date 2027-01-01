# Shunpike Examples

This directory is a separate Go module (`github.com/darthShadow/shunpike/examples`) with two runnable commands and an end-to-end test suite:

- `examples/host`: an example server embedding `host.Coordination` and `host.Host`. It serves coordination and signaling under `/direct`, serves two synthetic resources (`/meta` and a 4 MiB `/stream`) over both the direct HTTP/3 path and its HTTPS listener, and serves shunpike's speed test under `/speedtest` on both.
- `examples/device`: an example CLI client embedding `device.Client`. It enrolls with the host, answers `ActionCredential` requests through `/enroll`, reads `/meta` and `/stream` over the direct path (falling back to regular HTTPS if the direct path is unavailable), checks the stream's byte length and SHA-256 against `/meta`, and can run speed tests against the host when the network is reported unmetered.
- `examples/e2e`: process-level tests that build and run both commands against an ephemeral certificate authority.

Both commands import only Shunpike packages (`host`, `device`, `engine`, `engine/peerhttp3`, `engine/speedtest`, `coordination/protocol`, `coordination/server`), never the quic-go or Tailscale forks. `examples/go.mod` replaces `github.com/darthShadow/shunpike` with `../` so the examples build against this checkout. Run every `go` command below from the `examples/` directory.

Before embedding Shunpike in a real application, read [What Your Program Must Handle](../README.md#what-your-program-must-handle) in the root README.

## Example-Only Authentication

Do not reuse `examples/host`'s authentication in a real server.

- `/enroll`, `/withdraw` and `/state` are guarded by a single shared dev token (`--dev-token` or `SHUNPIKE_EXAMPLE_TOKEN`), compared in constant time. When no token is set, all three routes refuse every request with `401`.
- Device credentials are HMAC-SHA256 tokens signed with an in-memory random 32-byte secret generated at startup. `/enroll` returns `Bearer <credential>` in `credential_header`, which the device sends in the `Authorization` header on `/direct/*`. Restarting the host invalidates every issued credential.
- `GET /state?node_key=<key>` exposes direct, regular and speed test request counts, active QUIC connection counts and signaling stream state so tests can verify withdrawal, key replacement and metered-network refusal.

A production server authenticates users with its own identity system and calls `Coordination.Enroll`, `Coordination.Withdraw` and `Coordination.WithdrawIf` from its login, session and logout paths.

## Development Certificate with mkcert

Both the HTTPS listener and the direct QUIC path require TLS 1.3 and share one leaf certificate. A TLS 1.2-only client cannot connect. `examples/device` verifies the HTTPS certificate against trusted roots (it never skips verification) and authenticates the direct QUIC path by the leaf's SPKI SHA-256 pin (`tls_pin`), which `/enroll` returns.

Install a local development CA with [mkcert](https://github.com/FiloSottile/mkcert) and issue a certificate for `localhost` and loopback addresses (from `examples/`, or pass paths in another directory):

```sh
mkcert -install
mkcert -cert-file cert.pem -key-file key.pem localhost 127.0.0.1 ::1
```

If you prefer not to install the CA into the system trust store, skip `mkcert -install` and pass `SSL_CERT_FILE="$(mkcert -CAROOT)/rootCA.pem"` when running `examples/device`. Go 1.27 reads `SSL_CERT_FILE` on Linux, macOS and Windows (overriding the platform trust store while set); without it, Go uses the system roots that `mkcert -install` populated.

## Run the Host

From `examples/`, start the host with the generated certificate, a dev token and `--advertise-ip 127.0.0.1` so a loopback-only run announces a direct UDP address:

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

Once ready, the host prints its connection details on standard output and logs diagnostics to standard error:

```text
origin=https://localhost:8443
coordination_url=https://localhost:8443/direct
tls_pin=<base64-spki-sha256>
udp_port=<ipv4-port>
ready
```

`udp_port` is the IPv4 UDP socket's port. The host uses separate UDP sockets for IPv4 and IPv6, and IPv6 can bind a different port even when `--udp-port` is set.

## Run the Device

In a second terminal from `examples/`, run `device` against the `origin` printed by the host:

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

To test the download speed from the host, pass `check check-regular full` (the default network cost is unmetered). Pass `--metered` before the commands to report a metered network and see all three refused without sending a test request to the host:

```sh
go run ./device \
  --host-url https://localhost:8443 \
  --token dev-secret \
  --account example-account \
  --device example-device \
  --timeout 60s \
  check check-regular full
```

```json
{"cmd":"check","ok":true,"verdict":"yes","kind":"at_least","bps":25000000,"bytes":1900000,"elapsed_ms":512}
{"cmd":"check-regular","ok":true,"verdict":"yes","kind":"at_least","bps":25000000,"bytes":1900000,"elapsed_ms":515}
{"cmd":"full","ok":true,"bps":900000000,"early_bps":910000000,"bytes":200000000,"elapsed_ms":1780,"stop":"bytes"}
```

With `--metered`, each prints `"ok":false` with `"error":"metered"` and the process exits `1`:

```json
{"cmd":"check","ok":false,"error":"metered"}
```

The figures above are examples, and all rates are in bits per second. A check's `verdict` is `yes`, `no` or `unknown`, and `reason` says why it is unknown. Its `kind` says how to read the rate:

| `kind` | Meaning |
|---|---|
| `at_least` | The route carried the 25 Mbit/s asked about. `bps` is that rate, not the route's capacity. |
| `about` | A rate below 25 Mbit/s settled at `bps`, between `low_bps` and `high_bps`. |
| `range` | The check reached its time or byte limit first. The estimate runs from `low_bps` (left out when zero) to `high_bps`, and `bps` is its mean. |
| `unknown` | The check has no rate to report. |

For `full`, `bps` is the speed the route kept at the end of the test, `early_bps` is the first speed that settled (left out when none did) and `slowed` is `true` when `bps` is under 80% of `early_bps` (left out otherwise). `stop` says whether `full` ended on its time or byte limit. While a test runs, `device` prints its live rate on standard error; a short test may print none.

`examples/device` calls `device.SetPlatform` itself (`NetworkCostUnmetered` by default, or `NetworkCostMetered` with `--metered`); a process that never calls `device.SetPlatform` leaves the network cost unknown and has every test refused with `device.ErrMetered`. Before `check` or `full`, `examples/device` asks for the direct path with `NoteIntent(IntentCommitted)` and waits for `Path == "direct"`. For `check-regular` it gives the `device.Client` an empty `*http.Transport`, so the system roots or `SSL_CERT_FILE` decide trust, and a `RegularAuth` that sends its credential. It does not turn on the automatic speed check (`SetSpeedWatch`).

To see withdrawal in one run, pass `fetch withdraw fetch`: the first fetch uses the direct path (`"direct":true`), `withdraw` removes the enrollment on the host and stops answering credential requests, and the second fetch falls back to HTTPS (`"direct":false` with `direct_error`).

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
| `--tls-cert` | (required) | PEM leaf certificate for the HTTPS listener and the direct QUIC path. |
| `--tls-key` | (required) | PEM private key for `--tls-cert`. |
| `--dev-token` | `$SHUNPIKE_EXAMPLE_TOKEN` | Shared dev token required by `/enroll`, `/withdraw` and `/state`. |
| `--udp-port` | `0` | Requested UDP port for IPv4 and IPv6; `0` picks a free port for each. Startup fails if IPv4 cannot bind a nonzero port; IPv6 falls back to another free port. |
| `--advertise-ip` | `""` | Comma-separated IP addresses to announce besides engine-discovered endpoints, each with its address family's UDP port. An IPv6 address fails startup when the host has no IPv6 UDP socket. |
| `--credential-ttl` | `1h` | Lifetime of issued device credentials; must be positive. |

Routes served by `examples/host`:

| Route | Transport | Auth | Purpose |
|---|---|---|---|
| `GET /meta` | Direct HTTP/3 and HTTPS | None | Synthetic JSON metadata (`name`, `stream_path`, `stream_bytes`, `stream_sha256`). |
| `GET /stream` | Direct HTTP/3 and HTTPS | None | Deterministic 4 MiB stream (byte `i` is `i mod 251`). |
| `GET /speedtest/ping`, `GET /speedtest/down`, `PUT /speedtest/up` | Direct HTTP/3 and HTTPS over HTTP/1.1 | Direct: source-attributed peer node key for slot accounting (lease checked; does not prove who called). HTTPS: `Authorization: Bearer <credential>` (live enrollment via `Coordination.Authorize`, no registration needed). Every request needs `Shunpike-Test: 1`. | One `speedtest.NewHandler`, mounted at `/speedtest` in both muxes. It refuses HTTP/2 with `505`. Once the host starts to stop, the HTTPS mount answers `503` with `Retry-After`. |
| `POST /direct/registration`, `GET /direct/netmap`, `GET /direct/signal` | HTTPS | `Authorization: Bearer <credential>` | `host.Coordination.Handler` mounted under `/direct` (`/signal` requires the `derp` WebSocket subprotocol). |
| `POST /enroll` | HTTPS | `Authorization: Bearer <dev-token>` | Example-only enrollment; returns `host_node_key`, `host_origin`, `coordination_url`, `speed_test_url` (`<origin>/speedtest`), `tls_pin`, `credential_header` and `expires_unix_ms`. |
| `POST /withdraw` | HTTPS | `Authorization: Bearer <dev-token>` | Example-only withdrawal; calls `Coordination.Withdraw` and closes the device's connections. |
| `GET /state?node_key=<key>` | HTTPS | `Authorization: Bearer <dev-token>` | Example-only inspection of direct and regular request counts, `test_requests` (every call of the speed test's `authorize`, refused callers included), QUIC connection count and signaling stream state. |

Speed test limits are the handler's own: one test per device at a time across both routes, and at most 4 checks and 1 full-speed test on the server at once. It caps no device's bytes over time, so a server that needs such a cap adds its own rate limit.

## Device Flags and Commands

| Flag | Default | Meaning |
|---|---|---|
| `--host-url` | (required) | `https://` origin of the example host. |
| `--token` | `$SHUNPIKE_EXAMPLE_TOKEN` | Dev token matching the host's `--dev-token`. |
| `--account` | `example-account` | Account name to enroll under. |
| `--device` | `example-device` | Device name to enroll under; enrolling the same account and device from another process replaces the earlier key. |
| `--metered` | `false` | Report a metered network, on which `check`, `check-regular` and `full` are refused with `metered`. |
| `--timeout` | `30s` | Time limit for startup enrollment and for each command (`fetch` gives half to the direct attempt). |

Positional commands run in order (with no command, `device` runs `fetch`, so no test runs unasked):

| Command | Behavior |
|---|---|
| `fetch` | Uses `AwaitPath` (within half of `--timeout`) to wait for a direct path, stages a route for `/meta` and `/stream`, checks the length and SHA-256, and falls back to plain HTTPS if the direct transfer fails or is not direct. |
| `check` | Waits up to 20 s for a direct path, then asks whether it carries 25 Mbit/s of download (`CheckSpeed`). Prints the verdict and the rate, read by its `kind`. |
| `check-regular` | Asks the same of the regular HTTPS route, with the same output. |
| `full` | Waits up to 20 s for a direct path, then measures the download speed it keeps, over at most 8 s or 200 MB (`FullSpeed`). Prints that speed, the first speed that settled and whether the route slowed down. |
| `withdraw` | Calls `POST /withdraw` for `--account` and `--device` and refuses later credential requests. |
| `wait` | Prints `{"cmd":"wait","ok":true,"state":"waiting"}` and blocks until one line arrives on standard input, so a script or test can act between commands. |

## End-to-End Tests

From `examples/`:

```sh
GOWORK=off go vet ./... && GOWORK=off go test -race -count=1 ./...
```

`examples/e2e/e2e_test.go` builds both commands into a temporary directory, generates an ephemeral CA and leaf certificate for `localhost`, starts the host with `--listen 127.0.0.1:0 --hostname localhost --advertise-ip 127.0.0.1`, and runs `device` with `SSL_CERT_FILE` pointing at the ephemeral CA. The suite tests direct enrollment and SHA-256-verified transfer (`TestEnrollAndFetch`), both checks and the full-speed test (`TestSpeedTests`), metered-network refusal with no speed test request reaching the host (`TestMeteredNetworkRefusesTests`), withdrawal closing QUIC and signaling without later retries reaching the direct handler (`TestWithdraw`), and key replacement evicting the earlier key (`TestKeyReplacement`).
