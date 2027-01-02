# Networks, Limits, and Troubleshooting

A direct Shunpike path needs three things: UDP reachability between the two peers, a coordination service that delivers keys and endpoints, and at least 1,200-byte UDP packets for QUIC Initial frames -- plus optional discovery signaling when peers need help finding each other across NAT.

## When Direct Is Slow or Drops

### Slow Uploads with Normal Downloads (Linux UDP GSO)

With `Config.GSO` enabled on Linux, the engine hands several packets to the kernel in one send call and lets the kernel segment them (UDP GSO). Certain Linux kernels silently corrupt those grouped sends without returning an error:

- Linux 7.0.0 through 7.0.10
- RHEL 10 / CentOS Stream 10 (and rebuilds) 6.12.0 kernel builds 254 through 298 (Oracle `el10uek` kernels are unaffected)

On those releases, Shunpike automatically turns kernel UDP GSO off and logs a warning if `Config.Logger` is set (`engine/broken_gso.go`). It inspects the running kernel release and, on Ubuntu, `/proc/version_signature`. Containers share their host kernel and are covered; virtual machines report only their guest kernel, so a buggy hypervisor kernel is not detected automatically.

If you see slow uploads alongside normal downloads on Linux, disable UDP GSO in the process environment and restart the program:

```sh
TS_DEBUG_DISABLE_UDP_GSO=true ./your-program
```

You can also run `export TS_DEBUG_DISABLE_UDP_GSO=true` in the shell before starting the process. Use `true` or `1` (any non-boolean value causes the process to exit). On a hypervisor host, disable segmentation offload on the NIC instead:

```sh
ethtool -K <nic> tx-udp-segmentation off
```

### What to Collect Before Tuning or Filing a Bug

Before changing settings or blaming congestion control, gather:

- `Conn.Stats` from both ends when possible: packet loss, RTT (`MinRTT`, `SmoothedRTT`, `RTTVariation`), `CongestionWindow`, `SendRate`, and `MTU`.
- Server kernel version (`uname -r`, plus `/proc/version_signature` on Ubuntu).
- Shunpike versions on both ends.
- Paired measurements of the direct and regular routes from the same device on the same network.
- Ethernet versus Wi-Fi results from the same device and location.

Keep two reporting limits in mind:

- Sent-packet loss in `Conn.Stats` cannot separate wire loss from receiver-side packet drops.
- `Engine.ReceiveBufferBytes` (and `device.Status.ReceiveBufferBytes`) reports the OS-granted UDP receive buffer on Unix platforms, including Apple platforms (Linux reports twice the usable data space; non-Unix platforms, closed engines, and rebinds in progress report `0`). Granted UDP send buffers are reported only on Linux through `ProbeCapabilities`; `ProbeCapabilities` reports `0` for both receive and send buffers on non-Linux platforms (`engine/socket_other.go`).

## Ordinary Networks

Each row in this table and the next lists the strongest proof level currently behind the claim:

- **CI:** verified by automated checks in the repository.
- **lab:** measured or exercised in controlled Linux network-namespace runs.
- **simulation:** measured or exercised in an in-memory virtual-clock simulator.
- **read:** verified by inspecting the source code, with no run.
- **untested:** no automated verification yet.

| Scenario | Behavior | Proof |
|---|---|---|
| Home routers and NAT pairs | Peers exchange candidates and punch direct UDP paths (requires STUN servers when neither end already has a reachable or advertised public address). | lab |
| Destination-dependent NAT | `ProbeNAT` reports `MappingVariesByDest`; hard NAT pairs are exercised in lab suites. | lab |
| UDP blocked | No direct path forms; see [Keep a Regular Fallback Route](INTEGRATION.md#keep-a-regular-fallback-route). | lab |
| Mid-transfer NAT port change | Magicsock follows the new source address without migrating the QUIC path or consuming connection IDs. | CI, lab |
| Outside `derper` data relay (`Config.RelayedDataAllowed`) | Permitted peers can queue non-discovery packets to a relay, counted by `Link.RelayedSent`. No end-to-end dial test through an external `derper` exists yet. | untested |
| CGNAT, NAT hairpinning, VPNs, bridged containers, NAT64 | No automated verification yet. | untested |
| OS sleep/wake and frozen processes | No automated verification yet. | untested |

Notice also that nothing in this table has been verified on real phones.

## Bad Links

| Condition | Behavior and Known Gaps | Proof |
|---|---|---|
| 3% to 8% forward packet loss (and higher steady loss) | The default (`LossAutomatic`, or an unset `Policy.Loss`) turns off BBR's loss-driven lower bounds and learns steady path loss from non-app-limited, unqueued Cruise rounds, pacing slower to check loss above 5%. From learned loss it raises probe gain up to 2 and sets a matching probe loss limit above a 5% floor, keeping steady loss from collapsing throughput. Deprecated fixed 5% (`LossBoth`, `LossThreshold`) and 2% (`LossNoLowerBounds`, `LossOff`) profiles can still collapse on these links. **Open limits:** app-limited flows never learn, and 64 consecutive app-limited or queued windows reset to the 5% floor. Recurring interruptions (app-limited windows, idle restarts, ProbeRTT, undos, or spurious losses during a check) can prevent a check verdict, and checks can recur on policing lossy paths. Above 37.5% loss the 2x probe-gain cap falls short of 1.25x net delivery, and at 50% or above it resets to 1.25 gain and the 5% floor. | simulation, lab |
| Repeated short outages (tens of milliseconds) | Independent random loss and bursts of a few packets hold up under `LossAutomatic`, but repeated short outages (such as 20 ms or 60 ms dropouts losing 8% to 15% of packets, as seen on some satellite lines) can leave transfers stuck well below post-loss capacity: on simulated 120 to 1,000 Mbit/s, 55 ms links (including a mixed 2 ms/30 ms profile), roughly one in five 40-second downloads averaged below 60% of post-loss capacity (median ~70%, worst ~10%). | simulation |
| Bunched packet arrivals (bursty links) | With `DefaultDialPolicy` (`Policy.BlockReceiveQueue: true`, allowed only when `Config.Serve == nil`), a dial-only engine waits when its 256-packet receive queue fills, pausing sibling connections on that socket while the kernel buffer holds incoming packets. With `BlockReceiveQueue` off (and always on serving engines), packets past 256 are dropped instead of pausing other peers. | read, simulation |
| Deep router queue on a slow link | Acknowledged QUIC data extends a busy connection's direct path when pongs queue behind data. With pings alone, lab runs behind a deep queue (6 to 8.5 s RTT) came within 264 to 351 ms of losing a working path. | lab |
| Live path MTU shrink | `PMTUBlackHoleDetection` resets packet size to 1,200 bytes after `EMSGSIZE` or two PTOs and re-probes; CI tests shrinking an active path from 1,452 to 1,252 bytes (`engine/mtu_test.go`). | CI |
| 1,199/1,200-byte MTU boundary | Small discovery pings can pass while 1,200-byte QUIC Initial packets drop; a silent handshake fails with `ErrHandshakeTimeout` after about 20 s (`HandshakeIdleTimeout`) or at an earlier caller deadline. | read, untested in CI |
| Provider or router UDP rate cap | Drops look identical to packet loss in `Conn.Stats` and cannot be separated from link loss by the sender alone. | read |

See [Performance and Reliability](PERFORMANCE.md) for measured throughput numbers across these link conditions.

## Outages and Recovery

- **Idle timeout:** Default QUIC idle timeout is 10 s (`DefaultDialPolicy`, `DefaultAcceptPolicy`).
- **Healing after an outage over 10 s:** A peer that sends nothing recovers a direct path about 1.7 to 3.1 s after the network returns (about 6.6 s plus two round trips at worst), because both ends backed off. Sending data, calling `Engine.Dial`, or calling `Engine.Ready` starts discovery within 0.6 s plus one round trip.
- **Dialing before a direct path is up:** When `Engine.Dial` runs for a peer whose relayed data is denied, the engine wires `Config.ResendHandshake` to its direct-path store (`engine/router.go`). As soon as a new, replaced, or revived direct path appears, QUIC resends unacknowledged Initial and Handshake CRYPTO frames immediately instead of waiting out a backed-off PTO, without marking the earlier flight lost.
- **Post-outage transfer recovery:** When magicsock confirms a direct path after an outage, `Conn.ProbeNow` requests up to two PING-only 1-RTT probes during PTO backoff when data is outstanding and, after handshake confirmation, queues a 1-RTT ACK if the highest-numbered received application packet arrived within the last 1 s. That lets a late-recovering receiver resume a stalled transfer quickly. If that packet is older than 1 s (for example, when the two ends return more than about 1 s apart), no ACK is queued; if that single ACK is lost, recovery waits for the next PTO or hits the 10 s idle timeout.
- **Large datagrams after a brief outage:** After roughly a 1 s outage causes two PTOs, `PMTUBlackHoleDetection` resets QUIC packet size to 1,200 bytes and climbs back in 5-RTT steps (about 1.5 s at 40 ms RTT). Larger datagrams return `*engine.DatagramTooLargeError` until discovery re-probes; retry smaller using `MaxPayload`.

## Path Liveness and Ping Costs

Shunpike's Tailscale fork pings each leased peer's path on its own per-peer timer, so peers do not wait on one another and there is no fixed peer cap. A direct path expires 2.5 s after the newest proof that it works: either an accepted direct pong, or the arrival of a QUIC acknowledgment for data sent on that address.

While a direct path holds:

- The timer fires every 250 ms if this end sent data to the peer within the last 5 s, and every 500 ms otherwise (each jittered by up to 20%).
- If no pong arrives for one interval plus 250 ms, the timer drops to 150 ms and asks the engine whether a connection to that peer has had data on that address acknowledged.
- A pong under 5 s matches its ping normally; a pong between 5 s and 15 s only renews the current direct address.
- Acknowledged QUIC data extends an existing direct path (only for data sent after this end last exchanged data over a relay or another address) and never opens or reopens one; only a pong validates a new address, selects a better one, or measures `MinRTT`.
- Once neither a pong nor an accepted acknowledgment answers for one interval plus 250 ms, the direct path is marked silent. Another direct candidate that answers a ping sent after silence began can take over immediately without waiting for the 2.5 s window to expire, and an incoming ping from a known candidate gets an immediate reply (at most once every 500 ms per address).
- When a path ends, magicsock pings candidate addresses immediately (and starts `ReSTUN` if the peer has recent data). Until one answers, `Engine.Path` reports the relay (if allowed) or no path.

Each end pings independently, so the link carries the rates below twice (once per end). `C` is the number of candidate addresses and `M` is `1`, or `6` with Tailscale peer path MTU discovery enabled:

| Peer State | One End's Pings |
|---|---|
| Direct, carrying data | About 4 pings and 4 pongs/s; up to 8.3 of each while retrying. |
| Direct, idle (no outgoing data for 5 s) | About 2 pings and 2 pongs/s, and about 2 timer wakeups/s per leased peer. With `DefaultDialPolicy`'s 3 s `KeepAlive`, an open connection usually stays inside the 5 s window and pays the active ~4 pings/s rate unless `1.5 * PTO` pushes keepalives past 5 s or `KeepAlive` is 0. |
| No direct path, sending data | About `2 * C * M` pings/s, plus one CallMeMaybe over signaling about every 5 s. |
| No direct path, idle | Interval backs off from 500 ms to 5 s: about `0.2 * C * M` pings/s and at most 0.2 CallMeMaybe messages/s. |

A peer with no candidate address (`C = 0`) receives no ping or CallMeMaybe from the timer, `Engine.Dial`, or a data send until an address arrives from coordination or from the peer itself; only `Engine.Ready` pings it, over signaling.

### When a Working Path Can Still Drop

No ping schedule keeps a path alive across a 15 s round trip, or across a burst drop where the burst, any jump in queue delay, and the wait for the next ping add up to 2.5 s. Acknowledged data keeps a busy connection alive when pongs queue behind data, except in four cases:

- **Low-traffic peer on a saturated link:** A peer with little traffic of its own relies on pongs and can briefly lose its path when other peers fill the queue.
- **Draining a very deep queue after sending stops:** When a transfer behind a very deep queue (5 s in lab runs) stops sending, nothing new is acknowledged while the queue drains, so the path can lapse briefly until a pong gets through.
- **Receive-only connection at low bitrate:** A receive-only connection gives its peer something to acknowledge only about once every 20 of its own acknowledgments. At roughly 500 kbit/s or less those are more than 2.5 s apart, so liveness rests on pongs.
- **Asymmetric direct addresses:** When the two ends settle on different direct addresses, incoming data arrives from a different address than the one this end sends to, so acknowledgments do not count and liveness rests on pongs.
