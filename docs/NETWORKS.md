# Networks, Limits, and Failures

A direct path requires UDP reachability between the two peers, a coordination service that delivers keys and endpoints, optional signaling for discovery messages, and at least 1,200-byte UDP packets for QUIC Initial frames.

## When Direct Is Slow or Drops

### Slow Uploads with Normal Downloads (Linux UDP GSO)

With `Config.GSO` on Linux, the engine sends several packets in one call and the kernel splits them (UDP GSO). Some Linux kernels corrupt the packets they split without returning an error: Linux 7.0.0 to 7.0.10, and builds 254 to 298 of the 6.12 kernel in CentOS Stream 10, RHEL 10, and their rebuilds (Oracle `el10uek` kernels are unaffected).

On those versions the engine keeps kernel UDP GSO off automatically and logs a warning when `Config.Logger` is set (`engine/broken_gso.go`). It reads the running kernel's release and, on Ubuntu, `/proc/version_signature`. A container shares its host's kernel and is covered. A virtual machine reports its own kernel, so a fault in the hypervisor kernel is not detected.

If uploads are slow while downloads are normal, set `TS_DEBUG_DISABLE_UDP_GSO=true` and restart the process. Use `true` or `1`: any non-boolean value stops the process. On a hypervisor, run `ethtool -K <nic> tx-udp-segmentation off`.

### What to Collect When Direct Is Slow

Collect these facts before tuning or blaming the sender:

- `Conn.Stats` from both ends when possible: packet loss, RTT (`MinRTT`, `SmoothedRTT`, `RTTVariation`), `CongestionWindow`, `SendRate`, and `MTU`.
- Server kernel version (`uname -r`, plus `/proc/version_signature` on Ubuntu).
- Shunpike versions on both ends.
- Paired measurements of the direct and regular routes from the same device on the same network.
- Wired (Ethernet) versus Wi-Fi results from the same device and spot.

Two reporting limits apply today:

- Sent-packet loss in `Conn.Stats` cannot separate wire loss from receiver-side packet drops.
- `Engine.ReceiveBufferBytes` (and `device.Status.ReceiveBufferBytes`) reports the OS-granted UDP receive buffer on Unix platforms, including Apple platforms (Linux reports twice the usable size; non-Unix platforms, closed engines, and rebinds in progress report zero). Granted UDP send buffers are reported only on Linux through `ProbeCapabilities`; `ProbeCapabilities` reports zero for both receive and send buffers on non-Linux platforms (`engine/socket_other.go`).

## Ordinary Networks

Each row states the strongest proof level currently in the repository or lab: **CI**, **lab**, **read**, or **untested**.

| Scenario | Behavior | Proof |
|---|---|---|
| Home routers and NAT pairs | Peers exchange candidates and punch direct UDP paths. | lab |
| Destination-dependent NAT | `ProbeNAT` reports `MappingVariesByDest`; hard NAT pairs are exercised in lab suites. | lab |
| UDP blocked | No direct path forms; the engine has no built-in data relay, so the program uses its regular fallback route. | lab |
| Mid-transfer NAT port change | Magicsock follows the new source address without migrating the QUIC path or consuming connection IDs. | CI, lab |
| Outside `derper` data relay (`Config.RelayedDataAllowed`) | Permitted peers can queue non-disco packets to a relay, counted by `Link.RelayedSent`. No end-to-end dial test through an external `derper` exists yet. | untested |
| CGNAT, NAT hairpinning, VPNs, bridged containers, NAT64 | No automated verification yet. | untested |
| OS sleep/wake and frozen processes | No automated verification yet. | untested |

## Bad Links

| Condition | Behavior and Known Gaps | Proof |
|---|---|---|
| 3% to 8% forward packet loss | The default (`LossAutomatic`, or an unset `Policy.Loss`) turns BBR's loss-driven lower bounds off and learns path loss from non-app-limited, unqueued Cruise rounds, checking loss above 5% first by pacing Cruise slower. From learned loss it raises the probe gain up to 2 and sets a matching probe loss limit from a 5% floor, keeping steady forward loss from collapsing throughput. The fixed 5% (`LossBoth`, `LossThreshold`) and 2% (`LossNoLowerBounds`, `LossOff`) limits remain under the deprecated `LossProfile` values and can still collapse on these links. **Open:** app-limited flows never learn, and 64 consecutive app-limited or queued windows reset to the 5% floor. Recurring interruptions (app-limited windows, idle restarts, ProbeRTT, undos, or spurious losses in a check's packet-number span) can prevent a check verdict, and checks can recur on policing lossy paths. Above 37.5% loss the 2x probe-gain cap falls short of 1.25x net delivery, and from 50% up it resets to 1.25 gain and the 5% floor. | lab |
| Bunched packet arrivals (bursty links) | A non-serving dial engine waits when its 256-packet receive queue fills (`Policy.BlockReceiveQueue`), pausing sibling connections on that socket while the kernel buffer holds packets. A serving engine drops packets past 256. | read, simulation |
| Deep router queue on a slow link | Acknowledged QUIC data extends a busy connection's direct path when pongs queue behind data. With pings alone, lab runs behind a deep queue (6 to 8.5 s RTT) came within 264 to 351 ms of losing a working path. | lab |
| Live path MTU shrink | `PMTUBlackHoleDetection` resets packet size to 1,200 bytes after `EMSGSIZE` or two PTOs and re-probes; CI tests shrinking an active path from 1,452 to 1,252 bytes (`engine/mtu_test.go`). | CI |
| 1,199/1,200-byte MTU boundary | Small discovery pings can pass while 1,200-byte QUIC Initial packets drop; a silent handshake fails with `ErrHandshakeTimeout` after about 20 s (`HandshakeIdleTimeout`) or at an earlier caller deadline. | read, untested in CI |
| Provider or router UDP speed cap | Drops look identical to packet loss in `Conn.Stats` and cannot be separated from link loss by the sender alone. | read |

## Outages and Recovery

- The default QUIC idle timeout is 10 s (`DefaultDialPolicy`, `DefaultAcceptPolicy`).
- After an outage longer than 10 s, a peer that sends nothing is direct again about 1.7 to 3.1 s after the network heals (about 6.6 s plus two round trips at worst), because both ends backed off. Sending data, `Engine.Dial`, or `Engine.Ready` starts discovery within 0.6 s plus one round trip.
- **Dialing before a direct path is up:** When `Engine.Dial` starts for a peer whose relayed data is denied, the engine wires `Config.ResendHandshake` to its direct-path store (`engine/router.go`). As soon as a new, replaced, or revived direct path is recorded, QUIC resends unacknowledged Initial and Handshake CRYPTO frames right away instead of waiting out a backed-off PTO, without treating the earlier flight as lost.
- **Post-outage transfer recovery:** When magicsock confirms a direct path after an outage, `Conn.ProbeNow` requests up to two PING-only 1-RTT probes during PTO backoff with outstanding data and, after handshake confirmation, queues a 1-RTT ACK whenever the highest-numbered received application-data packet arrived within the last 1 s. That lets a late-recovering receiver resume a stalled transfer without waiting out PTO backoff. If that highest-numbered packet is older than 1 s (for example, when the two ends return more than about 1 s apart and no higher-numbered packet arrived in that window), no ACK is queued. If that single ACK is lost, recovery still waits for the next PTO or hits the idle timeout (10 s by default).
- **Large datagrams after a brief outage:** after roughly a 1 s outage causes two PTOs, `PMTUBlackHoleDetection` resets the QUIC packet size to 1,200 bytes and climbs back in 5-RTT steps (about 1.5 s at 40 ms RTT). Larger datagrams return `*engine.DatagramTooLargeError` until discovery re-probes; retry smaller using `MaxPayload`.

## Path Liveness and Ping Costs

The Tailscale fork pings each leased peer's path from one timer per peer, so no peer waits for another and the number of peers has no cap. A direct path ends 2.5 s after the newest proof that it works: an accepted direct pong, or the arrival of a QUIC acknowledgment of data sent on it.

While a direct path holds, the timer fires every 250 ms if this end sent the peer data in the last 5 s and every 500 ms if not, each jittered by up to a fifth either way, and every 150 ms once no pong arrives for one interval plus 250 ms. A pong under 5 s matches its ping normally; from 5 s up to (not including) 15 s it only renews the current direct address. Once no pong has arrived for one interval plus 250 ms, each 150 ms tick and each wake event (an incoming direct ping from an unknown address or from a known one while the path is silent, a CallMeMaybe, a peer update with a new endpoint or discovery key, or re-enabled heartbeats) asks the engine whether a connection to the peer has had data on that address acknowledged. An acknowledgment extends a path that still holds and never opens or reopens one, and only a pong validates an address, picks a better one, or measures `MinRTT`. Only data sent after this end last exchanged data with the peer over a relay or another address counts. Once neither a pong nor an accepted acknowledgment has answered for one interval plus 250 ms, the trusted direct path is silent: another direct candidate answering a ping sent after the path went silent takes over without waiting for the 2.5 s window to expire (once the progress check confirms no recent acknowledged data ended the silence), and an incoming direct ping from a known candidate gets an immediate ping back (at most once every 500 ms per address, as when no direct path is trusted). When a path ends, magicsock pings the peer's candidate addresses at once (and starts `ReSTUN` if the peer has recent data), and until one answers `Engine.Path` reports the relay or no path.

Each end pings on its own, so between two engines the link carries the figures below twice, once for each end. They count one end's pings to one peer, where `C` is the number of candidate addresses and `M` is 1, or 6 with Tailscale's peer path MTU discovery on:

| Peer state | One end's pings |
|---|---|
| Direct, carrying data | About 4 pings and 4 pongs a second; up to 8.3 of each while retrying. |
| Direct, idle (no outgoing data for 5 s) | About 2 pings and 2 pongs a second, and about 2 timer wakeups a second per leased peer. With `DefaultDialPolicy`'s 3 s `KeepAlive`, an open connection usually stays inside the 5 s outgoing-data window and pays the active ~4 pings/s rate unless `1.5 * PTO` pushes keepalives past 5 s or `KeepAlive` is 0. |
| No direct path, data being sent | About 2 x C x M pings a second, and one CallMeMaybe over the relay about every 5 s. |
| No direct path, idle | The delay doubles from 500 ms to 5 s: about 0.2 x C x M pings and at most 0.2 CallMeMaybe messages a second. |

A peer with no candidate address (`C = 0`) gets no ping or CallMeMaybe from the timer, `Engine.Dial`, or a data send until an address arrives from coordination or from the peer itself, and only `Engine.Ready` pings it, over the relay.

A working path can still be lost. No ping schedule keeps a path through a round trip of 15 s or more, or through a burst that drops everything when the burst, any jump in queue delay, and the wait for the next ping add up to 2.5 s. Acknowledged data keeps the path of a busy connection whose pongs wait in a queue, except in four cases:

- A peer with little or no traffic of its own has only its pongs, so on a link that other peers saturate it can still lose its path briefly.
- When a transfer behind a very deep queue (5 s in lab runs) stops sending, nothing new is acknowledged while the queue drains, so the path can end briefly until a pong arrives.
- A connection that only receives sends its peer something to acknowledge only about once in every 20 of its own acknowledgments. At about 500 kbit/s or less these are more than 2.5 s apart, so the path rests on pongs.
- When the two ends settle on different direct addresses, data arrives from an address other than the one this end sends to, acknowledgments do not count, and the path rests on pongs.
