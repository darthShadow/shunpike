# Datagram Size Recovery Model

A TLA+ model of how one connection of the quic-go fork chooses its datagram size: Path MTU Discovery, the fall to the smallest size on a black hole or on a "datagram too large" send error, and the reset when the path changes. TLC checks it. The module is `MTURecovery.tla`.

Two tests in the fork tie the model to the Go code: a table of the finder's operations and of the refusal of a datagram, and a replay of every step TLC generates under the bounds of `Faults.cfg`. See [Tie to the Code](#tie-to-the-code). The fingerprint refuses the model when a covered file changes.

## Property and Harm

The size decides whether a connection moves data at all. Too large, and every packet on the path is dropped until the connection times out. An estimate that disagrees with it lets the sender build packets that do not fit.

| Property | Kind | Meaning |
|---|---|---|
| `InvPayloadMatchesMTU` | invariant | Between two passes of the run loop, the payload estimate and the sender's datagram size are those of the size in use. |
| `InvSizeErrMatchesCurrent` | action property | A send error for another size changes nothing. One for the size in use takes it to the floor, whether the loop woke for it or read it before a due probe timeout. |
| `InvOldProbeGenIgnored` | action property | The acknowledgment or loss of a probe sent before a reset changes neither the search nor the size. |
| `InvOneOldProbe` | action property | The model holds at most one such probe. No reset happens while an old and a current probe are both out, so none is lost from the model. |
| `InvRecoverWithinDeadline` | invariant | From a deadline after the path heals (8 ticks in `Recovery.cfg`, 11 in `WidePaths.cfg`), the size in use passes, and an enabled discovery on a socket with the don't-fragment bit has finished. |

## Tool and Commands

TLC v1.7.4, pinned by size and sha256 in `scripts/verify-formal.sh`, one worker, except `WidePaths.cfg`, which `model.conf` gives 4. From the repository root:

```sh
bash scripts/verify-formal.sh --model mtu_recovery
bash scripts/verify-formal.sh --model mtu_recovery --wide
bash scripts/verify-formal.sh --model mtu_recovery --fingerprint
```

## Code Map

Line numbers are those of the covered files at the fingerprint below. Sizes are the code's own numbers.

| Step | Code |
|---|---|
| `Confirm` | `handleHandshakeConfirmed` drops the Handshake keys, which resets `ptoCount` (`connection.go:1147`, `internal/ackhandler/sent_packet_handler.go:306`), and starts discovery (`connection.go:1155-1157`) |
| `SendData` | a full-size data packet; the send queue reports a refusal unless one is already waiting (`send_queue.go:104-129`) |
| `AckData` | `receivedAck` resets `ptoCount` (`internal/ackhandler/sent_packet_handler.go:599`); `handleAckFrame` raises the estimate (`connection.go:2439-2448`). For data that probe timeouts have all replaced, `receivedAck` acknowledges no held packet and returns before both (`internal/ackhandler/sent_packet_handler.go:563-571`) |
| `ReadSizeErr` | the wake read (`connection.go:732-733`), `handleDataMsgSizeError`, `recoverPathMTU` (`mtu_blackhole.go:46-68`) |
| `Pto` | the read before the loss timer, then `OnLossDetectionTimeout` and the fall from the second timeout (`connection.go:749-765`). Each probe packet takes over the frames of the oldest packet, which the handler then no longer holds (`connection.go:3039-3076`, `internal/ackhandler/sent_packet_handler.go:1359-1374`) |
| `SendProbe` | `ShouldSendProbe`, `GetPing`, `SendMTUProbe` (`connection.go:2832-2842`, `mtu_discoverer.go:162-185`) |
| `AckProbe`, `AckOldProbe` | `mtuFinderAckHandler.OnAcked` (`mtu_discoverer.go:206-242`) |
| `LoseProbe`, `LoseOldProbe` | `mtuFinderAckHandler.OnLost` (`mtu_discoverer.go:244-261`) |
| `MigratePeer` | the server's migration: `MigratedPath`, `mtuFinder.Reset` (`connection.go:1475-1481`) |
| `SwitchPath` | `switchToNewPath`: the same, and a new send queue (`connection.go:1065-1089`) |
| every fall and reset | the estimate is `estimateMaxPayloadSize` (`connection.go:3539-3541`); the sender's size is `SetMaxDatagramSize` (`internal/ackhandler/sent_packet_handler.go:1347-1350`) |
| `Heal`, `Tick` | no code: the path stops changing, and time passes |

`Init` covers the first write (`connection.go:3187-3208`): the search starts at the first size, or at the floor when the socket refused that datagram.

The finder is modelled with its own arithmetic (`min`, the three sizes of `lost`, `lastProbeWasLost`, `inFlight`), so the model's sizes are the sizes the code computes. Its generation appears as one value, `oldProbe`: a probe sent before the last reset and still unresolved.

## Configurations and Bounds

| Configuration | Healing | Size after a path change | Purpose | Lab: Distinct States | Lab: TLC Time |
|---|---|---|---|---|---|
| `Faults.cfg` | never | 1232, a configured `InitialPacketSize` | Safety under every order of faults. | 4,446 | 2 s |
| `Recovery.cfg` | once, at any point | 1200, none configured | The same safety, and recovery. | 35,635 | 3 s |
| `Wide.cfg` | never | 1232 | `Faults.cfg` with a search up to 1344. GitHub's release run (by hand, weekly and on a tag) searches it; locally `--wide` does. | 83,366 | 10 s |
| `WidePaths.cfg` | once, at any point | 1200, none configured | `Recovery.cfg` with every healed size from 1200 to 1264 and a deadline of 11. The release run searches it. | 613,734 | 8 s |

- One connection, one path at a time. Floor 1200, first size 1232, search up to 1264, `maxMTUDiff` 20. A healed path carries 1200, 1232 or 1264, and in `WidePaths.cfg` any size from 1200 to 1264.
- `ptoCount` is held at 2: the code falls at every timeout from the second on.
- The data in flight is tracked as one (`data`): whether an acknowledgment of it is coming, and whether the sender still holds what that acknowledgment covers. The model counts no packets, so a probe timeout with delivered data out and nothing delivered sent may leave some of that data held, or none. The error channel holds one value, as its buffer does.
- A tick is one timer period: the probe timeout of unacknowledged data, or else new data, and a probe when one is due. Time does not pass while a message can be delivered or a probe can be resolved.
- The deadline depends on the sizes a healed path can carry. On a path of 1200, 1232 or 1264 (`Recovery.cfg`) the longest recovery is 7 ticks, 3 to find the black hole and 4 lost probes, so the deadline is 8; `WitnessSlowRecovery.cfg` shows that discovery can still be unfinished at tick 7. Over every size from 1200 to 1264 (`WidePaths.cfg`) the longest is 10 ticks, first on a path of 1210, so the deadline is 11.
- It also depends on the largest size of the probe search, since a wider range takes more probes. No configuration holds a deadline with a search above 1264, though the code searches up to 1452. A count of the finder's operations outside TLC, over every healed size from 1200 to the largest size of the search, gives the same 10 ticks at 1264. It gives 12 ticks at 1344, first on a path of 1224, and 15 ticks at 1452, first on a path of 1261, so the deadlines there would be 13 and 16. No TLC run checks those two.
- A largest size of 1264 is not shown to be wide enough: up to 1344 the search has other steps, seen with each size reduced to the floor or above it. `Wide.cfg` holds 1344, without a deadline.

## Trusted Assumptions

- **Recovery is claimed only for bulk sending.** After the path heals, every ack-eliciting packet in flight is full size. Any newly acknowledged packet resets `ptoCount`, a small one too, so a path that drops only large datagrams is not found by probe timeouts while small packets are acknowledged between them. Only a "datagram too large" error finds it then. The model has no such step. Adding one lets the size stay too large past the deadline.
- Black-hole detection is enabled (`Config.PMTUBlackHoleDetection`). Without it the size never falls.
- A path carries at least 1200 bytes, and after healing it delivers every datagram that fits.
- A probe on a healed path is declared lost because data sent after it is acknowledged.
- Before the path heals it may drop, refuse or deliver any packet, so a fixed path MTU is one of the orders checked.
- An ACK of a probe sent later resolves an older one. Loss detection declares the older one lost long before the next probe, which waits five round trips.
- Sizes of data packets are the size in use: GSO batches send at that size, and short packets never exceed it.
- `applyTransportParameters` replaces the finder before any probe is sent, with the same size.

## Not Modelled

The model says nothing about these. Each names what else checks it, if anything does.

- The finder before the first full-size datagram: `mtuDiscoverer` is nil until one is written, and any write error there ends the connection, except a refusal when no `InitialPacketSize` is configured (`connection.go:3187-3208`). The replay starts after that write.
- `applyTransportParameters` builds a new finder with the peer's largest datagram (`connection.go:2736-2739`). The model's largest size is a constant. The table holds finders whose limit is below the size in use.
- Black-hole detection switched off, a nil finder, and a sender or packet handler without the optional methods (`mtu_blackhole.go:12-44`, `47`, `54`). `TestPMTURecoveryConfig` in the fork checks detection switched off. Nothing checks the nil finder or the missing methods.
- A refusal is queued in the step that sends. In the code the send queue reports it later, also for a datagram queued before a reset (`send_queue.go:97-129`). The table gives `handleDataMsgSizeError` every pair of a size in use and a refused size, a late report among them. `TestPMTUErrorSignal` in the fork checks that the queue reports the segment size of a batch. Any other write error stops the queue, and nothing here checks it.
- Loss detection by the loss timer, which leaves `ptoCount` alone, an early probe timeout asked for by `probeNow`, and `ResendHandshake` (`internal/ackhandler/sent_packet_handler.go:1118`, `1241`). `Pto` has no time.
- A probe timeout that replaces all delivered data before the handshake is confirmed. The model takes that data to include a 1-RTT packet, which no probe timeout replaces then. A server with only Handshake data in flight can have all of it replaced. Confirmation drops that data and resets `ptoCount`.
- A migration before the handshake is confirmed. A peer must not migrate then (RFC 9000, section 9).
- The wait of five round trips before a probe (`mtu_discoverer.go:162-170`). The deadline counts timer periods, not time. The replay says when a probe is due.
- Path probes on a second path, whose acknowledgment also resets `ptoCount`.
- What a controller and the pacer do with a new datagram size, the size published to statistics, qlog and the fallback counter. The replay lets the sender send whatever the controller says.

## Witnesses

Each configuration's witnesses must be violated, so that a property cannot hold because the case never happens.

| Witness | Reaches |
|---|---|
| `WitnessWakeRead.cfg` | a fall from the size error the loop woke for |
| `WitnessTimeoutRead.cfg` | a fall from the size error read before a due probe timeout |
| `WitnessTimeoutFallback.cfg` | a fall from the second probe timeout or a later one, with no size error waiting |
| `WitnessOldProbe.cfg` | an old probe's acknowledgment while a new probe is out |
| `WitnessSwitchPath.cfg` | a path switch that drops a waiting size error |
| `WitnessSlowRecovery.cfg` | discovery still unfinished one tick before the deadline |

## Tie to the Code

Both tests are in `mtu_formal_test.go` of the fork.

`TestMTURecoveryTable` writes `testdata/mtu_recovery_table.tla`, and fails when the code no longer gives what the file holds. The model reads that file, and its assumptions say that `NewFinder`, `Done`, `Ready`, `Ping`, `Acked`, `Dropped`, `OnAcked`, `OnLost` and the rule for a fall agree with every row. After a change to `mtu_discoverer.go` or `mtu_blackhole.go`:

```sh
go test -run '^TestMTURecoveryTable$' -update-mtu_recovery-table .
```

`TestMTURecoveryReplay` runs a server connection with its real run loop, send queue and sent packet handler, and plays the peer and the path. `scripts/verify-formal.sh` gives it the edges that `EdgeEnum.cfg` prints. It takes every step from every state it reaches, and compares the variables of the model with those of the connection. It fails on a step that only one of the two can take. Only a probe timeout has more than one result from the same state and argument: with delivered data out after the handshake is confirmed and nothing delivered sent now, some of that data stays held (`delivered`) or none does (`replaced`). A `Pto` edge names its result by the model's `data`, the replay picks the edge by what the code then holds, and it fails unless the code has given every result.

The code keeps something the model does not: whether lost data is still held, how many 1-RTT packets are held, and whether delivered data is among those after the two oldest, which the probe packets of one timeout leave. The replay visits a state of the model once for each combination. It counts, among its hard cases, both results of an acknowledgment after a probe timeout: the count reset where some of the data is still held, and kept where all of it was replaced.

The model keeps one fate for all data. So after an acknowledgment of held data that has reset `ptoCount`, the replay gets rid of the lost data, and after an acknowledgment of a probe it lets the loss timer declare the older data lost and sends that data again with the same fate. It waits for the loss timer as long as the handler's own deadline says.

A field that the replay does not read could make two states of the code one state of the model. So each field of the types whose state it reads is listed with how the replay reads it or why it leaves it out, and a field that is added or removed fails the list's test. The failure names the field, except that the `sentPacketHandler` list reports only the two counts:

| Type | List | Run by |
|---|---|---|
| `Conn`, `mtuFinderAckHandler`, `sendQueue`, `queueEntry` | `mtuFormalAudit` in `mtu_formal_test.go` | `TestMTURecoveryReplay` |
| `mtuFinder` | `statsSnapshotAudit` in `stats_formal_test.go`, which says what both replays read | `TestStatsSnapshotReplay`, of `formal/stats_snapshot` |
| `sentPacketHandler` | `statsSnapshotFields` in `internal/ackhandler/stats_formal_test.go`, whose reasons are that model's. This replay also compares `ptoCount`, and the datagram size as the handler is given it | `TestStatsSnapshotHandlerReplay`, of `formal/stats_snapshot` |

`TestMTURecoveryOldProbes` covers two probes left over from two resets, which the model's single `oldProbe` cannot hold.

## Covered Code

The check refuses the model when one of these files changes:

- `github.com/quic-go/quic-go/connection.go`
- `github.com/quic-go/quic-go/internal/ackhandler/sent_packet_handler.go`
- `github.com/quic-go/quic-go/mtu_blackhole.go`
- `github.com/quic-go/quic-go/mtu_discoverer.go`
- `github.com/quic-go/quic-go/send_queue.go`
- `github.com/quic-go/quic-go/testdata/mtu_recovery_table.tla`

Read the change, update the model, run it, then record the new fingerprint.

Fingerprint: ef9c694c89300117008864bd408603432e896ac50caafe676e81fb3af85a73ce
