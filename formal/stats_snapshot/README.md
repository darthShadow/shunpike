# Connection Statistics Model

A TLA+ model of three values that `Conn.ConnectionStats` of the quic-go fork reads while the connection's run loop writes them: the times of the newest acknowledged packet, the delivery rate and the datagram size. TLC checks it. The module is `StatsSnapshot.tla`.

TLC checks the rules on the model, and three Go tests replay every edge of the model on the fork's code; see [Tie to the Code](#tie-to-the-code). The fingerprint refuses the model when a covered file changes.

## Property and Harm

Any goroutine may ask for the statistics at any time. A send time from one write beside a receive time from another gives a round trip that never happened, and a value of the old path after a migration describes a path the connection no longer uses. A program that sizes or steers by these values then acts on a path that does not exist.

| Property | Meaning |
|---|---|
| `InvLastAckedPairCoherent` | The two times a call reports are those of the one write that was complete when its attempt began. |
| `InvLastAckedPairPostMigration` | After a migration neither the published pair nor what a later call reports is of the old path. |
| `InvDeliveryRatePostMigration` | The same for the delivery rate. |
| `InvMTUPostMigration` | The same for the datagram size. |

All are invariants. A migration is done at its last store, and a call that starts before then may still report a value of the old path. That a delivery rate, its app-limited flag and its time belong together is not a rule here: they are the fields of one snapshot that is never changed, which the model takes from the code.

## Tool and Commands

TLC v1.7.4, pinned by size and sha256 in `scripts/verify-formal.sh`, one worker, except `WideReaders.cfg`, which `model.conf` gives 4. From the repository root:

```sh
bash scripts/verify-formal.sh --model stats_snapshot
bash scripts/verify-formal.sh --model stats_snapshot --config EdgeEnum.cfg
bash scripts/verify-formal.sh --model stats_snapshot --wide
bash scripts/verify-formal.sh --model stats_snapshot --fingerprint
```

## Code Map

Line numbers are those of the covered files at the fingerprint below. `Parts` in a configuration says whether a behavior is about the pair or about the rate and the size. A step is one atomic load or store, with the private work of its goroutine joined to it.

| Step | Code |
|---|---|
| `Send` | `SentPacket` takes an ack-eliciting 1-RTT packet into the history (`internal/ackhandler/sent_packet_handler.go:330`) |
| `AckPacket` | `recordAcked1RTT` (`internal/ackhandler/sent_packet_handler.go:538,648-659`); when it publishes, the load and the first store of `SetLastAcked1RTT` (`internal/utils/connstats.go:54-57`) |
| `StoreSentAt`, `StoreRecvAt`, `StoreSeq` | the other three stores (`internal/utils/connstats.go:58-60`) |
| `MigratedPath` | the handler drops its lost packets, its newest send time and the history of the old path, the size probe included (`internal/ackhandler/sent_packet_handler.go:1450-1472`); both migrations call it (`connection.go:1076,1476`) |
| `ClearPair` | `ClearLastAcked1RTT` (`internal/ackhandler/sent_packet_handler.go:1453`, `internal/utils/connstats.go:65-67`) |
| `ClearRate` | the new sender has no estimate, so `publishCongestionStats` stores nil (`internal/ackhandler/sent_packet_handler.go:225-237,1473-1474`) |
| `ResetSize` | `mtuFinder.Reset` publishes the first size of the new path (`connection.go:1078,1478`, `mtu_discoverer.go:120-143,191-197`) |
| `PublishRate` | `publishCongestionStats` stores a changed estimate (`internal/ackhandler/sent_packet_handler.go:225-242`), after an ACK, a loss timeout or a new datagram size (`:466,1147,1349`) |
| `SendProbe` | `GetPing` (`mtu_discoverer.go:172-184`) |
| `AckProbe` | `mtuFinderAckHandler.OnAcked`, which stores the size (`mtu_discoverer.go:206-217`) |
| `LoadSeq`, `LoadSentAt`, `LoadRecvAt`, `CheckSeq` | one attempt of `LastAcked1RTT` (`internal/utils/connstats.go:72-82`) |
| `LoadSize`, `LoadRate` | `ConnectionStats` (`connection.go:970,980-984`) |
| `Finished` | no code: nothing is left to do |

## Configurations and Bounds

| Configuration | Values | Purpose | States Generated | Distinct | Depth |
|---|---|---|---|---|---|
| `LastAcked.cfg` | the pair | Two calls read while two packets are sent and acknowledged and the path changes once. | 839,975 | 317,279 | 32 |
| `RateAndSize.cfg` | the rate and the size | Two calls read while estimates and probes are published and the path changes once. | 1,105 | 432 | 11 |
| `Wide.cfg` | the pair | `LastAcked.cfg` with a third packet. GitHub's release run (by hand, weekly and on a tag) searches it; locally `--wide` does. | 6,831,445 | 2,455,964 | 37 |
| `WideReaders.cfg` | the pair | `LastAcked.cfg` with a third call. The release run searches it. | 102,097,060 | 29,144,839 | 40 |
| `EdgeEnum.cfg` | both | Every edge for the replays: two calls of the rate and the size, one of the pair, 8 attempts. | 30,905 | 16,489 | not printed |

With one worker on the lab host (4-CPU Linux, OpenJDK 21), `LastAcked.cfg` takes 15 s with its witness, `RateAndSize.cfg` 5 s with its two, `EdgeEnum.cfg` less than a minute with its three replays, and `Wide.cfg` 46 s. `WideReaders.cfg`, on 4 workers, takes 3 min 18 s.

- The pair is apart from the rate and the size because no step of one reads or writes a shared word of the other and no rule spans them. One search of both would have up to the product of their states, about 137 million.
- A rate and a size are each stood for by the path they come from. Two estimates of one path are one value.

Two of the bounds lose no case:

- **Calls.** A call writes no word that the run loop or another call reads, and every rule speaks of one call. So a third call adds nothing. A comparison of two and three calls gave the same states and steps for the rate and the size. For the pair it did not end, so no run shows this there, and `WideReaders.cfg` holds three calls.
- **Attempts.** The code makes up to 8 (`lastAcked1RTTReadAttempts`), `EdgeEnum.cfg` 8 and the other configurations 2. An attempt uses nothing that an earlier one read. Every later attempt is also explored as a first attempt at the same moment, under a rule at least as strict, and a call that gives up reports zeros.

The other three limit what is checked:

- **Calls of the pair in `EdgeEnum.cfg`.** One, so the replays never have two calls of the pair under way together. A second one adds no step to the ones that each takes alone, but its edges are more than a run can search: with two, the search was stopped after 500 s on one worker of a 4-CPU Linux machine with 8,834,606 edges printed, 13.9 GB, and 105,826 states still waiting. A part of a check may take 10 minutes. `LastAcked.cfg` checks the rules of the pair with two calls, at 2 attempts. The rate and the size have two calls in `EdgeEnum.cfg`: 432 states and 1,104 edges.
- **Packets.** Two, one for each path, give a call up to three writes to meet. Two are not wide enough: with one call, a third packet adds states and steps of the pair. `Wide.cfg` holds three, and more are not checked.
- **Migrations.** One, from the old path to the new one. A second is not checked: the model has no step for it.

## Trusted Assumptions

- **One writer.** Only the run loop calls the handler and the size finder, so `SetLastAcked1RTT` loads and stores `acked1RTTSeq` without an atomic add.
- Go's atomic operations are sequentially consistent.
- A published `DeliveryRateSnapshot` is never written again.
- A migration builds a sender of the same kind as before (`internal/congestion/sender.go`), so a connection that has a delivery rate gets a sender that reports one.
- A new sender has no delivery rate estimate before its first sample (`internal/congestion/bbr3_adapter.go`).
- A packet that the handler dropped reaches no handler when its acknowledgment arrives later.
- The size finder is replaced only before a probe is out (`connection.go:2736-2739,3205-3206`).

## Not Modelled

A clean run says nothing about these:

- The other statistics: the round-trip times, the congestion window and the counters are single words or their own sums.
- A call during a migration. The three are read one after another, so it can report the old path's size beside a zero pair. Nothing promises otherwise.
- The fall to the smallest size on a black hole (`mtu_blackhole.go:53-68`), which stays on one path; `formal/mtu_recovery` models it.
- Acknowledgments that cover several packets, packets declared lost and then acknowledged, and path probes, which publish nothing.

## Witnesses

Each configuration's witnesses must be violated, so that a property cannot hold because the case never happens.

| Witness | Reaches |
|---|---|
| `WitnessZeroGiveUp.cfg` | a call that finds the pair changing on every attempt and reports zero times |
| `WitnessOldRateHeld.cfg` | a call that still holds the old path's rate after the migration has cleared it |
| `WitnessZeroRate.cfg` | a call made after the migration that reports no rate |

## Tie to the Code

`EdgeEnum.cfg` runs `StatsSnapshotEdges.tla`, which prints each edge TLC generates, and `replay` in `model.conf` names the tests of the fork that take those edges. Each test reaches a state by its shortest path, fails on an edge the code cannot take or a step the code can take that has no edge, and compares what the code shows after the step. The model reads no table generated from the code.

| Test | Edges | What Is Real | What Is Compared |
|---|---|---|---|
| `internal/utils`: `TestStatsSnapshotPairReplay` | the pair, every one, of one call | `SetLastAcked1RTT`, `ClearLastAcked1RTT` and `LastAcked1RTT`, one atomic load or store at a time | the word each operation uses, the three words, what the call returns |
| `internal/ackhandler`: `TestStatsSnapshotHandlerReplay` | the pair, the writer's between calls | the sent packet handler: sends, acknowledgments, `MigratedPath` | the published pair and the newest send time after each whole call |
| root: `TestStatsSnapshotReplay` | the rate and the size, every one | the handler's publication and migration, the size finder, `Conn.ConnectionStats` | the rate, its app-limited mark and its time against the published snapshot, or all zero without one; the size in bytes; the finder's mark of a probe in flight; what each of two readers loaded |

The pair test stops the code between two operations by building `internal/utils` a second time, with the atomic types of `connstats.go` replaced by ones that wait for the test. The statements between the operations are those of `connstats.go`.

The model names a rate by its path alone, so the root test learns which path a rate is of from the published snapshot. On the old path it first tells the sender that it has nothing more to send, so that readers see a rate with the app-limited mark and one without.

One value is not compared everywhere. From a migration to the reset of the size finder the handler has dropped the size probe while the finder still marks it, so the root test takes the model's `probeTracked` there. It checks the finder's own mark on every edge: set by a new probe, cleared by its acknowledgment and by the reset.

Field audits fail a test when a struct that it drives or reads gains a field: `utils.ConnectionStats` in the pair test, the sent packet handler in the handler test, and the size finder, `utils.DeliveryRateSnapshot` and `quic.ConnectionStats` in the root test.

The replays do not compare:

- Two calls of the pair at once. Each only loads, so neither changes what the other sees.
- The order in which `ConnectionStats` loads the size and the rate: each load of the model is a whole call, of which one value is kept.
- The order of a migration's calls in `connection.go`, and its two calls of `mirrorTo`: the root test makes these calls itself.
- A call of `LastAcked1RTT` that runs at the same time as the handler's own writes. The pair test covers the reads against the two writing functions, and the handler test covers which of them the handler calls.
- The two times of the pair as `Conn.ConnectionStats` returns them. The pair tests read them from `utils.ConnectionStats`.

## Covered Code

The check refuses the model when one of these files changes:

- `github.com/quic-go/quic-go/connection.go`
- `github.com/quic-go/quic-go/internal/ackhandler/sent_packet_handler.go`
- `github.com/quic-go/quic-go/internal/utils/connstats.go`
- `github.com/quic-go/quic-go/mtu_discoverer.go`

Read the change, update the model, run it, then record the new fingerprint.

Fingerprint: f50e9c92afc3ffd16ff02122caec4934659b113b13d6599aa86cdc1df5b874c0
