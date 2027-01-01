# Relay Queues Model

A TLA+ model of the two queues that the Tailscale fork's magicsock keeps for one relay (DERP) region connection: one for data packets and one for discovery messages. It covers the policy check and the queue attempts of `sendAddr`, and `runDerpWriter`, which takes from both queues and sends one packet at a time. TLC checks it. The module is `RelayQueues.tla`; `Counted.cfg` and `Service.cfg` are its default configurations.

## Property and Harm

| Property | Meaning | Harm when it fails |
|---|---|---|
| `InvRefusedNeverQueued` | A data packet that the policy refused reaches no queue, and only queued packets are counted as queued. | Data crosses a relay that the program closed to it, or the counts that the program reads are wrong. |
| `InvQueueIsolation`, `EnqueueKeepsOtherQueue` | Each queue holds only its own kind, and an enqueue leaves the other queue as it was, so a full queue drops only its own oldest packet. | A burst of data pushes out the discovery messages that would find a direct path, or a burst of those pushes out data. |
| `InvConservation` | Every packet a queue took is still queued, with the writer, sent, failed or dropped by a send. | A packet is lost without any counter showing it. |
| `EventualQueueService` | While the `Conn` is open, the writer comes to each queue that has something in it. | One kind of packet waits for as long as the other keeps arriving. |

`Counted.cfg` checks the three invariants and `EnqueueKeepsOtherQueue` with every send counted. `Service.cfg` checks `EventualQueueService`, `InvQueueIsolation` and `EnqueueKeepsOtherQueue` with senders that never stop, on a relay that stalls and recovers.

Three witness configurations must each be violated, which shows that the model reaches the case: a send that drops three packets and then gives up (`NoThreeTryDrop`), a send the relay refuses (`NoFailedSend`), and a full data queue that drops its oldest while discovery messages wait (`NoDataEvictionBesideDisco`).

## Tool and Commands

TLC 1.7.4, pinned by `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model relay_queues
```

This checks the fingerprint, runs TLC with coverage on both configurations, runs the three witnesses, prints every edge of `EdgeEnum.cfg` and replays those edges on the pinned fork. GitHub's release run (by hand, weekly and on a tag) searches `Wide.cfg`, `WideData.cfg` and `WideService.cfg`, with larger bounds. Locally:

```sh
bash scripts/verify-formal.sh --model relay_queues --wide
```

The model is tied to the code by three tests in `wgengine/magicsock` of the fork, all in `relayqueue_formal_test.go`:

- `TestRelayQueuesReplay` walks every state its calls reach on a real `Conn` whose writer holds each packet until the test lets its relay connection be made or refuses it. In each state the code and the model allow the same calls, and each call does the same and leads to the same state. It runs in a `testing/synctest` bubble: for a contended send three senders wait on the full queue, and it counts the packets they move in. It fails on a new field of `activeDerp` or `derpWriteRequest`. It runs only from the command above.
- `TestRelayQueuesTable` calls `sendAddr` once for each kind of packet, policy and queue condition, with three senders waiting on a contended queue, and compares what it did with the step table, byte for byte.
- `TestRelayQueuesCapacity` fills both queues at their real depths, 32 and 256, and drains them through the writer.

The fork's own tests run the last two. To write the table again, in the fork:

```sh
go test -run '^TestRelayQueuesTable$' ./wgengine/magicsock/ -update-relay_queues-table
```

## Step Table

The model states the rule of one `sendAddr` call itself, as `SendRule`, and takes its enqueue steps from it. It asserts that `tailscale.com/wgengine/magicsock/testdata/relay_queues_table.tla`, which holds what the code does, has one row for each of the 36 cases and that every row equals the rule.

## Bounds

| Configuration | Data queue | Discovery queue | Data sends | Discovery sends | Relay stalls |
|---|---|---|---|---|---|
| `Counted.cfg`, `EdgeEnum.cfg`, witnesses | 2 | 1 | 3 | 2 | no |
| `Wide.cfg` | 2 | 2 | 4 | 3 | no |
| `WideData.cfg` | 3 | 2 | 4 | 3 | no |
| `Service.cfg` | 2 | 1 | no limit | no limit | yes |
| `WideService.cfg` | 3 | 2 | no limit | no limit | yes |

On the lab host `Counted.cfg` holds 6,071 distinct states (TLC 1 s), `Service.cfg` 9,036 (3 s), `Wide.cfg` 53,249 (3 s), `WideData.cfg` 42,324 (1 s) and `WideService.cfg` 170,164 (20 s).

None of the bounds of `Counted.cfg` is shown to be wide enough: a third place in the data queue, a second in the discovery queue, a fourth data send and a third discovery send each change the states or steps seen in how full the queues are. The release searches hold the larger values, and no search goes beyond them.

Trusted assumptions and limits:

- One region connection and one writer. A connection that is closed and replaced takes its queues with it: the packets in them stay counted as queued and are never counted as dropped. The model does not reach that.
- At most one data packet is between the policy check and its queue. Discovery sends and refused data sends run at any time around it.
- The three attempts of one send are one step. A send gives up only when other senders fill the queue again after each of its drops. The model and the tests make that happen with three senders that already wait on the full queue: each drop lets one in, and the queue ends full of their packets. They are not calls of `sendAddr`, so they move no counter; the model counts what they put in as `refilled`. Senders that arrive between the attempts, or that fill the queue after only some of the drops, are not modeled.
- A send that meets `Close` while its queue has room may queue the packet or report the closed connection, as `select` picks. The table holds only the case with no room to queue; the model does not follow this race.
- The policy's answer is a free choice at each call, so a change of policy is any two different answers. The replay's policy refuses after it has admitted, so a send that asked twice would fail the replay.
- The writer may still take and send what is queued after `Close`.
- A send fails when its relay connection cannot be made. `derphttp.Client.Send` returns nil when the write fails on a connection already made, so the writer counts that packet as sent.
- `EventualQueueService` assumes that `select` does not pass over a ready queue for ever, that a send the relay can take ends, and that a stalled relay recovers.
- `EventualQueueService` is checked with a data queue of two and a discovery queue of one (`Service.cfg`), and with three and two (`WideService.cfg`).

## Covered Code

`scripts/verify-formal.sh` reads this section: every backticked fork path below is a covered file, read from the module that `go list -m -f '{{.Dir}}' tailscale.com` names.

| Model step | Code |
|---|---|
| `SamplePolicyAdmit`, `SamplePolicyRefuse` | `tailscale.com/wgengine/magicsock/magicsock.go` (`sendAddr`, the `relayedDataAllowed` check, line 2043) |
| `EnqueueData`, `EnqueueDisco` | `tailscale.com/wgengine/magicsock/magicsock.go` (`sendAddr`, the attempts, lines 2049-2085); `tailscale.com/wgengine/magicsock/derp.go` (`derpWriteChanForRegion`, line 364; `activeDerp.queue`, line 107; the depths, lines 344 and 351) |
| `WriterDequeueDisco`, `WriterDequeueData` | `tailscale.com/wgengine/magicsock/derp.go` (`runDerpWriter`, the `select`, lines 728-734) |
| `RelaySendOK`, `RelaySendFail` | `tailscale.com/wgengine/magicsock/derp.go` (`runDerpWriter`, `Send` and its counters, lines 738-747) |
| `Close` | `tailscale.com/wgengine/magicsock/magicsock.go` (`Close`, line 4053; `donec`, line 896) |
| `ToggleStall`, `Terminal` | no code: the relay stops and resumes taking writes; the counted sends are over |
| Table rows | `tailscale.com/wgengine/magicsock/testdata/relay_queues_table.tla` |

## Fingerprint

The fingerprint is the sha256 of one `<sha256>  <name>` line per covered file, sorted by name with `LC_ALL=C`. `bash scripts/verify-formal.sh --model relay_queues --fingerprint` prints the lines and the line to record.

Fingerprint: fcf76e4587ada9b2fdc510dc5fd9ccb592eb9b510e3cd62f73e8a9fe0e15f05e

## Resync

A fingerprint mismatch means that covered code changed after the model was last checked against it. Resync before the next verification, and edit only the model, its Go tests and this file:

1. Find the last resync with the `git log` command the script prints, read every change to the covered files since it, and say whether the model still describes it.
2. Update the model, the tests and the Covered Code table from the code, and write the table again.
3. Record the new fingerprint here, in the same commit as the change.
