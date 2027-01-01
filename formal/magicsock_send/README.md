# Magicsock Send Model

A TLA+ model of what the Tailscale fork's magicsock does with a UDP write that fails, is refused for lack of the local-network permission, or runs while its socket is replaced. TLC checks it. The module is `MagicsockSend.tla`; `MagicsockSend.cfg` is its one default configuration.

## Property and Harm

| Property | Meaning | Harm when it fails |
|---|---|---|
| `InvStaleEPERMNoDeny` | A refusal of a local-network send that started before the last clear of the denial neither sets the denial flag nor rebinds. | A permission the user has just granted looks denied, and local candidates stay skipped until the network changes again. |
| `InvDeniedSkipsDiscoNoRebind` | While the denial flag is set, a discovery ping to a local-network address is not started. | Pings that cannot leave go out on every probe. |
| `InvCompletedBatchNeverResent` | magicsock never writes again a batch that left whole, including one during which the socket turned UDP GSO off. | The peer receives datagrams twice. |
| `InvSuccessNoSkippedBatch` | A train reported as sent has every batch gone out. | Data is lost and the sender is told it left. |

Three witness configurations must each be violated, which shows that the model reaches the case: a batch that turns UDP GSO off on a replaced socket (`NoGSOOffOnReplaced`), a retry after part of a write left (`NoPartialRetry`, whose configuration leaves out the failure that turns UDP GSO off, because it leads to the same state), and a refusal from before a clear (`NoStaleRefusal`).

The model checks no liveness property. That a send ends assumes that the sockets eventually stop being replaced and that every write returns.

### What Can Repeat

After a partial write, disabling GSO can repeat the prefix even if the retry fails. Each socket replacement can repeat the failed write again. Within one call magicsock leaves completed batches alone. Resubmitting the whole train after an error can repeat earlier completed batches too.

`TestPartialSendReplay` logs in how many of its scripts turning UDP GSO off sends a datagram twice.

## Tool and Command

TLC 1.7.4, pinned by `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model magicsock_send
```

This checks the fingerprint, runs TLC with coverage, runs the three witnesses, prints every edge of `EdgeEnum.cfg`, and replays those edges on the pinned fork:

- `TestMagicsockSendReplay` in `wgengine/magicsock` walks every state its calls reach on a real `Conn` whose sockets hold each write until the test answers it. In each state the code and the model allow the same calls, and each call does the same and leads to the same state. It fails on a new field of `RebindingUDPConn`.
- `TestPartialSendReplay` in `net/batching` drives the real batching socket through short series of kernel answers. It checks what each answer says left the socket and that the model takes the step for each kind of answer, a refusal with its error. It fails on a new field of `linuxBatchingConn`.

The step table `tailscale.com/wgengine/magicsock/testdata/magicsock_send_table.tla` is written by `TestMagicsockSendTable`, which the fork's own tests run and compare byte for byte:

```sh
go test -run '^TestMagicsockSendTable$' ./wgengine/magicsock/ -update-magicsock_send-table
```

The model uses the table as its step for a failed write and for a skipped ping, and checks the properties above against it. It assumes that the table is total.

## Bounds

| Configuration | Local senders | Train senders | Batches per train |
|---|---|---|---|
| `MagicsockSend.cfg`, `EdgeEnum.cfg`, witnesses | 1 | 1 | 2 |
| `Wide.cfg` | 2 | 2 | 3 |

On the lab host `MagicsockSend.cfg` holds 532 distinct states (TLC under 1 s) and `Wide.cfg` 337,726 (1 min 19 s). GitHub's release run (by hand, weekly and on a tag) searches `Wide.cfg`, which raises all three bounds. None of the three is shown to be wide enough below that: a second local sender, a second train and a third batch each add steps that one local sender and one train of two batches do not have. No search goes beyond `Wide.cfg`.

Trusted assumptions and limits:

- Each sender has one write in flight at a time.
- A train goes to a local-network address or to a public one; a local sender writes only to a local-network address.
- The permission gate is on, as on Android. The table also holds the rows with the gate off, and the model reaches none of them.
- Peer relay (a Geneve header) and DERP are outside the model.
- A train offered as one message is one write, whatever its length. The batching socket's own limit on that length is below the model.
- The model follows a batch, not single datagrams.
- Whether UDP GSO is on is not modeled: any write in flight may turn it off.
- A discovery ping's check of the denial flag and its write run in different goroutines. The model makes them one step: a denial recorded between them does not stop a ping already chosen.
- A rebind that a failed write asks for is one step with that write's return: it clears the denial and replaces the sockets. The two effects also happen on their own, as `ClearDenial` and `RebindSocket`, between any two steps.
- A rebind refused because another came within five seconds is one choice of the failing step; no clock is modeled.

## Covered Code

`scripts/verify-formal.sh` reads this section: every backticked fork path below is a covered file, read from the module that `go list -m -f '{{.Dir}}' tailscale.com` names.

| Model step | Code |
|---|---|
| `SenderStartLocal`, `SenderLocalOK`, `SenderLocalEPERM`, `SenderLocalError` | `tailscale.com/wgengine/magicsock/magicsock.go` (`sendUDP`, `sendUDPStd`, `maybeRebindOnWriteError`, `maybeRebind`, `Rebind`); `tailscale.com/wgengine/magicsock/local_network.go` (`localDenyGen`, `noteLocalSendDenied`, `maybeRebindOnSendError`) |
| `SenderLocalRetry` | `tailscale.com/wgengine/magicsock/rebinding_conn.go` (`writeToUDPAddrPortWithInitPconn`) |
| `DiscoPingLocal` | `tailscale.com/wgengine/magicsock/endpoint.go` (`startDiscoPingLocked`); `tailscale.com/wgengine/magicsock/local_network.go` (`skipLocalCandidate`) |
| `SenderStartTrain`, `TrainDeclined` | `tailscale.com/wgengine/magicsock/send_segments.go` (`SendSegments`, `sendUDPTrain`); `tailscale.com/wgengine/magicsock/endpoint.go` (`sendData`) |
| `BatchSendOK`, `BatchSendError`, `BatchGSODisableNilErr`, `BatchGSODisableWithErr` | `tailscale.com/wgengine/magicsock/magicsock.go` (`sendUDPBatch`); `tailscale.com/wgengine/magicsock/rebinding_conn.go` (`WriteWireGuardBatchTo`, `writeBatch`, `onlyTurnedGSOOff`) |
| `BatchFailedOnReplacedSocket` | `tailscale.com/wgengine/magicsock/rebinding_conn.go` (`writeBatch`); `tailscale.com/wgengine/magicsock/send_segments.go` (`WriteSegmentsTo`) |
| `BatchEINVALPartialPrefixFail`, and what each answer says left | `tailscale.com/net/batching/conn_linux.go` (`WriteBatchTo`, `WriteSegmentsTo`, `writeBatch`) |
| `ClearDenial` | `tailscale.com/wgengine/magicsock/local_network.go` (`ClearLocalSendDenied`) |
| `RebindSocket` | `tailscale.com/wgengine/magicsock/magicsock.go` (`rebind`, `bindSocket`) |
| Table rows and ping skips | `tailscale.com/wgengine/magicsock/testdata/magicsock_send_table.tla` |

## Fingerprint

The fingerprint is the sha256 of one `<sha256>  <name>` line per covered file, sorted by name with `LC_ALL=C`. `bash scripts/verify-formal.sh --model magicsock_send --fingerprint` prints the lines and the line to record.

Fingerprint: 21b2df3b3e3a6682da3874695e4a6f3a7ada7cc5285dac2ba63b50d7904ba748

## Resync

A fingerprint mismatch means that covered code changed after the model was last checked against it. Resync before the next verification, and edit only the model, its Go tests and this file:

1. Find the last resync with the `git log` command the script prints, read every change to the covered files since it, and say whether the model still describes it.
2. Update the model, the tests and the Covered Code table from the code, and write the table again.
3. Record the new fingerprint here, in the same commit as the change.
