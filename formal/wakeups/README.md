# Wake-Up Model

A TLA+ model of how a goroutine that waits for a change is woken: the server's held netmap request, the client's `WaitChange`, a dial waiting for a direct path, the link watcher, the engine's expiry timer, the host's revocation sweep and quic-go's accept queue. TLC checks it, and a Go test in each package replays its edges on the code.

The module is `Wakeups.tla`. Its `mech` variable picks one of those seven waits for a behaviour. The waits share no variable, so their state spaces add instead of multiplying.

## Property and Harm

A waiter that sleeps through a change hangs until something else happens: a netmap stays stale for the whole hold, a caller of `WaitChange` misses a status, a dial never learns that its direct path is up, a peer outlives its lease, a revoked device keeps its stream until the next periodic sweep, or an incoming stream sits in the queue while a caller of `AcceptStream` waits for it.

| Property | Kind | Configuration | Meaning |
|---|---|---|---|
| `InvNetNoSleepThroughWrite` | invariant | `ReplacedChan.cfg` | A netmap request sleeps on a stale read only while the write's wake is still to come. |
| `InvChangeNoSleeper` | invariant | `ReplacedChan.cfg` | No `WaitChange` sleeps with a newer generation or a closed Client. |
| `InvAwaitStoreSeesStore` | invariant | `ReplacedChan.cfg` | A dial's channel holds a value after each new direct path, until the dial takes it. |
| `InvWatcherKeepsMarks` | invariant | `ReplacedChan.cfg` | An idle link watcher with a marked peer has a wake pending. |
| `InvWatcherStaleIsRacing` | invariant | `ReplacedChan.cfg` | A link watcher holds a superseded event only while the wake that drops it is still to be taken. |
| `InvExpiryArmsEarliest` | invariant | `ReplacedChan.cfg` | An expiry loop at rest, waiting with no signal owed, is armed for the earliest lease held. |
| `InvNoLapsedPeerHeld` | invariant | `ReplacedChan.cfg` | An expiry loop at rest holds no peer past its lease. |
| `NetDelivers` | leads-to | `ReplacedChan.cfg` | A netmap request asleep on a stale read wakes, given that `Wake` runs. |
| `LnkDelivers` | leads-to | `ReplacedChan.cfg` | Once the changes stop, a reader that keeps reading gets the latest state of each changed peer, unless the watch ends. |
| `InvSweepRunsAgain` | invariant | `OneSlotSignal.cfg` | A change that the pass in progress can have missed leaves a wake pending for another pass. |
| `InvSecondAcceptorWakes` | invariant | `OneSlotSignal.cfg` | With a stream queued and a caller waiting, a signal is pending or a caller is on its way to the queue. |
| `SweepDelivers` | leads-to | `OneSlotSignal.cfg` | Each change is followed by a pass that started after it. |
| `AcceptDelivers` | leads-to | `OneSlotSignal.cfg` | A waiting `AcceptStream` returns when the map closes, or takes or loses to another caller every queued stream. |

With a reader ready and a wake pending, the watcher's `select` can take either, so one event read before a change can still go out. The latest state follows once the changes stop; changes that never stop can keep the watcher reading.

Six witnesses must be violated, which shows that the behaviour each names happens: a write and its wake between a request's read and its sleep, a shorter lease written while the expiry loop waits on a later deadline, a stream that arrives while a signal is already pending, an accept that drains a signal before it locks, an accept that signals again for the next stream, and a caller released by the closed channel.

## Tool and Command

TLC v1.7.4, pinned in `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model wakeups
```

It compares the fingerprint of the covered files, runs both configurations with their coverage and witness checks, prints the edges of `EdgeEnum.cfg` (`PSpec` of `WakeupsEdges.tla`, which adds no variable) and runs `TestWakeupsReplay` in `coordination/server`, `device`, `engine`, `host` and the quic-go fork's root package. The fork's test runs in a writable copy of the pinned module. `bash scripts/verify-formal.sh --model wakeups --wide` runs `Wide.cfg` with TLC alone; GitHub's release run (by hand, weekly and on a tag) runs every file in `wide_configs`. TLC needs Java 11 or newer. The exit statuses are the script's.

Without `SHUNPIKE_FORMAL_GRAPH`, which the script sets, the replay tests skip.

## Bounds

- Two netmap requests of one device, two callers of `WaitChange`, two dials to one peer, two peers with leases, two callers of `AcceptStream`.
- One link watcher with one reader and two peers, one sweep loop.
- Two addresses for the direct path, lease lengths of one or two time units, two incoming streams.
- Writes, changes, stores and wakes are unbounded.

`Wide.cfg` raises them together: three netmap requests, `WaitChange` callers, dials, peers with leases, `AcceptStream` callers and link peers, leases of up to three time units and three incoming streams. Comparisons of states and edges in the lab raised one of these three bounds at a time (waiters and peers, lease length, streams), and each adds states, so two is not shown to be enough for any of them. With a third waiter or peer, and with longer leases, some added states are ones that two could hold. More than three is not checked.

## Size and Time

Measured in the lab on a Linux amd64 machine with 4 CPUs, Java 21.0.12.1 and the 30 GB heap Java picks by itself there, not on GitHub's runner. Each configuration runs one TLC worker. The time is that of the whole `--config` call: the search with its coverage and witness checks, or the edges with the replay. For `Wide.cfg` it is TLC's own time.

| Configuration | States Generated | Distinct States | Depth | Time of the Call |
|---|---|---|---|---|
| `ReplacedChan.cfg` | 6,468 | 671 | 12 | 5 s |
| `OneSlotSignal.cfg` | 1,338 | 136 | 12 | 5 s |
| `EdgeEnum.cfg` | 7,778 | 807 | - | 15 s |
| `Wide.cfg` | 92,345 | 6,558 | 17 | 4 s |

The replay walks 265 states of the netmap wait, 13 of the change wait, 59 of the store wait, 94 of the link watcher, 240 of the lease expiry, 3 of the sweep and 133 of the accept queue.

## Trusted Assumptions

- Go's channels, mutexes, `select` and timers behave as the language documents, and a ready goroutine runs.
- One step of the model is one stretch of code that a test can stop before and after. Interleavings inside a locked section are not explored.
- Every write that a held netmap must see is followed by `Server.Wake` or `Server.WakeAll`. `Server.PutHost` decides whether to wake from the hosts it read before writing, so two writes of one label that overlap can leave one without a wake; a `host.Host` publishes from one goroutine. Writes made by another process reach a held request through `Server.Run` and the hold timeout, neither of which is modeled. The netmap replay drives `Server.Wake` only; `TestNetmapLongPoll` in `coordination/server/server_test.go` fails when `Server.WakeAll` wakes nobody.
- Every change of the Client's `Status` passes through `settleLocked`.
- `sweepWake` holds one value. `host/coordination.go`, which makes it, is not a covered file: a larger buffer only adds a pass, and an unbuffered one fails the sweep replay.
- quic-go's connection is the only caller that opens an incoming stream or closes the queue, and it opens none after closing it.
- The sweep replay changes the directory with `InvalidateLocal`. That every other change of the directory fires `Directory.Changed` is outside this model.
- The expiry replay holds the loop in its context's `Done()` and in `timerWake`. It relies on `expiryLoop`'s `select` listing `ctx.Done()` before `leaseChanged`, so that the loop reads the channel after it leaves `Done()`.
- With the timer due and a signal pending, the expiry loop's `select` takes either. TLC explores both (`LeaseWait`, `LeaseDueSignal`); no replay forces the signal, and the edges leave `LeaseDueSignal` out.
- Not modeled: the netmap's `HoldTimeout`; the deadline of a direct path in the expiry timer; the packet permit's deadline, and `expiryLoop`'s branch for an ended permit; `WaitChange` between its unlock and its `select`; the Client's `wake` channel; the sweep's periodic timer and `sweepLoop`'s `ctx.Done()`.
- The accept replay runs each call of `AcceptStream` on a view of the streams map that shares the signal channel and the streams and has a mutex of its own, so that the test chooses when that call's locked section runs. It shows nothing about which calls exclude each other.
- A canceled caller with a signal or a closed map also ready can take either case of its `select`. The model's `AccCancel` takes the cancellation, and the replay leaves the caller no signal channel there. This relies on `AcceptStream`'s `select` listing `ctx.Done()` before `newStreamChan`.

## Code Map

| Steps | Code |
|---|---|
| `NetAsk` | `coordination/server/server.go`: `watch`, then `view` in `Netmap` |
| `NetGo`, `NetFinish`, `NetCancel` | `coordination/server/server.go`: `Netmap`'s version comparison, its `select`, and its second `view` |
| `NetWrite`, `NetWake` | a store write; `Server.Wake` |
| `ChgCall`, `ChgChange`, `ChgCancel`, `ChgClose` | `device/client.go`: `WaitChange`, `settleLocked`, `Close` |
| `StoReserve`, `StoStop` | `engine/router.go`: `reserveDial`, `stopAwaiting` |
| `StoStore`, `StoRenew`, `StoClear`, `StoTake` | `engine/link.go`: `awaitStore`, `writePathLocked` |
| `StoLeave`, `StoJoin` | `engine/peers.go`: `applyPeersLocked`; `engine/link.go`: `forget` |
| `LnkChange`, `LnkRead`, `LnkRecv` | `engine/link.go`: `markDirty`, `runWatcher`, `sendLink`, `readLink` |
| `LnkWake`, `LnkCancel`, `LnkClose` | `engine/link.go`: the `select`s of `runWatcher` and `sendLink` |
| `LeaseSet`, `LeaseDrop`, `LeaseSignal` | `engine/peers.go`: `applyPeersLocked`'s write of the peers, then its `leaseChanged` signal, both under `applyMu` |
| `LeaseWait`, `LeaseDueSignal`, `LeaseExpire`, `LeaseTick` | `engine/peers.go`: `expiryLoop` |
| `SwpChange`, `SwpEnd` | `host/sweep.go`: `signal`, `fanOut`, `sweepLoop`; the one-slot `sweepWake` of `host/coordination.go` |
| `AccCall`, `AccLock`, `AccWake`, `AccCancel` | quic-go `streams_map_incoming.go`: `AcceptStream` |
| `AccOpen`, `AccClose` | quic-go `streams_map_incoming.go`: `GetOrOpenStream`, `CloseWithError` |

## How the Replay Compares

The edges are the whole relation: every state has exactly one edge for every call, and a call that does not apply leaves the state as it is. Each replay test walks the states of its waits from the initial one, and for each call from each state builds a fresh instance of the code, leads it there along the shortest path and makes the call. It compares the outcome and what the code shows of the state:

| Wait | Compared |
|---|---|
| netmap | each request's place (idle, held at its read, asleep, at its second read), and whether its netmap is current; with no request in flight, that the server holds no waiter entry |
| change | each caller's place, whether its generation is current, whether the Client is closed, and each call's outcome |
| store | whether each dial's channel is registered and holds a value, whether a path is stored, whether the peer is present, and each call's outcome |
| link | whether the watcher is at its status read or ended, which peers it has marked, whether its wake channel is full, and whether each receive gives nothing, the channel's close, or a peer's current or stale event |
| expiry | which peers are held and for how long, whether the loop is entering its wait, waiting or past its timer, whether `leaseChanged` is full, and whether a write still owes its signal |
| sweep | whether a pass is running, whether the newest pass started after the latest change, and whether `sweepWake` is full |
| accept | each caller's place (outside `AcceptStream`, before its lock, waiting), whether a signal is pending on an open map, whether the map is closed, how many streams are opened and taken, and what each call returns |

State that is not compared is probed only by the calls made from a state after its shortest path. A difference that only another path to that state builds up, or that takes two more calls to show, passes. Four histories are therefore also walked on one instance each, every step compared: a shortened lease followed by its new deadline, a renewal under way when the old deadline fires, a lease that lapses during another peer's write, and a change that races delivery to a ready reader.

A new field can carry history that the model lacks, so the tests of `coordination/server`, `engine` and quic-go refuse a field of `Server`, `netmapWaiters`, `linkState`, `peerLink`, `linkWatcher` or `incomingStreamsMap` that they do not list. The fields of `device.Client`, `host.Coordination` and `Engine` are listed and checked by `TestLifecycleReplayClient` (`device`), `TestDirectoryRevocationReplay` (`host`) and `TestEngineAdmissionReplay` (`engine`), which fail on a new one.

The replay helper of this repository's four tests is `internal/wakeuptest`.

There is no generated table.

## Covered Code

- `coordination/server/server.go`
- `device/client.go`
- `engine/link.go`
- `engine/peers.go`
- `engine/router.go`
- `github.com/quic-go/quic-go/streams_map_incoming.go`
- `host/sweep.go`

Fingerprint: a59ca47e0f2086e26d57450ab98c91dfeae70e304703c5221bf7b0ac0132de85
