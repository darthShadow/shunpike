# Receive Lifecycle Model

`ReceiveLifecycle.tla` models receiving packets while the things that receive them are closed, reopened, rebound and detached: the magicsock bind, the engine's packet conn and a QUIC connection's received-packet queue.

## Property and Harm

| Invariant | Says | Harm if broken |
|---|---|---|
| `InvClosedBindNoSteal` | A receive function of an ended `Open` never reads from a socket installed after its `Open` ended | It takes datagrams that belong to the next `Open` |
| `InvClosedReaderWakes` | A receive function of an ended `Open` waits only on a closed socket | It never returns, and `Close` hangs |
| `InvSockOptsMatchGen` | The reported IPv6 port and receive buffer are those of the socket in use | A port mapping or a buffer warning names a socket that is gone |
| `InvDetachDrains` | When unsubscribe returns, no delivery or error callback is running | The endpoint is used after it closed |
| `InvPermitBeforeCallback` | No datagram passes the permit check after the packet permission ended | Data passes after the permission ended |
| `InvCloseDrains` | When the packet conn's `Close` returns, every receive worker has exited | A callback runs on a closed engine |
| `InvNoStrandedWaiter` | Whatever waits for the subscription waits behind a detach that is still held up | A lost wake: a worker or `Close` never goes on |
| `InvReadErrorReaches` | No stored read error stays behind an attached subscriber | The endpoint never learns that its socket failed |
| `InvBlockingPushRefusal` | A waiting queue refuses an active-path packet only because it was cleared, and `Push` adds nothing to a full side queue | A silent drop on the path that applies backpressure, or unbounded memory |
| `InvMainBounded` | The main queue never passes its bound | Unbounded memory |
| `InvWakeOnLowWaterSwapClear` | No push stays waiting once the queue is down to low water, its path stopped being active or the queue is cleared, and the pop that must wake it will | A receive goroutine waits forever |
| `InvClearedStaysEmpty` | A cleared waiting queue stays empty | A packet buffer is never released |
| `InvTracerAfterDrain` | The transport's tracer closes only once `unsubscribe` has returned and none of its deliveries runs | A tracer records after it closed |

`InvPartsApart` checks the model itself: a step of one part changes no other.

`InvPermitBeforeCallback` only restates `Check`'s guard on `permit`, so the search over orders adds nothing to it; `TestReceiveReplay` and `TestReceiveTraces` hold it on the code by checking the permission independently in the delivery callback.

The model has three parts, and a run takes one of them. Each part keeps one lock domain and lets its neighbors do anything the interface between them allows: the engine part's receive function returns a batch or an error at any time and its delivery returns at any time, and the queue part's delivering goroutines push a packet, or record a drop, at any time. The product of the three is not explored.

## Tool and Command

TLC v1.7.4, pinned by size and sha256 in `scripts/verify-formal.sh`, one worker. From the repository root:

```sh
bash scripts/verify-formal.sh --model receive_lifecycle
bash scripts/verify-formal.sh --model receive_lifecycle --wide
bash scripts/verify-formal.sh --model receive_lifecycle --fingerprint
```

The first command checks `ReceiveLifecycle.cfg` with its witnesses, replays every edge of the three parts on the code, and has TLC accept recorded runs of the code. It needs Java 11 or newer, Go, and in each fork that `go.mod` names that fork's replay: `wgengine/magicsock/receive_formal_test.go` in Tailscale's, `receive_formal_test.go` in quic-go's. The second runs TLC alone on `Wide.cfg` and `WideLowWater.cfg`; GitHub's release run (by hand, weekly and on a tag) runs every file in `wide_configs`.

## Bounds

`ReceiveLifecycle.cfg`: 2 engine workers, batches of up to 2 datagrams, 2 opens of the bind, 3 sockets, 2 delivering goroutines, queue bounds of 4 with low water 2, 2 path switches. `Wide.cfg`: 3 workers, batches of 3, 3 opens, 4 sockets, 3 delivering goroutines, bounds of 5 with low water 2, 3 switches. `WideLowWater.cfg` is `Wide.cfg` with a low water of 3.

Comparisons of states and edges in the lab raised one bound of `EdgeEnum.cfg` at a time, and each raised bound adds states. A third engine worker, a third delivering goroutine and a queue bound of 5 also add states that the smaller bounds could hold, and a queue bound of 5 removes some. Longer batches, a third open, a fourth socket and a third switch add only states that use them. A low water of 3 adds some states and removes others. So the bounds of `ReceiveLifecycle.cfg` are not shown to be enough. Anything above those of `Wide.cfg`, and a low water other than 2 and 3, is not checked.

In the lab (Linux amd64, 4 CPUs, one TLC worker); the time is TLC's, and for `EdgeEnum.cfg` that of the engine, bind and queue replays:

| Configuration | States Generated | Distinct States | Depth | Time |
|---|---|---|---|---|
| `ReceiveLifecycle.cfg` | 39,206 | 7,361 | 22 | 1 s |
| `EdgeEnum.cfg` | 39,206 | 7,361 | - | 4 s, 1 s, 22 s |
| `Wide.cfg` | 485,847 | 75,590 | 33 | 3 s |
| `WideLowWater.cfg` | 473,559 | 73,634 | 33 | 3 s |

In `ReceiveLifecycle.cfg` one unit of the queue stands for 64 packets: the code's bound is 256 (`MaxConnUnprocessedPackets`) and its low water 128. `Wide.cfg` raises the bound by one unit and keeps the low water at 2, and `WideLowWater.cfg` raises both, so neither is to scale: TLC checks them, and they are not compared with the code.

`QCap` bounds the main queue, and what `Push` adds to the side queue. `SwapActive` moves the whole main queue behind what the side queue already holds (`received_packet_queue.go:160-162`), so the side queue can hold more than `QCap` until `Pop`, which empties it first, brings it down (`:125-131`).

## Trusted Assumptions

- A step of the engine or bind part is one event from outside together with all the code then does by itself, and the model and the replays look only at the state where every goroutine waits. Orders between two goroutines that the code orders by itself are not explored, and values it holds only on the way are not checked: during a rebind `ReceiveBufferBytes` can report zero, or the next socket's buffer before that socket is installed (`magicsock.go:1760-1770`, `rebinding_conn.go:83-94`).
- Two workers whose reads fail together can share one `onErr` call: the packet conn stores one error (`engine/packetconn.go:213`, `:231-243`, `:358-370`). A step of the model hands an error on before another read fails, so each failed worker gets its own call there. The model shows that a detach and `Close` wait for the running calls, not that every failed worker gets one.
- The permit check decides when it runs, not when the datagram is handed over: a permission that ends between the two (`engine/packetconn.go:329-332`) still lets that datagram through (`engine/engine.go:114-124`).
- The queue part takes it that `unsubscribe` returns only once none of the transport's deliveries runs, which the engine part checks of the packet conn (`InvDetachDrains`).
- The transport's `onErr` (`queueSubscriptionError`, `transport.go:606-613`) only queues the error and does not reach the tracer, so the queue part has no step for it. `unsubscribe` waits for it as for a delivery.
- One packet subscription per packet conn, one QUIC endpoint.
- The bind part follows the IPv6 socket and receive function. The IPv4 ones run the same code with one difference the model leaves out: `ReceiveBufferBytes` reports the IPv4 size first.
- A socket read returns a datagram or `net.ErrClosed`. Other read errors, and the rebind they can start, are outside.
- `SwapActive` and `Clear` run on the connection's run loop, so no switch follows the clear.
- The queue's replay stands in for the run loop and the packet conn: it calls `Pop` and `SwapActive` itself, runs the run loop only to its exit, and holds `unsubscribe` back while one of the transport's own deliveries runs. The connection stays in the transport's handler map after that exit, as for a delivery that had already found it.
- `sync.RWMutex` blocks a new reader once a writer waits.
- The path MTU "do not fragment" option is applied by the listener, which the test listener replaces; `TestQUICDontFragmentOnRebind` in the fork checks it on Linux.

## Covered Code

| Step | Code |
|---|---|
| `Open` | `tailscale.com/wgengine/magicsock/magicsock.go:3927-3942` (`connBind.Open`: a new receive lifetime per `Open`) |
| `BindClose` | `tailscale.com/wgengine/magicsock/magicsock.go:4017-4041` (`connBind.Close`: ends the lifetime under its lock, then closes the sockets) |
| `Rebind` | `tailscale.com/wgengine/magicsock/magicsock.go:4271-4359` (`bindSocket`, under the socket's lock), `tailscale.com/wgengine/magicsock/rebinding_conn.go:74-96` (`setConnLocked`: port and receive buffer), `:273-283` (`closeLocked`) |
| `Call`, `ReadData`, `ReadErr` | `tailscale.com/wgengine/magicsock/rebinding_conn.go:213-249` (`readBatchWithLifetime`: the lifetime check before every socket snapshot), `tailscale.com/wgengine/magicsock/magicsock.go:2111-2196` (`mkReceiveFunc`) |
| A dead socket and its wake | `tailscale.com/wgengine/magicsock/blockforever_conn.go:23-30`, `:42-51` |
| Reported port and buffer | `tailscale.com/wgengine/magicsock/magicsock.go:1758`, `:1765-1770`; `tailscale.com/wgengine/magicsock/rcvbuf_unix.go:21-35` |
| `Recv`, `DeliverReturn` | `engine/packetconn.go:224-311` (`receive`), `:321-336` (`deliverBatch`: the read side, and the permit before each delivery) |
| `RecvErr`, `OnErrReturn` | `engine/packetconn.go:231-243` (store, then forward), `:358-370` (`forwardReadError`) |
| `Subscribe`, `SubscribeReturn`, `Unsubscribe` | `engine/packetconn.go:392-419` (`SubscribePackets`: the detach takes the write side) |
| `Close`, `CloseOnErrReturn`, `BindCloseReturn` | `engine/packetconn.go:674-688`, `:374-380` (`notifySubscriber`) |
| `PermitEnd`, `EngineDone` | `engine/packetconn.go:328-332`; `engine/engine.go:499-554` (`Engine.Close` closes the transport, then the packet conn, then magicsock) |
| `Push`, `Recheck` | `github.com/quic-go/quic-go/received_packet_queue.go:77-111`, `github.com/quic-go/quic-go/transport.go:592-604` (`deliverPacket`), `:703-704` (a matched packet goes to its connection), `github.com/quic-go/quic-go/connection.go:2197-2230` (`queuePacket`: a refused packet's buffer is released) |
| `DropStart`, `DropReturn` | `github.com/quic-go/quic-go/transport.go:717-724` (a packet that matches no connection: the drop is recorded on the transport's tracer) |
| `Pop` | `github.com/quic-go/quic-go/received_packet_queue.go:121-141` |
| `SwapActive` | `github.com/quic-go/quic-go/received_packet_queue.go:152-168`, `github.com/quic-go/quic-go/connection.go:1068` |
| `RunExit` | `github.com/quic-go/quic-go/received_packet_queue.go:171-187`, `github.com/quic-go/quic-go/connection.go:626` (`run` defers `Clear`) |
| `TransportClose` | `github.com/quic-go/quic-go/transport.go:552-587` (destroys the connections and waits, then stops the subscription), `github.com/quic-go/quic-go/connection.go:2477-2480` (`destroy` waits for the run loop) |
| `Detach`, `Detached`, `TracerClose`, `QueueDone` | `github.com/quic-go/quic-go/transport.go:619-631` (`watchSubscription`) |
| `BindDone` | none: the bind part's end |

## Code Ties

The model uses an edge replay and traces, not a generated table.

- **Replay.** `EdgeEnum.cfg` prints every edge. `TestReceiveReplay` (`engine`) takes each edge of the engine part on a real packet conn with a fake bind, and reads goroutine states from a stack snapshot. `TestReceiveLifetimeReplay` (fork, `wgengine/magicsock`) takes each edge of the bind part on a real `magicsock.Conn` with fake sockets inside `testing/synctest`. Each fails if the code offers a step the model lacks, lacks one the model offers, or shows another outcome or state. Each also fails on a field of the audited types that it has not classified.
- **Traces.** `TestReceiveTraces` records 2000 seeded random steps and `TestReceiveLifetimeTraces` 600; `ReceiveLifecycleTrace.tla` must accept both.
- **Queue part.** `TestReceiveLifecycleReplay` (fork, the root package of quic-go) takes each edge of the queue part on a real connection's queue and a real `Transport` with a packet subscription, inside `testing/synctest`, with 64 packets for one unit of the queue. It holds the code wherever the model has a step of its own: a woken `Push` before it takes the lock again, a delivery while it records a drop, the connection's `destroy` before it returns, `unsubscribe` and the tracer's `Close`. It fails as the other two replays do. After each edge it also drains the queue: every pushed packet must come out of `Pop`, or have had its buffer released once. It fails too if no edge shows one of these: low water, a switch and `Clear` each waking a waiting `Push`; a switched `Push` going to the side queue; the full side queue refusing a packet; a woken `Push` waiting again, or getting in.

## Witnesses

Each configuration must be violated, which shows that the order it names is reached.

| Configuration | Order |
|---|---|
| `WitnessRefill.cfg` | A woken push finds the queue full again |
| `WitnessSwapWake.cfg` | A path switch wakes a waiting push, which goes to the side queue |
| `WitnessSwapRefusal.cfg` | A path switch wakes a waiting push while the side queue is full, so it is refused |
| `WitnessOnErrDrain.cfg` | An error callback runs while a detach waits |
| `WitnessStaleReader.cfg` | A receive function of an ended `Open` is still reading a replaced socket |

## Fingerprint

The covered files are those the Covered Code table names: the fork files come from the modules that `go list -m` names, so a replace in `go.mod` is followed.

Fingerprint: 3abeddf71dd9ebbc80df89e236c96f41764f5281f7e47c2bd633e0cf7cdff0b3

## Resync

A fingerprint mismatch means covered code changed after the model was last checked against it. Find the last resync, read every change to the covered files since it, update the model and the Covered Code table from the code, then record the new line that `--fingerprint` prints:

```sh
git log -1 -S'Fingerprint: <recorded fingerprint>' -- ':(top)formal/receive_lifecycle/README.md'
```
