# Engine Admission Model

A TLA+ model of how an engine bounds the connections one peer holds on it, in both directions, and how `Shutdown` and `Close` empty it. TLC checks it, and Go tests hold it to the code.

## Property and Harm

A peer that gets past `ServeConfig.MaxConnsPerPeer` can hold receive memory far beyond the bound. A handshake slot that is freed twice lets it past; one that is never freed locks the peer out until the engine restarts. A connection admitted while the engine drains can keep `Shutdown` from ending, and a `Close` that returns with a handler running lets that handler use what the caller of `Close` has already released.

| Property | Kind | Meaning |
|---|---|---|
| `InvPerPeerCap` | invariant | A peer's handshakes in flight and registered connections together stay at or under the bound. |
| `InvIdempotentRelease` | invariant | The two counters are the connections that hold a slot and those registered: no slot is freed twice or kept. |
| `InvNoAdmitWhenDraining` | action property | Once `Shutdown` or `Close` starts, neither counter rises. |
| `InvDrainSignal` | invariant | The drain is signaled once, and has been whenever a draining or closed engine holds no connection. |
| `InvCloseReturnedClean` | invariant | When `Close` has returned, no connection is registered and no handler runs. |
| `EventualSlotsZero` | leads-to | A closed engine reaches both counters at zero and `Close` returns. |

Five witness configurations must be violated, which shows that the model reaches a refusal on the bound (at a bound of 1 and of 2), a refusal for a lapsed lease, a refusal for a missing protocol and an outgoing reservation.

## Tool and Commands

TLC v1.7.4, pinned in `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model engine_admission
go test -trimpath -count=1 -run '^TestEngineAdmissionTable$' ./engine
```

The script compares the fingerprint of the covered files, runs `CapTwo.cfg` and `CapOne.cfg` with their coverage and witness checks, prints the edges of `EdgeEnum.cfg` (`PSpec` of `EngineAdmissionEdges.tla`, which adds no variable) and runs `TestEngineAdmissionReplay` on them. `bash scripts/verify-formal.sh --model engine_admission --wide` runs `Wide.cfg` and `WidePeersCap.cfg`; GitHub's release run (by hand, weekly and on a tag) runs every file in `wide_configs`. TLC needs Java 11 or newer. The exit statuses are the script's.

The script does not run the table test. It holds the code to the committed table, and the model holds the table to its own rule, so both must pass. Without `SHUNPIKE_FORMAL_GRAPH`, which the script sets, the replay test skips.

## Bounds

| Configuration | Peers | Bound per peer | Connections at one time |
|---|---|---|---|
| `CapOne.cfg` | 2 | 1 | 3 |
| `CapTwo.cfg`, `EdgeEnum.cfg` | 2 | 2 | 3 |
| `Wide.cfg` | 2 | 2 | 4 |
| `WidePeersCap.cfg` | 3 | 3 | 4 |

One protocol in every configuration. Peer changes, protocol changes and refusals are unbounded. The model holds its protocol as registered or not, so a second one would need new steps. The table covers 0 to 2 registered connections and 0 to 2 handshakes under bounds of 1 and 2. At a bound of 3 the model's rule decides alone, and no table holds it to the code.

Comparisons of states and edges in the lab raised one bound of `EdgeEnum.cfg` at a time, and each finds a difference. The comparison of bounds 2 and 3 per peer has 4 attempts on both sides, because with the 3 of `EdgeEnum.cfg` no fourth attempt exists for a bound of 3 to refuse.

- A fourth connection at one time adds states, each with four connections.
- A bound of 3 per peer adds states, each with three connections for one peer, and removes the refusals on a bound of 2.
- A third peer adds 1,188 states that two peers can show. The ones the run printed are of a draining engine on which the two hold nothing, because the third holds the drain.

So 2 peers, a bound of 2 and 3 connections are not shown to be enough. `Wide.cfg` searches 4 connections, and `WidePeersCap.cfg` searches 3 peers, a bound of 3 and 4 connections together. More of any is not checked.

In the lab (Linux amd64, 4 CPUs; one TLC worker, and 4 for `WidePeersCap.cfg`); the time is TLC's, and for `EdgeEnum.cfg` that of the replay:

| Configuration | States Generated | Distinct States | Depth | Time |
|---|---|---|---|---|
| `CapOne.cfg` | 120,335 | 10,261 | 19 | 4 s |
| `CapTwo.cfg` | 277,349 | 24,477 | 19 | 7 s |
| `EdgeEnum.cfg` | 277,349 | 24,477 | - | 340 s |
| `Wide.cfg` | 1,297,307 | 99,987 | 22 | 26 s |
| `WidePeersCap.cfg` | 27,019,127 | 1,825,955 | 25 | 154 s |

## Trusted Assumptions

- A step is one critical section of `Engine.mu`, or one call. Code that touches the guarded fields without the lock is outside the model.
- quic-go calls `ConnContext` once for a connection before it starts the handshake, ends the context that `ConnContext` got when the connection ends, and can return an ended connection from `Accept`.
- Closing a transport ends every connection on it that was not accepted.
- `Close` waits for the accept loop before it refuses admissions, so no handler starts after that. It cancels the dials in flight; the model has each return in the same step, while in the code it holds its slot until it returns, and can only be refused.
- A connection's end and its removal from the registry are two steps, `ConnClose` and `RemoveConn`: the removal runs on its own goroutine, and until it has, the ended connection counts against the bound, which refuses more and admits no more. A handler that returns is one step with the close and the removal that follow it, because its goroutine only waits for them; the same states are reached through `ConnClose` and `RemoveConn`.
- `admit` refuses a connection whose slot is already free or whose context has ended, so it registers none that would count beside the handshake that has its place. It asks for both because the slot can be freed first: ending a connection cancels the context `ConnContext` got and then, in no fixed order, the contexts made from it, among them the connection's own. The model has one step for the end of a connection's context, and its stage `InReleased` stands for a freed slot whether or not the connection's own context has ended yet, since `admit` refuses both; the table covers a freed slot with a live context on its own.
- A dialed connection holds its slot until `admit` has decided. One that ended before that is refused there, which the model takes as `DialFail`, and the table covers the decision.
- Not modeled: close codes, handshake time limits, the wait of a dial for a direct path, and the packet permit, which the table covers as one way to hold no lease.

## Code Map

| Steps | Code |
|---|---|
| `ReserveIncoming`, `RefuseProto` | `engine/connections.go`: `connContext`, `reserveHandshakeLocked` |
| `ReserveOutgoing` | `engine/router.go`: `reserveDial` |
| `RefuseShutdown`, `RefuseLease`, `RefuseCap` | both of the above; `engine/path.go`: `leasedLocked` |
| `AdmitConn` | `engine/router.go`: `accept`; `engine/connections.go`: `admit`, `consumeLocked`, `registerConnLocked` |
| `AdmitDialed` | `engine/router.go`: `dial`; `engine/connections.go`: `admit` |
| `ReleaseReservation` | `engine/connections.go`: `release`, run by the context of `connContext` |
| `DialFail` | `engine/router.go`: the deferred `release` of `dial` |
| `DropQueued`, `ConnClose` | the connection's end |
| `RemoveConn` | `engine/connections.go`: the function `admit` sets on the connection's context, `removeConn`, `signalDrainedLocked` |
| `HandlerReturn` | `engine/router.go`: the handler goroutine of `accept`; `engine/conn.go`: `Close` |
| `RegisterPeer`, `ExpireLease`, `UnregisterPeer` | `engine/peers.go`: `applyPeersLocked`, `expiryLoop`; `engine/connections.go`: `closePeer` |
| `HandleProtocol`, `UnregisterProtocol` | `engine/router.go`: `Handle` and the function it returns |
| `ShutdownStart`, `SetClosedFlag`, `CloseReturn` | `engine/engine.go`: `Shutdown`, `Close`; `engine/connections.go`: `takeConnsLocked` |

## How the Code Is Tied

**Step table.** The model restates the admission rule and asserts that it equals `engine/testdata/engine_admission_table.tla`, and that the table is total. `TestEngineAdmissionTable` calls `connContext`, `reserveDial`, `admit` and `release` on an engine put into every bounded local state, `admit` with its slot held or freed and its connection alive or ended, and compares the results with that file byte for byte. To write it again, add `-update-engine_admission-table`.

**Edge replay.** `TestEngineAdmissionReplay` reads every step TLC generates under `EdgeEnum.cfg` and makes each one on a real engine with two peers, over QUIC connections on an in-memory network inside `testing/synctest`. It fails when a state lacks an edge for a call the test knows, when an edge cannot be made, and when the outcome or the next state differs.

The test reaches each state by a shortest path from a new engine, and compares the outcome and the state after every step. One engine then makes every call that leaves the model in that state, and another engine makes each call that leaves it. So a call that changes the state is made after its shortest path alone, and a call that does not is made after that path and the other such calls of its state. Engines share nothing, and as many run at once as there are processors.

| Model State | Read From |
|---|---|
| `eng` | `Engine.closed`, `Engine.draining` and whether `Close` returned |
| `lease`, `proto`, `reserved`, `active` | `peerConfig`, `protocols`, `handshaking`, `peerConns` |
| `att` | each connection's context, handshake slot, registry entry and handler |
| `drained` | `Engine.drainedClosed` |

On a closed engine the test drops the leases and the protocol, as the model does: every decision refuses before it reads them. Of two connections of one peer at one stage it acts on the older. A connection that has already ended shows no reason of its refusal, so the model's edge for it says only that it was refused; the table compares the reason.

What the test does in the place of quic-go: it passes `connContext` a context of its own and ends it in the `ReleaseReservation` step. It dials from a second transport, so that it can hold `Close` at the close of that transport, which is after `Close` has waited for the handlers. The test cannot hold back the engine's removal of an ended connection, so to keep one registered it takes the entry out of the registry while the connection closes and that removal runs, puts it back, and calls `removeConn` itself in the `Remove` step. The connection's own context then ends before the removal, which in the code it does after. The test refuses a field of `Engine` or `handshakeSlot` that it does not list.

## Covered Code

- `engine/conn.go`
- `engine/connections.go`
- `engine/engine.go`
- `engine/path.go`
- `engine/peers.go`
- `engine/router.go`
- `engine/testdata/engine_admission_table.tla`

Fingerprint: 4393818afcbe5cdb667be6ba511b58a266b9d1912c27a636fecde766262bb7ec
