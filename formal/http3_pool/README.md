# HTTP/3 Connection Pool

`HTTP3Pool.tla` models the pool of HTTP/3 connections that `peerhttp3.Transport` keeps for one host over the fork's `http3.Transport`, and the entry barrier and shutdown of `peerhttp3.Server`. A break here cuts a response that is being read, sends a request to an identity the host no longer has, leaves connections open for the life of the process, or keeps a shutdown from returning.

## Run

```sh
bash scripts/verify-formal.sh --model http3_pool
```

The script pins TLC 1.7.4 and checks the jar's sha256. It runs every configuration in `configs` of `model.conf` with its witnesses, then the job of `EdgeEnum.cfg`, which replays the model's edges on the code and checks the traces. The replay and the traces need Go. `Pool.cfg`, `RetrySafety.cfg`, `WideIds.cfg` and the parts of the release search run on 4 TLC workers, the number that `workers` in `model.conf` gives them; the other configurations, and every witness and trace check, run on one.

GitHub's release run (by hand, weekly and on a tag) also searches three requests, in 12 parts, and three identities with one request (`WideIds.cfg`), each a job of its own. This command runs them one after another:

```sh
bash scripts/verify-formal.sh --model http3_pool --wide
```

## Properties

| Property | What Breaks without It |
|---|---|
| `InvRetryReplacedStaysOpenWhileHeld` | A connection that a retry replaced closes under a request or response that still uses it. |
| `InvResponseCutOnlyByIdentityCloseOrNetwork` | A rebind, a drain, an idle close or a timer cuts a request or response. |
| `EventualRetiredClose`; its safety form `InvReplacedIdleArmed`, `InvReplacedIdleExpires` and `ArmedStaysUntilClosed` | A replaced connection that nothing uses stays open. |
| `InvFailedDialRemovedSelfOnly` | A failed dial drops another dial's connection from the pool. |
| `InvStaleResolveNoCloseNewer` | An old `Resolve` answer closes the connections of a newer identity. |
| `InvOnePooledEntry`, `InvRetiredHasRequest`, `InvUnpooledEntryClosed`, `InvClosedEntryHasNoLiveConn` | A connection is left open that nothing will close. |
| `InvClosedPoolClosed` | `Transport.Close` leaves a pooled transport open. |
| `InvDrainedPoolClosed` | The engine's shutdown waits for idle connections. |
| `InvServerShutdownSerialized` | The HTTP/3 server shuts down while a connection is still being handed to it. |
| `InvRevokedLeaseRefused` | A handler runs for a peer without a lease. |

`InvRevokedLeaseRefused` restates the check in the handler and no trace drives it. `TestRequestAfterLeaseRevokedGets403` holds it on the code.

`InvConnBound` says that no run makes more connections than the model names. The searches with `Full = FALSE` judge it, `InvFailedDialRemovedSelfOnly` and `InvStaleResolveNoCloseNewer` in the step that could break them, and `InvNoRuleBroken` checks that no step did.

## Requests and Identities Are Interchangeable

`Pool.cfg`, `WideIds.cfg` and the parts of the three-request search set `Full = FALSE`, and count states that differ only in which request is which as one state. `Pool.cfg` also sets `Rename = TRUE` and does the same for its two identities. **That rests on this: no step and no property names a particular request or identity. A rule that names one would break it.** Before adding a rule, write it without the name, or check it in a configuration with `Full = TRUE`.

The numbers of requests, connections and host transports also move from step to step there. A property that compares one of them before and after a step is wrong with `Full = FALSE`: judge such a rule in its step instead, into `broken`, as `PutBroken` does.

`Full = FALSE` also leaves out what no later step or property reads:

| Left Out | Why No Later Step or Property Reads It |
|---|---|
| A connection that is over, used by no request and not waiting for `DropFailed`, also while it is still its host transport's current one. | `Get` dials over a dead connection as over none, `CloseIdle` on it changes only what this table leaves out, and the properties read connections that are live or in use. |
| A host transport that is closed and out of the map, with no request counted on it and no kept connection on it. | `Admit` picks and closes only pooled and retired ones, and `Finish` retires only a retired one. |
| Whether a connection was dialed. | `HTTP3PoolTrace.tla` alone reads it, with `Full = TRUE`. |
| Why a connection that is over closed, and whether it was replaced, unless the reason is not allowed and a request still uses it. | The properties about a closed connection ask only for such a reason. |
| The identity and stale list of a request that waits for an answer. | `Answer` replaces both. |
| The identity of a request in its second attempt, and the identity and attempt number of one that holds a response or was sent a second time. | `Fail` reads the attempt and `AskAfterFailure` the identity only to decide on a second attempt. |
| Stale transports that are closed or left out. | `InvStaleResolveNoCloseNewer` reads the list when the request is admitted, and admission closes only open transports. |
| The order in which host transports and connections were made. They are numbered as the sorted requests name them. | No step and no property names one by its number. They ask whether two numbers are equal, which renumbering keeps, and never which is larger. |
| A request that is not counted, once the guard `Admits` admits no more and a request is in flight or every pooled transport is closed. It counts as done. | Only `Admit` counts a request, and nothing else such a request does touches the pool. The properties read counted requests and responses alone. `Admit` asks the same `Admits`, so a guard that lets one in after a drain or `Close` also keeps these requests. |
| Whether a counted request can have a second attempt, once no request is admitted, or when its identity is the resolver's and no change can follow. A failed request with that identity counts as done. | `AskAfterFailure` retries only under another identity, and once no request is admitted a second attempt can only be refused. |
| `watched` staying `FALSE` while requests are in flight after a drain: `Drain` runs the watcher at once. | A later run would change `watched` alone, since `Finish` closes the pool when the last request ends and nothing opens it again. The step is the watcher's own, so a watcher that closed a busy pool still does. `InvDrainedPoolClosed` asks only in states with `watched` `TRUE`, and those are the states kept. |
| `rebound`, once no request can be admitted again. Every such search sets the `VIEW` `PoolView`. | `Admit` and `Rebind` alone read it, and no property does. |
| The step of a second request with the same record as an earlier one. | It leads to the same states with the two requests exchanged. |

Also with `Full = FALSE`, `Rebind` and `Drain` have no step once nothing would read them, and `Close` resets what nothing reads after it. This was compared once, as scratch, with `QuicOnly = FALSE` and `SConns = {}`: each state of the search with `Full = TRUE` was put through the module's reduction, and the states of both searches were then numbered one way. Both had the same states and the same steps between them, but for steps that change nothing. The sizes were one request with two identities (1,582 reduced states and 8,214 steps, from 106,310 full states), the same with `Rename = TRUE` (791 and 4,104, from 106,310), the same with `LaterIdentities` (370 and 1,398, from 10,368) and two requests with one identity (4,873 and 23,658, from 466,589). Leaving out the order of creation, requests that are not counted, second attempts, `watched` and `rebound` was also compared on two requests with two identities and `LaterIdentities`: a search that keeps all five, put through the module's reduction, had the same 25,655 states and the same 143,081 steps that change something as the module's search, from 119,028 states. Three requests with one identity were compared the same way on the states with at most two connections: the same 15,423 states and 74,875 steps, from 54,479 states. No comparison covers three requests with more than two connections. For larger sizes the module and this file give the argument. Nothing in the repository repeats these comparisons.

## Configurations

| File | Bounds | Checks | Distinct States |
|---|---|---|---|
| `Pool.cfg` | 2 requests, 2 identities | The whole client pool, safety. | 291,296 |
| `Retry.cfg` | 2 requests, 1 identity, the fork's pool alone | The retry that replaces a connection, and `EventualRetiredClose` with a fair grace timer. | 11,986 |
| `EdgeEnum.cfg` | Those of `Retry.cfg` | Prints the edges that the replay takes. | 11,986 |
| `RetrySafety.cfg` | 3 requests, 1 identity, the fork's pool alone | The safety properties of the retry, and the safety form of `EventualRetiredClose`. | 2,261,457 |
| `Server.cfg` | 2 server connections | Admission and shutdown. | 180 |
| `WideNew*Drain*.cfg`, 12 files | 3 requests, 2 identities, at most one change of identity | The properties of `Pool.cfg` with a third request. | 138,117 to 1,250,418 each |
| `WideIds.cfg` | 1 request, 3 identities | The properties of `Pool.cfg` with a third identity. | 3,771 |

Times vary with the machine. On 4 CPUs `Pool.cfg`, with its witnesses, takes under 2 minutes and `RetrySafety.cfg` a little over 3 minutes, each on 4 workers, and `Retry.cfg` and `Server.cfg`, each with its witnesses, under half a minute. `WideIds.cfg` takes about 2 s. The job of `EdgeEnum.cfg` takes about a minute, with the replay on 2 processors. These times are from the lab host. A release run gives each part's job 60 minutes. On 4 CPUs of the lab host the parts take 34 s to 321 s.

Two requests are not shown to be wide enough. No run compares the states and steps of two and three requests; the release run holds three.

Two identities are not wide enough: with one request, a third adds states and steps. The release run holds three with one request (`WideIds.cfg`); no run compares two and three with two requests. Two server connections are wide enough: with three, the states and steps of any two of them are those of two. The three requests of `RetrySafety.cfg` are not shown to be wide enough: a search with four did not end in 3 minutes, and nothing searches four.

No configuration covers three requests with two or more changes of identity, such as a change and a change back while a request waits. `Pool.cfg` has any number of changes, with two requests.

`EventualRetiredClose` is a leads-to property, checked with two requests and `Full = TRUE` (`Retry.cfg`). With three requests `RetrySafety.cfg` checks its safety form. Under `Retry.cfg`'s fairness, which fires a timer that stays able to fire, its three rules imply it: a replaced connection that nothing uses and that is still live is open with its grace timer armed (`InvReplacedIdleArmed`), that timer can then fire (`InvReplacedIdleExpires`), and an armed timer stays armed until the connection closes (`ArmedStaysUntilClosed`). `Pool.cfg` and the parts of the release search check `InvReplacedIdleArmed` too, for the pool under `peerhttp3`. They leave out `InvReplacedIdleExpires`, which holds whenever `InvReplacedIdleArmed` does while `GraceExpire` asks only for the armed timer, and `ArmedStaysUntilClosed`, which follows a connection by its number from one step to the next, and the numbers move there.

Each `Witness*.cfg` must fail, which shows that a state the properties are about is reached: a response held on a replaced connection, the grace close of a replaced connection, a new identity closing a retired connection, a rebind retiring a host transport, and a shutdown while a connection is entering.

## The Parts of the Release Search

In this search the identity changes at most once, and the drain starts at most once and never after `Close`. A request never becomes new again and never stops being done. So every behavior has one value of each of these:

| In the File Name | The Behaviors of the Part |
|---|---|
| `New3`, `New2`, `New1` | The identity changes while that many requests are new. |
| `New0` | The identity changes while no request is new, or never. |
| `Drain0`, `Drain1` | The drain starts while that many requests are done. |
| `DrainLate` | The drain starts while two or more requests are done, or never. |

The 12 files are the combinations. Each sets one `PartNew` and one `PartDrain` as `ACTION_CONSTRAINTS`:

- `PartNew<n>` allows no step that leaves fewer than `n` requests new before the change, and allows the change only while `n` are new.
- `PartDrain0` and `PartDrain1` allow no step that leaves more than their number done before the drain, allow the drain only with exactly that number done, and allow `Close` only after the drain. The step that starts the drain may itself leave more done, because requests that are not counted can then count as done.
- `PartDrainLate` allows the drain only with two or more done.

Every step of a behavior passes the two constraints that name its values, so the behavior is in that part. A part has no behavior that the whole search lacks, since a constraint only removes steps. The parts together therefore reach exactly the states of the whole search. They share the states before the change and the drain, so their counts add up to more than the whole's.

With two requests in place of three, the whole search and every part end. Compared state by state without the `VIEW`, which no constraint reads, the 12 parts together hold exactly its 26,232 states. No step passes `PartNew3` there, so the three `New3` parts hold only the first state and the comparison does not test them. Nothing in the repository repeats it.

## Tie to the Code

`TestHTTP3PoolTraces` in `engine/peerhttp3/pool_formal_test.go` drives seven scenarios through the real `Transport` and `Server`, the fork's HTTP/3 and QUIC over a simulated network, and records after each driven step what the pool then holds. `HTTP3PoolTrace.tla` accepts a run when the model can make the same steps and shows the same state after each one. Each `Trace*.cfg` states the number of entries its run must have, twice its number of driven steps.

The code takes these steps by itself, so a run does not record them: `AskAgain`, `Answer`, `Refuse`, `Admit`, `DialCheck`, `DropFailed`, `DialError`, `Open`, `Unusable`, `Lost`, `AskAfterFailure`, `GraceExpire`, `DrainClose`, `Passed` and `Stopped`. The trace module takes each as soon as the model enables it, so a run shows their effect and not their order among themselves.

A trace samples the code. It does not drive `Revoke` or `Handle`, a dial whose identity changes before `DialCheck`, or `Server.serve` past its admission: the test restates the lines of `serve` that count a connection, so a fault in those lines is not seen.

`HTTP3PoolEdges.tla` with `EdgeEnum.cfg` prints every edge of `Retry.cfg`, 33,961 of them, and `TestHTTP3PoolReplay` in the fork's `http3/pool_formal_test.go` replays them on a real `http3.Transport`, its connections and QUIC over a simulated network, in a `testing/synctest` bubble for each walk through the graph. After each step it compares the pool with the model's state, and the calls that the code can make with the model's edges. It checks a close timer on the bubble's clock: the connection is still open just before five seconds have passed, a delay that the test writes out itself, and where the model has no timer armed, time passes well beyond the delay and nothing may change. It also fails when `Transport`, `roundTripperWithCount`, `ClientConn` or `rawConn` has a field that it does not list, with what it reads the field as or why the model leaves it out.

The job of `EdgeEnum.cfg` runs the replay on a copy of the quic-go that `go.mod` names, which must hold that file, and then records and checks the traces. Without `SHUNPIKE_FORMAL_GRAPH`, which the script sets, the replay skips.

The model lets armed timers fire in any order. In the code every close timer has the delay `replacedConnCloseDelay`, so the timers fire in the order in which they were armed. A firing in that order waits for the real timer. For a firing out of that order the replay makes the timer's call itself: all that `closeAfterDelay` does is to call `CloseWithError` with `H3_NO_ERROR` and no reason on the connection, and the replay makes that call on the same QUIC connection. The connection and the pool cannot tell who called, and the timer's own later call finds the connection closed and does nothing. Such a firing does not show that the code armed a timer for that connection: the replay sees there only that the connection is to close when idle and has no open stream.

The replay restates one part of the dialer. The dialer publishes a failed dial and takes the entry out of the pool with nothing to wait on between the two. So for `DialFail` the test publishes the failure itself, and at `DropFailed` it lets the dialer go on. Further walks let the dialer do both.

The edges have two requests: with three, TLC prints over 3 million and does not end in 6 minutes.

The model uses no step table.

## Code Map

Lines are those of the covered files below.

| Steps | Code |
|---|---|
| `Resolve`, `AskAfterFailure` | `Transport.RoundTrip`, `engine/peerhttp3/transport.go:148-180` |
| `AskAgain`, `Answer` | the loop in `roundTrip`, `transport.go:237-254` |
| `Refuse`, `Admit` | `roundTrip`, `replacesLocked` and `retireLocked`, `transport.go:255-299`, `328-341`, `380-393` |
| `DialCheck`, `DialOk`, `DialFail` | `dialHost`, `transport.go:343-363` |
| `Get`, `DropFailed`, `DialError` | `getClient` and `keepReplaced`, `http3/transport.go:372-451` |
| `Open`, `Unusable`, `Respond`, `Reject`, `Lost` | `doRoundTripOpt` and `canRetryRequest`, `http3/transport.go:285-363`; `release`, `http3/transport.go:62-66` |
| `Release` (the operator) | `closeWhenIdle`, `closeAfterDelay` and `onStreamsEmpty`, `http3/client.go:231-265`; `HasActiveStreams`, `http3/conn.go:225` |
| `CloseBody`, `Finish` | `responseBody.Close` and `requestDone`, `transport.go:395-405`, `439-443` |
| `Drain`, `DrainClose` | `watchDrain` and `closeDrainedLocked`, `transport.go:367-375`, `415-422` |
| `CloseIdle` | `CloseIdleConnections`, `transport.go:468-474`, `http3/transport.go:635-644` |
| `TransportClose` | `Transport.Close`, `transport.go:478-501`, `http3/transport.go:574-600` |
| `GraceExpire` | `replacedConnCloseDelay`, `http3/client.go:47`, `261-265` |
| `Enter`, `Leave` | `Server.serve`, `engine/peerhttp3/server.go:174-197` |
| `Reach` | `Server.connContext`, `server.go:161-170` |
| `Stop`, `Passed`, `Stopped` | `stopEntering` and `Shutdown`, `server.go:228-262` |
| `Handle` | the lease check of the handler, `server.go:94` |

`ConnDies` is the network or the peer ending a connection. `IdentityChange` and `Rebind` come from `Resolve` and the engine.

`TestHTTP3PoolReplay` takes the steps of the fork's pool alone: `Get`, `DialCheck`, `DialOk`, `DialFail`, `DropFailed`, `DialError`, `Open`, `Unusable`, `Respond`, `Reject`, `Lost`, `CloseBody`, `CloseIdle`, `TransportClose`, `ConnDies`, `GraceExpire` and `Terminal`. Its dialer stands in the place of `dialHost`, and its response bodies are the fork's, so it does not run `requestDone`.

## Trusted Assumptions

- One host, one `Transport`. Each request is a bodyless GET and is used once.
- Each critical section under `Transport.mu` or `http3.Transport.mutex` is one step.
- A replaced connection's grace timer fires in the end. Its length is not modeled.
- Request cancellation, GOAWAY, 0-RTT and the engine's own dial refusals are not modeled.

## Covered Code

- `engine/peerhttp3/server.go`
- `engine/peerhttp3/transport.go`
- `github.com/quic-go/quic-go/http3/client.go`
- `github.com/quic-go/quic-go/http3/conn.go`
- `github.com/quic-go/quic-go/http3/transport.go`

Fingerprint: 3ebc4bb6fea7d9395de7b493739d9fed8ebf91312bb4b20eb220b1fe370a0747
