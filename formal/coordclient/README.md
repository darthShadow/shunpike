# Coordination Client Model

A TLA+ model of the netmap requests of `engine/coordclient` across refusals, 429 answers, answers that break off and lost networks, and of the generations of the coordination run in `device`. TLC checks it, and Go tests hold it to the code.

## Property and Harm

A netmap request that names a version the client learned before a refusal is held by the service for as long as nothing changes, while the client has no peers. An answer to such a request that is applied brings back peers the refusal removed. A 429 that drops the version, or a refusal that cuts a back-off short, has the client ask a busy service more often. A replaced coordination run that takes its successor's Retry-After makes the successor ask sooner than the service wants.

| Property | Kind | Meaning |
|---|---|---|
| `InvNoStaleVersionAfterRefusal` | invariant | No request still in flight and not canceled names a version learned before a refusal. |
| `InvNoOlderAnswerRestores` | action property | While a request that a refusal ended is not over, no step brings a peer back. |
| `InvPreserve429` | action property | A 429 keeps the version and is followed by a wait, and a wait ends only by its own end. |
| `InvContentsRestored` | invariant | Once every fault has ended, the peers are right before the second wait or held answer. |
| `InvOldDevGenNoMutate` | invariant | A replaced coordination run neither reads nor clears the current run's Retry-After. |

Five witness configurations must be violated, which shows that the model reaches a refusal before a request is sent and during a 429 back-off, a held answer, a recovery after faults and a replaced run beside a waiting Retry-After.

## Tool and Commands

TLC v1.7.4, pinned in `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model coordclient
go test -trimpath -count=1 -run '^TestCoordClientTable$' ./engine/coordclient
```

The script compares the fingerprint of the covered files, runs `CoordClient.cfg` with its coverage and witness checks, prints the edges of `EdgeEnum.cfg` (`PSpec` of `CoordClientEdges.tla`, which adds no variable), runs `TestCoordClientReplay` and `TestCoordinationReplay` on them, and has TLC accept the runs that `TestCoordClientTraces` and `TestCoordinationTraces` record. `bash scripts/verify-formal.sh --model coordclient --wide` runs `Wide.cfg`; GitHub's release run (by hand, weekly and on a tag) runs every file in `wide_configs`. TLC needs Java 11 or newer. The exit statuses are the script's.

The script does not run the table test. It holds the code to the committed table, and the model holds the table to its own rule, so both must pass. Without the variables the script sets, the replay and trace tests skip.

## Bounds

| Configuration | Netmaps the service can have | Coordination runs |
|---|---|---|
| `CoordClient.cfg`, `EdgeEnum.cfg` | 3 (`none`, `x`, `y`) | 2 |
| `Wide.cfg` | 4 | 3 |

One netmap worker and one request at a time, as in the code: a client starts one `netmapLoop`, which makes one request at a time. Refusals, failures, lost networks and changes of the netmap are unbounded until `Heal`. The table covers the three netmaps of `CoordClient.cfg`. Comparisons of states and edges in the lab found that a fourth netmap and a third run each add states. Each added state holds that netmap or that run, and nothing changes among the others. So 3 netmaps and 2 runs are not enough for 4 and 3, which `Wide.cfg` searches; more is not checked.

In the lab (Linux amd64, 4 CPUs, one TLC worker); the time is TLC's, and for `EdgeEnum.cfg` that of the replay:

| Configuration | States Generated | Distinct States | Depth | Time |
|---|---|---|---|---|
| `CoordClient.cfg` | 3,125 | 816 | 13 | 1 s |
| `EdgeEnum.cfg` | 3,125 | 816 | - | 4 s |
| `Wide.cfg` | 8,571 | 1,797 | 13 | under 1 s |

The model has two parts that share no state, and a behavior is one of them: `part` is `"client"` or `"device"`.

## Trusted Assumptions

- An answer breaks off before its status, which `RecvError` covers, or in its body, which `ReadBroken` covers. A request that a refusal canceled can break off in its body after `Heal` too.
- A status reaches the device with a Retry-After or without one, and the model keeps only whether there is one to wait for. The model does not count back-offs, so the replay compares the length of each run's first one; `TestFailedFirstRegistrationBacksOffAndNeverBelowRetryAfter` holds how `coordBackoff` grows.
- `Send` is one step: the request reads the refusal context and mark, builds its address and reaches the service. A refusal after the read cancels the request, as `RegisterRefused` does at `"sent"`.
- The service holds a request exactly when it names the netmap the service has. The table test asks `coordination/server` for this.
- A refusal, a 429, a failure and a lost network can happen at any step before `Heal`. The model has no state of the service's authentication or rate limit.
- `old` says that the loop's version was learned before the latest refusal. The tests see the loop's version only as the next request names it.
- A wait has a reason, not a length. The replay of the client part and `TestCoordClientWaits` compare each wait with their own count of the failures in a row.
- Registration is not modeled beyond a registration that is refused.
- In the device part a run's first attempt fails or has not answered. A run that succeeds, and a status that ends a run without a successor, are not modeled.
- A renewed credential keeps a working run, and `device` ignores a status of a request whose credential has been replaced since. The model has no credentials.
- One run changes an engine's peers. What an ended run may still do beside its successor is held by `TestRefusalLeavesASuccessorsPeers`, `TestRefusalOfARunThatEndsOnItRemovesThePeers` and `TestEndedRunAppliesNothing`, not by the model.
- `DevStatus` stands for every status outside 2xx that reaches `coordStatusLocked`, from a coordination request or from signaling, other than 401 and the statuses the host lists to stop on. Without a Retry-After it clears the delay an earlier status stored.

## Code Map

| Steps | Code |
|---|---|
| `Send` | `engine/coordclient/client.go`: `netmap`, `untilRefusal`, `exchange` |
| `RecvOK`, `RecvHeld`, `ListingChanges` | `coordination/server/server.go`: `Server.Netmap`, `view` |
| `Apply` | `engine/coordclient/client.go`: `apply`, `netmapLoop` |
| `ReadBroken` | `engine/coordclient/client.go`: `netmap` (`protocol.DecodeNetmap`), `exchange`, `netmapLoop` |
| `Recv429`, `RecvError`, `RecvRefused` | `engine/coordclient/client.go`: `netmap`, `check`, `expire`, `netmapLoop` |
| `RecvCanceled` | `engine/coordclient/client.go`: the `context.AfterFunc` on the refusal context in `netmap` |
| `NetworkChange` | `engine/coordclient/client.go`: `exchange`, `current` |
| `IdleWake`, `RetryWake` | `engine/coordclient/client.go`: `netmapLoop`, `sleepFor`, `retryWait` |
| `RegisterRefused` | `engine/coordclient/client.go`: `register`, `check`, `expire` |
| `DevStatus` | `device/coordination.go`: `onCoordResult`, `coordStatusLocked` |
| `DevFail`, `DevCheck`, `DevTake`, `DevWake` | `device/coordination.go`: `coordLoop`, `coordBackoff` |
| `DevReplace` | `device/coordination.go`: `startCoordLocked`, `cancelCoordLocked` |
| `Heal` | none: it ends the faults |

## How the Code Is Tied

**Step table.** The model states what one netmap request leaves behind and asserts that `engine/coordclient/testdata/coordclient_table.tla` says the same, row for row and totally. `TestCoordClientTable` makes each request on a client and each held or unheld request on a `coordination/server`, and compares the results with that file. To write it again, add `-update-coordclient-table`.

**Edge replay.** Both replay tests read every step TLC generates under `EdgeEnum.cfg` and make those of their part on real code. They fail when a state lacks an edge for a call the test knows, when an edge cannot be reached, and when the outcome or the next state differs.

- `TestCoordClientReplay` runs the netmap worker of a client on a real engine and holds it at `"top"`, `"sent"`, `"body"` and `"wait"`. A transport of the test answers in the place of the network and the service. It compares `pc`, `named`, `cut`, `expired` and `peers` after each step, and the length of each wait with the failures before it. After the step it replays, it follows the worker to its next request, which shows the version the worker holds.
- `TestCoordinationReplay` runs `coordLoop` for each run of a `Client` inside `testing/synctest` and holds it in `Coordinate`, around the read of its context and in its back-off. It compares `gen`, `run` and `slot`, and the outcome of `DevTake`, with the exact wait.

Each test makes every step on a new client, after a shortest way to the step's state. Each refuses a field of `client` or `coordState` that it does not list.

**Recorded runs.** `TestCoordClientTraces` runs a client against a service of the test over loopback TLS, with the real transport, and `TestCoordinationTraces` runs two generations of a `Client`'s coordination. `TestCoordClientReplay` and `TestCoordClientTraces` run outside `testing/synctest` and give each wait for the code 10 s of wall-clock time (`coordStepTimeout`). `CoordClientTrace.tla` must accept both. It takes a model step only for a recorded event, so no step of a run goes unrecorded.

## Covered Code

- `engine/coordclient/client.go`
- `coordination/server/server.go`
- `device/coordination.go`
- `engine/coordclient/testdata/coordclient_table.tla`

Fingerprint: a791d3ce7547553e959573accba3a76d7eed2067142fe798bdac337e3fc14602
