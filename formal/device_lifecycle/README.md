# Device Lifecycle Model

A TLA+ model of three lifecycles of the device `Client`: the warm controller's engine, the direct speed tests that run on paid or unpaid networks, and the gateway's routes. TLC checks it, and Go tests replay its edges on the code.

The module is `DeviceLifecycle.tla`. Its `st.part` field picks one of the three for a behaviour. The parts share no field, so their state spaces add instead of multiplying.

## Property and Harm

A second engine that starts while the first is still closing runs two engines on one node key. A status from a run that has ended, or for a credential that has been replaced, can drop a good credential. A speed test that may not use paid data can spend it. A one-shot route that answers twice hands a single-use address out again.

| Property | Kind | Meaning |
|---|---|---|
| `InvNoStartDuringSyncClose` | invariant | No engine runs or starts while an awaited `Close` has not returned. |
| `InvAsyncRetireHarmless` | action | The status of a request whose coordination run has ended, or whose credential has been replaced, changes nothing. The status of any other applies, also while its engine closes: a 401 drops the credential, and a status in `Host.StopOn` stops coordination. The end of a `Close` that nobody awaits leaves the engine, its demand, the current coordination run and the credential as they were. |
| `InvMeteredPolicySound` | invariant | A test that may not use paid data neither starts on a metered network nor hands on a result once the network went metered, and is cancelled when the `Client` learns of it. |
| `InvRouteServeSemantics` | action | A request is admitted only by a live token within its life, and a one-shot route admits one. |

The first half of `InvMeteredPolicySound` (`~st.bad`) only restates the guards of `SpeedtestStart` and `SpeedtestFinish`, so the search over orders adds nothing to it; `TestLifecycleReplayClient` holds that promise on the code.

Four witnesses must be violated, which shows that the behaviour each names happens: a start whose engine is discarded, a restart that replaces a start and keeps an earlier failure on record, a paid-data test started on a metered network, and a reusable route serving twice.

## Tool and Command

TLC v1.7.4, pinned in `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model device_lifecycle
bash scripts/verify-formal.sh --model device_lifecycle --wide
```

The first compares the fingerprint of the covered files, runs `Lifecycle.cfg` with its coverage and witness checks, prints the edges of `EdgeEnum.cfg` (`PSpec` of `DeviceLifecycleEdges.tla`, which adds no variable) and runs `TestLifecycleReplayWarm` in `device/internal/warm` and `TestLifecycleReplayClient` in `device`. The second runs TLC alone on `Wide.cfg`; GitHub's release run (by hand, weekly and on a tag) runs every file in `wide_configs`. TLC needs Java 11 or newer. The exit statuses are the script's.

Without `SHUNPIKE_FORMAL_GRAPH`, which the script sets, the replay tests skip.

## Bounds

| Bound | `Lifecycle.cfg`, `EdgeEnum.cfg` | `Wide.cfg` |
|---|---|---|
| Engines that have not finished (`MaxEngines`) | 2 | 4 |
| Speed tests at once (`Slots`) | 2 | 3 |
| Open requests of a route (`MaxFlight`) | 2 | 3 |

Every configuration also has one route ID with one resource, at most one stage at a time, time in steps of 10 s, and a count of admitted requests that stops at two. A step that the bound refuses, and the code would take, is `ReconcileFull`, `RestartFull`, `RouteStageRefused` on a taken stage, or `RouteServeRefused` on a full route. The replay does not make those calls. A second route ID, resource or stage would need new steps and is not checked. Comparisons of states and edges in the lab raised one bound at a time. A third speed test changes nothing, and neither does a count of three admitted requests, so 2 of each are enough for 3. A third open request adds states, each with three requests open. A third engine adds states, 68 of them with no more than two engines unfinished, so 2 engines are not enough. `Wide.cfg` searches 4 engines, 3 tests and 3 requests; more is not checked.

In the lab (Linux amd64, 4 CPUs, one TLC worker); the time is TLC's, and for `EdgeEnum.cfg` that of the replays:

| Configuration | States Generated | Distinct States | Depth | Time |
|---|---|---|---|---|
| `Lifecycle.cfg` | 11,355 | 805 | 15 | under 1 s |
| `EdgeEnum.cfg` | 11,355 | 805 | - | 3 s |
| `Wide.cfg` | 26,293 | 1,811 | 25 | under 1 s |

## Trusted Assumptions

- Go's channels, mutexes and timers behave as the language documents, and a ready goroutine runs.
- One step of the model is one stretch of code that a test can stop before and after. Interleavings inside a locked section are not explored.
- The three parts do not interleave: [What Crosses the Parts](#what-crosses-the-parts) says what that leaves out. Demand is one bit, set by `Hold` and `Unhold`.
- The pass that follows an awaited `Close` runs in the same step as the close's return.
- An engine start need not watch its context.
- A coordination run has ended once the `Client` has cancelled it. While an engine closes, its run has not ended until the controller reports the change.
- One request is in flight at a time, sent while a run has not ended. The status of a request that an engine's signaling sends with no run is not modeled.
- An engine whose `Close` nobody awaits can still dial signaling once a successor with the same host and key runs, and it reads the current headers, so the status of that request can count under the successor's generation.
- A status in `Host.StopOn` stops the `Client` for good: `SetHost` and `RefreshHost`, which restart it, are not modeled.
- Only `SetPlatform` changes the network cost.
- Not modeled: speed watches, a suspended `Client`, `SetHost`, `RotateKey`, a refused or deferred credential, a credential's expiry, route headers, `HEAD` requests, a second route ID and a second resource.

## What Crosses the Parts

On one `Client` the three parts share the engine. This is what the other parts can change of each property's variables:

| Property | What the other parts change | Where the model has it |
|---|---|---|
| `InvNoStartDuringSyncClose` | A route and a direct speed test add and end demand for the engine, and a tick after a suspend gap restarts it. | `Hold`, `Unhold`, the reconcile steps and `RestartRunning` happen at any time. The demand keys differ (`stage/N`, `test/N`), so ending one never ends the other. A route's demand also keeps the engine of a stopped `Client`, without coordination: the controller takes the same steps. |
| `InvAsyncRetireHarmless` | The engine's demand, as above. No step of a route or a speed test writes the credential or the coordination run. | As above. |
| `InvMeteredPolicySound` | A release of the engine ends the traffic of a direct test. | `SpeedtestFinish` happens at any time. A release changes neither a test's allowance nor whether the cost went metered. |
| `InvRouteServeSemantics` | A release of the engine fails the upstream requests of a route. | Nothing clears a one-shot route's used request, so a failed one admits no second. No step of the engine writes the gateway. |

A suspension, when the app leaves the foreground, is in no part. It ends demand, cancels tests and revokes routes: it takes away and admits nothing.

## Code Map

| Steps | Code |
|---|---|
| `Hold`, `Unhold` | `device/internal/warm/warm.go`: `MarkHeld` |
| `MarkStale` | `device/internal/warm/warm.go`: `MarkStale`, `staleLocked` |
| `ReconcileStart`, `ReconcileFull`, `StaleSyncClose`, `NonInlineDemandAsyncClose`, `ReconcileIdle` | `device/internal/warm/warm.go`: `reconcile`, `forgetEndedLocked`, `wantLocked`, `detachLocked` |
| `RestartRunning`, `RestartDuringStart`, `RestartIdle`, `RestartFull` | `device/internal/warm/warm.go`: `Restart` |
| `StartKept`, `StartDiscardSyncClose`, `StartErrCurrent`, `StartErrReplaced` | `device/internal/warm/warm.go`: `start` |
| `CloseSync`, `CloseAsync` | `device/internal/warm/warm.go`: `releaseThenReconcile`, `start`'s discard, `release` |
| `EngineNotApplicable` | a call that finds no start or close to end |
| `FinalClose`, `FinalCloseAgain` | `device/internal/warm/warm.go` and `device/client.go`: `Close` |
| `RetryDue` | `device/internal/warm/warm.go`: `retryAt` after `StartRetry` |
| `SetCredential` | `device/credential.go`: `SetCredential`; `device/coordination.go`: `ensureCoordination` |
| `Send`, `SendIdle` | `device/credential.go`: `headersGen`, `engineHeaders`; `device/coordination.go`: `startCoordLocked` |
| `Reply`, `ReplyNone` | `device/coordination.go`: `onCoordStatus`, `onCoordResult`, `coordStatusLocked` |
| a coordination run's start and end with the engine | `device/client.go`: `onEngineChanged`; `device/coordination.go`: `startCoordLocked`, `cancelCoordLocked` |
| `SetPlatformCost` | `device/platform.go`: `SetPlatform`'s `costGen` |
| `SpeedtestCancel`, `SpeedtestPlatRecheck` | `device/visibility.go`: `platformChanged`; `device/client.go`: `cancelActiveLocked` |
| `SpeedtestStart`, `SpeedtestRefused` | `device/speedtest.go`: `runSpeed`; `device/client.go`: `startActiveLocked` |
| `SpeedtestFinish`, `SpeedtestIdle` | `device/speedtest.go`: `runSpeed`; `device/client.go`: `endActiveLocked`, `countsLocked` |
| `SpeedtestClientClose`, `SpeedtestClientCloseAgain` | `device/client.go`: `Close`, `cancelAllActiveLocked` |
| `RouteStage`, `RouteStageRefused` | `device/route.go`: `StageRoute`; `device/internal/gateway/gateway.go`: `Stage` |
| `RouteActivate`, `RouteActivateExpired`, `RouteActivateRefused` | `device/route.go`: `activate`, `activateLocked`; `device/internal/gateway/gateway.go`: `Activate` |
| `RouteClose`, `RouteCloseRefused`, `RouteCloseRetired` | `device/route.go`: `CloseRoute`; `device/internal/gateway/gateway.go`: `Close` |
| `RouteServe`, `RouteServeRefused`, `RouteServeEnd`, `RouteServeIdle` | `device/internal/gateway/gateway.go`: `lookup`, `ServeHTTP` |
| `RouteExpire` | the clock against `StageLife` and `OneShotLife` |
| `RouteTick` | `device/route.go`: `tick`; `device/internal/gateway/gateway.go`: `Sweep` |
| `RouteClientClose`, `RouteClientCloseAgain` | `device/client.go`: `Close`; `device/internal/gateway/gateway.go`: `Stop` |
| `Terminal` | a closed instance with no start, close, test or request open |

## How the Replay Compares

The edges are the whole relation: in each part every state has exactly one edge for every call, and a call that does not apply leaves the state as it is. Each replay walks the states of a part from its initial one (the warm replay makes only the controller's calls, and checks that they show the controller every state it can tell apart while no status has stopped the `Client`), and for each call from each state builds a fresh instance of the code, leads it there along the shortest path and makes the call. It compares the outcome, whether the instance has finished closing, and what the code shows of the state:

| Test | Compared |
|---|---|
| warm, engine | demand, closed, the engine, the two kinds of close, `syncReleasing`, the retry back-off, the recorded failure |
| device, engine | closed, the engine, the two kinds of close, which engine coordination serves, `Wants`, `StartFailed`, whether the credential still counts, whether a status stopped coordination |
| device, speed | closed, the cost, the registered tests, and each slot's test: running, its allowance, whether the cost went metered after it started, whether it was cancelled |
| device, route | closed, the stage's kind, the live route's kind, whether the gateway serves it, open and admitted requests, whether a retired token exists |

The device engine replay sends a request as the code does: with the engine's own header and status hooks on the path `signal`, and with the run's `TaggedHeaders` and `Result` on the path `result`.

State that is not compared shows through a later outcome from the same state. The tests refuse a field of `warm.Controller` or `device.Client` that they do not list, since a new field can carry history that the model lacks, and a change of a field they list as fixed. `TestGatewayExplore` in `device/internal/gateway` audits the fields of `gateway.Gateway`.

There is no generated table.

## Covered Code

- `device/client.go`
- `device/coordination.go`
- `device/credential.go`
- `device/internal/gateway/gateway.go`
- `device/internal/warm/warm.go`
- `device/platform.go`
- `device/route.go`
- `device/speedtest.go`
- `device/visibility.go`

Fingerprint: be54221686fc3662b0bd62368360339b33f27d554c5cc5c310b4e74b0e82a6b8
