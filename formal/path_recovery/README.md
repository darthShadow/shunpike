# Direct-Path Recovery Model

A TLA+ model of how two peers that lost their direct path find it again under the fork's `DirectPathRecovery`. TLC checks it. The module is `PathRecovery.tla`; `Recovery.cfg` is its one configuration.

## Property and Harm

A direct path that does not come back leaves two peers on a relay, or with no path where relayed data is not allowed, until something outside the engine restarts them. A path trusted without proof sends data to an address its peer may not hold. The model checks these properties:

| Property | Meaning |
|---|---|
| `InvSingleActiveTimer` | A peer never has two probe timers, and a timer callback that a later arm or stop replaced does nothing, whenever it runs. |
| `InvProbedHasTimer` | A peer that may be probed always has a probe timer on the way. |
| `InvDirectHasTrustedPong` | A path is trusted only on a reply to a ping of the current episode, and a reply of an earlier one changes nothing. A NAT mapping that moves unseen leaves the old trust until its silence window ends. |
| `InvRecoveryBound` | Once the faults stop, both paths are direct again within `Deadline` ticks. |

## How the Code Is Tied In

The model does not restate what an endpoint does at a step. `TestPathRecoveryTable` (`wgengine/magicsock/recovery_formal_test.go` in the fork) runs each step on a real endpoint from every state the model can ask about and compares the results with `testdata/path_recovery_table.tla`. The model looks each step up in that committed table. `ASSUME`s fail TLC when a row is missing, or when a row stops or replaces the probe timer without raising its generation, which is what `StaleTimer` rests on. Regenerate it with:

```sh
go test ./wgengine/magicsock -run '^TestPathRecoveryTable$' -update-path_recovery-table
```

What the table does not hold is checked by two engines on an in-memory UDP network (`engine/recovery_formal_test.go`):

- `TestPathRecoveryTrace` records what a run showed: both paths come up, both NAT mappings move while the engines are cut apart, both paths lapse, and both come back after the heal. TLC must find that sequence in the model (`PathRecoveryTrace.tla`, `TraceRecovery.cfg`).
- `TestPathRecoveryUnderFaults` cuts and heals the network and moves mappings from a few fixed seeds, and requires both paths direct within 60 s of virtual time after the faults stop.

The run records changes of a path, the cut, the moved mappings and the heal. These steps of the model happen without a record: `RunTimer`, `Expire`, `DeliverPing`, `DeliverPong`, `LeaveAlternate`, `DeliverCallMeMaybe`, `Restun`, `Tick` and `LoseExchange`. Between the cut and the heal no ping or reply is delivered, and at no other time is one lost. A step the run does not record can hide a wrong event.

## Bounds

- Two peers, each with one endpoint for the other. The model fixes their number (`ASSUME Cardinality(Peers) = 2`), so nothing checks three.
- `Deadline` is 3 ticks. `WitnessBound.cfg` shows that 2 is too few. A deadline of 4 adds no state after the heal and no step of a tick that 3 does not have, apart from the count of ticks.
- A tick is not a number of seconds. A silence window lasts two ticks, and a `CallMeMaybe` is old enough to repeat after one. After the heal a tick waits until every message, expiry and timer callback has happened, each peer knows its current mapping and each probe timer has fired. So `InvRecoveryBound` bounds the rounds of probing, not time; the 60 s test is the only check of time.
- A probe timer's backoff is chosen freely at each delivery instead of being tracked.
- One disco exchange is followed in each direction. A ping of the current episode replaces a reply that no longer counts.
- An address is either the peer's current one or an old one.

## Size and Time

Measured on the lab host, Linux amd64 with 4 CPUs, Java 21.0.12.1 and a 4 GB heap, the size Java picks by itself on a machine with 16 GB. `model.conf` gives `Recovery.cfg` 4 TLC workers; a witness or trace run has one. A witness stops at its first violation, so its figures are those at that point.

| Configuration | States Generated | Distinct States | Depth | TLC Time |
|---|---|---|---|---|
| `Recovery.cfg` | 15,194,580 | 756,489 | 36 | 1 min 35 s |
| `WitnessSilentMove.cfg` | 1,314 | 324 | 5 | 3 s |
| `WitnessStaleCallback.cfg` | 4 | 4 | 2 | 4 s |
| `WitnessTotalLoss.cfg` | 372,386 | 37,796 | 10 | 10 s |
| `WitnessBound.cfg` | 10,440,307 | 604,484 | 18 | 2 min 18 s |
| `TraceRecovery.cfg` | 23,830 | 4,427 | 19 | 3 s |

The time of `Recovery.cfg` is of one run with TLC's coverage on. The figures of `TraceRecovery.cfg` are of one recorded run, and the order of its events can differ from run to run. CI runs the whole check as one job; on the lab host it took 3 min 9 s.

## Reductions

Each of these keeps every order of the steps that can change a peer:

- A replaced timer callback, a replaced silence window's callback and a pong of an earlier episode are not kept pending. `StaleTimer`, `StaleExpire` and `StalePong` run them in any state, which covers each state one could arrive in, and an invariant fails if one changes anything.
- A probe timer that has fired and whose callback has not run is a running timer: every row treats the two alike. So firing and running are one step, `RunTimer`.
- A probe tick does the same with no earlier `CallMeMaybe` as with one long ago, so the model keeps only whether one is recent. An `ASSUME` fails if the table stops agreeing.

## Trusted Assumptions

- A firewall or a signaling outage is the loss of the messages it stops. A duplicate is a delivery of a `CallMeMaybe` that keeps it in flight; duplicate disco pings and pongs are not modeled.
- A ping and its pong are lost only before the heal, as is a `CallMeMaybe`. Losses, moved mappings, restarts and probing switched off all stop at the heal.
- Each peer starts with the other's current address from the network map. A moved mapping drops what was addressed to the old one.
- The spacing between pings back to one address has passed whenever a ping arrives.
- A pong that arrives more than 5 s after its ping is not modeled.
- The table's endpoint has no `DirectPathProgress`, and its reply from another address to a quiet best one switches the path. `LeaveAlternate` also allows that reply to be left unused, as for a ping that left before the path went silent, or while `DirectPathProgress` has not answered. The switch the endpoint makes once that call answers is not modeled.
- A restarted peer's new disco key reaches the other peer with the restart.
- No data flows, so nothing extends a silence window but a pong. `formal/path_publication` covers the extension by acknowledged data.
- The relay is reachable in the engine tests; they never drop signaling.

## Tool and Command

TLC v1.7.4, which `scripts/verify-formal.sh` downloads and checks against its pinned size and sha256. TLC needs Java 11 or newer.

```sh
bash scripts/verify-formal.sh --model path_recovery
```

It checks the fingerprint, runs `Recovery.cfg` with a coverage check of every step, runs the four witnesses, and has TLC accept the recorded trace. Each witness must end with exit 12 on the named invariant:

| Witness | Shows |
|---|---|
| `WitnessSilentMove.cfg` | A path stays trusted to an address its peer has moved away from. |
| `WitnessStaleCallback.cfg` | A replaced timer callback runs where a current one would ping. |
| `WitnessTotalLoss.cfg` | Both paths come back from a state where neither peer knew the other's address. |
| `WitnessBound.cfg` | Recovery takes more than 2 ticks in some run. |

## Code Map

Line numbers are those of the covered files at the fingerprint below. `endpoint.go` and `magicsock.go` are in `wgengine/magicsock` of the fork.

| Model step | Code |
|---|---|
| `RunTimer` | the `time.AfterFunc` of `armHeartbeatLocked` (`endpoint.go:1295`), `runHeartbeat` (`endpoint.go:1688`), `probeDirectPathLocked` (`endpoint.go:1516`), `probeUntrustedPathLocked` (`endpoint.go:1665`), `sendDiscoPingsLocked` (`endpoint.go:2387`), `enqueueCallMeMaybe` (`magicsock.go:3058`) |
| `StaleTimer` | the generation check of `runHeartbeat` (`endpoint.go:1688`) |
| `Expire`, `StaleExpire` | `onSilenceExpiry` (`endpoint.go:426`), `consumeElapsedSilenceLocked` (`endpoint.go:349`) |
| `DeliverPing` | `handlePingLocked` (`magicsock.go:2946`), `addCandidateEndpoint` (`endpoint.go:2826`) |
| `DeliverPong`, `StalePong` | `handlePongConnLocked` (`endpoint.go:2992`), `betterAddr` (`endpoint.go:3239`), `armSilenceTimerLocked` (`endpoint.go:406`) |
| `DeliverCallMeMaybe`, `DuplicateCallMeMaybe` | `handleCallMeMaybe` (`endpoint.go:3330`) |
| `LeaveAlternate` | `directPathSilentLocked` (`endpoint.go:1373`), `progressAnsweredLocked` (`endpoint.go:1383`), used by `handlePongConnLocked` (`endpoint.go:2992`) |
| `Restart` | `changedActiveDiscoLocked` (`endpoint.go:2681`), `invalidateDiscoPathLocked` (`endpoint.go:3479`) |
| `DisableProbing`, `EnableProbing` | `setHeartbeatDisabled` (`endpoint.go:1782`), `syncDirectPathProbeLocked` (`endpoint.go:1464`), `wakeDirectPathProbeLocked` (`endpoint.go:1483`), `stopHeartbeatLocked` (`endpoint.go:1308`) |
| `Restun` | `shouldDoPeriodicReSTUNLocked` (`magicsock.go:4129`); the engine sets no idle function, so it keeps going |
| `NatRebind`, `LoseExchange`, `LoseCallMeMaybe`, `Heal`, `Tick` | the environment |

`engine/magicsock_options.go:37` turns `DirectPathRecovery` on, `engine/peers.go:47` (`SetPeers`) gives magicsock the peers, and `engine/path.go:134` (`Path`) is what the tests read.

## Covered Code

- `engine/link.go`
- `engine/magicsock_options.go`
- `engine/network.go`
- `engine/path.go`
- `engine/peers.go`
- `tailscale.com/wgengine/magicsock/endpoint.go`
- `tailscale.com/wgengine/magicsock/magicsock.go`
- `tailscale.com/wgengine/magicsock/testdata/path_recovery_table.tla`

Fingerprint: a534d64e2ac2240dba8824016f6d63ec41da92b1b3412f3eac9465dd3cc40933
