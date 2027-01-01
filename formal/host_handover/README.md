# Host Handover Model

A TLA+ model of two hosts, and of one of them started again, that publish through one coordination store: the claim of a label, the entry and confirmations a host keeps live, its removal, and what a host does when another one replaces it. TLC checks it. The module is `HostHandover.tla`.

## Property and Harm

A host that was replaced must not change what devices read. If it does, devices dial a host that is gone, or stop seeing the one that serves them, and nothing reports it.

| Property | Meaning |
|---|---|
| `InvReplacedHostWritesOnlyUnderLateClaim` | No request of a host that learned it was replaced changes the store, but under the [accepted limit](#the-accepted-limit). |
| `InvNoStaleMutation` | A request changes the store only while its owner value holds the label. A starting host claims over the other host only with the owner it read before the entries, and not after a refused claim once it has read that host listed. |
| `InvReadersCurrentOwnerOnly` | Every listed entry and confirmation is of the label's recorded owner. |
| `InvStaleNeverReadyAgain` | A replaced host is not ready again and sends nothing more. |
| `InvDuplicateClaimNoMutation` | A repeated claim of the current owner changes nothing. |
| `InvStartNotRefusedWithoutLiveHost` | A refused claim ends a start only for another host: one listed under the label at the next read of the entries, or one that changed the label's record since. |
| `InvRefusedStartTakesNoLabel` | A host whose start was refused takes no label afterwards, but by a late claim under the [accepted limit](#the-accepted-limit). |
| `InvReplacedOnlyUnderAnotherOwner` | A host takes itself for replaced, or fails its start on a late refusal, only while the store records another owner for its label, or none, or under the [accepted limit](#the-accepted-limit). The configurations with held answers check it: `WipeNoConfirm.cfg`, `WipeNoDelay.cfg`, `WipeNoWipe.cfg`, `Time.cfg`, `Wipe.cfg` and the wide searches. |
| `InvRunningHostClaimsOnlyOverNone` | A running host claims its label again only over no recorded owner, so it takes the label back from no other host. |
| `InvShutdownAndCloseOrder` | A stop removes the entry only after both publication loops have ended. |
| `InvSurvivingHostListed` | Once faults stop, a host beside which every other has ended or was replaced, holding its label or finding it unrecorded, is listed after one period. |

## The Accepted Limit

A host gives up on a store request and goes on, and a store can still apply that request later. Nothing withdraws it, and `Store.ClaimHost` takes a late claim whenever the previous owner it names matches the record, however old it is.

Accepted is every effect of such a claim while it holds the label: the label records a host's owner because a claim that host had stopped waiting for, sent before it learned that it was replaced, put it there, and nothing has changed the record since. This includes harm that nobody has found yet.

The model states this as one condition, `LateClaimHolds`. Under it a write that leaves the record so is excused, and so is a host that takes itself for replaced, or fails its start on a late refusal, while the record is so. Nothing excuses a claim that the host still waits for, or one that it sent after it learned that it was replaced.

Only a store that can apply a claim after its caller stopped waiting can do this. The memory store cannot: its call finishes before it returns. A shared store that is reached over a network can.

**What a person notices.** The label stops leading to a host. The entry of a host that does not publish can stay listed for up to one presence TTL, then the label lists none. Devices that are already connected stay connected. A host that takes itself for replaced is not ready and logs `host: another host owns the label, publication ends`, or its `Start` fails with an error that wraps `server.ErrStaleHost`.

**What ends it.** It does not end by itself. Starting a Host again under the label ends it.

### Known Orders

| Order | What Else It Needs | Reached By |
|---|---|---|
| A replaced host's claim that names no owner arrives after a wipe. The store records the replaced host again and lists its entry until that entry expires, at most one presence TTL, or not at all if it already has. The host that replaced it is refused until a later `Start` claims the label, and that lasts only while no other late claim takes it. | the store loses its records, or forgets them after `HostOwnerRetention` | `WitnessLateClaimSentBeforeWipe.cfg` |
| The claim of a host that publishes no more (its `Start` was canceled or crashed, it was shut down or closed, or its permit ended) lands. A running host learns at its next write that it was replaced. | nothing | no invariant counts it |
| The claim of a refused `Start` takes the label for a host that does not exist, and the recorded host learns that it was replaced. | a loss of records, or a `Start` that still runs takes the label back once the other host's entry lapsed | `WitnessNoHostAfterRefusedClaim.cfg`, `WitnessRefusedClaimAfterRetention.cfg` |
| A replaced host's claim takes the label back from the host that recorded it again. | a loss of records, or a `Start` that still runs takes the label back once the other host's entry lapsed | `WitnessNoHostAfterReclaimedClaim.cfg`, `WitnessNoHostAfterLateClaimAfterTakeover.cfg` |
| A host acts on a slow refusal that its own late claim has overtaken: the store records it, and it takes itself for replaced, or its `Start` fails and tries to remove what it claimed. | a loss of records, or a `Start` that still runs | `WitnessNoHostAfterRefusalBehindClaim.cfg`, `WitnessNoHostAfterRefusalBehindClaimOverOwner.cfg`, `WitnessNoHostAfterStartRefusedBehindClaim.cfg` |

Each order ends with no host publishing the label until one starts again. No witness names the third or the fifth order without a loss of records, and no configuration but the wide searches holds every fault that the third needs without one; they search it only up to their length.

In the first order the store loses or forgets its records after the claim was sent, never only before. A host takes itself for replaced only on a refused write, and only when it waited for no other claim of its own while that write was under way. So every claim it sent before it knew was sent before the store refused it for another owner. No store call empties a record, so the label has no owner again only through a loss that comes after the claim.

A claim that the host still waits for, or that ended since a confirmation pass began, does not mark it: `Host.markStale` ignores the refused confirmation write, and the next pass asks the store again. `WipeNoDelay.cfg` checks this without delayed requests, and `Wipe.cfg` with them. `Host.markStale` cannot see a claim that its host has given up on.

## The Store's Answers

The model has no rules of its own for the store. It reads them from `coordination/server/testdata/host_handover_table.tla`: one row for each call in each state of a label. `TestHostHandoverStoreTable` in `coordination/server` generates the file from the memory store and fails when the two differ. The model takes its store steps from these rows, so TLC says nothing about a row that no behavior reaches. It also shows that an expired entry or confirmation answers as a missing one, and a record past its retention as no record, which the model's `Lapse` and `Forget` steps assume, and that no write leaves its node key under a second label for a read dated before it. After a change to the store, regenerate the file:

```sh
go test ./coordination/server -run '^TestHostHandoverStoreTable$' -update-host_handover-table
```

## Replay on the Code

`HostHandoverEdges.tla` prints every step TLC takes. `TestHostHandoverReplay` in `host` makes each step from each state on two real Hosts, each on its own Coordination, over one memory store. Every store request of a Host waits until a step serves, loses, delays or holds it. A held request waits past its deadline. The test fails when the code can take a step the model cannot, or the reverse, or shows another state or answer after it, and when the listing holds no edge of one of the model's steps. It replays fewer fault mixes than TLC checks, see [The Replay's Bounds](#the-replays-bounds).

The replay compares, for each host, its phase, its requests on their way, and `stale`, the live entry, the last write's error, `Status().Ready` and an unread link event; for each label, the owner record, the entry's key and whether a confirmation stands; and the requests no host waits for. A host that crashed has every request refused from then on, and the replay closes it. It does not read what only the model keeps for its invariants and witnesses.

## Tool and Command

TLC v1.7.4, pinned and fetched by `scripts/verify-formal.sh`. TLC needs Java 11 or newer.

```sh
bash scripts/verify-formal.sh --model host_handover
```

The configurations that `model.conf` lists in `configs` check the invariants, their coverage and their witnesses; CI runs each in a job of its own, and the replay, which takes its bounds from `EdgeEnum.cfg`, in one more. TLC on the lab host, without the witnesses:

| Configuration | Distinct States | Time |
|---|---|---|
| `Handover.cfg` | 26,296 | 9 s |
| `WipeNoConfirm.cfg` | 16,337 | 4 s |
| `WipeNoDelay.cfg` | 1,978,487 | 3 min 0 s |
| `WipeNoHold.cfg` | 856,168 | 1 min 13 s |
| `WipeNoWipe.cfg` | 564,483 | 54 s |
| `Stop.cfg` | 191,974 | 30 s |
| `Time.cfg` | 236,398 | 24 s |
| `Restart.cfg` | 2,113 | 3 s |
| `CrossDelay.cfg` | 10,756 | 5 s |
| `CrossConfirm.cfg` | 53,327 | 17 s |
| `CrossConfirmDelayLose.cfg` | 129,211 | 39 s |
| `CrossConfirmDelayWipe.cfg` | 1,396,033 | 2 min 10 s |
| `HealLapse.cfg` | 12,557 | 5 s |
| `HealConfirmSame.cfg` | 89,351 | 18 s |
| `HealConfirmCross.cfg` | 109,169 | 28 s |
| `HealConfirmLapseLoseSame.cfg` | 95,781 | 19 s |
| `HealConfirmLapseLoseCross.cfg` | 179,757 | 20 s |
| `HealConfirmLapseWipeSame.cfg` | 480,417 | 42 s |
| `HealConfirmLapseWipeCross.cfg` | 545,725 | 47 s |

A release run of CI (one started by hand, the weekly one or a pushed tag) also runs each of `wide_configs`, with TLC alone, in a job of its own: on 4 CPUs, with a 10 GB heap and Java's parallel collector, for at most 60 minutes. To run them one after another with the same Java settings:

```sh
JAVA_TOOL_OPTIONS="-Xmx10g -XX:+UseParallelGC" bash scripts/verify-formal.sh --model host_handover --wide
```

On the lab host (4 CPUs) with the parallel collector, `Cross.cfg` took about 3 min, `Heal.cfg` about 1.5 min and each wide search about 5 min. `Wipe.cfg`, the longest, has no timed run that completed. A run of an equivalent copy of the module, with a 10 GiB heap and TLC's checkpoints on (the script turns them off), searched every state in 45 min 25 s and broke no rule, then ended with exit 255 on a full disk.

## Bounds

Two hosts and a third, two labels, two node keys. `H1` starts first. The third, `H3`, is a host started again: it starts only in a mix with a restart, once a host has ended, under the first label with `H1`'s key and an owner value of its own. A behavior draws its faults from one mix, so faults of different mixes do not meet outside the wide searches. The model fixes the numbers of hosts, labels and node keys (`LabelOf`, `KeyOf`, the mixes and the two owner values of the store's table), so no run shows that they are wide enough.

| Mix | Second Host | Faults |
|---|---|---|
| `handover` | same label, same key or its own | a second start refused, canceled start, crash, delayed, lost, failed read, `H1`'s permit ends, slow claim |
| `wipe` | same label and key | link changes, delayed request, held answer, wipe |
| `stop` | same label, its own key | a second start refused, `Close`, link changes, delayed, lost, `H1`'s permit ends, `Shutdown` |
| `time` | same label and key | crash, delayed request, held answer, lapse, records forgotten |
| `restart` | same label and key | crash, a host started again |
| `cross` | another label, same key | link changes, delayed, lost, wipe |
| `heal` | same label and key, or another label | link changes, lapse, lost, wipe, then no more faults |

A push or a pull request does not search `wipe`, `cross` and `heal` whole. CI then checks them in parts, each of which leaves one fault out, and every three of the four meet in one of them. All four together are in `Wipe.cfg`, `Cross.cfg`, `Heal.cfg` and the wide searches alone.

| Part | Second Host | Faults |
|---|---|---|
| `replayWipe` (`WipeNoConfirm.cfg`) | same label and key | delayed request, held answer, wipe |
| `wipeNoDelay` | same label and key | link changes, held answer, wipe |
| `wipeNoHold` | same label and key | link changes, delayed request, wipe |
| `wipeNoWipe` | same label and key | link changes, delayed request, held answer |
| `crossDelay` | another label | delayed, lost, wipe |
| `crossConfirm` | another label | link changes, lost, wipe |
| `crossConfirmDelayLose` | another label | link changes, delayed, lost |
| `crossConfirmDelayWipe` | another label | link changes, delayed, wipe |
| `healLapse` | same label and key, or another label | lapse, lost, wipe, then no more faults |
| `healConfirmSame`, `healConfirmCross` | same label and key; another label | link changes, lost, wipe, then no more faults |
| `healConfirmLapseLoseSame`, `healConfirmLapseLoseCross` | same label and key; another label | link changes, lapse, lost, then no more faults |
| `healConfirmLapseWipeSame`, `healConfirmLapseWipeCross` | same label and key; another label | link changes, lapse, wipe, then no more faults |

`healLapse` also leaves out `Arrive`: with no delayed request, only a replaced host's confirmation loop leaves a request on its way, and this part has no link change.

`WitnessRestartedHost.cfg` shows that the third host of `restart` runs. The table of the store's answers holds two owner values, so the model reads a call that holds the third as the call with the same matches. This holds because the store compares owner values only for equality, and three assumptions in the model check what else it takes from the table.

At most one request is on its way at a time, two in the wide searches. A request past that bound is lost. One is not shown to be wide enough: no run compares the states and steps of one and two under every fault at once, which are too many to list; GitHub's release run holds two.

The model keeps three things of a host that has not learned that it was replaced only where the constant `Reporting` is TRUE: the live entry, the last write's error and whether a write counts from before a lapse. That is `EdgeEnum.cfg`, whose states the replay compares, and `WitnessWipeReclaim.cfg`, which looks for a host that reports ready again after a wipe. Everywhere else they hold one value, so states that differ only in them count once, and a step or rule that read one would stop TLC. A replaced host's live entry and error are kept in every configuration.

`model.conf` gives four TLC workers to `Wipe.cfg` and its four parts, `CrossConfirmDelayWipe.cfg`, `Time.cfg`, `Stop.cfg`, `HealConfirmLapseWipeSame.cfg`, `HealConfirmLapseWipeCross.cfg`, `HealConfirmLapseLoseCross.cfg`, `Cross.cfg` and `Heal.cfg`. Every other configuration and every witness runs with one. The witnesses that search `replayWipe` belong to `WipeNoConfirm.cfg`, which has that mix.

### The Full Wipe Mix

Only `Wipe.cfg`, and the wide searches up to their length, search behaviors in which a link change, a delayed request, a held answer and a wipe all happen. A push does not see a fault that needs all four, such as one in how a confirmation is written while a claim that was given up is still on its way, an answer is slow and the store has lost its records. Such a fault reaches only a program on a shared store that applies writes late and loses records; the memory store applies none late.

`Wipe.cfg` holds 40,105,517 distinct states, of 366,049,803 generated. The four parts hold 16,337, 1,978,487, 856,168 and 564,483 distinct states, and with four TLC workers on 4 CPUs each takes under 5 minutes, so more than 36 million states of the full mix are searched by `Wipe.cfg` and not by a push.

### The Wide Search

`WideSame.cfg`, `WideNewKey.cfg` and `WideCross.cfg` hold every fault at once, with two requests on their way, each in one of the three scenarios. A behavior keeps the scenario it starts with, so the three hold every behavior that one search of all three would. Only in them does `H2`'s permit end, are two requests on their way, or do faults of different mixes meet.

Each searches every behavior of up to `WideSteps` steps, 14 as `HostHandover.tla` sets it, and ends there: a pass says that no invariant breaks within that length, and nothing about longer behaviors. The bound is exact only with one TLC worker, which meets each state first by a shortest behavior. At 14 steps, `WideSame.cfg` and `WideNewKey.cfg` keep 1,060,120 distinct states each and `WideCross.cfg` 826,892.

They leave unchecked:

- Behaviors longer than `WideSteps` steps. Some behaviors that witnesses look for are that long; each of those is searched in its witness's own mix, with one request on its way and only that mix's faults.
- The step `Heal`, after which the faults have stopped. So `InvSurvivingHostListed` judges nothing here; `Heal.cfg` and the `heal...` parts check it.

### The Replay's Bounds

The listing and the replay of `handover`, `wipe`, `stop`, `time`, `cross` and `heal` together do not fit the check's job: their listing filled a temporary folder of 8 GiB before TLC ended. So `EdgeEnum.cfg` lists `handover` whole and six smaller mixes. Each lies inside one of those six, so TLC checks every behavior that is replayed. Behaviors of different mixes share no state, so the replay walks the mixes at the same time.

The listing of `EdgeEnum.cfg` holds 256,732 states and 1,586,147 edges. On 4 CPUs the replay walks them in about 3 minutes, and the whole check, TLC's listing included, takes about 5.

| Replay Mix | Second Host | Faults | Steps It Brings |
|---|---|---|---|
| `handover` | as above | as above | every step not named below |
| `replayWipe` | same label and key | delayed request, held answer, wipe | `Hold`, `Deliver`, `Wipe` |
| `replayConfirm` | same label and key, or another label | link changes, wipe | `Toggle` |
| `replayStop` | same label, its own key | `Close`, link changes, `H1`'s permit ends, `Shutdown` | `Shutdown`, `DrainDone`, `Close` |
| `replayTime` | same label and key | delayed request, lapse, records forgotten | `Lapse`, `Forget` |
| `replayHeal` | same label and key | lost, wipe, then no more faults | `Heal` |
| `replayStale` | same label and key | `H1`'s link changes, held answer of `H1`'s confirmation writes, wipe | a held refusal of a confirmation write that a claim overtook |

`replayStale` stands for `wipeNoDelay`, whose listing is too long. It leaves out `H2`'s link changes, and the held answers of claims and entry writes and of `H2`'s confirmation writes. `WipeNoDelay.cfg` checks them.

TLC checks these together and the replay does not make them on the code:

- a link change with a delayed or lost request
- a held answer with a link change of `H2`, and a held answer of a claim or entry write with any link change
- a second start, a delayed or a lost request with a stop
- a crash or a held answer with a lapse or forgotten records
- a host started again
- a delayed or a lost request with another label
- a link change, a lapse or another label before the faults stop

## Steps

| Step | Code |
|---|---|
| `Start`, `AttachRefused` | `start` and `Coordination.attach` |
| `ReadServe`, `ReadFail` | `Host.readLabel`: the owner first, then the entries; `Host.claimRefused` reads both again, and after a listed entry the owner once more (`Host.readOwner`) |
| `Serve`, `Lose`, `Delay`, `Hold`, `Deliver`, `Arrive` | one call of `ClaimHost`, `PutHost`, `PutConfirmation` or `DeleteHost`, and what the host does with its answer: `Host.claimLabel`, `writeClaimed`, `republish`, `syncConfirmations`, `ownerRefused`, `markStale`, `abort`, `deleteHostEntry` |
| `Tick` | every retry delay and every refresh period passes, for each loop that waits for no answer: `retry`, `publishLoop`, `confirmLoop`. A link change's confirmation write that a period passed over is followed at once by the full rewrite. |
| `Toggle` | the engine's link to the device changes: `confirmLoop` |
| `PermitEnd` | `permitGate` |
| `Cancel`, `Crash` | the context of `Start` ends; the process of a host ends, at any time after its start began |
| `Slow` | a third of the presence TTL passes since a `Start`'s first claim and nothing expires, so an accepted claim writes once more: `Host.claimLabel` |
| `Shutdown`, `DrainDone`, `Close` | `Host.stop` and `runStop` |
| `Wipe`, `Lapse`, `Forget` | the store loses its records; every entry and confirmation expires; `HostOwnerRetention` passes as well |
| `Heal` | no fault from here on |

A step holds everything the host does until it blocks again: at a store request, a timer or a drain.

## Trusted Assumptions

- The store is atomic and judges expiry and retention by one clock. The model and the replay use the memory store; other stores are held to the same rules by `coordination/server/storetest`.
- A read is answered as of the moment the store serves it, and its answer reaches the host at once, so a claim that lands while the answer travels is not modeled. A read that carries an earlier time, and so still returns what expired since, is not modeled either: the model has no such read, and the replay answers a held read at the time it is served.
- A canceled request may still reach the store. A request whose caller stopped waiting arrives at any later time, or never.
- Each host has one enrolled device to confirm, and one label.
- A link event and a due rewrite that both wait for a link change's confirmation write are taken in either order by the code, and the model leaves this case out: no period passes while such a write holds a link event, and no link changes after a period passed over such a write. Behind a full rewrite's write nothing is due when it returns, since `confirmLoop` sets the next rewrite then, and the model takes link changes and periods there.
- The model has no signaling, netmaps, peer sync or engine paths. Peers of a host keep their connections after it is replaced.
- The order of the Go code between two blocking points is not explored: the replay sees each step's result, and the race detector runs the package's other tests.

## Covered Code

- `coordination/server/memory.go`
- `coordination/server/server.go`
- `coordination/server/store.go`
- `coordination/server/testdata/host_handover_table.tla`
- `host/coordination.go`
- `host/host.go`
- `host/publish.go`

## Fingerprint

A change to a covered file stops the check until the model is compared with it again.

Fingerprint: 51b2b1ca735ef59d615788884c27c3fbbb0faf113d8a03cbf81c82c513179f86
