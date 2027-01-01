# Adaptive BBRv3 Sender Model

A TLA+ model of the decisions of the adaptive BBRv3 sender in the quic-go fork: when the fast start ends, when a push for more bandwidth stops, what a loss cut does to `inflight_hi` and what of it comes back, and what the loss check does. The check is the sender slowing down for a while in Cruise to learn whether a loss is its own or the path's. TLC checks the model.

What the sender decides in one step comes from `bbr3_decision_table`, a module that the fork's `TestBBR3FormalDecisionTable` writes from the sender's own steps and checks into the fork. The model holds no copy of those rules. It says which steps can run, in which order and on which inputs.

`BBR3Adaptive.tla` has two searches over the same `Next`, so that their states add up instead of multiplying:

| Configuration | Starts in | Covers |
|---|---|---|
| `BBR3Adaptive.cfg` | the fast start | the fast start, the pushes and their rollback, with no loss check |
| `BBR3AdaptiveCheck.cfg` | Cruise, with `inflight_hi` at any level | the loss check, with the pushes around it |

`EdgeEnum.cfg` runs both searches in one and prints each table row a step reads. The fork's `TestBBR3FormalDecisionCensus` accepts a row that no step reads for one of two reasons:

- No sender holds it (`bbr3Unreachable`).
- A sender holds it and the model passes it by (`bbr3Unsearched`). `TestBBR3UnsearchedRows` shows for each such row that its step leaves a sender as the step of a row that the model is asked to read.

The test fails on a row that no step reads and that neither names, and on a named row that a step does read.

The model passes rows by in two places:

- It gives `inflight_hi` three levels, and a sender also holds values between them. A cut arms only a bound above the level its push started at, so never level 1 in the model. A bound at level 1 is at or below every set `inflight_hi`, so it raises nothing. Drain credit saves only a level it raises `inflight_hi` from, so never level 3. A saved bound at level 3 is at or above every set level, so under a set `inflight_hi` it acts as none. The comparison holds at the table's levels, and rows with a saved bound at level 1 or 2 under a higher `inflight_hi` cover a saved bound that takes something back.
- It drops the growth counts once the fast start is over. A sender keeps them, and whatever brings the fast start back clears them: a reset, or an undo. Until then only a push acts on them, and a push resets them first.

## Step Rules

Sixteen of the rules under [Property and Harm](#property-and-harm) are about one step: all but the invariants `NoPauseOutsideStartup`, `LiftOnlyInSafeUp`, `TailCreditProbeBWOnly` and `CheckNeverBlocksRefill` and the liveness property `EventualStartupExit`. Each is an operator of `o`, a record of what the step did. Every step hands that record to `Judged` as its last conjunct, and `Judged` puts the names of the rules that the step broke into the variable `broken`. `InvNoRuleBroken` wants it empty, so the last state of a counterexample names them. The record is no state, so two steps that differ only in it lead to the same state.

Every step is judged, one that changes nothing included, and both searches judge all sixteen rules. A new step ends in `Judged`; TLC refuses one that leaves `broken` without a value. A new step rule goes into `Judged`.

## Size and Time

The states and depth in the table are of TLC on the model's files and the fork's `bbr3_decision_table`, and no Go code enters them. The job time of `EdgeEnum.cfg` also holds the census, which runs the fork's `TestBBR3FormalDecisionCensus`.

Measured in the lab on Linux amd64 on 4 cores, with Java 21.0.12.1, 4 TLC workers, which `model.conf` gives each of the three, TLC's coverage on for the two configurations, and a Java heap of at most 4 GB, which is Java's default on a host with 16 GB of memory. The script sets no heap limit. On a host with more memory Java's default is larger, and so may the peak be.

| Configuration | States generated | Distinct states | Depth | Job time | Peak memory |
|---|---|---|---|---|---|
| `BBR3Adaptive.cfg` | 2,455,690 | 64,300 | 29 | 1 min 38 s | 1,551 MB |
| `BBR3AdaptiveCheck.cfg` | 10,312,094 | 211,360 | 32 | 4 min 43 s | 1,550 MB |
| `EdgeEnum.cfg` | 12,767,784 | 275,660 | not printed | 5 min 09 s | 1,433 MB |

CI runs each of the three as a job of its own. The job time is that of `bash scripts/verify-formal.sh --model bbr3_adaptive --config <file>` with the TLC jar at hand. Peak memory is the largest resident size of any one Java process of the job, sampled every second. Of the search of `EdgeEnum.cfg` the script prints the state counts and no depth. With several workers TLC can report a greater depth, which differs from run to run.

## Property and Harm

| Property | Meaning | Harm when it breaks |
|---|---|---|
| `NoPauseOutsideStartup` | The fast start's pause flag is set only in Startup. | A later return to the fast start takes a round as paused when nothing was held, and leaves at once. |
| `NoDirectStartupLossExit` | Loss ends the fast start only at the end of a paused round. | One burst of random loss ends the fast start far below the path's rate. |
| `PauseEndsAtRoundEnd` | The end of a paused round ends the pause. A round without data to send resumes, and so does one whose delivery grew. A flat round ends the fast start. A resumed round can still be the last of the full-bandwidth count. | The sender holds its rate round after round. |
| `NoProbePastFeedbackBoundary` | A push that saw loss above 5 percent ends by the next end of a round of feedback. An undo that leaves a push running keeps its stop flag and window lift. | The push keeps overdriving a lossy bottleneck. |
| `LatchStopNeverCuts` | That stop leaves `inflight_hi` where the same ack's verdict put it. | The sender gives up bandwidth for loss that is within its limit. |
| `OldPacketNeverCutsOrLatches` | A packet sent before the running push never lowers `inflight_hi` and never sets the stop flag. | One push answers for the losses of the push before it. |
| `CutNeverRaisesInflightHi` | A loss cut that writes `inflight_hi` leaves it no higher than before it, and no higher than where the push started. A cut on an app-limited packet writes none, and the rule asks nothing of it. | A failed push raises the bound it failed at. |
| `CutRollbackBound` | A loss cut that writes `inflight_hi` leaves it no higher than where the push started. | A failed push keeps what it raised before it failed. |
| `EarnedFullPush` | A push is raised when the learned loss puts its full gain above BBRv3's 1.25. A raised push is a full push only when the push before it delivered more. That mark is spent by the push that takes it, and no failed push sets it. Full and small say which of two gains a push takes, not that the two differ: from 4405 to 4999 basis points of learned loss both are 2. | Full pushes into a full path, and their drops. |
| `TailCreditProbeBWOnly` | Credit for a cut push is pending only in ProbeBW. | A later drain round pays for a push that ended long ago and raises `inflight_hi`. |
| `TailRevertPreservesLowest` | A check can take back credit down to the lowest `inflight_hi` any of it started from. | A verdict of own loss takes back too little. |
| `LiftOnlyInSafeUp` | The window lift holds only in a running push whose previous push was not too high. | The lifted window outlives its push and overfills the bottleneck queue. |
| `LiftNeedsSetHi` | No lift starts while `inflight_hi` is unset, and only an undo can unset it under a running lifted push. | A push lifts its window from a bound that no loss has set. |
| `EventualStartupExit` | Under the assumptions below, the sender ends up out of the fast start for good. This is the one liveness property. | The connection keeps the fast start's high gains for as long as it lives. |
| `ConfirmedCeilingRisesOnlyOnCheckVerdict` | The confirmed loss rises above 5 percent only on a check's verdict. | One noisy sample makes the sender accept its own loss as the path's. |
| `ReaimStrictlyLowersAndResets` | A check that aims again runs on at a lower rate and forgets the old rate's windows. At the rate floor it ends. The model keeps no packet counts; the fork's `TestBBR3CheckVerdict` holds that they start over. | The check judges the same figures again, or never ends. |
| `CohortIsolation` | A window sent at another rate changes nothing in the check. The model tracks which rate a window belongs to, not its packet counts. | A verdict mixes two rates. |
| `OwnLossClampAndRevertOnly` | A verdict of own loss takes `inflight_hi` down to where pending credit started, and no other step of the check moves it. An undo can. | The sender gives up bandwidth that no verdict found too much. |
| `UnfinishedCheckSafeAndCruiseOnly` | A verdict comes only in Cruise with no push being judged, and an undecided check changes nothing. | A verdict on a rate the sender is not sending at. |
| `CheckNeverBlocksRefill` | A running check never disables the next push. | A check that does not end stops all probing. |
| `CheckResumeAndClear` | ProbeRTT, an idle restart, an undo and an app-limited window of the check end it. So does a spurious loss of a packet the check was decided on: one numbered within the newest sample when the check started or, once it has aimed again, within the windows that made it do so, or one within the usable windows it has counted since. Any other spurious loss ends it only by completing an undo. The model lets that event come at any time; which packet counts is the sender's code. The 64th unusable (app-limited or queued) window in a row ends it and forgets the learned loss, also when it is a queued one. An earlier queued window leaves it running. A check runs only in ProbeBW. | A verdict on figures from before the interruption. |

No property says that a check ends: interruptions that keep coming can end every check before its verdict.

Two rules only restate the model's own steps, so the search over all orders adds nothing to them:

- `LatchStopNeverCuts` restates the stop, which writes `hi'` and the record's `hiJudged` from one value. The promise rests on the fork's `TestBBR3FormalDecisionTable`: for one ack in cycle Up or Down, over every input, it compares the sender's `inflight_hi` with what the tables give, and `StopEffect` has no column for it, so a stop that moved it fails the test.
- `CheckNeverBlocksRefill` restates the guard of `ToRefill`. The promise rests on `checkTimeToProbeBw` in `bbr3_sender.go`, which does not read whether a check runs. `TestBBR3CheckEnds` in the fork starts a due push through `checkTimeToProbeBw` while a check runs.

Some single clauses of other rules hold by the model's own steps and not by a table row, so the search adds nothing to them either: a push start spends the mark for a full push (`EarnedFullPush`) and, under a running check, keeps the saved bound (`TailRevertPreservesLowest`); a verdict comes only in Cruise with no push being judged (`UnfinishedCheckSafeAndCruiseOnly`); the 64th unusable window clears the learned loss (`CheckResumeAndClear`); no window of another rate lowers the learned loss (`CohortIsolation`); and ProbeRTT, an idle restart and a spurious loss leave `inflight_hi` where it was (`OwnLossClampAndRevertOnly`).

## Tool and Command

TLC v1.7.4: `scripts/verify-formal.sh` pins the jar by size and sha256, downloads it and runs it, for this model on 4 workers. Liveness is checked once, after the whole state space is built (`-lncheck final`). `model.conf` tells the script what to run.

```sh
bash scripts/verify-formal.sh --model bbr3_adaptive
```

Run it from the repository root. It runs both configurations, checks the steps each must and must not take, and then runs `EdgeEnum.cfg` and the census. `--config` with one of the three files runs that part alone, as each CI job does. TLC needs Java 11 or newer, and `go` locates the fork.

| Exit | Meaning |
|---|---|
| 0 | The fingerprint matches, TLC found no error and the census passed. |
| 1 | The census did not pass. |
| 2 | A fault of the script or of `model.conf`, or a step missing or present against it. |
| 3 | A covered file changed since the recorded fingerprint. TLC does not run. |
| 12, 13 | TLC found an invariant violation (12) or a property violation (13). |

## Bounds

- One sender on one path. A second sender is not modeled: a sender's decisions read its own state.
- Rates are three levels, 0 to 2 (`MaxBwLevel`). Only a higher level counts as growth. More levels are not checked.
- `inflight_hi` is 1, 2, 3 or unset; the flight of a judged packet is 1, 2 or 3.
- Loss is one of three classes: at most 5 percent, above 5 percent and within the limit in force, above the limit.
- The confirmed loss is at most or above 5 percent. The learned loss is none, at most 5 percent or above.
- No bound on the number of pushes, checks, undos, ProbeRTT visits, recovery episodes or rounds. State that nothing reads is reset.

Every state has a step (ProbeRTT can be entered or left), so TLC's deadlock check stays on with no added terminal step.

## Assumptions

`EventualStartupExit` holds under four conditions. The specification is `BaseInit /\ [][Next]_vars /\ WF_vars(ExitProbeRTT) /\ SF_vars(StartupFullRound)`, the bounds give the third, and the property's premise is the fourth.

1. **Each ProbeRTT visit ends** (`WF_vars(ExitProbeRTT)`). The sender leaves ProbeRTT 200 ms after its flight is down to the ProbeRTT window, once a round has also completed (`bbr3_sender.go:629-642`, `:601-608`). A send that restarts an app-limited sender from idle needs no completed round (`:1501-1502`). This fails only if acks stop arriving, which is a stalled or timed-out connection.
2. **Full rounds keep completing while the sender is in Startup** (`SF_vars(StartupFullRound)`). An app-limited round does not count (`bbr3_sender.go:1194-1195`), so the sender stays in the fast start on purpose while the application is idle or app-limited. This also fails on a path whose round trip exceeds the ProbeRTT window of 10 s, where ProbeRTT starts before every full round. Weak fairness would not do: entering ProbeRTT disables a full round each time.
3. **The delivery rate has a ceiling and is at least 4 bytes per second** (`MaxBwLevel`). A round counts as growth when delivery rose by a quarter (`bbr3_sender.go:1197-1198`). This fails while the path's capacity really does grow by a quarter every round. Below 4 bytes per second the integer threshold equals the rate itself, so every round counts as growth.
4. **False loss alarms stop** (`<>[][~(undoHi # 0 /\ undoHi' = 0)]_vars`: from some point on, no step is an undo, the one step that clears `undoHi`). Every undo restarts the full-bandwidth count, and undoing a loss exit puts the sender back into the fast start (`bbr3_sender.go:1326-1368`). This fails under lasting severe reordering, where every packet declared lost in a recovery episode arrives after all, every one or two round trips.

## Modeled as the Code Does It

The table gives what each step does. These parts are the model's own:

- **One fast-start ack** is one step: the loss check at a loss-round start, then the full-bandwidth count, then the move to Drain.
- **The loss check.** The figures of a window are free: any verdict, from any window. One step stands for the three places the sender decides from (a retired window, the entry into Cruise and the end of a drain round), so a verdict can come in any Cruise state with no push being judged.
- **What the table holds fixed.** `CheckStep` is read at `inflight_hi` 3, and from no confirmed loss except for a falling sample. The model applies a level the table gives as an upper bound on `inflight_hi`, and lets a verdict that does not raise the confirmed loss keep it or drop it. A line verdict that settles at or below 5 percent is not modeled.
- **Drain credit.** The sender scales the credit up by the headroom that Cruise keeps free below `inflight_hi`. The table holds levels, not bytes, so the fork's test reads it with a round trip and a rate whose credit is a whole level at any headroom (`bbr3CreditTables`).
- **ProbeRTT.** The fast start's loss check does not run there, but the full-bandwidth count still sees acks of data sent before.
- **Ack phase.** The table has no row for the Refilling phase, which does not move at a round start. Its rows for cycle Down stand for every cycle other than Up, and for Drain and ProbeRTT after the fast start. Only ProbeBW refills after a stop for the previous push's loss, so elsewhere the model reads the row without that stop.
- **`inflight_hi`.** A push that is not too high also raises it with what it delivers (`probeInflightHiUpward`), to any higher level. A loss exit sets it. An undo raises it back to the saved level.
- **An unset `inflight_hi` under a lifted push.** An undo of the recovery episode in which `inflight_hi` was first set unsets it again and leaves a running push in place (`undoCwnd`). `boundCwndForInflightModel` then takes the larger of unset and the lifted bound, so the lift adds nothing to the window.
- **Moves that depend on time and flight** are free: Drain to ProbeBW, Down to Cruise, and Down or Cruise to Refill.
- **Inputs that come from rates, round trips and windows** are free: the delivery sample, app-limited rounds, the number of loss events, the queue test, flight or window at `inflight_hi`, the plateau sign, and whether a lost or acked packet is older than the push.

## Out of Scope

- Speed, loss rates and queue drops. Only measurements on real or emulated paths show those.
- The push gain and loss limit that follow from the learned loss. `TestBBR3DerivedProbePolicyExhaustive` in the fork tries every value.
- Which verdict a set of figures gives, and how windows add up to samples. The fork's `TestBBR3CheckVerdict` and its neighbours cover those.
- Pacing, the congestion window, the lower bounds and the max-bandwidth filter. `LiftOnlyInSafeUp` is about the lifted bound.
- Fixed loss limits. The model is the automatic limit.
- That the table matches the sender. The fork's test compares the two, over more inputs than the table's columns, and fails on a difference.

## Covered Code

`scripts/verify-formal.sh` reads this section: every backticked path below is a covered file. All three come from the fork module that `go list -m -f '{{.Dir}}' github.com/quic-go/quic-go` names, so the check follows this repository's pin of the fork, or the replace in `go.mod` that a check of a fork candidate sets:

- `github.com/quic-go/quic-go/internal/congestion/bbr3_sender.go`
- `github.com/quic-go/quic-go/internal/congestion/bbr3_adaptive.go`
- `github.com/quic-go/quic-go/internal/congestion/testdata/bbr3_decision_table.tla`

Lines in this table are in `bbr3_sender.go` unless they name `bbr3_adaptive.go`.

| Model step | Code |
|---|---|
| `StartupFullRound`, `StartupAppLimitedRound`, `StartupLossOnlyRound`, `StartupPlainAck` | `updateModel :1233-1244`: `checkLossTooHighInStartup :1149-1184` (`startupGrew`, `bbr3_adaptive.go:338-345`; `startupLossPause :352-363` and `endStartupPause :367-374` there; `exitStartupForLoss :1186-1191`), then `checkFullBwReached :1193-1213`, then `checkDrain :1216-1220`. A loss round starts in `updateLatestDeliverySignals :870-881` |
| `ProbeRTTRound` | `checkFullBwReached :1193-1213` in mode ProbeRTT; the loss check returns at `:1160-1161` |
| `EnterProbeRTT` | `updateMinRTT :622-628`, `setMode :1709-1728` |
| `ExitProbeRTT` | `checkProbeRTTDone :601-608` (from `updateMinRTT :640` and, after idle, `OnPacketSent :1501-1502`), `exitProbeRTT :1138-1147` |
| `RecoveryStart` | `OnCongestionEvent :1600-1639`, `pktMarkedLost :1300-1303`, `saveForLaterUndo :1290-1297` |
| `RecoveryEnd` | `OnPacketAcked :1576-1578`, `flushAck :1401-1406` |
| `Undo` | `OnSpuriousLoss :1649-1677`, `undoCwnd :1326-1368` |
| `DrainDone` | `checkDrain :1221-1230`, `startBwProbeDown :960-970` |
| `DownToCruise` | `updateCyclePhase :1128-1134`, `startBwProbeCruise :972-979` |
| `ToRefill` | `checkTimeToProbeBw :1064-1070`, `startBwProbeRefill :923-934` |
| `ProbeAck` | `updateCyclePhase :1079-1136`: `adaptUpperBounds :1009-1062` (`payDrainCredit`, `bbr3_adaptive.go:936-955`; `judgePush :894-898` there; `handleInflightTooHigh :981-1007`, `isInflightTooHigh :761-775`, `probeInflightHiUpward :746-759`), then `startBwProbeUp :936-958` (`armPush`, `bbr3_adaptive.go:846-867`) or the stop of the running push and `startBwProbeDown :960-970` |
| `MarkedLoss` | `pktMarkedLost :1299-1324` |
| `CheckWindow` | `bbr3_adaptive.go`: `retire :505-536`, `retireCheckWindow :540-561`, `countUnfit :565-575`, `judgeSamples :603-628`, `startCheck :641-658`, `decideCheck :663-697`, `reaimCheck :701-720`, `ownLossVerdict :725-746`, `lineLossVerdict :750-760` |
| `CheckIdle` | `OnPacketSent :1492-1497` |
| `CheckSpurious` | `spurious`, `bbr3_adaptive.go:794-827` |

`EnterProbeRTT` and `Undo` also end a check (`setMode :1717-1719`, `undoCwnd :1328-1331`).

## Fingerprint

The fingerprint is the sha256 of a manifest with one line per covered file, `<sha256>  <name>`, sorted by name with `LC_ALL=C`. `bash scripts/verify-formal.sh --model bbr3_adaptive --fingerprint` prints the manifest and the line to record.

Fingerprint: d252a458d683488e0c36f7b45ac7b20d0e9cc9047ed8155e57f09b7394c31b01

## Resync

A fingerprint mismatch means covered code changed after the model was last checked against it. Resync before the next verification, and edit only the model and this file:

1. Find the last resync with the `git log` command that the mismatch prints, and read every change to the covered files since it in the fork. A changed table changes what the model does; a changed `bbr3_sender.go` or `bbr3_adaptive.go` can add a step, an order or an input that the model lacks. Confirm "no effect" against the model, not the commit message.
2. Update the model and the Covered Code table from the code, then run `bash scripts/verify-formal.sh --model bbr3_adaptive --fingerprint`.
3. Run the check. Replay a counterexample against the code step by step; a step the code cannot take means the model is wrong.
4. Record the new fingerprint here, in the same commit as the code and model changes.
