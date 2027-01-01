---------------------------- MODULE BBR3Adaptive ----------------------------
(***************************************************************************)
(* The decisions of the fork's adaptive BBRv3 sender: when the fast start  *)
(* ends, when a push for more bandwidth stops, what a cut does to          *)
(* inflight_hi and what of it comes back, and what the loss check does.     *)
(* README.md maps every step to its code.                                  *)
(*                                                                         *)
(* What the sender decides in a step comes from the decision table, which  *)
(* the fork's test writes from the sender's own steps.  This module says   *)
(* which steps can run, in which order, on which inputs.                   *)
(*                                                                         *)
(* checkMode picks one of two searches over the same Next and never        *)
(* changes: the fast start and the pushes with no loss check, or the loss  *)
(* check and the pushes from Cruise on.                                    *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

D == INSTANCE bbr3_decision_table

MaxBwLevel == 2

Inf == D!InfHi
FiniteHi == 1 .. 3
Levels == FiniteHi \cup {Inf}
Losses == {"low", "mid", "high"}

(* Called once a step is bound to happen, with each table row it read.  The *)
(* census (BBR3AdaptiveEdges.tla) replaces it with one that prints the row. *)
RecordKey(tbl, key) == TRUE
Record(tbl, keys) == \A key \in keys : RecordKey(tbl, key)

VARIABLES
    checkMode,
    mode, cycle,            \* cycle is "-" outside ProbeBW
    reached,                \* fullBwReached
    paused,                 \* startupPaused
    ref, fullBw, cnt,       \* startupBwRef, fullBw, fullBwCnt; all 0 once reached
    recovery,               \* caState = b3CARecovery
    undo, undoHi,           \* undoState, undoInflightHi (0: no episode to undo)
    ackPhase,
    pushed,                 \* a push has started
    samples,                \* bwProbeSamples
    hi,                     \* inflightHi
    prevHigh, risky,        \* prevProbeTooHigh, stoppedRiskyProbe
    lossStop, lifted,       \* probeLossStop, probeCwndCap # 0
    judged,                 \* probeEvaluated; TRUE before the first push
    failed,                 \* probeFailed; FALSE once judged
    nextFull,               \* nextPushFull
    startHi,                \* probeStartHi; Inf while ~samples, when no cut can read it
    tail,                   \* tailBound; Inf: no credit pending
    revert,                 \* tailRevertHi; Inf: nothing to take back
    chk, chkGrew,           \* chkActive, chkGrew (FALSE without a check)
    confirmed,              \* confirmedP is above 5 percent
    live,                   \* liveBP: 0 none learned, 1 up to 5 percent, 2 above
    broken                  \* the step rules that the last step broke

startupVars == <<reached, paused, ref, fullBw, cnt>>
episodeVars == <<recovery, undo, undoHi>>
cycleVars == <<cycle, ackPhase, pushed, samples, prevHigh, risky, lossStop, lifted>>
pushVars == <<judged, failed, nextFull, startHi, tail, revert>>
checkVars == <<chk, chkGrew, confirmed, live>>

vars == <<checkMode, mode, startupVars, episodeVars, cycleVars, hi, pushVars, checkVars, broken>>

(* What a step did, for the step rules.  It is no state: a step hands it to *)
(* Judged.  NoObs is a step that did none of it.                           *)
NoObs == [round |-> "-", lossExit |-> FALSE, countExits |-> FALSE, old |-> FALSE,
          cutWrite |-> FALSE, boundary |-> FALSE, latched |-> FALSE, stop |-> "none",
          hiJudged |-> 0, undone |-> FALSE, push |-> "-", credit |-> FALSE,
          chk |-> "-", lowered |-> FALSE, advanced |-> FALSE]

(***************************************************************************)
(* Table lookups.  A table is a set of rows whose first n columns are the   *)
(* inputs.  A column may say "keep": TLC cannot compare that string with a  *)
(* number or a boolean, so the test goes through ToString.  An input that a *)
(* step does not read is FALSE, 0 or "-" in the key, as in the table.       *)
(***************************************************************************)
Index(T, n) == [k \in {SubSeq(r, 1, n) : r \in T} |-> CHOOSE r \in T : SubSeq(r, 1, n) = k]
Keep(v, cur) == IF ToString(v) = ToString("keep") THEN cur ELSE v

GrowthT == Index(D!Growth, 2)
LossT == Index(D!LossRound, 7)
PlateauT == Index(D!Plateau, 6)
ExitModeT == Index(D!ExitMode, 1)
EnterT == Index(D!EnterProbeRTT, 5)
ExitT == Index(D!ExitProbeRTT, 4)
UndoT == Index(D!Undo, 7)
PhaseT == Index(D!Phase, 5)
JudgeT == Index(D!Judge, 4)
MarkedT == Index(D!MarkedLoss, 4)
HiT == Index(D!HiAfter, 5)
CreditT == Index(D!CreditArm, 5)
TailT == Index(D!TailCredit, 7)
CutT == Index(D!CutEffect, 1)
StopT == Index(D!Stop, 7)
StopEffectT == Index(D!StopEffect, 1)
StartT == Index(D!ProbeStart, 2)
RefillRow == CHOOSE r \in D!RefillEffect : TRUE
PushT == Index(D!PushPromote, 7)
CheckT == Index(D!CheckStep, 10)

Canon(r, v) == IF r THEN 0 ELSE v
Max(a, b) == IF a >= b THEN a ELSE b
Min(a, b) == IF a <= b THEN a ELSE b

Init ==
    /\ mode = IF checkMode THEN "ProbeBW" ELSE "Startup"
    /\ cycle = IF checkMode THEN "Cruise" ELSE "-"
    /\ reached = checkMode
    /\ hi \in (IF checkMode THEN Levels ELSE {Inf})
    /\ paused = FALSE /\ ref = 0 /\ fullBw = 0 /\ cnt = 0 /\ recovery = FALSE
    /\ undo = "None" /\ undoHi = 0
    /\ ackPhase = "Init" /\ pushed = FALSE /\ samples = FALSE
    /\ prevHigh = FALSE /\ risky = FALSE /\ lossStop = FALSE /\ lifted = FALSE
    /\ judged = TRUE /\ failed = FALSE /\ nextFull = FALSE /\ startHi = Inf
    /\ tail = Inf /\ revert = Inf
    /\ chk = FALSE /\ chkGrew = FALSE /\ confirmed = FALSE /\ live = 0
    /\ broken = {}

BaseInit == checkMode = FALSE /\ Init
CheckInit == checkMode = TRUE /\ Init

-----------------------------------------------------------------------------
(* The step rules.  Each is about one step: o is what the step did, and a   *)
(* primed variable is its value after the step.  Judged is the last         *)
(* conjunct of every step, when every variable has its next value, and it   *)
(* judges a step that changes nothing too.  It names the rules that the     *)
(* step broke in broken, which InvNoRuleBroken wants empty.                 *)

NoDirectStartupLossExit(o) == o.lossExit => paused

(* The full-bandwidth count runs after the loss check in the same ack, so a   *)
(* round that resumed for growth can still be the count's last.               *)
PauseEndsAtRoundEnd(o) ==
    (paused /\ o.round # "-") =>
        /\ ~paused'
        /\ o.round = "appLimited" => ~reached'
        /\ o.round = "grew" => (~o.lossExit /\ (reached' => o.countExits))
        /\ o.round = "flat" => (o.lossExit /\ reached')

NoProbePastFeedbackBoundary(o) ==
    /\ (o.boundary /\ (lossStop \/ o.latched)) => cycle' # "Up"
    /\ (o.undone /\ cycle = "Up" /\ cycle' = "Up") =>
         (lossStop' = lossStop /\ lifted' = lifted)

(* The stop leaves inflight_hi where this ack's verdict put it. *)
LatchStopNeverCuts(o) == o.stop = "loss_over_floor" => hi' = o.hiJudged

OldPacketNeverCutsOrLatches(o) == o.old => (hi' >= hi /\ (lossStop' => lossStop))

(* A cut that writes inflight_hi never raises it, and takes it back to where *)
(* the push found it.                                                        *)
CutNeverRaisesInflightHi(o) == o.cutWrite => hi' <= Min(hi, startHi)
CutRollbackBound(o) == o.cutWrite => hi' <= startHi

(* An undo can unset inflight_hi under a running lifted push; the window    *)
(* then has no inflight_hi bound and the lift adds nothing to it.  No lift  *)
(* starts on an unset inflight_hi and nothing but an undo unsets it under   *)
(* one.                                                                     *)
LiftNeedsSetHi(o) == (lifted' /\ hi' = Inf) => (lifted /\ (hi = Inf \/ o.undone))

(* A raised push is a full push only when the push before it earned it.    *)
EarnedFullPush(o) ==
    /\ o.push # "fullUnearned"
    /\ o.push # "-" => ~nextFull'
    /\ (nextFull' /\ ~nextFull) => ~failed

(* What a check would take back is the lowest inflight_hi a credit started from. *)
TailRevertPreservesLowest(o) ==
    /\ o.credit => revert' = Min(revert, hi)
    /\ (o.push # "-" /\ chk) => revert' = revert

ConfirmedCeilingRisesOnlyOnCheckVerdict(o) ==
    /\ (confirmed' /\ ~confirmed) => o.chk \in {"own", "line"}
    /\ live' = 2 => confirmed'

ReaimStrictlyLowersAndResets(o) ==
    /\ o.chk = "reaim" => (chk' /\ o.lowered /\ o.advanced)
    /\ o.chk = "floor" => ~chk'

(* A window of another rate changes nothing in the check. *)
CohortIsolation(o) ==
    o.chk \in {"stale", "before"} =>
        /\ ~o.advanced
        /\ UNCHANGED <<checkVars, hi, revert>>

OwnLossClampAndRevertOnly(o) ==
    /\ o.chk = "own" => (hi' = Min(hi, revert) /\ revert' = Inf)
    /\ o.chk \notin {"-", "own", "undo"} => hi' = hi

UnfinishedCheckSafeAndCruiseOnly(o) ==
    /\ o.chk \in {"own", "line", "reaim", "floor", "invalid"} =>
         (mode = "ProbeBW" /\ cycle = "Cruise" /\ ~samples)
    /\ o.chk = "open" => (chk' /\ UNCHANGED <<hi, revert, confirmed>>)

CheckResumeAndClear(o) ==
    /\ o.chk \in {"probeRTT", "idle", "undo", "spurious", "interrupt", "reset"} => ~chk'
    /\ o.chk = "queued" => (chk' = chk /\ ~o.advanced)
    /\ o.chk = "reset" => (~confirmed' /\ live' = 0)
    /\ chk' => mode' = "ProbeBW"

Judged(o) ==
    broken' =
        (IF NoDirectStartupLossExit(o) THEN {} ELSE {"NoDirectStartupLossExit"})
        \cup (IF PauseEndsAtRoundEnd(o) THEN {} ELSE {"PauseEndsAtRoundEnd"})
        \cup (IF NoProbePastFeedbackBoundary(o) THEN {} ELSE {"NoProbePastFeedbackBoundary"})
        \cup (IF LatchStopNeverCuts(o) THEN {} ELSE {"LatchStopNeverCuts"})
        \cup (IF OldPacketNeverCutsOrLatches(o) THEN {} ELSE {"OldPacketNeverCutsOrLatches"})
        \cup (IF CutNeverRaisesInflightHi(o) THEN {} ELSE {"CutNeverRaisesInflightHi"})
        \cup (IF CutRollbackBound(o) THEN {} ELSE {"CutRollbackBound"})
        \cup (IF LiftNeedsSetHi(o) THEN {} ELSE {"LiftNeedsSetHi"})
        \cup (IF EarnedFullPush(o) THEN {} ELSE {"EarnedFullPush"})
        \cup (IF TailRevertPreservesLowest(o) THEN {} ELSE {"TailRevertPreservesLowest"})
        \cup (IF ConfirmedCeilingRisesOnlyOnCheckVerdict(o)
              THEN {} ELSE {"ConfirmedCeilingRisesOnlyOnCheckVerdict"})
        \cup (IF ReaimStrictlyLowersAndResets(o) THEN {} ELSE {"ReaimStrictlyLowersAndResets"})
        \cup (IF CohortIsolation(o) THEN {} ELSE {"CohortIsolation"})
        \cup (IF OwnLossClampAndRevertOnly(o) THEN {} ELSE {"OwnLossClampAndRevertOnly"})
        \cup (IF UnfinishedCheckSafeAndCruiseOnly(o)
              THEN {} ELSE {"UnfinishedCheckSafeAndCruiseOnly"})
        \cup (IF CheckResumeAndClear(o) THEN {} ELSE {"CheckResumeAndClear"})

-----------------------------------------------------------------------------
(* The fast start. *)

LossKeys(grew, app) ==
    {<<paused, recovery, many, over, queued, grew, app>> : many, over, queued \in BOOLEAN}

(* What the loss check can decide at a loss-round end: <<paused, exit, undo>>. *)
LossOutcomes(grew, app) ==
    {LET r == LossT[<<paused, recovery, many, over, queued, grew, app>>]
     IN <<Keep(r[8], paused), Keep(r[9], FALSE), Keep(r[10], undo)>>
       : many \in BOOLEAN, over \in BOOLEAN, queued \in BOOLEAN}

(* One ack in mode Startup: the loss check at a loss-round start (lr), then the *)
(* full-bandwidth count, then the move out of Startup.  The four steps below   *)
(* each carry the guard, so that TLC's coverage lists them by name.  A round   *)
(* without a rate sample shows 0 as its latest rate.                           *)
InStartup == mode = "Startup" /\ ~reached

StartupStep(lr, roundStart, app, sample) ==
    /\ \E latest \in (IF lr THEN {0} \cup (sample .. MaxBwLevel) ELSE {sample}) :
         LET g == GrowthT[<<ref, latest>>]
             grew == lr /\ g[3]
         IN \E out \in (IF lr THEN LossOutcomes(grew, app) ELSE {<<paused, FALSE, undo>>}) :
              LET pk == <<fullBw, cnt, out[1], sample, roundStart, app>>
                  f == PlateauT[pk]
                  lossExit == out[2]
                  r == lossExit \/ f[10]
              IN /\ reached' = r
                 /\ ref' = Canon(r, IF lr THEN Keep(g[4], ref) ELSE ref)
                 /\ fullBw' = Canon(r, Keep(f[7], fullBw))
                 /\ cnt' = Canon(r, Keep(f[8], cnt))
                 /\ paused' = Keep(f[9], out[1])
                 /\ mode' = IF r THEN Keep(ExitModeT[<<mode>>][2], mode) ELSE mode
                 /\ undo' = out[3]
                 \* A loss exit sets a finite inflight_hi.
                 /\ hi' \in (IF lossExit THEN FiniteHi ELSE {hi})
                 /\ lr => RecordKey("Growth", <<ref, latest>>)
                 /\ lr => Record("LossRound", LossKeys(grew, app))
                 /\ RecordKey("Plateau", pk)
                 /\ r => RecordKey("ExitMode", <<mode>>)
                 /\ UNCHANGED <<checkMode, recovery, undoHi, cycleVars, pushVars, checkVars>>
                 /\ Judged([NoObs EXCEPT
                              !.round = IF ~lr THEN "-"
                                        ELSE IF app THEN "appLimited"
                                        ELSE IF grew THEN "grew" ELSE "flat",
                              !.lossExit = lossExit,
                              !.countExits = f[10]])

(* An ack that ends a round of data the application did not limit. *)
StartupFullRound ==
    /\ InStartup
    /\ \E lr \in BOOLEAN, sample \in 1 .. MaxBwLevel : StartupStep(lr, TRUE, FALSE, sample)

StartupAppLimitedRound ==
    /\ InStartup
    /\ \E lr, roundStart \in BOOLEAN, sample \in 1 .. MaxBwLevel :
         StartupStep(lr, roundStart, TRUE, sample)

(* A loss-round boundary between two round-trip boundaries. *)
StartupLossOnlyRound ==
    /\ InStartup
    /\ \E sample \in 1 .. MaxBwLevel : StartupStep(TRUE, FALSE, FALSE, sample)

(* An ack that ends no round: a higher sample still raises fullBw. *)
StartupPlainAck ==
    /\ InStartup
    /\ \E sample \in 1 .. MaxBwLevel : StartupStep(FALSE, FALSE, FALSE, sample)

(* In ProbeRTT the loss check does not run; the count still sees acks of data *)
(* sent before it.                                                            *)
ProbeRTTRound ==
    /\ mode = "ProbeRTT" /\ ~reached
    /\ \E roundStart, app \in BOOLEAN, sample \in 1 .. MaxBwLevel :
         LET pk == <<fullBw, cnt, paused, sample, roundStart, app>>
             f == PlateauT[pk]
             r == f[10]
         IN /\ reached' = r
            /\ fullBw' = Canon(r, Keep(f[7], fullBw))
            /\ cnt' = Canon(r, Keep(f[8], cnt))
            /\ ref' = Canon(r, ref)
            /\ paused' = Keep(f[9], paused)
            /\ mode' = IF r THEN Keep(ExitModeT[<<mode>>][2], mode) ELSE mode
            /\ RecordKey("Plateau", pk)
            /\ r => RecordKey("ExitMode", <<mode>>)
    /\ UNCHANGED <<checkMode, episodeVars, hi, cycleVars, pushVars, checkVars>>
    /\ Judged(NoObs)

-----------------------------------------------------------------------------
(* The loss check's events.  An event ends a running check. *)

EventKey(event) == <<chk, "-", event, FALSE, FALSE, FALSE, FALSE, "-", FALSE, 0>>

CheckEnds(event) ==
    LET r == CheckT[EventKey(event)]
    IN /\ chk' = r[11]
       /\ chkGrew' = (chk' /\ chkGrew)
       /\ confirmed' = (confirmed \/ r[14])

(* tailBound after the sender moves to a mode outside ProbeBW. *)
LeaveKey(m) == <<m, tail # Inf, FALSE, 0, 0, 0, 0>>

-----------------------------------------------------------------------------
(* ProbeRTT. *)

EnterProbeRTT ==
    /\ mode # "ProbeRTT"
    /\ LET k == <<mode, cycle, paused, lossStop, lifted>>
           r == EnterT[k]
       IN /\ mode' = Keep(r[6], mode)
          /\ paused' = Keep(r[7], paused)
          /\ lossStop' = Keep(r[8], lossStop)
          /\ lifted' = Keep(r[9], lifted)
          /\ ackPhase' = Keep(r[10], ackPhase)
          /\ RecordKey("EnterProbeRTT", k)
    /\ cycle' = "-"
    /\ tail' = TailT[LeaveKey("ProbeRTT")][9]
    /\ CheckEnds("probeRTT")
    /\ RecordKey("TailCredit", LeaveKey("ProbeRTT"))
    /\ RecordKey("CheckStep", EventKey("probeRTT"))
    /\ UNCHANGED <<checkMode, reached, ref, fullBw, cnt, episodeVars, pushed, samples, hi,
                   prevHigh, risky, judged, failed, nextFull, startHi, revert, live>>
    /\ Judged([NoObs EXCEPT !.chk = "probeRTT"])

ExitProbeRTT ==
    /\ mode = "ProbeRTT"
    /\ LET k == <<reached, fullBw, cnt, ref>>
           r == ExitT[k]
       IN /\ mode' = Keep(r[5], mode)
          /\ cycle' = IF mode' = "ProbeBW" THEN r[6] ELSE "-"
          /\ fullBw' = Keep(r[7], fullBw)
          /\ cnt' = Keep(r[8], cnt)
          /\ ref' = Keep(r[9], ref)
          /\ paused' = Keep(r[10], paused)
          /\ ackPhase' = Keep(r[11], ackPhase)
          /\ RecordKey("ExitProbeRTT", k)
    /\ UNCHANGED <<checkMode, reached, episodeVars, pushed, samples, hi, prevHigh, risky,
                   lossStop, lifted, pushVars, checkVars>>
    /\ Judged(NoObs)

-----------------------------------------------------------------------------
(* Recovery episodes and their undo. *)

(* The first loss of an episode saves what an undo restores. *)
RecoveryStart ==
    /\ ~recovery
    /\ recovery' = TRUE
    /\ undo' = D!RecoveryStartUndo
    /\ undoHi' = hi
    /\ UNCHANGED <<checkMode, mode, startupVars, cycleVars, hi, pushVars, checkVars>>
    /\ Judged(NoObs)

RecoveryEnd ==
    /\ recovery
    /\ recovery' = FALSE
    /\ UNCHANGED <<checkMode, mode, startupVars, undo, undoHi, cycleVars, hi, pushVars, checkVars>>
    /\ Judged(NoObs)

(* Every loss of the last episode turned out to be false. *)
Undo ==
    /\ undoHi # 0
    /\ LET k == <<mode, cycle, reached, paused, undo, lossStop, lifted>>
           r == UndoT[k]
           \* A row that moves the ack phase to Refilling is an undo that refills.
           refills == r[15] = RefillRow[1]
           toStartup == Keep(r[8], mode) = "Startup" /\ mode # "Startup"
       IN /\ mode' = Keep(r[8], mode)
          /\ cycle' = IF mode' = "ProbeBW" THEN Keep(r[9], cycle) ELSE "-"
          /\ reached' = Keep(r[10], reached)
          /\ paused' = Keep(r[11], paused)
          /\ ref' = IF r[12] THEN 0 ELSE ref
          /\ fullBw' = Canon(reached', Keep(r[13], fullBw))
          /\ cnt' = Canon(reached', Keep(r[14], cnt))
          /\ ackPhase' = Keep(r[15], ackPhase)
          /\ lossStop' = Keep(r[16], lossStop)
          /\ lifted' = Keep(r[17], lifted)
          /\ risky' = IF refills THEN Keep(RefillRow[2], risky) ELSE risky
          /\ tail' = IF toStartup THEN TailT[LeaveKey("Startup")][9]
                     ELSE IF refills THEN Inf ELSE tail
          /\ RecordKey("Undo", k)
          /\ refills => RecordKey("RefillEffect", <<>>)
          /\ toStartup => RecordKey("TailCredit", LeaveKey("Startup"))
    /\ hi' = Max(hi, undoHi)
    /\ undo' = "None" /\ undoHi' = 0
    /\ CheckEnds("undo")
    /\ RecordKey("CheckStep", EventKey("undo"))
    /\ UNCHANGED <<checkMode, recovery, pushed, samples, prevHigh, judged, failed, nextFull,
                   startHi, revert, live>>
    /\ Judged([NoObs EXCEPT !.undone = TRUE, !.chk = "undo"])

-----------------------------------------------------------------------------
(* The push for more bandwidth, and the drain round after it. *)

(* The learned loss: in a check search what the check has learned, and        *)
(* otherwise either.                                                          *)
Raised == IF checkMode THEN {live > 0} ELSE BOOLEAN

(* PushPromote's key: what judging the latest push and starting one read.     *)
(* f is probeFailed; valid and grew say what its acks showed.                 *)
PushKey(f, valid, grew, raised) ==
    IF judged /\ nextFull THEN <<FALSE, FALSE, FALSE, FALSE, TRUE, FALSE, FALSE>>
    ELSE IF judged \/ (~f /\ ~valid) THEN <<FALSE, FALSE, FALSE, FALSE, FALSE, FALSE, raised>>
    ELSE IF f THEN <<TRUE, FALSE, FALSE, FALSE, FALSE, FALSE, raised>>
    ELSE IF ~grew THEN <<FALSE, TRUE, FALSE, FALSE, FALSE, FALSE, raised>>
    ELSE <<FALSE, TRUE, TRUE, chk, FALSE, FALSE, FALSE>>

PushKeys(f) ==
    {PushKey(f, valid, grew, raised) : valid \in BOOLEAN, grew \in BOOLEAN, raised \in Raised}

(* A push start: <<earned, chkGrew set, paced as a full push, raised>>.    *)
PushStarts(f) ==
    {LET r == PushT[PushKey(f, valid, grew, raised)]
     IN <<r[8], r[9], r[10], raised>> : valid \in BOOLEAN, grew \in BOOLEAN, raised \in Raised}

PushLabel(s) ==
    IF ~s[3] THEN "small"
    ELSE IF ~s[4] THEN "fullClean"
    ELSE IF s[1] THEN "fullEarned" ELSE "fullUnearned"

(* The drain round's end: what the credit gives back, and the push's judgment. *)
TailKeys ==
    IF tail = Inf THEN {LeaveKey("ProbeBW")}
    ELSE {<<"ProbeBW", TRUE, FALSE, 0, 0, 0, 0>>}
         \cup {<<"ProbeBW", TRUE, TRUE, hi, tail, credit, revert>> : credit \in FiniteHi}

JudgeOutcomes ==
    IF judged THEN {<<nextFull, FALSE>>}
    ELSE {<<PushT[k][8], PushT[k][9]>> : k \in PushKeys(failed)}

NoDrain ==
    [hi |-> hi, tail |-> tail, revert |-> revert, judged |-> judged,
     nextFull |-> nextFull, grew |-> FALSE, credit |-> FALSE]

DrainOutcomes ==
    {[hi |-> Keep(t[8], hi),
      tail |-> t[9],
      revert |-> Keep(t[10], revert),
      judged |-> TRUE,
      nextFull |-> j[1],
      grew |-> j[2],
      credit |-> Keep(t[8], hi) # hi]
       : t \in {TailT[k] : k \in TailKeys}, j \in JudgeOutcomes}

RecordDrain ==
    /\ Record("TailCredit", TailKeys)
    /\ ~judged => Record("PushPromote", PushKeys(failed))

(* The keys of HiAfter and CreditArm for a verdict of this kind on a flight   *)
(* of level tx; app says the application limited it.                          *)
HiKey(kind, app, h, tx) ==
    <<kind, app, h,
      IF kind = "cut" /\ ~app THEN startHi ELSE 0, tx>>

Where ==
    IF mode = "ProbeRTT" THEN "ProbeRTT"
    ELSE IF cycle \in {"Up", "Down", "Cruise"} THEN cycle ELSE "Down"

ArmKey(app, h, tx) ==
    IF Where # "Up" THEN <<Where, FALSE, 0, 0, 0>>
    ELSE IF app THEN <<"Up", TRUE, 0, 0, 0>>
    ELSE <<"Up", FALSE, h, startHi, tx>>

(* What a verdict can leave, over every judged flight:                        *)
(* <<inflight_hi, a cut wrote it, the bound drain credit may reach>>.         *)
Verdicts(kind, h) ==
    {<<Keep(HiT[HiKey(kind, app, h, tx)][6], h),
      HiT[HiKey(kind, app, h, tx)][7],
      IF kind = "cut" THEN CreditT[ArmKey(app, h, tx)][6] ELSE Inf>>
      : app \in BOOLEAN, tx \in FiniteHi}

RecordVerdicts(kind, h) ==
    \A app \in BOOLEAN, tx \in FiniteHi :
        /\ RecordKey("HiAfter", HiKey(kind, app, h, tx))
        /\ kind = "cut" => RecordKey("CreditArm", ArmKey(app, h, tx))

-----------------------------------------------------------------------------
(* After the fast start. *)

(* The moves that depend on time and inflight are free. *)
DrainDone ==
    /\ mode = "Drain"
    /\ mode' = "ProbeBW" /\ cycle' = "Down" /\ ackPhase' = "ProbeStopping"
    /\ tail' = Inf
    /\ UNCHANGED <<checkMode, startupVars, episodeVars, pushed, samples, hi, prevHigh, risky,
                   lossStop, lifted, judged, failed, nextFull, startHi, revert, checkVars>>
    /\ Judged(NoObs)

DownToCruise ==
    /\ cycle = "Down"
    /\ cycle' = "Cruise"
    /\ UNCHANGED <<checkMode, mode, startupVars, episodeVars, ackPhase, pushed, samples, hi,
                   prevHigh, risky, lossStop, lifted, pushVars, checkVars>>
    /\ Judged(NoObs)

Refill ==
    /\ cycle' = "Refill"
    /\ ackPhase' = Keep(RefillRow[1], ackPhase)
    /\ risky' = Keep(RefillRow[2], risky)
    /\ lossStop' = Keep(RefillRow[3], lossStop)
    /\ lifted' = Keep(RefillRow[4], lifted)

(* A check does not stand in the way of the next push. *)
ToRefill ==
    /\ cycle \in {"Down", "Cruise"}
    /\ Refill
    /\ tail' = Inf
    /\ RecordKey("RefillEffect", <<>>)
    /\ UNCHANGED <<checkMode, mode, startupVars, episodeVars, pushed, samples, hi, prevHigh,
                   judged, failed, nextFull, startHi, revert, checkVars>>
    /\ Judged(NoObs)

(* A packet below probeFirstPN, sent before the running push. *)
OldClasses == IF pushed THEN BOOLEAN ELSE {FALSE}

(* The push-stop reasons, over every inflight and plateau sign. *)
StopKeys(roundStart, stopped, high, h) ==
    LET signs == IF h = Inf THEN {FALSE} ELSE BOOLEAN
    IN {<<ackPhase, roundStart, stopped, high, atHi, cwndAtHi, plateau>>
          : atHi \in signs, cwndAtHi \in signs, plateau \in BOOLEAN}

StopReasons(roundStart, stopped, high, h) ==
    {StopT[k][8] : k \in StopKeys(roundStart, stopped, high, h)}

(* One ack after the fast start, past the ack-phase move and the drain round's *)
(* end (d): the loss verdict, then the start of a push from Refill or the stop *)
(* of a running one.                                                           *)
JudgeAndMove(roundStart, old, loss, phase, sampled, d) ==
    LET up == cycle = "Up"
        c == IF up THEN "Up" ELSE "Down"
        jk == <<c, sampled, old, loss>>
        j == JudgeT[jk]
        cut == j[5] = "cut"
        e == CutT[<<c>>]
        cyc == IF cut THEN Keep(e[2], cycle) ELSE cycle
        phs == IF cut THEN Keep(e[3], phase) ELSE phase
        high == prevHigh \/ cut
        stopped == ~cut /\ (lossStop \/ j[6])
        lift == ~cut /\ lifted
        verdicts == Verdicts(j[5], d.hi)
        \* A push within its limit also raises inflight_hi with what it delivers.
        grows == up /\ ~cut /\ ~(sampled /\ old) /\ loss # "high"
        judgedHi ==
            IF grows
            THEN verdicts \cup {<<u, FALSE, Inf>> :
                                   u \in {u \in FiniteHi : \E v \in verdicts : v[1] # Inf /\ u >= v[1]}}
            ELSE verdicts
        boundary == up /\ ackPhase = "ProbeFeedback" /\ roundStart
        pushes == cyc = "Refill" /\ roundStart
        seen == [NoObs EXCEPT !.old = old, !.boundary = boundary,
                              !.latched = boundary /\ j[6], !.credit = d.credit]
    IN \E v \in judgedHi :
         LET h == v[1]
             \* A cut push is past startBwProbeDown before its credit is armed.
             pending == IF cut /\ up THEN v[3] ELSE d.tail
         IN /\ UNCHANGED <<checkMode, mode, startupVars, recovery, undoHi, chk, confirmed, live>>
            /\ undo' = IF cut THEN Keep(e[4], undo) ELSE undo
            /\ samples' = IF pushes THEN TRUE ELSE sampled /\ ~cut
            /\ RecordKey("Judge", jk)
            /\ cut => RecordKey("CutEffect", <<c>>)
            /\ RecordVerdicts(j[5], d.hi)
            /\ IF pushes
               THEN \E s \in PushStarts(failed \/ cut) :
                      /\ cycle' = "Up" /\ ackPhase' = "ProbeStarting" /\ pushed' = TRUE
                      /\ lossStop' = FALSE
                      /\ lifted' = StartT[<<h, high>>][3]
                      /\ hi' = h /\ prevHigh' = high /\ risky' = risky
                      /\ startHi' = h
                      /\ tail' = Inf
                      \* A running check still reads the credit of earlier pushes.
                      /\ revert' = IF chk THEN d.revert ELSE Inf
                      /\ judged' = FALSE /\ failed' = FALSE
                      /\ nextFull' = FALSE
                      /\ chkGrew' = (chkGrew \/ d.grew \/ s[2])
                      /\ Record("PushPromote", PushKeys(failed \/ cut))
                      /\ RecordKey("ProbeStart", <<h, high>>)
                      /\ Judged([seen EXCEPT !.cutWrite = v[2], !.push = PushLabel(s)])
               ELSE \E why \in (IF cyc = "Up"
                                THEN StopReasons(roundStart, stopped, high, h) ELSE {"none"}) :
                      LET s == StopEffectT[<<why>>]
                      IN /\ cycle' = Keep(s[2], cyc)
                         /\ prevHigh' = Keep(s[3], high)
                         /\ lossStop' = Keep(s[4], stopped)
                         /\ lifted' = Keep(s[5], lift)
                         /\ ackPhase' = Keep(s[6], phs)
                         /\ risky' = Keep(s[7], risky)
                         /\ pushed' = pushed
                         /\ hi' = h
                         /\ startHi' = IF samples' THEN startHi ELSE Inf
                         /\ tail' = IF cycle' # cyc THEN Inf ELSE pending
                         /\ revert' = d.revert
                         /\ judged' = d.judged
                         /\ failed' = (~d.judged /\ (failed \/ cut \/ why = "prior_probe_too_high"))
                         /\ nextFull' = d.nextFull
                         /\ chkGrew' = (chkGrew \/ d.grew)
                         /\ cyc = "Up" => Record("Stop", StopKeys(roundStart, stopped, high, h))
                         /\ cyc = "Up" => RecordKey("StopEffect", <<why>>)
                         /\ Judged([seen EXCEPT !.cutWrite = v[2], !.stop = why,
                                       !.hiJudged = IF why = "loss_over_floor" THEN h ELSE 0])

(* Runs in every mode once the fast start is over. *)
ProbeAck ==
    /\ reached
    /\ \E roundStart \in BOOLEAN, old \in OldClasses, loss \in Losses :
         LET \* The table has no Refilling row: that phase does not move.  Only
             \* ProbeBW refills after a risky stop, so elsewhere the row without one
             \* applies.
             pk == <<IF cycle = "Up" THEN "Up" ELSE "Down", ackPhase, roundStart,
                     risky /\ mode = "ProbeBW", prevHigh>>
             p == IF ackPhase = "Refilling"
                  THEN <<ackPhase, FALSE, FALSE>>
                  ELSE LET r == PhaseT[pk] IN <<Keep(r[6], ackPhase), r[7], r[8]>>
             sampled == samples /\ ~p[2]
             drains == p[2] /\ mode = "ProbeBW"
         IN \E d \in (IF drains THEN DrainOutcomes ELSE {NoDrain}) :
              /\ IF p[3]
                 THEN /\ Refill
                      /\ samples' = sampled
                      /\ startHi' = IF sampled THEN startHi ELSE Inf
                      /\ hi' = d.hi /\ tail' = Inf /\ revert' = d.revert
                      /\ judged' = d.judged
                      /\ failed' = (~d.judged /\ failed)
                      /\ nextFull' = d.nextFull
                      /\ chkGrew' = (chkGrew \/ d.grew)
                      /\ RecordKey("RefillEffect", <<>>)
                      /\ UNCHANGED <<checkMode, mode, startupVars, episodeVars, pushed, prevHigh,
                                     chk, confirmed, live>>
                      /\ Judged([NoObs EXCEPT !.old = old, !.credit = d.credit])
                 ELSE JudgeAndMove(roundStart, old, loss, p[1], sampled, d)
              /\ ackPhase # "Refilling" => RecordKey("Phase", pk)
              /\ drains => RecordDrain

(* A packet declared lost, which happens only inside a recovery episode. *)
MarkedLoss ==
    /\ recovery
    /\ \E old \in OldClasses, loss \in Losses :
         LET up == cycle = "Up"
             c == IF up THEN "Up" ELSE "Down"
             jk == <<c, samples, old, loss>>
             j == MarkedT[jk]
             cut == j[5] = "cut"
             e == CutT[<<c>>]
         IN \E v \in Verdicts(j[5], hi) :
              /\ hi' = v[1]
              /\ cycle' = IF cut THEN Keep(e[2], cycle) ELSE cycle
              /\ ackPhase' = IF cut THEN Keep(e[3], ackPhase) ELSE ackPhase
              /\ undo' = IF cut THEN Keep(e[4], undo) ELSE undo
              /\ prevHigh' = (prevHigh \/ cut)
              /\ samples' = (samples /\ ~cut)
              /\ lossStop' = (~cut /\ (lossStop \/ j[6]))
              /\ lifted' = (~cut /\ lifted)
              /\ tail' = IF cut /\ up THEN v[3] ELSE tail
              /\ failed' = (~judged /\ (failed \/ cut))
              /\ startHi' = IF samples' THEN startHi ELSE Inf
              /\ RecordKey("MarkedLoss", jk)
              /\ cut => RecordKey("CutEffect", <<c>>)
              /\ RecordVerdicts(j[5], hi)
              /\ UNCHANGED <<checkMode, mode, startupVars, recovery, undoHi, pushed, risky,
                             judged, nextFull, revert, checkVars>>
              /\ Judged([NoObs EXCEPT !.old = old, !.cutWrite = v[2]])

-----------------------------------------------------------------------------
(* The loss check.  A window of Cruise packets carries the check it was sent *)
(* in: none, the one that runs now, or an earlier rate's.  What its figures   *)
(* say is free.                                                               *)

OwnKinds == {"own", "ownResidual", "budgetOwn"}
LineKinds == {"line", "budgetLine"}

ZeroKey(tag, kind) == <<chk, tag, kind, FALSE, FALSE, FALSE, FALSE, "-", FALSE, 0>>

(* A window of the running check, which decides only in Cruise with no probe  *)
(* being judged.                                                              *)
NowKey(samplesSeen, grew, above, verdict, rateAboveOne, rev) ==
    <<TRUE, "now", "normal", TRUE, samplesSeen, grew, above, verdict, rateAboveOne, rev>>

NowKeys ==
    IF cycle # "Cruise" THEN {ZeroKey("now", "normal")}
    ELSE IF samples THEN {NowKey(TRUE, FALSE, FALSE, "-", FALSE, 0)}
    ELSE IF chkGrew THEN {NowKey(FALSE, TRUE, FALSE, "-", FALSE, 0)}
    ELSE {NowKey(FALSE, FALSE, FALSE, "-", FALSE, 0)}
         \cup {NowKey(FALSE, FALSE, TRUE, v, FALSE, 0) : v \in {"few", "open"} \cup LineKinds}
         \cup {NowKey(FALSE, FALSE, TRUE, "rise", rateAboveOne, 0) : rateAboveOne \in BOOLEAN}
         \cup {NowKey(FALSE, FALSE, TRUE, v, FALSE, revert) : v \in OwnKinds}

(* <<the window's check, CheckStep's key>>. *)
Windows ==
    {<<"stale", ZeroKey("stale", "-")>>}
    \cup {<<"none", ZeroKey("none", kind)>>
            : kind \in {"queued", "appLimited", "queuedLast", "appLimitedLast"}}
    \cup (IF ~chk
          THEN {<<"none", <<FALSE, "none", "normal", v = "rise" /\ cycle = "Cruise",
                            FALSE, FALSE, FALSE, v, FALSE, 0>>>> : v \in {"rise", "fall", "plain"}}
          ELSE {<<"none", ZeroKey("none", "normal")>>}
               \cup {<<"now", ZeroKey("now", kind)>>
                       : kind \in {"queued", "appLimited", "queuedLast", "appLimitedLast"}}
               \cup {<<"now", k>> : k \in NowKeys})

(* What a retired window did, for the step rules. *)
Label(tag, k) ==
    IF tag = "stale" THEN "stale"
    ELSE IF k[3] \in {"queuedLast", "appLimitedLast"} THEN "reset"
    ELSE IF k[3] = "queued" THEN "queued"
    ELSE IF k[3] = "appLimited" THEN (IF tag = "now" THEN "interrupt" ELSE "unfit")
    ELSE IF tag = "none" THEN (IF k[1] THEN "before" ELSE "sample")
    ELSE IF k[8] \in OwnKinds THEN "own"
    ELSE IF k[8] \in LineKinds THEN "line"
    ELSE IF k[8] = "rise" THEN (IF k[9] THEN "reaim" ELSE "floor")
    ELSE IF k[4] /\ ~k[5] /\ (k[6] \/ ~k[7]) THEN "invalid"
    ELSE "open"

(* The liveBP values that go with a confirmed loss. *)
LiveAt(c) == IF c THEN {2} ELSE {0, 1}
(* Those a sample can give: CheckStep says whether the ceiling holds it. *)
LiveUnder(c, capped) == IF c \/ ~capped THEN 0 .. 2 ELSE {0, 1}

(* A measured loss taken as the path's, above 5 percent or not as C allows. *)
Settled(C) == UNION {{<<c, l>> : l \in LiveAt(c)} : c \in C}

(* <<confirmed, live>> after a window.  A confirmed loss rises only where the *)
(* table says so.  A verdict that does not raise it, or a fall, can leave it  *)
(* above 5 percent or take it below.                                          *)
Learned(label, k, r) ==
    IF r[14] THEN Settled({TRUE})
    ELSE IF label = "reset" THEN {<<FALSE, 0>>}
    ELSE IF k[8] \in OwnKinds \cup LineKinds
    THEN Settled({FALSE, confirmed})
    ELSE IF label = "sample" /\ k[8] = "fall"
    THEN Settled({FALSE, confirmed})
    ELSE IF label = "sample" /\ k[8] = "plain"
    THEN {<<confirmed, l>> : l \in LiveUnder(confirmed, r[17])}
    ELSE {<<confirmed, live>>}

(* A window retires, or the running check decides on the windows it has. *)
CheckWindow ==
    /\ checkMode
    /\ \E w \in Windows :
         LET k == w[2]
             r == CheckT[k]
             label == Label(w[1], k)
         IN /\ chk' = r[11]
            \* A new check forgets the growth of earlier pushes.
            /\ chkGrew' = (chk' /\ chk /\ chkGrew)
            \* The table reads inflight_hi at level 3: a level it gives is
            \* a bound that inflight_hi comes down to.
            /\ hi' = Min(hi, Keep(r[15], hi))
            /\ revert' = Keep(r[16], revert)
            /\ \E next \in Learned(label, k, r) :
                 /\ confirmed' = next[1]
                 /\ live' = next[2]
            /\ RecordKey("CheckStep", k)
            /\ UNCHANGED <<checkMode, mode, startupVars, episodeVars, cycleVars,
                           judged, failed, nextFull, startHi, tail>>
            /\ Judged([NoObs EXCEPT !.chk = label, !.advanced = r[12],
                         !.lowered = r[13]])

(* A send after the sender went idle. *)
CheckIdle ==
    /\ checkMode
    /\ CheckEnds("idle")
    /\ RecordKey("CheckStep", EventKey("idle"))
    /\ UNCHANGED <<checkMode, mode, startupVars, episodeVars, cycleVars, hi, pushVars, live>>
    /\ Judged([NoObs EXCEPT !.chk = "idle"])

(* A lost packet that the check was decided on arrives after all. *)
CheckSpurious ==
    /\ checkMode
    /\ CheckEnds("spurious")
    /\ \E l \in LiveUnder(confirmed, TRUE) : live' = l
    /\ RecordKey("CheckStep", EventKey("spurious"))
    /\ UNCHANGED <<checkMode, mode, startupVars, episodeVars, cycleVars, hi, pushVars>>
    /\ Judged([NoObs EXCEPT !.chk = "spurious"])

-----------------------------------------------------------------------------
Next ==
    \/ StartupFullRound \/ StartupAppLimitedRound \/ StartupLossOnlyRound \/ StartupPlainAck
    \/ ProbeRTTRound \/ EnterProbeRTT \/ ExitProbeRTT
    \/ RecoveryStart \/ RecoveryEnd \/ Undo
    \/ DrainDone \/ DownToCruise \/ ToRefill \/ ProbeAck \/ MarkedLoss
    \/ CheckWindow \/ CheckIdle \/ CheckSpurious

(* Every ProbeRTT visit ends, and a fast start that keeps coming back keeps *)
(* completing full rounds.  README.md says when the sender breaks either.   *)
BaseSpec == BaseInit /\ [][Next]_vars /\ WF_vars(ExitProbeRTT) /\ SF_vars(StartupFullRound)

CheckSpec == CheckInit /\ [][Next]_vars

-----------------------------------------------------------------------------
NoPauseOutsideStartup == mode # "Startup" => ~paused

(* The window lift holds only in a running push whose previous push was not  *)
(* too high.                                                                 *)
LiftOnlyInSafeUp == lifted => (cycle = "Up" /\ ~prevHigh)

TailCreditProbeBWOnly == tail # Inf => mode = "ProbeBW"

CheckNeverBlocksRefill == (chk /\ cycle = "Cruise") => ENABLED ToRefill

InvNoRuleBroken == broken = {}

(* If undos stop: each one restarts the full-bandwidth count.  Undo is the  *)
(* one step that clears undoHi.                                              *)
EventualStartupExit == <>[][~(undoHi # 0 /\ undoHi' = 0)]_vars => <>[]reached
=============================================================================
