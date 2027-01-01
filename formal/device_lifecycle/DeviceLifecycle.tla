-------------------------- MODULE DeviceLifecycle --------------------------
\* The device Client's lifecycles: the warm controller's engine, the direct speed tests that run on paid or unpaid
\* networks, and the gateway's routes. st.part picks one of the three for a behaviour. README.md maps each step to
\* the code.
EXTENDS Integers

CONSTANTS
  MaxEngines,  \* engines that have not finished: the current one and those still closing
  Slots,       \* speed tests that run at once
  MaxFlight    \* open requests of one route

VARIABLE st

Min(a, b) == IF a < b THEN a ELSE b

IdleTest == [phase |-> "idle", allow |-> FALSE, stale |-> FALSE, cancelled |-> FALSE]

\* eng is "starting" while a start runs that will be kept, "replaced" while one runs that will not, and "stale" for
\* a running engine that no caller gets any more. sync and async count the closes under way that a caller waits for,
\* and those that run on their own. rel is the controller's syncReleasing. retry is a failed start's back-off and
\* failed its record. coord is the Client's coordination run: "current" serves the running engine, "retired" an
\* engine that is leaving. cred says that the credential counts, stopped that a status in Host.StopOn stopped
\* coordination. req is the path of a request in flight that a run sent. cur says that the Client still applies its
\* status: it compares what the request read with its headers. old records what the promise speaks of, apart from
\* that comparison: the request's run has ended, or its credential has been replaced.
EngineInit ==
  [part |-> "engine", held |-> FALSE, closed |-> FALSE, eng |-> "none", sync |-> 0, async |-> 0, rel |-> 0,
   retry |-> FALSE, failed |-> FALSE, coord |-> "none", cred |-> TRUE, stopped |-> FALSE, req |-> "none",
   cur |-> FALSE, old |-> FALSE]

\* metered is the platform's network cost, undelivered a SetPlatform that has not reached the Client. A running test
\* is stale once the cost went metered after it started. bad records a result or a start the policy forbids.
SpeedInit ==
  [part |-> "speed", metered |-> FALSE, undelivered |-> FALSE, closed |-> FALSE, bad |-> FALSE,
   t |-> [s \in Slots |-> IdleTest]]

\* stage and live are "none", "one" (a one-shot route) or "re" (a reusable one). age is the stage's age in steps of
\* 10 s. gw says that the gateway serves the live route's token. claimed and dead are a one-shot route's used-up
\* request and ended life. flight and served count the live token's open and admitted requests, served up to two.
\* old says that a token was minted and no longer serves.
RouteInit ==
  [part |-> "route", closed |-> FALSE, stage |-> "none", age |-> 0, live |-> "none", gw |-> FALSE,
   claimed |-> FALSE, dead |-> FALSE, flight |-> 0, served |-> 0, old |-> FALSE]

Init == st = EngineInit \/ st = SpeedInit \/ st = RouteInit

-----------------------------------------------------------------------------
\* The engine.

Eng == st.part = "engine"

\* A stopped Client makes its demand passive, and a hold keeps no engine for passive demand.
WantIn(s) == ~s.closed /\ s.held /\ ~s.stopped
Want == WantIn(st)
Unclosed(s) == s.sync + s.async + (IF s.eng = "none" THEN 0 ELSE 1)

\* Whether coordination can run for the engine.
Serves(s) == s.eng = "running" /\ ~s.closed /\ s.cred /\ ~s.stopped

\* The Client after the controller reports a change: coordination runs for the running engine and no other. A run
\* that serves it stays. Any other run ends, and with it what its request read.
Told(s) ==
  IF s.coord = "current" /\ Serves(s)
  THEN s
  ELSE LET t == [s EXCEPT !.coord = IF Serves(s) THEN "current" ELSE "none"]
       IN IF s.coord = "none" THEN t ELSE [t EXCEPT !.cur = FALSE, !.old = s.req # "none"]

Retire(c) == IF c = "current" THEN "retired" ELSE c

\* A reconcile first forgets a failed start whose demand ended, and reports it unless the controller is closed.
Forget(s) ==
  IF s.failed /\ ~WantIn(s)
  THEN IF s.closed THEN [s EXCEPT !.failed = FALSE] ELSE Told([s EXCEPT !.failed = FALSE])
  ELSE s

WouldStart(s) == WantIn(s) /\ s.eng = "none" /\ s.rel = 0 /\ ~s.retry

\* A reconcile that has no engine to release: it starts one if demand asks and the bound allows.
Rec(s) == IF WouldStart(s) /\ Unclosed(s) < MaxEngines THEN [s EXCEPT !.eng = "starting"] ELSE Forget(s)

Releases == st.eng \in {"running", "stale"} /\ (~Want \/ st.eng = "stale")

Hold == Eng /\ st' = [st EXCEPT !.held = TRUE, !.failed = st.failed /\ Want]

Unhold == Eng /\ st' = [st EXCEPT !.held = FALSE, !.failed = st.failed /\ Want]

MarkStale ==
  /\ Eng
  /\ st' = [st EXCEPT !.eng = CASE st.eng = "running" -> "stale" [] st.eng = "starting" -> "replaced" [] OTHER -> st.eng,
                      !.failed = FALSE, !.retry = FALSE,
                      !.coord = IF st.eng = "running" THEN Retire(st.coord) ELSE st.coord]

ReconcileStart ==
  /\ Eng
  /\ WouldStart(st)
  /\ Unclosed(st) < MaxEngines
  /\ st' = [st EXCEPT !.eng = "starting"]

\* The bound of the model, not of the code: no further engine starts.
ReconcileFull == Eng /\ WouldStart(st) /\ Unclosed(st) >= MaxEngines /\ UNCHANGED st

StaleSyncClose ==
  /\ Eng
  /\ st.eng = "stale"
  /\ Want
  /\ st' = [st EXCEPT !.eng = "none", !.sync = @ + 1, !.rel = @ + 1]

\* Demand's end releases on its own goroutine, outside syncReleasing.
NonInlineDemandAsyncClose ==
  /\ Eng
  /\ st.eng \in {"running", "stale"}
  /\ ~Want
  /\ st' = [st EXCEPT !.eng = "none", !.async = @ + 1, !.coord = Retire(@)]

ReconcileIdle == Eng /\ ~WouldStart(st) /\ ~Releases /\ st' = Forget(st)

RestartRunning ==
  /\ Eng
  /\ st.eng \in {"running", "stale"}
  /\ st' = [st EXCEPT !.eng = "none", !.sync = @ + 1, !.rel = @ + 1, !.retry = FALSE, !.coord = Retire(@)]

RestartDuringStart ==
  /\ Eng
  /\ st.eng \in {"starting", "replaced"}
  /\ st' = Forget([st EXCEPT !.eng = "replaced", !.retry = FALSE])

RestartIdle ==
  /\ Eng
  /\ st.eng = "none"
  /\ ~(WouldStart([st EXCEPT !.retry = FALSE]) /\ Unclosed(st) >= MaxEngines)
  /\ st' = Rec([st EXCEPT !.retry = FALSE])

RestartFull ==
  /\ Eng
  /\ st.eng = "none"
  /\ WouldStart([st EXCEPT !.retry = FALSE])
  /\ Unclosed(st) >= MaxEngines
  /\ UNCHANGED st

StartKept ==
  /\ Eng
  /\ st.eng = "starting"
  /\ Want
  /\ st' = Told([st EXCEPT !.eng = "running", !.failed = FALSE])

\* A start that returns an engine nobody keeps closes it before any successor starts.
StartDiscardSyncClose ==
  /\ Eng
  /\ st.eng = "replaced" \/ (st.eng = "starting" /\ ~Want)
  /\ st' = [st EXCEPT !.eng = "none", !.sync = @ + 1, !.rel = @ + 1]

StartErrCurrent ==
  /\ Eng
  /\ st.eng = "starting"
  /\ st' = Told([st EXCEPT !.eng = "none", !.retry = TRUE, !.failed = TRUE])

StartErrReplaced == Eng /\ st.eng = "replaced" /\ st' = Rec(Told([st EXCEPT !.eng = "none"]))

\* The awaited Close returns; the controller reports the change and reconciles.
CloseSync ==
  /\ Eng
  /\ st.sync > 0
  /\ st' = Rec([Told([st EXCEPT !.sync = @ - 1]) EXCEPT !.rel = @ - 1])

CloseAsync == Eng /\ st.async > 0 /\ st' = Told([st EXCEPT !.async = @ - 1])

EngineNotApplicable(c) ==
  /\ Eng
  /\ CASE c \in {"StartOk", "StartErr"} -> st.eng \notin {"starting", "replaced"}
       [] c = "CloseSync" -> st.sync = 0
       [] c = "CloseAsync" -> st.async = 0
  /\ UNCHANGED st

FinalClose ==
  /\ Eng
  /\ ~st.closed
  /\ st' = [st EXCEPT !.closed = TRUE,
                      !.eng = CASE st.eng \in {"running", "stale"} -> "none" [] st.eng = "starting" -> "replaced" [] OTHER -> st.eng,
                      !.async = IF st.eng \in {"running", "stale"} THEN @ + 1 ELSE @,
                      !.coord = "none", !.cur = FALSE, !.old = st.req # "none"]

FinalCloseAgain == Eng /\ st.closed /\ UNCHANGED st

RetryDue == Eng /\ st' = [st EXCEPT !.retry = FALSE]

\* SetCredential answers a request. It replaces what a request in flight read. It starts coordination on a running
\* engine that has none, and leaves a run that is under way as it is, also one whose engine is leaving.
SetCredential ==
  /\ Eng
  /\ st' = IF st.closed
           THEN st
           ELSE [st EXCEPT !.cred = TRUE, !.failed = st.failed /\ Want,
                           !.cur = FALSE,
                           !.old = st.req # "none",
                           !.coord = IF @ = "none" /\ Serves([st EXCEPT !.cred = TRUE]) THEN "current" ELSE @]

\* A run that has not ended, its engine serving or leaving, sends a request on the path "signal", as the engine's
\* signaling does, or "result", as the run's own requests do.
Paths == {"signal", "result"}

Sends == st.req = "none" /\ st.coord # "none"

Send(path) == Eng /\ Sends /\ st' = [st EXCEPT !.req = path, !.cur = TRUE, !.old = FALSE]

SendIdle(path) == Eng /\ ~Sends /\ UNCHANGED st

\* A status is "401", or "Stop" for one that Host.StopOn names.
Statuses == {"401", "Stop"}

Answered(s, status) ==
  LET t == [s EXCEPT !.req = "none", !.cur = FALSE, !.old = FALSE, !.failed = s.failed /\ WantIn(s)]
  IN IF ~s.cur THEN t
     ELSE IF status = "401" THEN [t EXCEPT !.cred = FALSE, !.coord = "none"]
     ELSE [t EXCEPT !.stopped = TRUE, !.coord = "none"]

Reply(status) == Eng /\ st.req # "none" /\ st' = Answered(st, status)

ReplyNone(status) == Eng /\ st.req = "none" /\ UNCHANGED st

-----------------------------------------------------------------------------
\* Speed tests.

Spd == st.part = "speed"

SetPlatformCost(metered) ==
  /\ Spd
  /\ st' = [st EXCEPT !.metered = metered, !.undelivered = TRUE,
                      !.t = [s \in Slots |->
                             IF metered /\ st.t[s].phase = "running" /\ ~st.t[s].cancelled
                             THEN [st.t[s] EXCEPT !.stale = TRUE]
                             ELSE st.t[s]]]

Cancellable(s) == ~st.closed /\ st.t[s].phase = "running" /\ ~st.t[s].allow /\ st.t[s].stale

SpeedtestCancel ==
  /\ Spd
  /\ {s \in Slots : Cancellable(s)} # {}
  /\ st' = [st EXCEPT !.undelivered = FALSE,
                      !.t = [s \in Slots |->
                             IF Cancellable(s) THEN [st.t[s] EXCEPT !.cancelled = TRUE, !.stale = FALSE] ELSE st.t[s]]]

SpeedtestPlatRecheck ==
  /\ Spd
  /\ {s \in Slots : Cancellable(s)} = {}
  /\ st' = [st EXCEPT !.undelivered = FALSE]

\* TLC takes an action once for each true side of a disjunction in its guard, and the edges hold one step per call:
\* a guard whose sides can both hold is written as a negation.
Startable(s, allow) == st.t[s].phase = "idle" /\ ~st.closed /\ ~(~allow /\ st.metered)

SpeedtestStart(s, allow) ==
  /\ Spd
  /\ Startable(s, allow)
  /\ st' = [st EXCEPT !.t[s] = [phase |-> "running", allow |-> allow, stale |-> FALSE, cancelled |-> FALSE],
                      !.bad = @ \/ (~allow /\ st.metered)]

SpeedtestRefused(s, allow) == Spd /\ ~Startable(s, allow) /\ UNCHANGED st

\* Whether the Client hands on the result of the test in s.
Counts(s) == ~st.t[s].cancelled /\ (st.t[s].allow \/ ~st.t[s].stale)

SpeedtestFinish(s) ==
  /\ Spd
  /\ st.t[s].phase = "running"
  /\ st' = [st EXCEPT !.t[s] = IdleTest,
                      !.bad = @ \/ (Counts(s) /\ ~st.t[s].allow /\ st.t[s].stale)]

SpeedtestIdle(s) == Spd /\ st.t[s].phase = "idle" /\ UNCHANGED st

SpeedtestClientClose ==
  /\ Spd
  /\ ~st.closed
  /\ st' = [st EXCEPT !.closed = TRUE,
                      !.t = [s \in Slots |->
                             IF st.t[s].phase = "running"
                             THEN [st.t[s] EXCEPT !.cancelled = TRUE, !.stale = FALSE]
                             ELSE st.t[s]]]

SpeedtestClientCloseAgain == Spd /\ st.closed /\ UNCHANGED st

-----------------------------------------------------------------------------
\* Routes. A stage is a route that StageRoute made and Activate has not yet made live.

Rt == st.part = "route"

\* The gateway revokes the live token and cancels its requests.
Revoked(s) ==
  [s EXCEPT !.gw = FALSE, !.claimed = FALSE, !.dead = FALSE, !.flight = 0, !.served = 0, !.old = s.old \/ s.gw]

Discarded(s) == IF s.stage = "none" THEN s ELSE [s EXCEPT !.stage = "none", !.age = 0, !.old = TRUE]

RouteStage(kind) == Rt /\ ~st.closed /\ st.stage = "none" /\ st' = [st EXCEPT !.stage = kind, !.age = 0]

RouteStageRefused(kind) == Rt /\ ~(~st.closed /\ st.stage = "none") /\ UNCHANGED st

RouteActivate ==
  /\ Rt
  /\ ~st.closed
  /\ st.stage # "none"
  /\ st.age < 3
  /\ st' = [Revoked(st) EXCEPT !.live = st.stage, !.gw = TRUE, !.stage = "none", !.age = 0]

RouteActivateExpired == Rt /\ ~st.closed /\ st.stage # "none" /\ st.age = 3 /\ st' = Discarded(st)

RouteActivateRefused == Rt /\ ~(~st.closed /\ st.stage # "none") /\ UNCHANGED st

RouteClose == Rt /\ ~st.closed /\ st.live # "none" /\ st' = [Revoked(st) EXCEPT !.live = "none"]

RouteCloseRefused == Rt /\ ~(~st.closed /\ st.live # "none") /\ UNCHANGED st

\* A close that names a route which was replaced or closed before.
RouteCloseRetired == Rt /\ UNCHANGED st

Admitted == st.live # "none" /\ st.gw /\ ~st.dead /\ ~(st.live = "one" /\ st.claimed)

RouteServe ==
  /\ Rt
  /\ Admitted
  /\ st.flight < MaxFlight
  /\ st' = [st EXCEPT !.flight = @ + 1, !.served = Min(@ + 1, 2), !.claimed = (st.live = "one")]

\* A request with the live token that is not admitted, or with a token that serves nothing.
RouteServeRefused(token) ==
  /\ Rt
  /\ ~(token = "live" /\ Admitted /\ st.flight < MaxFlight)
  /\ UNCHANGED st

\* The upstream answers a request; a one-shot route ends with its request.
RouteServeEnd ==
  /\ Rt
  /\ st.flight > 0
  /\ st' = IF st.live = "one" THEN Revoked(st) ELSE [st EXCEPT !.flight = @ - 1]

RouteServeIdle == Rt /\ st.flight = 0 /\ UNCHANGED st

\* 10 s pass: a stage lives 30 s and a one-shot route 10 s.
RouteExpire ==
  /\ Rt
  /\ st' = [st EXCEPT !.age = IF st.stage = "none" THEN 0 ELSE Min(@ + 1, 3),
                      !.dead = st.dead \/ (st.live = "one" /\ st.gw)]

Swept(s) == IF s.dead THEN Revoked(s) ELSE s
Aged(s) == IF s.age = 3 THEN Discarded(s) ELSE s
Dropped(s) == IF s.gw THEN s ELSE [s EXCEPT !.live = "none"]

RouteTick == Rt /\ st' = IF st.closed THEN st ELSE Dropped(Aged(Swept(st)))

\* The Client keeps its record of the live route; the gateway serves nothing of it.
RouteClientClose == Rt /\ ~st.closed /\ st' = [Discarded(Revoked(st)) EXCEPT !.closed = TRUE]

RouteClientCloseAgain == Rt /\ st.closed /\ UNCHANGED st

-----------------------------------------------------------------------------
Quiet ==
  CASE st.part = "engine" -> st.eng = "none" /\ st.sync = 0 /\ st.async = 0
    [] st.part = "speed" -> \A s \in Slots : st.t[s].phase = "idle"
    [] st.part = "route" -> st.flight = 0

Terminal == st.closed /\ Quiet /\ UNCHANGED st

Next ==
  \/ Hold
  \/ Unhold
  \/ MarkStale
  \/ ReconcileStart
  \/ ReconcileFull
  \/ StaleSyncClose
  \/ NonInlineDemandAsyncClose
  \/ ReconcileIdle
  \/ RestartRunning
  \/ RestartDuringStart
  \/ RestartIdle
  \/ RestartFull
  \/ StartKept
  \/ StartDiscardSyncClose
  \/ StartErrCurrent
  \/ StartErrReplaced
  \/ CloseSync
  \/ CloseAsync
  \/ \E c \in {"StartOk", "StartErr", "CloseSync", "CloseAsync"} : EngineNotApplicable(c)
  \/ FinalClose
  \/ FinalCloseAgain
  \/ RetryDue
  \/ SetCredential
  \/ \E p \in Paths : Send(p)
  \/ \E p \in Paths : SendIdle(p)
  \/ \E c \in Statuses : Reply(c)
  \/ \E c \in Statuses : ReplyNone(c)
  \/ \E m \in BOOLEAN : SetPlatformCost(m)
  \/ SpeedtestCancel
  \/ SpeedtestPlatRecheck
  \/ \E s \in Slots, a \in BOOLEAN : SpeedtestStart(s, a)
  \/ \E s \in Slots, a \in BOOLEAN : SpeedtestRefused(s, a)
  \/ \E s \in Slots : SpeedtestFinish(s)
  \/ \E s \in Slots : SpeedtestIdle(s)
  \/ SpeedtestClientClose
  \/ SpeedtestClientCloseAgain
  \/ \E k \in {"one", "re"} : RouteStage(k)
  \/ \E k \in {"one", "re"} : RouteStageRefused(k)
  \/ RouteActivate
  \/ RouteActivateExpired
  \/ RouteActivateRefused
  \/ RouteClose
  \/ RouteCloseRefused
  \/ RouteCloseRetired
  \/ RouteServe
  \/ \E k \in {"live", "staged", "old"} : RouteServeRefused(k)
  \/ RouteServeEnd
  \/ RouteServeIdle
  \/ RouteExpire
  \/ RouteTick
  \/ RouteClientClose
  \/ RouteClientCloseAgain
  \/ Terminal

Spec == Init /\ [][Next]_st

-----------------------------------------------------------------------------
\* No engine runs or starts while an awaited Close has not returned.
InvNoStartDuringSyncClose == st.part = "engine" /\ st.sync > 0 => st.eng = "none"

\* The status of a request whose run has ended, or whose credential has been replaced, changes nothing. The status
\* of any other applies, also while its engine closes. The end of a Close that nobody awaits takes nothing from the
\* engine, its demand, its coordination or its credential.
InvAsyncRetireHarmless ==
  [][/\ \A c \in Statuses : Reply(c) /\ st.old =>
          [st' EXCEPT !.req = st.req, !.cur = st.cur, !.old = st.old, !.failed = st.failed] = st
     /\ Reply("401") /\ ~st.old => ~st'.cred
     /\ Reply("Stop") /\ ~st.old => st'.stopped
     /\ (st.part = "engine" /\ st'.part = "engine" /\ st'.async < st.async) =>
          /\ [st' EXCEPT !.async = st.async, !.coord = st.coord, !.cur = st.cur, !.old = st.old] = st
          /\ st.coord = "current" => st'.coord = "current"]_st

\* A test that may not use paid data neither starts on a metered network nor hands on a result once the network
\* went metered, and is cancelled when the Client learns of it.
InvMeteredPolicySound ==
  st.part = "speed" =>
    /\ ~st.bad
    /\ ~st.undelivered => \A s \in Slots : ~(st.t[s].phase = "running" /\ ~st.t[s].allow /\ st.t[s].stale)

\* A request is admitted only by a live token within its life, and a one-shot route admits one.
InvRouteServeSemantics ==
  [][(st.part = "route" /\ st'.part = "route" /\ st'.served > st.served) =>
       /\ st.gw /\ ~st.dead /\ ~st.closed
       /\ st.live = "one" => st.served = 0]_st

-----------------------------------------------------------------------------
\* Witnesses: each must be violated, which shows that the behaviour it names happens.
NoStartDiscardSyncClose == [][~StartDiscardSyncClose]_st
\* Only a restart replaces a start that retries and keeps the failure on record: MarkStale forgets it.
NoRestartDuringStart == [][~(RestartDuringStart /\ st'.failed)]_st
NoMeteredAllowedRun == [][\A s \in Slots : ~(st.part = "speed" /\ st.metered /\ SpeedtestStart(s, TRUE))]_st
NoReusableServedTwice == ~(st.part = "route" /\ st.live = "re" /\ st.served = 2)
=============================================================================
