------------------------ MODULE DeviceLifecycleEdges ------------------------
\* Each step of DeviceLifecycle, printing itself once: the state before, the call with its outcome, and the state
\* after. A call is <<name, parameter, outcome>>. No variable is added.
EXTENDS DeviceLifecycle, TLC

Edge(e) == PrintT(<<"EDGE", st, e, st', "END">>)

Started == IF st'.eng = "starting" THEN "start" ELSE "idle"

PNext ==
  \/ Hold /\ Edge(<<"Hold", "-", "-">>)
  \/ Unhold /\ Edge(<<"Unhold", "-", "-">>)
  \/ MarkStale /\ Edge(<<"MarkStale", "-", "-">>)
  \/ ReconcileStart /\ Edge(<<"Reconcile", "-", "start">>)
  \/ ReconcileFull /\ Edge(<<"Reconcile", "-", "full">>)
  \/ StaleSyncClose /\ Edge(<<"Reconcile", "-", "sync">>)
  \/ NonInlineDemandAsyncClose /\ Edge(<<"Reconcile", "-", "async">>)
  \/ ReconcileIdle /\ Edge(<<"Reconcile", "-", "idle">>)
  \/ RestartRunning /\ Edge(<<"Restart", "-", "sync">>)
  \/ RestartDuringStart /\ Edge(<<"Restart", "-", "replaced">>)
  \/ RestartIdle /\ Edge(<<"Restart", "-", Started>>)
  \/ RestartFull /\ Edge(<<"Restart", "-", "full">>)
  \/ StartKept /\ Edge(<<"StartOk", "-", "kept">>)
  \/ StartDiscardSyncClose /\ Edge(<<"StartOk", "-", "discard">>)
  \/ StartErrCurrent /\ Edge(<<"StartErr", "-", "failed">>)
  \/ StartErrReplaced /\ Edge(<<"StartErr", "-", Started>>)
  \/ CloseSync /\ Edge(<<"CloseSync", "-", IF st.eng = "none" THEN Started ELSE "idle">>)
  \/ CloseAsync /\ Edge(<<"CloseAsync", "-", "-">>)
  \/ \E c \in {"StartOk", "StartErr", "CloseSync", "CloseAsync"} : EngineNotApplicable(c) /\ Edge(<<c, "-", "none">>)
  \/ FinalClose /\ Edge(<<"Close", "-", "closed">>)
  \/ FinalCloseAgain /\ Edge(<<"Close", "-", "again">>)
  \/ RetryDue /\ Edge(<<"RetryDue", "-", "-">>)
  \/ SetCredential /\ Edge(<<"Credential", "-", IF st.closed THEN "closed" ELSE "-">>)
  \/ \E p \in Paths : Send(p) /\ Edge(<<"Send", p, "-">>)
  \/ \E p \in Paths : SendIdle(p) /\ Edge(<<"Send", p, "none">>)
  \/ \E c \in Statuses : Reply(c) /\ Edge(<<IF c = "401" THEN "Reply401" ELSE "ReplyStop", "-", "-">>)
  \/ \E c \in Statuses : ReplyNone(c) /\ Edge(<<IF c = "401" THEN "Reply401" ELSE "ReplyStop", "-", "none">>)
  \/ \E m \in BOOLEAN : SetPlatformCost(m) /\ Edge(<<"Cost", IF m THEN "metered" ELSE "unmetered", "-">>)
  \/ SpeedtestCancel /\ Edge(<<"Deliver", "-", "cancel">>)
  \/ SpeedtestPlatRecheck /\ Edge(<<"Deliver", "-", "-">>)
  \/ \E s \in Slots, a \in BOOLEAN : SpeedtestStart(s, a) /\ Edge(<<IF a THEN "StartPaid" ELSE "Start", s, "ok">>)
  \/ \E s \in Slots, a \in BOOLEAN :
       /\ SpeedtestRefused(s, a)
       /\ Edge(<<IF a THEN "StartPaid" ELSE "Start", s,
                 IF st.t[s].phase = "running" THEN "busy" ELSE IF st.closed THEN "closed" ELSE "metered">>)
  \/ \E s \in Slots :
       /\ SpeedtestFinish(s)
       /\ Edge(<<"Finish", s, IF Counts(s) THEN "ok" ELSE IF st.closed THEN "closed" ELSE "metered">>)
  \/ \E s \in Slots : SpeedtestIdle(s) /\ Edge(<<"Finish", s, "none">>)
  \/ SpeedtestClientClose /\ Edge(<<"Close", "-", "closed">>)
  \/ SpeedtestClientCloseAgain /\ Edge(<<"Close", "-", "again">>)
  \/ \E k \in {"one", "re"} : RouteStage(k) /\ Edge(<<"Stage", k, "ok">>)
  \/ \E k \in {"one", "re"} : RouteStageRefused(k) /\ Edge(<<"Stage", k, IF st.closed THEN "closed" ELSE "full">>)
  \/ RouteActivate /\ Edge(<<"Activate", "-", "ok">>)
  \/ RouteActivateExpired /\ Edge(<<"Activate", "-", "expired">>)
  \/ RouteActivateRefused /\ Edge(<<"Activate", "-", IF st.closed THEN "closed" ELSE "none">>)
  \/ RouteClose /\ Edge(<<"CloseRoute", "-", "ok">>)
  \/ RouteCloseRefused /\ Edge(<<"CloseRoute", "-", IF st.closed THEN "closed" ELSE "none">>)
  \/ RouteCloseRetired /\ Edge(<<"CloseRetired", "-", "-">>)
  \/ RouteServe /\ Edge(<<"Serve", "live", "ok">>)
  \/ \E k \in {"live", "staged", "old"} :
       /\ RouteServeRefused(k)
       /\ Edge(<<"Serve", k,
                 IF ~(CASE k = "live" -> st.live # "none" [] k = "staged" -> st.stage # "none" [] k = "old" -> st.old)
                 THEN "none"
                 ELSE IF k = "live" /\ Admitted THEN "full" ELSE "refused">>)
  \/ RouteServeEnd /\ Edge(<<"ServeEnd", "-", "ok">>)
  \/ RouteServeIdle /\ Edge(<<"ServeEnd", "-", "none">>)
  \/ RouteExpire /\ Edge(<<"Advance", "-", "-">>)
  \/ RouteTick /\ Edge(<<"Tick", "-", "-">>)
  \/ RouteClientClose /\ Edge(<<"Close", "-", "closed">>)
  \/ RouteClientCloseAgain /\ Edge(<<"Close", "-", "again">>)
  \/ Terminal /\ Edge(<<"Terminal", "-", "-">>)

PSpec == Init /\ [][PNext]_st
=============================================================================
