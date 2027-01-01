---- MODULE MagicsockSendEdges ----
(***************************************************************************)
(* Every step of MagicsockSend that TLC generates, printed once as         *)
(* <<"EDGE", state, event, next state, "END">>. The event is the step's    *)
(* name, its parameters and, last, what the step does about a rebind or a  *)
(* ping, or "-". The state is written for one local sender "l1" and one    *)
(* train sender "t1" of two batches.                                       *)
(***************************************************************************)
EXTENDS MagicsockSend, TLC

ASSUME Locals = {"l1"} /\ Trains = {"t1"} /\ Batches = 2

State ==
    <<flag, loc["l1"].st, loc["l1"].current, loc["l1"].replaced,
      trn["t1"].st, trn["t1"].i, trn["t1"].current, trn["t1"].replaced, trn["t1"].addr,
      batch["t1"][1], batch["t1"][2], staleDenial, pingedDenied>>

Edge(e) == PrintT(<<"EDGE", State, e, State', "END">>)

Said(c, a, e, throttled) == IF Rebinds(c, a, e, throttled) THEN "rebind" ELSE "norebind"
LocalSaid(l, e, throttled) == Said(loc[l].current, "local", e, throttled)
TrainSaid(t, e, throttled) == Said(trn[t].current, trn[t].addr, e, throttled)

EdgeNext ==
    \/ \E l \in Locals : SenderStartLocal(l) /\ Edge(<<"SenderStartLocal", l, "-">>)
    \/ \E l \in Locals :
        DiscoPingLocal(l) /\ Edge(<<"DiscoPingLocal", l, IF Skips THEN "skip" ELSE "ping">>)
    \/ \E l \in Locals : SenderLocalOK(l) /\ Edge(<<"SenderLocalOK", l, "-">>)
    \/ \E l \in Locals :
        SenderLocalEPERM(l) /\ Edge(<<"SenderLocalEPERM", l, LocalSaid(l, "eperm", FALSE)>>)
    \/ \E l \in Locals, f \in LocalFailures :
        SenderLocalError(l, f) /\ Edge(<<"SenderLocalError", l, f[1], f[2], LocalSaid(l, f[1], f[2])>>)
    \/ \E l \in Locals : SenderLocalRetry(l) /\ Edge(<<"SenderLocalRetry", l, "-">>)
    \/ \E t \in Trains, a \in Addrs : SenderStartTrain(t, a) /\ Edge(<<"SenderStartTrain", t, a, "-">>)
    \/ \E t \in Trains : TrainDeclined(t) /\ Edge(<<"TrainDeclined", t, "-">>)
    \/ \E t \in Trains : BatchSendOK(t) /\ Edge(<<"BatchSendOK", t, "-">>)
    \/ \E t \in Trains : BatchGSODisableNilErr(t) /\ Edge(<<"BatchGSODisableNilErr", t, "-">>)
    \/ \E t \in Trains, f \in TrainFailures :
        BatchSendError(t, f) /\ Edge(<<"BatchSendError", t, f[1], f[2], TrainSaid(t, f[1], f[2])>>)
    \/ \E t \in Trains :
        BatchEINVALPartialPrefixFail(t)
        /\ Edge(<<"BatchEINVALPartialPrefixFail", t, TrainSaid(t, "other", FALSE)>>)
    \/ \E t \in Trains : BatchGSODisableWithErr(t) /\ Edge(<<"BatchGSODisableWithErr", t, "-">>)
    \/ \E t \in Trains, how \in ReplacedCauses :
        BatchFailedOnReplacedSocket(t, how) /\ Edge(<<"BatchFailedOnReplacedSocket", t, how, "-">>)
    \/ ClearDenial /\ Edge(<<"ClearDenial", "-">>)
    \/ RebindSocket /\ Edge(<<"RebindSocket", "-">>)

EdgeSpec == Init /\ [][EdgeNext]_vars
====
