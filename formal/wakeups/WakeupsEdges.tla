--------------------------- MODULE WakeupsEdges ---------------------------
\* Each step of Wakeups, printing itself once: the state before, the call with its outcome, and the state after. No
\* variable is added. LeaseDueSignal is left out: the code takes it or LeaseWait at random, and no test can choose.
EXTENDS Wakeups, TLC

Edge(e) == PrintT(<<"EDGE", Shown, e, Shown', "END">>)

PNext ==
  \/ \E a \in Actors : NetAsk(a) /\ Edge(<<"NetAsk", a, "-">>)
  \/ \E a \in Actors : NetGo(a) /\ Edge(<<"NetGo", a, "-">>)
  \/ \E a \in Actors : NetFinish(a) /\ Edge(<<"NetFinish", a, "-">>)
  \/ \E a \in Actors : NetCancel(a) /\ Edge(<<"NetCancel", a, "-">>)
  \/ NetWrite /\ Edge(<<"NetWrite", "-">>)
  \/ NetWake /\ Edge(<<"NetWake", "-">>)
  \/ \E a \in Actors : ChgCall(a) /\ Edge(<<"ChgCall", a, ChgCallOutcome(a)>>)
  \/ ChgChange /\ Edge(<<"ChgChange", "-">>)
  \/ \E a \in Actors : ChgCancel(a) /\ Edge(<<"ChgCancel", a, "-">>)
  \/ ChgClose /\ Edge(<<"ChgClose", "-">>)
  \/ \E a \in Actors : StoReserve(a) /\ Edge(<<"StoReserve", a, StoReserveOutcome(a)>>)
  \/ StoStore /\ Edge(<<"StoStore", "-">>)
  \/ StoRenew /\ Edge(<<"StoRenew", "-">>)
  \/ StoClear /\ Edge(<<"StoClear", "-">>)
  \/ \E a \in Actors : StoTake(a) /\ Edge(<<"StoTake", a, StoTakeOutcome(a)>>)
  \/ \E a \in Actors : StoStop(a) /\ Edge(<<"StoStop", a, "-">>)
  \/ StoLeave /\ Edge(<<"StoLeave", "-">>)
  \/ StoJoin /\ Edge(<<"StoJoin", "-">>)
  \/ \E a \in Actors : LnkChange(a) /\ Edge(<<"LnkChange", a, "-">>)
  \/ LnkWake /\ Edge(<<"LnkWake", "-">>)
  \/ LnkRead /\ Edge(<<"LnkRead", "-">>)
  \/ LnkRecv /\ Edge(<<"LnkRecv", LnkRecvOutcome>>)
  \/ LnkCancel /\ Edge(<<"LnkCancel", "-">>)
  \/ LnkClose /\ Edge(<<"LnkClose", "-">>)
  \/ \E a \in Actors, d \in 1..MaxLease : LeaseSet(a, d) /\ Edge(<<"LeaseSet", a, d, "-">>)
  \/ \E a \in Actors : LeaseDrop(a) /\ Edge(<<"LeaseDrop", a, "-">>)
  \/ LeaseSignal /\ Edge(<<"LeaseSignal", "-">>)
  \/ LeaseWait /\ Edge(<<"LeaseWait", "-">>)
  \/ LeaseExpire /\ Edge(<<"LeaseExpire", "-">>)
  \/ LeaseTick /\ Edge(<<"LeaseTick", "-">>)
  \/ SwpChange /\ Edge(<<"SwpChange", "-">>)
  \/ SwpEnd /\ Edge(<<"SwpEnd", "-">>)
  \/ \E a \in Actors : AccCall(a) /\ Edge(<<"AccCall", a, "-">>)
  \/ \E a \in Actors : AccLock(a) /\ Edge(<<"AccLock", a, "-">>)
  \/ \E a \in Actors : AccWake(a) /\ Edge(<<"AccWake", a, "-">>)
  \/ \E a \in Actors : AccCancel(a) /\ Edge(<<"AccCancel", a, "-">>)
  \/ AccOpen /\ Edge(<<"AccOpen", "-">>)
  \/ AccClose /\ Edge(<<"AccClose", "-">>)

PSpec == Init /\ [][PNext]_vars
=============================================================================
