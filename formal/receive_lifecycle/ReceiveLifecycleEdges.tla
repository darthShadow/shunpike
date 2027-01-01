---------------------- MODULE ReceiveLifecycleEdges ----------------------
\* ReceiveLifecycle, printing every edge TLC generates for the Go replay tests.
\* It adds no variable. An edge holds the part, that part's state before, the
\* step as <<call, outcome>> and the state after; InvPartsApart says the other
\* parts do not change.
EXTENDS ReceiveLifecycle, TLC

Mine == CASE part = "engine" -> EngKey [] part = "bind" -> BindKey [] OTHER -> QueKey
Edge(c, o) == PrintT(<<"EDGE", part, Mine, <<c, o>>, Mine', "END">>)

EdgeNext ==
  \/ \E w \in Workers, n \in 1..MaxBatch : Recv(w, n) /\ Edge(<<"Recv", w, n>>, Out(RecvRes(w, n)))
  \/ \E w \in Workers : RecvErr(w) /\ Edge(<<"RecvErr", w>>, Out(RecvErrRes(w)))
  \/ \E w \in Workers : DeliverReturn(w) /\ Edge(<<"DeliverReturn", w>>, Out(DeliverRes(w)))
  \/ \E w \in Workers : OnErrReturn(w) /\ Edge(<<"OnErrReturn", w>>, Out(OnErrRes(w)))
  \/ Subscribe /\ Edge(<<"Subscribe">>, SubscribeOut)
  \/ SubscribeReturn /\ Edge(<<"SubscribeReturn">>, Out(SubscribeReturnRes))
  \/ Unsubscribe /\ Edge(<<"Unsubscribe">>, Out(UnsubscribeRes))
  \/ Close /\ Edge(<<"Close">>, Out(CloseRes))
  \/ CloseOnErrReturn /\ Edge(<<"CloseOnErrReturn">>, Out(CloseOnErrRes))
  \/ BindCloseReturn /\ Edge(<<"BindCloseReturn">>, Out(BindCloseRes))
  \/ PermitEnd /\ Edge(<<"PermitEnd">>, Out(PermitEndRes))
  \/ EngineDone /\ Edge(<<"EngineDone">>, "ok")
  \/ Open /\ Edge(<<"Open">>, "ok")
  \/ BindClose /\ Edge(<<"BindClose">>, "ok")
  \/ \E ok \in BOOLEAN : Rebind(ok) /\ Edge(<<"Rebind", ok>>, "ok")
  \/ \E r \in Readers : Call(r) /\ Edge(<<"Call", r>>, "ok")
  \/ \E r \in Readers : ReadData(r) /\ Edge(<<"ReadData", r>>, "ok")
  \/ \E r \in Readers : ReadErr(r) /\ Edge(<<"ReadErr", r>>, "ok")
  \/ BindDone /\ Edge(<<"BindDone">>, "ok")
  \/ \E p \in Pushers, s \in 1..2 : Push(p, s) /\ Edge(<<"Push", p, s>>, Attempt(que, p, s).out)
  \/ \E p \in Pushers : Recheck(p) /\ Edge(<<"Recheck", p>>, Attempt(que, p, que.push[p][2]).out)
  \/ \E p \in Pushers : DropStart(p) /\ Edge(<<"DropStart", p>>, "ok")
  \/ \E p \in Pushers : DropReturn(p) /\ Edge(<<"DropReturn", p>>, "ok")
  \/ Pop /\ Edge(<<"Pop">>, "ok")
  \/ SwapActive /\ Edge(<<"SwapActive">>, "ok")
  \/ RunExit /\ Edge(<<"RunExit">>, "ok")
  \/ TransportClose /\ Edge(<<"TransportClose">>, "ok")
  \/ Detach /\ Edge(<<"Detach">>, "ok")
  \/ Detached /\ Edge(<<"Detached">>, "ok")
  \/ TracerClose /\ Edge(<<"TracerClose">>, "ok")
  \/ QueueDone /\ Edge(<<"QueueDone">>, "ok")

EdgeSpec == Init /\ [][EdgeNext]_vars
=============================================================================
