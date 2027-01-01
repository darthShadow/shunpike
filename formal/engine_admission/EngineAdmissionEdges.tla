---- MODULE EngineAdmissionEdges ----
\* Every step TLC generates, printed as an edge for TestEngineAdmissionReplay. An event is
\* <<call, peer, argument, outcome>>, with peer 0 for a call of the engine.
EXTENDS EngineAdmission, TLC

Edge(e) ==
  PrintT(<<"EDGE", eng, lease, proto, reserved, active, att, drained, e,
           eng', lease', proto', reserved', active', att', drained', "END">>)

PNext ==
  \/ \E p \in Peers : ReserveIncoming(p) /\ Edge(<<"Reserve", p, "connContext", "ok">>)
  \/ \E p \in Peers : ReserveOutgoing(p) /\ Edge(<<"Reserve", p, "reserveDial", "ok">>)
  \/ \E p \in Peers, c \in Reserves : RefuseShutdown(p, c) /\ Edge(<<"Reserve", p, c, "shutdown">>)
  \/ \E p \in Peers, c \in Reserves : RefuseLease(p, c) /\ Edge(<<"Reserve", p, c, "nolease">>)
  \/ \E p \in Peers, c \in Reserves : RefuseCap(p, c) /\ Edge(<<"Reserve", p, c, "cap">>)
  \/ \E p \in Peers : RefuseProto(p) /\ Edge(<<"Reserve", p, "connContext", "proto">>)
  \/ \E p \in Peers :
       AdmitConn(p, InReserved) /\ Edge(<<"Admit", p, InReserved, Outcome("admitAccepted", p, TRUE, FALSE)[1]>>)
  \* A connection that already ended shows no reason of its refusal.
  \/ \E p \in Peers, s \in {InDead, InReleased} : AdmitConn(p, s) /\ Edge(<<"Admit", p, s, "refused">>)
  \/ \E p \in Peers : AdmitDialed(p) /\ Edge(<<"Admit", p, OutReserved, Outcome("admitDialed", p, TRUE, FALSE)[1]>>)
  \/ \E p \in Peers, s \in {InDead, InEnded, InHandler} : ReleaseReservation(p, s) /\ Edge(<<"Release", p, s, "ok">>)
  \/ \E p \in Peers : DialFail(p) /\ Edge(<<"DialFail", p, OutReserved, "ok">>)
  \/ \E p \in Peers : DropQueued(p) /\ Edge(<<"Drop", p, InReleased, "ok">>)
  \/ \E p \in Peers, s \in {InReserved, InAdmitted, OutAdmitted} : ConnClose(p, s) /\ Edge(<<"ConnClose", p, s, "ok">>)
  \/ \E p \in Peers, s \in {InEnded, OutEnded} : RemoveConn(p, s) /\ Edge(<<"Remove", p, s, "ok">>)
  \/ \E p \in Peers, s \in {InAdmitted, InHandler} : HandlerReturn(p, s) /\ Edge(<<"HandlerReturn", p, s, "ok">>)
  \/ \E p \in Peers : RegisterPeer(p) /\ Edge(<<"Register", p, 0, "ok">>)
  \/ \E p \in Peers : ExpireLease(p) /\ Edge(<<"Expire", p, 0, "ok">>)
  \/ \E p \in Peers : UnregisterPeer(p) /\ Edge(<<"Unregister", p, 0, "ok">>)
  \/ HandleProtocol /\ Edge(<<"Handle", 0, 0, "ok">>)
  \/ UnregisterProtocol /\ Edge(<<"Unhandle", 0, 0, "ok">>)
  \/ ShutdownStart /\ Edge(<<"Shutdown", 0, 0, "ok">>)
  \/ SetClosedFlag /\ Edge(<<"Close", 0, 0, "ok">>)
  \/ CloseReturn /\ Edge(<<"CloseReturn", 0, 0, "ok">>)

PSpec == Init /\ [][PNext]_vars
====
