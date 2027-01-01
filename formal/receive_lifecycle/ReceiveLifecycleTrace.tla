---------------------- MODULE ReceiveLifecycleTrace ----------------------
\* Accepts a run that a Go test recorded on the real code: each entry of Trace
\* is <<call, outcome, the part's state tuple after>>. <<"Reset">> starts a fresh
\* engine or bind. The run is accepted when TraceNotDone is violated.
EXTENDS ReceiveLifecycle, TraceData

CONSTANT Planned
VARIABLE idx

ASSUME PlannedCount == Planned > 0 /\ Len(Trace) = Planned

EngineEntry(c, o, s) ==
  /\ \/ c[1] = "Recv" /\ Recv(c[2], c[3]) /\ o = Out(RecvRes(c[2], c[3]))
     \/ c[1] = "RecvErr" /\ RecvErr(c[2]) /\ o = Out(RecvErrRes(c[2]))
     \/ c[1] = "DeliverReturn" /\ DeliverReturn(c[2]) /\ o = Out(DeliverRes(c[2]))
     \/ c[1] = "OnErrReturn" /\ OnErrReturn(c[2]) /\ o = Out(OnErrRes(c[2]))
     \/ c[1] = "Subscribe" /\ Subscribe /\ o = SubscribeOut
     \/ c[1] = "SubscribeReturn" /\ SubscribeReturn /\ o = Out(SubscribeReturnRes)
     \/ c[1] = "Unsubscribe" /\ Unsubscribe /\ o = Out(UnsubscribeRes)
     \/ c[1] = "Close" /\ Close /\ o = Out(CloseRes)
     \/ c[1] = "CloseOnErrReturn" /\ CloseOnErrReturn /\ o = Out(CloseOnErrRes)
     \/ c[1] = "BindCloseReturn" /\ BindCloseReturn /\ o = Out(BindCloseRes)
     \/ c[1] = "PermitEnd" /\ PermitEnd /\ o = Out(PermitEndRes)
     \/ c[1] = "Reset" /\ EngineStep(EngInit) /\ o = "ok"
  /\ EngKey' = s

BindEntry(c, o, s) ==
  /\ \/ c[1] = "Open" /\ Open
     \/ c[1] = "BindClose" /\ BindClose
     \/ c[1] = "Rebind" /\ Rebind(c[2])
     \/ c[1] = "Call" /\ Call(c[2])
     \/ c[1] = "ReadData" /\ ReadData(c[2])
     \/ c[1] = "ReadErr" /\ ReadErr(c[2])
     \/ c[1] = "Reset" /\ BindStep(BindInit)
  /\ o = "ok"
  /\ BindKey' = s

Entry(e) ==
  \/ part = "engine" /\ EngineEntry(e[1], e[2], e[3])
  \/ part = "bind" /\ BindEntry(e[1], e[2], e[3])

TraceInit == Init /\ idx = 1
TraceNext ==
  \/ idx <= Len(Trace) /\ Entry(Trace[idx]) /\ idx' = idx + 1
  \/ idx > Len(Trace) /\ UNCHANGED <<vars, idx>>
TraceNotDone == idx <= Len(Trace)
TraceSpec == TraceInit /\ [][TraceNext]_<<vars, idx>>
=============================================================================
