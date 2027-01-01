---- MODULE CoordClientTrace ----
\* Accepts one recorded run: TraceData.tla, which TestCoordClientTraces or TestCoordinationTraces writes, defines
\* Trace. A configuration states how many events its run records.
\*
\* An event of the client part is <<call, argument, netmap of the peers, refusal mark>>, with the netmap and the mark
\* read after the step. An event of the device part is <<call, run, Retry-After slot, where that run's loop is>>.
EXTENDS CoordClient, TraceData, Sequences

CONSTANTS Planned, Part

ASSUME PlannedCount == Planned > 0 /\ Len(Trace) = Planned

VARIABLE idx

ClientStep(e) ==
  /\ \/ e[1] = "Send" /\ Send /\ named' = e[2]
     \/ e[1] = "RecvOK" /\ RecvOK /\ got' = e[2]
     \/ e[1] = "Apply" /\ Apply
     \/ e[1] = "Recv429" /\ Recv429
     \/ e[1] = "RecvCanceled" /\ RecvCanceled
     \/ e[1] = "IdleWake" /\ IdleWake
     \/ e[1] = "RetryWake" /\ RetryWake
     \/ e[1] = "RegisterRefused" /\ RegisterRefused
     \/ e[1] = "ListingChanges" /\ ListingChanges(e[2])
  /\ peers' = e[3]
  /\ expired' = e[4]

DeviceStep(e) ==
  /\ \/ e[1] = "DevStatus" /\ DevStatus(e[2], TRUE)
     \/ e[1] = "DevFail" /\ DevFail(e[2])
     \/ e[1] = "DevCheck" /\ DevCheck(e[2])
     \/ e[1] = "DevTake" /\ DevTake(e[2])
     \/ e[1] = "DevWake" /\ DevWake(e[2])
     \/ e[1] = "DevReplace" /\ DevReplace
  /\ slot' = e[3]
  /\ run'[e[2]] = e[4]

TraceInit == Init /\ part = Part /\ idx = 1

TraceNext ==
  \/ /\ idx <= Len(Trace)
     /\ IF part = "client" THEN ClientStep(Trace[idx]) ELSE DeviceStep(Trace[idx])
     /\ idx' = idx + 1
  \/ idx > Len(Trace) /\ UNCHANGED <<vars, idx>>

TraceNotDone == idx <= Len(Trace)

TraceSpec == TraceInit /\ [][TraceNext]_<<vars, idx>>
====
