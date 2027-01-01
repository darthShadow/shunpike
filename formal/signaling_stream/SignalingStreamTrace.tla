------------------------- MODULE SignalingStreamTrace -------------------------
(***************************************************************************)
(* Accepts the calls and outcomes of one recorded run, in order. TLC must  *)
(* violate TraceNotDone: that is, take every recorded event.               *)
(***************************************************************************)
EXTENDS SignalingStream, TraceData, Sequences

CONSTANTS Planned, Part

ASSUME PlannedCount == Planned > 0 /\ Len(Trace) = Planned

VARIABLE idx

Result(e) ==
  CASE e[1] = "Connect" -> ConnectR
    [] e[1] = "DialOK" -> DialOKR
    [] e[1] = "DialError" -> DialErrorR
    [] e[1] = "ServerKey" -> ServerKeyR
    [] e[1] = "BadGreeting" -> BadGreetingR
    [] e[1] = "Deadline" -> ContextEndR("deadline")
    [] e[1] = "CallerCancel" -> ContextEndR("canceled")
    [] e[1] = "CloseLands" -> CloseLandsR(e[2])
    [] e[1] = "ReadFails" -> ReadFailsR
    [] e[1] = "CloseClient" -> CloseClientR
    [] e[1] = "Read" -> ReadR
    [] e[1] = "PeerMessage" -> PeerSendsR("msg")
    [] e[1] = "PeerHalfWrong" -> PeerSendsR("wrong")
    [] e[1] = "PeerClose" -> PeerSendsR("close")
    [] e[1] = "PeerDrop" -> PeerDropR
    [] e[1] = "ReadDeadline" -> ReadDeadlineR
    [] e[1] = "CloseConn" -> CloseConnR

Matches(e) ==
  /\ Result(e).out = e[3]
  /\ UNCHANGED followed
  /\ IF part = "dial"
     THEN d' = Result(e).s /\ UNCHANGED r
     ELSE r' = Result(e).s /\ UNCHANGED d

TraceInit == part = Part /\ d = D0 /\ r = R0 /\ followed = FALSE /\ idx = 1

TraceNext ==
  \/ idx <= Len(Trace) /\ Matches(Trace[idx]) /\ idx' = idx + 1 /\ UNCHANGED part
  \/ idx > Len(Trace) /\ UNCHANGED <<vars, idx>>

TraceSpec == TraceInit /\ [][TraceNext]_<<vars, idx>>

TraceNotDone == idx <= Len(Trace)
=============================================================================
