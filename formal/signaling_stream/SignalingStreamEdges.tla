------------------------- MODULE SignalingStreamEdges -------------------------
(***************************************************************************)
(* SignalingStream with every step a test can make printed once, for the   *)
(* replay tests. A test makes a Read and a deadline whole, so the states   *)
(* here are those between calls.                                           *)
(***************************************************************************)
EXTENDS SignalingStream, TLC

Edge(name, arg, out) ==
  PrintT(<<"EDGE", part, d, r, <<name, arg, out>>, part', d', r', "END">>)

EdgeNext ==
  \/ Connect /\ Edge("Connect", "-", ConnectR.out)
  \/ DialOK /\ Edge("DialOK", "-", DialOKR.out)
  \/ DialError /\ Edge("DialError", "-", DialErrorR.out)
  \/ ServerKey /\ Edge("ServerKey", "-", ServerKeyR.out)
  \/ BadGreeting /\ Edge("BadGreeting", "-", BadGreetingR.out)
  \/ Deadline /\ Edge("Deadline", "-", ContextEndR("deadline").out)
  \/ CallerCancel /\ Edge("CallerCancel", "-", ContextEndR("canceled").out)
  \/ \E stream \in {"cur", "old"} :
       CloseLands(stream) /\ Edge("CloseLands", stream, CloseLandsR(stream).out)
  \/ ReadFails /\ Edge("ReadFails", "-", ReadFailsR.out)
  \/ CloseClient /\ Edge("CloseClient", "-", CloseClientR.out)
  \/ Read /\ Edge("Read", "-", ReadR.out)
  \/ PeerMessage /\ Edge("PeerMessage", "-", PeerSendsR("msg").out)
  \/ PeerHalfWrong /\ Edge("PeerHalfWrong", "-", PeerSendsR("wrong").out)
  \/ PeerClose /\ Edge("PeerClose", "-", PeerSendsR("close").out)
  \/ PeerDrop /\ Edge("PeerDrop", "-", PeerDropR.out)
  \/ ReadDeadline /\ Edge("ReadDeadline", "-", ReadDeadlineR.out)
  \/ CloseConn /\ Edge("CloseConn", "-", CloseConnR.out)

\* No edge says which stream is followed, so none is: followed' is set first, and
\* the actions only test it.
EdgeSpec == Init /\ [][followed' = followed /\ EdgeNext]_vars
=============================================================================
