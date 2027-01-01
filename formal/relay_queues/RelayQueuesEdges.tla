------------------------- MODULE RelayQueuesEdges -------------------------
\* Every step TLC generates, printed as an edge for TestRelayQueuesReplay: the state before, the step with its argument
\* and outcome, and the state after. No variable is added.
EXTENDS RelayQueues, TLC

Edge(e) == PrintT(<<"EDGE", vars, e, vars', "END">>)

PNext ==
  \/ SamplePolicyAdmit /\ Edge(<<"SamplePolicyAdmit", "-", "-">>)
  \/ SamplePolicyRefuse /\ Edge(<<"SamplePolicyRefuse", "-", SendRule("data", "refuse", "empty")[3]>>)
  \/ \E contended \in BOOLEAN :
       EnqueueData(contended) /\ Edge(<<"EnqueueData", contended, Outcome("data", contended)>>)
  \/ \E contended \in BOOLEAN :
       EnqueueDisco(contended) /\ Edge(<<"EnqueueDisco", contended, Outcome("disco", contended)>>)
  \/ WriterDequeueDisco /\ Edge(<<"WriterDequeueDisco", "-", "-">>)
  \/ WriterDequeueData /\ Edge(<<"WriterDequeueData", "-", "-">>)
  \/ RelaySendOK /\ Edge(<<"RelaySendOK", "-", held[1]>>)
  \/ RelaySendFail /\ Edge(<<"RelaySendFail", "-", held[1]>>)
  \/ ToggleStall /\ Edge(<<"ToggleStall", "-", "-">>)
  \/ Close /\ Edge(<<"Close", "-", "-">>)
  \/ Terminal /\ Edge(<<"Terminal", "-", "-">>)

PSpec == Init /\ [][PNext]_vars
=============================================================================
