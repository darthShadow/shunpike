------------------------- MODULE StatsSnapshotEdges -------------------------
\* StatsSnapshot, printing every edge TLC generates for the Go replay tests. It adds no variable. An edge holds the
\* variables before, the step as <<name, parameters, outcome>> and the variables after. "-" stands for a step with one
\* outcome.
EXTENDS StatsSnapshot, TLC

Edge(e) == PrintT(<<"EDGE", vars, e, vars', "END">>)

\* Every reader calls about the rate and the size, and one of them about the pair: the edges of two calls of the pair
\* are more than a run can search.
EdgeCallers(p) == IF p = "pair" THEN {CHOOSE i \in Readers : TRUE} ELSE Readers

PNext ==
  \/ Send /\ Edge(<<"Send", "-">>)
  \/ \E p \in Packets : AckPacket(p) /\ Edge(<<"AckPacket", p, IF p \in tracked /\ p > newest THEN "published" ELSE "kept">>)
  \/ StoreSentAt /\ Edge(<<"StoreSentAt", "-">>)
  \/ StoreRecvAt /\ Edge(<<"StoreRecvAt", "-">>)
  \/ StoreSeq /\ Edge(<<"StoreSeq", "-">>)
  \/ MigratedPath /\ Edge(<<"MigratedPath", "-">>)
  \/ ClearPair /\ Edge(<<"ClearPair", "-">>)
  \/ ClearRate /\ Edge(<<"ClearRate", "-">>)
  \/ ResetSize /\ Edge(<<"ResetSize", "-">>)
  \/ PublishRate /\ Edge(<<"PublishRate", "-">>)
  \/ SendProbe /\ Edge(<<"SendProbe", "-">>)
  \/ AckProbe /\ Edge(<<"AckProbe", IF probeTracked THEN "stored" ELSE "ignored">>)
  \/ \E i \in Readers : LoadSeq(i) /\ Edge(<<"LoadSeq", i, "-">>)
  \/ \E i \in Readers : LoadSentAt(i) /\ Edge(<<"LoadSentAt", i, "-">>)
  \/ \E i \in Readers : LoadRecvAt(i) /\ Edge(<<"LoadRecvAt", i, "-">>)
  \/ \E i \in Readers : CheckSeq(i)
       /\ Edge(<<"CheckSeq", i, IF rd'[i].step = "start" THEN "again" ELSE IF rd'[i].gaveUp THEN "zeros" ELSE "pair">>)
  \/ \E i \in Readers : LoadSize(i) /\ Edge(<<"LoadSize", i, "-">>)
  \/ \E i \in Readers : LoadRate(i) /\ Edge(<<"LoadRate", i, "-">>)
  \/ Finished /\ Edge(<<"Finished", "-">>)

PSpec == Init /\ [][PNext]_vars
=============================================================================
