---------------------- MODULE DirectoryRevocationEdges ----------------------
\* Every step of one replica's enrollment changes and directory, printed as an
\* edge for TestDirectoryRevocationReplay: the state before, the event as
\* <<step, parameter, parameter, outcome>>, and the state after.  A step that
\* cannot happen is an edge that leaves the state as it is.
EXTENDS DirectoryRevocation

\* The variables that change in this mode, with keys "k1" and "k2".
Read(k) == <<pend[k].on, pend[k].ans, pend[k].again, pend[k].hit>>
Seen == <<store["k1"], store["k2"], cache["k1"], cache["k2"],
          Read("k1"), Read("k2"), slot["k1"], slot["k2"], refreshing,
          op.kind, op.dev, op.key, op.tries,
          "k1" \in op.keys, "k2" \in op.keys, op.why>>

Edge(e) == PrintT(<<"EDGE", Seen, e, Seen', "END">>)
Refused(e) == UNCHANGED vars /\ Edge(e)

EdgeNext ==
    \/ \E d \in Devs, k \in Keys :
          \/ Write(d, k) /\ Edge(<<"Write", d, k, "ok">>)
          \/ Conflicts(d, k) /\ Refused(<<"Write", d, k, "conflict">>)
    \/ \E d \in Devs : Remove(d) /\ Edge(<<"Remove", d, "-", "-">>)
    \/ \E k \in Keys : Lookup(k) /\ Edge(<<"Lookup", k, "-", "-">>)
    \/ \E k \in Keys :
          \/ Land(k, "ok") /\ Edge(<<"Land", k, "-", "-">>)
          \/ ~pend[k].on /\ Refused(<<"Land", k, "-", "-">>)
    \/ \E k \in Keys : Invalidate(k) /\ Edge(<<"Invalidate", k, "-", "-">>)
    \/ \E d \in Devs :
          \/ WithdrawCall(d) /\ Edge(<<"WithdrawCall", d, "-", "-">>)
          \/ op.kind # "idle" /\ Refused(<<"WithdrawCall", d, "-", "-">>)
    \/ WithdrawRead
       /\ Edge(<<"WithdrawRead", "-", "-", IF Absent THEN "ok" ELSE "-">>)
    \/ op.kind # "wread" /\ Refused(<<"WithdrawRead", "-", "-", "-">>)
    \/ WithdrawDelete
       /\ Edge(<<"WithdrawDelete", "-", "-",
                 IF store[op.key] = op.dev THEN "ok"
                 ELSE IF op.tries = 3 THEN "unavailable" ELSE "-">>)
    \/ op.kind # "wdel" /\ Refused(<<"WithdrawDelete", "-", "-", "-">>)
    \/ \E d \in Devs, k \in Keys :
          \/ EnrollCall(d, k) /\ Edge(<<"EnrollCall", d, k, "-">>)
          \/ op.kind # "idle" /\ Refused(<<"EnrollCall", d, k, "-">>)
    \/ EnrollPut
       /\ Edge(<<"EnrollPut", "-", "-",
                 IF Conflicts(op.dev, op.key) THEN "conflict" ELSE "ok">>)
    \/ op.kind # "eput" /\ Refused(<<"EnrollPut", "-", "-", "-">>)
    \/ Evict
       /\ Edge(<<"Evict", "-", "-",
                 IF op.why \in {"withdraw", "enroll"} THEN "ok" ELSE op.why>>)
    \/ op.kind # "evict" /\ Refused(<<"Evict", "-", "-", "-">>)

EdgeSpec == Init /\ [][EdgeNext]_vars
=============================================================================
