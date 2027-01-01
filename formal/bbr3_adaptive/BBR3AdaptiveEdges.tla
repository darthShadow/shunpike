------------------------- MODULE BBR3AdaptiveEdges -------------------------
(***************************************************************************)
(* The census of the decision table: both searches in one, printing each    *)
(* table row a step reads.  TestBBR3FormalDecisionCensus reads it.          *)
(***************************************************************************)
EXTENDS BBR3Adaptive

EdgeInit == TLCSet(1, {}) /\ (BaseInit \/ CheckInit)

EdgeSpec == EdgeInit /\ [][Next]_vars

EmitKey(tbl, key) ==
    IF <<tbl, key>> \in TLCGet(1) THEN TRUE
    ELSE /\ TLCSet(1, TLCGet(1) \cup {<<tbl, key>>})
         /\ PrintT(<<"KEY", tbl, key>>)
=============================================================================
