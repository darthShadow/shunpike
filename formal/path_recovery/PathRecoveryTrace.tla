------------------------- MODULE PathRecoveryTrace -------------------------
(***************************************************************************)
(* Accepts what a run of two engines showed, in order. TLC must violate    *)
(* TraceNotDone: that is, take every recorded event. TraceData is the      *)
(* module the Go test writes from the run.                                 *)
(*                                                                         *)
(* An event is what one peer's path to the other became ("cur", "old" or   *)
(* "down"), or what the test did to the network ("cut", "rebind", "heal"). *)
(* Every other step of the model happens without a record.                 *)
(***************************************************************************)
EXTENDS PathRecovery, TraceData, Sequences

CONSTANT Planned

ASSUME PlannedCount == Planned > 0 /\ Len(Trace) = Planned

VARIABLE idx

TraceInit == Init /\ idx = 1

Obs(p) == IF Trusted(p) THEN best[p] ELSE "down"

Recorded(e, i) == i <= Len(Trace) /\ Trace[i] = e

\* The paths that a step changed show in the run, one event each. A tick can
\* end both windows at once, so the next events, in either order, are exactly
\* what the step changed. A path's next value is taken over all of Peers: TLC
\* cannot prime an expression about a peer picked by a primed one.
Shows ==
  LET shown == {<<Obs(p)', p>> : p \in Peers} \ {<<Obs(p), p>> : p \in Peers}
      last == idx + Cardinality(shown) - 1
  IN
    /\ last <= Len(Trace)
    /\ {Trace[i] : i \in idx..last} = shown
    /\ idx' = last + 1

\* The two engines cannot reach each other from the recorded cut to the heal.
Cut == healed = "no" /\ \E i \in 1..(idx - 1) : Trace[i] = <<"cut">>

\* No disco ping or reply arrives while the network is cut. A CallMeMaybe does:
\* signaling stays reachable.
Unrecorded ==
  \/ \E p \in Peers : RunTimer(p)
  \/ \E p \in Peers : Expire(p)
  \/ ~Cut /\ \E p \in Peers : DeliverPing(p)
  \/ ~Cut /\ \E p \in Peers : DeliverPong(p)
  \/ ~Cut /\ \E p \in Peers : LeaveAlternate(p)
  \/ \E p \in Peers : DeliverCallMeMaybe(p)
  \/ \E p \in Peers : Restun(p)
  \/ Cut /\ \E p \in Peers : LoseExchange(p)
  \/ Tick

TraceNext ==
  \/ Unrecorded /\ Shows
  \/ /\ Recorded(<<"cut">>, idx)
     /\ idx' = idx + 1
     /\ UNCHANGED vars
  \/ \E p \in Peers :
       /\ Recorded(<<"rebind", p>>, idx)
       /\ NatRebind(p)
       /\ idx' = idx + 1
  \/ /\ Recorded(<<"heal">>, idx)
     /\ Heal
     /\ idx' = idx + 1

TraceNotDone == idx <= Len(Trace)

TraceSpec == TraceInit /\ [][TraceNext]_<<vars, idx>>
=============================================================================
