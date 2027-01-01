-------------------------- MODULE HTTP3PoolTrace --------------------------
(***************************************************************************)
(* Accepts a run of peerhttp3 that engine/peerhttp3/pool_formal_test.go    *)
(* recorded. Trace holds pairs <<name, argument>>: a step the test drove,  *)
(* or <<"See", observation>> for what it then read. The steps the code     *)
(* takes by itself are not recorded; each is taken as soon as the model    *)
(* enables it, and nothing is seen while one is still to come. So a step   *)
(* that the code skips is refused like a step it should not take. TLC ends *)
(* with TraceNotDone violated exactly when the whole run is accepted.      *)
(***************************************************************************)
EXTENDS HTTP3Pool, TraceData

CONSTANT Planned    \* the number of entries the test sets out to record

ASSUME PlannedCount == Planned > 0 /\ Len(Trace) = Planned

VARIABLES
    idx,        \* the next entry of Trace
    released,   \* requests the test let pass the resolver
    expiring    \* connections whose grace timer the last Tick reached

tvars == <<vars, idx, released, expiring>>

(* The i-th connection that reached the engine's dial. *)
Dialed(i) ==
    CHOOSE c \in DOMAIN conn :
        conn[c].dialed /\ Cardinality({d \in 1..c : conn[d].dialed}) = i

Pooled == {c \in DOMAIN conn : \E e \in Hosts : ent[e].cur = c}

Internal ==
    \/ \E r \in Reqs : /\ r \in released \/ rq[r].attempt = 2
                       /\ AskAgain(r) \/ Admit(r) \/ Refuse(r)
    \/ \E r \in Reqs : \/ Answer(r)
                       \/ AskAfterFailure(r)
                       \/ DialError(r)
                       \/ Open(r)
                       \/ Unusable(r)
                       \/ Lost(r)
    \/ \E c \in ConnIds : \/ DialCheck(c)
                          \/ DropFailed(c)
                          \/ c \in expiring /\ GraceExpire(c)
    \/ DrainClose
    \/ Passed
    \/ Stopped

Seen ==
    IF Reqs = {}
    THEN [closing |-> closing,
          tracked |-> Cardinality({s \in SConns : sconn[s] \in {"entering", "serving"}}),
          passed |-> phase \in {"draining", "stopped"}]
    ELSE [reqs |-> [r \in Reqs |->
                      IF rq[r].pc \in {"admitted", "retry"} THEN "gate" ELSE rq[r].pc],
          conns |-> LET dialed == SelectSeq(conn, LAMBDA k : k.dialed)
                    IN [i \in DOMAIN dialed |-> dialed[i].st],
          host |-> IF Hosts = {} THEN 0 ELSE ent[CHOOSE e \in Hosts : TRUE].id,
          retired |-> Cardinality({e \in DOMAIN ent : ent[e].place = "retired"}),
          inflight |-> Cardinality(InFlight(rq)),
          closed |-> tclosed]

(* The model's steps for the recorded step <<name, a>>. *)
Drive(name, a) ==
    \/ name = "Resolve" /\ Resolve(a) /\ UNCHANGED <<released, expiring>>
    \/ /\ name = "Release"
       /\ rq[a].pc = "resolved"
       /\ released' = released \cup {a}
       /\ UNCHANGED <<vars, expiring>>
    \/ /\ name # "Release"
       /\ name # "Tick"
       /\ UNCHANGED <<released, expiring>>
       /\ \/ name = "Get" /\ Get(a)
          \/ name = "DialOk" /\ DialOk(Dialed(a))
          \/ name = "DialFail" /\ DialFail(Dialed(a))
          \/ name = "ConnDies" /\ ConnDies(Dialed(a))
          \/ name = "Respond" /\ Respond(a)
          \/ name = "Reject" /\ Reject(a)
          \/ name = "CloseBody" /\ CloseBody(a)
          \/ name = "Identity" /\ IdentityChange
          \/ name = "Rebind" /\ Rebind
          \/ name = "Drain" /\ Drain
          \/ name = "Close" /\ TransportClose
          \/ /\ name = "CloseIdle"
             /\ IF \E c \in Pooled : Holders(rq, c) = {}
                THEN \E c \in Pooled : CloseIdle(c)
                ELSE UNCHANGED vars
          \/ name = "Enter" /\ Enter(a)
          \/ name = "Reach" /\ Reach(a)
          \/ name = "Leave" /\ Leave(a)
          \/ name = "Stop" /\ Stop
    \/ /\ name = "Tick"
       /\ expiring' = {c \in DOMAIN conn : conn[c].armed}
       /\ UNCHANGED <<vars, released>>

TraceInit == Init /\ idx = 1 /\ released = {} /\ expiring = {}

TraceNext ==
    \/ /\ Internal
       /\ UNCHANGED <<idx, released, expiring>>
    \/ /\ idx <= Len(Trace)
       /\ ~ENABLED Internal
       /\ IF Trace[idx][1] = "See"
          THEN Seen = Trace[idx][2] /\ UNCHANGED <<vars, released, expiring>>
          ELSE Drive(Trace[idx][1], Trace[idx][2])
       /\ idx' = idx + 1
    \/ /\ idx > Len(Trace)
       /\ UNCHANGED tvars

TraceSpec == TraceInit /\ [][TraceNext]_tvars

TraceNotDone == idx <= Len(Trace)
=============================================================================
