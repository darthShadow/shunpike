---- MODULE EngineAdmission ----
(* How an engine bounds one peer's connections and empties itself at shutdown. README.md states the property, the code
   map and what is trusted. Each step is one critical section of e.mu, or one call of the code.

   An attempt is one connection from its handshake slot to its end. The model counts attempts by peer and stage, so two
   attempts at the same stage are one and the same. *)
EXTENDS Naturals, FiniteSets, engine_admission_table

CONSTANTS
  Cap,       \* ServeConfig.MaxConnsPerPeer
  Attempts   \* attempts that exist at one time

Peers == {1, 2}
ThreePeers == {1, 2, 3}  \* in the place of Peers in WidePeersCap.cfg

\* The stages of an incoming attempt, then those of a dial.
InReserved == 1     \* slot held, connection alive, not yet accepted
InDead == 2         \* slot held, connection ended, not yet accepted
InReleased == 3     \* slot freed by the connection's context, still waiting in the accept queue
InAdmitted == 4     \* registered, its handler running
InEnded == 5        \* still registered, connection ended, its handler running
InHandler == 6      \* gone from the registry, its handler still running
OutReserved == 7    \* slot held, Dial has not returned
OutAdmitted == 8    \* registered; a dialed connection has no handler
OutEnded == 9       \* still registered, connection ended
Stages == 1..9

Reserves == {"connContext", "reserveDial"}
Decisions == Reserves \cup {"admitAccepted", "admitDialed"}

VARIABLES
  eng,       \* "running", "draining", "closing" (Engine.closed is set), "closed" (Close has returned)
  lease,     \* per peer: "none", "valid", "lapsed" (in Engine.peerConfig, past its Expires)
  proto,     \* a protocol is registered
  reserved,  \* per peer: Engine.handshaking
  active,    \* per peer: connections in Engine.peerConns
  att,       \* per peer and stage: attempts
  drained    \* times Engine.drained was closed

vars == <<eng, lease, proto, reserved, active, att, drained>>

Closed == eng \in {"closing", "closed"}

Count(p) == att[p][1] + att[p][2] + att[p][3] + att[p][4] + att[p][5] + att[p][6] + att[p][7] + att[p][8] + att[p][9]
Free == Count(1) + Count(2) + (IF 3 \in Peers THEN Count(3) ELSE 0) < Attempts

-----------------------------------------------------------------------------
\* The decisions of connContext, reserveDial and admit, checked row by row against what the code does.

\* in: <<call, draining, closed, leased, protocol registered, cap, connections, handshakes, slot held,
\*       connection ended>>
\* out: <<outcome, handshakes after, connections after>>
Rule(in) ==
  LET call == in[1]
      shut == in[2] \/ in[3]
      leased == in[4]
      served == in[5]
      cap == in[6]
      n == in[7]
      h == in[8]
      left == IF in[9] THEN h - 1 ELSE h   \* admit consumes the slot before it decides
      gone == ~in[9] \/ in[10]             \* to admit, a freed slot says that the connection ended
  IN CASE call = "connContext" ->
            IF shut THEN <<"shutdown", h, n>>
            ELSE IF ~leased THEN <<"nolease", h, n>>
            ELSE IF ~served THEN <<"proto", h, n>>
            ELSE IF n + h >= cap THEN <<"cap", h, n>>
            ELSE <<"ok", h + 1, n>>
       [] call = "reserveDial" ->
            IF shut THEN <<"shutdown", h, n>>
            ELSE IF ~leased THEN <<"nolease", h, n>>
            ELSE IF n + h >= cap THEN <<"cap", h, n>>
            ELSE <<"ok", h + 1, n>>
       [] call = "admitAccepted" ->
            IF shut THEN <<"shutdown", left, n>>
            ELSE IF ~leased THEN <<"nolease", left, n>>
            ELSE IF gone THEN <<"ended", left, n>>
            ELSE IF n >= cap THEN <<"cap", left, n>>
            ELSE IF ~served THEN <<"proto", left, n>>
            ELSE <<"ok", left, n + 1>>
       [] call = "admitDialed" ->
            IF shut THEN <<"shutdown", left, n>>
            ELSE IF ~leased THEN <<"nolease", left, n>>
            ELSE IF gone THEN <<"ended", left, n>>
            ELSE IF n >= cap THEN <<"cap", left, n>>
            ELSE <<"ok", left, n + 1>>

\* A slot is freed once: handshakes after a release.
ReleaseRule(held, h) == IF held THEN h - 1 ELSE h

Domain ==
  {in \in Decisions \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X {1, 2} \X (0..2) \X (0..2) \X BOOLEAN \X BOOLEAN :
     /\ in[9] => in[1] \notin Reserves /\ in[8] >= 1
     /\ in[10] => in[1] \notin Reserves}
ReleaseDomain == {in \in BOOLEAN \X (0..2) : in[1] => in[2] >= 1}

ASSUME TableIsTotal == Cardinality(Rows) = Cardinality(Domain) /\ {row[1] : row \in Rows} = Domain
ASSUME TableIsRule == \A row \in Rows : row[2] = Rule(row[1])
ASSUME ReleasesAreTotal ==
  Cardinality(Releases) = Cardinality(ReleaseDomain) /\ {row[1] : row \in Releases} = ReleaseDomain
ASSUME ReleaseIsRule == \A row \in Releases : row[2] = ReleaseRule(row[1][1], row[1][2])
\* The table holds bounds of 1 and 2 to the code. At 3, Rule decides alone.
ASSUME Cap \in 1..3 /\ Attempts \in Nat

Outcome(call, p, held, ended) ==
  Rule(<<call, eng = "draining", Closed, lease[p] = "valid", proto, Cap, active[p], reserved[p], held, ended>>)

-----------------------------------------------------------------------------
\* Draining and closing.

Empty(a) == \A p \in Peers : a[p] = 0

\* signalDrainedLocked closes Engine.drained once, however many steps find the registry empty.
SignalDrain(d) == IF d = 0 THEN d + 1 ELSE d

\* What Close leaves of the given counts: the registry is emptied and every connection in it closed, and every dial is
\* canceled, which frees its slot. signaled is drained as the step before the close left it. No decision reads a lease
\* or a protocol once the engine is closed, so both are dropped.
CloseWith(r, t, signaled) ==
  /\ eng' = "closing"
  /\ lease' = [p \in Peers |-> "none"]
  /\ proto' = FALSE
  /\ reserved' = [p \in Peers |-> r[p] - t[p][OutReserved]]
  /\ active' = [p \in Peers |-> 0]
  /\ att' = [p \in Peers |-> [s \in Stages |->
       CASE s \in {InAdmitted, InEnded, OutReserved, OutAdmitted, OutEnded} -> 0
         [] s = InHandler -> t[p][InHandler] + t[p][InAdmitted] + t[p][InEnded]
         [] OTHER -> t[p][s]]]
  /\ drained' = SignalDrain(signaled)

\* A step that takes connections out of the registry. Shutdown closes the engine as soon as a draining one empties.
Removed(l, a, t) ==
  IF eng = "draining" /\ Empty(a)
    THEN CloseWith(reserved, t, SignalDrain(drained))
    ELSE /\ lease' = l
         /\ active' = a
         /\ att' = t
         /\ UNCHANGED <<eng, proto, reserved, drained>>

-----------------------------------------------------------------------------
\* Attempts.

Reserve(p, call, stage) ==
  /\ Outcome(call, p, FALSE, FALSE)[1] = "ok"
  /\ reserved' = [reserved EXCEPT ![p] = Outcome(call, p, FALSE, FALSE)[2]]
  /\ att' = [att EXCEPT ![p][stage] = @ + 1]
  /\ UNCHANGED <<eng, lease, proto, active, drained>>

\* TLC names a step after the innermost operator the step is, so each step is its own conjunction.
ReserveIncoming(p) ==
  /\ Free
  /\ Reserve(p, "connContext", InReserved)

ReserveOutgoing(p) ==
  /\ Free
  /\ Reserve(p, "reserveDial", OutReserved)

Refuses(p, call, why) == Free /\ Outcome(call, p, FALSE, FALSE)[1] = why

RefuseShutdown(p, call) ==
  /\ Refuses(p, call, "shutdown")
  /\ UNCHANGED vars

RefuseLease(p, call) ==
  /\ Refuses(p, call, "nolease")
  /\ UNCHANGED vars

RefuseCap(p, call) ==
  /\ Refuses(p, call, "cap")
  /\ UNCHANGED vars

RefuseProto(p) ==
  /\ Refuses(p, "connContext", "proto")
  /\ UNCHANGED vars

\* The accept loop hands a connection to admit. A connection that already ended can still come out of the accept queue,
\* with its slot held or already freed, and is refused.
AdmitConn(p, s) ==
  LET o == Outcome("admitAccepted", p, s # InReleased, s # InReserved)
      ok == o[1] = "ok"
  IN /\ att[p][s] > 0
     /\ reserved' = [reserved EXCEPT ![p] = o[2]]
     /\ active' = IF ok THEN [active EXCEPT ![p] = o[3]] ELSE active
     /\ att' = IF ok
                 THEN [att EXCEPT ![p][s] = @ - 1, ![p][InAdmitted] = @ + 1]
                 ELSE [att EXCEPT ![p][s] = @ - 1]
     /\ UNCHANGED <<eng, lease, proto, drained>>

\* Dial admits the connection it made.
AdmitDialed(p) ==
  LET o == Outcome("admitDialed", p, TRUE, FALSE)
      ok == o[1] = "ok"
  IN /\ att[p][OutReserved] > 0
     /\ reserved' = [reserved EXCEPT ![p] = o[2]]
     /\ active' = IF ok THEN [active EXCEPT ![p] = o[3]] ELSE active
     /\ att' = IF ok
                 THEN [att EXCEPT ![p][OutReserved] = @ - 1, ![p][OutAdmitted] = @ + 1]
                 ELSE [att EXCEPT ![p][OutReserved] = @ - 1]
     /\ UNCHANGED <<eng, lease, proto, drained>>

\* The end of an incoming connection's context releases its slot, before admit or, with nothing left to free, after it.
ReleaseReservation(p, s) ==
  /\ att[p][s] > 0
  /\ reserved' = [reserved EXCEPT ![p] = ReleaseRule(s = InDead, @)]
  /\ att' = IF s = InDead THEN [att EXCEPT ![p][InDead] = @ - 1, ![p][InReleased] = @ + 1] ELSE att
  /\ UNCHANGED <<eng, lease, proto, active, drained>>

\* A dial that returns without a connection releases its slot as it returns: it failed, it was canceled, or admit
\* found that its connection had ended.
DialFail(p) ==
  /\ att[p][OutReserved] > 0
  /\ reserved' = [reserved EXCEPT ![p] = ReleaseRule(TRUE, @)]
  /\ att' = [att EXCEPT ![p][OutReserved] = @ - 1]
  /\ UNCHANGED <<eng, lease, proto, active, drained>>

\* A connection that ended before its handshake completed never reaches the accept loop.
DropQueued(p) ==
  /\ att[p][InReleased] > 0
  /\ att' = [att EXCEPT ![p][InReleased] = @ - 1]
  /\ UNCHANGED <<eng, lease, proto, reserved, active, drained>>

\* The connection ends: the peer closes it, it times out, or the transport drops it. A registered one stays in the
\* registry until its removal runs.
ConnClose(p, s) ==
  /\ att[p][s] > 0
  /\ LET next == CASE s = InReserved -> InDead
                   [] s = InAdmitted -> InEnded
                   [] s = OutAdmitted -> OutEnded
     IN att' = [att EXCEPT ![p][s] = @ - 1, ![p][next] = @ + 1]
  /\ UNCHANGED <<eng, lease, proto, reserved, active, drained>>

\* removeConn, on its own goroutine, after the connection's context ended.
RemoveConn(p, s) ==
  /\ att[p][s] > 0
  /\ Removed(lease, [active EXCEPT ![p] = @ - 1],
             IF s = InEnded
               THEN [att EXCEPT ![p][InEnded] = @ - 1, ![p][InHandler] = @ + 1]
               ELSE [att EXCEPT ![p][OutEnded] = @ - 1])

\* The handler returns, and the engine closes its connection if it is still open. That close returns once the
\* connection has left the registry, so the handler of an ended connection that is still registered has not finished.
HandlerReturn(p, s) ==
  /\ att[p][s] > 0
  /\ IF s = InAdmitted
       THEN Removed(lease, [active EXCEPT ![p] = @ - 1], [att EXCEPT ![p][InAdmitted] = @ - 1])
       ELSE /\ att' = [att EXCEPT ![p][InHandler] = @ - 1]
            /\ UNCHANGED <<eng, lease, proto, reserved, active, drained>>

-----------------------------------------------------------------------------
\* Peers, protocols and the engine.

RegisterPeer(p) ==
  /\ ~Closed
  /\ lease[p] # "valid"
  /\ lease' = [lease EXCEPT ![p] = "valid"]
  /\ UNCHANGED <<eng, proto, reserved, active, att, drained>>

ExpireLease(p) ==
  /\ lease[p] = "valid"
  /\ lease' = [lease EXCEPT ![p] = "lapsed"]
  /\ UNCHANGED <<eng, proto, reserved, active, att, drained>>

\* A peer set without p, or the expiry loop: the peer's connections leave the registry and are closed.
UnregisterPeer(p) ==
  /\ lease[p] # "none"
  /\ Removed([lease EXCEPT ![p] = "none"],
             [active EXCEPT ![p] = 0],
             [att EXCEPT ![p][InAdmitted] = 0, ![p][InEnded] = 0,
                         ![p][InHandler] = @ + att[p][InAdmitted] + att[p][InEnded],
                         ![p][OutAdmitted] = 0, ![p][OutEnded] = 0])

HandleProtocol ==
  /\ eng = "running"
  /\ ~proto
  /\ proto' = TRUE
  /\ UNCHANGED <<eng, lease, reserved, active, att, drained>>

UnregisterProtocol ==
  /\ proto
  /\ proto' = FALSE
  /\ UNCHANGED <<eng, lease, reserved, active, att, drained>>

ShutdownStart ==
  /\ eng = "running"
  /\ IF Empty(active)
       THEN CloseWith(reserved, att, SignalDrain(drained))
       ELSE /\ eng' = "draining"
            /\ UNCHANGED <<lease, proto, reserved, active, att, drained>>

\* Close, called directly or by a Shutdown whose context ended.
SetClosedFlag ==
  /\ eng \in {"running", "draining"}
  /\ CloseWith(reserved, att, drained)

CloseReturn ==
  /\ eng = "closing"
  /\ \A p \in Peers : att[p][InAdmitted] = 0 /\ att[p][InEnded] = 0 /\ att[p][InHandler] = 0
  /\ eng' = "closed"
  /\ UNCHANGED <<lease, proto, reserved, active, att, drained>>

-----------------------------------------------------------------------------

Init ==
  /\ eng = "running"
  /\ lease = [p \in Peers |-> "none"]
  /\ proto = FALSE
  /\ reserved = [p \in Peers |-> 0]
  /\ active = [p \in Peers |-> 0]
  /\ att = [p \in Peers |-> [s \in Stages |-> 0]]
  /\ drained = 0

Next ==
  \/ \E p \in Peers : ReserveIncoming(p)
  \/ \E p \in Peers : ReserveOutgoing(p)
  \/ \E p \in Peers, c \in Reserves : RefuseShutdown(p, c)
  \/ \E p \in Peers, c \in Reserves : RefuseLease(p, c)
  \/ \E p \in Peers, c \in Reserves : RefuseCap(p, c)
  \/ \E p \in Peers : RefuseProto(p)
  \/ \E p \in Peers, s \in {InReserved, InDead, InReleased} : AdmitConn(p, s)
  \/ \E p \in Peers : AdmitDialed(p)
  \/ \E p \in Peers, s \in {InDead, InEnded, InHandler} : ReleaseReservation(p, s)
  \/ \E p \in Peers : DialFail(p)
  \/ \E p \in Peers : DropQueued(p)
  \/ \E p \in Peers, s \in {InReserved, InAdmitted, OutAdmitted} : ConnClose(p, s)
  \/ \E p \in Peers, s \in {InEnded, OutEnded} : RemoveConn(p, s)
  \/ \E p \in Peers, s \in {InAdmitted, InHandler} : HandlerReturn(p, s)
  \/ \E p \in Peers : RegisterPeer(p)
  \/ \E p \in Peers : ExpireLease(p)
  \/ \E p \in Peers : UnregisterPeer(p)
  \/ HandleProtocol
  \/ UnregisterProtocol
  \/ ShutdownStart
  \/ SetClosedFlag
  \/ CloseReturn

\* What a closed engine needs to empty: the closing transport ends every connection not yet accepted, a context's
\* release runs, the handlers of closed connections return, and then Close does.
Fairness ==
  /\ \A p \in Peers :
       /\ WF_vars(Closed /\ ConnClose(p, InReserved))
       /\ WF_vars(ReleaseReservation(p, InDead))
       /\ WF_vars(HandlerReturn(p, InHandler))
  /\ WF_vars(CloseReturn)

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------

TypeOK ==
  /\ eng \in {"running", "draining", "closing", "closed"}
  /\ lease \in [Peers -> {"none", "valid", "lapsed"}]
  /\ proto \in BOOLEAN
  /\ \A p \in Peers : \A s \in Stages : att[p][s] \in 0..Attempts

InvPerPeerCap == \A p \in Peers : reserved[p] + active[p] <= Cap

\* The two counters are the attempts that hold a slot and those registered: a slot is freed once, neither twice nor
\* never.
InvIdempotentRelease ==
  \A p \in Peers :
    /\ reserved[p] = att[p][InReserved] + att[p][InDead] + att[p][OutReserved]
    /\ active[p] = att[p][InAdmitted] + att[p][InEnded] + att[p][OutAdmitted] + att[p][OutEnded]

InvNoAdmitWhenDraining ==
  [][eng # "running" => \A p \in Peers : reserved'[p] <= reserved[p] /\ active'[p] <= active[p]]_vars

InvDrainSignal ==
  /\ drained <= 1
  /\ eng = "running" => drained = 0
  /\ eng # "running" /\ Empty(active) => drained = 1

InvCloseReturnedClean ==
  eng = "closed" =>
    \A p \in Peers : active[p] = 0 /\ \A s \in {InAdmitted, InEnded, InHandler, OutAdmitted, OutEnded} : att[p][s] = 0

EventualSlotsZero ==
  (eng = "closing") ~> (eng = "closed" /\ \A p \in Peers : reserved[p] = 0 /\ active[p] = 0)

-----------------------------------------------------------------------------
\* Each witness must fail: it shows that the model reaches the case.

RefusesWith(why) == \E p \in Peers, c \in Reserves : Refuses(p, c, why)

NoCapRefusal == ~RefusesWith("cap")
\* A peer that never had a lease is refused in the first state, which would show nothing. This one had a lease.
NoLapsedLeaseRefusal == \A p \in Peers, c \in Reserves : lease[p] = "lapsed" => ~Refuses(p, c, "nolease")
NoProtoRefusal == ~RefusesWith("proto")
NoOutgoingReservation == \A p \in Peers : att[p][OutReserved] = 0
====
