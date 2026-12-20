------------------------------ MODULE PathPublication ------------------------------
(***************************************************************************)
(* Direct-path publication between the fork's magicsock ("ms") and the     *)
(* shunpike engine ("engine"): what the engine shows as a peer's direct    *)
(* path, and whether it can show a path that magicsock no longer holds or  *)
(* that its peer, rebind or key change ended.                              *)
(*                                                                         *)
(* The push contract the code ships: every change of the published path   *)
(* is pushed once, from the mutator's final state, and the engine reads    *)
(* one record under its lock (README.md has the code each step stands      *)
(* for).                                                                   *)
(*                                                                         *)
(* Locks are real here: a mutator that holds the Conn lock (c.mu) keeps it *)
(* until its publication reaches the engine, so no second Conn-locked      *)
(* mutator, status read or ReSTUN runs meanwhile (ConnFree). The fork's    *)
(* Conn.Rebind resets the endpoint states under the Conn lock even when    *)
(* its IPv4 bind fails (ResetsOnRebind), which starts each endpoint's      *)
(* freshness boundary: a pong to a ping sent before the reset is rejected, *)
(* however late the old socket's reader delivers it (fe, sent).            *)
(*                                                                         *)
(* One tick is one unit of time. magicsock's monotonic clock and the       *)
(* engine's wall clock are the same clock here.                            *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Peers,        \* peer keys
    Addrs,        \* direct addresses magicsock can validate
    Discos,       \* disco keys
    NoAddr,       \* "no address"
    NoDisco,      \* "no disco key"; as eDisco it means the peer has no lease
    MaxTick,      \* the last tick
    TrustTicks,   \* trustUDPAddrDuration (6.5 s) in ticks
    LifeTicks,    \* confirmationLifetime (1.5 s, engine/confirm.go:30) in ticks
    MaxEvents     \* bound on SetPeers, Rebind, permit close and engine close in one run

ASSUME TrustTicks > LifeTicks /\ LifeTicks >= 1 /\ MaxTick >= 1 /\ MaxEvents >= 1

VARIABLES
    now,        \* the tick
    closed,     \* the engine is closed (engine.go closed flag)
    permit,     \* the packet permit is open; it latches closed (permit.go:18-33)
    eDisco,     \* [Peers -> Discos + NoDisco]: the disco key the engine holds, NoDisco without a lease
    rec,        \* [Peers -> record]: the engine's record of the peer's direct path
    ttd,        \* [Peers -> BOOLEAN]: TimeToDirect is stamped
    setp,       \* SetPeers phase: "idle", or "gap" between its e.mu unlock and the magicsock calls
    todo,       \* [Peers -> subset of {"remove","swap","add"}]: SetPeers' magicsock calls still to run
    reb,        \* Rebind phase: "idle", "dropped" (first drop done), "reset" (endpoints reset),
                \* "failed" (a failed bind with no reset: only a red run reaches it), "second" (second drop
                \* done, ReSTUN not yet through)
    epoch,      \* how many magic.Rebind() calls have run
    lg,         \* [Peers -> Nat]: the peer's lease generation (a new lease or a new disco key)
    ev,         \* events used: SetPeers, Rebind, permit close, engine close
    cur,        \* [Peers -> 1..2]: the peer's current endpoint instance in magicsock
    inst,       \* [Peers -> <<endpoint, endpoint>>]: the two endpoint instances per peer
    pend,       \* [Peers -> <<seq, seq>>]: publications a mutator has queued, in order
    win,        \* ghost: the open window of each mutator (NoFalseNone)
    falseNone,  \* ghost: a read returned none while magicsock held a valid path throughout
    vb,         \* ghost: [Peers -> Addrs + NoAddr]: the address of magicsock's latest trusted direct pong
    due         \* ghost: [Peers -> BOOLEAN]: an eligible peer's trusted pong has not published yet

E == <<closed, permit, eDisco, rec, ttd>>
G == <<setp, todo, reb, epoch, lg, ev>>
M == <<cur, inst, pend>>
H == <<win, falseNone, vb, due>>
vars == <<now, E, G, M, H>>

Instances == 1..2
MaxEpoch == 1
Ticks == 0..(MaxTick + TrustTicks)
Min(a, b) == IF a < b THEN a ELSE b

\* ---------------------------------------------------------------------------
\* Values
\* ---------------------------------------------------------------------------

\* A published value (magicsock.DirectPath); the zero value means "none".
ZeroPub == [addr |-> NoAddr, disco |-> NoDisco, until |-> 0, hold |-> FALSE]

\* The engine's record (directPath, engine/engine.go:152-158); pushedAt stands for pushedAt and lastPong,
\* which a direct push sets to the same instant and a hold never advances. epoch and lg
\* are ghosts: the rebind count and the lease generation the publication began in.
NoRec == [on |-> FALSE, addr |-> NoAddr, disco |-> NoDisco, until |-> 0, pushedAt |-> 0, epoch |-> 0, lg |-> 0]

\* One magicsock endpoint: bestAddr, trustBestAddrUntil, statusAddr, statusUntil and
\* its disco key (endpoint.go bestAddr, trustBestAddrUntil, statusAddr, statusUntil),
\* and whether its last publication was non-zero. An instance is unborn (no Go pointer
\* exists yet), alive, or removed (stopAndReset ran; a late caller can still hold the pointer).
\* fe is the rebind count at the endpoint's last reset: the earliest "sent" epoch of a ping
\* whose pong may still count (freshAfter, endpoint.go:96,207-208,2172,2282).
UnbornEp == [born |-> FALSE, alive |-> FALSE, best |-> NoAddr, trust |-> 0, hold |-> NoAddr, holdUntil |-> 0,
             disco |-> NoDisco, pubNZ |-> FALSE, fe |-> 0]
RemovedEp == [UnbornEp EXCEPT !.born = TRUE]
FreshEp(d) == [UnbornEp EXCEPT !.born = TRUE, !.alive = TRUE, !.disco = d]

NoWin == [open |-> FALSE, valid |-> FALSE, startVis |-> FALSE, readNone |-> FALSE]

\* The locks each mutator's code holds when it publishes (README.md cites the lines).
Locks == [pong |-> "conn+endpoint", liveness |-> "endpoint", pingTimeout |-> "endpoint",
          sendError |-> "endpoint", newEndpoint |-> "conn+endpoint", callMeMaybe |-> "endpoint",
          discoChange |-> "conn+endpoint", rebindReset |-> "conn+endpoint",
          remove |-> "conn+endpoint"]

\* The value a mutator ending in state s publishes (publishDirectPathLocked,
\* endpoint.go:161-192): a trusted direct best address, else a live hold, else zero.
Value(s) ==
    IF s.best # NoAddr /\ now < s.trust
    THEN [addr |-> s.best, disco |-> s.disco, until |-> s.trust, hold |-> FALSE]
    ELSE IF s.hold # NoAddr /\ now < s.holdUntil
         THEN [addr |-> s.hold, disco |-> s.disco, until |-> s.holdUntil, hold |-> TRUE]
         ELSE ZeroPub

\* ---------------------------------------------------------------------------
\* Locks: a mutator that holds the Conn lock (or an endpoint lock) until its
\* publication reaches the engine keeps every competing locker out meanwhile.
\* ---------------------------------------------------------------------------

\* TLC evaluates both sides of a disjunction in an action, and both sides of a conjunction in a
\* property, so every Head, Tail and index below sits behind an IF.
ConnHeld(p, i) ==
    IF pend[p][i] = <<>> THEN FALSE ELSE Locks[Head(pend[p][i]).kind] = "conn+endpoint"
ConnFree == \A p \in Peers, i \in Instances : ~ConnHeld(p, i)
\* A mutator whose first publication needs the Conn lock can start only while nobody holds it.
ConnOK(pubs) ==
    IF pubs = <<>> THEN TRUE ELSE (Locks[pubs[1].kind] # "conn+endpoint" \/ ConnFree)
\* No queued publication is of kind k (its mutator has returned).
NoKind(k) ==
    \A p \in Peers, i \in Instances :
        IF pend[p][i] = <<>> THEN TRUE ELSE Head(pend[p][i]).kind # k

\* ---------------------------------------------------------------------------
\* The engine's reader
\* ---------------------------------------------------------------------------

\* The record r of peer p is live (liveDirectLocked, engine/path.go:96-105; timely, engine/path.go:79-81).
LiveRec(p, r) ==
    /\ r.on /\ eDisco[p] # NoDisco /\ ~closed /\ permit
    /\ now < r.pushedAt + LifeTicks
    /\ r.disco = eDisco[p] /\ now < r.until

Live(p) == LiveRec(p, rec[p])

\* magicsock holds a valid path of endpoint i for an eligible peer.
MsValid(p, i) ==
    LET s == inst[p][i] IN
    /\ s.alive /\ eDisco[p] # NoDisco /\ ~closed /\ permit /\ s.disco = eDisco[p]
    /\ Value(s).addr # NoAddr

Invalidate == [p \in Peers |-> [i \in Instances |-> [win[p][i] EXCEPT !.valid = FALSE]]]

\* A read of peer p returned none: every open window of p saw it.
MarkNone(p) ==
    [win EXCEPT ![p] = [i \in Instances |->
        IF win[p][i].open THEN [win[p][i] EXCEPT !.readNone = TRUE] ELSE win[p][i]]]

\* ---------------------------------------------------------------------------
\* The engine's callback for one published value
\* ---------------------------------------------------------------------------

\* A direct push (storeDirectPath, engine/magicsock_options.go:127-151): stored only when the peer is
\* leased under Disco, the engine is open and the permit is open.
DirectOK(p, v) == eDisco[p] # NoDisco /\ eDisco[p] = v.disco /\ ~closed /\ permit
\* A hold push (holdDirectPath, engine/magicsock_options.go:115-125): never creates a record, never advances
\* pushedAt; lowers ValidUntil on a live record with the same Addr and Disco.
HoldPush(p, v) == IF Live(p) /\ rec[p].addr = v.addr /\ rec[p].disco = v.disco THEN [rec[p] EXCEPT !.until = Min(rec[p].until, v.until)] ELSE rec[p]

\* The engine takes one queued publication en of peer p. The record keeps the epoch and
\* lease generation en began in, not the ones current when it arrives.
OnPublish(p, en) ==
    LET v == en.v IN
    IF v.addr = NoAddr
    THEN [rec |-> NoRec, ttd |-> ttd[p]]
    ELSE IF v.hold
         THEN [rec |-> HoldPush(p, v), ttd |-> ttd[p]]
         ELSE IF DirectOK(p, v)
              THEN [rec |-> [on |-> TRUE, addr |-> v.addr, disco |-> v.disco, until |-> v.until,
                             pushedAt |-> now, epoch |-> en.ep, lg |-> en.lg], ttd |-> TRUE]
              ELSE [rec |-> rec[p], ttd |-> ttd[p]]

\* ---------------------------------------------------------------------------
\* magicsock mutators: one locked critical section that changes the published
\* path, then its publications, each its own step so the engine can be read in
\* between (a mutator holds its locks until it has published; a reader needs only e.mu).
\* ---------------------------------------------------------------------------

Entry(kind, v, live) == [kind |-> kind, v |-> v, live |-> live, ep |-> 0, lg |-> 0]
Stamped(p, e, en) == [en EXCEPT !.ep = e, !.lg = lg[p]]
StampSeq(p, e, pubs) ==
    IF pubs = <<>> THEN <<>>
    ELSE IF Len(pubs) = 1 THEN <<Stamped(p, e, pubs[1])>>
    ELSE <<Stamped(p, e, pubs[1]), Stamped(p, e, pubs[2])>>

\* A clear is published only when the last published value is non-zero (publishDirectPathLocked,
\* endpoint.go:183-189), so a removed endpoint stays quiet.
Guard(s) == s.pubNZ
PubsOf(kind, s, ns) ==
    LET v == Value(ns) IN
    IF v.addr = NoAddr /\ ~Guard(s) THEN <<>>
    ELSE <<Entry(kind, v, s.alive)>>
\* A new endpoint publishes once, from its final state: revalidateNewEndpointLocked never publishes
\* itself (endpoint.go:146-150).
PubsNewEndpoint(kind, s, ns) == PubsOf(kind, s, ns)

\* Mutate stamps its publications with the rebind count e: the current count, or for a pong
\* the count of the ping it answers.
MutateAt(p, i, ns, pubs, e) ==
    /\ pend[p][i] = <<>>
    /\ ConnOK(pubs)
    /\ inst' = [inst EXCEPT ![p][i] =
                  [ns EXCEPT !.pubNZ = IF pubs = <<>> THEN ns.pubNZ ELSE pubs[Len(pubs)].v.addr # NoAddr]]
    /\ pend' = [pend EXCEPT ![p][i] = StampSeq(p, e, pubs)]
    /\ win' = IF pubs = <<>> THEN win
              ELSE [win EXCEPT ![p][i] = [open |-> TRUE, valid |-> TRUE,
                                          startVis |-> LiveRec(p, rec[p]), readNone |-> FALSE]]

Mutate(p, i, ns, pubs) == MutateAt(p, i, ns, pubs, epoch)

MutFrame == UNCHANGED <<now, E, G, cur, falseNone, vb, due>>

ClearBest(s) ==     \* clearBestAddrLocked (endpoint.go:2128-2133): it also zeroes the hold
    [s EXCEPT !.best = NoAddr, !.trust = 0, !.hold = NoAddr, !.holdUntil = 0]

RevalNew(s) ==      \* revalidateNewEndpointLocked (endpoint.go:230-240)
    IF ~s.alive THEN s
    ELSE LET keep == IF s.best # NoAddr /\ now < s.trust
                     THEN [a |-> s.best, u |-> s.trust]
                     ELSE [a |-> s.hold, u |-> s.holdUntil]
         IN [s EXCEPT !.hold = keep.a, !.holdUntil = keep.u, !.trust = now]

\* A trusted direct pong for address a (handlePongConnLocked, endpoint.go:2221-2340; Conn and endpoint locks).
\* Every pong publishes, a refresh included.
\* sent is the rebind count when the answered ping was sent. The code drops a pong to a ping sent before
\* the endpoint's last reset (endpoint.go:2282-2284).
MsPong(p, i, a, sent) ==
    LET s == inst[p][i]
        ns == [s EXCEPT !.best = a, !.trust = now + TrustTicks]
        pubs == <<Entry("pong", Value(ns), s.alive)>>
        qual == eDisco[p] # NoDisco /\ s.disco = eDisco[p] /\ ~closed /\ permit
    IN /\ s.alive
       /\ sent <= epoch /\ sent >= s.fe
       /\ MutateAt(p, i, ns, pubs, sent)
       /\ vb' = [vb EXCEPT ![p] = a]
       /\ due' = IF ~qual THEN due ELSE [due EXCEPT ![p] = TRUE]
       /\ UNCHANGED <<now, E, G, cur, falseNone>>

\* The liveness timer fires (endpoint.go:256-267, then revalidateLocked, :204-219; endpoint lock only).
MsLiveness(p, i) ==
    LET s == inst[p][i]
        ns == [s EXCEPT !.hold = NoAddr, !.holdUntil = 0, !.trust = now]
    IN /\ s.alive /\ s.best # NoAddr /\ now < s.trust
       /\ Mutate(p, i, ns, PubsOf("liveness", s, ns))
       /\ MutFrame

\* A ping to the best address times out untrusted (discoPingTimeout, endpoint.go:1481-1492; endpoint lock only).
MsPingTimeout(p, i) ==
    LET s == inst[p][i]
        ns == ClearBest(s)
    IN /\ s.alive /\ s.best # NoAddr /\ now > s.trust
       /\ Mutate(p, i, ns, PubsOf("pingTimeout", s, ns))
       /\ MutFrame

\* A send error (noteBadEndpoint, endpoint.go:2138-2150; endpoint lock only). It reaches a
\* removed endpoint too, through a pointer a caller kept, but never an unborn one.
MsSendError(p, i) ==
    LET s == inst[p][i]
        ns == ClearBest(s)
    IN /\ s.born
       /\ Mutate(p, i, ns, PubsOf("sendError", s, ns))
       /\ MutFrame

\* A new peer endpoint: a netmap update (updateFromNode, endpoint.go:2063), a ping from a new address
\* (addCandidateEndpoint, :2107), both under the Conn and endpoint locks, or CallMeMaybe
\* (handleCallMeMaybe, :2499; endpoint lock only, and it also reaches a removed endpoint).
MsNewEndpoint(p, i, kind) ==
    LET s == inst[p][i]
        ns == RevalNew(s)
    IN /\ s.born
       /\ (kind = "newEndpoint" => s.alive)
       /\ Mutate(p, i, ns, PubsNewEndpoint(kind, s, ns))
       /\ MutFrame

\* SetPeers' calls into magicsock (peers.go:133-155), each under the Conn lock.
MsRemovePeer(p) ==    \* RemovePeer -> stopAndReset (magicsock.go:3621-3637, peermap.go:233-237, endpoint.go:2586-2609)
    LET i == cur[p]
        s == inst[p][i]
    IN /\ "remove" \in todo[p] /\ s.alive
       /\ Mutate(p, i, RemovedEp, PubsOf("remove", s, RemovedEp))
       /\ todo' = [todo EXCEPT ![p] = @ \ {"remove"}]
       /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, cur, falseNone, vb, due>>

MsSwapDisco(p) ==     \* SetNetworkMap -> updateFromNode -> changedActiveDiscoLocked (endpoint.go:1958-1962, :1992; magicsock.go:3551-3555)
    LET i == cur[p]
        s == inst[p][i]
        ns == [s EXCEPT !.trust = 0, !.hold = NoAddr, !.holdUntil = 0, !.disco = eDisco[p]]
    IN /\ "swap" \in todo[p] /\ s.alive
       /\ Mutate(p, i, ns, PubsOf("discoChange", s, ns))
       /\ todo' = [todo EXCEPT ![p] = @ \ {"swap"}]
       /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, cur, falseNone, vb, due>>

MsAddPeer(p) ==       \* SetNetworkMap creates the peer's replacement endpoint
    /\ "add" \in todo[p] /\ cur[p] = 1 /\ ~inst[p][1].alive /\ ~inst[p][2].alive
    /\ inst' = [inst EXCEPT ![p][2] = [FreshEp(eDisco[p]) EXCEPT !.fe = epoch]]
    /\ cur' = [cur EXCEPT ![p] = 2]
    /\ todo' = [todo EXCEPT ![p] = @ \ {"add"}]
    /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, pend, win, falseNone, vb, due>>

\* One queued publication reaches the engine, synchronously under the endpoint lock (and e.mu).
MsPublish(p, i) ==
    /\ pend[p][i] # <<>>
    /\ LET en == Head(pend[p][i])
           res == OnPublish(p, en)
           closing == Len(pend[p][i]) = 1
           w == win[p][i]
           good == closing /\ w.valid /\ w.startVis /\ MsValid(p, i)
       IN /\ rec' = [rec EXCEPT ![p] = res.rec]
          /\ ttd' = [ttd EXCEPT ![p] = res.ttd]
          /\ pend' = [pend EXCEPT ![p][i] = Tail(pend[p][i])]
          /\ win' = IF closing THEN [win EXCEPT ![p][i] = NoWin] ELSE win
          /\ falseNone' = (falseNone \/ (good /\ w.readNone))
          /\ due' = IF en.kind = "pong" THEN [due EXCEPT ![p] = FALSE] ELSE due
    /\ UNCHANGED <<now, closed, permit, eDisco, G, cur, inst, vb>>

\* ---------------------------------------------------------------------------
\* The engine
\* ---------------------------------------------------------------------------

Prev(p) == eDisco[p] # NoDisco
Dropped(nxt, p) == Prev(p) /\ nxt[p] # eDisco[p]       \* peers.go:103-111 (new key), :121-129 (removal)
TodoFor(nxt, p) ==
    IF Prev(p) /\ nxt[p] = NoDisco THEN {"remove"}
    ELSE IF Prev(p) /\ nxt[p] # eDisco[p] THEN {"swap"}
    ELSE IF ~Prev(p) /\ nxt[p] # NoDisco THEN {"add"}
    ELSE {}

\* SetPeers up to its e.mu unlock (applyPeersLocked, peers.go:78-132; it holds applyMu throughout).
\* A lease that ends is a removal: the expiry loop calls Expire (peers.go:179-184, :194-206) and
\* readers check the lease time.
SetPeersStart ==
    /\ setp = "idle" /\ reb = "idle" /\ ~closed /\ ev < MaxEvents
    /\ \E nxt \in [Peers -> Discos \cup {NoDisco}] :
         /\ \E p \in Peers : nxt[p] # eDisco[p]
         /\ ~permit => \A p \in Peers : nxt[p] = NoDisco                 \* peers.go:79-82
         /\ \A p \in Peers : (~Prev(p) /\ nxt[p] # NoDisco) =>
                (cur[p] = 1 /\ ~inst[p][1].alive /\ ~inst[p][2].alive)   \* one replacement endpoint per peer
         /\ eDisco' = nxt
         /\ rec' = [p \in Peers |-> IF Dropped(nxt, p) THEN NoRec ELSE rec[p]]
         /\ ttd' = [p \in Peers |-> IF Dropped(nxt, p) \/ ~Prev(p) THEN FALSE ELSE ttd[p]]
         /\ todo' = [p \in Peers |-> TodoFor(nxt, p)]
         /\ lg' = [p \in Peers |-> IF nxt[p] # eDisco[p] /\ nxt[p] # NoDisco THEN lg[p] + 1 ELSE lg[p]]
         /\ vb' = [p \in Peers |-> IF nxt[p] # eDisco[p] THEN NoAddr ELSE vb[p]]
    /\ setp' = "gap" /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, permit, reb, epoch, M, falseNone, due>>

\* SetPeers returns once its own magicsock calls (RemovePeer, the disco swap) have returned,
\* which is when their publications are delivered. Other mutators' publications may still wait.
SetPeersEnd ==
    /\ setp = "gap" /\ \A p \in Peers : todo[p] = {}
    /\ NoKind("remove") /\ NoKind("discoChange")
    /\ setp' = "idle"
    /\ win' = Invalidate
    /\ UNCHANGED <<now, E, todo, reb, epoch, lg, ev, M, falseNone, vb, due>>

DropAll == [p \in Peers |-> NoRec]

\* Engine.Rebind (port.go:64-91), under applyMu: drop, unlock e.mu, magic.Rebind(), drop again, ReSTUN.
RebindDrop1 ==
    /\ reb = "idle" /\ setp = "idle" /\ ~closed /\ epoch < MaxEpoch /\ ev < MaxEvents
    /\ rec' = DropAll
    /\ reb' = "dropped" /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, permit, eDisco, ttd, setp, todo, epoch, lg, M, falseNone, vb, due>>

RebindReset(s) ==    \* noteConnectivityChange -> revalidateLocked (endpoint.go:2155-2177, :204-219)
    IF s.alive THEN [s EXCEPT !.hold = NoAddr, !.holdUntil = 0, !.trust = now, !.fe = epoch + 1] ELSE s

\* resetEndpointStates walks the peer map (magicsock.go:4260-4266): an unborn or removed instance is not in it.
RbPubs(p, i) ==
    IF inst[p][i].alive
    THEN PubsOf("rebindReset", inst[p][i], RebindReset(inst[p][i]))
    ELSE <<>>
RbInst(p, i) ==
    LET s == RebindReset(inst[p][i]) IN
    [s EXCEPT !.pubNZ = IF RbPubs(p, i) = <<>> THEN s.pubNZ ELSE RbPubs(p, i)[Len(RbPubs(p, i))].v.addr # NoAddr]

\* Conn.Rebind resets every endpoint under the Conn lock (resetEndpointStates, magicsock.go:4226-4255).
\* Upstream's Conn.Rebind skips the reset when the IPv4 bind fails (it returns first, takes no Conn or
\* endpoint lock and publishes nothing). With DirectPathRecovery it resets after a failed bind too
\* (magicsock.go:4229-4241). ok is whether the bind succeeded; the red run for that early return sets
\* this to ok.
ResetsOnRebind(ok) == TRUE

\* magic.Rebind(). A reset takes the Conn lock, so no earlier publication can be queued, and it sets
\* each endpoint's freshness boundary and publishes its clear.
RebindMagic(ok) ==
    /\ reb = "dropped"
    /\ ResetsOnRebind(ok) => (ConnFree /\ \A p \in Peers, i \in Instances : pend[p][i] = <<>>)
    /\ epoch' = epoch + 1 /\ reb' = IF ResetsOnRebind(ok) THEN "reset" ELSE "failed"
    /\ inst' = IF ResetsOnRebind(ok) THEN [p \in Peers |-> [i \in Instances |-> RbInst(p, i)]] ELSE inst
    /\ pend' = IF ResetsOnRebind(ok)
               THEN [p \in Peers |-> [i \in Instances |-> StampSeq(p, epoch + 1, RbPubs(p, i))]]
               ELSE pend
    /\ win' = Invalidate
    /\ UNCHANGED <<now, E, setp, todo, lg, ev, cur, falseNone, vb, due>>

\* The second drop takes e.mu only. After a reset, magic.Rebind() has returned, so the reset's
\* publications are delivered; after a failed bind with no reset nothing waits.
RebindDrop2 ==
    /\ reb \in {"reset", "failed"} /\ (reb = "reset" => NoKind("rebindReset"))
    /\ rec' = DropAll
    /\ reb' = "second"
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, permit, eDisco, ttd, setp, todo, epoch, lg, ev, M, falseNone, vb, due>>

\* Engine.Rebind's last step is ReSTUN (port.go:90, after checkPort :89). It takes
\* the Conn lock (magicsock.go:4006-4008), so it waits for a Conn-locked mutator that has not
\* published yet; Engine.Rebind returns after it. Nothing orders it before the second drop.
RebindEnd ==
    /\ reb = "second" /\ ConnFree
    /\ reb' = "idle"
    /\ UNCHANGED <<now, E, setp, todo, epoch, lg, ev, M, H>>

PermitClose ==
    /\ permit /\ ev < MaxEvents
    /\ permit' = FALSE /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, eDisco, rec, ttd, setp, todo, reb, epoch, lg, M, falseNone, vb, due>>

\* Close takes applyMu (engine.go:407), so it cannot run inside SetPeers or Rebind.
EngClose ==
    /\ ~closed /\ ev < MaxEvents /\ setp = "idle" /\ reb = "idle"
    /\ closed' = TRUE /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, permit, eDisco, rec, ttd, setp, todo, reb, epoch, lg, M, falseNone, vb, due>>

Tick ==
    /\ now < MaxTick /\ now' = now + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<E, G, M, falseNone, vb, due>>

\* Path, Registration and LiveConfirmations read one record under e.mu (engine/path.go:132-176,
\* engine/registration.go:73-92, engine/observed.go:55-68).
\* A read that returns a live record changes nothing the model observes, so only a none read
\* that an open window can see is a step.
EngReadAtomic(p) ==
    /\ ~Live(p) /\ \E i \in Instances : win[p][i].open
    /\ win' = MarkNone(p)
    /\ UNCHANGED <<now, E, G, M, falseNone, vb, due>>

\* The explicit terminal state: the run may stop at the last tick with no publication queued.
Terminal ==
    /\ now = MaxTick /\ \A p \in Peers, i \in Instances : pend[p][i] = <<>>
    /\ UNCHANGED vars

\* ---------------------------------------------------------------------------
\* The specification
\* ---------------------------------------------------------------------------

Disco0 == CHOOSE d \in Discos : TRUE

Init ==
    /\ now = 0 /\ closed = FALSE /\ permit = TRUE
    /\ eDisco = [p \in Peers |-> Disco0]
    /\ rec = [p \in Peers |-> NoRec] /\ ttd = [p \in Peers |-> FALSE]
    /\ setp = "idle" /\ todo = [p \in Peers |-> {}] /\ reb = "idle" /\ epoch = 0 /\ ev = 0
    /\ lg = [p \in Peers |-> 1]
    /\ cur = [p \in Peers |-> 1]
    /\ inst = [p \in Peers |-> << FreshEp(Disco0), UnbornEp >>]
    /\ pend = [p \in Peers |-> << <<>>, <<>> >>]
    /\ win = [p \in Peers |-> << NoWin, NoWin >>] /\ falseNone = FALSE
    /\ vb = [p \in Peers |-> NoAddr] /\ due = [p \in Peers |-> FALSE]

Next ==
    \/ Tick
    \/ PermitClose
    \/ EngClose
    \/ SetPeersStart
    \/ SetPeersEnd
    \/ RebindDrop1
    \/ \E ok \in BOOLEAN : RebindMagic(ok)
    \/ RebindDrop2
    \/ RebindEnd
    \/ \E p \in Peers :
         \/ MsRemovePeer(p) \/ MsSwapDisco(p) \/ MsAddPeer(p)
         \/ EngReadAtomic(p)
         \/ \E i \in Instances :
              \/ MsPublish(p, i) \/ MsLiveness(p, i) \/ MsPingTimeout(p, i) \/ MsSendError(p, i)
              \/ MsNewEndpoint(p, i, "newEndpoint") \/ MsNewEndpoint(p, i, "callMeMaybe")
              \/ \E a \in Addrs, sent \in 0..MaxEpoch : MsPong(p, i, a, sent)
    \/ Terminal

\* A started mutator finishes its publications (it holds its locks until it does): fairness on each
\* endpoint instance's publication step.
Spec == Init /\ [][Next]_vars /\ \A p \in Peers, i \in Instances : WF_vars(MsPublish(p, i))

\* ---------------------------------------------------------------------------
\* Properties
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ now \in 0..MaxTick /\ closed \in BOOLEAN /\ permit \in BOOLEAN
    /\ eDisco \in [Peers -> Discos \cup {NoDisco}]
    /\ \A p \in Peers :
         /\ rec[p].until \in Ticks /\ rec[p].pushedAt \in 0..MaxTick /\ rec[p].epoch \in 0..MaxEpoch
         /\ rec[p].lg \in 0..(MaxEvents + 1)
         /\ cur[p] \in Instances /\ lg[p] \in 1..(MaxEvents + 1)
    /\ setp \in {"idle", "gap"} /\ reb \in {"idle", "dropped", "reset", "failed", "second"}
    /\ epoch \in 0..MaxEpoch /\ ev \in 0..MaxEvents
    /\ \A p \in Peers, i \in Instances : Len(pend[p][i]) <= 1

\* No expired lease, other disco key, removed peer, closed engine or closed permit shows a direct path,
\* and a record is never stored under a key other than the peer's current one.
AuthorizationNeverBypassed ==
    \A p \in Peers :
        /\ Live(p) => (eDisco[p] # NoDisco /\ ~closed /\ permit /\ rec[p].disco = eDisco[p])
        /\ (rec[p].on /\ eDisco[p] # NoDisco) => rec[p].disco = eDisco[p]

\* A path that a rebind cleared never outlives the rebind: once Engine.Rebind returns, no record is
\* from before its magic.Rebind() call, however late the publication that stored it arrived.
NoStaleAcrossRebind ==
    reb = "idle" => \A p \in Peers : rec[p].on => rec[p].epoch = epoch

\* No record stays from an earlier lease of the peer: a removed or re-keyed peer's old evidence
\* never shows under its next lease, even under the same disco key and address.
NoStaleAcrossLease ==
    \A p \in Peers : rec[p].on => rec[p].lg = lg[p]

\* No old pong or old push is stored over a newer one: a live record is for the address of
\* magicsock's latest trusted direct pong.
NoStaleOverwrite ==
    \A p \in Peers :
        ((\A i \in Instances : pend[p][i] = <<>>) /\ Live(p)) => rec[p].addr = vb[p]

NoStaleRepublishAcrossPeerOrRebind == NoStaleAcrossRebind /\ NoStaleAcrossLease /\ NoStaleOverwrite

\* While one locked mutator takes magicsock from one valid direct path to another (or the same), a
\* read of the same peer never returns none.
NoFalseNone == ~falseNone

\* The step just taken delivered queued publication (p, i): it removed the head of that queue.
PubStep(p, i) == IF pend[p][i] = <<>> THEN FALSE ELSE pend'[p][i] = Tail(pend[p][i])
PubOf(p, i) == Head(pend[p][i])

\* A hold never creates a record, never makes a lapsed one visible, never advances pushedAt or
\* TimeToDirect, and only lowers ValidUntil, to the exact minimum, on a live record with the same
\* Addr and Disco as the hold. Any other record is left as it was.
HoldOK(p, v) ==
    /\ ttd'[p] = ttd[p]
    /\ IF Live(p) /\ rec[p].addr = v.addr /\ rec[p].disco = v.disco
       THEN rec'[p] = [rec[p] EXCEPT !.until = Min(rec[p].until, v.until)]
       ELSE rec'[p] = rec[p]

HoldNeverRevives ==
    [][ \A p \in Peers, i \in Instances :
          IF ~PubStep(p, i) THEN TRUE
          ELSE IF PubOf(p, i).v.hold /\ PubOf(p, i).v.addr # NoAddr THEN HoldOK(p, PubOf(p, i).v)
          ELSE TRUE ]_vars

\* A publication from a removed endpoint instance never changes the replacement's record.
StaleEndpointCannotClear ==
    [][ \A p \in Peers, i \in Instances :
          IF ~PubStep(p, i) THEN TRUE
          ELSE (PubOf(p, i).live \/ rec'[p] = rec[p]) ]_vars

\* A trusted direct push for a peer that is eligible for it.
Accepted(p, v) ==
    /\ ~v.hold /\ v.addr # NoAddr
    /\ eDisco[p] # NoDisco /\ eDisco[p] = v.disco
    /\ ~closed /\ permit /\ now < v.until

\* An accepted trusted direct push is visible at once, at its address and key.
DirectPushVisible ==
    [][ \A p \in Peers, i \in Instances :
          IF ~PubStep(p, i) THEN TRUE
          ELSE IF ~Accepted(p, PubOf(p, i).v) THEN TRUE
          ELSE (LiveRec(p, rec'[p]) /\ rec'[p].addr = PubOf(p, i).v.addr /\ rec'[p].disco = PubOf(p, i).v.disco) ]_vars

\* Every started mutator finishes publishing, and every trusted pong of an eligible peer publishes
\* (a pong that queues nothing leaves `due` set for good).
PublishCompletes ==
    \A p \in Peers, i \in Instances : (pend[p][i] # <<>>) ~> (pend[p][i] = <<>>)

PongPublishes == \A p \in Peers : due[p] ~> ~due[p]

EventualDirectVisibility == DirectPushVisible /\ PublishCompletes /\ PongPublishes

=============================================================================
