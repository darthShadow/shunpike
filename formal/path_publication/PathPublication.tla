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
(* engine's wall clock are the same clock here. magicsock alone decides    *)
(* how long a direct pong, or an acknowledgment of data sent on the path,  *)
(* keeps a path: the silence window it publishes as ValidUntil (PubTicks). *)
(* The engine adds no bound of its own.                                    *)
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
    PubTicks,     \* directPathSilenceWindow (2.5 s, endpoint.go:184) in ticks
    MaxEvents     \* bound on SetPeers, Rebind, permit close and engine close in one run

ASSUME TrustTicks > PubTicks /\ PubTicks >= 1 /\ MaxTick >= 1 /\ MaxEvents >= 1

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
Max(a, b) == IF a > b THEN a ELSE b

\* ---------------------------------------------------------------------------
\* Values
\* ---------------------------------------------------------------------------

\* A published value (magicsock.DirectPath); the zero value means "none". DirectPath.Hold is
\* never set (endpoint.go:205-206), so the model has no hold field.
ZeroPub == [addr |-> NoAddr, disco |-> NoDisco, until |-> 0]

\* The engine's record (directPath, engine/engine.go:183-188); lastPong is the wall time of the last
\* direct push a pong made, or of a progress push that found no record; LiveConfirmations reports it. epoch and
\* lg are ghosts: the rebind count and the lease generation the publication began in. stale is a ghost too: the
\* publication came from a pong or an acknowledged packet whose send preceded the end of its silence window (before
\* EffFresh). revived is a ghost: the publication came from an acknowledgment taken on a path no longer trusted.
NoRec == [on |-> FALSE, addr |-> NoAddr, disco |-> NoDisco, until |-> 0, lastPong |-> 0, stale |-> FALSE,
          revived |-> FALSE, epoch |-> 0, lg |-> 0]

\* One magicsock endpoint: bestAddr, trustBestAddrUntil, liveUntil (lu, zero when no window is open),
\* freshAfter (fresh), bestAddrSince (bestSince) and its disco key (endpoint.go:93-126), and whether
\* its last publication was non-zero. An instance is unborn (no Go pointer exists yet), alive, or removed (stopAndReset ran; a
\* late caller can still hold the pointer).
\* fe is the rebind count at the endpoint's last reset: the earliest "sent" epoch of a ping whose pong
\* may still count. fresh is freshAfter in ticks: the earliest send tick of a ping whose pong may
\* still count. Both are kept: the epoch is exact across a rebind, and the tick covers the elapsed
\* silence window (freshAfter, endpoint.go:97, 2913-2915).
\* bestSince is the tick best last changed address: an acknowledged packet sent before it says nothing
\* about the address.
UnbornEp == [born |-> FALSE, alive |-> FALSE, best |-> NoAddr, trust |-> 0, lu |-> 0, fresh |-> 0,
             disco |-> NoDisco, pubNZ |-> FALSE, fe |-> 0, bestSince |-> 0]
RemovedEp == [UnbornEp EXCEPT !.born = TRUE]
FreshEp(d) == [UnbornEp EXCEPT !.born = TRUE, !.alive = TRUE, !.disco = d]

NoWin == [open |-> FALSE, valid |-> FALSE, startVis |-> FALSE, readNone |-> FALSE]

\* The locks each mutator's code holds when it publishes (README.md cites the lines).
Locks == [pong |-> "conn+endpoint", liveness |-> "endpoint", pingTimeout |-> "endpoint",
          sendError |-> "endpoint", newEndpoint |-> "conn+endpoint", callMeMaybe |-> "endpoint",
          discoChange |-> "conn+endpoint", rebindReset |-> "conn+endpoint",
          remove |-> "conn+endpoint", quicProgress |-> "endpoint"]

\* The endpoint trusts its direct best address strictly before the end of the silence window, never
\* past trustBestAddrUntil, and not at all while no window is open (directValidUntilLocked and
\* bestAddrTrustedLocked, endpoint.go:277-285, 294-296). lu = 0 makes Min zero, so nothing is trusted.
Trusted(s) == now < Min(s.lu, s.trust)

\* freshAfter with an elapsed silence window folded in (effectiveFreshAfterLocked, endpoint.go:324-329).
EffFresh(s) == IF s.lu # 0 /\ now >= s.lu THEN Max(s.fresh, s.lu) ELSE s.fresh

\* The value a mutator ending in state s publishes (publishDirectPathLocked, endpoint.go:222-251): the
\* trusted direct best address with the end of its window as ValidUntil, else zero.
Value(s) ==
    IF s.best # NoAddr /\ Trusted(s)
    THEN [addr |-> s.best, disco |-> s.disco, until |-> Min(s.lu, s.trust)]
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

\* The record r of peer p is live (liveDirectLocked, engine/path.go:94-103; timely, engine/path.go:81-83):
\* its ValidUntil is the one time bound.
LiveRec(p, r) ==
    /\ r.on /\ eDisco[p] # NoDisco /\ ~closed /\ permit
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

\* A direct push (storeDirectPath, engine/magicsock_options.go:163-208): stored only when the peer is
\* leased under Disco, the engine is open and the permit is open. A push from an acknowledgment keeps
\* the lastPong of a record it extends.
DirectOK(p, v) == eDisco[p] # NoDisco /\ eDisco[p] = v.disco /\ ~closed /\ permit

\* The engine takes one queued publication en of peer p. The record keeps the epoch and
\* lease generation en began in, not the ones current when it arrives. A hold push
\* (holdDirectPath, engine/magicsock_options.go:148-158) is not modeled: the engine always sets
\* DirectPathRecovery, under which magicsock never holds, and the branch never creates a record,
\* never advances lastPong and only lowers ValidUntil (TestAHoldNeverWidensWhatTheEngineShows).
OnPublish(p, en) ==
    LET v == en.v IN
    IF v.addr = NoAddr
    THEN [rec |-> NoRec, ttd |-> ttd[p]]
    ELSE IF DirectOK(p, v)
         THEN [rec |-> [on |-> TRUE, addr |-> v.addr, disco |-> v.disco, until |-> v.until,
                        lastPong |-> IF /\ en.kind = "quicProgress" /\ rec[p].on
                                        /\ rec[p].addr = v.addr /\ rec[p].disco = v.disco
                                     THEN rec[p].lastPong ELSE now,
                        stale |-> en.stale, revived |-> en.revived, epoch |-> en.ep, lg |-> en.lg], ttd |-> TRUE]
         ELSE [rec |-> rec[p], ttd |-> ttd[p]]

\* ---------------------------------------------------------------------------
\* magicsock mutators: one locked critical section that changes the published
\* path, then its publications, each its own step so the engine can be read in
\* between (a mutator holds its locks until it has published; a reader needs only e.mu).
\* ---------------------------------------------------------------------------

Entry(kind, v, live) ==
    [kind |-> kind, v |-> v, live |-> live, ep |-> 0, lg |-> 0, stale |-> FALSE, revived |-> FALSE]
Stamped(p, e, en) == [en EXCEPT !.ep = e, !.lg = lg[p]]
StampSeq(p, e, pubs) ==
    IF pubs = <<>> THEN <<>>
    ELSE IF Len(pubs) = 1 THEN <<Stamped(p, e, pubs[1])>>
    ELSE <<Stamped(p, e, pubs[1]), Stamped(p, e, pubs[2])>>

\* A clear is published only when the last published value is non-zero (publishDirectPathLocked,
\* endpoint.go:246-248), so a removed endpoint stays quiet.
Guard(s) == s.pubNZ

\* What a mutator other than a direct pong or an accepted acknowledgment publishes: nothing while the path is trusted
\* (endpoint.go:234-237), else a clear when the last publication was non-zero. So a trusted path stays as
\* the last pong or acknowledgment published it, and a path that is no longer trusted is cleared by the next mutator.
PubsOf(kind, s, ns) ==
    IF Value(ns).addr # NoAddr \/ ~Guard(s) THEN <<>>
    ELSE <<Entry(kind, Value(ns), s.alive)>>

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

ClearBest(s) ==     \* clearBestAddrLocked (endpoint.go:2733-2742): stopLivenessLocked folds an elapsed window first
    [s EXCEPT !.best = NoAddr, !.trust = 0, !.lu = 0, !.fresh = EffFresh(s), !.bestSince = 0]

\* A ping may validate the path only when it was sent at or after freshAfter, with an elapsed silence
\* window folded in (handlePongConnLocked, endpoint.go:2913-2915; effectiveFreshAfterLocked, :324-329).
\* The red run preexpirypong makes this TRUE.
FreshOK(s, at) == at >= EffFresh(s)

\* A trusted direct pong for address a (handlePongConnLocked, endpoint.go:2833-2984; Conn and endpoint locks).
\* Every pong publishes, a refresh included. sent is the rebind count and at the tick when the answered
\* ping was sent. The code drops a pong to a ping sent before the endpoint's last reset or before the end
\* of its silence window (endpoint.go:2913-2915). An accepted pong folds an elapsed window into
\* freshAfter, then opens a new one (consumeElapsedSilenceLocked and liveUntil, :2963-2971), and
\* trusts the address for trustUDPAddrDuration (:2950). A late reply (refreshFromLatePongLocked,
\* :3004-3027) renews only a trusted path and is a pong for the current best address here.
MsPong(p, i, a, sent, at) ==
    LET s == inst[p][i]
        ns == [s EXCEPT !.best = a, !.trust = now + TrustTicks, !.fresh = EffFresh(s), !.lu = now + PubTicks,
                        !.bestSince = IF a = s.best THEN s.bestSince ELSE now]
        pubs == <<[Entry("pong", Value(ns), s.alive) EXCEPT !.stale = at < EffFresh(s)]>>
        qual == eDisco[p] # NoDisco /\ s.disco = eDisco[p] /\ ~closed /\ permit
    IN /\ s.alive
       /\ sent <= epoch /\ sent >= s.fe
       /\ at <= now /\ FreshOK(s, at)
       /\ MutateAt(p, i, ns, pubs, sent)
       /\ vb' = [vb EXCEPT ![p] = a]
       /\ due' = IF ~qual THEN due ELSE [due EXCEPT ![p] = TRUE]
       /\ UNCHANGED <<now, E, G, cur, falseNone>>

\* An accepted acknowledgment of data sent on the best address (pollDirectPathProgress; endpoint lock
\* only). sent is the rebind count and at the tick when the acknowledged packet was sent, and recv the
\* tick its acknowledgment arrived, any tick from at to now: the engine may report an old pair, and the
\* code judges it at the tick it takes the lock. It only extends a trusted path, from a packet sent
\* after the last rebind, after the address became best and at or after freshAfter, to a window that
\* ends later than the open one and has not yet ended. It keeps best and publishes. The route the
\* packet and its acknowledgment took is not modeled. The red run quicrevive makes QuicTrustedOK TRUE.
QuicTrustedOK(s) == Trusted(s)

MsQuicProgress(p, i, sent, at, recv) ==
    LET s == inst[p][i]
        ns == [s EXCEPT !.lu = recv + PubTicks, !.trust = Max(s.trust, recv + TrustTicks)]
        pubs == <<[Entry("quicProgress", Value(ns), s.alive)
                     EXCEPT !.stale = at < EffFresh(s), !.revived = ~Trusted(s)]>>
    IN /\ s.alive /\ s.best # NoAddr /\ QuicTrustedOK(s)
       /\ sent <= epoch /\ sent >= s.fe
       /\ at <= recv /\ recv <= now
       /\ at >= s.bestSince /\ FreshOK(s, at)
       /\ recv + PubTicks > s.lu /\ now < recv + PubTicks
       /\ MutateAt(p, i, ns, pubs, sent)
       /\ UNCHANGED <<now, E, G, cur, falseNone, vb, due>>

\* The silence timer fires (onSilenceExpiry, endpoint.go:410-441; endpoint lock only): the window ends, trust
\* ends with it, the elapsed window moves into freshAfter, and the clear is published at once, whether or not
\* the peer has recent data. The red run noexpiryclear publishes nothing here.
MsLiveness(p, i) ==
    LET s == inst[p][i]
        ns == [s EXCEPT !.lu = 0, !.trust = Min(s.trust, s.lu), !.fresh = Max(s.fresh, s.lu)]
    IN /\ s.alive /\ s.best # NoAddr /\ s.lu # 0 /\ now >= s.lu
       /\ Mutate(p, i, ns, PubsOf("liveness", s, ns))
       /\ MutFrame

\* A ping to the best address times out while the path is untrusted (discoPingTimeout, endpoint.go:2005-2035,
\* clear :2018-2027; endpoint lock only). The code skips the clear for a ping sent before the best address was
\* last confirmed, and while an elapsed silence window still waits for onSilenceExpiry (expiryPending,
\* :2017-2018), so that the expiry still pings and asks for new STUN endpoints. The model clears in both cases,
\* which only adds steps.
MsPingTimeout(p, i) ==
    LET s == inst[p][i]
        ns == ClearBest(s)
    IN /\ s.alive /\ s.best # NoAddr /\ ~Trusted(s)
       /\ Mutate(p, i, ns, PubsOf("pingTimeout", s, ns))
       /\ MutFrame

\* A send error (noteBadEndpoint, endpoint.go:2747-2759; endpoint lock only). It reaches a
\* removed endpoint too, through a pointer a caller kept, but never an unborn one.
MsSendError(p, i) ==
    LET s == inst[p][i]
        ns == ClearBest(s)
    IN /\ s.born
       /\ Mutate(p, i, ns, PubsOf("sendError", s, ns))
       /\ MutFrame

\* A new peer endpoint: a netmap update (updateFromNode, endpoint.go:2552-2620, pings :2655-2661,
\* deferred publication :2558), a ping from a new address (addCandidateEndpoint, :2681-2727, pings :2709-2713,
\* publication :2725), both under the Conn and endpoint locks, or CallMeMaybe (handleCallMeMaybe, :3155-3241,
\* deferred publication :3162; endpoint lock only, and it also reaches a removed endpoint). It at most sends pings
\* (pingCandidatesLocked, :361-368; sendDiscoPingsLocked, :2242-2278, for CallMeMaybe, which cannot delete
\* the best address under DirectPathRecovery, :901-904) and arms the probe timer, and changes no path state:
\* the model's step writes none, and publishes only what any mutator publishes, the clear of a path that is no
\* longer trusted.
MsNewEndpoint(p, i, kind) ==
    LET s == inst[p][i] IN
    /\ s.born
    /\ (kind = "newEndpoint" => s.alive)
    /\ Mutate(p, i, s, PubsOf(kind, s, s))
    /\ MutFrame

\* SetPeers' calls into magicsock (peers.go:128-150), each under the Conn lock.
MsRemovePeer(p) ==    \* RemovePeer -> stopAndReset (magicsock.go:3736-3770, peermap.go:233-238, endpoint.go:3271-3291, clear :3289)
    LET i == cur[p]
        s == inst[p][i]
    IN /\ "remove" \in todo[p] /\ s.alive
       /\ Mutate(p, i, RemovedEp, PubsOf("remove", s, RemovedEp))
       /\ todo' = [todo EXCEPT ![p] = @ \ {"remove"}]
       /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, cur, falseNone, vb, due>>

MsSwapDisco(p) ==     \* SetNetworkMap -> updateFromNode -> changedActiveDiscoLocked (endpoint.go:2536-2547, :2578; magicsock.go:3608)
    LET i == cur[p]
        s == inst[p][i]
        ns == [s EXCEPT !.fresh = Max(EffFresh(s), now), !.lu = 0, !.trust = 0, !.disco = eDisco[p]]
    IN /\ "swap" \in todo[p] /\ s.alive
       /\ Mutate(p, i, ns, PubsOf("discoChange", s, ns))
       /\ todo' = [todo EXCEPT ![p] = @ \ {"swap"}]
       /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, cur, falseNone, vb, due>>

MsAddPeer(p) ==       \* SetNetworkMap creates the peer's replacement endpoint (upsertPeerLocked, magicsock.go:3570-3679)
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
Dropped(nxt, p) == Prev(p) /\ nxt[p] # eDisco[p]       \* peers.go:108-114 (new key), :116-124 (removal)
TodoFor(nxt, p) ==
    IF Prev(p) /\ nxt[p] = NoDisco THEN {"remove"}
    ELSE IF Prev(p) /\ nxt[p] # eDisco[p] THEN {"swap"}
    ELSE IF ~Prev(p) /\ nxt[p] # NoDisco THEN {"add"}
    ELSE {}

\* SetPeers up to its e.mu unlock (applyPeersLocked, peers.go:78-127; it holds applyMu throughout).
\* A lease that ends is a removal too: the expiry loop applies the peer set without it (peers.go:248-265),
\* and readers check the lease time. An ended permit removes every peer through Expire (peers.go:172-176,
\* :195-202).
SetPeersStart ==
    /\ setp = "idle" /\ reb = "idle" /\ ~closed /\ ev < MaxEvents
    /\ \E nxt \in [Peers -> Discos \cup {NoDisco}] :
         /\ \E p \in Peers : nxt[p] # eDisco[p]
         /\ ~permit => \A p \in Peers : nxt[p] = NoDisco                 \* peers.go:80-82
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

\* Engine.Rebind (port.go:68-99), under applyMu: drop, unlock e.mu, magic.Rebind(), drop again, ReSTUN.
RebindDrop1 ==
    /\ reb = "idle" /\ setp = "idle" /\ ~closed /\ epoch < MaxEpoch /\ ev < MaxEvents
    /\ rec' = DropAll
    /\ reb' = "dropped" /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, permit, eDisco, ttd, setp, todo, epoch, lg, M, falseNone, vb, due>>

\* noteConnectivityChange (endpoint.go:2764-2789, recovery branch :2775-2787): stopLivenessLocked folds an
\* elapsed window and closes the window, freshAfter moves to now, and revalidateLocked ends the trust. The
\* model keeps the rebind boundary in fe (exact: a pong's sent count) and leaves fresh at the folded window.
RebindReset(s) ==
    IF s.alive THEN [s EXCEPT !.fresh = EffFresh(s), !.lu = 0, !.trust = now, !.fe = epoch + 1] ELSE s

\* resetEndpointStates walks the peer map (magicsock.go:4380-4386): an unborn or removed instance is not in it.
RbPubs(p, i) ==
    IF inst[p][i].alive
    THEN PubsOf("rebindReset", inst[p][i], RebindReset(inst[p][i]))
    ELSE <<>>
RbInst(p, i) ==
    LET s == RebindReset(inst[p][i]) IN
    [s EXCEPT !.pubNZ = IF RbPubs(p, i) = <<>> THEN s.pubNZ ELSE RbPubs(p, i)[Len(RbPubs(p, i))].v.addr # NoAddr]

\* Conn.Rebind resets every endpoint under the Conn lock (resetEndpointStates, magicsock.go:4380-4386).
\* Upstream's Conn.Rebind skips the reset when the IPv4 bind fails (it returns first, takes no Conn or
\* endpoint lock and publishes nothing). With DirectPathRecovery it resets after a failed bind too
\* (magicsock.go:4344-4376). ok is whether the bind succeeded; the red run for that early return sets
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

\* Engine.Rebind's last step is ReSTUN (port.go:98, after checkPort :97). It takes
\* the Conn lock (magicsock.go:4121-4123), so it waits for a Conn-locked mutator that has not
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

\* Close takes applyMu (engine.go:460), so it cannot run inside SetPeers or Rebind.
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
\* engine/registration.go:73-92, engine/observed.go:57-70).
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
              \/ MsPublish(p, i) \/ MsPingTimeout(p, i) \/ MsSendError(p, i)
              \/ MsLiveness(p, i)
              \/ MsNewEndpoint(p, i, "newEndpoint") \/ MsNewEndpoint(p, i, "callMeMaybe")
              \/ \E a \in Addrs, sent \in 0..MaxEpoch, at \in 0..MaxTick : MsPong(p, i, a, sent, at)
              \/ \E sent \in 0..MaxEpoch, at \in 0..MaxTick :
                    \E recv \in at..now : MsQuicProgress(p, i, sent, at, recv)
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
         /\ rec[p].until \in Ticks /\ rec[p].lastPong \in 0..MaxTick /\ rec[p].stale \in BOOLEAN
         /\ rec[p].revived \in BOOLEAN
         /\ rec[p].epoch \in 0..MaxEpoch
         /\ rec[p].lg \in 0..(MaxEvents + 1)
         /\ cur[p] \in Instances /\ lg[p] \in 1..(MaxEvents + 1)
    /\ setp \in {"idle", "gap"} /\ reb \in {"idle", "dropped", "reset", "failed", "second"}
    /\ epoch \in 0..MaxEpoch /\ ev \in 0..MaxEvents
    /\ \A p \in Peers, i \in Instances : Len(pend[p][i]) <= 1 /\ inst[p][i].bestSince \in 0..MaxTick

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

\* magicsock pushes the clear when a window ends, for an idle peer too: with no publication queued and no
\* window open for a peer, the engine holds no record of it. The engine's own prune of a lapsed record
\* (pruneLapsedLocked) is not modeled, so only magicsock's push can satisfy this.
NoRecordWithoutWindow ==
    \A p \in Peers :
        (\A i \in Instances : pend[p][i] = <<>> /\ inst[p][i].lu = 0) => ~rec[p].on

\* While one locked mutator takes magicsock from one valid direct path to another (or the same), a
\* read of the same peer never returns none.
NoFalseNone == ~falseNone

\* The step just taken delivered queued publication (p, i): it removed the head of that queue.
PubStep(p, i) == IF pend[p][i] = <<>> THEN FALSE ELSE pend'[p][i] = Tail(pend[p][i])
PubOf(p, i) == Head(pend[p][i])

\* No pong to a ping sent before its silence window ended renews a path: a live record never comes from
\* one. The ghost stale marks a publication made from such a pong (a ping sent before EffFresh), and
\* only the freshness guard of MsPong keeps it out. The check is on Live(p), what readers show, not on
\* the stored record.
NoStaleAcrossRecovery == \A p \in Peers : Live(p) => ~rec[p].stale

\* No acknowledgment brings back a path that was no longer trusted: a live record never comes from
\* one. The ghost revived marks a publication made from such an acknowledgment, and only QuicTrustedOK
\* keeps it out.
NoReviveAfterExpiry == \A p \in Peers : Live(p) => ~rec[p].revived

\* A publication from a removed endpoint instance never changes the replacement's record.
StaleEndpointCannotClear ==
    [][ \A p \in Peers, i \in Instances :
          IF ~PubStep(p, i) THEN TRUE
          ELSE (PubOf(p, i).live \/ rec'[p] = rec[p]) ]_vars

\* A trusted direct push for a peer that is eligible for it.
Accepted(p, v) ==
    /\ v.addr # NoAddr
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
