------------------------------ MODULE PathPublication ------------------------------
(***************************************************************************)
(* Direct-path publication between the fork's magicsock ("ms") and the     *)
(* shunpike engine ("engine"): what the engine shows as a peer's direct    *)
(* path, whether it can show a path that magicsock no longer holds or that *)
(* its peer, rebind or key change ended, when magicsock switches to a      *)
(* second address, and when Engine.Ready returns.                          *)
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
(* however late the old socket's reader delivers it (fe, sent, fresh).     *)
(*                                                                         *)
(* One tick is one unit of time. magicsock's monotonic clock and the       *)
(* engine's wall clock are the same clock here. magicsock alone decides    *)
(* how long a direct pong, or an acknowledgment of data sent on the path,  *)
(* keeps a path: the silence window it publishes as ValidUntil (PubTicks). *)
(* The engine adds no bound of its own.                                    *)
(*                                                                         *)
(* Engine = FALSE keeps magicsock's state alone, for the edge replay on    *)
(* the fork's code: the engine holds no record, the history variables that *)
(* only the properties read stay constant, and the steps that change only  *)
(* the engine are off.                                                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC, path_publication_table, path_publication_heldpong_table

CONSTANTS
    Peers,        \* peer keys
    Addrs,        \* direct addresses magicsock can validate
    Discos,       \* disco keys
    NoAddr,       \* "no address"
    NoDisco,      \* "no disco key"; as eDisco it means the peer has no lease
    MaxTick,      \* the last tick
    TrustTicks,   \* trustUDPAddrDuration (6.5 s) in ticks
    PubTicks,     \* directPathSilenceWindow (2.5 s) in ticks
    SuspectTicks, \* how long a path goes unanswered before it counts as silent, in ticks
    MaxEvents,    \* bound on SetPeers, Rebind, permit close and engine close in one run
    Engine,       \* FALSE: magicsock's state alone (the edge replay)
    Observers     \* TRUE: Engine.Ready and the path epoch are modeled

ASSUME TrustTicks > PubTicks /\ PubTicks >= 1 /\ SuspectTicks >= 1 /\ MaxTick >= 1 /\ MaxEvents >= 1
ASSUME Engine \in BOOLEAN /\ Observers \in BOOLEAN

VARIABLES
    now,        \* the tick
    closed,     \* the engine is closed (engine.go closed flag)
    permit,     \* the packet permit is open; it latches closed
    eDisco,     \* [Peers -> Discos + NoDisco]: the disco key the engine holds, NoDisco without a lease
    rec,        \* [Peers -> record]: the engine's record of the peer's direct path
    setp,       \* SetPeers phase: "idle", or "gap" between its e.mu unlock and the magicsock calls
    todo,       \* [Peers -> subset of {"remove","swap","add"}]: SetPeers' magicsock calls still to run
    reb,        \* Rebind phase: "idle", "dropped" (first drop done), "reset" (endpoints reset),
                \* "failed" (a failed bind with no reset: only a red run reaches it), "second" (second drop
                \* done, ReSTUN not yet through)
    epoch,      \* how many magic.Rebind() calls have run
    lg,         \* [Peers -> Nat]: ghost: the peer's lease generation (a new lease or a new disco key)
    ev,         \* events used: SetPeers, Rebind, permit close, engine close
    cur,        \* [Peers -> 1..2]: the peer's current endpoint instance in magicsock
    inst,       \* [Peers -> <<endpoint, endpoint>>]: the two endpoint instances per peer
    pend,       \* [Peers -> <<seq, seq>>]: publications a mutator has queued, in order
    win,        \* ghost: the open window of each mutator (NoFalseNone)
    falseNone,  \* ghost: a read returned none while magicsock held a valid path throughout
    vb,         \* ghost: [Peers -> Addrs + NoAddr]: the address of magicsock's latest trusted direct pong
    due,        \* ghost: [Peers -> BOOLEAN]: an eligible peer's trusted pong has not published yet
    engEpoch,   \* [Peers -> 0..1]: the parity of the engine's path epoch
    ready       \* [Peers -> Ready call]: the Engine.Ready call that waits for the peer

E == <<closed, permit, eDisco, rec>>
G == <<setp, todo, reb, epoch, lg, ev>>
M == <<cur, inst, pend>>
H == <<win, falseNone, vb, due>>
R == <<engEpoch, ready>>
vars == <<now, E, G, M, H, R>>

Instances == 1..2
MaxEpoch == 1
Ticks == 0..(MaxTick + TrustTicks)
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b
ObsOn == Engine /\ Observers

\* ---------------------------------------------------------------------------
\* The step rules, stated here and checked over every row of the tables that the
\* Go tests write from the code
\* ---------------------------------------------------------------------------

\* An endpoint trusts its direct best address at tick t strictly before the end of the silence window, never
\* past trustBestAddrUntil, and not at all while no window is open (lu = 0 makes Min zero).
TrustedAt(lu, trust, t) == t < Min(lu, trust)

\* What takeHeldPong does with a kept reply: "keep" it while DirectPathProgress has not answered, else drop it,
\* and switch to its address only if that is still a candidate, is not already the best address, its ping is
\* not older than freshAfter, and the path in use was silent when the ping left.
TakeOutcome(answered, cand, other, fresh, silent) ==
    IF ~answered THEN "keep"
    ELSE IF cand /\ other /\ fresh /\ silent THEN "switch" ELSE "drop"

\* What the engine does with one value magicsock publishes, given its record of the peer: had is whether it
\* holds one, live whether that one is live, same whether it names the value's address and disco key.
\* rec: "stored", "removed" or "kept". stamp: the stored record's pong time is "new" (this push) or "old".
\* adv: the peer's path epoch advances.
Write(push, had, live, same, eligible) ==
    IF push = "clear"
    THEN [rec |-> IF had THEN "removed" ELSE "kept", stamp |-> "none", adv |-> had]
    ELSE IF push = "hold" \/ ~eligible
    THEN [rec |-> "kept", stamp |-> "none", adv |-> FALSE]
    ELSE [rec |-> "stored",
          stamp |-> IF push = "progress" /\ had /\ same THEN "old" ELSE "new",
          adv |-> ~(had /\ live) \/ ~same]

Pushes == {"pong", "progress", "hold", "clear"}
\* A live record implies one exists; same is about an existing record; a live record of the pushed address and
\* key means the peer is leased under that key, so the push is eligible; a clear carries no address to compare
\* and is taken whether or not the peer is eligible.
WriteDomain ==
    {r \in Pushes \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN :
        /\ (r[3] \/ r[4]) => r[2]
        /\ (r[3] /\ r[4]) => r[5]
        /\ r[1] = "clear" => (~r[4] /\ r[5])}

ASSUME {<<r[1], r[2], r[3], r[4], r[5]>> : r \in WriteRows} = WriteDomain
ASSUME Cardinality(WriteRows) = Cardinality(WriteDomain)
ASSUME \A r \in WriteRows : Write(r[1], r[2], r[3], r[4], r[5]) = [rec |-> r[6], stamp |-> r[7], adv |-> r[8]]

\* Engine.Ready's test of one state of the engine: a live direct path, a pong time not before the call, and
\* the peer's confirmation of this engine.
ReadyNow(live, since, confirmed) == live /\ since /\ confirmed

ASSUME {<<r[1], r[2], r[3]>> : r \in ReadyRows} = BOOLEAN \X BOOLEAN \X BOOLEAN
ASSUME Cardinality(ReadyRows) = 8
ASSUME \A r \in ReadyRows : ReadyNow(r[1], r[2], r[3]) = r[4]

ASSUME {<<r[1], r[2], r[3]>> : r \in TrustRows} = (0..3) \X (0..3) \X (0..3)
ASSUME Cardinality(TrustRows) = 64
ASSUME \A r \in TrustRows : TrustedAt(r[1], r[2], r[3]) = r[4]

\* <<answered, candidate, other address, fresh, probed, trusted, gap, outcome>>: the path in use was silent when
\* the ping left only if the endpoint is probed, its path is trusted now and the ping left a gap after the last
\* proof.
ASSUME {<<r[1], r[2], r[3], r[4], r[5], r[6], r[7]>> : r \in TakeRows} =
           BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN \X BOOLEAN
ASSUME Cardinality(TakeRows) = 128
ASSUME \A r \in TakeRows : TakeOutcome(r[1], r[2], r[3], r[4], r[5] /\ r[6] /\ r[7]) = r[8]
\* A take publishes a switch only from a silent path. Only a live endpoint has one (Silent), so the take of a removed
\* endpoint never publishes, and RemovedEp can drop the kept reply.
ASSUME \A answered, cand, other, fresh \in BOOLEAN : TakeOutcome(answered, cand, other, fresh, FALSE) # "switch"

\* ---------------------------------------------------------------------------
\* Values
\* ---------------------------------------------------------------------------

\* A published value (magicsock.DirectPath); the zero value means "none". DirectPath.Hold is
\* never set under DirectPathRecovery, so the model has no hold field.
ZeroPub == [addr |-> NoAddr, disco |-> NoDisco, until |-> 0]

\* The engine's record (directPath, engine/engine.go). since is whether its pong time is not before the
\* waiting Ready call began. epoch and lg are ghosts: the rebind count and the lease generation the
\* publication began in. stale is a ghost too: the publication came from a pong or an acknowledged packet
\* whose send preceded the end of its silence window (before EffFresh). revived is a ghost: the publication
\* came from an acknowledgment taken on a path no longer trusted.
NoRec == [on |-> FALSE, addr |-> NoAddr, disco |-> NoDisco, until |-> 0, since |-> FALSE, stale |-> FALSE,
          revived |-> FALSE, epoch |-> 0, lg |-> 0]

\* A kept reply (heldPong): its address, the disco key it arrived under, the tick its ping left and the tick
\* it arrived.
NoHeld == [on |-> FALSE, addr |-> NoAddr, disco |-> NoDisco, sent |-> 0, recv |-> 0]

\* One magicsock endpoint: bestAddr, trustBestAddrUntil, liveUntil (lu, zero when no window is open),
\* freshAfter (fresh), bestAddrSince (bestSince), the later of bestAddrAt and lastProofAt (conf),
\* progressAskedAt (asked: the tick plus one, zero before the first call returns), heldPong (held) and its
\* disco key, and whether its last publication was non-zero (pubNZ). An instance is unborn (no Go pointer exists yet), alive, or removed (stopAndReset
\* ran; a late caller can still hold the pointer).
\* fe is the rebind count at the endpoint's last reset: the earliest "sent" count of a ping whose pong
\* may still count. fresh is the earliest send tick of a ping whose pong may still count. Both are kept:
\* the count is exact across a rebind within one tick, and the tick covers the elapsed silence window.
\* bestSince is the tick best last changed address: an acknowledged packet sent before it says nothing
\* about the address.
UnbornEp == [born |-> FALSE, alive |-> FALSE, best |-> NoAddr, trust |-> 0, lu |-> 0, fresh |-> 0,
             disco |-> NoDisco, pubNZ |-> FALSE, fe |-> 0, bestSince |-> 0, conf |-> 0, asked |-> 0,
             held |-> NoHeld]
\* The code keeps progressAskedAt and heldPong on a removed endpoint, where nothing they lead to can publish. With the
\* engine they are dropped. The edge replay (Engine = FALSE) keeps them, because it compares them on the code.
RemovedEp(s) ==
    [UnbornEp EXCEPT !.born = TRUE, !.asked = IF Engine THEN 0 ELSE s.asked,
                     !.held = IF Engine THEN NoHeld ELSE s.held]
FreshEp(d) == [UnbornEp EXCEPT !.born = TRUE, !.alive = TRUE, !.disco = d]

NoWin == [open |-> FALSE, valid |-> FALSE, startVis |-> FALSE, readNone |-> FALSE]

\* No Ready call waits. heard is a ghost: the engine stored a push that moved the pong time during this call.
NoReady == [waiting |-> FALSE, heard |-> FALSE, conf |-> FALSE]

\* The locks each mutator's code holds when it publishes (README.md cites the lines).
Locks == [pong |-> "conn+endpoint", liveness |-> "endpoint", pingTimeout |-> "endpoint",
          sendError |-> "endpoint", newEndpoint |-> "conn+endpoint", callMeMaybe |-> "endpoint",
          discoChange |-> "conn+endpoint", rebindReset |-> "conn+endpoint",
          remove |-> "conn+endpoint", quicProgress |-> "endpoint", takeHeld |-> "endpoint"]

Trusted(s) == TrustedAt(s.lu, s.trust, now)

\* freshAfter with an elapsed silence window folded in (effectiveFreshAfterLocked).
EffFresh(s) == IF s.lu # 0 /\ now >= s.lu THEN Max(s.fresh, s.lu) ELSE s.fresh

\* The path in use was silent when a ping left at tick at, and the endpoint is still probed and trusted
\* (directPathSilentLocked).
Silent(s, at) == s.alive /\ Trusted(s) /\ at >= s.conf + SuspectTicks

\* DirectPathProgress has returned from a call made since the path in use had been unanswered
\* (progressAnsweredLocked). Without a path the proof times are zero, so any call that has returned counts.
Ans(s) == s.asked > 0 /\ (s.best = NoAddr \/ s.asked > s.conf + SuspectTicks)

\* A reply can be kept only if the window outlasts the gap that makes a path silent.
HoldPossible == PubTicks > SuspectTicks

\* The value a mutator ending in state s publishes (publishDirectPathLocked): the trusted direct best
\* address with the end of its window as ValidUntil, else zero.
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
\* A mutator whose first publication needs the Conn lock can start only while nobody holds it. Written with IF
\* alone: TLC would take each side of a disjunction here as its own step, and print the same edge twice.
ConnOK(pubs) ==
    IF pubs = <<>> THEN TRUE
    ELSE IF Locks[pubs[1].kind] # "conn+endpoint" THEN TRUE ELSE ConnFree
\* No queued publication is of kind k (its mutator has returned).
NoKind(k) ==
    \A p \in Peers, i \in Instances :
        IF pend[p][i] = <<>> THEN TRUE ELSE Head(pend[p][i]).kind # k

\* ---------------------------------------------------------------------------
\* The engine's reader
\* ---------------------------------------------------------------------------

\* The record r of peer p is live (liveDirectLocked, engine/path.go; timely):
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

\* A direct push (storeDirectPath, engine/magicsock_options.go) is stored only when the peer is
\* leased under its disco key, the engine is open and the permit is open.
DirectOK(p, v) == eDisco[p] # NoDisco /\ eDisco[p] = v.disco /\ ~closed /\ permit

PushKind(en) ==
    IF en.v.addr = NoAddr THEN "clear" ELSE IF en.kind = "quicProgress" THEN "progress" ELSE "pong"

\* What Write says about the queued publication en of peer p. A clear's same and eligible are fixed, as in
\* WriteDomain.
Effect(p, en) ==
    LET clear == en.v.addr = NoAddr IN
    Write(PushKind(en), rec[p].on, Live(p),
          IF clear THEN FALSE ELSE rec[p].on /\ rec[p].addr = en.v.addr /\ rec[p].disco = en.v.disco,
          IF clear THEN TRUE ELSE DirectOK(p, en.v))

\* The engine takes one queued publication en of peer p. The record keeps the epoch and
\* lease generation en began in, not the ones current when it arrives. A hold push
\* is not modeled: the engine always sets DirectPathRecovery, under which magicsock never
\* holds; the table's hold rows cover the engine's branch.
NewRec(p, en) ==
    LET w == Effect(p, en) IN
    CASE w.rec = "removed" -> NoRec
      [] w.rec = "kept"    -> rec[p]
      [] w.rec = "stored"  ->
             [on |-> TRUE, addr |-> en.v.addr, disco |-> en.v.disco, until |-> en.v.until,
              since |-> ready[p].waiting /\ (IF w.stamp = "new" THEN TRUE ELSE rec[p].since),
              stale |-> en.stale, revived |-> en.revived, epoch |-> en.ep, lg |-> en.lg]

\* The path epoch of each peer in set ps advances.
Flip(ps) == [p \in Peers |-> IF ObsOn /\ p \in ps THEN 1 - engEpoch[p] ELSE engEpoch[p]]

\* ---------------------------------------------------------------------------
\* magicsock mutators: one locked critical section that changes the published
\* path, then its publications, each its own step so the engine can be read in
\* between (a mutator holds its locks until it has published; a reader needs only e.mu).
\* ---------------------------------------------------------------------------

Entry(kind, v, live) ==
    [kind |-> kind, v |-> v, live |-> live, ep |-> 0, lg |-> 0, stale |-> FALSE, revived |-> FALSE,
     unsound |-> FALSE]
\* The ghosts of a queued publication; with no engine record nothing reads them.
Stamped(p, e, en) ==
    IF Engine THEN [en EXCEPT !.ep = e, !.lg = lg[p]]
    ELSE [en EXCEPT !.stale = FALSE, !.revived = FALSE]
StampSeq(p, e, pubs) ==
    IF pubs = <<>> THEN <<>>
    ELSE IF Len(pubs) = 1 THEN <<Stamped(p, e, pubs[1])>>
    ELSE <<Stamped(p, e, pubs[1]), Stamped(p, e, pubs[2])>>

\* A clear is published only when the last published value is non-zero (publishDirectPathLocked), so a
\* removed endpoint stays quiet.
Guard(s) == s.pubNZ

\* What a mutator other than a direct pong, a taken reply or an accepted acknowledgment publishes: nothing
\* while the path is trusted, else a clear when the last publication was non-zero. So a trusted path stays as
\* the last evidence published it, and a path that is no longer trusted is cleared by the next mutator.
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
    /\ win' = IF pubs = <<>> \/ ~Engine THEN win
              ELSE [win EXCEPT ![p][i] = [open |-> TRUE, valid |-> TRUE,
                                          startVis |-> LiveRec(p, rec[p]), readNone |-> FALSE]]

Mutate(p, i, ns, pubs) == MutateAt(p, i, ns, pubs, epoch)

MutFrame == UNCHANGED <<now, E, G, cur, falseNone, vb, due, R>>

ClearBest(s) ==     \* clearBestAddrLocked: stopLivenessLocked folds an elapsed window first
    [s EXCEPT !.best = NoAddr, !.trust = 0, !.lu = 0, !.fresh = EffFresh(s), !.bestSince = 0, !.conf = 0]

\* A ping may validate the path only when it was sent at or after freshAfter, with an elapsed silence
\* window folded in (handlePongConnLocked, effectiveFreshAfterLocked). The red run preexpirypong leaves
\* the window out.
FreshOK(s, at) == at >= EffFresh(s)

\* The reply to a ping sent at tick at to address a, as handlePongConnLocked keeps it.
Reply(s, a, at) == [on |-> TRUE, addr |-> a, disco |-> s.disco, sent |-> at, recv |-> now]

\* A reply from another address is kept while the path in use was silent and DirectPathProgress has not
\* answered, and it replaces a kept one that no longer is silent's answer or that it is better than (kept).
Keeps(s, a, at, kept) ==
    /\ a # s.best /\ Silent(s, at) /\ ~Ans(s)
    /\ ~(s.held.on /\ Silent(s, s.held.sent) /\ ~kept)

\* better and kept are the latency choices of the reply: whether betterAddr prefers it to the path in use,
\* and to the kept reply. They exist only between two different addresses; betterAddr never prefers a
\* reply to one from its own address.
Choices(s, a, better, kept) == (better => a # s.best) /\ (kept => (a # s.best /\ s.held.on /\ s.held.addr # a))

\* A direct pong for address a that takes or renews the path (handlePongConnLocked; Conn and endpoint
\* locks): the best address itself, a better one, any while the path is untrusted, or one whose ping left
\* after the path went silent once DirectPathProgress has answered. Every such pong publishes, a refresh
\* included. sent is the rebind count and at the tick when the answered ping was sent. The code drops a pong
\* to a ping sent before the endpoint's last reset or before the end of its silence window. An accepted pong
\* folds an elapsed window into freshAfter, then opens a new one, and trusts the address for
\* trustUDPAddrDuration. A late reply renews only a trusted path and is a pong for the current best address
\* here.
MsPong(p, i, a, sent, at, better, kept) ==
    \E s \in {inst[p][i]} :
       /\ s.alive
       /\ sent <= epoch /\ sent >= s.fe
       /\ at <= now /\ FreshOK(s, at)
       /\ Choices(s, a, better, kept)
       \* Written as one negation: TLC takes each side of a disjunction in an action as its own step.
       /\ ~(a # s.best /\ ~better /\ Trusted(s) /\ ~(Silent(s, at) /\ Ans(s)))
       /\ \E ns \in {[s EXCEPT !.best = a, !.trust = now + TrustTicks, !.fresh = EffFresh(s), !.lu = now + PubTicks,
                        !.bestSince = IF a = s.best THEN s.bestSince ELSE now, !.conf = now,
                        !.held = IF Keeps(s, a, at, kept) THEN Reply(s, a, at) ELSE s.held]} :
             MutateAt(p, i, ns, <<[Entry("pong", Value(ns), s.alive) EXCEPT !.stale = at < EffFresh(s)]>>, sent)
       /\ vb' = IF Engine THEN [vb EXCEPT ![p] = a] ELSE vb
       /\ due' = IF ~(eDisco[p] # NoDisco /\ s.disco = eDisco[p] /\ ~closed /\ permit) \/ ~Engine THEN due
                 ELSE [due EXCEPT ![p] = TRUE]
       /\ UNCHANGED <<now, E, G, cur, falseNone, R>>

\* A pong that betterAddr does not prefer, from another address, while the path in use was silent when its
\* ping left and DirectPathProgress has not answered: the reply is kept and nothing is published.
MsHoldPong(p, i, a, sent, at, kept) ==
    LET s == inst[p][i] IN
    /\ s.alive
    /\ sent <= epoch /\ sent >= s.fe
    /\ at <= now /\ FreshOK(s, at)
    /\ Choices(s, a, FALSE, kept)
    /\ Trusted(s) /\ Keeps(s, a, at, kept)
    /\ Mutate(p, i, [s EXCEPT !.held = Reply(s, a, at)], <<>>)
    /\ MutFrame

\* takeHeldPong (endpoint lock only), which runs after each DirectPathProgress call returns. cand is
\* whether the kept reply's address is still a candidate. The trust runs from when the reply arrived.
MsTakeHeldPong(p, i, cand) ==
    LET s == inst[p][i]
        h == s.held
        out == TakeOutcome(Ans(s), cand, h.addr # s.best, h.sent >= EffFresh(s), Silent(s, h.sent))
        taken == [s EXCEPT !.held = NoHeld, !.best = h.addr, !.trust = h.recv + TrustTicks,
                           !.lu = h.recv + PubTicks, !.bestSince = now, !.conf = now]
        ns == IF out = "switch" THEN taken ELSE [s EXCEPT !.held = NoHeld]
        sound == /\ cand /\ h.addr # s.best /\ h.sent >= EffFresh(s) /\ Ans(s) /\ Silent(s, h.sent)
                 /\ h.disco = s.disco
        pubs == IF out = "switch"
                THEN <<[Entry("takeHeld", [addr |-> h.addr, disco |-> h.disco,
                                           until |-> Min(taken.lu, taken.trust)], s.alive)
                          EXCEPT !.stale = h.sent < EffFresh(s), !.unsound = ~sound]>>
                ELSE <<>>
    IN /\ s.born /\ h.on /\ out # "keep"
       /\ Mutate(p, i, ns, pubs)
       /\ vb' = IF Engine /\ out = "switch" THEN [vb EXCEPT ![p] = h.addr] ELSE vb
       /\ UNCHANGED <<now, E, G, cur, falseNone, due, R>>

\* A DirectPathProgress call returns with no pair that extends the path (pollDirectPathProgress). On a removed
\* endpoint it writes only asked, which the model does not keep there with the engine (RemovedEp).
MsPoll(p, i) ==
    LET s == inst[p][i] IN
    /\ HoldPossible /\ (IF Engine THEN s.alive ELSE s.born) /\ s.asked <= now
    /\ Mutate(p, i, [s EXCEPT !.asked = now + 1], <<>>)
    /\ MutFrame

\* An accepted acknowledgment of data sent on the best address (pollDirectPathProgress; endpoint lock
\* only). sent is the rebind count and at the tick when the acknowledged packet was sent, and recv the
\* tick its acknowledgment arrived, any tick from at to now: the engine may report an old pair, and the
\* code judges it at the tick it takes the lock. It only extends a trusted path, from a packet sent
\* after the last rebind, after the address became best and at or after freshAfter, to a window that
\* ends no earlier than the open one and has not yet ended. It keeps best and publishes. The route the
\* packet and its acknowledgment took is not modeled. The red run quicrevive makes QuicTrustedOK TRUE.
QuicTrustedOK(s) == Trusted(s)

MsQuicProgress(p, i, sent, at, recv) ==
    \E s \in {inst[p][i]} :
       /\ s.alive /\ s.best # NoAddr /\ QuicTrustedOK(s)
       /\ sent <= epoch /\ sent >= s.fe
       /\ at <= recv /\ recv <= now
       /\ at >= s.bestSince /\ FreshOK(s, at)
       /\ recv + PubTicks >= s.lu /\ now < recv + PubTicks
       /\ \E ns \in {[s EXCEPT !.lu = recv + PubTicks, !.trust = Max(s.trust, recv + TrustTicks),
                        !.conf = Max(s.conf, recv), !.asked = IF HoldPossible THEN now + 1 ELSE 0]} :
             MutateAt(p, i, ns, <<[Entry("quicProgress", Value(ns), s.alive)
                                     EXCEPT !.stale = at < EffFresh(s), !.revived = ~Trusted(s)]>>, sent)
       /\ UNCHANGED <<now, E, G, cur, falseNone, vb, due, R>>

\* The silence timer fires (onSilenceExpiry; endpoint lock only): the window ends, trust
\* ends with it, the elapsed window moves into freshAfter, and the clear is published at once, whether or not
\* the peer has recent data. The red run noexpiryclear publishes nothing here.
MsLiveness(p, i) ==
    LET s == inst[p][i]
        ns == [s EXCEPT !.lu = 0, !.trust = Min(s.trust, s.lu), !.fresh = Max(s.fresh, s.lu)]
    IN /\ s.alive /\ s.best # NoAddr /\ s.lu # 0 /\ now >= s.lu
       /\ Mutate(p, i, ns, PubsOf("liveness", s, ns))
       /\ MutFrame

\* A ping to the best address times out while no window is open (discoPingTimeout; endpoint lock only).
\* The code clears the best address only for a ping sent at or after its last proof, which a ping sent
\* now is; while an elapsed window still waits for onSilenceExpiry it leaves the address alone, so that
\* the expiry still pings and asks for new STUN endpoints.
MsPingTimeout(p, i) ==
    LET s == inst[p][i]
        ns == ClearBest(s)
    IN /\ s.alive /\ s.best # NoAddr /\ s.lu = 0
       /\ Mutate(p, i, ns, PubsOf("pingTimeout", s, ns))
       /\ MutFrame

\* A send error (noteBadEndpoint; endpoint lock only). It reaches a
\* removed endpoint too, through a pointer a caller kept, but never an unborn one.
MsSendError(p, i) ==
    LET s == inst[p][i]
        ns == ClearBest(s)
    IN /\ s.born
       /\ Mutate(p, i, ns, PubsOf("sendError", s, ns))
       /\ MutFrame

\* A new peer endpoint: a netmap update (updateFromNode, deferred publication), a ping from a new address
\* (addCandidateEndpoint), both under the Conn and endpoint locks, or CallMeMaybe (handleCallMeMaybe,
\* deferred publication; endpoint lock only, and it also reaches a removed endpoint). It at most sends pings
\* and arms the probe timer, and changes no path state: the model's step writes none, and publishes only what
\* any mutator publishes, the clear of a path that is no longer trusted.
MsNewEndpoint(p, i, kind) ==
    LET s == inst[p][i] IN
    /\ s.born
    /\ (kind = "newEndpoint" => s.alive)
    /\ Mutate(p, i, s, PubsOf(kind, s, s))
    /\ MutFrame

\* SetPeers' calls into magicsock, each under the Conn lock.
MsRemovePeer(p) ==    \* RemovePeer -> stopAndReset
    LET i == cur[p]
        s == inst[p][i]
    IN /\ "remove" \in todo[p] /\ s.alive
       /\ Mutate(p, i, RemovedEp(s), PubsOf("remove", s, RemovedEp(s)))
       /\ todo' = [todo EXCEPT ![p] = @ \ {"remove"}]
       /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, cur, falseNone, vb, due, R>>

\* SetNetworkMap -> updateFromNode -> changedActiveDiscoLocked. The code also forgets every unanswered
\* ping, so no pong to a ping sent before the change counts: fresh is now.
MsSwapDisco(p) ==
    LET i == cur[p]
        s == inst[p][i]
        ns == [s EXCEPT !.fresh = Max(EffFresh(s), now), !.lu = 0, !.trust = 0, !.disco = eDisco[p]]
    IN /\ "swap" \in todo[p] /\ s.alive
       /\ Mutate(p, i, ns, PubsOf("discoChange", s, ns))
       /\ todo' = [todo EXCEPT ![p] = @ \ {"swap"}]
       /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, cur, falseNone, vb, due, R>>

MsAddPeer(p) ==       \* SetNetworkMap creates the peer's replacement endpoint (upsertPeerLocked)
    /\ "add" \in todo[p] /\ cur[p] = 1 /\ ~inst[p][1].alive /\ ~inst[p][2].alive
    /\ inst' = [inst EXCEPT ![p][2] = [FreshEp(eDisco[p]) EXCEPT !.fe = epoch]]
    /\ cur' = [cur EXCEPT ![p] = 2]
    /\ todo' = [todo EXCEPT ![p] = @ \ {"add"}]
    /\ UNCHANGED <<now, E, setp, reb, epoch, lg, ev, pend, win, falseNone, vb, due, R>>

\* One queued publication reaches the engine, synchronously under the endpoint lock (and e.mu).
MsPublish(p, i) ==
    /\ pend[p][i] # <<>>
    /\ LET en == Head(pend[p][i])
           closing == Len(pend[p][i]) = 1
           w == win[p][i]
           good == closing /\ w.valid /\ w.startVis /\ MsValid(p, i)
       IN \E eff \in {Effect(p, en)} :
          /\ rec' = IF Engine THEN [rec EXCEPT ![p] = NewRec(p, en)] ELSE rec
          /\ engEpoch' = Flip(IF Engine /\ eff.adv THEN {p} ELSE {})
          /\ ready' = IF ObsOn /\ ready[p].waiting /\ eff.rec = "stored" /\ eff.stamp = "new"
                      THEN [ready EXCEPT ![p].heard = TRUE] ELSE ready
          /\ pend' = [pend EXCEPT ![p][i] = Tail(pend[p][i])]
          /\ win' = IF closing /\ Engine THEN [win EXCEPT ![p][i] = NoWin] ELSE win
          /\ falseNone' = (falseNone \/ (Engine /\ good /\ w.readNone))
          /\ due' = IF en.kind = "pong" /\ Engine THEN [due EXCEPT ![p] = FALSE] ELSE due
    /\ UNCHANGED <<now, closed, permit, eDisco, G, cur, inst, vb>>

\* ---------------------------------------------------------------------------
\* The engine
\* ---------------------------------------------------------------------------

Prev(p) == eDisco[p] # NoDisco
Dropped(nxt, p) == Prev(p) /\ nxt[p] # eDisco[p]       \* a new key, or a removal
TodoFor(nxt, p) ==
    IF Prev(p) /\ nxt[p] = NoDisco THEN {"remove"}
    ELSE IF Prev(p) /\ nxt[p] # eDisco[p] THEN {"swap"}
    ELSE IF ~Prev(p) /\ nxt[p] # NoDisco THEN {"add"}
    ELSE {}

\* The peers whose record a drop removes.
Recorded(ps) == {p \in ps : rec[p].on}

\* SetPeers up to its e.mu unlock (applyPeersLocked; it holds applyMu throughout). A lease that ends is a
\* removal too: the expiry loop applies the peer set without it, and readers check the lease time. An ended
\* permit removes every peer through Expire. A dropped peer loses its record and its confirmation.
SetPeersStart ==
    /\ setp = "idle" /\ reb = "idle" /\ ~closed /\ ev < MaxEvents
    /\ \E nxt \in [Peers -> Discos \cup {NoDisco}] :
         /\ \E p \in Peers : nxt[p] # eDisco[p]
         /\ ~permit => \A p \in Peers : nxt[p] = NoDisco
         /\ \A p \in Peers : (~Prev(p) /\ nxt[p] # NoDisco) =>
                (cur[p] = 1 /\ ~inst[p][1].alive /\ ~inst[p][2].alive)   \* one replacement endpoint per peer
         /\ eDisco' = nxt
         /\ rec' = [p \in Peers |-> IF Dropped(nxt, p) THEN NoRec ELSE rec[p]]
         /\ todo' = [p \in Peers |-> TodoFor(nxt, p)]
         /\ lg' = [p \in Peers |->
              IF Engine /\ nxt[p] # eDisco[p] /\ nxt[p] # NoDisco THEN lg[p] + 1 ELSE lg[p]]
         /\ vb' = [p \in Peers |-> IF Engine /\ nxt[p] # eDisco[p] THEN NoAddr ELSE vb[p]]
         /\ engEpoch' = Flip(Recorded({p \in Peers : Dropped(nxt, p)}))
         /\ ready' = [p \in Peers |->
              IF Dropped(nxt, p) THEN [ready[p] EXCEPT !.conf = FALSE] ELSE ready[p]]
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
    /\ UNCHANGED <<now, E, todo, reb, epoch, lg, ev, M, falseNone, vb, due, R>>

DropAll == [p \in Peers |-> NoRec]
Unconfirmed == [p \in Peers |-> [ready[p] EXCEPT !.conf = FALSE]]

\* Engine.Rebind, under applyMu: drop, unlock e.mu, magic.Rebind(), drop again, ReSTUN.
\* Each drop removes every record and every confirmation.
RebindDrop1 ==
    /\ reb = "idle" /\ setp = "idle" /\ ~closed /\ epoch < MaxEpoch /\ ev < MaxEvents
    /\ rec' = DropAll
    /\ engEpoch' = Flip(Recorded(Peers))
    /\ ready' = Unconfirmed
    /\ reb' = "dropped" /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, permit, eDisco, setp, todo, epoch, lg, M, falseNone, vb, due>>

\* noteConnectivityChange: stopLivenessLocked folds an elapsed window and closes the window,
\* freshAfter moves to now, and revalidateLocked ends the trust. fe records the rebind count, which tells a
\* ping sent before the reset from one sent after it in the same tick.
RebindReset(s) ==
    IF s.alive THEN [s EXCEPT !.fresh = Max(EffFresh(s), now), !.lu = 0, !.trust = now, !.fe = epoch + 1]
    ELSE s

\* resetEndpointStates walks the peer map: an unborn or removed instance is not in it.
RbPubs(p, i) ==
    IF inst[p][i].alive
    THEN PubsOf("rebindReset", inst[p][i], RebindReset(inst[p][i]))
    ELSE <<>>
RbInst(p, i) ==
    LET s == RebindReset(inst[p][i]) IN
    [s EXCEPT !.pubNZ = IF RbPubs(p, i) = <<>> THEN s.pubNZ ELSE RbPubs(p, i)[Len(RbPubs(p, i))].v.addr # NoAddr]

\* Conn.Rebind resets every endpoint under the Conn lock (resetEndpointStates).
\* Upstream's Conn.Rebind skips the reset when the IPv4 bind fails (it returns first, takes no Conn or
\* endpoint lock and publishes nothing). With DirectPathRecovery it resets after a failed bind too.
\* ok is whether the bind succeeded; the red run for that early return sets this to ok.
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
    /\ UNCHANGED <<now, E, setp, todo, lg, ev, cur, falseNone, vb, due, R>>

\* The second drop takes e.mu only. After a reset, magic.Rebind() has returned, so the reset's
\* publications are delivered; after a failed bind with no reset nothing waits.
RebindDrop2 ==
    /\ reb \in {"reset", "failed"} /\ (reb = "reset" => NoKind("rebindReset"))
    /\ rec' = DropAll
    /\ engEpoch' = Flip(Recorded(Peers))
    /\ ready' = Unconfirmed
    /\ reb' = "second"
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, permit, eDisco, setp, todo, epoch, lg, ev, M, falseNone, vb, due>>

\* Engine.Rebind's last step is ReSTUN. It takes the Conn lock, so it waits for a Conn-locked mutator that
\* has not published yet; Engine.Rebind returns after it. Nothing orders it before the second drop.
RebindEnd ==
    /\ reb = "second" /\ ConnFree
    /\ reb' = "idle"
    /\ UNCHANGED <<now, E, setp, todo, epoch, lg, ev, M, H, R>>

PermitClose ==
    /\ Engine /\ permit /\ ev < MaxEvents
    /\ permit' = FALSE /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, closed, eDisco, rec, setp, todo, reb, epoch, lg, M, falseNone, vb, due, R>>

\* Close takes applyMu, so it cannot run inside SetPeers or Rebind.
EngClose ==
    /\ Engine /\ ~closed /\ ev < MaxEvents /\ setp = "idle" /\ reb = "idle"
    /\ closed' = TRUE /\ ev' = ev + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<now, permit, eDisco, rec, setp, todo, reb, epoch, lg, M, falseNone, vb, due, R>>

Tick ==
    /\ now < MaxTick /\ now' = now + 1
    /\ win' = Invalidate
    /\ UNCHANGED <<E, G, M, falseNone, vb, due, R>>

\* Path, Registration and LiveConfirmations read one record under e.mu.
\* A read that returns a live record changes nothing the model observes, so only a none read
\* that an open window can see is a step.
EngReadAtomic(p) ==
    /\ Engine /\ ~Live(p) /\ \E i \in Instances : win[p][i].open
    /\ win' = MarkNone(p)
    /\ UNCHANGED <<now, E, G, M, falseNone, vb, due, R>>

\* Engine.Ready(p) begins: from here on a pong time counts. confirmed is whether the engine already holds
\* the peer's confirmation.
EngReadyStart(p, confirmed) ==
    /\ ObsOn /\ ~closed /\ ~ready[p].waiting
    /\ ready' = [ready EXCEPT ![p] = [waiting |-> TRUE, heard |-> FALSE, conf |-> confirmed]]
    /\ rec' = [rec EXCEPT ![p].since = FALSE]
    /\ UNCHANGED <<now, closed, permit, eDisco, G, M, H, engEpoch>>

\* The peer's confirmation arrives while the call waits.
EngConfirm(p) ==
    /\ ObsOn /\ ready[p].waiting /\ ~ready[p].conf
    /\ ready' = [ready EXCEPT ![p].conf = TRUE]
    /\ UNCHANGED <<now, E, G, M, H, engEpoch>>

\* The call reads the engine under e.mu and returns (readyLocked).
EngReadyResolve(p) ==
    /\ ObsOn /\ ready[p].waiting
    /\ ReadyNow(Live(p), rec[p].since, ready[p].conf)
    /\ ready' = [ready EXCEPT ![p] = NoReady]
    /\ rec' = [rec EXCEPT ![p].since = FALSE]
    /\ UNCHANGED <<now, closed, permit, eDisco, G, M, H, engEpoch>>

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
    /\ rec = [p \in Peers |-> NoRec]
    /\ setp = "idle" /\ todo = [p \in Peers |-> {}] /\ reb = "idle" /\ epoch = 0 /\ ev = 0
    /\ lg = [p \in Peers |-> 1]
    /\ cur = [p \in Peers |-> 1]
    /\ inst = [p \in Peers |-> << FreshEp(Disco0), UnbornEp >>]
    /\ pend = [p \in Peers |-> << <<>>, <<>> >>]
    /\ win = [p \in Peers |-> << NoWin, NoWin >>] /\ falseNone = FALSE
    /\ vb = [p \in Peers |-> NoAddr] /\ due = [p \in Peers |-> FALSE]
    /\ engEpoch = [p \in Peers |-> 0] /\ ready = [p \in Peers |-> NoReady]

\* The choices of a reply's steps in this state; their guards refuse every other one. An endpoint takes a reply only
\* while it is alive with no publication queued, to a ping that left after its last reset (sent) and not before
\* freshAfter (at). Only a trusted path whose DirectPathProgress has not answered can have a reply kept beside it, and
\* only a kept reply can be bettered (kept).
Open(p, i) == inst[p][i].alive /\ pend[p][i] = <<>>
Sents(p, i) == IF Open(p, i) THEN inst[p][i].fe..epoch ELSE {}
HoldSents(p, i) == IF Open(p, i) /\ Trusted(inst[p][i]) /\ ~Ans(inst[p][i]) THEN Sents(p, i) ELSE {}
Ats(p, i) == EffFresh(inst[p][i])..now
Keepable(p, i) == IF inst[p][i].held.on THEN BOOLEAN ELSE {FALSE}

\* A configuration that replaces an event step by NoStep leaves that kind of event out.
NoStep == FALSE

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
         \/ \E confirmed \in BOOLEAN : EngReadyStart(p, confirmed)
         \/ EngConfirm(p)
         \/ EngReadyResolve(p)
         \/ \E i \in Instances :
              \/ MsPublish(p, i) \/ MsPingTimeout(p, i) \/ MsSendError(p, i)
              \/ MsLiveness(p, i) \/ MsPoll(p, i)
              \/ MsNewEndpoint(p, i, "newEndpoint") \/ MsNewEndpoint(p, i, "callMeMaybe")
              \/ \E a \in Addrs, sent \in Sents(p, i), at \in Ats(p, i), better \in BOOLEAN, kept \in Keepable(p, i) :
                    MsPong(p, i, a, sent, at, better, kept)
              \/ \E a \in Addrs, sent \in HoldSents(p, i), at \in Ats(p, i), kept \in Keepable(p, i) :
                    MsHoldPong(p, i, a, sent, at, kept)
              \/ \E cand \in BOOLEAN : MsTakeHeldPong(p, i, cand)
              \/ \E sent \in Sents(p, i), at \in Ats(p, i) :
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
         /\ rec[p].until \in Ticks /\ rec[p].since \in BOOLEAN /\ rec[p].stale \in BOOLEAN
         /\ rec[p].revived \in BOOLEAN
         /\ rec[p].epoch \in 0..MaxEpoch
         /\ rec[p].lg \in 0..(MaxEvents + 1)
         /\ cur[p] \in Instances /\ lg[p] \in 1..(MaxEvents + 1)
         /\ engEpoch[p] \in 0..1
         /\ ready[p] \in [waiting : BOOLEAN, heard : BOOLEAN, conf : BOOLEAN]
    /\ setp \in {"idle", "gap"} /\ reb \in {"idle", "dropped", "reset", "failed", "second"}
    /\ epoch \in 0..MaxEpoch /\ ev \in 0..MaxEvents
    /\ \A p \in Peers, i \in Instances :
         LET s == inst[p][i] IN
         /\ Len(pend[p][i]) <= 1
         /\ s.bestSince \in 0..MaxTick /\ s.conf \in 0..MaxTick /\ s.asked \in 0..(MaxTick + 1)
         /\ s.lu \in Ticks /\ s.trust \in Ticks /\ s.fresh \in Ticks
         /\ s.held.on \in BOOLEAN /\ s.held.sent \in 0..MaxTick /\ s.held.recv \in 0..MaxTick

\* No expired lease, other disco key, removed peer, closed engine or closed permit shows a direct path,
\* and a record is never stored under a key other than the peer's current one.
AuthorizationNeverBypassed ==
    \A p \in Peers :
        /\ Live(p) => (eDisco[p] # NoDisco /\ ~closed /\ permit /\ rec[p].disco = eDisco[p])
        /\ (rec[p].on /\ eDisco[p] # NoDisco) => rec[p].disco = eDisco[p]

\* No read returns a direct path after it expired. A stored record may outlive its ValidUntil until it is
\* pruned.
InvReadNotExpired == \A p \in Peers : Live(p) => now < rec[p].until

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

\* A kept reply takes the path only while its address is still a candidate and not the one in use, its ping
\* is not older than freshAfter, DirectPathProgress has answered, the path in use was silent when the ping
\* left, and the reply came under the peer's current disco key.
InvHeldPongSound ==
    \A p \in Peers, i \in Instances :
        IF pend[p][i] = <<>> THEN TRUE ELSE ~Head(pend[p][i]).unsound

\* The step just taken delivered queued publication (p, i): it removed the head of that queue.
PubStep(p, i) == IF pend[p][i] = <<>> THEN FALSE ELSE pend'[p][i] = Tail(pend[p][i])
PubOf(p, i) == Head(pend[p][i])

\* No pong to a ping sent before its silence window ended renews a path: a live record never comes from
\* one. The ghost stale marks a publication made from such a pong (a ping sent before EffFresh), and
\* only the freshness guard of MsPong and MsTakeHeldPong keeps it out. The check is on Live(p), what
\* readers show, not on the stored record.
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

\* A step stored a push of a direct path for peer p.
StoreStep(p) ==
    \E i \in Instances :
        IF ~PubStep(p, i) THEN FALSE
        ELSE PubOf(p, i).v.addr # NoAddr /\ DirectOK(p, PubOf(p, i).v)

\* The path epoch advances exactly when a record is removed, or a push is stored that finds no live record
\* or brings another address or disco key. A renewal of the same path keeps it.
InvEpochAdvanceExact ==
    [][ ObsOn => \A p \in Peers :
          (engEpoch'[p] # engEpoch[p]) <=>
              \/ rec[p].on /\ ~rec'[p].on
              \/ StoreStep(p) /\ (~Live(p) \/ rec'[p].addr # rec[p].addr \/ rec'[p].disco # rec[p].disco) ]_vars

\* Ready returns only with a live direct path, a pong the engine stored since the call began, and the
\* peer's confirmation.
InvReadySound ==
    [][ \A p \in Peers :
          (ready[p].waiting /\ ~ready'[p].waiting) => (Live(p) /\ ready[p].heard /\ ready[p].conf) ]_vars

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

\* ---------------------------------------------------------------------------
\* The two leads-to properties as what each step keeps true. The larger configurations check these instead, which
\* needs no graph of the behaviors. Under Spec's fairness they imply both. A queue that holds a publication changes
\* only by losing its head (QueueOnlyDrains), and MsPublish is enabled on it and always changes it
\* (InvPublishDrains), so it empties: PublishCompletes. A pong that is due is queued (InvDueIsQueued), and the step
\* that takes it off the queue clears due: PongPublishes.
\* ---------------------------------------------------------------------------

InvPublishDrains ==
    \A p \in Peers, i \in Instances :
        pend[p][i] # <<>> => /\ ENABLED MsPublish(p, i)
                             /\ ~ENABLED (MsPublish(p, i) /\ pend'[p][i] = pend[p][i])

InvDueIsQueued ==
    \A p \in Peers :
        due[p] => \E i \in Instances : IF pend[p][i] = <<>> THEN FALSE ELSE Head(pend[p][i]).kind = "pong"

QueueOnlyDrains ==
    [][\A p \in Peers, i \in Instances :
          IF pend[p][i] = <<>> \/ pend'[p][i] = pend[p][i] THEN TRUE
          ELSE /\ pend'[p][i] = Tail(pend[p][i])
               /\ Head(pend[p][i]).kind = "pong" => ~due'[p]]_vars

\* ---------------------------------------------------------------------------
\* Witnesses: each must be violated, which shows that the run reaches the case
\* ---------------------------------------------------------------------------

Queued(kind) ==
    \E p \in Peers, i \in Instances :
        IF pend[p][i] = <<>> THEN FALSE ELSE Head(pend[p][i]).kind = kind

NoMsQuicProgress == ~Queued("quicProgress")
NoTakeHeldPong == ~Queued("takeHeld")

\* A reply kept before a reset or before the end of its window is still there when DirectPathProgress
\* answers: takeHeldPong meets it.
NoHeldPongAfterReset ==
    \A p \in Peers, i \in Instances :
        LET s == inst[p][i] IN ~(s.held.on /\ s.held.sent < s.fresh /\ Ans(s))

\* A pong renews a window that an earlier tick opened.
NoLateRenewal ==
    [][ \A p \in Peers, i \in Instances :
          LET s == inst[p][i] IN
          ~(now' = now /\ s.lu # 0 /\ s.lu > now /\ s.lu < now + PubTicks /\ inst'[p][i].lu = now + PubTicks
              /\ inst'[p][i].best = s.best
              /\ (IF pend'[p][i] = <<>> THEN FALSE ELSE Head(pend'[p][i]).kind = "pong")) ]_vars

=============================================================================
