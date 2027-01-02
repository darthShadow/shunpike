----------------------------- MODULE HTTP3Pool -----------------------------
(***************************************************************************)
(* The pool of HTTP/3 connections of peerhttp3.Transport over the fork's   *)
(* http3.Transport, for one host, and the entry barrier and shutdown of    *)
(* peerhttp3.Server. README.md maps each step to the code. A step is one   *)
(* critical section or one goroutine's next observable action.             *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Reqs,       \* requests; each is a bodyless GET and is used once
    Ids,        \* identities (node key and pin) the resolver can answer
    SConns,     \* connections admitted to the server
    QuicOnly,   \* TRUE leaves out peerhttp3: every request starts on one http3.Transport
    Full,       \* TRUE keeps every request by name and every connection ever made (Settle)
    Rename      \* TRUE: the resolver's answer keeps its number and the others are renamed (IdentityChange)

(* Settle sorts the requests as a sequence, and Swap exchanges the identities 1 and 2. *)
ASSUME Full \/ Reqs = 1..Cardinality(Reqs)
ASSUME Rename => ~Full /\ Ids = {1, 2}

VARIABLES
    ident,      \* the identity the resolver answers now
    rebound,    \* the engine rebound its sockets and no request was admitted since
    draining,   \* the engine's Shutdown started
    watched,    \* the drain watcher has run
    tclosed,    \* Transport.Close ran
    rq,         \* one record for each request
    ent,        \* the host transports ever made, in order
    conn,       \* the pooled connections ever made, in order
    sconn,      \* the state of each server connection
    closing,    \* the server refuses new connections
    phase,      \* how far the server's Shutdown is
    leased,     \* the server connections whose peer holds a lease
    ranRevoked, \* a handler ran for a peer without a lease
    made,       \* a host transport was ever made
    broken      \* the rules about a step that some step broke

vars == <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
          sconn, closing, phase, leased, ranRevoked, made, broken>>

(* A request makes at most two connections in each of its two attempts. *)
ConnIds == 1..(4 * Cardinality(Reqs))

Gone == [pc |-> "done", id |-> 0, checked |-> FALSE, stale |-> {},
         ent |-> 0, conn |-> 0, prior |-> 0, attempt |-> 0]

(* The places of a request that peerhttp3 counts as in flight. *)
Counted == {"admitted", "retry", "dialwait", "sent", "held"}

InFlight(q) == {r \in Reqs : q[r].pc \in Counted}
Requests(q, e) == {r \in Reqs : q[r].pc \in Counted /\ q[r].ent = e}
(* The requests that hold a use of c (roundTripperWithCount.useCount). *)
Users(q, c) == {r \in Reqs : q[r].pc \in {"dialwait", "sent", "retry"}
                             /\ (q[r].conn = c \/ q[r].prior = c)}
(* The requests with an open request stream on c. *)
Streams(q, c) == {r \in Reqs : q[r].pc \in {"sent", "held"} /\ q[r].conn = c}
Holders(q, c) == Users(q, c) \cup Streams(q, c)

(* The dial is in progress, or it succeeded and the connection is open. *)
Live(k) == k.st \in {"starting", "dialing", "open"}

(* TLC computes a function's value again at every lookup until TLCEval makes *)
(* a table of it. With Full = FALSE every function that a step builds from   *)
(* another goes through Table, so that a stack of them is computed once.     *)
(* Full = TRUE leaves them as they are: with the tables, TLC 1.7.4 throws    *)
(* ArrayIndexOutOfBoundsException on TraceIdentity.cfg.                     *)
Table(f) == IF Full THEN f ELSE TLCEval(f)

(* k after it is closed for the reason why. *)
Shut(k, why) ==
    IF Live(k)
    THEN [k EXCEPT !.st = IF k.st = "open" THEN "closed" ELSE "failed",
                   !.by = why, !.coi = FALSE, !.armed = FALSE, !.dropped = TRUE]
    ELSE [k EXCEPT !.dropped = TRUE]

CloseConns(cs, es, why) ==
    Table([c \in DOMAIN cs |-> IF cs[c].ent \in es THEN Shut(cs[c], why) ELSE cs[c]])

CloseEnts(en, es) ==
    Table([e \in DOMAIN en |-> IF e \in es THEN [en[e] EXCEPT !.closed = TRUE, !.cur = 0]
                               ELSE en[e]])

(* What follows a step that changed the requests from q to q2: a replaced    *)
(* connection that lost its last user closes when idle, and one that closes  *)
(* when idle arms its timer once no stream is open.                          *)
Release(q, q2, cs) ==
    Table([c \in DOMAIN cs |->
        LET k == cs[c]
            released == Users(q, c) # {} /\ Users(q2, c) = {}
            emptied == Streams(q, c) # {} /\ Streams(q2, c) = {}
            coi == k.coi \/ (released /\ k.repl)
        IN IF k.st = "open"
           THEN [k EXCEPT !.coi = coi,
                          !.armed = k.armed \/ (coi /\ Streams(q2, c) = {}
                                                /\ (released \/ emptied))]
           ELSE k])

----------------------------------------------------------------------------
(* Every step hands the requests q, host transports e and connections k it   *)
(* leads to to Put. With Full = TRUE they are the next state as they are.    *)
(* With Full = FALSE, Settle keeps only what a later step or property reads: *)
(* it forgets a connection that is over, out of the pool and unused, and     *)
(* then a host transport that is over, out of the map and named by no        *)
(* request or kept connection; it blanks what nothing reads again; it sorts  *)
(* the requests; and it numbers the host transports and connections in the   *)
(* order in which the sorted requests name them, not the order they were     *)
(* made in.                                                                  *)
(*                                                                           *)
(* Sorting merges states that differ only in which request is which, and     *)
(* IdentityChange with Rename = TRUE those that differ only in which         *)
(* identity is which. That is sound only while no step or property names a   *)
(* particular request or identity: check a rule that does with Full = TRUE.  *)
(* The numbers of requests, connections and host transports also move from   *)
(* step to step, so a property that compares one of them before and after a  *)
(* step is wrong with Full = FALSE: judge such a rule in its step instead,   *)
(* into broken.                                                              *)

(* The reasons for which a connection in use may close. *)
Allowed == {"none", "identity", "close", "net"}

(* Everything of a connection but whether it was dialed and why it closed,  *)
(* which Settle leaves alike in all that no request uses.                    *)
ConnKey(x) ==
    (CASE x.st = "starting" -> 0 [] x.st = "dialing" -> 1 [] x.st = "open" -> 2
       [] x.st = "closed" -> 3 [] OTHER -> 4)
    + (IF x.repl THEN 5 ELSE 0) + (IF x.coi THEN 10 ELSE 0)
    + (IF x.armed THEN 20 ELSE 0) + (IF x.dropped THEN 40 ELSE 0) + 80 * x.ent

ReqKey(x) ==
    LET pc == CASE x.pc = "new" -> 0 [] x.pc = "resolved" -> 1 [] x.pc = "resolving" -> 2
                [] x.pc = "admitted" -> 3 [] x.pc = "retry" -> 4 [] x.pc = "dialwait" -> 5
                [] x.pc = "sent" -> 6 [] x.pc = "held" -> 7 [] x.pc = "failed" -> 8 [] OTHER -> 9
    IN pc + 10 * (x.id + 3 * (x.attempt + 3 * (IF x.checked THEN 1 ELSE 0)))

(* ReqKey with what x names in e and k in place of the numbers, so that     *)
(* requests sort alike however those are numbered. Two requests with one     *)
(* key only cost a merge, never a state.                                     *)
SortKey(x, e, k) ==
    LET Of(c) == IF c = 0 THEN 0
                 ELSE 1 + (IF e[k[c].ent].cur = c THEN 1 ELSE 0) + 2 * ConnKey([k[c] EXCEPT !.ent = 0])
        host == IF x.ent = 0 THEN 0
                ELSE 1 + e[x.ent].id + 4 * ((IF e[x.ent].closed THEN 1 ELSE 0)
                     + 2 * (CASE e[x.ent].place = "hosts" -> 0 [] e[x.ent].place = "retired" -> 1
                              [] OTHER -> 2))
    IN ReqKey(x) + 200 * (Of(x.conn) + 161 * (Of(x.prior) + 161 * (host + 25 * Cardinality(x.stale))))

(* The identities the resolver can change to. The WideNew*Drain*.cfg files   *)
(* replace it with LaterIdentities, so that with two identities there is at  *)
(* most one change.                                                          *)
NextIdentities == Ids \ {ident}
LaterIdentities == {i \in Ids : i > ident}

(* The identity that no change can follow, or 0. *)
Last == IF NextIdentities = {} THEN ident ELSE 0

(* The request x without what nothing reads again. over says that no        *)
(* request is admitted any more: then one that is not counted can only end,  *)
(* touching nothing on its way, and a counted one is followed by no second   *)
(* attempt. Neither is one under the identity last: AskAfterFailure retries  *)
(* only under another. So a failed request is done there, and a counted one  *)
(* counts as in its second attempt. Answer replaces the identity and the     *)
(* stale list of a request that waits for it; no dial follows a response or  *)
(* a second send; and only a first attempt is followed by another.           *)
Unread(x, over, last) ==
    CASE over /\ x.pc \notin Counted -> Gone
      [] x.pc = "failed" /\ x.id = last -> Gone
      [] x.pc = "resolving" -> [x EXCEPT !.id = 0, !.stale = {}]
      [] x.pc = "held" \/ (x.pc = "sent" /\ x.prior # 0) -> [x EXCEPT !.id = 0, !.attempt = 0]
      [] x.pc \in Counted /\ (over \/ x.id = last) -> [x EXCEPT !.id = 0, !.attempt = 2]
      [] x.pc \in Counted /\ x.attempt # 1 -> [x EXCEPT !.id = 0]
      [] OTHER -> x

(* The place of i in the sequence s. It has no value when i is not there,    *)
(* and TLC then stops with an error.                                         *)
At(s, i) == CHOOSE n \in DOMAIN s : s[n] = i

(* The numbers of the sequence s but 0, each where it comes first.           *)
FirstOfEach(s) ==
    LET first == TLCEval(SelectSeq([i \in 1..Len(s) |-> i],
                                   LAMBDA i : s[i] # 0 /\ \A j \in 1..(i - 1) : s[j] # s[i]))
    IN [n \in 1..Len(first) |-> s[first[n]]]

(* The requests q in the order order, with the host transports es of e and   *)
(* the connections cs of k numbered as those requests name them. The others  *)
(* follow: host transports as they were made, then pooled connections, then  *)
(* the rest by ConnKey. The numbers change and nothing else. A step or a     *)
(* property asks whether two of them are equal, which renumbering keeps, and *)
(* never which is larger.                                                    *)
Numbered(q, e, es, k, cs, order) ==
    LET n == Cardinality(Reqs)
        eseq == TLCEval(FirstOfEach(TLCEval([i \in 1..n |-> q[order[i]].ent]
                                     \o SelectSeq([i \in 1..Len(e) |-> i], LAMBDA i : i \in es))))
        refs == TLCEval([i \in 1..(2 * n) |->
                           IF i % 2 = 1 THEN q[order[(i + 1) \div 2]].conn
                           ELSE q[order[i \div 2]].prior])
        curs == TLCEval([i \in 1..Len(eseq) |->
                           IF e[eseq[i]].cur \in cs THEN e[eseq[i]].cur ELSE 0])
        named == TLCEval(FirstOfEach(TLCEval(refs \o curs)))
        k2 == TLCEval([c \in DOMAIN k |->
                         IF c \in cs THEN [k[c] EXCEPT !.ent = At(eseq, @)] ELSE k[c]])
        loose == SortSeq(SelectSeq([i \in 1..Len(k) |-> i],
                                   LAMBDA i : i \in cs /\ \A j \in DOMAIN named : named[j] # i),
                         LAMBDA a, b : ConnKey(k2[a]) < ConnKey(k2[b]))
        cseq == TLCEval(named \o loose)
        Host(x) == IF x = 0 THEN 0 ELSE At(eseq, x)
        Conn(c) == IF c = 0 THEN 0 ELSE At(cseq, c)
    IN [rq |-> [r \in Reqs |->
                  [q[order[r]] EXCEPT !.ent = Host(@), !.conn = Conn(@), !.prior = Conn(@),
                                      !.stale = {At(eseq, x) : x \in @}]],
        ent |-> [i \in 1..Len(eseq) |->
                   [e[eseq[i]] EXCEPT !.cur = IF @ \in cs THEN At(cseq, @) ELSE 0]],
        conn |-> [i \in 1..Len(cseq) |-> k2[cseq[i]]]]

Settle(q, e, k, shut, last) ==
    LET cs == TLCEval({c \in DOMAIN k : Live(k[c]) \/ ~k[c].dropped \/ Holders(q, c) # {}})
        es == TLCEval({x \in DOMAIN e : \/ e[x].place # "out"
                                        \/ ~e[x].closed
                                        \/ Requests(q, x) # {}
                                        \/ \E c \in cs : k[c].ent = x})
        \* dialed is read by HTTP3PoolTrace alone, by only for a reason that is not allowed, and repl of a
        \* connection that is over only together with such a reason.
        k2 == TLCEval([c \in DOMAIN k |->
                 IF c \notin cs THEN k[c]
                 ELSE [k[c] EXCEPT
                         !.dialed = FALSE,
                         !.repl = @ /\ (Live(k[c]) \/ (k[c].by \notin Allowed /\ Holders(q, c) # {})),
                         !.by = IF @ \in Allowed \/ Holders(q, c) = {} THEN "none" ELSE @]])
        \* Only once the pool is done with: a drain that found it idle leaves it open until DrainClose, and
        \* Refuse happens there.
        over == TLCEval(shut /\ (InFlight(q) # {} \/ \A x \in DOMAIN e : e[x].place = "hosts" => e[x].closed))
        u == TLCEval([r \in Reqs |->
                 [Unread(q[r], over, last) EXCEPT !.stale = {y \in @ \cap es : ~e[y].closed}]])
        key == TLCEval([r \in Reqs |-> SortKey(u[r], e, k2)])
        order == TLCEval(SortSeq([i \in 1..Cardinality(Reqs) |-> i],
                                 LAMBDA a, b : key[a] < key[b]))
    IN Numbered(u, e, es, k2, cs, order)

(* How many connections a request in the state x may still ask for. *)
Left(x) ==
    LET again == IF x.attempt = 1 THEN 2 ELSE 0
    IN CASE x.pc = "new" -> 4
         [] x.pc \in {"resolved", "resolving", "admitted"} -> 2 + again
         [] x.pc = "retry" -> 1 + again
         [] x.pc \in {"dialwait", "sent"} /\ x.prior = 0 -> 1 + again
         [] x.pc = "dialwait" /\ x.prior # 0 -> again
         [] x.pc = "failed" -> again
         [] OTHER -> 0

(* A step to the requests q and connections k uses up one of the four        *)
(* connections of each request that now waits for a dial, gives none back,   *)
(* and adds no more connections than that. So no run makes more than ConnIds *)
(* holds, whatever Settle forgets.                                           *)
WithinBound(q, k) ==
    LET asks == {r \in Reqs : q[r].pc = "dialwait" /\ rq[r].pc # "dialwait"}
    IN /\ \A r \in Reqs : Left(q[r]) + (IF r \in asks THEN 1 ELSE 0) <= Left(rq[r])
       /\ Len(k) <= Len(conn) + Cardinality(asks)

(* The step to q, e and k, which also broke the rules in more. shut says     *)
(* that no request is admitted after it.                                     *)
PutAs(shut, q, e, k, more) ==
    /\ IF Full
       THEN rq' = q /\ ent' = e /\ conn' = k
       ELSE \E q0 \in {Table(q)}, e0 \in {Table(e)}, k0 \in {Table(k)} :
                \E s \in {Settle(q0, e0, k0, shut, Last)} : rq' = s.rq /\ ent' = s.ent /\ conn' = s.conn
    /\ broken' = broken \cup more \cup (IF WithinBound(q, k) THEN {} ELSE {"InvConnBound"})

(* The guard of Admit. The reduction asks it too: what it drops once no     *)
(* request is admitted would otherwise hide a guard that admitted one.       *)
Admits(closed, drains) == ~closed /\ ~drains

(* Drain, Watch and TransportClose, which change what PutBroken reads here,  *)
(* call PutAs themselves. IdentityChange without Rename hands Put nothing:   *)
(* it can change Last only to an identity that no request holds.             *)
PutBroken(q, e, k, more) == PutAs(~Admits(tclosed, draining), q, e, k, more)

Put(q, e, k) == PutBroken(q, e, k, {})

(* The other of the identities 1 and 2; 0 stays 0. *)
Swap(i) == IF i = 0 THEN 0 ELSE 3 - i

----------------------------------------------------------------------------
Hosts == {e \in DOMAIN ent : ent[e].place = "hosts"}

(* Transport.replacesLocked *)
Replaces(id) ==
    IF Hosts # {}
    THEN \E e \in Hosts : ent[e].id # id
    ELSE \E e \in DOMAIN ent : ent[e].place = "retired" /\ ent[e].id # id

(* The request's answer would close another identity's connections and may   *)
(* be older than them, so it is asked for again.                             *)
MustAsk(r) == ~tclosed /\ ~rq[r].checked /\ Replaces(rq[r].id)

----------------------------------------------------------------------------
(* The request leaves peerhttp3 (requestDone, closeDrainedLocked); q2 holds  *)
(* the requests without it.                                                  *)
Finish(r, q2) ==
    LET e == rq[r].ent
        retireNow == ent[e].place = "retired" /\ Requests(q2, e) = {}
        drained == IF draining /\ InFlight(q2) = {} THEN Hosts ELSE {}
        retired == IF retireNow THEN {e} ELSE {}
    IN Put(q2,
           [x \in DOMAIN ent |->
              IF x \in retired
              THEN [ent[x] EXCEPT !.place = "out", !.closed = TRUE, !.cur = 0]
              ELSE CloseEnts(ent, drained)[x]],
           CloseConns(CloseConns(Release(rq, q2, conn), retired, "retire"), drained, "drain"))

(* The request ends for its caller: an error it will not retry, or the close *)
(* of its response body.                                                     *)
End(r) == Finish(r, [rq EXCEPT ![r] = Gone])

(* The dial failed, so peerhttp3 may ask the resolver once more.             *)
Fail(r) ==
    Finish(r, [rq EXCEPT ![r] =
        IF rq[r].attempt = 1
        THEN [Gone EXCEPT !.pc = "failed", !.id = rq[r].id, !.attempt = 1]
        ELSE Gone])

(* http3 retries the request once on another connection. *)
Retry(r) ==
    LET q2 == [rq EXCEPT ![r] = [@ EXCEPT !.pc = "retry", !.prior = rq[r].conn,
                                          !.conn = 0]]
    IN Put(q2, ent, Release(rq, q2, conn))

----------------------------------------------------------------------------
(* peerhttp3.Transport.RoundTrip: the resolver answers. *)
Resolve(r) ==
    /\ ~QuicOnly
    /\ rq[r].pc = "new"
    /\ Put([rq EXCEPT ![r] = [@ EXCEPT !.pc = "resolved", !.id = ident,
                                       !.attempt = 1]], ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

AskAgain(r) ==
    /\ rq[r].pc = "resolved"
    /\ MustAsk(r)
    /\ Put([rq EXCEPT ![r] = [@ EXCEPT !.pc = "resolving", !.checked = TRUE]], ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

Answer(r) ==
    /\ rq[r].pc = "resolving"
    /\ Put([rq EXCEPT ![r] = [@ EXCEPT !.pc = "resolved", !.id = ident,
                                       !.stale = {}]], ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* roundTrip refuses a request after Close or once the engine drains. *)
Refuse(r) ==
    /\ rq[r].pc = "resolved"
    /\ ~MustAsk(r)
    /\ tclosed \/ draining
    /\ Put([rq EXCEPT ![r] = Gone], ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* roundTrip's critical section: retire after a rebind, then pick or make    *)
(* the host transport of the identity and count the request on it.           *)
Admit(r) ==
    /\ rq[r].pc = "resolved"
    /\ ~MustAsk(r)
    /\ Admits(tclosed, draining)
    /\ LET id == rq[r].id
           idle == IF rebound THEN {e \in Hosts : Requests(rq, e) = {}} ELSE {}
           moved == IF rebound THEN Hosts \ idle ELSE {}
           place == Table([e \in DOMAIN ent |->
                               IF e \in idle THEN "out"
                               ELSE IF e \in moved THEN "retired" ELSE ent[e].place])
           kept == {e \in DOMAIN ent : place[e] = "hosts"}
           fresh == \A e \in kept : ent[e].id # id
           replaced == IF fresh
                       THEN kept \cup {e \in DOMAIN ent :
                                         place[e] = "retired" /\ ent[e].id # id}
                       ELSE {}
           shut == CloseEnts(ent, idle \cup replaced)
           placed == Table([e \in DOMAIN ent |->
                                [shut[e] EXCEPT !.place =
                                   IF fresh /\ e \in kept THEN "out" ELSE place[e]]])
           new == Len(ent) + 1
           target == IF fresh THEN new ELSE CHOOSE e \in kept : ent[e].id = id
       \* Bound by \E so that TLC computes it once.
       IN \E k \in {CloseConns(CloseConns(conn, idle, "retire"), replaced, "identity")} :
             PutBroken([q \in Reqs |->
                          IF q = r
                          THEN [rq[r] EXCEPT !.pc = "admitted", !.ent = target,
                                             !.checked = FALSE, !.stale = {}]
                          ELSE IF fresh /\ rq[q].pc \in {"resolved", "resolving"}
                          THEN [rq[q] EXCEPT !.checked = FALSE, !.stale = @ \cup {new}]
                          ELSE rq[q]],
                       IF fresh
                       THEN Append(placed, [id |-> id, place |-> "hosts",
                                            closed |-> FALSE, cur |-> 0])
                       ELSE placed,
                       k,
                       \* An answer that is older than a host transport never closes it.
                       IF \E c \in DOMAIN conn : /\ Live(conn[c]) /\ k[c].by = "identity"
                                                 /\ conn[c].ent \in rq[r].stale
                       THEN {"InvStaleResolveNoCloseNewer"} ELSE {})
    /\ rebound' = FALSE
    /\ made' = TRUE
    /\ UNCHANGED <<ident, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked>>

(* http3.Transport.getClient: join the pooled connection or dial one. The   *)
(* connection a retry failed on is marked replaced and kept.                 *)
Get(r) ==
    /\ rq[r].pc \in {"admitted", "retry"}
    /\ LET e == rq[r].ent
       IN IF ent[e].closed
          THEN Fail(r)
          ELSE LET c == ent[e].cur
                   failed == rq[r].prior
                   dial == c = 0 \/ c = failed \/ ~Live(conn[c])
                   marked == IF c # 0 /\ c = failed
                             THEN [conn EXCEPT ![c].repl = TRUE] ELSE conn
                   new == Len(conn) + 1
               IN IF dial
                  THEN Put([rq EXCEPT ![r] = [@ EXCEPT !.pc = "dialwait", !.conn = new]],
                           [ent EXCEPT ![e].cur = new],
                           Append(marked,
                                  [ent |-> e, st |-> "starting", dialed |-> FALSE,
                                   repl |-> FALSE, coi |-> FALSE, armed |-> FALSE,
                                   by |-> "none", dropped |-> FALSE]))
                  ELSE Put([rq EXCEPT ![r] = [@ EXCEPT !.pc = "dialwait", !.conn = c]],
                           ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* dialHost asks the resolver whether the identity still holds, then dials. *)
DialCheck(c) ==
    /\ c <= Len(conn)
    /\ conn[c].st = "starting"
    /\ Put(rq, ent, [conn EXCEPT ![c] =
                       IF QuicOnly \/ ident = ent[@.ent].id
                       THEN [@ EXCEPT !.st = "dialing", !.dialed = TRUE]
                       ELSE [@ EXCEPT !.st = "failed", !.by = "net"]])
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

DialOk(c) ==
    /\ c <= Len(conn)
    /\ conn[c].st = "dialing"
    /\ Put(rq, ent, [conn EXCEPT ![c].st = "open"])
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

DialFail(c) ==
    /\ c <= Len(conn)
    /\ conn[c].st = "dialing"
    /\ Put(rq, ent, [conn EXCEPT ![c].st = "failed", ![c].by = "net"])
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* Removing the dial of c leaves every host transport that pools another     *)
(* connection as it was; e2 holds the host transports after it.              *)
RemovesSelfOnly(c, e2) == \A e \in DOMAIN ent : e2[e].cur # ent[e].cur => ent[e].cur = c

(* The dial goroutine takes its own failed entry out of the pool. *)
DropFailed(c) ==
    /\ c <= Len(conn)
    /\ conn[c].st = "failed"
    /\ ~conn[c].dropped
    /\ \E e2 \in {[ent EXCEPT ![conn[c].ent].cur = IF @ = c THEN 0 ELSE @]} :
          PutBroken(rq, e2, [conn EXCEPT ![c].dropped = TRUE],
                    IF RemovesSelfOnly(c, e2) THEN {} ELSE {"InvFailedDialRemovedSelfOnly"})
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

DialError(r) ==
    /\ rq[r].pc = "dialwait"
    /\ conn[rq[r].conn].st = "failed"
    /\ Fail(r)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* The request opens its stream. *)
Open(r) ==
    /\ rq[r].pc = "dialwait"
    /\ conn[rq[r].conn].st = "open"
    /\ Put([rq EXCEPT ![r].pc = "sent"], ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* No stream opens on a closed connection, so nothing was sent. *)
Unusable(r) ==
    /\ rq[r].pc = "dialwait"
    /\ conn[rq[r].conn].st = "closed"
    /\ IF rq[r].prior = 0 THEN Retry(r) ELSE End(r)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* The response headers arrive: RoundTrip returns and releases its uses. *)
Respond(r) ==
    /\ rq[r].pc = "sent"
    /\ conn[rq[r].conn].st = "open"
    /\ LET q2 == [rq EXCEPT ![r] = [@ EXCEPT !.pc = "held", !.prior = 0]]
       IN Put(q2, ent, Release(rq, q2, conn))
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* The server resets the stream with H3_REQUEST_REJECTED. *)
Reject(r) ==
    /\ rq[r].pc = "sent"
    /\ conn[rq[r].conn].st = "open"
    /\ IF rq[r].prior = 0 THEN Retry(r) ELSE End(r)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* The connection closed under a request that was sent: no retry. *)
Lost(r) ==
    /\ rq[r].pc = "sent"
    /\ conn[rq[r].conn].st = "closed"
    /\ End(r)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

CloseBody(r) ==
    /\ rq[r].pc = "held"
    /\ End(r)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* RoundTrip asks the resolver once more after a failed dial and retries     *)
(* only under a different identity.                                          *)
AskAfterFailure(r) ==
    /\ rq[r].pc = "failed"
    /\ Put([rq EXCEPT ![r] =
              IF ident # @.id
              THEN [Gone EXCEPT !.pc = "resolved", !.id = ident, !.attempt = 2]
              ELSE Gone], ent, conn)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

----------------------------------------------------------------------------
(* With Rename = TRUE the change renames the identities the requests and    *)
(* host transports hold, and the resolver's answer keeps its number.        *)
IdentityChange ==
    /\ ~QuicOnly
    /\ Reqs # {}
    /\ IF Rename
       THEN /\ Put([r \in Reqs |-> [rq[r] EXCEPT !.id = Swap(@)]],
                   [e \in DOMAIN ent |-> [ent[e] EXCEPT !.id = Swap(@)]],
                   conn)
            /\ UNCHANGED ident
       ELSE /\ \E i \in NextIdentities : ident' = i
            /\ UNCHANGED <<rq, ent, conn, broken>>
    /\ UNCHANGED <<rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* Whether a later step may admit the request x. Once none may, none may    *)
(* again.                                                                    *)
MayAdmit(x) ==
    x.pc \in {"new", "resolved", "resolving", "failed"} \/ (x.pc \in Counted /\ x.attempt = 1)
Admitting == \E r \in Reqs : MayAdmit(rq[r])

(* The VIEW of every configuration with Full = FALSE. Admit and Rebind's    *)
(* guard alone read rebound, so once no request can be admitted it tells no  *)
(* two states apart. No invariant may read it.                               *)
PoolView == <<ident, rebound /\ Admitting, draining, watched, tclosed, rq, ent, conn,
              sconn, closing, phase, leased, ranRevoked, made, broken>>

(* With Full = FALSE, rebound does not outlast the next admission or Close, *)
(* and Rebind and Drain have no step where nothing reads them afterwards.   *)
Rebind ==
    /\ ~QuicOnly
    /\ Reqs # {}
    /\ ~rebound
    /\ Full \/ (~draining /\ ~tclosed /\ Admitting)
    /\ made
    /\ rebound' = TRUE
    /\ UNCHANGED <<ident, draining, watched, tclosed, rq, ent, conn,
                   sconn, closing, phase, leased, ranRevoked, made, broken>>

(* Transport.watchDrain, which closes the pool only once nothing is in      *)
(* flight.                                                                   *)
Watch ==
    /\ watched' = TRUE
    /\ LET es == IF InFlight(rq) = {} THEN Hosts ELSE {}
       IN PutAs(~Admits(tclosed, TRUE), rq, CloseEnts(ent, es), CloseConns(conn, es, "drain"), {})

(* With Full = FALSE the watcher runs at once while requests are in flight. *)
(* A later run would change watched alone: the step that ends the last of    *)
(* them closes the pool (Finish), and nothing is admitted to open it again.  *)
(* It is the watcher's own step, so that one that closed too early would     *)
(* close here. With nothing in flight the watcher stays a step of its own,   *)
(* and the state it leads to has watched for InvDrainedPoolClosed.           *)
Drain ==
    /\ ~QuicOnly
    /\ Reqs # {}
    /\ ~draining
    /\ Full \/ ~tclosed
    /\ draining' = TRUE
    /\ rebound' = (Full /\ rebound)
    /\ IF Full
       THEN UNCHANGED <<watched, rq, ent, conn, broken>>
       ELSE IF InFlight(rq) # {}
       THEN Watch
       ELSE UNCHANGED watched /\ PutAs(~Admits(tclosed, TRUE), rq, ent, conn, {})
    /\ UNCHANGED <<ident, tclosed, sconn, closing, phase, leased, ranRevoked, made>>

(* The watcher of the first admission's Transport.watchDrain. *)
DrainClose ==
    /\ draining
    /\ ~watched
    /\ ~tclosed
    /\ made
    /\ Watch
    /\ UNCHANGED <<ident, rebound, draining, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* CloseIdleConnections on the pooled connection of a host transport. *)
CloseIdle(c) ==
    /\ c <= Len(conn)
    /\ ent[conn[c].ent].place = "hosts"
    /\ ent[conn[c].ent].cur = c
    /\ Holders(rq, c) = {}
    /\ Put(rq, [ent EXCEPT ![conn[c].ent].cur = 0], [conn EXCEPT ![c] = Shut(@, "idle")])
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

TransportClose ==
    /\ Reqs # {}
    /\ ~tclosed
    /\ tclosed' = TRUE
    /\ LET es == {e \in DOMAIN ent : ent[e].place \in {"hosts", "retired"}}
       IN PutAs(~Admits(TRUE, FALSE), rq, CloseEnts(ent, es), CloseConns(conn, es, "close"), {})
    \* Nothing reads these after Close when Full = FALSE.
    /\ rebound' = (Full /\ rebound)
    /\ draining' = (Full /\ draining)
    /\ watched' = (Full /\ watched)
    /\ UNCHANGED <<ident, sconn, closing, phase, leased, ranRevoked, made>>

(* The network or the peer ends an open connection. *)
ConnDies(c) ==
    /\ c <= Len(conn)
    /\ conn[c].st = "open"
    /\ Put(rq, ent, [conn EXCEPT ![c] = Shut(@, "net")])
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

(* The grace timer of a replaced connection fires. *)
GraceExpire(c) ==
    /\ c <= Len(conn)
    /\ conn[c].armed
    /\ Put(rq, ent, [conn EXCEPT ![c] = Shut(@, "grace")])
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed,
                   sconn, closing, phase, leased, ranRevoked, made>>

----------------------------------------------------------------------------
(* Server.serve's admission: it counts the connection as entering. *)
Enter(s) ==
    /\ sconn[s] = "new"
    /\ sconn' = [sconn EXCEPT ![s] = IF closing THEN "gone" ELSE "entering"]
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   closing, phase, leased, ranRevoked, made, broken>>

(* Server.connContext: the HTTP/3 server counts the connection. *)
Reach(s) ==
    /\ sconn[s] = "entering"
    /\ sconn' = [sconn EXCEPT ![s] = "serving"]
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   closing, phase, leased, ranRevoked, made, broken>>

(* Server.serve returns. *)
Leave(s) ==
    /\ sconn[s] \in {"entering", "serving"}
    /\ sconn' = [sconn EXCEPT ![s] = "gone"]
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   closing, phase, leased, ranRevoked, made, broken>>

Revoke(s) ==
    /\ s \in leased
    /\ leased' = leased \ {s}
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   sconn, closing, phase, ranRevoked, made, broken>>

(* The handler checks the peer's lease for each request. *)
Handle(s) ==
    /\ sconn[s] = "serving"
    /\ s \in leased
    /\ ranRevoked' = (ranRevoked \/ s \notin leased)
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   sconn, closing, phase, leased, made, broken>>

(* Server.stopEntering begins. *)
Stop ==
    /\ SConns # {}
    /\ ~closing
    /\ closing' = TRUE
    /\ phase' = "stopping"
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   sconn, leased, ranRevoked, made, broken>>

(* entering.Wait returns, and the HTTP/3 server's Shutdown starts. *)
Passed ==
    /\ phase = "stopping"
    /\ \A s \in SConns : sconn[s] # "entering"
    /\ phase' = "draining"
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   sconn, closing, leased, ranRevoked, made, broken>>

(* The HTTP/3 server's Shutdown returns. *)
Stopped ==
    /\ phase = "draining"
    /\ \A s \in SConns : sconn[s] # "serving"
    /\ phase' = "stopped"
    /\ UNCHANGED <<ident, rebound, draining, watched, tclosed, rq, ent, conn,
                   sconn, closing, leased, ranRevoked, made, broken>>

(* Every request and server connection is over. *)
Terminal ==
    /\ \A r \in Reqs : rq[r].pc = "done"
    /\ \A s \in SConns : sconn[s] = "gone"
    /\ UNCHANGED vars

----------------------------------------------------------------------------
FirstIdentity == CHOOSE i \in Ids : \A j \in Ids : i <= j

Init ==
    /\ ident = FirstIdentity
    /\ rebound = FALSE
    /\ draining = FALSE
    /\ watched = FALSE
    /\ tclosed = FALSE
    /\ rq = [r \in Reqs |->
               IF QuicOnly
               THEN [Gone EXCEPT !.pc = "admitted", !.ent = 1, !.attempt = 2]
               ELSE [Gone EXCEPT !.pc = "new"]]
    /\ ent = IF QuicOnly
             THEN <<[id |-> 1, place |-> "hosts", closed |-> FALSE, cur |-> 0]>>
             ELSE <<>>
    /\ conn = <<>>
    /\ sconn = [s \in SConns |-> "new"]
    /\ closing = FALSE
    /\ phase = "running"
    /\ leased = SConns
    /\ ranRevoked = FALSE
    /\ made = QuicOnly
    /\ broken = {}

(* With Full = FALSE two requests with equal records lead to the same next  *)
(* states, so a request's step runs for the first of them alone.            *)
Turn == IF Full THEN Reqs ELSE {r \in Reqs : \A s \in 1..(r - 1) : rq[s] # rq[r]}

(* A step on a connection ranges over those there are; WithinBound keeps    *)
(* them within ConnIds, which Fairness names.                               *)
Next ==
    \/ \E r \in Turn : Resolve(r)
    \/ \E r \in Turn : AskAgain(r)
    \/ \E r \in Turn : Answer(r)
    \/ \E r \in Turn : Refuse(r)
    \/ \E r \in Turn : Admit(r)
    \/ \E r \in Turn : Get(r)
    \/ \E c \in DOMAIN conn : DialCheck(c)
    \/ \E c \in DOMAIN conn : DialOk(c)
    \/ \E c \in DOMAIN conn : DialFail(c)
    \/ \E c \in DOMAIN conn : DropFailed(c)
    \/ \E r \in Turn : DialError(r)
    \/ \E r \in Turn : Open(r)
    \/ \E r \in Turn : Unusable(r)
    \/ \E r \in Turn : Respond(r)
    \/ \E r \in Turn : Reject(r)
    \/ \E r \in Turn : Lost(r)
    \/ \E r \in Turn : CloseBody(r)
    \/ \E r \in Turn : AskAfterFailure(r)
    \/ IdentityChange
    \/ Rebind
    \/ Drain
    \/ DrainClose
    \/ \E c \in DOMAIN conn : CloseIdle(c)
    \/ TransportClose
    \/ \E c \in DOMAIN conn : ConnDies(c)
    \/ \E c \in DOMAIN conn : GraceExpire(c)
    \/ \E s \in SConns : Enter(s)
    \/ \E s \in SConns : Reach(s)
    \/ \E s \in SConns : Leave(s)
    \/ \E s \in SConns : Revoke(s)
    \/ \E s \in SConns : Handle(s)
    \/ Stop
    \/ Passed
    \/ Stopped
    \/ Terminal

(* The grace timer of a replaced connection fires in the end. *)
Fairness == \A c \in ConnIds : WF_vars(GraceExpire(c))

Spec == Init /\ [][Next]_vars
FairSpec == Spec /\ Fairness

----------------------------------------------------------------------------
(* ConnIds must cover every connection, because Fairness, a property and    *)
(* the replay name them. With Full = FALSE, WithinBound judges the same in  *)
(* each step, on a bound that does not depend on what Settle keeps.         *)
InvConnBound == [][Len(conn') <= Cardinality(ConnIds)]_vars

(* No step broke a rule that is judged in the step (PutBroken): InvConnBound *)
(* above, InvFailedDialRemovedSelfOnly below and, in Admit,                  *)
(* InvStaleResolveNoCloseNewer. A search with Full = FALSE checks those      *)
(* rules through this.                                                       *)
InvNoRuleBroken == broken = {}

InvRetryReplacedStaysOpenWhileHeld ==
    \A c \in DOMAIN conn :
        conn[c].repl /\ Holders(rq, c) # {} => conn[c].by \in Allowed

(* No rebind, drain, idle close or timer cuts a request or a response. *)
InvResponseCutOnlyByIdentityCloseOrNetwork ==
    \A c \in DOMAIN conn : Holders(rq, c) # {} => conn[c].by \in Allowed

InvOnePooledEntry == Cardinality(Hosts) <= 1

InvRetiredHasRequest ==
    \A e \in DOMAIN ent : ent[e].place = "retired" => Requests(rq, e) # {}

InvUnpooledEntryClosed ==
    \A e \in DOMAIN ent : ent[e].place = "out" => ent[e].closed

InvClosedEntryHasNoLiveConn ==
    \A c \in DOMAIN conn : ent[conn[c].ent].closed => ~Live(conn[c])

InvDrainedPoolClosed ==
    draining /\ watched /\ InFlight(rq) = {} => \A e \in Hosts : ent[e].closed

(* Close leaves no host transport in the map open. With Full = FALSE it also *)
(* resets draining and watched, so InvDrainedPoolClosed does not cover this. *)
InvClosedPoolClosed == tclosed => \A e \in Hosts : ent[e].closed

InvServerShutdownSerialized ==
    phase \in {"draining", "stopped"} => \A s \in SConns : sconn[s] # "entering"

InvRevokedLeaseRefused == ~ranRevoked

(* A failed dial removes its own pool entry and no other. *)
InvFailedDialRemovedSelfOnly ==
    [][\A c \in ConnIds : DropFailed(c) => RemovesSelfOnly(c, ent')]_vars

EventualRetiredClose ==
    \A c \in ConnIds :
        (c \in DOMAIN conn /\ conn[c].repl /\ Holders(rq, c) = {})
            ~> (c \in DOMAIN conn /\ conn[c].st \in {"closed", "failed"})

(* EventualRetiredClose as what each step keeps true, for a search of safety *)
(* alone. Under Fairness the three rules here imply it: a replaced           *)
(* connection that nothing uses and is still live is open with its grace     *)
(* timer armed, GraceExpire can then fire and is fair, and an armed timer    *)
(* stays armed until the connection closes. GraceExpire asks only for the    *)
(* armed timer and Put always has a successor, so InvReplacedIdleExpires     *)
(* fails only once one of them refuses more. TLC works out GraceExpire's     *)
(* step, Settle included, to answer it, so only RetrySafety.cfg holds it.    *)
IdleReplaced(c) == conn[c].repl /\ Holders(rq, c) = {} /\ Live(conn[c])

InvReplacedIdleArmed ==
    \A c \in DOMAIN conn : IdleReplaced(c) => conn[c].st = "open" /\ conn[c].armed

InvReplacedIdleExpires ==
    \A c \in DOMAIN conn : IdleReplaced(c) => ENABLED GraceExpire(c)

ArmedStaysUntilClosed ==
    [][\A c \in DOMAIN conn :
          conn[c].st = "open" /\ conn[c].armed
              => (conn'[c].st = "open" /\ conn'[c].armed) \/ ~Live(conn'[c])]_vars

----------------------------------------------------------------------------
(* Negated by the witness configurations: each must be violated. *)
NoHeldResponseOnAReplacedConn ==
    \A c \in DOMAIN conn :
        ~(conn[c].repl /\ conn[c].st = "open" /\ \E r \in Reqs : rq[r].pc = "held" /\ rq[r].conn = c)

NoGraceCloseOfAReplacedConn ==
    \A c \in DOMAIN conn : ~(conn[c].repl /\ conn[c].by = "grace")

NoIdentityCloseOfARetiredEntry ==
    \A c \in DOMAIN conn : ~(conn[c].by = "identity" /\ ent[conn[c].ent].place = "retired")

NoRetirementByRebind == \A e \in DOMAIN ent : ent[e].place # "retired"

NoShutdownWhileEntering ==
    ~(phase = "stopping" /\ \E s \in SConns : sconn[s] = "entering")

----------------------------------------------------------------------------
(* The parts of the three-request search. Each WideNew*Drain*.cfg sets one   *)
(* PartNew and one PartDrain as ACTION_CONSTRAINTS. The identity changes at  *)
(* most once there, and the drain starts at most once and never after Close, *)
(* so every behavior is in the part that its change and its drain name       *)
(* (README.md). No request becomes "new" again or stops being "done", and    *)
(* neither count depends on the order of the requests. With Full = FALSE the *)
(* step that starts the drain can leave several more requests done. So the   *)
(* cap on them before the drain reads the state after the step, which lets   *)
(* that step pass it, and the drain's guard reads the state before.          *)
NewCount == Cardinality({r \in Reqs : rq[r].pc = "new"})
DoneCount == Cardinality({r \in Reqs : rq[r].pc = "done"})
Changes == ident' # ident
Drains == draining' /\ ~draining
Closes == tclosed' /\ ~tclosed

(* The identity changes while n requests are new. PartNew0 also holds the    *)
(* behaviors with no change.                                                 *)
ChangesWithNew(n) == (ident = FirstIdentity => NewCount' >= n) /\ (Changes => NewCount = n)
PartNew0 == ChangesWithNew(0)
PartNew1 == ChangesWithNew(1)
PartNew2 == ChangesWithNew(2)
PartNew3 == ChangesWithNew(3)

(* The drain starts while n requests are done, and Close comes only after.   *)
DrainsWithDone(n) ==
    /\ Drains => DoneCount = n
    /\ Closes => draining
    /\ (~draining' /\ ~tclosed') => DoneCount' <= n
PartDrain0 == DrainsWithDone(0)
PartDrain1 == DrainsWithDone(1)
(* The drain starts while two or more are done, or never. *)
PartDrainLate == Drains => DoneCount >= 2
=============================================================================
