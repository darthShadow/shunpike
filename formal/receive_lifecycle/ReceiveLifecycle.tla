------------------------- MODULE ReceiveLifecycle -------------------------
\* Receiving and closing, in three parts that each keep one lock domain:
\*
\*   bind    the UDP receive functions of a magicsock bind against Close, reopen
\*           and socket rebinding
\*   engine  the engine's receive workers against the packet subscription,
\*           Close and the end of the packet permission
\*   queue   a QUIC connection's received-packet queue against its run loop and
\*           the transport's shutdown
\*
\* A run takes one part and never leaves it. Each part lets its neighbors do
\* anything the interface between them allows: the engine part's receive
\* function returns a batch or an error at any time and its delivery returns at
\* any time, and the queue part's delivering goroutines push a packet, or record
\* a drop, at any time.
\*
\* In the bind and engine parts one step is one event from outside together with
\* everything the code then does on its own, up to where every goroutine waits.
\* In the queue part one step is one critical section of the queue's lock.
EXTENDS Naturals, Sequences

CONSTANTS
  Parts,       \* the parts a run can take: "bind", "engine", "queue"
  NW,          \* receive workers of the engine
  MaxBatch,    \* datagrams in one batch
  MaxOpens,    \* times the bind is opened; each Open has one receive function
  MaxSocks,    \* sockets installed, the first one included
  NP,          \* goroutines that deliver packets to the queue's transport
  QCap,        \* bound of the main queue, and of what Push adds to the side queue
  LowWater,    \* main queue length at which a waiting push resumes
  MaxSwaps     \* path switches

ASSUME Parts \subseteq {"bind", "engine", "queue"} /\ LowWater < QCap

VARIABLES part, eng, bind, que
vars == <<part, eng, bind, que>>

Workers == 1..NW
Readers == 1..MaxOpens   \* reader r is the receive function of the r-th Open
Pushers == 1..NP

(***************************************************************************)
(* Engine part: engine/packetconn.go and Engine.Close                      *)
(***************************************************************************)

EngInit ==
  [work   |-> [w \in Workers |-> <<"read", 0>>],
   sub    |-> "none",
   close  |-> "open",
   permit |-> "open",
   err    |-> FALSE,
   late   |-> FALSE]

WorkerIn(s, states) == \E w \in Workers : s.work[w][1] \in states

\* Some goroutine holds the read side of the subscription.
Busy(s) == WorkerIn(s, {"deliver", "onerr"}) \/ s.close = "onerr" \/ s.sub = "onerr"

\* A step's result: the new state, and what it added to NoEndpointDrops and to
\* PermitDrops.
Res(s, noEp, pd) == [s |-> s, noEp |-> noEp, pd |-> pd]
Out(r) == <<r.noEp, r.pd>>

\* The permit check before a delivery, inside the read side, with n datagrams of
\* the batch left.
Check(s, w, n) ==
  IF s.permit = "open"
    THEN Res([s EXCEPT !.work[w] = <<"deliver", n>>, !.late = @ \/ s.permit = "ended"], 0, 0)
    ELSE Res([s EXCEPT !.work[w] = <<"read", 0>>], 0, n)

\* Close returns once it waits for the workers and all of them have exited.
Finish(s) ==
  IF s.close = "wait" /\ (\A w \in Workers : s.work[w][1] = "done")
    THEN [s EXCEPT !.close = "done"]
    ELSE s

RECURSIVE Waiting(_, _)
Waiting(s, ws) ==
  IF ws = {} THEN 0
  ELSE LET w == CHOOSE x \in ws : TRUE
       IN (IF s.work[w][1] = "want" THEN s.work[w][2] ELSE 0) + Waiting(s, ws \ {w})

\* A pending detach takes the write side once nothing holds the read side. Those
\* that waited behind it then find no subscriber.
Settle(r) ==
  LET s == r.s IN
  IF s.sub = "leaving" /\ ~Busy(s)
    THEN Res(Finish([s EXCEPT
                !.sub = "gone",
                !.work = [w \in Workers |->
                            CASE s.work[w][1] = "want" -> <<"read", 0>>
                              [] s.work[w][1] = "errwant" -> <<"done", 0>>
                              [] OTHER -> s.work[w]],
                !.close = IF @ = "want" THEN "bind" ELSE @]),
             r.noEp + Waiting(s, Workers), r.pd)
    ELSE Res(Finish(s), r.noEp, r.pd)

\* The receive function returns a batch of n admitted datagrams.
RecvRes(w, n) ==
  CASE eng.sub = "leaving" -> Res([eng EXCEPT !.work[w] = <<"want", n>>], 0, 0)
    [] eng.sub \in {"none", "gone"} -> Res(eng, n, 0)
    [] OTHER -> Check(eng, w, n)

\* The receive function returns an error. After Close the worker just exits.
\* Before it, the worker stores the error and hands it to the subscriber.
RecvErrRes(w) ==
  Settle(Res(
    CASE eng.close # "open" -> [eng EXCEPT !.work[w] = <<"done", 0>>]
      [] eng.close = "open" /\ eng.sub = "leaving" ->
           [eng EXCEPT !.work[w] = <<"errwant", 0>>, !.err = TRUE]
      [] eng.close = "open" /\ eng.sub \in {"onerr", "on"} ->
           [eng EXCEPT !.work[w] = <<"onerr", 0>>, !.err = FALSE]
      [] OTHER -> [eng EXCEPT !.work[w] = <<"done", 0>>, !.err = TRUE],
    0, 0))

DeliverRes(w) ==
  LET left == eng.work[w][2] - 1 IN
  Settle(IF left = 0 THEN Res([eng EXCEPT !.work[w] = <<"read", 0>>], 0, 0)
         ELSE Check(eng, w, left))

OnErrRes(w) == Settle(Res([eng EXCEPT !.work[w] = <<"done", 0>>], 0, 0))

\* SubscribePackets refuses a closed conn; otherwise it forwards a stored error
\* on the calling goroutine.
SubscribeOut == IF eng.close = "open" THEN "ok" ELSE "refused"
SubscribeState ==
  CASE eng.close # "open" -> eng
    [] eng.close = "open" /\ eng.err -> [eng EXCEPT !.sub = "onerr", !.err = FALSE]
    [] OTHER -> [eng EXCEPT !.sub = "on"]

SubscribeReturnRes == Settle(Res([eng EXCEPT !.sub = "on"], 0, 0))
UnsubscribeRes == Settle(Res([eng EXCEPT !.sub = "leaving"], 0, 0))

\* Close marks the conn closed, then tells the subscriber, then closes the bind.
CloseRes ==
  Res([eng EXCEPT !.close = CASE eng.sub = "leaving" -> "want"
                              [] eng.sub \in {"onerr", "on"} -> "onerr"
                              [] OTHER -> "bind"], 0, 0)
CloseOnErrRes == Settle(Res([eng EXCEPT !.close = "bind"], 0, 0))
BindCloseRes == Settle(Res([eng EXCEPT !.close = "wait"], 0, 0))
PermitEndRes == Res([eng EXCEPT !.permit = "ended"], 0, 0)

EngineStep(s) == part = "engine" /\ eng' = s /\ UNCHANGED <<part, bind, que>>

Recv(w, n) == eng.work[w][1] = "read" /\ EngineStep(RecvRes(w, n).s)
RecvErr(w) == eng.work[w][1] = "read" /\ EngineStep(RecvErrRes(w).s)
DeliverReturn(w) == eng.work[w][1] = "deliver" /\ EngineStep(DeliverRes(w).s)
OnErrReturn(w) == eng.work[w][1] = "onerr" /\ EngineStep(OnErrRes(w).s)
Subscribe == eng.sub = "none" /\ EngineStep(SubscribeState)
SubscribeReturn == eng.sub = "onerr" /\ EngineStep(SubscribeReturnRes.s)
Unsubscribe == eng.sub = "on" /\ EngineStep(UnsubscribeRes.s)
Close == eng.close = "open" /\ EngineStep(CloseRes.s)
CloseOnErrReturn == eng.close = "onerr" /\ EngineStep(CloseOnErrRes.s)
BindCloseReturn == eng.close = "bind" /\ EngineStep(BindCloseRes.s)
PermitEnd == eng.permit = "open" /\ EngineStep(PermitEndRes.s)
EngineDone ==
  /\ eng.close = "done" /\ eng.sub = "gone"
  /\ EngineStep(eng)

(***************************************************************************)
(* Bind part: magicsock's connBind and RebindingUDPConn, IPv6 socket       *)
(***************************************************************************)

\* gen numbers the installed sockets. kind[g] is "up" for a real socket and
\* "dead" for the placeholder of a failed bind. born[g] is how many Opens had
\* ended when socket g was installed. shut says the current socket is closed.
BindInit ==
  [open   |-> FALSE,
   opens  |-> 0,
   gen    |-> 1,
   kind   |-> <<"up">>,
   born   |-> <<0>>,
   shut   |-> FALSE,
   port   |-> 1,
   rcv    |-> 1,
   read   |-> [r \in Readers |-> <<"idle", 0>>],
   stolen |-> FALSE]

Ended(b, r) == r < b.opens \/ (r = b.opens /\ ~b.open)
EndedOpens(b) == IF b.open THEN b.opens - 1 ELSE b.opens

\* A receive function takes its next socket snapshot: it gives up if its Open
\* has ended. A closed placeholder returns at once.
Snapshot(b, r) ==
  IF Ended(b, r) \/ (b.kind[b.gen] = "dead" /\ b.shut)
    THEN <<"done", 0>>
    ELSE <<"parked", b.gen>>

\* A read from socket g failed: a reader retries only if g was replaced.
Resume(b, r, g) == IF g = b.gen THEN <<"done", 0>> ELSE Snapshot(b, r)

\* A read from a placeholder returns as soon as the placeholder is closed.
Wake(b) ==
  [b EXCEPT !.read = [r \in Readers |->
     LET g == b.read[r][2] IN
     IF b.read[r][1] = "parked" /\ b.kind[g] = "dead" /\ (g < b.gen \/ b.shut)
       THEN Resume(b, r, g)
       ELSE b.read[r]]]

BindStep(b) == part = "bind" /\ bind' = b /\ UNCHANGED <<part, eng, que>>

Open ==
  /\ ~bind.open /\ bind.opens < MaxOpens
  /\ BindStep([bind EXCEPT !.open = TRUE, !.opens = @ + 1])

BindClose ==
  /\ bind.open
  /\ BindStep(Wake([bind EXCEPT !.open = FALSE, !.shut = TRUE, !.port = 0, !.rcv = 0]))

\* bindSocket closes the current socket and installs the next one, or the
\* placeholder, under the socket's lock.
Rebind(ok) ==
  /\ bind.gen < MaxSocks
  /\ BindStep(Wake([bind EXCEPT
        !.gen = @ + 1,
        !.kind = Append(@, IF ok THEN "up" ELSE "dead"),
        !.born = Append(@, EndedOpens(bind)),
        !.shut = FALSE,
        !.port = IF ok THEN bind.gen + 1 ELSE 0,
        !.rcv = IF ok THEN bind.gen + 1 ELSE 0]))

Call(r) ==
  /\ r <= bind.opens /\ bind.read[r][1] = "idle"
  /\ BindStep([bind EXCEPT !.read[r] = Snapshot(bind, r)])

\* A read returns a datagram, also one the socket received before it closed.
ReadData(r) ==
  LET g == bind.read[r][2] IN
  /\ bind.read[r][1] = "parked" /\ bind.kind[g] = "up"
  /\ BindStep([bind EXCEPT !.read[r] = <<"idle", 0>>, !.stolen = @ \/ r <= bind.born[g]])

\* A read on a closed socket fails: any socket but the current one while it is
\* open. The guard is one negation because TLC takes a step for each true side of
\* a disjunction in a step, and a socket can be both replaced and shut.
ReadErr(r) ==
  LET g == bind.read[r][2] IN
  /\ bind.read[r][1] = "parked" /\ bind.kind[g] = "up" /\ ~(g = bind.gen /\ ~bind.shut)
  /\ BindStep([bind EXCEPT !.read[r] = Resume(bind, r, g)])

BindDone ==
  /\ bind.opens = MaxOpens /\ ~bind.open /\ bind.gen = MaxSocks
  /\ \A r \in Readers : bind.read[r][1] = "done"
  /\ BindStep(bind)

(***************************************************************************)
(* Queue part: quic-go's receivedPacketQueue and Transport shutdown        *)
(***************************************************************************)

\* A push is <<state, source path>>, and path 1 is this transport's: what runs
\* there is one of its deliveries. <<"drop", 1>> is a delivery that matches no
\* connection and records the drop on the transport's tracer. tr is the
\* transport: open, closing (destroying its connections), leaving (waiting in
\* unsubscribe), gone, traced (its tracer is closed). detached says unsubscribe
\* has returned, after which no delivery starts. bad records a pass through
\* Push that broke a rule on refusals (see Attempt).
QueInit(block) ==
  [block    |-> block,
   main     |-> 0,
   side     |-> 0,
   active   |-> 1,
   swaps    |-> 0,
   stalled  |-> FALSE,
   cleared  |-> FALSE,
   push     |-> [p \in Pushers |-> <<"idle", 0>>],
   run      |-> "up",
   tr       |-> "open",
   detached |-> FALSE,
   bad      |-> FALSE]

Taken(q, p, out) == [q |-> [q EXCEPT !.push[p] = <<"idle", 0>>], out |-> out]

\* Push's critical section, run once for pusher p with a packet of path s.
Critical(q, p, s) ==
  CASE q.block /\ ~q.cleared /\ s = q.active /\ q.main >= QCap ->
         [q |-> [q EXCEPT !.push[p] = <<"blocked", s>>, !.stalled = TRUE], out |-> "wait"]
    [] q.block /\ q.cleared -> Taken(q, p, "cleared")
    [] ~(q.block /\ q.cleared) /\ s = q.active /\ q.main < QCap ->
         Taken([q EXCEPT !.main = @ + 1], p, "main")
    [] ~(q.block /\ q.cleared) /\ s # q.active /\ q.side < QCap ->
         Taken([q EXCEPT !.side = @ + 1], p, "side")
    [] OTHER -> Taken([q EXCEPT !.bad = @ \/ (q.block /\ s = q.active)], p, "full")

\* One pass, with bad set if it breaks a rule on refusals: only Clear makes a
\* waiting queue refuse an active-path packet, and while the side queue holds
\* QCap packets or more a packet of another path is refused and the side queue
\* stays as it is. Clear comes first: a cleared waiting queue answers "cleared".
Attempt(q, p, s) ==
  LET r == Critical(q, p, s)
      sideFull == ~(q.block /\ q.cleared) /\ s # q.active /\ q.side >= QCap
  IN IF sideFull /\ (r.out # "full" \/ r.q.side # q.side)
       THEN [r EXCEPT !.q.bad = TRUE]
       ELSE r

WakeAll(q) ==
  [q EXCEPT !.push = [p \in Pushers |->
     IF q.push[p][1] = "blocked" THEN <<"woken", q.push[p][2]>> ELSE q.push[p]]]

QueueStep(q) == part = "queue" /\ que' = q /\ UNCHANGED <<part, eng, bind>>

\* A push of this transport can still start while unsubscribe waits: a delivery
\* that had matched its connection goes on to push.
Push(p, s) ==
  /\ que.push[p][1] = "idle"
  /\ s = 1 => ~que.detached
  /\ QueueStep(Attempt(que, p, s).q)

\* A woken push takes the lock again.
Recheck(p) ==
  /\ que.push[p][1] = "woken"
  /\ QueueStep(Attempt(que, p, que.push[p][2]).q)

\* A delivery of this transport that pushes nothing starts, records its drop and
\* returns.
DropStart(p) ==
  /\ que.push[p][1] = "idle" /\ ~que.detached
  /\ QueueStep([que EXCEPT !.push[p] = <<"drop", 1>>])
DropReturn(p) ==
  /\ que.push[p][1] = "drop"
  /\ QueueStep([que EXCEPT !.push[p] = <<"idle", 0>>])

PopRes ==
  IF que.side > 0 THEN [que EXCEPT !.side = @ - 1]
  ELSE LET q == [que EXCEPT !.main = @ - 1] IN
       IF q.stalled /\ q.main <= LowWater THEN WakeAll([q EXCEPT !.stalled = FALSE]) ELSE q

Pop == que.run = "up" /\ que.side + que.main > 0 /\ QueueStep(PopRes)

SwapActive ==
  /\ que.run = "up" /\ que.swaps < MaxSwaps
  /\ QueueStep(WakeAll([que EXCEPT !.active = 3 - @, !.side = @ + que.main, !.main = 0,
                                   !.stalled = FALSE, !.swaps = @ + 1]))

\* The run loop exits and clears the queue.
RunExit ==
  /\ que.run = "up"
  /\ QueueStep(WakeAll([que EXCEPT !.main = 0, !.side = 0, !.cleared = TRUE, !.run = "gone"]))

TransportClose == que.tr = "open" /\ QueueStep([que EXCEPT !.tr = "closing"])
\* The transport destroys its connections, waiting for their run loops, before
\* it stops the subscription.
Detach == que.tr = "closing" /\ que.run = "gone" /\ QueueStep([que EXCEPT !.tr = "leaving"])
\* unsubscribe returns once no delivery of this transport runs, which the engine
\* part's InvDetachDrains checks of the packet conn.
Detached ==
  /\ que.tr = "leaving" /\ \A p \in Pushers : que.push[p][2] # 1
  /\ QueueStep([que EXCEPT !.tr = "gone", !.detached = TRUE])
TracerClose == que.tr = "gone" /\ QueueStep([que EXCEPT !.tr = "traced"])

QueueDone ==
  /\ que.run = "gone" /\ que.tr = "traced" /\ \A p \in Pushers : que.push[p][1] = "idle"
  /\ QueueStep(que)

(***************************************************************************)

\* Each part's state as a tuple: the form the Go tests read and write.
EngKey == <<eng.work, eng.sub, eng.close, eng.permit, eng.err, eng.late>>
BindKey == <<bind.open, bind.opens, bind.gen, bind.kind, bind.born, bind.shut,
             bind.port, bind.rcv, bind.read, bind.stolen>>
QueKey == <<que.block, que.main, que.side, que.active, que.swaps, que.stalled,
            que.cleared, que.push, que.run, que.tr, que.detached, que.bad>>

Init ==
  /\ part \in Parts
  /\ eng = EngInit
  /\ bind = BindInit
  /\ que \in {QueInit(b) : b \in IF part = "queue" THEN BOOLEAN ELSE {TRUE}}

Next ==
  \/ \E w \in Workers, n \in 1..MaxBatch : Recv(w, n)
  \/ \E w \in Workers : RecvErr(w)
  \/ \E w \in Workers : DeliverReturn(w)
  \/ \E w \in Workers : OnErrReturn(w)
  \/ Subscribe
  \/ SubscribeReturn
  \/ Unsubscribe
  \/ Close
  \/ CloseOnErrReturn
  \/ BindCloseReturn
  \/ PermitEnd
  \/ EngineDone
  \/ Open
  \/ BindClose
  \/ \E ok \in BOOLEAN : Rebind(ok)
  \/ \E r \in Readers : Call(r)
  \/ \E r \in Readers : ReadData(r)
  \/ \E r \in Readers : ReadErr(r)
  \/ BindDone
  \/ \E p \in Pushers, s \in 1..2 : Push(p, s)
  \/ \E p \in Pushers : Recheck(p)
  \/ \E p \in Pushers : DropStart(p)
  \/ \E p \in Pushers : DropReturn(p)
  \/ Pop
  \/ SwapActive
  \/ RunExit
  \/ TransportClose
  \/ Detach
  \/ Detached
  \/ TracerClose
  \/ QueueDone

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)

\* No step of one part touches another.
InvPartsApart ==
  /\ part # "engine" => eng = EngInit
  /\ part # "bind" => bind = BindInit
  /\ part # "queue" => que = QueInit(TRUE)

\* After the detach returned, no delivery or error callback is running.
InvDetachDrains ==
  eng.sub = "gone" => ~WorkerIn(eng, {"deliver", "onerr"}) /\ eng.close # "onerr"
\* No datagram passes the permit check after the permission ended. The code
\* decides at the check: a permission that ends between the check and the
\* delivery does not stop that datagram.
InvPermitBeforeCallback == ~eng.late
\* Close returns only after every worker has left its callbacks and exited.
InvCloseDrains == eng.close = "done" => \A w \in Workers : eng.work[w][1] = "done"
\* Whoever waits for the subscription waits behind a detach that is still held up.
InvNoStrandedWaiter ==
  WorkerIn(eng, {"want", "errwant"}) \/ eng.close = "want" => eng.sub = "leaving" /\ Busy(eng)
\* A stored read error never stays behind an attached subscriber.
InvReadErrorReaches == eng.sub \in {"onerr", "on"} => ~eng.err

\* A receive function of an ended Open never takes a datagram of, nor waits on,
\* a socket installed after its Open ended.
InvClosedBindNoSteal ==
  /\ ~bind.stolen
  /\ \A r \in Readers :
       bind.read[r][1] = "parked" /\ Ended(bind, r) => bind.born[bind.read[r][2]] < r
\* A receive function of an ended Open waits only on a closed socket, so its
\* read returns.
InvClosedReaderWakes ==
  \A r \in Readers :
    bind.read[r][1] = "parked" /\ Ended(bind, r) =>
      bind.read[r][2] < bind.gen \/ bind.shut
\* The reported port and receive buffer are those of the socket in use.
InvSockOptsMatchGen ==
  LET live == bind.kind[bind.gen] = "up" /\ ~bind.shut IN
  /\ bind.port = IF live THEN bind.gen ELSE 0
  /\ bind.rcv = IF live THEN bind.gen ELSE 0

\* A waiting queue refuses an active-path packet only because it was cleared,
\* and a full side queue takes no packet.
InvBlockingPushRefusal == ~que.bad
InvMainBounded == que.main <= QCap
\* No push stays waiting once the queue is down to low water, its path is no
\* longer active or the queue is cleared, and the pop that must wake it will.
InvWakeOnLowWaterSwapClear ==
  \A p \in Pushers :
    que.push[p][1] = "blocked" =>
      que.stalled /\ ~que.cleared /\ que.push[p][2] = que.active /\ que.main > LowWater
InvClearedStaysEmpty == que.block /\ que.cleared => que.main = 0 /\ que.side = 0
\* The transport's tracer closes only once unsubscribe has returned and no
\* delivery of this transport runs.
InvTracerAfterDrain ==
  que.tr = "traced" => que.detached /\ \A p \in Pushers : que.push[p][2] # 1

(***************************************************************************)
(* Witnesses: each of these must be violated                               *)
(***************************************************************************)

\* A woken push finds the queue full again.
NoRefillBeforeWake ==
  ~\E p \in Pushers : /\ que.push[p][1] = "woken" /\ que.push[p][2] = que.active
                      /\ que.main >= QCap /\ ~que.cleared
\* A path switch wakes a waiting push, which then goes to the side queue.
NoSwapWake ==
  ~\E p \in Pushers : /\ que.push[p][1] = "woken" /\ que.push[p][2] # que.active
                      /\ ~que.cleared
\* A path switch wakes a waiting push while the side queue is full, so its next
\* pass is refused.
NoSwapRefusal ==
  ~\E p \in Pushers : /\ que.push[p][1] = "woken" /\ que.push[p][2] # que.active
                      /\ que.side >= QCap /\ ~que.cleared
\* An error callback runs while a detach waits.
NoOnErrDuringDrain ==
  ~(eng.sub = "leaving" /\ (WorkerIn(eng, {"onerr"}) \/ eng.close = "onerr"))
\* A receive function of an ended Open is still in a read of a replaced socket.
NoStaleReader ==
  ~\E r \in Readers : /\ bind.read[r][1] = "parked" /\ Ended(bind, r)
                      /\ bind.read[r][2] < bind.gen
=============================================================================
