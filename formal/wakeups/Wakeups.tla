------------------------------ MODULE Wakeups ------------------------------
\* How a waiter is woken after the state it read changes. Each value of mech is one wait, with its own variables; no
\* step touches another's. README.md maps every step to the code.
EXTENDS Naturals

CONSTANT Mechs  \* the waits a configuration explores

VARIABLES
  mech,   \* the wait of this behaviour
  net,    \* a netmap request held by the coordination server
  chg,    \* the device client's WaitChange
  sto,    \* a dial waiting for a direct path to be stored
  lnk,    \* a link watcher and its reader
  lease,  \* the engine's expiry timer over two peer leases
  swp,    \* the host's revocation sweep
  acc     \* quic-go's accept queue for incoming streams

vars == <<mech, net, chg, sto, lnk, lease, swp, acc>>

Actors == 1..2
MaxLease == 2    \* ticks
MaxStreams == 2  \* streams the peer opens
\* Wide.cfg puts these in the place of the three above.
ThreeActors == 1..3
Three == 3

All(v) == [a \in Actors |-> v]
In(s) == [a \in Actors |-> a \in s]
NoTimer == MaxLease + 1  \* more than any lease

OnlyNet == UNCHANGED <<mech, chg, sto, lnk, lease, swp, acc>>
OnlyChg == UNCHANGED <<mech, net, sto, lnk, lease, swp, acc>>
OnlySto == UNCHANGED <<mech, net, chg, lnk, lease, swp, acc>>
OnlyLnk == UNCHANGED <<mech, net, chg, sto, lease, swp, acc>>
OnlyLease == UNCHANGED <<mech, net, chg, sto, lnk, swp, acc>>
OnlySwp == UNCHANGED <<mech, net, chg, sto, lnk, lease, acc>>
OnlyAcc == UNCHANGED <<mech, net, chg, sto, lnk, lease, swp>>

Init ==
  /\ mech \in Mechs
  \* cur: the netmap the waiter holds, or has read for the request in flight, is the store's. same: that read equals the
  \* version the request came with. closed: the channel the request holds is closed. owed: a write's Wake has not run.
  /\ net = [pc |-> All("idle"), cur |-> All(TRUE), same |-> All(FALSE), closed |-> All(FALSE), owed |-> FALSE]
  \* cur: the waiter's last generation is the Client's.
  /\ chg = [pc |-> All("idle"), cur |-> All(TRUE), closed |-> FALSE]
  \* reg: whether the dial holds a channel, and whether the engine still knows it. val: the channel holds a value.
  \* due: a store has happened that the dial has not taken.
  /\ sto = [reg |-> All("off"), val |-> All(FALSE), path |-> FALSE, present |-> TRUE, due |-> All(FALSE)]
  \* cur: what the reader last got, or is about to get, is the peer's state. again: a change came during the read.
  \* The first three fields say where the watcher is: its place, the peer in hand and the rest of its batch. dirty: the
  \* marked peers. token: its wake channel is full. cur: the event in hand is its peer's state. seen: the peer has not
  \* changed since the state the reader last got.
  /\ lnk = [pc |-> "idle", k |-> 0, batch |-> {}, dirty |-> {}, token |-> FALSE, cur |-> TRUE, seen |-> All(TRUE)]
  \* left: ticks left of a lease, 0 once it lapsed. at: the loop has armed its timer and not yet entered its wait, waits,
  \* or its timer has fired. sig: leaseChanged is full. owed: a writer has changed the leases and not yet signalled; it
  \* holds the engine's apply lock. armed: ticks until the deadline the loop read, or NoTimer.
  /\ lease = [held |-> All(FALSE), left |-> All(0), at |-> "wait", sig |-> FALSE, owed |-> FALSE, armed |-> NoTimer]
  \* cur: the newest pass started after the latest change. pending: the one-slot wake is full.
  /\ swp = [pc |-> "idle", cur |-> TRUE, pending |-> FALSE]
  /\ acc = [pc |-> All("out"), token |-> FALSE, closed |-> FALSE, opened |-> 0, taken |-> 0]

----------------------------------------------------------------------------
\* The server's netmap hold: watch and read, then sleep until the watched channel closes, then read again.

\* The request registers for wakes and reads the hosts.
NetAsk(a) ==
  /\ mech = "netmap"
  /\ net' = IF net.pc[a] = "idle"
            THEN [net EXCEPT !.pc[a] = "held", !.same[a] = net.cur[a], !.cur[a] = TRUE]
            ELSE net
  /\ OnlyNet

\* The read is judged: another version returns, an equal one holds until the channel closes.
NetGo(a) ==
  /\ mech = "netmap"
  /\ net' = IF net.pc[a] # "held" THEN net
            ELSE LET seen == [net EXCEPT !.same[a] = FALSE, !.closed[a] = FALSE]
                 IN IF ~net.same[a] THEN [seen EXCEPT !.pc[a] = "idle"]
                    ELSE IF net.closed[a] THEN [seen EXCEPT !.pc[a] = "again", !.cur[a] = TRUE]
                    ELSE [seen EXCEPT !.pc[a] = "asleep"]
  /\ OnlyNet

NetFinish(a) ==
  /\ mech = "netmap"
  /\ net' = IF net.pc[a] = "again" THEN [net EXCEPT !.pc[a] = "idle"] ELSE net
  /\ OnlyNet

NetCancel(a) ==
  /\ mech = "netmap"
  /\ net' = IF net.pc[a] = "asleep" THEN [net EXCEPT !.pc[a] = "idle"] ELSE net
  /\ OnlyNet

NetWrite ==
  /\ mech = "netmap"
  /\ net' = [net EXCEPT !.cur = All(FALSE), !.owed = TRUE]
  /\ OnlyNet

\* Wake closes the channel and makes a new one. A sleeper reads again at once.
NetWake ==
  /\ mech = "netmap"
  /\ net' = [net EXCEPT
       !.pc = [a \in Actors |-> IF net.pc[a] = "asleep" THEN "again" ELSE net.pc[a]],
       !.cur = [a \in Actors |-> net.pc[a] = "asleep" \/ net.cur[a]],
       !.closed = [a \in Actors |-> net.pc[a] = "held"],
       !.owed = FALSE]
  /\ OnlyNet

----------------------------------------------------------------------------
\* WaitChange: one locked section reads the generation and takes the channel that the next change closes.

ChgCall(a) ==
  /\ mech = "change"
  /\ chg' = IF chg.pc[a] = "asleep" \/ chg.closed THEN chg
            ELSE IF ~chg.cur[a] THEN [chg EXCEPT !.cur[a] = TRUE]
            ELSE [chg EXCEPT !.pc[a] = "asleep"]
  /\ OnlyChg

ChgCallOutcome(a) ==
  IF chg.pc[a] = "asleep" THEN "-"
  ELSE IF chg.closed THEN "closed"
  ELSE IF ~chg.cur[a] THEN "new" ELSE "sleeps"

\* A status change raises the generation and closes the channel: every sleeper returns the new one.
ChgChange ==
  /\ mech = "change"
  /\ chg' = IF chg.closed THEN chg
            ELSE [chg EXCEPT !.cur = [a \in Actors |-> chg.pc[a] = "asleep"], !.pc = All("idle")]
  /\ OnlyChg

ChgCancel(a) ==
  /\ mech = "change"
  /\ chg' = IF chg.pc[a] = "asleep" THEN [chg EXCEPT !.pc[a] = "idle"] ELSE chg
  /\ OnlyChg

ChgClose ==
  /\ mech = "change"
  /\ chg' = [chg EXCEPT !.closed = TRUE, !.pc = All("idle")]
  /\ OnlyChg

----------------------------------------------------------------------------
\* A dial with relayed data denied holds a one-slot channel that each new direct path fills.

StoReserve(a) ==
  /\ mech = "store"
  /\ sto' = IF sto.reg[a] = "off" /\ sto.present THEN [sto EXCEPT !.reg[a] = "on"] ELSE sto
  /\ OnlySto

StoReserveOutcome(a) == IF sto.reg[a] = "off" /\ ~sto.present THEN "refused" ELSE "-"

\* A path to a new address is stored.
StoStore ==
  /\ mech = "store"
  /\ sto' = IF ~sto.present THEN sto
            ELSE [sto EXCEPT
                   !.path = TRUE,
                   !.val = [a \in Actors |-> sto.val[a] \/ sto.reg[a] = "on"],
                   !.due = [a \in Actors |-> sto.due[a] \/ sto.reg[a] = "on"]]
  /\ OnlySto

\* The stored path is published again: nothing changes and no dial hears of it.
StoRenew ==
  /\ mech = "store"
  /\ sto' = sto
  /\ OnlySto

StoClear ==
  /\ mech = "store"
  /\ sto' = [sto EXCEPT !.path = FALSE]
  /\ OnlySto

StoTake(a) ==
  /\ mech = "store"
  /\ sto' = IF sto.val[a] THEN [sto EXCEPT !.val[a] = FALSE, !.due[a] = FALSE] ELSE sto
  /\ OnlySto

StoTakeOutcome(a) == IF sto.val[a] THEN "value" ELSE "nothing"

StoStop(a) ==
  /\ mech = "store"
  /\ sto' = [sto EXCEPT !.reg[a] = "off", !.val[a] = FALSE, !.due[a] = FALSE]
  /\ OnlySto

\* The peer leaves: the engine forgets the channels, and a dial keeps what its channel already holds.
StoLeave ==
  /\ mech = "store"
  /\ sto' = IF ~sto.present THEN sto
            ELSE [sto EXCEPT
                   !.present = FALSE,
                   !.path = FALSE,
                   !.reg = [a \in Actors |-> IF sto.reg[a] = "on" THEN "left" ELSE sto.reg[a]]]
  /\ OnlySto

StoJoin ==
  /\ mech = "store"
  /\ sto' = [sto EXCEPT !.present = TRUE]
  /\ OnlySto

----------------------------------------------------------------------------
\* A link watcher takes the marked peers as a batch and, for each in order, reads its state and waits for the reader or
\* a wake. A wake and a ready reader race: each is a step of its own, so both orders happen. A change that lands before
\* the wake is taken can therefore follow the event already in hand.

Lowest(s) == CHOOSE a \in s : \A b \in s : a <= b

\* The watcher turns to the next peer of its batch; with none left it takes the marks as a new batch, or waits.
LnkAdvance(l) ==
  LET pool == IF l.batch # {} THEN l.batch ELSE l.dirty
  IN IF pool = {} THEN [l EXCEPT !.pc = "idle", !.k = 0, !.cur = TRUE]
     ELSE [l EXCEPT !.pc = "reading", !.k = Lowest(pool), !.batch = pool \ {Lowest(pool)},
                    !.dirty = IF l.batch # {} THEN @ ELSE {}, !.cur = TRUE]

\* A peer's path changes: every watcher marks the peer and fills its wake channel.
LnkChange(a) ==
  /\ mech = "link"
  /\ lnk' = IF lnk.pc = "ended" THEN lnk
            ELSE [lnk EXCEPT !.dirty = @ \cup {a}, !.token = TRUE, !.seen[a] = FALSE,
                   !.cur = IF lnk.pc = "holding" /\ lnk.k = a THEN FALSE ELSE @]
  /\ OnlyLnk

\* The watcher's wait takes the wake. Idle, it takes the marks. Holding a marked peer's event, it drops the event and
\* leaves the peer for the next batch.
LnkWake ==
  /\ mech = "link"
  /\ lnk' = IF ~lnk.token \/ lnk.pc \notin {"idle", "holding"} THEN lnk
            ELSE LET l == [lnk EXCEPT !.token = FALSE]
                 IN IF lnk.pc = "idle" \/ lnk.k \in lnk.dirty THEN LnkAdvance(l) ELSE l
  /\ OnlyLnk

\* The read finishes and sees every change so far.
LnkRead ==
  /\ mech = "link"
  /\ lnk' = IF lnk.pc = "reading" THEN [lnk EXCEPT !.pc = "holding", !.cur = TRUE] ELSE lnk
  /\ OnlyLnk

LnkRecv ==
  /\ mech = "link"
  /\ lnk' = IF lnk.pc = "holding" THEN LnkAdvance([lnk EXCEPT !.seen[lnk.k] = @ \/ lnk.cur]) ELSE lnk
  /\ OnlyLnk

LnkRecvOutcome ==
  CASE lnk.pc = "ended" -> "closed"
    [] lnk.pc = "holding" /\ lnk.k = 1 -> IF lnk.cur THEN "current1" ELSE "stale1"
    [] lnk.pc = "holding" /\ lnk.k = 2 -> IF lnk.cur THEN "current2" ELSE "stale2"
    [] OTHER -> "nothing"

\* The watcher's wait takes its canceled context, or the closed engine, and closes the channel.
LnkEnded ==
  IF lnk.pc \notin {"idle", "holding"} THEN lnk
  ELSE [lnk EXCEPT !.pc = "ended", !.k = 0, !.batch = {}, !.dirty = {}, !.token = FALSE, !.cur = TRUE]

LnkCancel ==
  /\ mech = "link"
  /\ lnk' = LnkEnded
  /\ OnlyLnk

LnkClose ==
  /\ mech = "link"
  /\ lnk' = LnkEnded
  /\ OnlyLnk

----------------------------------------------------------------------------
\* The expiry loop reads the leases, arms one timer for the earliest and waits for it or for leaseChanged. A writer
\* changes the leases and then signals, holding the engine's apply lock across both.

Earliest(held, left) ==
  LET ends == {left[a] : a \in {b \in Actors : held[b]}}
  IN IF ends = {} THEN NoTimer ELSE CHOOSE n \in ends : \A m \in ends : n <= m

\* The loop reads the leases under the engine's lock and arms its timer. It enters its wait in a later step.
Reads(l) == [l EXCEPT !.at = "read", !.armed = Earliest(l.held, l.left)]

\* A write installs the whole set it is given, less the lapsed leases.
LeaseWrite(a, has, d) ==
  LET held == [b \in Actors |-> IF b = a THEN has ELSE lease.held[b] /\ lease.left[b] > 0]
  IN [lease EXCEPT
       !.held = held,
       !.left = [b \in Actors |-> IF b = a THEN d ELSE IF held[b] THEN lease.left[b] ELSE 0],
       !.owed = TRUE]

LeaseSet(a, d) ==
  /\ mech = "expiry"
  /\ lease' = IF lease.owed THEN lease ELSE LeaseWrite(a, TRUE, d)
  /\ OnlyLease

LeaseDrop(a) ==
  /\ mech = "expiry"
  /\ lease' = IF lease.owed THEN lease ELSE LeaseWrite(a, FALSE, 0)
  /\ OnlyLease

\* The writer signals and lets the apply lock go. A waiting loop wakes and reads again.
LeaseSignal ==
  /\ mech = "expiry"
  /\ lease' = IF ~lease.owed THEN lease
              ELSE IF lease.at = "wait" THEN Reads([lease EXCEPT !.owed = FALSE])
              ELSE [lease EXCEPT !.owed = FALSE, !.sig = TRUE]
  /\ OnlyLease

\* The loop enters its wait: a due timer fires, or else a pending signal sends it back to read.
LeaseWait ==
  /\ mech = "expiry"
  /\ lease' = IF lease.at # "read" THEN lease
              ELSE IF lease.armed = 0 THEN [lease EXCEPT !.at = "fired"]
              ELSE IF lease.sig THEN Reads([lease EXCEPT !.sig = FALSE])
              ELSE [lease EXCEPT !.at = "wait"]
  /\ OnlyLease

\* With the timer due and a signal pending, the wait can take the signal instead. No replay forces this choice.
LeaseDueSignal ==
  /\ mech = "expiry"
  /\ lease.at = "read" /\ lease.armed = 0 /\ lease.sig
  /\ lease' = Reads([lease EXCEPT !.sig = FALSE])
  /\ OnlyLease

\* The fired loop takes the apply lock, so never between a write and its signal. It reads the leases again, removes the
\* lapsed ones, signals if it removed any, and arms its timer anew.
LeaseExpire ==
  /\ mech = "expiry"
  /\ lease' = IF lease.at # "fired" \/ lease.owed THEN lease
              ELSE LET held == [a \in Actors |-> lease.held[a] /\ lease.left[a] > 0]
                   IN Reads([lease EXCEPT !.held = held, !.sig = @ \/ held # lease.held])
  /\ OnlyLease

\* One unit of time passes. A waiting loop's timer fires when it reaches the deadline.
LeaseTick ==
  /\ mech = "expiry"
  /\ LET armed == IF lease.armed \in 1..MaxLease THEN lease.armed - 1 ELSE lease.armed
     IN lease' = [lease EXCEPT
                    !.left = [a \in Actors |-> IF lease.left[a] > 0 THEN lease.left[a] - 1 ELSE 0],
                    !.armed = armed,
                    !.at = IF @ = "wait" /\ armed = 0 THEN "fired" ELSE @]
  /\ OnlyLease

----------------------------------------------------------------------------
\* The revocation sweep has a one-slot wake: a change during a pass starts another pass after it.

SwpChange ==
  /\ mech = "sweep"
  /\ swp' = IF swp.pc = "idle" THEN [swp EXCEPT !.pc = "passing", !.cur = TRUE]
            ELSE [swp EXCEPT !.pending = TRUE, !.cur = FALSE]
  /\ OnlySwp

SwpEnd ==
  /\ mech = "sweep"
  /\ swp' = IF swp.pc = "idle" THEN swp
            ELSE IF swp.pending THEN [swp EXCEPT !.pending = FALSE, !.cur = TRUE]
            ELSE [swp EXCEPT !.pc = "idle"]
  /\ OnlySwp

----------------------------------------------------------------------------
\* AcceptStream drains the one-slot signal before it locks, so it re-signals when it leaves a stream behind. Closing the
\* channel releases every waiter.

AccCall(a) ==
  /\ mech = "accept"
  /\ acc' = IF acc.pc[a] = "out" THEN [acc EXCEPT !.pc[a] = "lock", !.token = FALSE] ELSE acc
  /\ OnlyAcc

\* The locked section: fail on a closed map, take the next stream or wait.
AccLock(a) ==
  /\ mech = "accept"
  /\ acc' = IF acc.pc[a] # "lock" THEN acc
            ELSE IF acc.closed THEN [acc EXCEPT !.pc[a] = "out"]
            ELSE IF acc.taken = acc.opened THEN [acc EXCEPT !.pc[a] = "wait"]
            ELSE [acc EXCEPT !.pc[a] = "out", !.taken = @ + 1, !.token = @ \/ acc.taken + 1 < acc.opened]
  /\ OnlyAcc

AccWake(a) ==
  /\ mech = "accept"
  /\ acc' = IF acc.pc[a] = "wait" /\ (acc.token \/ acc.closed)
            THEN [acc EXCEPT !.pc[a] = "lock", !.token = FALSE]
            ELSE acc
  /\ OnlyAcc

AccCancel(a) ==
  /\ mech = "accept"
  /\ acc' = IF acc.pc[a] = "wait" THEN [acc EXCEPT !.pc[a] = "out"] ELSE acc
  /\ OnlyAcc

\* The peer opens a stream. A signal sent to a full channel is dropped.
AccOpen ==
  /\ mech = "accept"
  /\ acc' = IF acc.closed \/ acc.opened = MaxStreams THEN acc ELSE [acc EXCEPT !.opened = @ + 1, !.token = TRUE]
  /\ OnlyAcc

AccClose ==
  /\ mech = "accept"
  /\ acc' = [acc EXCEPT !.closed = TRUE, !.token = FALSE]
  /\ OnlyAcc

----------------------------------------------------------------------------
Next ==
  \/ \E a \in Actors : NetAsk(a)
  \/ \E a \in Actors : NetGo(a)
  \/ \E a \in Actors : NetFinish(a)
  \/ \E a \in Actors : NetCancel(a)
  \/ NetWrite
  \/ NetWake
  \/ \E a \in Actors : ChgCall(a)
  \/ ChgChange
  \/ \E a \in Actors : ChgCancel(a)
  \/ ChgClose
  \/ \E a \in Actors : StoReserve(a)
  \/ StoStore
  \/ StoRenew
  \/ StoClear
  \/ \E a \in Actors : StoTake(a)
  \/ \E a \in Actors : StoStop(a)
  \/ StoLeave
  \/ StoJoin
  \/ \E a \in Actors : LnkChange(a)
  \/ LnkWake
  \/ LnkRead
  \/ LnkRecv
  \/ LnkCancel
  \/ LnkClose
  \/ \E a \in Actors, d \in 1..MaxLease : LeaseSet(a, d)
  \/ \E a \in Actors : LeaseDrop(a)
  \/ LeaseSignal
  \/ LeaseWait
  \/ LeaseDueSignal
  \/ LeaseExpire
  \/ LeaseTick
  \/ SwpChange
  \/ SwpEnd
  \/ \E a \in Actors : AccCall(a)
  \/ \E a \in Actors : AccLock(a)
  \/ \E a \in Actors : AccWake(a)
  \/ \E a \in Actors : AccCancel(a)
  \/ AccOpen
  \/ AccClose

\* The steps the code takes by itself once they can change something, and a reader that keeps reading.
Service ==
  /\ WF_vars(NetWake)
  /\ WF_vars(LnkWake) /\ WF_vars(LnkRead) /\ WF_vars(LnkRecv)
  /\ WF_vars(SwpEnd)
  /\ \A a \in Actors : WF_vars(AccLock(a)) /\ WF_vars(AccWake(a))

Spec == Init /\ [][Next]_vars /\ Service

\* The active wait's state, what a replay can see first: the edges print it.
Shown ==
  CASE mech = "netmap" -> <<mech, net.pc, net.cur, net.same, net.closed, net.owed>>
    [] mech = "change" -> <<mech, chg.pc, chg.cur, chg.closed>>
    [] mech = "store" -> <<mech, sto.reg, sto.val, sto.path, sto.present, sto.due>>
    [] mech = "link" -> <<mech, lnk.pc = "reading", lnk.pc = "ended", In(lnk.dirty), lnk.token, lnk.pc, lnk.k,
                          In(lnk.batch), lnk.cur, lnk.seen>>
    [] mech = "expiry" -> <<mech, lease.held, lease.left, lease.at, lease.sig, lease.owed, lease.armed>>
    [] mech = "sweep" -> <<mech, swp.pc, swp.cur, swp.pending>>
    [] mech = "accept" -> <<mech, acc.pc, acc.token, acc.closed, acc.opened, acc.taken>>

----------------------------------------------------------------------------
\* No waiter sleeps through a change it waits for.

InvNetNoSleepThroughWrite == \A a \in Actors : net.pc[a] = "asleep" /\ ~net.cur[a] => net.owed

InvChangeNoSleeper == \A a \in Actors : chg.pc[a] = "asleep" => chg.cur[a] /\ ~chg.closed

InvAwaitStoreSeesStore == \A a \in Actors : sto.due[a] => sto.val[a]

InvWatcherKeepsMarks == lnk.pc = "idle" /\ lnk.dirty # {} => lnk.token

\* An event in hand is superseded only while the wake that drops it is still to be taken.
InvWatcherStaleIsRacing == lnk.pc = "holding" /\ ~lnk.cur => lnk.token /\ lnk.k \in lnk.dirty

\* The loop is at rest when it waits and no writer still owes it a signal.
LeaseAtRest == lease.at = "wait" /\ ~lease.owed

InvExpiryArmsEarliest == LeaseAtRest => lease.armed = Earliest(lease.held, lease.left)

InvNoLapsedPeerHeld == LeaseAtRest => \A a \in Actors : lease.held[a] => lease.left[a] > 0

InvSweepRunsAgain == ~swp.cur => swp.pc = "passing" /\ swp.pending

InvSecondAcceptorWakes ==
  ~acc.closed /\ acc.taken < acc.opened /\ (\E a \in Actors : acc.pc[a] = "wait")
    => acc.token \/ \E a \in Actors : acc.pc[a] = "lock"

NetDelivers == \A a \in Actors : (net.pc[a] = "asleep" /\ ~net.cur[a]) ~> net.pc[a] # "asleep"

\* Once the changes stop, the reader gets the latest state of every changed peer, unless the watch ends.
LnkDelivers ==
  <>[][\A a \in Actors : ~LnkChange(a)]_vars
    => \A a \in Actors : ~lnk.seen[a] ~> (lnk.seen[a] \/ lnk.pc = "ended")

SweepDelivers == ~swp.cur ~> swp.cur

AcceptDelivers ==
  \A a \in Actors :
    (acc.pc[a] = "wait" /\ (acc.closed \/ acc.taken < acc.opened))
      ~> (acc.pc[a] # "wait" \/ (~acc.closed /\ acc.taken = acc.opened))

----------------------------------------------------------------------------
\* Witnesses: each must be violated, which shows that the behaviour it names happens.

\* A write and its wake land between a request's read and its sleep.
NoWakeBeforeSleep ==
  [][~(\E a \in Actors : NetGo(a) /\ net.same[a] /\ net.closed[a] /\ ~net.cur[a] /\ ~net.owed)]_vars

\* A lease that ends before the armed deadline is written while the loop waits.
NoEarlierDeadline == [][~(\E a \in Actors : LeaseSet(a, 1) /\ lease.at = "wait" /\ lease.armed = 2)]_vars

\* A stream arrives while a signal is already pending, and its own signal is dropped.
NoPrefilledSignal == [][~(AccOpen /\ acc.token /\ acc'.opened > acc.opened)]_vars

\* An accept drains a signal before it locks.
NoPreLockDrain == [][~(\E a \in Actors : AccCall(a) /\ acc.token /\ ~acc'.token)]_vars

\* An accept that leaves a stream behind signals again.
NoResignal == [][~(\E a \in Actors : AccLock(a) /\ acc'.taken > acc.taken /\ acc'.token /\ ~acc.token)]_vars

\* A waiter is released by the closed channel.
NoClosedSignal == [][~(\E a \in Actors : AccWake(a) /\ acc.closed /\ acc'.pc[a] = "lock")]_vars
=============================================================================
