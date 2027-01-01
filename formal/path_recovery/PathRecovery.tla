---------------------------- MODULE PathRecovery ----------------------------
\* Two peers, each with one endpoint for the other, recovering a direct path
\* under DirectPathRecovery. What an endpoint does at each step is not restated
\* here: it is looked up in path_recovery_table, which a Go test generates from
\* the endpoint code. README.md records the abstraction and its bounds.
EXTENDS Naturals, FiniteSets, TLC, path_recovery_table

CONSTANTS
  Peers,        \* two peers
  Deadline,     \* ticks after the network heals by which both paths are direct
  WithRestart,  \* a peer may restart
  WithToggle,   \* a peer's probing may be switched off and on
  WatchStale    \* staleRan also marks where a current callback would ping

ASSUME Cardinality(Peers) = 2

Other(p) == CHOOSE q \in Peers : q # p

VARIABLES
  knows,     \* p pings q's current address
  best,      \* p's best address: none, q's current one, or an old one of q
  win,       \* p's silence window: none, fresh, quiet, or due (past its end)
  stun,      \* the address p advertises is its current one
  cmmRecent, \* p sent a CallMeMaybe too recently to repeat it
  probe,     \* p may probe q
  armed,     \* probe timers of p that are running and not stopped
  out,       \* the disco exchange p started and that is in flight
  cmm,       \* the address a CallMeMaybe of p in flight lists
  healed,    \* no, yes, or lost: yes, from a state where neither knew the other
  ticks,     \* ticks since the network healed, up to Deadline
  owed,      \* p's probe timer has not fired in this tick
  staleRan,  \* ghost: a replaced timer callback did something
  unproven   \* ghost: a pong of an earlier episode did something, or a path
             \* is trusted without a reply

vars == <<knows, best, win, stun, cmmRecent, probe, armed, out, cmm,
          healed, ticks, owed, staleRan, unproven>>

-----------------------------------------------------------------------------
\* The tables. Each is total over its inputs, so no step is silently missing.

AllPaths == {"none", "closed", "due", "live", "silent"}
FourPaths == {"none", "closed", "due", "live"}
CmmAges == {"never", "recent", "old"}

Total(rows, inputs) ==
  /\ {r[1] : r \in rows} = inputs
  /\ Cardinality(rows) = Cardinality(inputs)

ASSUME Total(TickRows, BOOLEAN \X BOOLEAN \X FourPaths \X CmmAges)
ASSUME Total(ExpiryRows, BOOLEAN \X BOOLEAN)
ASSUME Total(PongRows, BOOLEAN \X BOOLEAN \X AllPaths \X {"best", "other"} \X BOOLEAN)
ASSUME Total(PingRows, {"best", "other", "new"} \X BOOLEAN \X AllPaths \X BOOLEAN)
ASSUME Total(CallRows, {"known", "new"} \X BOOLEAN \X FourPaths \X BOOLEAN)
ASSUME Total(EligibilityRows, BOOLEAN \X BOOLEAN \X {"none", "live"})
ASSUME Total(DiscoRows, {<<path>> : path \in FourPaths})

\* The callback of a stopped or replaced timer may already have fired and be
\* waiting for the endpoint, so only a raised generation makes it do nothing.
\* StaleTimer rests on this.
Retires(rows) ==
  \A r \in rows : r[2].timer \in {"stopped", "replaced"} => r[2].bumped

ASSUME Retires(TickRows)
ASSUME Retires(ExpiryRows)
ASSUME Retires(PongRows)
ASSUME Retires(PingRows)
ASSUME Retires(CallRows)
ASSUME Retires(EligibilityRows)

\* A CallMeMaybe sent long ago and none at all look the same to a probe tick,
\* so the model keeps only whether one is recent.
ASSUME \A r \in TickRows :
  r[1][4] = "old" => <<<<r[1][1], r[1][2], r[1][3], "never">>, r[2]>> \in TickRows

\* A table as a function of its inputs, which TLC builds once.
Lookup(rows) == [i \in {r[1] : r \in rows} |-> (CHOOSE r \in rows : r[1] = i)[2]]

TickOf == Lookup(TickRows)
ExpiryOf == Lookup(ExpiryRows)
PongOf == Lookup(PongRows)
PingOf == Lookup(PingRows)
CallOf == Lookup(CallRows)
EligibilityOf == Lookup(EligibilityRows)
DiscoOf == Lookup(DiscoRows)

-----------------------------------------------------------------------------
\* What a state looks like to the table.

Trusted(p) == win[p] \in {"fresh", "quiet"}

PathOf(p) ==
  IF best[p] = "none" THEN "none"
  ELSE CASE win[p] = "none" -> "closed"
         [] win[p] = "due" -> "due"
         [] win[p] = "fresh" -> "live"
         [] win[p] = "quiet" -> "silent"

FourPathOf(p) == IF PathOf(p) = "silent" THEN "live" ELSE PathOf(p)

CmmOf(p) == IF cmmRecent[p] THEN "recent" ELSE "never"

\* The endpoint holds a probe timer. One that fired and whose callback waits
\* for the lock is still held: every row treats it as running.
Held(p) == armed[p] > 0

\* The number of running timers after a row's effect on the timer it held.
Timers(n, change) ==
  CASE change \in {"none", "same"} -> n
    [] change = "replaced" -> IF n = 0 THEN 1 ELSE n
    [] change \in {"armed", "leaked"} -> IF n < 2 THEN n + 1 ELSE 2
    [] change = "stopped" -> IF n = 0 THEN 0 ELSE n - 1

\* Whether a set of pings reaches q's current address. pingBest is a ping to
\* the best address, pingRest one to every other candidate.
Reaches(p, known, pingBest, pingRest) ==
  \/ best[p] = "cur" /\ pingBest
  \/ best[p] = "old" /\ known /\ pingRest
  \/ best[p] = "none" /\ known /\ pingBest /\ pingRest

\* The exchange slot after p sends: one exchange per direction is followed, and
\* a ping of the current episode supersedes a reply that no longer counts.
Send(slot, reach) ==
  IF reach /\ slot \in {"none", "pingS", "pongOld"} THEN "ping" ELSE slot

\* A slot once everything sent before now is too old to renew a window.
Aged(slot) ==
  CASE slot = "ping" -> "pingS"
    [] slot \in {"pong", "pongOld"} -> "none"
    [] OTHER -> slot

\* A CallMeMaybe p sends: one already listing the current address stays.
Call(p) == IF stun[p] \/ cmm[p] = "cur" THEN "cur" ELSE "old"

-----------------------------------------------------------------------------

Init ==
  /\ knows = [p \in Peers |-> TRUE]
  /\ best = [p \in Peers |-> "none"]
  /\ win = [p \in Peers |-> "none"]
  /\ stun = [p \in Peers |-> TRUE]
  /\ cmmRecent = [p \in Peers |-> FALSE]
  /\ probe = [p \in Peers |-> TRUE]
  /\ armed = [p \in Peers |-> 1]
  /\ out = [p \in Peers |-> "none"]
  /\ cmm = [p \in Peers |-> "none"]
  /\ healed = "no"
  /\ ticks = 0
  /\ owed = [p \in Peers |-> FALSE]
  /\ staleRan = FALSE
  /\ unproven = FALSE

-----------------------------------------------------------------------------
\* Timers.

\* p's probe timer fires and its callback runs.
RunTimer(p) ==
  /\ armed[p] > 0
  /\ LET r == TickOf[<<FALSE, probe[p], FourPathOf(p), CmmOf(p)>>]
         reach == Reaches(p, knows[p], r.pingBest, r.pingOther)
     IN
       /\ armed' = [armed EXCEPT ![p] = Timers(@ - 1, r.timer)]
       /\ out' = [out EXCEPT ![p] = Send(@, reach)]
       /\ cmm' = IF r.cmm THEN [cmm EXCEPT ![p] = Call(p)] ELSE cmm
       /\ cmmRecent' = IF r.cmm THEN [cmmRecent EXCEPT ![p] = TRUE] ELSE cmmRecent
       /\ owed' = [owed EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<knows, best, win, stun, probe, healed, ticks, staleRan, unproven>>

\* A callback that a later arm or stop replaced runs. It may do so at any time,
\* so the model keeps none pending: InvSingleActiveTimer fails if it does
\* anything.
StaleTimer(p) ==
  /\ LET r == TickOf[<<TRUE, probe[p], FourPathOf(p), CmmOf(p)>>]
         current == TickOf[<<FALSE, probe[p], FourPathOf(p), CmmOf(p)>>]
         reach == Reaches(p, knows[p], r.pingBest, r.pingOther)
         acted == r.pingBest \/ r.pingOther \/ r.cmm \/ r.bumped
                  \/ r.timer \notin {"none", "same"}
     IN
       /\ armed' = [armed EXCEPT ![p] = Timers(@, r.timer)]
       /\ out' = [out EXCEPT ![p] = Send(@, reach)]
       /\ cmm' = IF r.cmm THEN [cmm EXCEPT ![p] = Call(p)] ELSE cmm
       /\ cmmRecent' = IF r.cmm THEN [cmmRecent EXCEPT ![p] = TRUE] ELSE cmmRecent
       /\ staleRan' = (staleRan \/ acted \/ (WatchStale /\ current.pingBest))
  /\ UNCHANGED <<knows, best, win, stun, probe, healed, ticks, owed, unproven>>

Expire(p) ==
  /\ win[p] = "due"
  /\ LET r == ExpiryOf[<<FALSE, probe[p]>>]
         reach == Reaches(p, knows[p], r.pingBest, r.pingOther)
     IN
       /\ win' = [win EXCEPT ![p] = "none"]
       /\ unproven' = (unproven \/ ~r.ended)
       /\ armed' = [armed EXCEPT ![p] = Timers(@, r.timer)]
       /\ out' = [out EXCEPT ![p] = Send(@, reach)]
  /\ UNCHANGED <<knows, best, stun, cmmRecent, probe, cmm, healed, ticks, owed, staleRan>>

\* The callback of a window that a later reply replaced.
StaleExpire(p) ==
  /\ Trusted(p)
  /\ LET r == ExpiryOf[<<TRUE, probe[p]>>]
         reach == Reaches(p, knows[p], r.pingBest, r.pingOther)
     IN
       /\ win' = IF r.ended THEN [win EXCEPT ![p] = "none"] ELSE win
       /\ staleRan' = (staleRan \/ r.ended \/ r.pingBest \/ r.pingOther)
       /\ armed' = [armed EXCEPT ![p] = Timers(@, r.timer)]
       /\ out' = [out EXCEPT ![p] = Send(@, reach)]
  /\ UNCHANGED <<knows, best, stun, cmmRecent, probe, cmm, healed, ticks, owed, unproven>>

-----------------------------------------------------------------------------
\* Messages.

\* q receives p's ping and answers it.
DeliverPing(p) ==
  /\ out[p] \in {"ping", "pingS"}
  /\ \E backed \in BOOLEAN :
       LET q == Other(p)
           from == IF best[q] = "cur" THEN "best" ELSE IF knows[q] THEN "other" ELSE "new"
           r == PingOf[<<from, probe[q], PathOf(q), backed>>]
           reach == r.pingFrom \/ (best[q] = "cur" /\ r.pingBest)
           reply == IF out[p] = "ping" THEN "pong" ELSE "none"
       IN
         /\ knows' = [knows EXCEPT ![q] = @ \/ r.learned]
         /\ armed' = [armed EXCEPT ![q] = Timers(@, r.timer)]
         /\ out' = [out EXCEPT ![p] = reply, ![q] = Send(@, reach)]
  /\ UNCHANGED <<best, win, stun, cmmRecent, probe, cmm, healed, ticks, owed, staleRan, unproven>>

DeliverPong(p) ==
  /\ out[p] \in {"pong", "pongOld"}
  /\ \E backed \in BOOLEAN :
       LET pinged == IF out[p] = "pongOld" THEN "old" ELSE "cur"
           from == IF best[p] = pinged THEN "best" ELSE "other"
           r == PongOf[<<FALSE, probe[p], PathOf(p), from, backed>>]
       IN
         /\ best' = IF r.switched THEN [best EXCEPT ![p] = pinged] ELSE best
         /\ win' = IF r.renewed THEN [win EXCEPT ![p] = "fresh"]
                   ELSE IF ~r.trusted /\ Trusted(p) THEN [win EXCEPT ![p] = "none"]
                   ELSE win
         /\ unproven' = (unproven \/ (r.trusted /\ ~r.renewed /\ ~Trusted(p)))
         /\ armed' = [armed EXCEPT ![p] = Timers(@, r.timer)]
  /\ out' = [out EXCEPT ![p] = "none"]
  /\ UNCHANGED <<knows, stun, cmmRecent, probe, cmm, healed, ticks, owed, staleRan>>

\* A reply from an equally good address takes over from a quiet best one only if
\* its ping left after the path went silent and, with DirectPathProgress set,
\* once the callback has answered. The table's row is the switch; this is the
\* reply left unused.
LeaveAlternate(p) ==
  /\ out[p] \in {"pong", "pongOld"}
  /\ PathOf(p) = "silent"
  /\ best[p] # IF out[p] = "pongOld" THEN "old" ELSE "cur"
  /\ out' = [out EXCEPT ![p] = "none"]
  /\ UNCHANGED <<knows, best, win, stun, cmmRecent, probe, armed, cmm, healed,
                 ticks, owed, staleRan, unproven>>

\* A pong to a ping of an earlier episode reaches p. Like a replaced callback it
\* may do so at any time, so the model keeps none in flight:
\* InvDirectHasTrustedPong fails if it changes anything.
StalePong(p) ==
  /\ unproven' = (unproven \/
       \E from \in {"best", "other"}, backed \in BOOLEAN :
         LET r == PongOf[<<TRUE, probe[p], PathOf(p), from, backed>>]
         IN r.switched \/ r.renewed \/ r.bumped
              \/ r.timer \notin {"none", "same"} \/ r.trusted # Trusted(p))
  /\ UNCHANGED <<knows, best, win, stun, cmmRecent, probe, armed, out, cmm, healed,
                 ticks, owed, staleRan>>

\* q receives p's CallMeMaybe.
Handle(p) ==
  \E backed \in BOOLEAN :
    LET q == Other(p)
        current == cmm[p] = "cur"
        listed == IF current /\ ~knows[q] /\ best[q] # "cur" THEN "new" ELSE "known"
        r == CallOf[<<listed, probe[q], FourPathOf(q), backed>>]
        known == knows[q] \/ current
        reach == \/ best[q] = "cur" /\ r.pingBest
                 \/ best[q] # "cur" /\ known /\ r.pingListed /\ r.pingOther
    IN
      /\ knows' = [knows EXCEPT ![q] = known]
      /\ armed' = [armed EXCEPT ![q] = Timers(@, r.timer)]
      /\ out' = [out EXCEPT ![q] = Send(@, reach)]

DeliverCallMeMaybe(p) ==
  /\ cmm[p] # "none"
  /\ Handle(p)
  /\ cmm' = [cmm EXCEPT ![p] = "none"]
  /\ UNCHANGED <<best, win, stun, cmmRecent, probe, healed, ticks, owed, staleRan, unproven>>

DuplicateCallMeMaybe(p) ==
  /\ healed = "no"
  /\ cmm[p] # "none"
  /\ Handle(p)
  /\ UNCHANGED <<cmm, best, win, stun, cmmRecent, probe, healed, ticks, owed, staleRan, unproven>>

\* A firewall or a lost packet drops a ping or its reply.
LoseExchange(p) ==
  /\ healed = "no"
  /\ out[p] # "none"
  /\ out' = [out EXCEPT ![p] = "none"]
  /\ UNCHANGED <<knows, best, win, stun, cmmRecent, probe, armed, cmm, healed,
                 ticks, owed, staleRan, unproven>>

\* The signaling path is down.
LoseCallMeMaybe(p) ==
  /\ healed = "no"
  /\ cmm[p] # "none"
  /\ cmm' = [cmm EXCEPT ![p] = "none"]
  /\ UNCHANGED <<knows, best, win, stun, cmmRecent, probe, armed, out, healed,
                 ticks, owed, staleRan, unproven>>

-----------------------------------------------------------------------------
\* The network and the peers.

\* p's NAT mapping moves and nothing tells either peer. What was addressed to
\* the old mapping is lost.
NatRebind(p) ==
  /\ healed = "no"
  /\ LET q == Other(p) IN
       /\ stun' = [stun EXCEPT ![p] = FALSE]
       /\ knows' = [knows EXCEPT ![q] = FALSE]
       /\ best' = [best EXCEPT ![q] = IF @ = "cur" THEN "old" ELSE @]
       /\ out' = [out EXCEPT
            ![p] = "none",
            ![q] = IF @ \in {"pong", "pongOld"} THEN "pongOld" ELSE "none"]
       /\ cmm' = [cmm EXCEPT ![p] = IF @ = "cur" THEN "old" ELSE @]
  /\ UNCHANGED <<win, cmmRecent, probe, armed, healed, ticks, owed, staleRan, unproven>>

\* p learns its current mapping again.
Restun(p) ==
  /\ ~stun[p]
  /\ stun' = [stun EXCEPT ![p] = TRUE]
  /\ UNCHANGED <<knows, best, win, cmmRecent, probe, armed, out, cmm, healed,
                 ticks, owed, staleRan, unproven>>

\* p restarts with a new disco key, which reaches q with the restart. p starts
\* over; q drops what it trusted and sent under the old key.
Restart(p) ==
  /\ WithRestart
  /\ healed = "no"
  /\ LET q == Other(p)
         r == DiscoOf[<<FourPathOf(q)>>]
     IN
       /\ knows' = [knows EXCEPT ![p] = FALSE]
       /\ best' = [best EXCEPT ![p] = "none"]
       /\ win' = [win EXCEPT ![p] = "none", ![q] = IF r.closed THEN "none" ELSE @]
       /\ unproven' = (unproven \/ (Trusted(q) /\ ~r.closed))
       /\ stun' = [stun EXCEPT ![p] = TRUE]
       /\ cmmRecent' = [cmmRecent EXCEPT ![p] = FALSE,
                                         ![q] = IF r.cmmReset THEN FALSE ELSE @]
       /\ probe' = [probe EXCEPT ![p] = TRUE]
       /\ armed' = [armed EXCEPT ![p] = 1]
       /\ out' = [out EXCEPT
            ![p] = "none",
            ![q] = IF r.dropped THEN "none" ELSE IF r.freshNow THEN Aged(@) ELSE @]
       /\ cmm' = [x \in Peers |-> "none"]
  /\ UNCHANGED <<healed, ticks, owed, staleRan>>

SetProbing(p, disable) ==
  LET r == EligibilityOf[<<disable, Held(p), IF Trusted(p) THEN "live" ELSE "none">>] IN
    /\ probe' = [probe EXCEPT ![p] = ~disable]
    /\ armed' = [armed EXCEPT ![p] = Timers(@, r.timer)]
    /\ UNCHANGED <<knows, best, win, stun, cmmRecent, out, cmm, healed, ticks, owed,
                   staleRan, unproven>>

DisableProbing(p) ==
  /\ WithToggle
  /\ healed = "no"
  /\ probe[p]
  /\ SetProbing(p, TRUE)

EnableProbing(p) ==
  /\ WithToggle
  /\ ~probe[p]
  /\ SetProbing(p, FALSE)

\* The faults stop, for good. It costs nothing and can follow any of them.
Heal ==
  /\ healed = "no"
  /\ \A p \in Peers : probe[p]
  /\ healed' = IF \A p \in Peers : ~knows[p] /\ best[p] # "cur" THEN "lost" ELSE "yes"
  /\ owed' = [p \in Peers |-> TRUE]
  /\ UNCHANGED <<knows, best, win, stun, cmmRecent, probe, armed, out, cmm,
                 ticks, staleRan, unproven>>

\* Time passes: a window goes quiet and then ends, and a CallMeMaybe grows old
\* enough to be repeated. Once healed, it waits for every delivery and expiry,
\* for a fresh mapping, and for each probe timer to have fired.
Tick ==
  /\ IF healed = "no" THEN TRUE
     ELSE /\ ticks < Deadline
          /\ \A p \in Peers :
               /\ out[p] = "none"
               /\ cmm[p] = "none"
               /\ win[p] # "due"
               /\ stun[p]
               /\ ~owed[p]
  /\ win' = [p \in Peers |->
       CASE win[p] = "fresh" -> "quiet"
         [] win[p] = "quiet" -> "due"
         [] OTHER -> win[p]]
  /\ out' = [p \in Peers |-> IF win[p] = "quiet" THEN Aged(out[p]) ELSE out[p]]
  /\ cmmRecent' = [p \in Peers |-> FALSE]
  /\ ticks' = IF healed = "no" THEN ticks ELSE ticks + 1
  /\ owed' = IF healed = "no" THEN owed ELSE [p \in Peers |-> TRUE]
  /\ UNCHANGED <<knows, best, stun, probe, armed, cmm, healed, staleRan, unproven>>

-----------------------------------------------------------------------------

Next ==
  \/ \E p \in Peers : RunTimer(p)
  \/ \E p \in Peers : StaleTimer(p)
  \/ \E p \in Peers : Expire(p)
  \/ \E p \in Peers : StaleExpire(p)
  \/ \E p \in Peers : DeliverPing(p)
  \/ \E p \in Peers : DeliverPong(p)
  \/ \E p \in Peers : LeaveAlternate(p)
  \/ \E p \in Peers : StalePong(p)
  \/ \E p \in Peers : DeliverCallMeMaybe(p)
  \/ \E p \in Peers : DuplicateCallMeMaybe(p)
  \/ \E p \in Peers : LoseExchange(p)
  \/ \E p \in Peers : LoseCallMeMaybe(p)
  \/ \E p \in Peers : NatRebind(p)
  \/ \E p \in Peers : Restun(p)
  \/ \E p \in Peers : Restart(p)
  \/ \E p \in Peers : DisableProbing(p)
  \/ \E p \in Peers : EnableProbing(p)
  \/ Heal
  \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Properties.

TypeOK ==
  /\ knows \in [Peers -> BOOLEAN]
  /\ best \in [Peers -> {"none", "cur", "old"}]
  /\ win \in [Peers -> {"none", "fresh", "quiet", "due"}]
  /\ stun \in [Peers -> BOOLEAN]
  /\ cmmRecent \in [Peers -> BOOLEAN]
  /\ probe \in [Peers -> BOOLEAN]
  /\ armed \in [Peers -> 0..2]
  /\ out \in [Peers -> {"none", "ping", "pingS", "pong", "pongOld"}]
  /\ cmm \in [Peers -> {"none", "cur", "old"}]
  /\ healed \in {"no", "yes", "lost"}
  /\ ticks \in 0..Deadline
  /\ owed \in [Peers -> BOOLEAN]

\* A peer never has two probe timers, and a replaced callback does nothing.
InvSingleActiveTimer == ~staleRan /\ \A p \in Peers : armed[p] <= 1

\* A peer that may be probed always has a probe timer on the way.
InvProbedHasTimer == \A p \in Peers : probe[p] => Held(p)

\* A path is trusted only on a reply to a ping of the current episode, and a
\* reply of an earlier one changes nothing.
InvDirectHasTrustedPong == ~unproven

Direct(p) == best[p] = "cur" /\ Trusted(p)

InvRecoveryBound == (healed # "no" /\ ticks = Deadline) => \A p \in Peers : Direct(p)

-----------------------------------------------------------------------------
\* Witnesses: each is expected to be violated, which shows the state is reached.

NoSilentNatMove == ~\E p \in Peers : best[p] = "old" /\ Trusted(p)

\* Its configuration sets WatchStale, so it is violated when a replaced callback
\* runs where a current one would ping.
NoStaleCallback == ~staleRan

NoRecoveryFromTotalLoss == ~(healed = "lost" /\ \A p \in Peers : Direct(p))

=============================================================================
