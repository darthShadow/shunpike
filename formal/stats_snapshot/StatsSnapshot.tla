---------------------------- MODULE StatsSnapshot ----------------------------
(***************************************************************************)
(* Three values of Conn.ConnectionStats that the run loop of a connection  *)
(* writes while any goroutine reads them:                                  *)
(*                                                                         *)
(*   the pair  when the newest acknowledged 1-RTT packet was sent and when *)
(*             its acknowledgment arrived, two words and a sequence count  *)
(*   the rate  the delivery rate, a pointer to a snapshot that never       *)
(*             changes                                                     *)
(*   the size  the datagram size, one word                                 *)
(*                                                                         *)
(* A step is one atomic load or store, with the private work of its        *)
(* goroutine joined to it. Go orders atomics sequentially consistently, so *)
(* every interleaving of these steps is an execution. The connection       *)
(* migrates once, from the old path to the new one.                        *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    Readers,     \* the goroutines that call ConnectionStats, once each unless Callers leaves one out
    Parts,       \* what a behavior is about: "pair" the pair, "rate" the rate and the size
    MaxPackets,  \* how many 1-RTT packets are sent
    Attempts     \* how often a call reads a pair that changes under it

ASSUME Parts # {} /\ Parts \subseteq {"pair", "rate"} /\ MaxPackets \in Nat \ {0} /\ Attempts \in Nat \ {0}

\* 0 stands for no path, no packet, a zero time and a nil pointer.
OldPath == 1
NewPath == 2
Paths == {OldPath, NewPath}
Packets == 1..MaxPackets
\* The readers that call in a behavior about p. EdgeEnum.cfg puts EdgeCallers in its place.
Callers(p) == Readers

VARIABLES
    part,         \* one of Parts, the same for the whole behavior
    \* The words that both sides touch.
    seq,          \* acked1RTTSeq
    sentAt,       \* acked1RTTSentAt, the number of the packet whose send time it holds
    recvAt,       \* acked1RTTRecvAt, the number of the packet whose acknowledgment time it holds
    rate,         \* DeliveryRate, the path of the sender that made the estimate
    size,         \* MTU, the path the size was set or probed on
    \* The run loop's own.
    pc,           \* the next store of a write that takes several
    writing,      \* what the pair is being set to
    path,         \* the path the connection sends on
    sentOn,       \* the path of each packet sent so far, by number
    unacked,      \* packets whose acknowledgment can still arrive
    tracked,      \* those of them that the handler still knows
    newest,       \* lastAcked1RTTSentAt
    probe,        \* the path of the size probe whose acknowledgment can still arrive
    probeTracked, \* the handler still knows that probe
    \* What the rules are stated against.
    published,    \* the pair of the last completed write
    settled,      \* NewPath once a migration has made its last store
    rd            \* the calls

writerVars == <<pc, writing, path, sentOn, unacked, tracked, newest, probe, probeTracked>>
sharedVars == <<seq, sentAt, recvAt, rate, size>>
vars == <<part, seq, sentAt, recvAt, rate, size, pc, writing, path, sentOn, unacked, tracked, newest, probe,
          probeTracked, published, settled, rd>>

NewCall == [step |-> "start", tries |-> 0, from |-> 0, seen |-> 0, sent |-> 0, recv |-> 0, want |-> 0,
            rate |-> 0, size |-> 0, gaveUp |-> FALSE]

Init ==
    /\ part \in Parts
    /\ seq = 0 /\ sentAt = 0 /\ recvAt = 0
    /\ rate = 0 /\ size = OldPath
    /\ pc = "idle" /\ writing = 0 /\ path = OldPath
    /\ sentOn = <<>> /\ unacked = {} /\ tracked = {} /\ newest = 0
    /\ probe = 0 /\ probeTracked = FALSE
    /\ published = 0 /\ settled = OldPath
    /\ rd = [i \in Readers |-> IF i \in Callers(part) THEN NewCall ELSE [NewCall EXCEPT !.step = "done"]]

-----------------------------------------------------------------------------
\* The run loop writes the pair.

\* An ack-eliciting 1-RTT packet goes out.
Send ==
    /\ part = "pair" /\ pc = "idle" /\ Len(sentOn) < MaxPackets
    /\ sentOn' = Append(sentOn, path)
    /\ unacked' = unacked \cup {Len(sentOn) + 1}
    /\ tracked' = tracked \cup {Len(sentOn) + 1}
    /\ UNCHANGED <<part, sharedVars, pc, writing, path, newest, probe, probeTracked, published, settled, rd>>

\* An acknowledgment of packet p arrives. It is published only for a packet the handler still knows that is newer
\* than the last one published, and then this step is also the first store of SetLastAcked1RTT.
AckPacket(p) ==
    /\ pc = "idle" /\ p \in unacked
    /\ unacked' = unacked \ {p}
    /\ tracked' = tracked \ {p}
    /\ IF p \in tracked /\ p > newest
       THEN newest' = p /\ writing' = p /\ seq' = seq + 1 /\ pc' = "sentAt"
       ELSE UNCHANGED <<newest, writing, seq, pc>>
    /\ UNCHANGED <<part, sentAt, recvAt, rate, size, path, sentOn, probe, probeTracked, published, settled, rd>>

StoreSentAt ==
    /\ pc = "sentAt" /\ sentAt' = writing /\ pc' = "recvAt"
    /\ UNCHANGED <<part, seq, recvAt, rate, size, writing, path, sentOn, unacked, tracked, newest, probe,
                   probeTracked, published, settled, rd>>

StoreRecvAt ==
    /\ pc = "recvAt" /\ recvAt' = writing /\ pc' = "seq"
    /\ UNCHANGED <<part, seq, sentAt, rate, size, writing, path, sentOn, unacked, tracked, newest, probe,
                   probeTracked, published, settled, rd>>

\* The closing store. Only the clear of a migration writes zero.
StoreSeq ==
    /\ pc = "seq" /\ seq' = seq + 1 /\ pc' = "idle"
    /\ published' = writing
    /\ settled' = IF writing = 0 THEN NewPath ELSE settled
    /\ UNCHANGED <<part, sentAt, recvAt, rate, size, writing, path, sentOn, unacked, tracked, newest, probe,
                   probeTracked, rd>>

-----------------------------------------------------------------------------
\* The run loop migrates: the handler forgets every packet of the old path, then the pair is cleared, the new
\* sender's missing estimate is published and the size starts again.

MigratedPath ==
    /\ pc = "idle" /\ path = OldPath
    /\ path' = NewPath
    /\ tracked' = {}
    /\ newest' = 0
    /\ probeTracked' = FALSE
    /\ pc' = IF part = "pair" THEN "clearPair" ELSE "clearRate"
    /\ UNCHANGED <<part, sharedVars, writing, sentOn, unacked, probe, published, settled, rd>>

\* The first store of ClearLastAcked1RTT. StoreSentAt, StoreRecvAt and StoreSeq make the rest.
ClearPair ==
    /\ pc = "clearPair" /\ writing' = 0 /\ seq' = seq + 1 /\ pc' = "sentAt"
    /\ UNCHANGED <<part, sentAt, recvAt, rate, size, path, sentOn, unacked, tracked, newest, probe, probeTracked,
                   published, settled, rd>>

ClearRate ==
    /\ pc = "clearRate" /\ rate' = 0 /\ pc' = "resetSize"
    /\ UNCHANGED <<part, seq, sentAt, recvAt, size, writing, path, sentOn, unacked, tracked, newest, probe,
                   probeTracked, published, settled, rd>>

ResetSize ==
    /\ pc = "resetSize" /\ size' = path /\ settled' = path /\ pc' = "idle"
    /\ UNCHANGED <<part, seq, sentAt, recvAt, rate, writing, path, sentOn, unacked, tracked, newest, probe,
                   probeTracked, published, rd>>

-----------------------------------------------------------------------------
\* The run loop writes the rate and the size.

\* The current sender has an estimate that differs from the published one.
PublishRate ==
    /\ part = "rate" /\ pc = "idle" /\ rate # path
    /\ rate' = path
    /\ UNCHANGED <<part, seq, sentAt, recvAt, size, writerVars, published, settled, rd>>

\* One probe is out at a time. A probe of an earlier path no longer counts, so another may go out.
SendProbe ==
    /\ part = "rate" /\ pc = "idle" /\ ~probeTracked
    /\ probe' = path /\ probeTracked' = TRUE
    /\ UNCHANGED <<part, sharedVars, pc, writing, path, sentOn, unacked, tracked, newest, published, settled, rd>>

AckProbe ==
    /\ pc = "idle" /\ probe # 0
    /\ size' = IF probeTracked THEN probe ELSE size
    /\ probe' = 0 /\ probeTracked' = FALSE
    /\ UNCHANGED <<part, seq, sentAt, recvAt, rate, pc, writing, path, sentOn, unacked, tracked, newest, published,
                   settled, rd>>

-----------------------------------------------------------------------------
\* A goroutine calls ConnectionStats. from is what settled was when the call made its first load.

\* The first load of an attempt of LastAcked1RTT.
LoadSeq(i) ==
    /\ part = "pair" /\ rd[i].step = "start"
    /\ rd' = [rd EXCEPT ![i].step = "sentAt", ![i].seen = seq, ![i].want = published,
                        ![i].from = IF rd[i].tries = 0 THEN settled ELSE @]
    /\ UNCHANGED <<part, sharedVars, writerVars, published, settled>>

LoadSentAt(i) ==
    /\ rd[i].step = "sentAt"
    /\ rd' = [rd EXCEPT ![i].step = "recvAt", ![i].sent = sentAt]
    /\ UNCHANGED <<part, sharedVars, writerVars, published, settled>>

LoadRecvAt(i) ==
    /\ rd[i].step = "recvAt"
    /\ rd' = [rd EXCEPT ![i].step = "check", ![i].recv = recvAt]
    /\ UNCHANGED <<part, sharedVars, writerVars, published, settled>>

\* The second load of seq, and the end of the attempt.
CheckSeq(i) ==
    /\ rd[i].step = "check"
    /\ rd' = [rd EXCEPT ![i] =
                IF @.seen % 2 = 0 /\ seq = @.seen
                THEN [@ EXCEPT !.step = "done", !.tries = 0, !.seen = 0]
                ELSE IF @.tries + 1 < Attempts
                THEN [NewCall EXCEPT !.tries = rd[i].tries + 1, !.from = rd[i].from]
                ELSE [NewCall EXCEPT !.step = "done", !.from = rd[i].from, !.gaveUp = TRUE]]
    /\ UNCHANGED <<part, sharedVars, writerVars, published, settled>>

\* A call loads the size, then the rate. A snapshot's fields are read from the pointer of that one load.
LoadSize(i) ==
    /\ part = "rate" /\ rd[i].step = "start"
    /\ rd' = [rd EXCEPT ![i].step = "rate", ![i].from = settled, ![i].size = size]
    /\ UNCHANGED <<part, sharedVars, writerVars, published, settled>>

LoadRate(i) ==
    /\ rd[i].step = "rate"
    /\ rd' = [rd EXCEPT ![i].step = "done", ![i].rate = rate]
    /\ UNCHANGED <<part, sharedVars, writerVars, published, settled>>

-----------------------------------------------------------------------------

\* Every packet is sent and acknowledged, the path has changed and every call has returned.
Finished ==
    /\ pc = "idle" /\ path = NewPath /\ Len(sentOn) = MaxPackets /\ unacked = {}
    /\ \A i \in Readers : rd[i].step = "done"
    /\ UNCHANGED vars

Next ==
    \/ Send
    \/ \E p \in Packets : AckPacket(p)
    \/ StoreSentAt
    \/ StoreRecvAt
    \/ StoreSeq
    \/ MigratedPath
    \/ ClearPair
    \/ ClearRate
    \/ ResetSize
    \/ PublishRate
    \/ SendProbe
    \/ AckProbe
    \/ \E i \in Readers : LoadSeq(i)
    \/ \E i \in Readers : LoadSentAt(i)
    \/ \E i \in Readers : LoadRecvAt(i)
    \/ \E i \in Readers : CheckSeq(i)
    \/ \E i \in Readers : LoadSize(i)
    \/ \E i \in Readers : LoadRate(i)
    \/ Finished

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------

Returned(i) == rd[i].step = "done"

TypeOK ==
    /\ seq \in 0..2 * (MaxPackets + 1)
    /\ {sentAt, recvAt, writing, newest, published} \subseteq 0..MaxPackets
    /\ rate \in Paths \cup {0} /\ size \in Paths /\ probe \in Paths \cup {0}
    /\ path \in Paths /\ settled \in Paths /\ probeTracked \in BOOLEAN
    /\ tracked \subseteq unacked /\ unacked \subseteq 1..Len(sentOn)
    /\ pc \in {"idle", "sentAt", "recvAt", "seq", "clearPair", "clearRate", "resetSize"}

\* The two times a call reports are those of the one write that was complete when its attempt began.
InvLastAckedPairCoherent ==
    \A i \in Readers : Returned(i) /\ ~rd[i].gaveUp => rd[i].sent = rd[i].want /\ rd[i].recv = rd[i].want

\* After a migration neither the published pair nor what a later call reports is of the old path.
InvLastAckedPairPostMigration ==
    /\ settled = NewPath /\ published # 0 => sentOn[published] = NewPath
    /\ \A i \in Readers : Returned(i) /\ rd[i].sent # 0 => sentOn[rd[i].sent] >= rd[i].from

InvDeliveryRatePostMigration ==
    /\ settled = NewPath => rate # OldPath
    /\ \A i \in Readers : Returned(i) /\ rd[i].rate # 0 => rd[i].rate >= rd[i].from

InvMTUPostMigration ==
    /\ settled = NewPath => size = NewPath
    /\ \A i \in Readers : Returned(i) => rd[i].size >= rd[i].from

-----------------------------------------------------------------------------
\* Each of these must be violated, so that the case it denies is known to be reached.

NoZeroGiveUp == \A i \in Readers : ~rd[i].gaveUp

NoOldRateHeldPastMigration == \A i \in Readers : ~(settled = NewPath /\ rd[i].rate = OldPath)

NoZeroRateAfterMigration == \A i \in Readers : ~(Returned(i) /\ rd[i].from = NewPath /\ rd[i].rate = 0)
=============================================================================
