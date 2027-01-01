---------------------------- MODULE RelayQueues ----------------------------
\* One relay region connection of the fork's magicsock: the policy check and the three queue attempts of sendAddr, the
\* discovery and data queues, and runDerpWriter, which takes from both and sends one packet at a time. README.md maps
\* each step to the code.
EXTENDS Naturals, Sequences, FiniteSets, relay_queues_table

CONSTANTS
  DataCap,   \* depth of the data queue (derpWriteQueueDepth)
  DiscoCap,  \* depth of the discovery queue (derpDiscoQueueDepth)
  MaxData,   \* data sends in a behavior, when Counting
  MaxDisco,  \* discovery sends in a behavior, when Counting
  Counting,  \* TRUE bounds the sends and keeps their accounts; FALSE lets senders go on for ever
  CanStall   \* whether the relay connection may stop taking writes for a while

VARIABLES
  pending,      \* the data packet the policy admitted that is not yet at its queue, or 0
  dataQ,        \* the data queue, oldest first, each packet <<"data", id>>
  discoQ,       \* the discovery queue, oldest first, each packet <<"disco", id>>
  held,         \* the packet the writer took and has not finished sending, or <<>>
  closed,       \* the Conn is closed
  stalled,      \* the relay takes no writes
  dataN,        \* data sends started
  discoN,       \* discovery sends started
  refused,      \* the data packets the policy refused
  queuedData,   \* the data packets RelayedDataSent was called for
  queuedDisco,  \* discovery messages that reached their queue
  metricQueued, \* metricSendDERPQueued: every packet a send put in a queue
  sent,         \* packets the relay connection took
  failed,       \* packets the relay connection refused
  evicted,      \* packets a send dropped from a full queue
  refilled      \* packets that waiting senders put into a queue while a send dropped from it

vars == <<pending, dataQ, discoQ, held, closed, stalled, dataN, discoN, refused, queuedData, queuedDisco,
          metricQueued, sent, failed, evicted, refilled>>

Kinds == {"data", "disco"}
Policies == {"unset", "allow", "refuse"}
Conds == {"empty", "room", "full", "contended", "closed", "closing"}

Relayed(kind) == IF kind = "data" THEN 1 ELSE 0

\* What one call of sendAddr does: <<sent, error, the counters that move, the packets it drops from the front of the
\* queue, queues the new packet, calls of RelayedDataSent>>. "contended" is a full queue on which three other senders
\* wait, so that each drop lets one of them in; "closed" a region with no writer, and "closing" a Conn that ends between
\* the lookup of the writer and the attempts.
SendRule(kind, policy, cond) ==
  IF kind = "data" /\ policy = "refuse" THEN <<FALSE, "none", "suppressed", 0, FALSE, 0>>
  ELSE CASE cond \in {"empty", "room"} -> <<TRUE, "none", "queued", 0, TRUE, Relayed(kind)>>
         [] cond = "full" -> <<TRUE, "none", "evicted+queued", 1, TRUE, Relayed(kind)>>
         [] cond = "contended" -> <<FALSE, "queue-full", "evicted*3+gave-up", 3, FALSE, 0>>
         [] cond = "closed" -> <<FALSE, "none", "no-writer", 0, FALSE, 0>>
         [] cond = "closing" -> <<FALSE, "conn-closed", "conn-closed", 0, FALSE, 0>>

\* The table holds what the code does for every kind, policy and queue condition.
ASSUME TableIsTotal ==
  /\ Cardinality(Rows) = 36
  /\ {row[1] : row \in Rows} = {<<k, p, c>> : k \in Kinds, p \in Policies, c \in Conds}
ASSUME TableIsRule == \A row \in Rows : row[2] = SendRule(row[1][1], row[1][2], row[1][3])

Queues == [data |-> dataQ, disco |-> discoQ]
Depth(kind) == IF kind = "data" THEN DataCap ELSE DiscoCap

Cond(kind, contended) ==
  IF closed THEN "closed"
  ELSE IF contended THEN "contended"
  ELSE IF Len(Queues[kind]) = Depth(kind) THEN "full"
  ELSE IF Queues[kind] = <<>> THEN "empty" ELSE "room"

Outcome(kind, contended) == SendRule(kind, "allow", Cond(kind, contended))[3]

\* The packets of the senders that wait on a contended queue, in the order they wait. Their ids are apart from those of
\* the sends.
Waiting(kind) == <<<<kind, 101>>, <<kind, 102>>, <<kind, 103>>>>

\* The ids of kind that a queue, the writer or the admitted send holds.
Live(kind) ==
  {Queues[kind][i][2] : i \in 1..Len(Queues[kind])}
    \cup (IF held # <<>> /\ held[1] = kind THEN {held[2]} ELSE {})
    \cup (IF kind = "data" /\ pending # 0 THEN {pending} ELSE {})

\* A counted send has the next number. Without counts a send takes the lowest free one, so the states stay finite.
NextId(kind, made) ==
  IF Counting THEN made + 1
  ELSE CHOOSE i \in 1..(Depth(kind) + 3) : i \notin Live(kind) /\ \A j \in 1..(i - 1) : j \in Live(kind)

More(made, max) == ~Counting \/ made < max

Init ==
  /\ pending = 0 /\ dataQ = <<>> /\ discoQ = <<>> /\ held = <<>>
  /\ closed = FALSE /\ stalled = FALSE
  /\ dataN = 0 /\ discoN = 0 /\ refused = {} /\ queuedData = {} /\ queuedDisco = 0
  /\ metricQueued = 0 /\ sent = 0 /\ failed = 0 /\ evicted = 0 /\ refilled = 0

\* The policy admits a data packet. Its answer holds for the attempts that follow, whatever the policy says later.
SamplePolicyAdmit ==
  /\ pending = 0
  /\ More(dataN, MaxData)
  /\ pending' = NextId("data", dataN)
  /\ dataN' = IF Counting THEN dataN + 1 ELSE dataN
  /\ UNCHANGED <<dataQ, discoQ, held, closed, stalled, discoN, refused, queuedData, queuedDisco, metricQueued, sent,
                 failed, evicted, refilled>>

SamplePolicyRefuse ==
  /\ More(dataN, MaxData)
  /\ dataN' = IF Counting THEN dataN + 1 ELSE dataN
  /\ refused' = IF Counting THEN refused \cup {dataN + 1} ELSE refused
  /\ UNCHANGED <<pending, dataQ, discoQ, held, closed, stalled, discoN, queuedData, queuedDisco, metricQueued, sent,
                 failed, evicted, refilled>>

\* The attempts of sendAddr for the packet of kind numbered id. A full queue drops its own oldest. On a contended queue
\* each drop lets the next waiting sender in behind the last packet, so the send gives up with the queue still full.
Offer(kind, id, contended) ==
  LET r == SendRule(kind, "allow", Cond(kind, contended))
      joined == IF contended THEN Waiting(kind) ELSE <<>>
      all == Queues[kind] \o joined \o (IF r[5] THEN <<<<kind, id>>>> ELSE <<>>)
      after == [Queues EXCEPT ![kind] = SubSeq(all, r[4] + 1, Len(all))]
  IN /\ contended => ~closed /\ Len(Queues[kind]) = Depth(kind)
     /\ dataQ' = after["data"]
     /\ discoQ' = after["disco"]
     /\ metricQueued' = IF Counting /\ r[5] THEN metricQueued + 1 ELSE metricQueued
     /\ evicted' = IF Counting THEN evicted + r[4] ELSE evicted
     /\ refilled' = IF Counting THEN refilled + Len(joined) ELSE refilled

EnqueueData(contended) ==
  /\ pending # 0
  /\ Offer("data", pending, contended)
  /\ queuedData' = IF Counting /\ SendRule("data", "allow", Cond("data", contended))[6] = 1
                   THEN queuedData \cup {pending} ELSE queuedData
  /\ pending' = 0
  /\ UNCHANGED <<held, closed, stalled, dataN, discoN, refused, queuedDisco, sent, failed>>

EnqueueDisco(contended) ==
  /\ More(discoN, MaxDisco)
  /\ Offer("disco", NextId("disco", discoN), contended)
  /\ discoN' = IF Counting THEN discoN + 1 ELSE discoN
  /\ queuedDisco' = IF Counting /\ SendRule("disco", "allow", Cond("disco", contended))[5]
                    THEN queuedDisco + 1 ELSE queuedDisco
  /\ UNCHANGED <<pending, held, closed, stalled, dataN, refused, queuedData, sent, failed>>

\* The writer may still take and send what is queued after the Conn closes: its select picks at random between the
\* queues and the end of its context.
WriterDequeueDisco ==
  /\ held = <<>>
  /\ discoQ # <<>>
  /\ held' = Head(discoQ)
  /\ discoQ' = Tail(discoQ)
  /\ UNCHANGED <<pending, dataQ, closed, stalled, dataN, discoN, refused, queuedData, queuedDisco, metricQueued, sent,
                 failed, evicted, refilled>>

WriterDequeueData ==
  /\ held = <<>>
  /\ dataQ # <<>>
  /\ held' = Head(dataQ)
  /\ dataQ' = Tail(dataQ)
  /\ UNCHANGED <<pending, discoQ, closed, stalled, dataN, discoN, refused, queuedData, queuedDisco, metricQueued, sent,
                 failed, evicted, refilled>>

RelaySendOK ==
  /\ held # <<>>
  /\ ~stalled
  /\ held' = <<>>
  /\ sent' = IF Counting THEN sent + 1 ELSE sent
  /\ UNCHANGED <<pending, dataQ, discoQ, closed, stalled, dataN, discoN, refused, queuedData, queuedDisco,
                 metricQueued, failed, evicted, refilled>>

RelaySendFail ==
  /\ held # <<>>
  /\ ~stalled
  /\ held' = <<>>
  /\ failed' = IF Counting THEN failed + 1 ELSE failed
  /\ UNCHANGED <<pending, dataQ, discoQ, closed, stalled, dataN, discoN, refused, queuedData, queuedDisco,
                 metricQueued, sent, evicted, refilled>>

ToggleStall ==
  /\ CanStall
  /\ stalled' = ~stalled
  /\ UNCHANGED <<pending, dataQ, discoQ, held, closed, dataN, discoN, refused, queuedData, queuedDisco, metricQueued,
                 sent, failed, evicted, refilled>>

Close ==
  /\ ~closed
  /\ closed' = TRUE
  /\ UNCHANGED <<pending, dataQ, discoQ, held, stalled, dataN, discoN, refused, queuedData, queuedDisco, metricQueued,
                 sent, failed, evicted, refilled>>

\* Every counted send has been made and nothing waits.
Terminal ==
  /\ Counting
  /\ dataN = MaxData /\ discoN = MaxDisco
  /\ pending = 0 /\ dataQ = <<>> /\ discoQ = <<>> /\ held = <<>>
  /\ UNCHANGED vars

Next ==
  \/ SamplePolicyAdmit
  \/ SamplePolicyRefuse
  \/ \E contended \in BOOLEAN : EnqueueData(contended)
  \/ \E contended \in BOOLEAN : EnqueueDisco(contended)
  \/ WriterDequeueDisco
  \/ WriterDequeueData
  \/ RelaySendOK
  \/ RelaySendFail
  \/ ToggleStall
  \/ Close
  \/ Terminal

Spec == Init /\ [][Next]_vars

\* The relay does not stay stalled. The writer's select, which picks at random among the ready queues, does not pass
\* over one for ever, and a send the relay can take does not wait for ever.
RelayRecovers == stalled /\ ToggleStall
FairSpec ==
  /\ Spec
  /\ SF_vars(WriterDequeueDisco)
  /\ SF_vars(WriterDequeueData)
  /\ SF_vars(RelaySendOK \/ RelaySendFail)
  /\ WF_vars(RelayRecovers)

TypeOK ==
  /\ Len(dataQ) <= DataCap /\ Len(discoQ) <= DiscoCap
  /\ held = <<>> \/ held[1] \in Kinds
  /\ pending \in Nat
  /\ closed \in BOOLEAN /\ stalled \in BOOLEAN
  /\ dataN \in 0..MaxData /\ discoN \in 0..MaxDisco

\* A refused data packet reaches no queue, and only queued packets are counted as queued.
InvRefusedNeverQueued ==
  /\ refused \cap queuedData = {}
  /\ \A i \in 1..Len(dataQ) : dataQ[i][2] \notin refused
  /\ held # <<>> /\ held[1] = "data" => held[2] \notin refused
  /\ Counting => metricQueued = Cardinality(queuedData) + queuedDisco

\* Each queue holds only packets of its own kind.
InvQueueIsolation ==
  /\ \A i \in 1..Len(dataQ) : dataQ[i][1] = "data"
  /\ \A i \in 1..Len(discoQ) : discoQ[i][1] = "disco"

\* An enqueue leaves the queue of the other kind as it was.
EnqueueKeepsOtherQueue ==
  [][/\ (\E contended \in BOOLEAN : EnqueueData(contended)) => discoQ' = discoQ
     /\ (\E contended \in BOOLEAN : EnqueueDisco(contended)) => dataQ' = dataQ]_vars

\* Every packet a queue took, from a send or from a waiting sender, is still queued, with the writer, sent, failed or
\* dropped by a send.
InvConservation ==
  Counting => metricQueued + refilled =
    Len(discoQ) + Len(dataQ) + (IF held = <<>> THEN 0 ELSE 1) + sent + failed + evicted

Writing(kind) == held # <<>> /\ held[1] = kind

\* While the Conn is open, the writer comes to each queue that has something in it.
EventualQueueService ==
  /\ (discoQ # <<>>) ~> (Writing("disco") \/ closed)
  /\ (dataQ # <<>>) ~> (Writing("data") \/ closed)

\* Witnesses: each must be violated.
NoThreeTryDrop == [][~(EnqueueData(TRUE) /\ evicted' = evicted + 3)]_vars
NoFailedSend == failed = 0
NoDataEvictionBesideDisco == [][~(EnqueueData(FALSE) /\ Cond("data", FALSE) = "full" /\ discoQ # <<>>)]_vars
=============================================================================
