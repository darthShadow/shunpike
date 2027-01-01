---- MODULE MTURecovery ----
(***************************************************************************)
(* The datagram size of one connection of the quic-go fork: Path MTU       *)
(* Discovery, the fall to the smallest size on a black hole or on a        *)
(* "datagram too large" send error, and the reset when the path changes.   *)
(*                                                                         *)
(* One step is one thing the connection's run loop, or the send queue on   *)
(* its behalf, does at once. Before Heal, the path may drop, refuse or     *)
(* deliver any packet. After Heal it carries exactly the datagrams up to   *)
(* one size, and Tick is the passing of time.                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, mtu_recovery_table

CONSTANTS
    Floor,              \* protocol.MinInitialPacketSize
    Initial,            \* the datagram size the first write leaves behind
    Migrated,           \* the size a path change starts from: Config.InitialPacketSize, else Floor
    Max,                \* the largest size a probe search reaches (maxMTU)
    MaxDiff,            \* maxMTUDiff
    Paths,              \* the largest datagram a healed path may carry
    DiscoveryChoices,   \* whether Path MTU Discovery is enabled, TRUE, FALSE or both
    RecoveryDeadline    \* the ticks after Heal within which the size has recovered

VARIABLES
    finder,     \* the mtuFinder: min, lost, lastLost, probe (inFlight), started (lastProbeTime set)
    est,        \* Conn.maxPayloadSizeEstimate
    sender,     \* the datagram size the sent packet handler's congestion controller has
    oldProbe,   \* a probe sent before the last reset that is still unresolved, else NoSize
    sizeErr,    \* the value waiting in sendQueue.msgSizeErrors, else NoSize
    data,       \* ack-eliciting data: "none"; "delivered", the path delivered some that is still held, and its ACK is
                \* coming; "replaced", probe timeouts queued all of that again, so its ACK finds nothing held, and
                \* what is held was lost; "lost"
    pto,        \* ptoCount, held at 2
    confirmed,  \* handshakeConfirmed
    discovery,  \* ~Config.DisablePathMTUDiscovery
    df,         \* the socket in use sets the don't-fragment bit
    healed,
    path,       \* after Heal, the largest datagram the path carries
    ticks       \* the ticks since Heal, held at RecoveryDeadline

vars == <<finder, est, sender, oldProbe, sizeErr, data, pto, confirmed, discovery, df, healed, path, ticks>>

NoSize == 0

PayloadFor(size) == size - 37   \* estimateMaxPayloadSize

Outcomes == {"delivered", "lost", "emsgsize"}

(***************************************************************************)
(* mtu_discoverer.go                                                       *)
(***************************************************************************)
NewFinder(start, started) ==
    [min |-> start, lost |-> <<Max, NoSize, NoSize>>, lastLost |-> FALSE, probe |-> NoSize, started |-> started]

FinderMax(f) ==
    IF f.lost[2] = NoSize THEN f.lost[1]
    ELSE IF f.lost[3] = NoSize THEN f.lost[2] ELSE f.lost[3]

Done(f) == FinderMax(f) <= f.min + MaxDiff + 1

Ready(f) == f.started /\ f.probe = NoSize /\ ~Done(f)

Ping(f) == [f EXCEPT !.probe = (f.min + (IF f.lastLost THEN f.lost[1] ELSE FinderMax(f))) \div 2]

\* The lowest index of lost that holds a size above the probe's.
Above(f) == {i \in 1..3 : f.probe < f.lost[i]}
Lowest(set) == CHOOSE i \in set : \A k \in set : i <= k

Acked(f) ==
    LET shift == IF Above(f) = {} THEN 0 ELSE Lowest(Above(f)) - 1
    IN [f EXCEPT !.min = f.probe, !.probe = NoSize, !.lastLost = FALSE,
                 !.lost = [i \in 1..3 |-> IF i + shift <= 3 THEN f.lost[i + shift] ELSE NoSize]]

Dropped(f) ==
    [f EXCEPT !.probe = NoSize, !.lastLost = TRUE,
              !.lost = IF Above(f) = {} THEN f.lost
                       ELSE [i \in 1..3 |-> IF i < Lowest(Above(f)) THEN f.lost[i]
                                            ELSE IF i = Lowest(Above(f)) THEN f.probe
                                            ELSE f.lost[i - 1]]]

\* mtuFinderAckHandler: a callback of a probe sent before a reset (current is FALSE) changes nothing.
OnAcked(f, current) == IF current THEN Acked(f) ELSE f
OnLost(f, current) == IF current THEN Dropped(f) ELSE f

(***************************************************************************)
(* mtu_blackhole.go and the two places connection.go raises or resets the  *)
(* size                                                                    *)
(***************************************************************************)
CanFallBackAt(conf, size) == conf /\ size > Floor
CanFallBack == CanFallBackAt(confirmed, finder.min)

\* handleDataMsgSizeError acts only on an error for the size in use.
ErrFallsAt(size, err) == err # NoSize /\ err = size
ErrFalls == ErrFallsAt(finder.min, sizeErr)

\* recoverPathMTU: reset the finder, the payload estimate and the sender's size, and start discovery again.
Fallback ==
    /\ finder' = NewFinder(Floor, discovery /\ df)
    /\ oldProbe' = IF finder.probe # NoSize THEN finder.probe ELSE oldProbe
    /\ est' = PayloadFor(Floor)
    /\ sender' = Floor

KeepSize == UNCHANGED <<finder, oldProbe, est, sender>>

\* handleAckFrame: a larger size found by a probe reaches the estimate and the sender.
RaiseSize(f) ==
    IF PayloadFor(f.min) > est
    THEN est' = PayloadFor(f.min) /\ sender' = f.min
    ELSE UNCHANGED <<est, sender>>

(***************************************************************************)
(* The network                                                             *)
(***************************************************************************)
Possible(size, o) ==
    \/ o = "delivered" /\ (healed => size <= path)
    \/ o = "lost" /\ (healed => size > path)
    \/ o = "emsgsize" /\ df /\ (healed => size > path)

\* The data that is out once a data packet of the fate o has left.
DataAfter(o) ==
    IF o = "delivered" \/ data = "delivered" THEN "delivered"
    ELSE IF data = "replaced" THEN "replaced" ELSE "lost"

SizeErrAfter(size, o, waiting) == IF o = "emsgsize" /\ size > Floor /\ waiting = NoSize THEN size ELSE waiting

\* A data packet of size leaves through the send queue while the error channel holds waiting.
Send(size, o, waiting) ==
    /\ data' = DataAfter(o)
    /\ sizeErr' = SizeErrAfter(size, o, waiting)

Bump == IF pto < 2 THEN pto + 1 ELSE 2

(***************************************************************************)
(* Steps                                                                   *)
(***************************************************************************)
StartSizes == {Initial} \cup (IF Migrated = Floor THEN {Floor} ELSE {})

Init ==
    /\ df \in BOOLEAN
    /\ discovery \in DiscoveryChoices
    \* The first write starts at Floor only when the socket refused the larger first datagram.
    /\ \E s \in StartSizes :
        /\ s < Initial => df
        /\ finder = NewFinder(s, FALSE)
        /\ est = PayloadFor(s)
        /\ sender = s
    /\ oldProbe = NoSize
    /\ sizeErr = NoSize
    /\ data = "none"
    /\ pto = 0
    /\ confirmed = FALSE
    /\ healed = FALSE
    /\ path = NoSize
    /\ ticks = 0

Confirm ==
    /\ ~confirmed
    /\ confirmed' = TRUE
    /\ finder' = [finder EXCEPT !.started = discovery /\ df]
    /\ pto' = 0   \* dropping the Handshake packet number space resets ptoCount
    /\ UNCHANGED <<est, sender, oldProbe, sizeErr, data, discovery, df, healed, path, ticks>>

SendData(o) ==
    /\ ~healed
    /\ Possible(finder.min, o)
    /\ Send(finder.min, o, sizeErr)
    /\ UNCHANGED <<finder, est, sender, oldProbe, pto, confirmed, discovery, df, healed, path, ticks>>

AckData ==
    /\ \/ /\ data = "delivered"
          /\ data' = "none"
          /\ pto' = 0
          /\ RaiseSize(finder)
       \* receivedAck finds no held packet: the count, the data in flight and the size stay.
       \/ /\ data = "replaced"
          /\ data' = "lost"
          /\ UNCHANGED <<pto, est, sender>>
    /\ UNCHANGED <<finder, oldProbe, sizeErr, confirmed, discovery, df, healed, path, ticks>>

\* A pass of the run loop that finds the probe timeout due. It reads a waiting size error first, then counts the
\* timeout, falls back from the second one that no acknowledgment of held data came before, and sends data again.
\*
\* The probe packets take over the frames of the oldest packets only (QueueProbePacket), and of no 1-RTT packet
\* before the handshake is confirmed. So with delivered data out and nothing delivered sent now, the sender may
\* still hold some of that data, or none of it.
Pto(o) ==
    /\ ~healed
    /\ data # "none"
    /\ LET falls == CanFallBack /\ (ErrFalls \/ pto >= 1)
       IN /\ Possible(IF falls THEN Floor ELSE finder.min, o)
          /\ data' \in {DataAfter(o)} \cup
                 (IF confirmed /\ data = "delivered" /\ o # "delivered" THEN {"replaced"} ELSE {})
          /\ sizeErr' = SizeErrAfter(IF falls THEN Floor ELSE finder.min, o, NoSize)
          /\ IF falls THEN Fallback ELSE KeepSize
    /\ pto' = Bump
    /\ UNCHANGED <<confirmed, discovery, df, healed, path, ticks>>

\* The run loop woke for a size error.
ReadSizeErr ==
    /\ sizeErr # NoSize
    /\ sizeErr' = NoSize
    /\ IF ErrFalls /\ CanFallBack THEN Fallback ELSE KeepSize
    /\ UNCHANGED <<data, pto, confirmed, discovery, df, healed, path, ticks>>

\* A probe never enters the size error channel: the send queue treats its refusal as its loss.
SendProbe ==
    /\ ~healed
    /\ confirmed
    /\ Ready(finder)
    /\ finder' = Ping(finder)
    /\ UNCHANGED <<est, sender, oldProbe, sizeErr, data, pto, confirmed, discovery, df, healed, path, ticks>>

AckProbe ==
    /\ finder.probe # NoSize
    /\ healed => finder.probe <= path
    /\ finder' = OnAcked(finder, TRUE)
    /\ oldProbe' = NoSize   \* an ACK of a later packet resolves the older probe
    /\ pto' = 0
    /\ RaiseSize(finder')
    /\ UNCHANGED <<sizeErr, data, confirmed, discovery, df, healed, path, ticks>>

\* A probe is declared lost when a packet sent after it is acknowledged, so on a healed path the size in use must
\* pass.
LoseProbe ==
    /\ finder.probe # NoSize
    /\ healed => finder.probe > path /\ finder.min <= path
    /\ finder' = OnLost(finder, TRUE)
    /\ UNCHANGED <<est, sender, oldProbe, sizeErr, data, pto, confirmed, discovery, df, healed, path, ticks>>

AckOldProbe ==
    /\ oldProbe # NoSize
    /\ healed => oldProbe <= path
    /\ finder' = OnAcked(finder, FALSE)
    /\ oldProbe' = NoSize
    /\ pto' = 0
    /\ RaiseSize(finder')
    /\ UNCHANGED <<sizeErr, data, confirmed, discovery, df, healed, path, ticks>>

LoseOldProbe ==
    /\ oldProbe # NoSize
    /\ finder' = OnLost(finder, FALSE)
    /\ oldProbe' = NoSize
    /\ UNCHANGED <<est, sender, sizeErr, data, pto, confirmed, discovery, df, healed, path, ticks>>

\* MigratedPath declares every 1-RTT packet lost, probes of both kinds included, and builds a new congestion
\* controller. It keeps ptoCount.
NewPath ==
    /\ finder' = NewFinder(Migrated, discovery /\ df')
    /\ est' = PayloadFor(Migrated)
    /\ sender' = Migrated
    /\ oldProbe' = NoSize
    /\ data' = "none"

\* The server side of a migration: the same socket and send queue, so a waiting size error stays.
MigratePeer ==
    /\ ~healed
    /\ confirmed
    /\ df' = df
    /\ NewPath
    /\ UNCHANGED <<sizeErr, pto, confirmed, discovery, healed, path, ticks>>

\* switchToNewPath: a new socket with a new send queue. The old queue's error channel goes with it.
SwitchPath(d) ==
    /\ ~healed
    /\ confirmed
    /\ df' = d
    /\ sizeErr' = NoSize
    /\ NewPath
    /\ UNCHANGED <<pto, confirmed, discovery, healed, path, ticks>>

Heal(p) ==
    /\ ~healed
    /\ healed' = TRUE
    /\ path' = p
    /\ UNCHANGED <<finder, est, sender, oldProbe, sizeErr, data, pto, confirmed, discovery, df, ticks>>

\* Time does not pass while a message can be delivered or a probe can be resolved.
Quiet ==
    /\ confirmed
    /\ sizeErr = NoSize
    /\ data \notin {"delivered", "replaced"}   \* an ACK is coming
    /\ ~(finder.probe # NoSize /\ (finder.probe <= path \/ finder.min <= path))
    /\ ~(oldProbe # NoSize /\ oldProbe <= path)

\* One timer period on a healed path, for a sender that always has data: the probe timeout of unacknowledged data,
\* or else new data, and a probe when one is due.
Tick(o) ==
    /\ healed
    /\ Quiet
    /\ LET timedOut == data # "none"
           falls == timedOut /\ pto >= 1 /\ CanFallBack
       IN /\ Possible(IF falls THEN Floor ELSE finder.min, o)
          /\ Send(IF falls THEN Floor ELSE finder.min, o, sizeErr)
          /\ pto' = IF timedOut THEN Bump ELSE pto
          /\ IF falls
             THEN Fallback
             ELSE /\ finder' = IF Ready(finder) THEN Ping(finder) ELSE finder
                  /\ UNCHANGED <<oldProbe, est, sender>>
    /\ ticks' = IF ticks < RecoveryDeadline THEN ticks + 1 ELSE ticks
    /\ UNCHANGED <<confirmed, discovery, df, healed, path>>

Next ==
    \/ Confirm
    \/ \E o \in Outcomes : SendData(o)
    \/ AckData
    \/ \E o \in Outcomes : Pto(o)
    \/ ReadSizeErr
    \/ SendProbe
    \/ AckProbe
    \/ LoseProbe
    \/ AckOldProbe
    \/ LoseOldProbe
    \/ MigratePeer
    \/ \E d \in BOOLEAN : SwitchPath(d)
    \/ \E p \in Paths : Heal(p)
    \/ \E o \in Outcomes : Tick(o)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)
TypeOK ==
    /\ finder.min \in Floor..Max
    /\ finder.probe = NoSize \/ finder.probe \in Floor..Max
    /\ oldProbe = NoSize \/ oldProbe \in Floor..Max
    /\ sizeErr = NoSize \/ sizeErr \in (Floor + 1)..Max
    /\ data \in {"none", "delivered", "replaced", "lost"}
    /\ pto \in 0..2
    /\ ticks \in 0..RecoveryDeadline

\* Between two passes of the run loop the estimate and the sender's size are those of the size in use.
InvPayloadMatchesMTU ==
    /\ est = PayloadFor(finder.min)
    /\ sender = finder.min

\* A size error for another size changes nothing, and one for the size in use takes it to Floor, on both reads.
InvSizeErrMatchesCurrent ==
    [][ /\ ReadSizeErr =>
            IF sizeErr = finder.min /\ CanFallBack
            THEN finder'.min = Floor
            ELSE UNCHANGED <<finder, est, sender, oldProbe>>
        /\ \A o \in Outcomes : Pto(o) =>
            /\ sizeErr = finder.min /\ CanFallBack => finder'.min = Floor
            /\ sizeErr # finder.min /\ pto = 0 => UNCHANGED <<finder, est, sender, oldProbe>>
      ]_vars

\* The callbacks of a probe sent before a reset change neither the finder nor the size.
InvOldProbeGenIgnored ==
    [][(AckOldProbe \/ LoseOldProbe) => UNCHANGED <<finder, est, sender>>]_vars

\* oldProbe holds one probe. No reset happens while an old and a current probe are both out, so it loses none.
InvOneOldProbe ==
    [][~(/\ oldProbe # NoSize /\ finder.probe # NoSize
         /\ finder.min > Floor /\ finder'.min = Floor /\ oldProbe' # NoSize)]_vars

\* RecoveryDeadline ticks after the path heals, the size in use passes, and an enabled discovery has finished.
InvRecoverWithinDeadline ==
    healed /\ ticks >= RecoveryDeadline =>
        /\ finder.min <= path
        /\ discovery /\ df => Done(finder)

(***************************************************************************)
(* Witnesses: each must be violated.                                       *)
(***************************************************************************)
NeverWakeReadFallback ==
    [][~(ReadSizeErr /\ finder'.min < finder.min)]_vars

NeverTimeoutReadFallback ==
    [][\A o \in Outcomes : ~(Pto(o) /\ pto = 0 /\ sizeErr = finder.min /\ finder'.min < finder.min)]_vars

NeverTimeoutFallback ==
    [][\A o \in Outcomes : ~(Pto(o) /\ sizeErr = NoSize /\ finder'.min < finder.min)]_vars

NeverOldProbeCallback ==
    [][~(AckOldProbe /\ finder.probe # NoSize)]_vars

NeverSwitchDropsSizeErr ==
    [][\A d \in BOOLEAN : ~(SwitchPath(d) /\ sizeErr # NoSize)]_vars

\* The deadline is reached: discovery is still unfinished one tick before it.
NeverSlowRecovery ==
    ~(healed /\ ticks >= RecoveryDeadline - 1 /\ discovery /\ df /\ ~Done(finder))

(***************************************************************************)
(* The table that TestMTURecoveryTable writes from the code, checked       *)
(* against the operators above.                                            *)
(***************************************************************************)
\* <<finder, Done, a probe is due, after Ping, after Acked, after Dropped, after both callbacks of a probe sent
\* before a reset>>. A step that the finder's state does not allow leaves the finder in its column.
FinderTableIsRule ==
    \A r \in FinderRows :
        LET f == r[1]
        IN /\ r[2] = Done(f)
           /\ r[3] = Ready(f)
           /\ r[4] = (IF Ready(f) THEN Ping(f) ELSE f)
           /\ r[5] = (IF f.probe # NoSize THEN Acked(f) ELSE f)
           /\ r[6] = (IF f.probe # NoSize THEN Dropped(f) ELSE f)
           /\ r[7] = OnLost(OnAcked(f, FALSE), FALSE)

\* One row for each finder, the ones the model starts with among them, and every finder a row leads to has a row.
FinderTableIsTotal ==
    LET known == {r[1] : r \in FinderRows}
    IN /\ Cardinality(known) = Cardinality(FinderRows)
       /\ \A s \in StartSizes : NewFinder(s, FALSE) \in known
       /\ \A r \in FinderRows :
              {r[4], r[5], r[6], r[7], [r[1] EXCEPT !.started = TRUE]} \subseteq known

\* <<start, largest size, finder after a reset of a finder with a lost and an unresolved probe>>.
ResetTableIsRule ==
    LET own == {r \in ResetRows : r[2] = Max}
    IN /\ \A r \in own : r[3] = NewFinder(r[1], FALSE)
       /\ {Floor, Initial} \subseteq {r[1] : r \in own}

\* <<<<confirmed, discovery, df, size in use, refused size>>, <<size, est, sender, discovery started>>>>: what the
\* refusal of a datagram does.
TableSizes == {Floor, Initial, 1248, 1264}

FallTableIsRule ==
    /\ {r[1] : r \in FallRows} =
           {<<c, d, f, size, err>> : c \in BOOLEAN, d \in BOOLEAN, f \in BOOLEAN, size \in TableSizes, err \in TableSizes}
    /\ Cardinality(FallRows) = Cardinality({r[1] : r \in FallRows})
    /\ \A r \in FallRows :
          LET row == r[1]
              size == row[4]
          IN r[2] = IF ErrFallsAt(size, row[5]) /\ CanFallBackAt(row[1], size)
                    THEN <<Floor, PayloadFor(Floor), Floor, row[2] /\ row[3]>>
                    ELSE <<size, PayloadFor(size), size, FALSE>>

ASSUME FinderTableIsTotal
ASSUME FinderTableIsRule
ASSUME ResetTableIsRule
ASSUME FallTableIsRule

====
