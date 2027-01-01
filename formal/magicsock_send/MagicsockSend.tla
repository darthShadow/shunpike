---- MODULE MagicsockSend ----
(***************************************************************************)
(* What magicsock does with a UDP write that fails, is refused for lack of *)
(* the local-network permission, or runs while its socket is replaced.     *)
(* README.md holds the properties, the bounds and the code each step maps  *)
(* to.                                                                     *)
(*                                                                         *)
(* Two kinds of send run side by side. A local sender writes one datagram  *)
(* to a local-network address. A train sender offers its datagrams to the  *)
(* socket as one message and, if the socket declines, writes them batch by *)
(* batch. A step is what happens between two writes that are in flight.    *)
(*                                                                         *)
(* magicsock_send_table is generated from the code. It says what a failed  *)
(* write does to the denial flag and whether it asks for a rebind, and     *)
(* whether a discovery ping is skipped.                                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, magicsock_send_table

CONSTANTS Locals, Trains, Batches, Gated, ReplacedCauses

VARIABLES
    flag,         \* a send to the local network was denied
    loc,          \* each local sender
    trn,          \* each train sender
    batch,        \* what of each batch of a train has left the socket
    staleDenial,  \* a refusal older than the last clear changed something
    pingedDenied  \* a ping started while a send was denied

vars == <<flag, loc, trn, batch, staleDenial, pingedDenied>>

BatchIDs == 1..Batches
Addrs == {"local", "public"}
Errs == {"eperm", "epipe", "other"}

\* "current" says that no clear happened since the send loaded the denial
\* generation; "replaced" that a rebind has replaced the socket it writes on.
IdleLocal == [st |-> "idle", current |-> FALSE, replaced |-> FALSE]
Sending == [st |-> "sending", current |-> TRUE, replaced |-> FALSE]
Resting(s) == [st |-> s, i |-> 1, current |-> FALSE, replaced |-> FALSE, addr |-> "local"]
Pending == [j \in BatchIDs |-> "pending"]
Completed == [j \in BatchIDs |-> "completed"]
Partial == [j \in BatchIDs |-> "partial"]

InFlight(t) == trn[t].st \in {"offer", "batch"}

---------------------------------------------------------------------------
\* The generated table.

RowKey(c, f, a, e) == <<c, f, Gated, a, e>>

Out(c, a, e) == (CHOOSE r \in Rows : r[1] = RowKey(c, flag, a, e))[2]
FlagAfter(c, a, e) == Out(c, a, e)[1]
WantsRebind(c, a, e) == Out(c, a, e)[2]

Skips == (CHOOSE r \in SkipRows : r[1] = <<flag, Gated, "local", FALSE>>)[2]

ASSUME
    \A c, f, g \in BOOLEAN, a \in Addrs, e \in Errs :
        Cardinality({r \in Rows : r[1] = <<c, f, g, a, e>>}) = 1
ASSUME
    \A f, g, vni \in BOOLEAN, a \in Addrs :
        Cardinality({r \in SkipRows : r[1] = <<f, g, a, vni>>}) = 1

---------------------------------------------------------------------------
TypeOK ==
    /\ flag \in BOOLEAN
    /\ loc \in [Locals -> [st : {"idle", "sending"}, current : BOOLEAN, replaced : BOOLEAN]]
    /\ trn \in [Trains -> [st : {"idle", "ok", "err", "offer", "batch"}, i : BatchIDs,
                           current : BOOLEAN, replaced : BOOLEAN, addr : Addrs]]
    /\ batch \in [Trains -> [BatchIDs -> {"pending", "partial", "completed"}]]
    /\ staleDenial \in BOOLEAN
    /\ pingedDenied \in BOOLEAN

Init ==
    /\ flag = FALSE
    /\ loc = [l \in Locals |-> IdleLocal]
    /\ trn = [t \in Trains |-> Resting("idle")]
    /\ batch = [t \in Trains |-> Pending]
    /\ staleDenial = FALSE
    /\ pingedDenied = FALSE

---------------------------------------------------------------------------
\* Replacing the sockets.

SwappedLocal(r) == IF r.st = "sending" THEN [r EXCEPT !.replaced = TRUE] ELSE r
SwappedTrain(r) == IF r.st \in {"offer", "batch"} THEN [r EXCEPT !.replaced = TRUE] ELSE r
ClearedSender(r) == [r EXCEPT !.current = FALSE]

\* A rebind that a failed write asks for also clears the denial flag.
ReboundLocal(r) == ClearedSender(SwappedLocal(r))
ReboundTrain(r) == ClearedSender(SwappedTrain(r))

\* A rebind that another one preceded too closely is not performed.
Rebinds(c, a, e, throttled) == WantsRebind(c, a, e) /\ ~throttled

FlagNext(c, a, e, throttled) ==
    IF Rebinds(c, a, e, throttled) THEN FALSE
    ELSE IF WantsRebind(c, a, e) THEN flag
    ELSE FlagAfter(c, a, e)

\* A refusal of a local-network send that loaded an older generation must
\* neither set the flag nor rebind.
Stale(c, a, e, throttled) ==
    /\ Gated /\ a = "local" /\ e = "eperm" /\ ~c
    /\ Rebinds(c, a, e, throttled) \/ (FlagNext(c, a, e, throttled) /\ ~flag)

\* The errors a train or a local send can fail with, each with whether the
\* rebind it may ask for is throttled.
TrainFailures ==
    {<<"eperm", FALSE>>, <<"eperm", TRUE>>, <<"epipe", FALSE>>, <<"epipe", TRUE>>, <<"other", FALSE>>}
LocalFailures == {<<"epipe", FALSE>>, <<"epipe", TRUE>>, <<"other", FALSE>>}

---------------------------------------------------------------------------
\* The local sender: one datagram to a local-network address.

SenderStartLocal(l) ==
    /\ loc[l].st = "idle"
    /\ loc' = [loc EXCEPT ![l] = Sending]
    /\ UNCHANGED <<flag, trn, batch, staleDenial, pingedDenied>>

\* A discovery ping is a local send that the denial flag holds back.
DiscoPingLocal(l) ==
    /\ loc[l].st = "idle"
    /\ IF Skips
       THEN UNCHANGED vars
       ELSE /\ loc' = [loc EXCEPT ![l] = Sending]
            /\ pingedDenied' = (pingedDenied \/ flag)
            /\ UNCHANGED <<flag, trn, batch, staleDenial>>

SenderLocalOK(l) ==
    /\ loc[l].st = "sending"
    /\ loc' = [loc EXCEPT ![l] = IdleLocal]
    /\ UNCHANGED <<flag, trn, batch, staleDenial, pingedDenied>>

LocalFails(l, e, throttled) ==
    LET c == loc[l].current
    IN /\ loc[l].st = "sending" /\ ~loc[l].replaced
       /\ flag' = FlagNext(c, "local", e, throttled)
       /\ staleDenial' = (staleDenial \/ Stale(c, "local", e, throttled))
       /\ IF Rebinds(c, "local", e, throttled)
          THEN /\ loc' = [m \in Locals |-> IF m = l THEN IdleLocal ELSE ReboundLocal(loc[m])]
               /\ trn' = [t \in Trains |-> ReboundTrain(trn[t])]
          ELSE /\ loc' = [loc EXCEPT ![l] = IdleLocal]
               /\ UNCHANGED trn
       /\ UNCHANGED <<batch, pingedDenied>>

SenderLocalEPERM(l) ==
    /\ loc[l].st = "sending"
    /\ LocalFails(l, "eperm", FALSE)

SenderLocalError(l, f) ==
    /\ loc[l].st = "sending"
    /\ LocalFails(l, f[1], f[2])

\* A write that fails on a replaced socket is made again on the new one.
SenderLocalRetry(l) ==
    /\ loc[l].st = "sending" /\ loc[l].replaced
    /\ loc' = [loc EXCEPT ![l].replaced = FALSE]
    /\ UNCHANGED <<flag, trn, batch, staleDenial, pingedDenied>>

---------------------------------------------------------------------------
\* The train sender.

SenderStartTrain(t, a) ==
    /\ trn[t].st \in {"idle", "ok", "err"}
    /\ trn' = [trn EXCEPT ![t] =
                  [st |-> "offer", i |-> 1, current |-> TRUE, replaced |-> FALSE, addr |-> a]]
    /\ batch' = [batch EXCEPT ![t] = Pending]
    /\ UNCHANGED <<flag, loc, staleDenial, pingedDenied>>

\* The socket cannot send the train as one message: nothing left, and the batch
\* write loads the generation again.
TrainDeclined(t) ==
    /\ trn[t].st = "offer"
    /\ trn' = [trn EXCEPT ![t].st = "batch", ![t].current = TRUE, ![t].replaced = FALSE]
    /\ UNCHANGED <<flag, loc, batch, staleDenial, pingedDenied>>

\* The write in flight left whole: the offered train, or one batch.
Delivered(t) ==
    /\ InFlight(t)
    /\ IF trn[t].st = "offer" \/ trn[t].i = Batches
       THEN /\ trn' = [trn EXCEPT ![t] = Resting("ok")]
            /\ batch' = [batch EXCEPT ![t] =
                            IF trn[t].st = "offer" THEN Completed
                            ELSE [batch[t] EXCEPT ![Batches] = "completed"]]
       ELSE /\ trn' = [trn EXCEPT ![t].i = @ + 1, ![t].replaced = FALSE]
            /\ batch' = [batch EXCEPT ![t][trn[t].i] = "completed"]
    /\ UNCHANGED <<flag, loc, staleDenial, pingedDenied>>

BatchSendOK(t) ==
    /\ InFlight(t)
    /\ Delivered(t)

\* The socket turned UDP GSO off and everything left: the write must not be
\* made again, on a replaced socket either.
BatchGSODisableNilErr(t) ==
    /\ InFlight(t)
    /\ Delivered(t)

TrainFails(t, e, throttled) ==
    LET c == trn[t].current
        a == trn[t].addr
    IN /\ InFlight(t) /\ ~trn[t].replaced
       /\ flag' = FlagNext(c, a, e, throttled)
       /\ staleDenial' = (staleDenial \/ Stale(c, a, e, throttled))
       /\ IF Rebinds(c, a, e, throttled)
          THEN /\ loc' = [l \in Locals |-> ReboundLocal(loc[l])]
               /\ trn' = [u \in Trains |-> IF u = t THEN Resting("err") ELSE ReboundTrain(trn[u])]
          ELSE /\ trn' = [trn EXCEPT ![t] = Resting("err")]
               /\ UNCHANGED loc
       /\ batch' = [batch EXCEPT ![t] = Pending]
       /\ UNCHANGED pingedDenied

BatchSendError(t, f) ==
    /\ InFlight(t)
    /\ TrainFails(t, f[1], f[2])

\* Some datagrams of the write left and the rest were refused.
BatchEINVALPartialPrefixFail(t) ==
    /\ InFlight(t)
    /\ TrainFails(t, "other", FALSE)

\* The socket turned UDP GSO off and the write without it failed too. magicsock
\* returns that error and neither records a denial nor rebinds for it.
BatchGSODisableWithErr(t) ==
    /\ InFlight(t) /\ ~trn[t].replaced
    /\ trn' = [trn EXCEPT ![t] = Resting("err")]
    /\ batch' = [batch EXCEPT ![t] = Pending]
    /\ UNCHANGED <<flag, loc, staleDenial, pingedDenied>>

\* A write that fails on a replaced socket is made again on the new one,
\* whatever of it had left. ReplacedCauses are what it can fail with: "eperm"
\* with nothing gone, "partial" with part gone, and "gso", which turned UDP GSO
\* off and failed without it.
BatchFailedOnReplacedSocket(t, how) ==
    /\ InFlight(t) /\ trn[t].replaced
    /\ trn' = [trn EXCEPT ![t].replaced = FALSE]
    /\ IF how = "eperm" THEN UNCHANGED batch
       ELSE IF trn[t].st = "offer" THEN batch' = [batch EXCEPT ![t] = Partial]
       ELSE batch' = [batch EXCEPT ![t][trn[t].i] = "partial"]
    /\ UNCHANGED <<flag, loc, staleDenial, pingedDenied>>

---------------------------------------------------------------------------
\* The network changed: the denial is forgotten.
ClearDenial ==
    /\ flag' = FALSE
    /\ loc' = [l \in Locals |-> ClearedSender(loc[l])]
    /\ trn' = [t \in Trains |-> ClearedSender(trn[t])]
    /\ UNCHANGED <<batch, staleDenial, pingedDenied>>

\* The sockets are replaced without forgetting the denial.
RebindSocket ==
    /\ loc' = [l \in Locals |-> SwappedLocal(loc[l])]
    /\ trn' = [t \in Trains |-> SwappedTrain(trn[t])]
    /\ UNCHANGED <<flag, batch, staleDenial, pingedDenied>>

Next ==
    \/ \E l \in Locals : SenderStartLocal(l)
    \/ \E l \in Locals : DiscoPingLocal(l)
    \/ \E l \in Locals : SenderLocalOK(l)
    \/ \E l \in Locals : SenderLocalEPERM(l)
    \/ \E l \in Locals, f \in LocalFailures : SenderLocalError(l, f)
    \/ \E l \in Locals : SenderLocalRetry(l)
    \/ \E t \in Trains, a \in Addrs : SenderStartTrain(t, a)
    \/ \E t \in Trains : TrainDeclined(t)
    \/ \E t \in Trains : BatchSendOK(t)
    \/ \E t \in Trains : BatchGSODisableNilErr(t)
    \/ \E t \in Trains, f \in TrainFailures : BatchSendError(t, f)
    \/ \E t \in Trains : BatchEINVALPartialPrefixFail(t)
    \/ \E t \in Trains : BatchGSODisableWithErr(t)
    \/ \E t \in Trains, how \in ReplacedCauses : BatchFailedOnReplacedSocket(t, how)
    \/ ClearDenial
    \/ RebindSocket

Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
\* Properties.

InvStaleEPERMNoDeny == ~staleDenial

InvDeniedSkipsDiscoNoRebind == ~pingedDenied

InvCompletedBatchNeverResent ==
    \A t \in Trains :
        /\ trn[t].st = "batch" => batch[t][trn[t].i] /= "completed"
        /\ trn[t].st = "offer" => \A j \in BatchIDs : batch[t][j] /= "completed"

InvSuccessNoSkippedBatch ==
    \A t \in Trains : trn[t].st = "ok" => batch[t] = Completed

---------------------------------------------------------------------------
\* Witnesses: each must be violated, which shows that the model reaches it.

NoGSOOffOnReplaced ==
    [][~\E t \in Trains : trn[t].replaced /\ BatchGSODisableNilErr(t)]_vars

\* "gso" leads to the same state as "partial", so WitnessPartialRetry.cfg leaves
\* it out.
NoPartialRetry ==
    \A t \in Trains, j \in BatchIDs : InFlight(t) => batch[t][j] /= "partial"

NoStaleRefusal ==
    [][~\E l \in Locals : ~loc[l].current /\ SenderLocalEPERM(l)]_vars
====
