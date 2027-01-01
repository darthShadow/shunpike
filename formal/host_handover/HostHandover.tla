---------------------------- MODULE HostHandover ----------------------------
(* Two hosts, and a third that is one of them started again, publish through one store while requests are lost, delayed
   or answered late, the store loses its records, presence lapses and a host stops. A step of this module is one thing the world does: the store answers one
   request, a request is lost or arrives late, time passes, a host is told to stop. The host then runs until it blocks
   again, and the step holds all it did on the way. README.md maps the steps to the code.

   What the store does with a request is not written here: it is read from host_handover_table, which a test
   generates from the memory store. *)
EXTENDS Naturals, FiniteSets, TLC, host_handover_table

CONSTANTS Mixes,     \* names of the fault mixes to check, see MixDef
          Witnessing, \* TRUE in the witness configurations: record what a run reaches
          Reporting   \* TRUE where something reads what a host reports: the replay and the witness of wipeReclaim

VARIABLES mix,   \* the scenario and the faults of this behavior, chosen at the start
          store, \* per label: the owner record, the live entry and the live confirmation
          hs,    \* per host
          net,   \* requests whose sender stopped waiting and that may still arrive
          heal,  \* whether the faults have stopped, and whether a period passed since
          viol,  \* rules a step broke
          marks  \* what the witnesses look for

vars == <<mix, store, hs, net, heal, viol, marks>>

Hosts == {"H1", "H2", "H3"} \* H3 is a host started again, which starts only in a mix that has "restart"
Labels == {"L1", "L2"}
Owners == {"o1", "o2"}       \* the owner values the table holds
Tokens == Owners \cup {"o3"} \* the hosts' own, see Read

--------------------------------------------------------------------------------
(* The store's calls, from the generated table. *)

\* A label's record, entry and confirmation as the store can hold them: only a recorded owner has the other two.
LabelStates == {<<"none", "none", FALSE>>, <<"rel", "none", FALSE>>}
                   \cup {<<o, e, c>> : o \in Owners, e \in {"none", "k1", "k2"}, c \in BOOLEAN}

\* <<call, owner, prev, expired, key, record, entry, confirmed, another label's live entry holds the key>>
StoreInputs ==
    {<<"claim", by, prev, old, key, s[1], s[2], s[3], other>> :
         by \in Owners, prev \in {"none", "o1", "o2", "rel", "dead"}, old \in BOOLEAN, key \in {"k1", "k2"},
         s \in LabelStates, other \in BOOLEAN}
    \cup {<<"put", by, "-", old, key, s[1], s[2], s[3], other>> :
              by \in Owners, old \in BOOLEAN, key \in {"k1", "k2"}, s \in LabelStates, other \in BOOLEAN}
    \cup {<<"set", by, "-", old, "-", s[1], s[2], s[3], FALSE>> : by \in Owners, old \in BOOLEAN, s \in LabelStates}
    \cup {<<call, by, "-", FALSE, "-", s[1], s[2], s[3], FALSE>> :
              call \in {"clear", "del"}, by \in Owners, s \in LabelStates}

\* <<result, record, entry, confirmation, another label is released>>; "keep" leaves what was there.
StoreStep == TLCEval([i \in {row[1] : row \in StoreRows} |-> (CHOOSE row \in StoreRows : row[1] = i)[2]])

\* StoreStep split by call, caller and record, so that a look-up scans few rows: TLC finds a function's argument by
\* scanning its domain.
StoreKey(i) == <<i[1], i[2], i[6]>>
StoreIndex ==
    TLCEval([k \in {StoreKey(i) : i \in DOMAIN StoreStep} |->
                TLCEval([i \in {j \in DOMAIN StoreStep : StoreKey(j) = k} |-> StoreStep[i]])])

ASSUME TableIsTotal == DOMAIN StoreStep = StoreInputs /\ Cardinality(StoreRows) = Cardinality(StoreInputs)

SwapOwner(v) == IF v = "o1" THEN "o2" ELSE IF v = "o2" THEN "o1" ELSE v

\* What Read relies on: the store answers the two owners alike, writes no owner value but the caller's, and answers a
\* claim over an owner that is not recorded as one over a released value it no longer records.
ASSUME TableIsSymmetric ==
    \A i \in StoreInputs :
        StoreStep[<<i[1], SwapOwner(i[2]), SwapOwner(i[3]), i[4], i[5], SwapOwner(i[6]), i[7], i[8], i[9]>>]
            = <<StoreStep[i][1], SwapOwner(StoreStep[i][2]), StoreStep[i][3], StoreStep[i][4], StoreStep[i][5]>>

ASSUME TableWritesTheCallersValue == \A i \in StoreInputs : StoreStep[i][2] \in {"keep", "rel", i[2]}
ASSUME TableReadsAnUnrecordedPrevAsDead ==
    \A i \in StoreInputs :
        (i[1] = "claim" /\ i[3] \in Owners /\ i[3] # i[6]) => StoreStep[i] = StoreStep[[i EXCEPT ![3] = "dead"]]

--------------------------------------------------------------------------------
(* Fault mixes. A behavior draws its faults from one mix, so faults of different mixes do not meet; the three
   "wide..." mixes each hold them all, one for each scenario. "net" bounds the requests that are on their way at
   once. The mixes named "replay..." are smaller ones that EdgeEnum.cfg lists with "handover" for the replay on the
   code; README.md gives the reason. "replayWipe" and the three "wipeNo..." mixes each leave one fault of "wipe" out;
   the witnesses of the accepted limit that need losses of records search "replayWipe". In "restart" a host ends and
   is started again. *)

WideFaults == {"attach", "cancel", "close", "conf", "crash", "delay", "forget", "hold", "lapse", "lose", "restart",
               "permit1", "permit2", "readfail", "slow", "stop", "wipe"}

MixDef(name) ==
    CASE name = "handover" -> [scens |-> {"same", "newkey"}, net |-> 1,
             faults |-> {"attach", "cancel", "crash", "delay", "lose", "permit1", "readfail", "slow"}]
      [] name = "wipe" -> [scens |-> {"same"}, net |-> 1, faults |-> {"conf", "delay", "hold", "wipe"}]
      [] name = "wipeNoDelay" -> [scens |-> {"same"}, net |-> 1, faults |-> {"conf", "hold", "wipe"}]
      [] name = "wipeNoHold" -> [scens |-> {"same"}, net |-> 1, faults |-> {"conf", "delay", "wipe"}]
      [] name = "wipeNoWipe" -> [scens |-> {"same"}, net |-> 1, faults |-> {"conf", "delay", "hold"}]
      [] name = "stop" -> [scens |-> {"newkey"}, net |-> 1,
             faults |-> {"attach", "close", "conf", "delay", "lose", "permit1", "stop"}]
      [] name = "time" -> [scens |-> {"same"}, net |-> 1, faults |-> {"crash", "delay", "forget", "hold", "lapse"}]
      [] name = "cross" -> [scens |-> {"cross"}, net |-> 1, faults |-> {"conf", "delay", "lose", "wipe"}]
      [] name = "heal" -> [scens |-> {"same", "cross"}, net |-> 1,
             faults |-> {"conf", "heal", "lapse", "lose", "wipe"}]
      [] name = "healLapse" -> [scens |-> {"same", "cross"}, net |-> 1, faults |-> {"heal", "lapse", "lose", "wipe"}]
      [] name = "healConfirmSame" -> [scens |-> {"same"}, net |-> 1, faults |-> {"conf", "heal", "lose", "wipe"}]
      [] name = "healConfirmCross" -> [scens |-> {"cross"}, net |-> 1, faults |-> {"conf", "heal", "lose", "wipe"}]
      [] name = "healConfirmLapseLoseSame" -> [scens |-> {"same"}, net |-> 1,
             faults |-> {"conf", "heal", "lapse", "lose"}]
      [] name = "healConfirmLapseLoseCross" -> [scens |-> {"cross"}, net |-> 1,
             faults |-> {"conf", "heal", "lapse", "lose"}]
      [] name = "healConfirmLapseWipeSame" -> [scens |-> {"same"}, net |-> 1,
             faults |-> {"conf", "heal", "lapse", "wipe"}]
      [] name = "healConfirmLapseWipeCross" -> [scens |-> {"cross"}, net |-> 1,
             faults |-> {"conf", "heal", "lapse", "wipe"}]
      [] name = "replayStale" -> [scens |-> {"same"}, net |-> 1, faults |-> {"conf1", "holdcnf1", "wipe"}]
      [] name = "restart" -> [scens |-> {"same"}, net |-> 1, faults |-> {"crash", "restart"}]
      [] name = "crossDelay" -> [scens |-> {"cross"}, net |-> 1, faults |-> {"delay", "lose", "wipe"}]
      [] name = "crossConfirm" -> [scens |-> {"cross"}, net |-> 1, faults |-> {"conf", "lose", "wipe"}]
      [] name = "crossConfirmDelayLose" -> [scens |-> {"cross"}, net |-> 1, faults |-> {"conf", "delay", "lose"}]
      [] name = "crossConfirmDelayWipe" -> [scens |-> {"cross"}, net |-> 1, faults |-> {"conf", "delay", "wipe"}]
      [] name = "replayWipe" -> [scens |-> {"same"}, net |-> 1, faults |-> {"delay", "hold", "wipe"}]
      [] name = "replayConfirm" -> [scens |-> {"same", "cross"}, net |-> 1, faults |-> {"conf", "wipe"}]
      [] name = "replayStop" -> [scens |-> {"newkey"}, net |-> 1, faults |-> {"close", "conf", "permit1", "stop"}]
      [] name = "replayTime" -> [scens |-> {"same"}, net |-> 1, faults |-> {"delay", "forget", "lapse"}]
      [] name = "replayHeal" -> [scens |-> {"same"}, net |-> 1, faults |-> {"heal", "lose", "wipe"}]
      [] name = "wideSame" -> [scens |-> {"same"}, net |-> 2, faults |-> WideFaults]
      [] name = "wideNewKey" -> [scens |-> {"newkey"}, net |-> 2, faults |-> WideFaults]
      [] name = "wideCross" -> [scens |-> {"cross"}, net |-> 2, faults |-> WideFaults]

\* The scenario: H1 starts first under label L1. H2 takes the same label with the same key ("same") or its own
\* ("newkey"), or another label with H1's key ("cross"). H3 takes L1 with H1's key.
LabelOf(h) == IF h = "H2" /\ mix.scen = "cross" THEN "L2" ELSE "L1"
KeyOf(h) == IF h = "H2" /\ mix.scen = "newkey" THEN "k2" ELSE "k1"
TokOf(h) == CASE h = "H1" -> "o1" [] h = "H2" -> "o2" [] h = "H3" -> "o3"
Other(h) == IF h = "H1" THEN "H2" ELSE "H1" \* of H1 and H2
OtherToks(h) == {TokOf(o) : o \in Hosts \ {h}}
OtherLabel(l) == IF l = "L1" THEN "L2" ELSE "L1"

Fault(f) == f \in mix.faults /\ ~heal.on
Mark(m, name) == IF Witnessing THEN m \cup {name} ELSE m
MarkIf(cond, m, name) == IF cond THEN Mark(m, name) ELSE m
\* The store forgot the record that held this owner value, and on this label a late write of such a value changed
\* nothing since.
ForgotMark(v) == CASE v = "o1" -> "forgot1" [] v = "o2" -> "forgot2" [] v = "o3" -> "forgot3"
LateMark(l) == IF l = "L1" THEN "lateOnL1" ELSE "lateOnL2"

--------------------------------------------------------------------------------
(* Hosts and requests. An owner value is "o1" or "o2" (a host's own), "none", "rel" (the value the store wrote when
   it released the label and still records) or "dead" (a released value the store no longer records). *)

\* k: claim, put, set and clear (a confirmation) or del. old: what it carries has expired. bold: the write's outcome
\* counts from before a lapse. learned: its host knew it was replaced. held: the store's answer, not yet delivered.
\* prew: a wipe came after it was sent (witnesses only). blind: a claim names the other host, and its Start did not
\* read that owner before the entries, or had since read that host listed after a refused claim.

\* Only the edge replay and the mark "wipeReclaim" read the live entry and the last write's error of a host that has not
\* learned that it was replaced, and bold, which decides only that entry. Where Reporting is FALSE they hold "unread":
\* states that differ only in them are then one, and a step or rule that takes one for a truth value stops TLC. A
\* replaced host's live entry and error hold the truth there too, and InvStaleNeverReadyAgain reads them.
Report(v) == IF Reporting THEN v ELSE "unread"
NoReq == [k |-> "none", prev |-> "-", old |-> FALSE, bold |-> Report(FALSE), learned |-> FALSE, held |-> "-",
          prew |-> FALSE, blind |-> FALSE]
Req(k, prev, learned) == [NoReq EXCEPT !.k = k, !.prev = prev, !.learned = learned]
Pending(r) == r.k # "none" /\ r.held = "-"

(* pc is where the host's Start or its stop stands; got is the owner its last read returned; late and sent belong to
   Start. pub is the request of Start, of the publication loop or of a removal; cnf is the confirmation loop's. ecnf is
   what the engine confirms, published what the confirmation loop wrote, ev a link event it has not taken yet. overtaken
   says that a claim of the host was under way when the pass of cnf began, or has started or ended since: the code
   counts both. byEvent says that the pass of cnf is a link change's, which leaves the time of the next full rewrite as
   it was, and waited that a period passed while such a write waits, so that rewrite is due when it returns.

   The rest is history for the invariants and witnesses; no code holds it. blind is what the next claim request carries,
   rival whether another host was listed at the read of the entries after a refused claim or has changed the label's
   record since. refused says that Start failed because another host holds the label. landed says that the label records
   this host's owner because of a late claim, see LateClaimHolds. hit is for the witnesses. *)
Fresh == [pc |-> "idle", got |-> "-", prev |-> "-", late |-> FALSE, sent |-> FALSE,
          pub |-> NoReq, cnf |-> NoReq, wake |-> FALSE, ev |-> FALSE, ecnf |-> FALSE, published |-> FALSE,
          live |-> Report(FALSE), perr |-> Report(FALSE), stale |-> FALSE, permit |-> TRUE, overtaken |-> FALSE,
          blind |-> FALSE, rival |-> FALSE, refused |-> FALSE, landed |-> FALSE, byEvent |-> FALSE, waited |-> FALSE,
          hit |-> {}]

ReadingPcs == {"rdOwner", "rdHosts", "rrOwner", "rrHosts", "rrAgain"}
\* Where Start stands from its first claim until a claim is accepted.
ClaimPcs == {"claim", "claimWait", "rrOwner", "rrHosts", "rrAgain"}
Starting(x) == x.pc \in ReadingPcs \cup {"rdWait", "claim", "claimWait", "lput", "lputWait", "lclaim"}
Attached(x) == x.pc \notin {"idle", "gone"}

\* What outlives the host: that it learned it was replaced, that its Start was refused, and that its late claim holds
\* the label.
Bare(x) == [Fresh EXCEPT !.stale = x.stale, !.refused = x.refused, !.landed = x.landed]
Gone(x) == [Bare(x) EXCEPT !.pc = "gone"]
\* A failed Start tries to remove what it claimed, once, if it sent a claim and the permit is open.
Abort(x) == IF x.sent /\ x.permit THEN [Bare(x) EXCEPT !.pc = "abort", !.pub = Req("del", "-", x.stale)]
            ELSE Gone(x)

\* Start fails because another host holds the label.
Refused(x) == Abort([x EXCEPT !.refused = TRUE])

\* h's Start takes p, from the reads it just made, as the owner to claim over.
FromRead(h, x, p) == [x EXCEPT !.blind = p \in OtherToks(h) /\ (x.got # p \/ x.rival), !.rival = FALSE]

SendClaim(x, p) ==
    IF x.permit
    THEN [x EXCEPT !.pc = "claim", !.prev = p, !.sent = TRUE,
                   !.pub = [Req("claim", p, x.stale) EXCEPT !.blind = x.blind]]
    ELSE Abort(x)
\* The one normal write of a Start whose claim was accepted late.
SendLateWrite(x) == IF x.permit THEN [x EXCEPT !.pc = "lput", !.pub = Req("put", "-", x.stale)] ELSE Abort(x)

\* The publication loop.
SendPut(x) == IF x.permit /\ ~x.stale THEN [x EXCEPT !.pub = Req("put", "-", x.stale)] ELSE x
Wake(x) == IF x.wake THEN SendPut([x EXCEPT !.wake = FALSE]) ELSE x

\* One pass of the confirmation loop: renew rewrites what it published, otherwise it writes only a change.
Pass(x, renew) ==
    IF ~x.permit \/ x.stale THEN x
    ELSE IF x.ecnf /\ (renew \/ ~x.published)
    THEN [x EXCEPT !.cnf = Req("set", "-", x.stale), !.overtaken = x.pub.k = "claim", !.byEvent = ~renew]
    ELSE IF ~x.ecnf /\ x.published
    THEN [x EXCEPT !.cnf = Req("clear", "-", x.stale), !.overtaken = x.pub.k = "claim", !.byEvent = ~renew]
    ELSE x
NextPass(x) == IF x.ev THEN Pass([x EXCEPT !.ev = FALSE], FALSE) ELSE x

\* The loop's first pass, which has published nothing yet, sets the next rewrite as a renewal does.
EnterRun(x) == Pass([x EXCEPT !.pc = "run", !.got = "-", !.prev = "-", !.late = FALSE, !.sent = FALSE,
                              !.blind = FALSE, !.published = FALSE], TRUE)

MarkStale(x) == [x EXCEPT !.stale = TRUE, !.live = FALSE, !.perr = TRUE, !.wake = FALSE, !.ev = FALSE,
                          !.ecnf = FALSE, !.published = FALSE, !.pub = NoReq, !.cnf = NoReq, !.overtaken = FALSE,
                          !.byEvent = FALSE, !.waited = FALSE]

\* A claim of this host started or ended: the refusal of a confirmation write under way may be older than it.
Claimed(x) == IF x.cnf = NoReq THEN x ELSE [x EXCEPT !.overtaken = TRUE]

\* What the host does with the answer res to the request r of slot s: "ok", "stale", "unclaimed" or "err".
Continue(x, s, r, res) ==
    LET y0 == [x EXCEPT ![s] = NoReq]
        y == IF s = "cnf" THEN [y0 EXCEPT !.overtaken = FALSE] ELSE IF r.k = "claim" THEN Claimed(y0) ELSE y0
    IN CASE r.k = "del" -> Gone(y)
         [] s = "cnf" ->
              \* A link change's write that a period passed over is followed by the rewrite that came due meanwhile.
              LET z == [y EXCEPT !.byEvent = FALSE, !.waited = FALSE]
                  After(w) == IF x.waited THEN Pass(w, TRUE) ELSE NextPass(w)
              IN IF res = "stale" /\ ~x.overtaken THEN MarkStale(z)
                 ELSE IF res = "unclaimed"
                      THEN After(IF z.pub = NoReq THEN SendPut(z) ELSE [z EXCEPT !.wake = TRUE])
                 ELSE IF res = "ok" /\ z.permit THEN After([z EXCEPT !.published = (r.k = "set")])
                 ELSE After(z)
         [] s = "pub" /\ x.pc = "claim" ->
              IF res = "ok"
              THEN LET z == [y EXCEPT !.live = Report(~y.late), !.perr = Report(FALSE)]
                   IN IF y.late THEN SendLateWrite(z) ELSE EnterRun(z)
              ELSE IF res = "stale"
              THEN IF y.permit THEN [y EXCEPT !.pc = "rrOwner", !.perr = Report(TRUE)] ELSE Abort(y)
              ELSE [y EXCEPT !.pc = "claimWait", !.perr = Report(TRUE)]
         [] s = "pub" /\ x.pc = "lput" ->
              IF res = "ok" THEN EnterRun([y EXCEPT !.live = Report(~r.bold), !.perr = Report(FALSE)])
              ELSE IF res = "unclaimed"
              THEN IF y.permit
                   THEN [y EXCEPT !.pc = "lclaim", !.perr = Report(TRUE), !.pub = Req("claim", "none", y.stale)]
                   ELSE Abort(y)
              ELSE IF res = "stale" THEN Refused(y)
              ELSE [y EXCEPT !.pc = "lputWait", !.perr = Report(TRUE)]
         [] s = "pub" /\ x.pc = "lclaim" ->
              IF res = "stale" THEN Refused(y) ELSE [y EXCEPT !.pc = "lputWait"]
         [] s = "pub" /\ x.pc = "run" /\ r.k = "put" ->
              IF res = "ok" THEN Wake([y EXCEPT !.live = Report(~r.bold), !.perr = Report(FALSE)])
              ELSE IF res = "unclaimed"
              THEN IF y.permit
                   THEN Claimed([y EXCEPT !.pub = [Req("claim", "none", y.stale) EXCEPT !.bold = r.bold]])
                   ELSE Claimed([y EXCEPT !.perr = Report(TRUE)])
              ELSE IF res = "stale" THEN MarkStale(y)
              ELSE Wake([y EXCEPT !.perr = Report(TRUE)])
         [] s = "pub" /\ x.pc = "run" /\ r.k = "claim" ->
              IF res = "ok" THEN Wake([y EXCEPT !.live = Report(~r.bold), !.perr = Report(FALSE)])
              ELSE IF res = "stale" THEN MarkStale(y)
              ELSE Wake([y EXCEPT !.perr = Report(TRUE)])

--------------------------------------------------------------------------------
(* Requests on their way. *)

Orphan(h, r) == [h |-> h, k |-> r.k, prev |-> r.prev, old |-> r.old, learned |-> r.learned, prew |-> r.prew,
                 blind |-> r.blind]
Room(n, o) == o \in n \/ Cardinality(n) < mix.net
Add(n, o) == IF Room(n, o) THEN n \cup {o} ELSE n
\* The requests a host stops waiting for, the publication's before the confirmation's; past the bound they are lost.
CancelInto(n, h, x) ==
    LET n1 == IF Pending(x.pub) THEN Add(n, Orphan(h, x.pub)) ELSE n
    IN IF Pending(x.cnf) THEN Add(n1, Orphan(h, x.cnf)) ELSE n1

--------------------------------------------------------------------------------
(* The store applies a request. *)

NoEntry == [key |-> "none", by |-> "none"]
EmptyStore == [rec |-> [l \in Labels |-> "none"], ent |-> [l \in Labels |-> NoEntry],
               conf |-> [l \in Labels |-> "none"]]

Input(h, r) ==
    LET l == LabelOf(h)
        rec == store.rec[l]
        ent == store.ent[l].key
        conf == store.conf[l] # "none"
        other == store.ent[OtherLabel(l)].key = KeyOf(h)
    IN CASE r.k = "claim" -> <<"claim", TokOf(h), r.prev, r.old, KeyOf(h), rec, ent, conf, other>>
         [] r.k = "put" -> <<"put", TokOf(h), "-", r.old, KeyOf(h), rec, ent, conf, other>>
         [] r.k = "set" -> <<"set", TokOf(h), "-", r.old, "-", rec, ent, conf, FALSE>>
         [] r.k = "clear" -> <<"clear", TokOf(h), "-", FALSE, "-", rec, ent, conf, FALSE>>
         [] r.k = "del" -> <<"del", TokOf(h), "-", FALSE, "-", rec, ent, conf, FALSE>>

(* The table holds two owner values and the hosts have three. The store compares owner values only for equality, so a
   call that holds "o3" is read as the call with the same matches: the caller's value as o1, another recorded owner as
   o2, and a claim's prev that matches neither as a dead value. *)
Read(i) ==
    LET by == i[2]
        rec == i[6]
        As(v) == IF v = by THEN "o1"
                 ELSE IF v \notin Tokens THEN v
                 ELSE IF v = rec THEN "o2"
                 ELSE IF rec \in Tokens \ {by} THEN "dead" ELSE "o2"
    IN IF "o3" \in {by, i[3], rec} THEN [i EXCEPT ![2] = "o1", ![3] = As(i[3]), ![6] = As(rec)] ELSE i

(* TLC's coverage copies an operator's body, and so the whole table, at every place that leads to it, but not what a
   parameter holds. So the answer is looked up at one place and passed on as a parameter, see Apply too. *)
\* The record the table writes as o1 is the caller's.
AsCaller(h, out) == IF out[2] = "o1" THEN [out EXCEPT ![2] = TokOf(h)] ELSE out
Look(i) == StoreIndex[StoreKey(i)][i]
Answer(h, r) == AsCaller(h, Look(Read(Input(h, r))))

NewStore(h, out) ==
    LET l == LabelOf(h)
        o == OtherLabel(l)
        rec == IF out[2] = "keep" THEN store.rec[l] ELSE out[2]
        ent == IF out[3] = "keep" THEN store.ent[l]
               ELSE IF out[3] = "none" THEN NoEntry ELSE [key |-> out[3], by |-> TokOf(h)]
        conf == IF out[4] = "keep" THEN store.conf[l] ELSE IF out[4] = "none" THEN "none" ELSE TokOf(h)
        s == [rec |-> [store.rec EXCEPT ![l] = rec], ent |-> [store.ent EXCEPT ![l] = ent],
              conf |-> [store.conf EXCEPT ![l] = conf]]
    IN IF out[5]
       THEN [rec |-> [s.rec EXCEPT ![o] = "rel"], ent |-> [s.ent EXCEPT ![o] = NoEntry],
             conf |-> [s.conf EXCEPT ![o] = "none"]]
       ELSE s

\* A released owner value the store stops recording matches no record again.
Dead(v) == IF v = "rel" THEN "dead" ELSE v
DeadHost(x) == [x EXCEPT !.got = Dead(@), !.prev = Dead(@), !.pub.prev = Dead(@)]
DeadNet(n, changed) == {IF LabelOf(o.h) \in changed THEN [o EXCEPT !.prev = Dead(@)] ELSE o : o \in n}

(* The one accepted limit (README.md, "The Accepted Limit"): the label records a host's owner because a claim the host
   had stopped waiting for, sent before it learned that it was replaced, put it there. The field landed says so, and any
   other change of the label's record ends it. It excuses a write that leaves the record so, and a host that takes
   itself for replaced while the record is so. A claim the host still waits for never sets it, and neither does one sent
   after the host learned that it was replaced. *)
LateClaimHolds(l, hosts) == \E h \in Hosts : LabelOf(h) = l /\ hosts[h].landed
\* The write of request r is judged by the record it leaves behind, in the hosts after it.
Excused(r, l, after) == ~r.learned /\ LateClaimHolds(l, after)

Broken(h, r, new, after) ==
    LET l == LabelOf(h)
        rec == store.rec[l]
        changed == new # store
        owns == IF r.k = "claim" THEN rec \in {TokOf(h), r.prev} ELSE rec = TokOf(h)
    IN (IF changed /\ ~owns THEN {"owner"} ELSE {})
       \cup (IF changed /\ r.k = "claim" /\ rec = TokOf(h) THEN {"dup"} ELSE {})
       \cup (IF changed /\ hs[h].stale /\ ~Excused(r, l, after) THEN {"replaced"} ELSE {})
       \cup (IF changed /\ r.k = "claim" /\ r.blind THEN {"blind"} ELSE {})
       \cup (IF changed /\ r.k = "claim" /\ hs[h].refused /\ ~Excused(r, l, after) THEN {"taken"} ELSE {})

\* The hosts after h's request r changed the store to new. lands says that r is a claim its host no longer waits for,
\* sent before the host learned that it was replaced.
HostsAfter(h, r, new, lands) ==
    [x \in Hosts |->
        LET l == LabelOf(x)
            moved == new.rec[l] # store.rec[l]
            y == IF moved THEN [DeadHost(hs[x]) EXCEPT !.landed = lands /\ x = h] ELSE hs[x]
        IN IF x = h \/ y.pc = "idle" \/ ~moved THEN y
           ELSE LET z == IF y.pc = "rrAgain" THEN [y EXCEPT !.rival = TRUE] ELSE y
                IN IF Witnessing /\ r.k = "del" /\ y.pc \in {"rdHosts", "claim"}
                   THEN [z EXCEPT !.hit = @ \cup {"del"}] ELSE z]

\* The store applies h's request r with the answer out. late says that h stopped waiting for r before this.
Applied(h, r, n, late, out) ==
    LET new == NewStore(h, out)
        changed == {l \in Labels : new.rec[l] # store.rec[l]}
        after == HostsAfter(h, r, new, late /\ r.k = "claim" /\ ~r.learned)
        claimed == new # store /\ r.k = "claim"
        \* A claim sent before its host learned that it was replaced, and applied after that.
        back == claimed /\ hs[h].stale /\ ~r.learned
        overNone == back /\ r.prev = "none" /\ store.rec[LabelOf(h)] = "none"
        m1 == MarkIf(r.k = "claim" /\ store.rec[LabelOf(h)] = TokOf(h), marks, "repeatedClaim")
        m2 == MarkIf(out[5], m1, "crossLabelDisplacement")
        m3 == MarkIf(overNone /\ r.prew, m2, "lateClaimSentBeforeWipe")
        m4 == MarkIf(claimed /\ hs[h].refused, m3, "refusedClaimTookLabel")
        m5 == MarkIf(claimed /\ hs[h].refused /\ r.old /\ "forgot" \in marks, m4, "refusedClaimAfterRetention")
        m6 == MarkIf(back /\ r.prev = TokOf(Other(h)), m5,
                     IF marks \cap {"wiped", "forgot"} # {} THEN "lateClaimOverReclaim" ELSE "lateClaimAfterTakeover")
        l == LabelOf(h)
        \* A write of an owner the store forgot arrives late and changes nothing; then a claim sent since takes the label.
        m7 == MarkIf(late /\ r.k \in {"put", "set"} /\ r.old /\ ForgotMark(TokOf(h)) \in marks /\ new = store, m6,
                     LateMark(l))
        m8 == MarkIf(~late /\ r.k = "claim" /\ ~r.old /\ store.rec[l] = "none" /\ new.rec[l] = TokOf(h)
                         /\ LateMark(l) \in marks, m7, "lateWriteAfterForget")
    IN [st |-> new, res |-> out[1], hs |-> after, net |-> DeadNet(n, changed),
        viol |-> Broken(h, r, new, after), marks |-> m8]
Apply(h, r, n, late) == Applied(h, r, n, late, Answer(h, r))

--------------------------------------------------------------------------------
(* What the witnesses see of a host's move from x to y. *)

Seen(h, x, y, st, m) ==
    LET m1 == MarkIf(y.pc = "run" /\ x.pc # "run" /\ "del" \in x.hit, m, "startAfterCleanDelete")
        m2 == MarkIf(y.pc = "run" /\ x.pc # "run" /\ "wipe" \in x.hit, m1, "startAfterWipe")
        m3 == MarkIf(Reporting /\ x.pc = "run" /\ y.pc = "run" /\ x.pub.k = "claim" /\ y.pub.k # "claim"
                         /\ y.live /\ ~y.perr, m2, "wipeReclaim")
    IN MarkIf(y.stale /\ ~x.stale /\ h = "H2" /\ "wipeOverSuccessor" \in m3 /\ st.rec["L1"] = "o1", m3,
              "oldHostWinsAfterWipe")

\* Puts h's record after the answer res to its request r of slot s, on the hosts hx, the requests n and the marks m.
\* Here and in the steps below, \E over a set of one value computes it once: TLC computes a LET that stands directly in
\* a step again at every use.
Finish(h, s, r, res, st, hx, n, m) ==
    \E y \in {Continue(hx[h], s, r, res)} :
       /\ hs' = [hx EXCEPT ![h] = y]
       /\ net' = IF y.stale /\ ~hx[h].stale THEN CancelInto(n, h, [hx[h] EXCEPT ![s] = NoReq]) ELSE n
       /\ marks' = Seen(h, hx[h], y, st, m)

--------------------------------------------------------------------------------
(* Steps. *)

Init ==
    /\ \E name \in Mixes : \E scen \in MixDef(name).scens :
           mix = [scen |-> scen, faults |-> MixDef(name).faults, net |-> MixDef(name).net]
    /\ store = EmptyStore
    /\ hs = [h \in Hosts |-> Fresh]
    /\ net = {}
    /\ heal = [on |-> FALSE, ticked |-> FALSE]
    /\ viol = {}
    /\ marks = {}

SetHost(h, y) == hs' = [hs EXCEPT ![h] = y]

Start(h) ==
    /\ ~heal.on /\ hs[h].pc = "idle"
    /\ h = "H2" => hs["H1"].pc # "idle"
    \* H3 starts once a host has ended, with an owner value of its own.
    /\ h = "H3" => Fault("restart") /\ \E o \in {"H1", "H2"} : hs[o].pc = "gone"
    /\ SetHost(h, [hs[h] EXCEPT !.pc = "rdOwner"])
    /\ UNCHANGED <<mix, store, net, heal, viol, marks>>

\* A second Start on the Coordination of an attached host is refused.
AttachRefused(h) ==
    /\ Fault("attach") /\ Attached(hs[h])
    /\ UNCHANGED vars

\* A refused claim may end Start only when another host was listed under the label at the read of the entries, or has
\* changed the label's record since: an entry of the Start's own late claim is no reason.
RefusedBroken(x) == IF x.rival THEN {} ELSE {"refused"}

ReadServe(h) ==
    LET x == hs[h]
        l == LabelOf(h)
    IN /\ x.pc \in ReadingPcs
       /\ CASE x.pc = "rdOwner" ->
                 /\ SetHost(h, [x EXCEPT !.pc = "rdHosts", !.got = store.rec[l]])
                 /\ UNCHANGED <<viol, marks>>
            [] x.pc = "rdHosts" ->
                 /\ SetHost(h, SendClaim(FromRead(h, x, x.got), x.got))
                 /\ UNCHANGED <<viol, marks>>
            [] x.pc = "rrOwner" ->
                 /\ SetHost(h, [x EXCEPT !.pc = "rrHosts", !.got = store.rec[l]])
                 /\ UNCHANGED <<viol, marks>>
            [] x.pc = "rrHosts" ->
                 /\ IF store.ent[l].key = "none"
                    THEN SetHost(h, [FromRead(h, x, x.got) EXCEPT !.pc = "claimWait", !.prev = x.got])
                    \* An entry names no owner: the owner is read once more, after the entry.
                    ELSE SetHost(h, IF x.permit
                                    THEN [x EXCEPT !.pc = "rrAgain", !.got = "-",
                                                   !.rival = store.ent[l].by \in OtherToks(h)]
                                    ELSE Abort(x))
                 /\ UNCHANGED <<viol, marks>>
            [] x.pc = "rrAgain" ->
                 IF store.rec[l] \in {"none", TokOf(h)}
                 THEN /\ SetHost(h, [FromRead(h, [x EXCEPT !.got = store.rec[l]], store.rec[l])
                                        EXCEPT !.pc = "claimWait", !.prev = store.rec[l]])
                      /\ marks' = MarkIf(store.rec[l] = TokOf(h), marks, "ownLateClaim")
                      /\ UNCHANGED viol
                 ELSE /\ SetHost(h, Refused(x))
                      /\ viol' = viol \cup RefusedBroken(x)
                      /\ marks' = MarkIf(\E o \in Hosts \ {h} : hs[o].pc = "run", marks, "concurrentStartsOneWins")
       /\ UNCHANGED <<mix, store, net, heal>>

ReadFail(h) ==
    LET x == hs[h]
    IN /\ Fault("readfail") /\ x.pc \in ReadingPcs
       /\ SetHost(h, [x EXCEPT !.pc = IF x.pc \in {"rdOwner", "rdHosts"} THEN "rdWait" ELSE "claimWait", !.got = "-",
                               !.rival = FALSE])
       /\ UNCHANGED <<mix, store, net, heal, viol, marks>>

\* The store applies the request and the host gets its answer.
Serve(h, s) ==
    /\ Pending(hs[h][s])
    /\ \E e \in {Apply(h, hs[h][s], net, FALSE)} :
          /\ store' = e.st
          /\ viol' = viol \cup e.viol
          /\ Finish(h, s, e.hs[h][s], e.res, e.st, e.hs, e.net, e.marks)
    /\ UNCHANGED <<mix, heal>>

\* The store applies the request and the host gets an error.
Lose(h, s) ==
    /\ Fault("lose") /\ Pending(hs[h][s])
    /\ \E e \in {Apply(h, hs[h][s], net, FALSE)} :
          /\ store' = e.st
          /\ viol' = viol \cup e.viol
          /\ Finish(h, s, e.hs[h][s], "err", e.st, e.hs, e.net, e.marks)
    /\ UNCHANGED <<mix, heal>>

\* The host gets an error and the request is still on its way.
Delay(h, s) ==
    /\ Fault("delay") /\ Pending(hs[h][s])
    /\ Room(net, Orphan(h, hs[h][s]))
    /\ Finish(h, s, hs[h][s], "err", store, hs, net \cup {Orphan(h, hs[h][s])}, marks)
    /\ UNCHANGED <<mix, store, heal, viol>>

\* The store applies the request and its answer is still on its way.
Hold(h, s) ==
    /\ Fault("hold") \/ (Fault("holdcnf1") /\ h = "H1" /\ s = "cnf")
    /\ Pending(hs[h][s]) /\ hs[h][s].k # "del"
    /\ \E e \in {Apply(h, hs[h][s], net, FALSE)} :
          /\ store' = e.st
          /\ viol' = viol \cup e.viol
          /\ hs' = [e.hs EXCEPT ![h][s].held = e.res]
          /\ net' = e.net
          /\ marks' = e.marks
    /\ UNCHANGED <<mix, heal>>

\* The host, on the answer it now gets, takes itself for replaced or fails its Start for another host, while the store
\* records it as the owner.
Misreads(h, s) ==
    LET x == hs[h]
        y == Continue(x, s, x[s], x[s].held)
    IN ((y.stale /\ ~x.stale) \/ (y.refused /\ ~x.refused)) /\ store.rec[LabelOf(h)] = TokOf(h)

Deliver(h, s) ==
    /\ hs[h][s].held # "-"
    /\ \E d \in {LET excused == LateClaimHolds(LabelOf(h), hs)
                    misread == Misreads(h, s)
                    mark == IF Continue(hs[h], s, hs[h][s], hs[h][s].held).refused THEN "startRefusedBehindClaim"
                            ELSE "markedBehindClaim"
                IN [m |-> MarkIf(misread /\ excused, marks, mark), bad |-> misread /\ ~excused]} :
          /\ Finish(h, s, hs[h][s], hs[h][s].held, store, hs, net, d.m)
          /\ viol' = viol \cup (IF d.bad THEN {"recorded"} ELSE {})
    /\ UNCHANGED <<mix, store, heal>>

AsRequest(o) == [NoReq EXCEPT !.k = o.k, !.prev = o.prev, !.old = o.old, !.learned = o.learned, !.prew = o.prew,
                              !.blind = o.blind]

\* A request whose sender stopped waiting arrives.
Arrive(o) ==
    /\ o \in net
    /\ \E e \in {Apply(o.h, AsRequest(o), net \ {o}, TRUE)} :
          /\ store' = e.st
          /\ viol' = viol \cup e.viol
          /\ hs' = e.hs
          /\ net' = e.net
          /\ marks' =
                LET m1 == MarkIf(o.k = "claim" /\ e.res = "stale", e.marks, "delayedClaimRefused")
                    l == LabelOf(o.h)
                    behind == /\ o.k = "claim" /\ store.rec[l] # TokOf(o.h) /\ e.st.rec[l] = TokOf(o.h)
                              /\ \E s \in {"pub", "cnf"} : e.hs[o.h][s].held = "stale"
                IN MarkIf(behind, m1, IF store.rec[l] \in Owners THEN "behindOverOwner" ELSE "behindOverNone")
    /\ UNCHANGED <<mix, heal>>

(* A period passes: every retry and refresh of a loop that waits for no answer is due. A loop whose request is under way
   keeps waiting, as Start does for the answer to a read, so a retry can fall due while the other host, or the same
   host's other loop, still waits. A period does not pass while a link change's write holds a link event behind it: once
   answered, the code takes that event or the due rewrite first, either one. A full rewrite's write sets the next one when
   it returns, so nothing is due behind it. *)
TickHost(x) ==
    CASE x.pc = "rdWait" -> IF x.permit THEN [x EXCEPT !.pc = "rdOwner"] ELSE Abort(x)
      [] x.pc = "claimWait" -> SendClaim(x, x.prev)
      [] x.pc = "lputWait" -> SendLateWrite(x)
      [] x.pc = "run" ->
           IF x.permit /\ ~x.stale
           THEN LET y == IF x.pub = NoReq THEN SendPut(x) ELSE x
                IN IF y.cnf = NoReq THEN Pass(y, TRUE) ELSE [y EXCEPT !.waited = y.byEvent]
           ELSE x
      [] OTHER -> x

\* No request of a host and no read of its Start is under way.
Quiet == \A h \in Hosts : hs[h].pub = NoReq /\ hs[h].cnf = NoReq /\ hs[h].pc \notin ReadingPcs

Tick ==
    /\ \A h \in Hosts : ~(hs[h].ev /\ hs[h].byEvent)
    /\ \E h \in Hosts : Attached(hs[h])
    /\ hs' = [h \in Hosts |-> TickHost(hs[h])]
    \* The period that InvSurvivingHostListed counts finds no request under way.
    /\ heal' = [heal EXCEPT !.ticked = heal.on /\ (@ \/ Quiet)]
    /\ UNCHANGED <<mix, store, net, viol, marks>>

\* The engine's direct path to the one enrolled device comes or goes. No link event meets a link change's write that a
\* period has passed over: the code then takes the event or the due rewrite first, either one.
Toggle(h) ==
    LET x == hs[h]
        y == [x EXCEPT !.ecnf = ~@]
    IN /\ Fault("conf") \/ (Fault("conf1") /\ h = "H1")
       /\ Starting(x) \/ (x.pc = "run" /\ ~x.stale /\ x.permit /\ ~x.ev /\ ~x.waited)
       /\ SetHost(h, IF x.pc # "run" THEN y ELSE IF y.cnf = NoReq THEN Pass(y, FALSE) ELSE [y EXCEPT !.ev = TRUE])
       /\ UNCHANGED <<mix, store, net, heal, viol, marks>>

PermitEnd(h) ==
    LET x == hs[h]
    IN /\ Fault(IF h = "H1" THEN "permit1" ELSE "permit2")
       /\ x.permit /\ (Starting(x) \/ x.pc \in {"run", "drain"})
       /\ SetHost(h, [x EXCEPT !.permit = FALSE, !.ecnf = FALSE, !.ev = FALSE, !.wake = FALSE, !.published = FALSE])
       /\ UNCHANGED <<mix, store, net, heal, viol, marks>>

\* Start's context ends.
Cancel(h) ==
    /\ Fault("cancel") /\ Starting(hs[h])
    /\ SetHost(h, Abort(hs[h]))
    /\ net' = CancelInto(net, h, hs[h])
    /\ UNCHANGED <<mix, store, heal, viol, marks>>

\* The process of a host ends, with what it had sent still on its way.
Crash(h) ==
    /\ Fault("crash") /\ Attached(hs[h])
    /\ SetHost(h, Gone(hs[h]))
    /\ net' = CancelInto(net, h, hs[h])
    /\ UNCHANGED <<mix, store, heal, viol, marks>>

\* Shutdown up to the engine's drain: both loops have ended.
Shutdown(h) ==
    LET x == hs[h]
    IN /\ Fault("stop") /\ x.pc = "run"
       /\ SetHost(h, [x EXCEPT !.pc = "drain", !.pub = NoReq, !.cnf = NoReq, !.wake = FALSE, !.ev = FALSE,
                               !.published = FALSE, !.ecnf = FALSE, !.overtaken = FALSE, !.byEvent = FALSE,
                               !.waited = FALSE,
                               !.perr = IF x.pub # NoReq /\ ~x.stale THEN Report(TRUE) ELSE @])
       /\ net' = CancelInto(net, h, x)
       /\ UNCHANGED <<mix, store, heal, viol, marks>>

DrainDone(h) ==
    LET x == hs[h]
    IN /\ x.pc = "drain"
       /\ SetHost(h, IF x.permit /\ ~x.stale THEN [x EXCEPT !.pc = "sdel", !.pub = Req("del", "-", x.stale)]
                     ELSE Gone(x))
       /\ viol' = viol \cup (IF x.cnf # NoReq \/ x.pub # NoReq THEN {"order"} ELSE {})
       /\ UNCHANGED <<mix, store, net, heal, marks>>

\* Close, of a running host or during its Shutdown: no removal starts, and one under way is canceled.
Close(h) ==
    /\ Fault("close") /\ hs[h].pc \in {"run", "drain", "sdel"}
    /\ SetHost(h, Gone(hs[h]))
    /\ net' = CancelInto(net, h, hs[h])
    /\ UNCHANGED <<mix, store, heal, viol, marks>>

Sent(r) == IF Witnessing /\ r.k # "none" THEN [r EXCEPT !.prew = TRUE] ELSE r

\* The store loses its records.
Wipe ==
    /\ Fault("wipe")
    /\ \E changed \in {{l \in Labels : store.rec[l] # "none"}} :
          /\ store' = EmptyStore
          /\ hs' = [h \in Hosts |->
                 LET x == IF LabelOf(h) \in changed THEN [DeadHost(hs[h]) EXCEPT !.landed = FALSE] ELSE hs[h]
                     y == [x EXCEPT !.pub = Sent(@), !.cnf = Sent(@)]
                 IN IF Witnessing /\ x.pc \in {"rdHosts", "claim"} /\ x.got # "none"
                    THEN [y EXCEPT !.hit = @ \cup {"wipe"}] ELSE y]
          /\ net' = {IF Witnessing THEN [o EXCEPT !.prew = TRUE] ELSE o : o \in DeadNet(net, changed)}
    /\ marks' = MarkIf(store.rec["L1"] = "o2", Mark(marks, "wiped"), "wipeOverSuccessor")
                    \ {LateMark(l) : l \in Labels}
    /\ UNCHANGED <<mix, heal, viol>>

\* Every entry and confirmation, and what a request on its way carries, expires.
Expiring == {"claim", "put", "set"}
Age(r) == IF r.k = "none" THEN r ELSE [r EXCEPT !.old = r.k \in Expiring, !.bold = Report(r.k \in {"claim", "put"})]
AgeHost(x) == [x EXCEPT !.live = IF x.stale THEN FALSE ELSE Report(FALSE), !.pub = Age(@), !.cnf = Age(@),
                        !.late = @ \/ x.pc \in ClaimPcs]
AgeNet(n) == {IF o.k \in Expiring THEN [o EXCEPT !.old = TRUE] ELSE o : o \in n}
Expired == [store EXCEPT !.ent = [l \in Labels |-> NoEntry], !.conf = [l \in Labels |-> "none"]]

Lapse ==
    /\ Fault("lapse")
    /\ store' = Expired
    /\ hs' = [h \in Hosts |-> AgeHost(hs[h])]
    /\ net' = AgeNet(net)
    /\ UNCHANGED <<mix, heal, viol, marks>>

\* A third of the presence TTL passes since a Start's first claim, and nothing expires: a claim that is accepted from
\* here on writes once more.
Slow ==
    /\ Fault("slow") /\ \E h \in Hosts : hs[h].pc \in ClaimPcs /\ ~hs[h].late
    /\ hs' = [h \in Hosts |-> IF hs[h].pc \in ClaimPcs THEN [hs[h] EXCEPT !.late = TRUE] ELSE hs[h]]
    /\ UNCHANGED <<mix, store, net, heal, viol, marks>>

\* HostOwnerRetention passes too: the store forgets every record. What follows for the hosts, the requests on their way
\* and the witnesses is read from the records the store no longer holds.
Forget ==
    /\ Fault("forget")
    /\ store' = EmptyStore
    /\ \E dropped \in {{l \in Labels : store.rec[l] # "none"}} :
          /\ hs' = [h \in Hosts |->
                 AgeHost(IF LabelOf(h) \in dropped THEN [DeadHost(hs[h]) EXCEPT !.landed = FALSE] ELSE hs[h])]
          /\ net' = AgeNet(DeadNet(net, dropped))
          /\ marks' = IF Witnessing
                      THEN marks \cup {"forgot"}
                               \cup {ForgotMark(store.rec[l]) : l \in {x \in dropped : store.rec[x] \in Tokens}}
                      ELSE marks
    /\ UNCHANGED <<mix, heal, viol>>

\* The faults stop: nothing is lost, delayed or wiped from here on, and nothing old is still on its way.
Heal ==
    /\ Fault("heal") /\ \E h \in Hosts : hs[h].pc = "run"
    /\ heal' = [on |-> TRUE, ticked |-> FALSE]
    /\ net' = {}
    /\ UNCHANGED <<mix, store, hs, viol, marks>>

Done ==
    /\ \A h \in Hosts : hs[h].pc = "gone" \/ (h = "H3" /\ hs[h].pc = "idle")
    /\ net = {}
    /\ UNCHANGED vars

Next ==
    \/ \E h \in Hosts : Start(h)
    \/ \E h \in Hosts : AttachRefused(h)
    \/ \E h \in Hosts : ReadServe(h)
    \/ \E h \in Hosts : ReadFail(h)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Serve(h, s)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Lose(h, s)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Delay(h, s)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Hold(h, s)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Deliver(h, s)
    \/ \E o \in net : Arrive(o)
    \/ Tick
    \/ \E h \in Hosts : Toggle(h)
    \/ \E h \in Hosts : PermitEnd(h)
    \/ \E h \in Hosts : Cancel(h)
    \/ \E h \in Hosts : Crash(h)
    \/ \E h \in Hosts : Shutdown(h)
    \/ \E h \in Hosts : DrainDone(h)
    \/ \E h \in Hosts : Close(h)
    \/ Wipe
    \/ Lapse
    \/ Slow
    \/ Forget
    \/ Heal
    \/ Done

Spec == Init /\ [][Next]_vars

(* The wide configurations search every behavior of up to WideSteps steps. In a constraint TLC's "level" is that of the
   state being expanded, one more than the steps that led to it, and TLC checks the invariants also on a successor that
   the constraint drops, so the last states checked are WideSteps steps in. With one TLC worker each state is first met
   by a shortest behavior, so no behavior within the length is lost; with more workers one could be. *)
WideSteps == 14
WideBound == TLCGet("level") < WideSteps

--------------------------------------------------------------------------------
(* Invariants. *)

\* A replaced host changes nothing, but under the accepted late claim.
InvReplacedHostWritesOnlyUnderLateClaim == "replaced" \notin viol

\* No request changes what its owner value does not hold. A Start claims over the other host only with the owner it
\* read before the entries, and never after a refused claim once it has read that host listed.
InvNoStaleMutation == viol \cap {"owner", "blind"} = {}

\* Readers see entries and confirmations of the recorded owner only.
InvReadersCurrentOwnerOnly ==
    \A l \in Labels : /\ store.ent[l].key # "none" => store.ent[l].by = store.rec[l]
                      /\ store.conf[l] # "none" => store.conf[l] = store.rec[l]

\* A host that learned it was replaced is not ready again and writes nothing more.
InvStaleNeverReadyAgain ==
    \A h \in Hosts : (hs[h].stale /\ hs[h].pc # "gone") =>
        ~hs[h].live /\ hs[h].perr /\ hs[h].pub = NoReq /\ hs[h].cnf = NoReq

InvDuplicateClaimNoMutation == "dup" \notin viol

\* A refused claim ends Start only for another host: one listed under the label at the read of the entries, or one that
\* changed the label's record since.
InvStartNotRefusedWithoutLiveHost == "refused" \notin viol

\* A Start that was refused takes no label afterwards, but by the accepted late claim.
InvRefusedStartTakesNoLabel == "taken" \notin viol

\* A host takes itself for replaced, or fails its Start on a late answer, only while the store records another owner
\* for its label, or none, or while the accepted late claim holds the label.
InvReplacedOnlyUnderAnotherOwner == "recorded" \notin viol

\* A running host claims its label again only over no owner: it takes the label back from no recorded one.
InvRunningHostClaimsOnlyOverNone ==
    \A h \in Hosts : (hs[h].pc = "run" /\ hs[h].pub.k = "claim") => hs[h].pub.prev = "none"

\* The removal of the entry starts after both loops have ended.
InvShutdownAndCloseOrder ==
    /\ "order" \notin viol
    /\ \A h \in Hosts : hs[h].pub.k = "del" => hs[h].cnf = NoReq

(* Once the faults stop, a host with no other host beside it but replaced ones, holding its label or finding it
   unrecorded, is listed after one period and the store's answers to what it sends then. *)
Survivor(h) ==
    /\ hs[h].pc = "run" /\ ~hs[h].stale /\ hs[h].permit
    /\ \A o \in Hosts \ {h} : hs[o].pc \in {"idle", "gone"} \/ hs[o].stale
    /\ store.rec[LabelOf(h)] \in {"none", TokOf(h)}
InvSurvivingHostListed ==
    \A h \in Hosts : (heal.ticked /\ Survivor(h) /\ hs[h].pub = NoReq /\ hs[h].cnf = NoReq) =>
        store.ent[LabelOf(h)].key = KeyOf(h)

--------------------------------------------------------------------------------
(* Witnesses: each must be violated, so the configuration reaches what it names. *)

NoRestartedHostRuns == hs["H3"].pc # "run"
NoRepeatedClaim == "repeatedClaim" \notin marks
NoStartAfterCleanDelete == "startAfterCleanDelete" \notin marks
NoStartAfterWipe == "startAfterWipe" \notin marks
NoConcurrentStartsOneWins == "concurrentStartsOneWins" \notin marks
NoDelayedClaimRefused == "delayedClaimRefused" \notin marks
NoLateWriteAfterForget == "lateWriteAfterForget" \notin marks
NoCrossLabelDisplacement == "crossLabelDisplacement" \notin marks
NoWipeReclaim == "wipeReclaim" \notin marks
NoOldHostWinsAfterWipe == "oldHostWinsAfterWipe" \notin marks
NoLateClaimSentBeforeWipe == "lateClaimSentBeforeWipe" \notin marks
NoOwnLateClaim == "ownLateClaim" \notin marks
NoRefusedClaimAfterRetention == "refusedClaimAfterRetention" \notin marks
\* The ends of the accepted late claim, each reached so that the invariants above are judged on it.
\* A refused Start's claim took the label: its host is gone and the other host learned that it was replaced, so the
\* label lists no host.
NoNoHostAfterRefusedClaim ==
    ~("refusedClaimTookLabel" \in marks /\ hs["H1"].stale /\ hs["H2"].pc = "gone" /\ store.ent["L1"].key = "none")
\* A replaced host's claim took the label back from a host that claimed it again after a loss of records: both hosts
\* have learned that they were replaced.
NoNoHostAfterReclaimedClaim == ~("lateClaimOverReclaim" \in marks /\ hs["H1"].stale /\ hs["H2"].stale)
\* A host marked itself on a refusal its own late claim had overtaken, and the other host learned that it was replaced.
\* The claim found no owner, or the other host's.
NoNoHostAfterRefusalBehindClaim ==
    ~({"behindOverNone", "markedBehindClaim"} \subseteq marks /\ hs["H1"].stale /\ hs["H2"].stale)
NoNoHostAfterRefusalBehindClaimOverOwner ==
    ~({"behindOverOwner", "markedBehindClaim"} \subseteq marks /\ hs["H1"].stale /\ hs["H2"].stale)
\* The same when the refusal fails a Start, which removes what it claimed: the other host is then refused too.
NoNoHostAfterStartRefusedBehindClaim ==
    ~("startRefusedBehindClaim" \in marks /\ \E h \in Hosts : hs[h].refused /\ hs[h].pc = "gone" /\ hs[Other(h)].stale)
\* A replaced host's claim took the label back without any loss of records: a Start had taken it over once the other
\* host's entry lapsed. Both hosts have learned that they were replaced.
NoNoHostAfterLateClaimAfterTakeover ==
    ~("lateClaimAfterTakeover" \in marks /\ hs["H1"].stale /\ hs["H2"].stale)
=============================================================================
