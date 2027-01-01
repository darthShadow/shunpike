---- MODULE CoordClient ----
\* The coordination client's netmap requests across refusals, 429 answers and lost networks, and the generations of a
\* device's coordination run. README.md says which code each step is and what is trusted.
\*
\* The two parts share no state and never happen in one behavior: part says which one a behavior is.
EXTENDS Integers, FiniteSets, coordclient_table

CONSTANTS
  Netmaps,  \* the host lists the service can have: "none" lists no host, every other one host of its own
  Runs      \* how many coordination runs the device starts, one after the other

VARIABLES
  part,     \* "client" or "device"
  \* The netmap worker.
  pc,       \* "top": about to ask; "sent": the service has the request; "body": its answer is being read; "wait"
  ver,      \* the version the worker's loop holds: the netmap it names, or "-" for none
  named,    \* the version the request in flight names
  resend,   \* the call lost its network and asks again without a version
  cut,      \* a refusal ended the request in flight
  got,      \* the netmap of the answer being read
  why,      \* the wait under way: "idle" after an answer with nothing new, "retry" after a failure
  \* The client.
  expired,  \* a refusal removed the peers and no netmap was applied since
  peers,    \* the netmap whose hosts the engine has as peers
  old,      \* the loop's version was learned before the latest refusal
  \* The service.
  listed,   \* the netmap the service has now
  healed,   \* no fault happens from here on
  late,     \* waits and held answers since healing that found the peers wrong, up to Deadline
  \* The device.
  gen,      \* the current coordination run
  run,      \* where each run's loop is
  slot,     \* "set": the current run has a Retry-After waiting for its loop
  foreign   \* a replaced run read or cleared that slot

clientVars == <<pc, ver, named, resend, cut, got, why, expired, peers, old, listed, healed, late>>
deviceVars == <<gen, run, slot, foreign>>
vars == <<part, pc, ver, named, resend, cut, got, why, expired, peers, old, listed, healed, late,
          gen, run, slot, foreign>>

NoVersion == "-"
Versions == Netmaps \cup {NoVersion}
Gens == 1..Runs
Deadline == 2

Client == part = "client"
Device == part = "device"

-----------------------------------------------------------------------------
\* The rules that engine/coordclient/testdata/coordclient_table.tla holds the code to.

\* The version a request names: none while a refusal has left the client without peers.
Named(v, e) == IF v /= NoVersion /\ ~e THEN v ELSE NoVersion

\* The service holds a request that names the netmap it has, and answers any other at once.
Held(n, have) == n = have

Refusals == {"401", "403", "cut", "late"}

\* What one request leaves behind: the peers, the refusal mark, the loop's version and the wait in seconds before the
\* next request, when the service asks for 7 seconds with every status that refuses. a is a netmap, or "429", "500",
\* "401", "403", "broken" (the answer broke off in its body), "cut" (a refusal ended the request) or "late" (a netmap
\* that a refusal overtook).
Answered(v, p, e, a) ==
  IF a \in Refusals THEN
    [peers |-> "none", expired |-> TRUE, ver |-> NoVersion, wait |-> IF a \in {"401", "403"} THEN 7 ELSE 1]
  ELSE IF a \in {"429", "500"} THEN
    [peers |-> p, expired |-> e, ver |-> IF a = "429" THEN v ELSE NoVersion, wait |-> 7]
  ELSE IF a = "broken" THEN
    [peers |-> p, expired |-> e, ver |-> NoVersion, wait |-> 1]
  ELSE [peers |-> a, expired |-> FALSE, ver |-> a, wait |-> IF a = v THEN 1 ELSE 0]

TableNetmaps == {"none", "x", "y"}
TableVersions == TableNetmaps \cup {NoVersion}
TableAnswers == TableNetmaps \cup Refusals \cup {"429", "500", "broken"}

\* A row starts with the peers of "x", or with none after a refusal.
RowOf(in) ==
  LET v == in[1]
      e == in[2]
      o == Answered(v, IF e THEN "none" ELSE "x", e, in[3])
  IN <<Named(v, e), o.peers, o.expired, o.ver, o.wait>>

ASSUME TableIsTotal ==
  /\ Cardinality(Rows) = Cardinality(TableVersions) * 2 * Cardinality(TableAnswers)
  /\ {row[1] : row \in Rows} = TableVersions \X BOOLEAN \X TableAnswers
ASSUME TableIsRule == \A row \in Rows : row[2] = RowOf(row[1])

ASSUME HoldIsRule ==
  /\ Cardinality(HoldRows) = 3
  /\ {row[1] : row \in HoldRows} = {NoVersion, "current", "other"}
  /\ \A row \in HoldRows :
       row[2] = Held(CASE row[1] = "current" -> "x" [] row[1] = "other" -> "y" [] OTHER -> NoVersion, "x")

-----------------------------------------------------------------------------
TypeOK ==
  /\ part \in {"client", "device"}
  /\ pc \in {"top", "sent", "body", "wait"}
  /\ ver \in Versions
  /\ named \in Versions
  /\ resend \in BOOLEAN
  /\ cut \in BOOLEAN
  /\ got \in Versions
  /\ why \in {"-", "idle", "retry"}
  /\ expired \in BOOLEAN
  /\ peers \in Netmaps
  /\ old \in BOOLEAN
  /\ listed \in Netmaps
  /\ healed \in BOOLEAN
  /\ late \in 0..Deadline
  /\ gen \in Gens
  /\ run \in [Gens -> {"none", "call", "failed", "checked", "sleep", "gone"}]
  /\ slot \in {"none", "set"}
  /\ foreign \in BOOLEAN

\* A run has been registered and has applied the netmap "x" that the service still has.
Init ==
  /\ part \in {"client", "device"}
  /\ pc = "top"
  /\ ver = "x"
  /\ named = NoVersion
  /\ resend = FALSE
  /\ cut = FALSE
  /\ got = NoVersion
  /\ why = "-"
  /\ expired = FALSE
  /\ peers = "x"
  /\ old = FALSE
  /\ listed = "x"
  /\ healed = FALSE
  /\ late = 0
  /\ gen = 1
  /\ run = [g \in Gens |-> IF g = 1 THEN "call" ELSE "none"]
  /\ slot = "none"
  /\ foreign = FALSE

-----------------------------------------------------------------------------
\* The netmap worker and the client.

\* One more wait or held answer after healing, if the peers are still wrong.
Slower == IF healed /\ peers /= listed /\ late < Deadline THEN late + 1 ELSE late

\* The request reads the refusal context and the mark together, builds its address and reaches the service.
Send ==
  /\ Client
  /\ pc = "top"
  /\ pc' = "sent"
  /\ named' = IF resend THEN NoVersion ELSE Named(ver, expired)
  /\ resend' = FALSE
  /\ cut' = FALSE
  /\ UNCHANGED <<part, ver, got, why, expired, peers, old, listed, healed, late, deviceVars>>

\* The service answers at once with the netmap it has. The answer can have left before a refusal ended the request.
RecvOK ==
  /\ Client
  /\ pc = "sent"
  /\ ~Held(named, listed)
  /\ pc' = "body"
  /\ got' = listed
  /\ UNCHANGED <<part, ver, named, resend, cut, why, expired, peers, old, listed, healed, late, deviceVars>>

\* The service held the request for its whole hold and answers with the netmap it has, which is the one named.
RecvHeld ==
  /\ Client
  /\ pc = "sent"
  /\ Held(named, listed)
  /\ ~cut
  /\ pc' = "body"
  /\ got' = listed
  /\ late' = Slower
  /\ UNCHANGED <<part, ver, named, resend, cut, why, expired, peers, old, listed, healed, deviceVars>>

\* The request is over with answer a. The loop holds the next version, and waits or asks again.
Finish(a, reason) ==
  LET o == Answered(ver, peers, expired, a) IN
  /\ peers' = o.peers
  /\ expired' = o.expired
  /\ ver' = o.ver
  /\ old' = (a = "429" /\ old)
  /\ pc' = IF o.wait = 0 THEN "top" ELSE "wait"
  /\ why' = IF o.wait = 0 THEN "-" ELSE reason
  /\ named' = NoVersion
  /\ cut' = FALSE
  /\ got' = NoVersion
  /\ UNCHANGED <<part, resend, listed, healed, late, deviceVars>>

\* apply drops an answer to a request that began before a refusal.
Apply ==
  /\ Client
  /\ pc = "body"
  /\ IF cut THEN Finish("late", "retry") ELSE Finish(got, "idle")

\* The answer breaks off partway through its body: the connection is lost, or a refusal canceled the request.
ReadBroken ==
  /\ Client
  /\ pc = "body"
  /\ ~(healed /\ ~cut)
  /\ Finish(IF cut THEN "cut" ELSE "broken", "retry")

Recv429 ==
  /\ Client
  /\ pc = "sent"
  /\ ~healed
  /\ Finish("429", "retry")

\* Any other failure before a netmap answer: a 5xx status, or a connection that breaks first.
RecvError ==
  /\ Client
  /\ pc = "sent"
  /\ ~healed
  /\ Finish("500", "retry")

\* The netmap request itself is answered 401 or 403.
RecvRefused ==
  /\ Client
  /\ pc = "sent"
  /\ ~healed
  /\ Finish("401", "retry")

\* The request ends because a refusal canceled it.
RecvCanceled ==
  /\ Client
  /\ pc = "sent"
  /\ cut
  /\ Finish("cut", "retry")

\* The engine leaves the network under a request: the same call asks again, without a version.
NetworkChange ==
  /\ Client
  /\ pc \in {"sent", "body"}
  /\ ~healed
  /\ pc' = "top"
  /\ resend' = TRUE
  /\ named' = NoVersion
  /\ cut' = FALSE
  /\ got' = NoVersion
  /\ UNCHANGED <<part, ver, why, expired, peers, old, listed, healed, late, deviceVars>>

Wake ==
  /\ pc' = "top"
  /\ why' = "-"
  /\ late' = Slower
  /\ UNCHANGED <<part, ver, named, resend, cut, got, expired, peers, old, listed, healed, deviceVars>>

IdleWake ==
  /\ Client
  /\ pc = "wait"
  /\ why = "idle"
  /\ Wake

RetryWake ==
  /\ Client
  /\ pc = "wait"
  /\ why = "retry"
  /\ Wake

\* A registration is answered 401 or 403 while the netmap worker is anywhere: the peers go, and a request in flight is
\* canceled. A wait under way goes on.
RegisterRefused ==
  /\ Client
  /\ ~healed
  /\ expired' = TRUE
  /\ peers' = "none"
  /\ cut' = (pc \in {"sent", "body"})
  /\ old' = (ver /= NoVersion)
  /\ UNCHANGED <<part, pc, ver, named, resend, got, why, listed, healed, late, deviceVars>>

ListingChanges(n) ==
  /\ Client
  /\ ~healed
  /\ n /= listed
  /\ listed' = n
  /\ UNCHANGED <<part, pc, ver, named, resend, cut, got, why, expired, peers, old, healed, late, deviceVars>>

\* Every fault ends: no refusal, failure, lost network or change of the host list follows.
Heal ==
  /\ Client
  /\ ~healed
  /\ healed' = TRUE
  /\ UNCHANGED <<part, pc, ver, named, resend, cut, got, why, expired, peers, old, listed, late, deviceVars>>

-----------------------------------------------------------------------------
\* The device's coordination runs.

\* A status of run g reaches the device, with a Retry-After or without one. Only the current run's counts: it replaces
\* what was kept, and one without a Retry-After leaves nothing to wait for.
DevStatus(g, asks) ==
  /\ Device
  /\ run[g] /= "none"
  /\ slot' = IF g /= gen THEN slot ELSE IF asks THEN "set" ELSE "none"
  /\ UNCHANGED <<part, clientVars, gen, run, foreign>>

\* The first registration or netmap of run g fails.
DevFail(g) ==
  /\ Device
  /\ run[g] = "call"
  /\ run' = [run EXCEPT ![g] = "failed"]
  /\ UNCHANGED <<part, clientVars, gen, slot, foreign>>

\* The loop reads its context, which a replacement has ended.
DevCheck(g) ==
  /\ Device
  /\ run[g] = "failed"
  /\ run' = [run EXCEPT ![g] = IF g = gen THEN "checked" ELSE "gone"]
  /\ UNCHANGED <<part, clientVars, gen, slot, foreign>>

\* Under the device's lock the loop takes the Retry-After and starts its back-off, unless it was replaced since it
\* read its context.
DevTake(g) ==
  /\ Device
  /\ run[g] = "checked"
  /\ run' = [run EXCEPT ![g] = IF g = gen THEN "sleep" ELSE "gone"]
  /\ slot' = IF g = gen THEN "none" ELSE slot
  /\ foreign' = (foreign \/ (g /= gen /\ slot' /= slot))
  /\ UNCHANGED <<part, clientVars, gen>>

DevWake(g) ==
  /\ Device
  /\ run[g] = "sleep"
  /\ run' = [run EXCEPT ![g] = IF g = gen THEN "call" ELSE "gone"]
  /\ UNCHANGED <<part, clientVars, gen, slot, foreign>>

\* A new host, or a credential that follows a refused one, replaces the run: a new generation with no Retry-After.
DevReplace ==
  /\ Device
  /\ gen < Runs
  /\ gen' = gen + 1
  /\ run' = [run EXCEPT ![gen + 1] = "call"]
  /\ slot' = "none"
  /\ UNCHANGED <<part, clientVars, foreign>>

-----------------------------------------------------------------------------
Next ==
  \/ Send
  \/ RecvOK
  \/ RecvHeld
  \/ Apply
  \/ ReadBroken
  \/ Recv429
  \/ RecvError
  \/ RecvRefused
  \/ RecvCanceled
  \/ NetworkChange
  \/ IdleWake
  \/ RetryWake
  \/ RegisterRefused
  \/ \E n \in Netmaps : ListingChanges(n)
  \/ Heal
  \/ \E g \in Gens, asks \in BOOLEAN : DevStatus(g, asks)
  \/ \E g \in Gens : DevFail(g)
  \/ \E g \in Gens : DevCheck(g)
  \/ \E g \in Gens : DevTake(g)
  \/ \E g \in Gens : DevWake(g)
  \/ DevReplace

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* No request still in flight and not canceled names a version learned before a refusal.
InvNoStaleVersionAfterRefusal == (pc = "sent" /\ ~cut /\ named /= NoVersion) => ~old

\* While a request that a refusal ended is not over, no step brings a peer back: no answer older than the refusal is
\* applied.
InvNoOlderAnswerRestores == [][cut => peers' = "none"]_vars

\* A 429 keeps the version, and a wait ends only by its own end: a refusal does not cut it short.
InvPreserve429 ==
  [][/\ Recv429 => ver' = ver /\ pc' = "wait"
     /\ (pc = "wait" /\ pc' /= "wait") => (pc' = "top" /\ UNCHANGED <<ver, expired, peers>>)]_vars

\* After healing the peers are right before the second wait or held answer.
InvContentsRestored == late >= Deadline => peers = listed

InvOldDevGenNoMutate == ~foreign

-----------------------------------------------------------------------------
\* Each witness configuration must violate its property, so the model reaches the order it names.
NoRefusalBeforeSend == ~(pc = "top" /\ ver /= NoVersion /\ expired)
\* Only a 429 leaves a version to a failed request, so this is a refusal that comes while the worker waits after one.
NoRefusalDuring429 == [][~(pc = "wait" /\ why = "retry" /\ ver /= NoVersion /\ ~expired /\ expired')]_vars
NoHeldAnswer == ~(pc = "sent" /\ named = listed)
NoRecovery == ~(healed /\ late = 1 /\ peers = listed)
NoStaleRunWithWait == ~(gen = 2 /\ run[1] = "checked" /\ slot = "set")
====
