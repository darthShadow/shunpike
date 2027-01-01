------------------------- MODULE DirectoryRevocation -------------------------
(***************************************************************************)
(* What one replica still shows of a device whose access was removed: the  *)
(* peer directory with its reads in flight, the host's eviction, and the   *)
(* signaling region with its revocation sweep.  The store is shared, and   *)
(* another replica writes it at any point.  A directory never writes the   *)
(* store, so one replica beside those writes covers each of several.       *)
(*                                                                         *)
(* The local rules are not restated here: they are the rows that the Go    *)
(* tests generate from the code, and the steps below compose them.         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC,
        directory_revocation_table,
        directory_revocation_region_table,
        directory_revocation_sweep_table

CONSTANTS
    Mode,       \* "local", "directory" or "signaling"
    Devs,       \* enrollments, a subset of {"d1", "d2"}
    Keys,       \* node keys, a subset of {"k1", "k2"}
    Streams,    \* signaling streams, {"s1", "s2"} when they are modeled
    Forwarders, \* packet forwarders for one key, {"f1", "f2"} when modeled
    Track,      \* FALSE drops the history the properties read; no step reads it
    Owing       \* TRUE also records what refresh passes owe a removal

VARIABLES
    store,      \* per key: the device the store holds it for, or "none"
    cache,      \* per key: "no", "miss" or the device shown
    pend,       \* per key: the directory read in flight
    slot,       \* per key: what the refresh pass in flight does with the entry
    refreshing, \* a refresh pass is in flight
    op,         \* the local enrollment change in flight
    due,        \* history: what refresh passes still owe a removal made before them
    strm,       \* per stream: <<status, key>>
    lease,      \* per key: the store holds a lease for it
    held,       \* per key: the directory holds it, as the sweep sees it
    healed,     \* store reads no longer fail
    sweep,      \* the revocation pass in flight
    fwd,        \* registered forwarders
    gone, moved, owe, owed, flags    \* history

dirvars == <<store, cache, pend, slot, refreshing, op, due>>
sigvars == <<strm, lease, held, healed, sweep, fwd>>
history == <<gone, moved, owe, owed, flags>>
vars == <<store, cache, pend, slot, refreshing, op, due, strm, lease, held,
          healed, sweep, fwd, gone, moved, owe, owed, flags>>

NoDev == "none"
NoRead == [on |-> FALSE, ans |-> "absent", again |-> FALSE, hit |-> FALSE]
NoOp == [kind |-> "idle", dev |-> NoDev, key |-> "none", tries |-> 0,
         keys |-> {}, why |-> "none"]

Local == Mode = "local"
Directory == Mode = "directory"
Signaling == Mode = "signaling"
Peers == Local \/ Directory

(***************************************************************************)
(* The domains the tables answer for: every local state, not only those a  *)
(* run builds.  They do not depend on the constants.                       *)
(***************************************************************************)
TableEntries == {"no", "miss", "d1", "d2"}
TableSlots(e) ==
    CASE e = "no" -> {"none"}
      [] e = "miss" -> {"none", "miss"}
      [] OTHER -> {"none", "keep", "gone", "rechecked"}
TablePends ==
    {<<FALSE, "absent", FALSE, FALSE>>}
    \cup {<<TRUE, "absent", a, FALSE>> : a \in BOOLEAN}
    \cup {<<TRUE, d, a, h>> : d \in {"d1", "d2"}, a \in BOOLEAN, h \in BOOLEAN}
Locals == UNION {{<<e, p, s>> : p \in TablePends, s \in TableSlots(e)} : e \in TableEntries}
InFlight == {l \in Locals : l[2][1]}
RecheckInputs == {<<d, l>> : d \in {"d1", "d2"}, l \in Locals}

\* A stream is <<status, key>>. "checked" passed admission and is not yet
\* registered. "dropped" closed before admission, "cclosed" between admission
\* and registration, and "closed" after it. "stale" is closed and holds the
\* registration of its key, which "admitted" holds while open.
Open == {"pending", "checked", "admitted"}
Registered == {"admitted", "stale"}
Free == <<"free", "none">>
StreamStates ==
    {Free} \cup {<<t, k>> : t \in Open \cup {"dropped", "cclosed", "closed", "stale"},
                             k \in {"k1", "k2"}}
StreamPairs ==
    {p \in StreamStates \X StreamStates :
        \/ p[1][1] \notin Registered
        \/ p[2][1] \notin Registered
        \/ p[1][2] # p[2][2]}
RegisterInputs ==
    {<<"Register", s, p[1], p[2]>> : s \in {"s1", "s2"}, p \in StreamPairs}
CloseInputs ==
    {<<"Close", s, p[1], p[2]>> : s \in {"s1", "s2"}, p \in StreamPairs}
Own(x) == IF x[2] = "s1" THEN x[3] ELSE x[4]
RegionInputs ==
    {x \in RegisterInputs : Own(x)[1] \in {"checked", "cclosed"}}
    \cup {x \in CloseInputs : Own(x) # Free}
    \cup {<<"Disconnect", k, p[1], p[2]>> : k \in {"k1", "k2"}, p \in StreamPairs}
ForwarderInputs ==
    {<<e, f, have>> : e \in {"Add", "Remove"}, f \in {"f1", "f2"},
                      have \in SUBSET {"f1", "f2"}}
SweepInputs == BOOLEAN \X BOOLEAN \X {"found", "notfound", "error"}

AsFunction(rows) ==
    TLCEval([x \in {r[1] : r \in rows} |-> (CHOOSE r \in rows : r[1] = x)[2]])
LookupFn == AsFunction(LookupRows)
ReloadFn == AsFunction(ReloadRows)
InvalidateFn == AsFunction(InvalidateRows)
RecheckFn == AsFunction(RecheckRows)
LandOkFn == AsFunction(LandOkRows)
LandErrorFn == AsFunction(LandErrorRows)
LandLateFn == AsFunction(LandLateRows)
NoteFn == AsFunction(NoteRows)
CommitFn == AsFunction(CommitRows)
RegionFn == AsFunction(RegionRows)
ForwarderFn == AsFunction(ForwarderRows)
SweepFn == AsFunction(SweepRows)

Total(rows, domain) ==
    Cardinality(rows) = Cardinality(domain) /\ {r[1] : r \in rows} = domain

ASSUME Total(LookupRows, Locals)
ASSUME Total(ReloadRows, Locals)
ASSUME Total(InvalidateRows, Locals)
ASSUME Total(RecheckRows, RecheckInputs)
ASSUME Total(LandOkRows, InFlight)
ASSUME Total(LandErrorRows, InFlight)
ASSUME Total(LandLateRows, InFlight)
ASSUME Total(NoteRows, {l \in Locals : l[3] = "none"})
ASSUME Total(CommitRows, Locals)
ASSUME Total(RegionRows, RegionInputs)
ASSUME Total(ForwarderRows, ForwarderInputs)
ASSUME Total(SweepRows, SweepInputs)

(***************************************************************************)
(* One key's state is <<entry, read, slot>>.                               *)
(***************************************************************************)
Answer(st, k) == IF st[k] = NoDev THEN "absent" ELSE st[k]
Fresh(st, k) == [on |-> TRUE, ans |-> Answer(st, k), again |-> FALSE, hit |-> FALSE]
Flat(p) == <<p.on, p.ans, p.again, p.hit>>
LocalOf(t) == <<t[1], Flat(t[2]), t[3]>>
Triple == [k \in Keys |-> <<cache[k], pend[k], slot[k]>>]

\* A row's result is <<entry, read, again, hit, slot>>; read is "off", "same"
\* for the attempt in flight or "new" for one that reads the store now.
Result(r, p, st, k) ==
    <<r[1],
      CASE r[2] = "off" -> NoRead
        [] r[2] = "new" -> Fresh(st, k)
        [] OTHER -> [p EXCEPT !.again = r[3], !.hit = r[4]],
      r[5]>>

Invalidated(T, keys, st) ==
    [k \in Keys |->
        IF k \in keys THEN Result(InvalidateFn[LocalOf(T[k])], T[k][2], st, k)
        ELSE T[k]]
Rechecked(T, d, st) ==
    [k \in Keys |-> Result(RecheckFn[<<d, LocalOf(T[k])>>], T[k][2], st, k)]

\* The entry of p's key, or the read of it in flight, has p's device.
Carried(T, p) == T[p[2]][1] = p[1] \/ (T[p[2]][2].on /\ T[p[2]][2].ans = p[1])

CommitDue(T, pairs) ==
    /\ cache' = [k \in Keys |-> T[k][1]]
    /\ pend' = [k \in Keys |-> T[k][2]]
    /\ slot' = [k \in Keys |-> T[k][3]]
    /\ due' = {p \in pairs : Carried(T, p)}

Commit(T) == CommitDue(T, due)

(***************************************************************************)
(* History.  <<d, k>> in gone or moved says that a local change has        *)
(* finished taking k from d, so this replica must not show d under k until *)
(* the store does again.  owe holds the pairs of a change that still       *)
(* waits for its eviction.                                                 *)
(***************************************************************************)
Note(x) == IF Track THEN x ELSE {}
Without(st, pairs) == {p \in pairs : st[p[2]] # p[1]}

\* The store becomes st.  Whatever it now holds is no longer removed.
Stored(st) ==
    /\ store' = st
    /\ gone' = Without(st, gone)
    /\ moved' = Without(st, moved)

Assigned(st, d, k) ==
    [j \in Keys |-> IF j = k THEN d ELSE IF st[j] = d THEN NoDev ELSE st[j]]
Stripped(st, d) == [j \in Keys |-> IF st[j] = d THEN NoDev ELSE st[j]]
Conflicts(d, k) == store[k] \notin {NoDev, d}
AllOf(d, st) == {<<d, k>> : k \in {j \in Keys : st[j] # d}}

(***************************************************************************)
(* Another replica's writes, and the directory's own steps.                *)
(***************************************************************************)
Written(st) ==
    /\ Stored(st)
    /\ owe' = Without(st, owe)
    /\ due' = Without(st, due)
    /\ UNCHANGED <<cache, pend, slot, refreshing, op, owed, flags>>
    /\ UNCHANGED sigvars

Write(d, k) ==
    /\ Peers
    /\ ~Conflicts(d, k)
    /\ Written(Assigned(store, d, k))

Remove(d) ==
    /\ Peers
    /\ Written(Stripped(store, d))

DirectlyDue(T, pairs) ==
    /\ CommitDue(T, pairs)
    /\ UNCHANGED <<store, refreshing, op, gone, moved, owe, owed, flags>>
    /\ UNCHANGED sigvars

Directly(T) == DirectlyDue(T, due)

One(k, r) == [Triple EXCEPT ![k] = Result(r, pend[k], store, k)]

Lookup(k) ==
    /\ Peers
    /\ Directly(One(k, LookupFn[LocalOf(Triple[k])]))

Reload(k) ==
    /\ Directory
    /\ Directly(One(k, ReloadFn[LocalOf(Triple[k])]))

\* A miss passes its lifetime; every reader drops it before use.
Lapse(k) ==
    /\ Directory
    /\ cache[k] = "miss"
    /\ Directly([Triple EXCEPT ![k] = <<"no", pend[k], "none">>])

\* The read in flight ends: with an answer, with an error, or past its deadline.
\* One that fails or runs late, leaves the entry and is not tried again ends what
\* a pass owes its key.
Land(k, how) ==
    /\ Peers
    /\ how # "ok" => Directory
    /\ pend[k].on
    /\ LET T == One(k, CASE how = "ok" -> LandOkFn[LocalOf(Triple[k])]
                      [] how = "error" -> LandErrorFn[LocalOf(Triple[k])]
                      [] OTHER -> LandLateFn[LocalOf(Triple[k])])
       IN DirectlyDue(T, IF how # "ok" /\ ~T[k][2].on /\ T[k][1] = cache[k]
                         THEN {p \in due : p[2] # k} ELSE due)

\* A notice from elsewhere that k changed. What the store no longer holds under
\* k is removed once this returns.
Invalidate(k) ==
    /\ Peers
    /\ Commit(Invalidated(Triple, {k}, store))
    /\ gone' = Note(gone \cup {<<d, k>> : d \in {e \in Devs : store[k] # e}})
    /\ UNCHANGED <<store, refreshing, op, moved, owe, owed, flags>>
    /\ UNCHANGED sigvars

\* A conditional withdrawal here that removes nothing: the device is rechecked
\* and nothing is evicted.
Recheck(d) ==
    /\ Directory
    /\ Directly(Rechecked(Triple, d, store))

\* The pass makes each read in flight read again, notes the entries it holds and
\* reads the store. From here it owes the removal of every device that the store
\* no longer holds under a key and the directory still has there.
RefreshRead ==
    /\ Directory
    /\ ~refreshing
    /\ refreshing' = TRUE
    /\ slot' = [k \in Keys |->
           CASE cache[k] = "no" -> "none"
             [] cache[k] = "miss" -> "miss"
             [] OTHER -> IF store[k] = cache[k] THEN "keep" ELSE "gone"]
    /\ pend' = [k \in Keys |->
           Result(NoteFn[LocalOf(<<cache[k], pend[k], "none">>)], pend[k], store, k)[2]]
    /\ due' = IF Owing
              THEN due \cup {p \in Devs \X Keys : /\ store[p[2]] # p[1]
                                                 /\ Carried(Triple, p)}
              ELSE {}
    /\ UNCHANGED <<store, cache, op>>
    /\ UNCHANGED <<sigvars, history>>

RefreshCommit ==
    /\ Directory
    /\ refreshing
    /\ Commit([k \in Keys |->
           Result(CommitFn[LocalOf(Triple[k])], pend[k], store, k)])
    /\ refreshing' = FALSE
    /\ UNCHANGED <<store, op>>
    /\ UNCHANGED <<sigvars, history>>

(***************************************************************************)
(* The local enrollment changes.  A store write of this replica ends with  *)
(* the recheck of the device and the list of keys to evict; the eviction   *)
(* itself waits for the mutation lock.                                     *)
(***************************************************************************)
ShownFor(T, d) == {k \in Keys : T[k][1] = d}

\* Enroll drops a key it does not show for the device after its eviction.
Followed(T, kind, d, k, st) ==
    IF kind = "enroll" /\ T[k][1] # d THEN Invalidated(T, {k}, st) ELSE T

Settle(kind, pairs, st) ==
    /\ gone' = IF kind \in {"withdraw", "drop"}
               THEN Note(Without(st, gone \cup pairs)) ELSE Without(st, gone)
    /\ moved' = IF kind = "enroll"
                THEN Note(Without(st, moved \cup pairs)) ELSE Without(st, moved)

\* The store is now st and a change of d, of kind, removed pairs. extra are the
\* keys it read or displaced, and k is the key it enrolled.
Rechecks(kind, d, k, st, extra, pairs) ==
    LET T == Rechecked(Triple, d, st)
        keys == (ShownFor(T, d) \ (IF kind = "enroll" THEN {k} ELSE {})) \cup extra
    IN /\ store' = st
       /\ IF keys = {}
          THEN /\ Commit(Followed(T, kind, d, k, st))
               /\ op' = NoOp
               /\ owe' = {}
               /\ Settle(kind, pairs, st)
          ELSE /\ Commit(T)
               /\ op' = [kind |-> "evict", dev |-> d, key |-> k, tries |-> 0,
                         keys |-> keys, why |-> kind]
               /\ owe' = Note(pairs)
               /\ Settle("none", {}, st)
       /\ UNCHANGED <<refreshing, owed, flags>>
       /\ UNCHANGED sigvars

Evict ==
    /\ Peers
    /\ op.kind = "evict"
    /\ Commit(Followed(Invalidated(Triple, op.keys, store),
                       op.why, op.dev, op.key, store))
    /\ op' = NoOp
    /\ owe' = {}
    /\ Settle(op.why, owe, store)
    /\ UNCHANGED <<store, refreshing, owed, flags>>
    /\ UNCHANGED sigvars

\* The tail of a local withdrawal beside a refresh: the store delete and what
\* follows it.
Drop(d) ==
    /\ Directory
    /\ op.kind = "idle"
    /\ Rechecks("drop", d, "none", Stripped(store, d), {},
                AllOf(d, Stripped(store, d)))

\* The withdrawal's read finds no entry for its device.
Absent == \A k \in Keys : store[k] # op.dev

Waiting(kind, d, k, tries, keys) ==
    /\ op' = [kind |-> kind, dev |-> d, key |-> k, tries |-> tries,
              keys |-> keys, why |-> "none"]
    /\ UNCHANGED <<store, cache, pend, slot, refreshing, due>>
    /\ UNCHANGED <<sigvars, history>>

WithdrawCall(d) ==
    /\ Local
    /\ op.kind = "idle"
    /\ Waiting("wread", d, "none", 0, {})

WithdrawRead ==
    /\ Local
    /\ op.kind = "wread"
    /\ IF Absent
       THEN Rechecks("withdraw", op.dev, "none", store, op.keys, AllOf(op.dev, store))
       ELSE LET k == CHOOSE j \in Keys : store[j] = op.dev
            IN Waiting("wdel", op.dev, k, op.tries + 1, op.keys \cup {k})

\* The delete applies only while the entry holds the key that was read. After
\* three refusals the withdrawal gives up and promises nothing.
WithdrawDelete ==
    /\ Local
    /\ op.kind = "wdel"
    /\ IF store[op.key] = op.dev
       THEN LET st == Stripped(store, op.dev)
            IN Rechecks("withdraw", op.dev, "none", st, op.keys, AllOf(op.dev, st))
       ELSE IF op.tries = 3
       THEN Rechecks("unavailable", op.dev, "none", store, op.keys, {})
       ELSE Waiting("wread", op.dev, "none", op.tries, op.keys)

EnrollCall(d, k) ==
    /\ Local
    /\ op.kind = "idle"
    /\ Waiting("eput", d, k, 0, {})

\* A refused write drops the device, as a write of unknown outcome does. A key
\* that moved to d must show d's entry or none.
EnrollPut ==
    /\ Local
    /\ op.kind = "eput"
    /\ LET d == op.dev
           k == op.key
       IN IF Conflicts(d, k)
          THEN Rechecks("conflict", d, "none", store, {}, {})
          ELSE LET st == Assigned(store, d, k)
                   old == {j \in Keys \ {k} : store[j] = d}
                   pairs == {<<d, j>> : j \in Keys \ {k}}
                            \cup {<<e, k>> : e \in Devs \ {d}}
               IN Rechecks("enroll", d, k, st, old, pairs)

(***************************************************************************)
(* The signaling region and the revocation sweep.                          *)
(***************************************************************************)
OpenFor(S, k) == {s \in Streams : S[s][1] \in Open /\ S[s][2] = k}
Other(s) == CHOOSE t \in Streams : t # s
Flag(x) == flags' = Note(flags \cup x)

After(ev, x) ==
    LET r == RegionFn[<<ev, x, strm["s1"], strm["s2"]>>]
    IN [s \in Streams |-> IF s = "s1" THEN r[1] ELSE r[2]]

SOpen(s, k) ==
    /\ Signaling
    /\ strm[s] = Free
    /\ strm' = [strm EXCEPT ![s] = <<"pending", k>>]
    /\ UNCHANGED <<lease, held, healed, sweep, fwd>>
    /\ UNCHANGED <<dirvars, history>>

\* Admission reads the lease before it registers the stream.
SCheck(s) ==
    /\ Signaling
    /\ strm[s][1] = "pending"
    /\ lease[strm[s][2]]
    /\ strm' = [strm EXCEPT ![s][1] = "checked"]
    /\ UNCHANGED <<lease, held, healed, sweep, fwd>>
    /\ UNCHANGED <<dirvars, history>>

SRegister(s) ==
    /\ Signaling
    /\ strm[s][1] \in {"checked", "cclosed"}
    /\ strm' = After("Register", s)
    /\ UNCHANGED <<lease, held, healed, sweep, fwd>>
    /\ UNCHANGED <<dirvars, history>>

\* A stream ends, the first time or again. It takes no other stream with it.
SClose(s) ==
    /\ Signaling
    /\ strm[s] # Free
    /\ strm' = After("Close", s)
    /\ Flag((IF strm'[Other(s)] # strm[Other(s)] THEN {"lateHit"} ELSE {})
            \cup (IF strm[s][1] = "closed" /\ strm[Other(s)] = <<"admitted", strm[s][2]>>
                  THEN {"lateSelf"} ELSE {}))
    /\ UNCHANGED <<lease, held, healed, sweep, fwd, gone, moved, owe, owed>>
    /\ UNCHANGED dirvars

Cut(k, next) ==
    (IF OpenFor(next, k) # {} THEN {"missed"} ELSE {})
    \cup (IF \E s \in OpenFor(strm, k) : strm[s][1] = "pending" THEN {"pendingCut"} ELSE {})

SDisconnect(k) ==
    /\ Signaling
    /\ strm' = After("Disconnect", k)
    /\ Flag(Cut(k, strm'))
    /\ UNCHANGED <<lease, held, healed, sweep, fwd, gone, moved, owe, owed>>
    /\ UNCHANGED dirvars

SRevoke(k) ==
    /\ Signaling
    /\ lease' = [lease EXCEPT ![k] = FALSE]
    /\ UNCHANGED <<strm, held, healed, sweep, fwd>>
    /\ UNCHANGED <<dirvars, history>>

SRestore(k) ==
    /\ Signaling
    /\ lease' = [lease EXCEPT ![k] = TRUE]
    /\ owed' = {s \in owed : strm[s][2] # k}
    /\ UNCHANGED <<strm, held, healed, sweep, fwd, gone, moved, owe, flags>>
    /\ UNCHANGED dirvars

\* The directory's refresh brings what it holds up to the store.
SRefresh(k) ==
    /\ Signaling
    /\ held' = [held EXCEPT ![k] = lease[k]]
    /\ UNCHANGED <<strm, lease, healed, sweep, fwd>>
    /\ UNCHANGED <<dirvars, history>>

SAddForwarder(f) ==
    /\ Signaling
    /\ fwd' = ForwarderFn[<<"Add", f, fwd>>]
    /\ UNCHANGED <<strm, lease, held, healed, sweep>>
    /\ UNCHANGED <<dirvars, history>>

SRemoveForwarder(f) ==
    /\ Signaling
    /\ fwd' = ForwarderFn[<<"Remove", f, fwd>>]
    /\ Flag(IF fwd' # fwd \ {f} THEN {"lateHit"} ELSE {})
    /\ UNCHANGED <<strm, lease, held, healed, sweep, gone, moved, owe, owed>>
    /\ UNCHANGED dirvars

\* <<whether the pass reads the store, whether it then disconnects the key>>
SweepRow(k, answer) == SweepFn[<<OpenFor(strm, k) # {}, held[k], answer>>]

\* A pass owes a disconnect to each stream that was revoked and dropped from the
\* directory before it, once no store read can fail.
SweepStart ==
    /\ Signaling
    /\ ~sweep.on
    /\ sweep' = [on |-> TRUE, dead |-> {},
                 todo |-> {k \in Keys : OpenFor(strm, k) # {} /\ SweepRow(k, "notfound")[1]}]
    /\ owed' = Note(IF healed
                    THEN {s \in Streams : /\ strm[s][1] \in Open
                                          /\ ~lease[strm[s][2]]
                                          /\ ~held[strm[s][2]]}
                    ELSE {})
    /\ UNCHANGED <<strm, lease, held, healed, fwd, gone, moved, owe, flags>>
    /\ UNCHANGED dirvars

SweepRead(k, answer) ==
    /\ Signaling
    /\ sweep.on
    /\ k \in sweep.todo
    /\ answer \in {IF lease[k] THEN "found" ELSE "notfound"}
                  \cup (IF healed THEN {} ELSE {"error"})
    /\ sweep' = [sweep EXCEPT !.todo = @ \ {k},
                              !.dead = IF SweepRow(k, answer)[2] THEN @ \cup {k} ELSE @]
    /\ UNCHANGED <<strm, lease, held, healed, fwd>>
    /\ UNCHANGED <<dirvars, history>>

SweepDisconnect(k) ==
    /\ Signaling
    /\ sweep.on
    /\ k \in sweep.dead
    /\ sweep' = [sweep EXCEPT !.dead = @ \ {k}]
    /\ strm' = After("Disconnect", k)
    /\ Flag(Cut(k, strm'))
    /\ UNCHANGED <<lease, held, healed, fwd, gone, moved, owe, owed>>
    /\ UNCHANGED dirvars

SweepEnd ==
    /\ Signaling
    /\ sweep.on
    /\ sweep.todo = {}
    /\ sweep.dead = {}
    /\ sweep' = [on |-> FALSE, todo |-> {}, dead |-> {}]
    /\ Flag(IF \E s \in owed : strm[s][1] \in Open THEN {"unswept"} ELSE {})
    /\ owed' = {}
    /\ UNCHANGED <<strm, lease, held, healed, fwd, gone, moved, owe>>
    /\ UNCHANGED dirvars

SHeal ==
    /\ Signaling
    /\ healed' = TRUE
    /\ UNCHANGED <<strm, lease, held, sweep, fwd>>
    /\ UNCHANGED <<dirvars, history>>

(***************************************************************************)
Init ==
    /\ store = [k \in Keys |-> NoDev]
    /\ cache = [k \in Keys |-> "no"]
    /\ pend = [k \in Keys |-> NoRead]
    /\ slot = [k \in Keys |-> "none"]
    /\ refreshing = FALSE
    /\ op = NoOp
    /\ due = {}
    /\ strm = [s \in Streams |-> Free]
    /\ lease = [k \in Keys |-> Signaling]
    /\ held = [k \in Keys |-> Signaling]
    /\ healed = FALSE
    /\ sweep = [on |-> FALSE, todo |-> {}, dead |-> {}]
    /\ fwd = {}
    /\ gone = {}
    /\ moved = {}
    /\ owe = {}
    /\ owed = {}
    /\ flags = {}

Next ==
    \/ \E d \in Devs, k \in Keys : Write(d, k)
    \/ \E d \in Devs : Remove(d)
    \/ \E k \in Keys : Lookup(k)
    \/ \E k \in Keys : Reload(k)
    \/ \E k \in Keys : Lapse(k)
    \/ \E k \in Keys, how \in {"ok", "error", "late"} : Land(k, how)
    \/ \E k \in Keys : Invalidate(k)
    \/ \E d \in Devs : Recheck(d)
    \/ RefreshRead
    \/ RefreshCommit
    \/ \E d \in Devs : Drop(d)
    \/ \E d \in Devs : WithdrawCall(d)
    \/ WithdrawRead
    \/ WithdrawDelete
    \/ \E d \in Devs, k \in Keys : EnrollCall(d, k)
    \/ EnrollPut
    \/ Evict
    \/ \E s \in Streams, k \in Keys : SOpen(s, k)
    \/ \E s \in Streams : SCheck(s)
    \/ \E s \in Streams : SRegister(s)
    \/ \E s \in Streams : SClose(s)
    \/ \E k \in Keys : SDisconnect(k)
    \/ \E k \in Keys : SRevoke(k)
    \/ \E k \in Keys : SRestore(k)
    \/ \E k \in Keys : SRefresh(k)
    \/ \E f \in Forwarders : SAddForwarder(f)
    \/ \E f \in Forwarders : SRemoveForwarder(f)
    \/ SweepStart
    \/ \E k \in Keys, a \in {"found", "notfound", "error"} : SweepRead(k, a)
    \/ \E k \in Keys : SweepDisconnect(k)
    \/ SweepEnd
    \/ SHeal

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Properties.                                                             *)
(***************************************************************************)
InvLocalRevocationAfterDrop == \A p \in gone : cache[p[2]] # p[1]
InvKeyMoveEvictsOld == \A p \in moved : cache[p[2]] # p[1]
\* One refresh pass that starts after a removal, with the reads it needs, leaves
\* the device out, unless such a read fails.
InvRefreshDropsRemoved ==
    \A p \in due : (~refreshing /\ ~pend[p[2]].on) => cache[p[2]] # p[1]
InvDisconnectClosesPendingAndAdmitted == "missed" \notin flags
InvLateCloseOnlySelf == "lateHit" \notin flags
InvSweepDisconnectsRevoked == "unswept" \notin flags

\* Each must fail: the situation it names is reachable.
NoInFlightInvalidated ==
    \A k \in Keys : ~(pend[k].on /\ pend[k].again /\ pend[k].ans # "absent")
NoPendingStreamDisconnected == "pendingCut" \notin flags
NoLateCloseSelf == "lateSelf" \notin flags
NoOwedRemoval == due = {}
=============================================================================
