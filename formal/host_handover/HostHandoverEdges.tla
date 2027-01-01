------------------------- MODULE HostHandoverEdges -------------------------
\* The edges of HostHandover, for the replay on the code. No variable is added: each step prints itself once, with the
\* state before and after it. An event is <<step, arguments, outcome>>; the outcome is the store's answer, or "-".
\*
\* The listing is long, so a state is printed without the names of its fields and a truth value as 0 or 1; the replay
\* reads the positions. A variable or field left out would merge states, so the replay counts its states against TLC's.
\* H3 starts in no mix that is listed for the replay, so it is not printed.
EXTENDS HostHandover

B(b) == IF b THEN 1 ELSE 0

Short(r) ==
    IF r.k = "none" THEN 0
    ELSE <<r.k, r.prev, B(r.old), B(r.bold), B(r.learned), r.held, B(r.prew), B(r.blind)>>

\* The truth values of a host, one bit each.
Bits(x) ==
    B(x.stale) + 2 * B(x.live) + 4 * B(x.perr) + 8 * B(x.permit) + 16 * B(x.ev) + 32 * B(x.late) + 64 * B(x.sent)
        + 128 * B(x.wake) + 256 * B(x.ecnf) + 512 * B(x.published) + 1024 * B(x.blind) + 2048 * B(x.rival)
        + 4096 * B(x.refused) + 8192 * B(x.landed) + 16384 * B(x.overtaken) + 32768 * B(x.byEvent)
        + 65536 * B(x.waited)

ShortHost(x) == <<x.pc, x.got, x.prev, Short(x.pub), Short(x.cnf), x.hit, Bits(x)>>

State(m, st, h, n, hl, v, mk) ==
    <<<<m.scen, m.faults, m.net>>,
      <<st.rec["L1"], st.ent["L1"].key, st.ent["L1"].by, st.conf["L1"],
        st.rec["L2"], st.ent["L2"].key, st.ent["L2"].by, st.conf["L2"]>>,
      <<ShortHost(h["H1"]), ShortHost(h["H2"])>>,
      {<<o.h, o.k, o.prev, B(o.old), B(o.learned), B(o.prew), B(o.blind)>> : o \in n},
      B(hl.on) + 2 * B(hl.ticked), v, mk>>

Edge(e) == PrintT(<<"EDGE", State(mix, store, hs, net, heal, viol, marks), "|", e, "|",
                    State(mix', store', hs', net', heal', viol', marks'), "END">>)

\* A request on its way as the replay names it.
Named(o) == <<o.h, o.k, o.prev, o.old>>

ENext ==
    \/ \E h \in Hosts : Start(h) /\ Edge(<<"Start", h, "-">>)
    \/ \E h \in Hosts : AttachRefused(h) /\ Edge(<<"AttachRefused", h, "-">>)
    \/ \E h \in Hosts : ReadServe(h) /\ Edge(<<"ReadServe", h, "-">>)
    \/ \E h \in Hosts : ReadFail(h) /\ Edge(<<"ReadFail", h, "-">>)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Serve(h, s) /\ Edge(<<"Serve", h, s, Answer(h, hs[h][s])[1]>>)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Lose(h, s) /\ Edge(<<"Lose", h, s, Answer(h, hs[h][s])[1]>>)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Delay(h, s) /\ Edge(<<"Delay", h, s, "-">>)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Hold(h, s) /\ Edge(<<"Hold", h, s, Answer(h, hs[h][s])[1]>>)
    \/ \E h \in Hosts, s \in {"pub", "cnf"} : Deliver(h, s) /\ Edge(<<"Deliver", h, s, "-">>)
    \/ \E o \in net : Arrive(o) /\ Edge(<<"Arrive", Named(o), Answer(o.h, AsRequest(o))[1]>>)
    \/ Tick /\ Edge(<<"Tick", "-">>)
    \/ \E h \in Hosts : Toggle(h) /\ Edge(<<"Toggle", h, "-">>)
    \/ \E h \in Hosts : PermitEnd(h) /\ Edge(<<"PermitEnd", h, "-">>)
    \/ \E h \in Hosts : Cancel(h) /\ Edge(<<"Cancel", h, "-">>)
    \/ \E h \in Hosts : Crash(h) /\ Edge(<<"Crash", h, "-">>)
    \/ \E h \in Hosts : Shutdown(h) /\ Edge(<<"Shutdown", h, "-">>)
    \/ \E h \in Hosts : DrainDone(h) /\ Edge(<<"DrainDone", h, "-">>)
    \/ \E h \in Hosts : Close(h) /\ Edge(<<"Close", h, "-">>)
    \/ Wipe /\ Edge(<<"Wipe", "-">>)
    \/ Lapse /\ Edge(<<"Lapse", "-">>)
    \/ Slow /\ Edge(<<"Slow", "-">>)
    \/ Forget /\ Edge(<<"Forget", "-">>)
    \/ Heal /\ Edge(<<"Heal", "-">>)
    \/ Done /\ Edge(<<"Done", "-">>)

ESpec == Init /\ [][ENext]_vars
=============================================================================
