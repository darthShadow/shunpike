---- MODULE MTURecoveryEdges ----
(***************************************************************************)
(* MTURecovery with every step printed, for a test that replays the edges  *)
(* on the code. It adds no variable and no state.                          *)
(***************************************************************************)
EXTENDS MTURecovery, TLC

Edge(e) ==
    PrintT(<<"EDGE",
             finder, est, sender, oldProbe, sizeErr, data, pto, confirmed, discovery, df, healed, path, ticks,
             e,
             finder', est', sender', oldProbe', sizeErr', data', pto', confirmed', discovery', df', healed', path',
             ticks',
             "END">>)

\* A step's tuple is its name, its argument and, where one state and argument allow several results, the result of
\* the edge. Only Pto has several, which differ in data' alone.
EdgeNext ==
    \/ Confirm /\ Edge(<<"Confirm">>)
    \/ \E o \in Outcomes : SendData(o) /\ Edge(<<"SendData", o>>)
    \/ AckData /\ Edge(<<"AckData">>)
    \/ \E o \in Outcomes : Pto(o) /\ Edge(<<"Pto", o, data'>>)
    \/ ReadSizeErr /\ Edge(<<"ReadSizeErr">>)
    \/ SendProbe /\ Edge(<<"SendProbe">>)
    \/ AckProbe /\ Edge(<<"AckProbe">>)
    \/ LoseProbe /\ Edge(<<"LoseProbe">>)
    \/ AckOldProbe /\ Edge(<<"AckOldProbe">>)
    \/ LoseOldProbe /\ Edge(<<"LoseOldProbe">>)
    \/ MigratePeer /\ Edge(<<"MigratePeer">>)
    \/ \E d \in BOOLEAN : SwitchPath(d) /\ Edge(<<"SwitchPath", d>>)
    \/ \E p \in Paths : Heal(p) /\ Edge(<<"Heal", p>>)
    \/ \E o \in Outcomes : Tick(o) /\ Edge(<<"Tick", o>>)

EdgeSpec == Init /\ [][EdgeNext]_vars

====
