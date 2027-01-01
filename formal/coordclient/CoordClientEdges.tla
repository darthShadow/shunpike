---- MODULE CoordClientEdges ----
\* Every step TLC generates, printed as an edge for TestCoordClientReplay and TestCoordinationReplay. An event is
\* <<call, argument, outcome>>.
EXTENDS CoordClient, TLC

Edge(e) ==
  PrintT(<<"EDGE", part, pc, ver, named, resend, cut, got, why, expired, peers, old, listed, healed, late,
           gen, run, slot, foreign, e,
           part', pc', ver', named', resend', cut', got', why', expired', peers', old', listed', healed', late',
           gen', run', slot', foreign', "END">>)

\* What the loop of run g does when it takes the device's lock.
Took(g) == IF g /= gen THEN "exit" ELSE IF slot = "set" THEN "asked" ELSE "backoff"

PNext ==
  \/ Send /\ Edge(<<"Send", "-", "ok">>)
  \/ RecvOK /\ Edge(<<"RecvOK", "-", "ok">>)
  \/ RecvHeld /\ Edge(<<"RecvHeld", "-", "ok">>)
  \/ Apply /\ Edge(<<"Apply", "-", "ok">>)
  \/ ReadBroken /\ Edge(<<"ReadBroken", "-", "ok">>)
  \/ Recv429 /\ Edge(<<"Recv429", "-", "ok">>)
  \/ RecvError /\ Edge(<<"RecvError", "-", "ok">>)
  \/ RecvRefused /\ Edge(<<"RecvRefused", "-", "ok">>)
  \/ RecvCanceled /\ Edge(<<"RecvCanceled", "-", "ok">>)
  \/ NetworkChange /\ Edge(<<"NetworkChange", "-", "ok">>)
  \/ IdleWake /\ Edge(<<"IdleWake", "-", "ok">>)
  \/ RetryWake /\ Edge(<<"RetryWake", "-", "ok">>)
  \/ RegisterRefused /\ Edge(<<"RegisterRefused", "-", "ok">>)
  \/ \E n \in Netmaps : ListingChanges(n) /\ Edge(<<"ListingChanges", n, "ok">>)
  \/ Heal /\ Edge(<<"Heal", "-", "ok">>)
  \/ \E g \in Gens : DevStatus(g, TRUE) /\ Edge(<<"DevStatus", g, "ok">>)
  \/ \E g \in Gens : DevStatus(g, FALSE) /\ Edge(<<"DevStatusNoWait", g, "ok">>)
  \/ \E g \in Gens : DevFail(g) /\ Edge(<<"DevFail", g, "ok">>)
  \/ \E g \in Gens : DevCheck(g) /\ Edge(<<"DevCheck", g, "ok">>)
  \/ \E g \in Gens : DevTake(g) /\ Edge(<<"DevTake", g, Took(g)>>)
  \/ \E g \in Gens : DevWake(g) /\ Edge(<<"DevWake", g, "ok">>)
  \/ DevReplace /\ Edge(<<"DevReplace", "-", "ok">>)

PSpec == Init /\ [][PNext]_vars
====
