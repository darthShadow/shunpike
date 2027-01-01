---------------------------- MODULE PathPublicationEdges ----------------------------
(***************************************************************************)
(* The model's magicsock steps with one printed line per step TLC          *)
(* generates, for the replay of the fork's endpoint.                       *)
(***************************************************************************)
EXTENDS PathPublication, TLC

\* The replay drives one peer's magicsock state, where every variable left out of an edge is constant.
ASSUME Engine = FALSE /\ Observers = FALSE /\ Cardinality(Peers) = 1

ThePeer == CHOOSE p \in Peers : TRUE

Held(h) == <<h.on, h.addr, h.disco, h.sent, h.recv>>
Ep(s) == <<s.born, s.alive, s.best, s.trust, s.lu, s.fresh, s.disco, s.pubNZ, s.fe, s.bestSince,
           s.conf, s.asked, Held(s.held)>>
Queue(q) == IF q = <<>> THEN <<>> ELSE <<Head(q).kind, Head(q).v.addr, Head(q).v.disco, Head(q).v.until>>

State ==
    <<now, eDisco[ThePeer], setp, todo[ThePeer], reb, epoch, ev, cur[ThePeer],
      Ep(inst[ThePeer][1]), Ep(inst[ThePeer][2]), Queue(pend[ThePeer][1]), Queue(pend[ThePeer][2])>>

\* State' is State over the next values, so it is evaluated after the step.
Edge(e) == PrintT(<<"EDGE", State, e, State', "END">>)

PNext ==
  \/ Tick /\ Edge(<<"Tick">>)
  \/ SetPeersStart /\ Edge(<<"SetPeersStart", eDisco'[ThePeer]>>)
  \/ SetPeersEnd /\ Edge(<<"SetPeersEnd">>)
  \/ RebindDrop1 /\ Edge(<<"RebindDrop1">>)
  \/ \E ok \in BOOLEAN : RebindMagic(ok) /\ Edge(<<"RebindMagic", ok>>)
  \/ RebindDrop2 /\ Edge(<<"RebindDrop2">>)
  \/ RebindEnd /\ Edge(<<"RebindEnd">>)
  \/ \E p \in Peers :
       \/ MsRemovePeer(p) /\ Edge(<<"RemovePeer">>)
       \/ MsSwapDisco(p) /\ Edge(<<"SwapDisco">>)
       \/ MsAddPeer(p) /\ Edge(<<"AddPeer">>)
       \/ \E i \in Instances :
            \/ MsPublish(p, i) /\ Edge(<<"Publish", i>>)
            \/ MsPingTimeout(p, i) /\ Edge(<<"PingTimeout", i>>)
            \/ MsSendError(p, i) /\ Edge(<<"SendError", i>>)
            \/ MsLiveness(p, i) /\ Edge(<<"Liveness", i>>)
            \/ MsPoll(p, i) /\ Edge(<<"Poll", i>>)
            \/ MsNewEndpoint(p, i, "newEndpoint") /\ Edge(<<"NewEndpoint", i>>)
            \/ MsNewEndpoint(p, i, "callMeMaybe") /\ Edge(<<"CallMeMaybe", i>>)
            \/ \E a \in Addrs, sent \in 0..MaxEpoch, at \in 0..MaxTick, better, kept \in BOOLEAN :
                  MsPong(p, i, a, sent, at, better, kept) /\ Edge(<<"Pong", i, a, sent, at, better, kept>>)
            \/ \E a \in Addrs, sent \in 0..MaxEpoch, at \in 0..MaxTick, kept \in BOOLEAN :
                  MsHoldPong(p, i, a, sent, at, kept) /\ Edge(<<"Pong", i, a, sent, at, FALSE, kept>>)
            \/ \E cand \in BOOLEAN : MsTakeHeldPong(p, i, cand) /\ Edge(<<"Take", i, cand>>)
            \/ \E sent \in 0..MaxEpoch, at \in 0..MaxTick :
                  \E recv \in at..now :
                      MsQuicProgress(p, i, sent, at, recv) /\ Edge(<<"Progress", i, sent, at, recv>>)

PSpec == Init /\ [][PNext]_vars
=============================================================================
