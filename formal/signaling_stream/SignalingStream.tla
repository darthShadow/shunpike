--------------------------- MODULE SignalingStream ---------------------------
(***************************************************************************)
(* A signaling stream from dial to close, as two parts that share no      *)
(* state. part = "dial" is a derphttp Client that connects over           *)
(* StreamDial. part = "read" is a signaling stream on a WebSocket: its    *)
(* reader calls Read on wsconn's net.Conn, its closer the WebSocket's     *)
(* CloseNow.                                                               *)
(*                                                                         *)
(* Every call is a step. A call that the state does not allow has the     *)
(* outcome "no" and changes nothing.                                      *)
(***************************************************************************)
EXTENDS Naturals

CONSTANT MaxOld \* at most this many earlier streams whose Close has not landed

\* followed is a history variable: TRUE while one earlier stream, chosen
\* freely, still has its Close to land. It is no part of d, so that a step
\* of the edges has one successor.
VARIABLES part, d, r, followed
vars == <<part, d, r, followed>>

(***************************************************************************)
(* dial: the last attempt or the live connection. why: how the context of  *)
(* the attempt in flight ended. dog: the closeConnOnContext watchdog.     *)
(* cur: the stream of that attempt or connection; "closing" is a Close    *)
(* that was called and has not taken effect. old: the number of earlier   *)
(* streams still closing. report: Client.atomicState.                     *)
(***************************************************************************)
D0 == [dial |-> "idle", why |-> "live", dog |-> "off", cur |-> "none",
       old |-> 0, closed |-> "no", report |-> "none"]

(***************************************************************************)
(* rd: how far the Read in flight is. reading, late, eof: netConn.reading, *)
(* netConn.afterReadDeadline and netConn.eofed. firing: the read timer's   *)
(* callback has set late and not yet loaded reading. canceled: it has      *)
(* canceled netConn.readContext. sent: what the peer sent that nothing     *)
(* took. conn: the WebSocket's connection. wrong: a Read met a frame of    *)
(* the wrong type.                                                         *)
(***************************************************************************)
R0 == [rd |-> "idle", reading |-> "no", late |-> "no", firing |-> "no",
       canceled |-> "no", sent |-> "none", conn |-> "open", eof |-> "no",
       wrong |-> "no"]

Init == part \in {"dial", "read"} /\ d = D0 /\ r = R0 /\ followed = FALSE

To(next, out) == [s |-> next, out |-> out]

------------------------------------------------------------------------------
(* The connect side. *)

No == To(d, "no")
InFlight == d.dial \in {"dialing", "handshaking"}
Verdict == IF d.why = "live" THEN "failed" ELSE "canceled"
Disarmed == IF d.dog = "armed" THEN "disarmed" ELSE d.dog
Failed(stream) ==
  [d EXCEPT !.dial = Verdict, !.why = "live", !.dog = Disarmed,
            !.cur = stream, !.report = "none"]

ConnectR ==
  IF InFlight THEN No
  ELSE IF d.closed = "yes" THEN To(d, "closed")
  ELSE IF d.dial = "connected" THEN To(d, "kept")
  ELSE IF d.cur = "closing" /\ d.old = MaxOld THEN To(d, "bound")
  ELSE To([d EXCEPT !.dial = "dialing", !.dog = "off",
                    !.old = IF d.cur = "closing" THEN @ + 1 ELSE @,
                    !.cur = "none", !.report = "connecting"], "dials")

\* A StreamDial may return a stream after its context ended; the watchdog
\* then calls Close at once.
DialOKR ==
  IF d.dial # "dialing" THEN No
  ELSE To([d EXCEPT !.dial = "handshaking",
                    !.dog = IF d.why = "live" THEN "armed" ELSE "fired",
                    !.cur = IF d.why = "live" THEN "open" ELSE "closing"],
          "handshakes")

DialErrorR == IF d.dial # "dialing" THEN No ELSE To(Failed("none"), Verdict)

\* The handshake can finish on a stream whose Close has not taken effect.
\* Stopping the watchdog then fails, and so does connect.
ServerKeyR ==
  IF d.dial # "handshaking" THEN No
  ELSE IF d.dog = "fired" THEN To(Failed("closing"), Verdict)
  ELSE To([d EXCEPT !.dial = "connected", !.why = "live", !.dog = "disarmed",
                    !.report = "connected"], "ok")

BadGreetingR ==
  IF d.dial # "handshaking" THEN No ELSE To(Failed("closing"), Verdict)

ContextEndR(why) ==
  IF ~InFlight \/ d.why # "live" THEN To(d, "nothing")
  ELSE IF d.dial = "dialing" THEN To([d EXCEPT !.why = why], "ends")
  ELSE To([d EXCEPT !.why = why, !.dog = "fired", !.cur = "closing"], "ends")

CloseLandsR(stream) ==
  IF stream = "old"
  THEN IF d.old = 0 THEN No ELSE To([d EXCEPT !.old = @ - 1], "lands")
  ELSE IF d.cur # "closing" THEN No
  ELSE IF d.dial = "handshaking" THEN To(Failed("closed"), "fails")
  ELSE To([d EXCEPT !.cur = "closed"], "lands")

\* The server ends the stream and the next Recv reports it. closeForReconnect
\* leaves atomicState as it was.
ReadFailsR ==
  IF d.dial # "connected" THEN No
  ELSE IF d.closed = "yes" THEN To(d, "closed")
  ELSE To([d EXCEPT !.dial = "idle", !.dog = "off", !.cur = "closed"], "lost")

\* Close cancels the client's context before it waits for the attempt in
\* flight, so it returns only after that attempt has ended.
CloseClientR ==
  IF d.closed = "yes" THEN To(d, "closed")
  ELSE LET shut == [d EXCEPT !.closed = "yes", !.report = "closed"]
       IN To((CASE d.dial = "dialing" ->
                     [shut EXCEPT !.dial = "canceled", !.why = "live"]
                [] d.dial = "handshaking" ->
                     [shut EXCEPT !.dial = "canceled", !.why = "live",
                                  !.dog = "fired", !.cur = "closed"]
                [] d.dial = "connected" /\ d.cur = "open" ->
                     [shut EXCEPT !.cur = "closing"]
                [] OTHER -> shut), "closes")

\* A stream whose Close has not landed may be the one followed from the moment
\* it becomes an earlier stream.
Connect ==
  /\ part = "dial" /\ d' = ConnectR.s
  /\ followed' \in {followed} \cup (IF d'.old > d.old THEN {TRUE} ELSE {})
  /\ UNCHANGED <<part, r>>

DialOK == part = "dial" /\ d' = DialOKR.s /\ UNCHANGED <<part, r, followed>>
DialError == part = "dial" /\ d' = DialErrorR.s /\ UNCHANGED <<part, r, followed>>
ServerKey == part = "dial" /\ d' = ServerKeyR.s /\ UNCHANGED <<part, r, followed>>
BadGreeting == part = "dial" /\ d' = BadGreetingR.s /\ UNCHANGED <<part, r, followed>>
Deadline == part = "dial" /\ d' = ContextEndR("deadline").s /\ UNCHANGED <<part, r, followed>>
CallerCancel == part = "dial" /\ d' = ContextEndR("canceled").s /\ UNCHANGED <<part, r, followed>>

\* The counted streams are alike, so the one that lands is the followed one or,
\* while there is another, that other.
FollowedAfter ==
  IF followed /\ d'.old < d.old
  THEN {FALSE} \cup (IF d.old > 1 THEN {TRUE} ELSE {})
  ELSE {followed}

CloseLands(stream) ==
  /\ part = "dial" /\ d' = CloseLandsR(stream).s
  /\ followed' \in FollowedAfter
  /\ UNCHANGED <<part, r>>

FollowedLands == CloseLands("old") /\ followed /\ ~followed'

ReadFails == part = "dial" /\ d' = ReadFailsR.s /\ UNCHANGED <<part, r, followed>>
CloseClient == part = "dial" /\ d' = CloseClientR.s /\ UNCHANGED <<part, r, followed>>

------------------------------------------------------------------------------
(* The read side. *)

\* A Read and the read timer's callback each take several steps, and the
\* other's can fall between any two. Each operator takes the state x it acts
\* on. ReadR and ReadDeadlineR run one of the two to the end, which is what a
\* call from outside sees: the replay and the recorded runs use them.

Refused(x) == To(x, "no")

\* x after its Read has returned.
Returned(x) == [x EXCEPT !.rd = "idle", !.reading = "no"]

\* x after the connection is dropped. A Read that waits for the peer returns;
\* one that has not yet waited goes on.
Dropped(x) ==
  LET gone == [x EXCEPT !.conn = "dropped", !.sent = "none"]
  IN IF x.rd = "waiting" THEN Returned(gone) ELSE gone

\* What a Read does with each thing the peer can send. A frame of the wrong
\* type is half sent and its peer then silent: netConn.Read drops the
\* connection with CloseNow, which reads none of the rest.
Meets(x, kind) ==
  CASE kind = "msg" -> To(Returned([x EXCEPT !.sent = "none"]), "data")
    [] kind = "wrong" -> To(Returned([Dropped(x) EXCEPT !.wrong = "yes"]), "wrongType")
    [] kind = "close" -> To(Returned([Dropped(x) EXCEPT !.eof = "yes"]), "eof")

\* netConn.Read, under readMu: it marks itself in progress, then reads late,
\* then asks the WebSocket for the next message.
ReadEnterR(x) ==
  IF x.rd # "idle" THEN Refused(x)
  ELSE To([x EXCEPT !.rd = "entered", !.reading = "yes"], "enters")

ReadCheckR(x) ==
  IF x.rd # "entered" THEN Refused(x)
  ELSE IF x.late = "yes" THEN To(Returned(x), "expired")
  ELSE To([x EXCEPT !.rd = "checked"], "checks")

\* A canceled readContext ends the library's read. With data already received
\* the library may return that instead, and it may or may not close the
\* connection; no property asks which, and the step takes the error.
ReadWaitR(x) ==
  IF x.rd # "checked" THEN Refused(x)
  ELSE IF x.eof = "yes" THEN To(Returned(x), "eof")
  ELSE IF x.conn = "dropped" \/ x.canceled = "yes" THEN To(Returned(x), "error")
  ELSE IF x.sent = "none" THEN To([x EXCEPT !.rd = "waiting"], "waits")
  ELSE Meets(x, x.sent)

ReadR ==
  LET entered == ReadEnterR(r)
      checked == ReadCheckR(entered.s)
  IN IF entered.out # "enters" THEN entered
     ELSE IF checked.out # "checks" THEN checked
     ELSE ReadWaitR(checked.s)

\* The timer's callback sets late, then loads reading.
ReadExpireR(x) ==
  IF x.late = "yes" THEN Refused(x)
  ELSE To([x EXCEPT !.late = "yes", !.firing = "yes"], "expires")

\* A cancel ends a Read that waits for the peer: the library closes the
\* connection under it.
ReadCancelR(x) ==
  IF x.firing = "no" THEN Refused(x)
  ELSE LET loaded == [x EXCEPT !.firing = "no"]
           canceled == [loaded EXCEPT !.canceled = "yes"]
       IN IF x.reading = "no" THEN To(loaded, "set")
          ELSE IF x.rd = "waiting" THEN To(Dropped(canceled), "error")
          ELSE To(canceled, "cancels")

\* A deadline that passes during a Read closes the connection; one that passes
\* between reads only makes the next Read refuse.
ReadDeadlineR ==
  LET expired == ReadExpireR(r)
  IN IF expired.out = "no" THEN expired ELSE ReadCancelR(expired.s)

PeerSendsR(kind) ==
  IF r.conn # "open" \/ r.sent # "none" THEN Refused(r)
  ELSE IF r.rd = "waiting" THEN Meets(r, kind)
  ELSE To([r EXCEPT !.sent = kind], "queued")

\* The transport ends under a Read that waits for the peer.
PeerDropR ==
  IF r.conn # "open" \/ r.rd # "waiting" THEN Refused(r)
  ELSE To(Dropped(r), "error")

\* CloseNow reads nothing and waits for no peer, whatever is partly received.
CloseConnR == To(Dropped(r), "returns")

ReadEnter == part = "read" /\ r' = ReadEnterR(r).s /\ UNCHANGED <<part, d, followed>>
ReadCheck == part = "read" /\ r' = ReadCheckR(r).s /\ UNCHANGED <<part, d, followed>>
ReadWait == part = "read" /\ r' = ReadWaitR(r).s /\ UNCHANGED <<part, d, followed>>
ReadExpire == part = "read" /\ r' = ReadExpireR(r).s /\ UNCHANGED <<part, d, followed>>
ReadCancel == part = "read" /\ r' = ReadCancelR(r).s /\ UNCHANGED <<part, d, followed>>
PeerMessage == part = "read" /\ r' = PeerSendsR("msg").s /\ UNCHANGED <<part, d, followed>>
PeerHalfWrong == part = "read" /\ r' = PeerSendsR("wrong").s /\ UNCHANGED <<part, d, followed>>
PeerClose == part = "read" /\ r' = PeerSendsR("close").s /\ UNCHANGED <<part, d, followed>>
PeerDrop == part = "read" /\ r' = PeerDropR.s /\ UNCHANGED <<part, d, followed>>
CloseConn == part = "read" /\ r' = CloseConnR.s /\ UNCHANGED <<part, d, followed>>

\* A whole Read and a whole deadline, which are no steps of Next: the edges
\* print these.
Read == part = "read" /\ r' = ReadR.s /\ UNCHANGED <<part, d, followed>>
ReadDeadline == part = "read" /\ r' = ReadDeadlineR.s /\ UNCHANGED <<part, d, followed>>

------------------------------------------------------------------------------

Next ==
  \/ Connect
  \/ DialOK
  \/ DialError
  \/ ServerKey
  \/ BadGreeting
  \/ Deadline
  \/ CallerCancel
  \/ \E stream \in {"cur", "old"} : CloseLands(stream)
  \/ ReadFails
  \/ CloseClient
  \/ ReadEnter
  \/ ReadCheck
  \/ ReadWait
  \/ ReadExpire
  \/ ReadCancel
  \/ PeerMessage
  \/ PeerHalfWrong
  \/ PeerClose
  \/ PeerDrop
  \/ CloseConn

\* Time passes, and a Close that was called takes effect, on every stream: the
\* followed one stands for each of the earlier ones. Nothing assumes that a
\* server ever answers.
Spec ==
  /\ Init
  /\ [][Next]_vars
  /\ WF_vars(Deadline)
  /\ WF_vars(CloseLands("cur"))
  /\ WF_vars(CloseLands("old"))
  /\ WF_vars(FollowedLands)

------------------------------------------------------------------------------

TypeOK ==
  /\ part \in {"dial", "read"}
  /\ d \in [dial : {"idle", "dialing", "handshaking", "connected", "failed", "canceled"},
            why : {"live", "deadline", "canceled"},
            dog : {"off", "armed", "fired", "disarmed"},
            cur : {"none", "open", "closing", "closed"},
            old : 0..MaxOld,
            closed : {"no", "yes"},
            report : {"none", "connecting", "connected", "closed"}]
  /\ r \in [rd : {"idle", "entered", "checked", "waiting"},
            reading : {"no", "yes"},
            late : {"no", "yes"},
            firing : {"no", "yes"},
            canceled : {"no", "yes"},
            sent : {"none", "msg", "wrong", "close"},
            conn : {"open", "dropped"},
            eof : {"no", "yes"},
            wrong : {"no", "yes"}]
  /\ followed \in BOOLEAN

\* A connect that reports success has disarmed its watchdog.
InvSuccessDisarmsWatchdog == d.dial = "connected" => d.dog = "disarmed"

\* After a success the stream stays open until the client gives it up, so the
\* end of a context closes nothing.
InvConnectedStreamKept ==
  (d.dial = "connected" /\ d.closed = "no") => d.cur = "open"

\* A stream the client gave up on, or that a closed client holds, has had its
\* Close called.
InvNoAbandonedOpen ==
  (d.dial \in {"idle", "failed", "canceled"} \/ d.closed = "yes") => d.cur # "open"

InvReport ==
  /\ (d.closed = "yes") <=> (d.report = "closed")
  /\ InFlight => d.report = "connecting"
  /\ (d.closed = "no" /\ d.dial = "connected") => d.report = "connected"
  /\ (d.closed = "no" /\ d.dial \in {"failed", "canceled"}) => d.report = "none"

InvWrongFrameTerminatesSilentPeer ==
  r.wrong = "yes" => r.rd # "waiting" /\ r.conn = "dropped"

\* Once the timer's callback has run, no Read waits: a Read in flight then has
\* steps left that end it.
InvExpiredReadEnds == r.late = "yes" /\ r.firing = "no" => r.rd # "waiting"

\* Close returns with no further step and leaves the connection dropped with no
\* Read waiting, whatever is partly received.
InvCloseReturns ==
  LET closed == CloseConnR
  IN closed.out = "returns" /\ closed.s.conn = "dropped" /\ closed.s.rd # "waiting"

\* Every handshake ends, including one whose server says nothing, a stream
\* being closed stops being the current one, and the Close of a stream that
\* became an earlier one lands.
EventualCloseAbandonedStream ==
  /\ (d.dial = "handshaking") ~> (d.dial # "handshaking")
  /\ (d.cur = "closing") ~> (d.cur # "closing")
  /\ followed ~> ~followed

------------------------------------------------------------------------------
(* Witnesses: each must be violated, which shows that the state is reached. *)

NoHungHandshakeClosed ==
  ~(d.dial = "canceled" /\ d.dog = "fired" /\ d.cur = "closed" /\ d.closed = "no")

NoTwoStreams == ~(d.old > 0 /\ d.cur = "open")

NoWrongFrameDrop == r.wrong # "yes"
=============================================================================
