---- MODULE HTTP3Request ----
\* One HTTP/3 request of the quic-go fork, seen from each end. README.md maps the steps to the code.
\*
\* The client half follows the request body through RoundTrip and its goroutines. A step is one event from outside
\* them and everything they do in answer to it, up to where each one next blocks. The server half follows the
\* 100 Continue, which the handler and Request.Body.Read can both send. The two halves share nothing, so st holds
\* one or the other.
\*
\* A call that cannot happen in a state is the step Refuse, which leaves the state.

EXTENDS Naturals

VARIABLE st

vars == <<st>>

\* body     "real", or "nobody" (http.NoBody without trailers, which the client sends like a nil body)
\* hdr      the request header: "new", "writing", "sent", "failed" (the write failed) or "unencodable"
\* sender   the goroutine that sends the body: "none", blocked in the body's Read or the stream's Write, or "done"
\* strm     the cause on the request stream's context: none yet ("open"), Close ("closed") or anything else
\* rsp      the response: "wait", "open", "eof" (read to its clean end), "done" (closed or failed) or "failed"
\*          (RoundTrip returned an error)
\* blocked  closeBody waits to learn whether a goroutine sends the body
\* closes   Close calls on the request's body, by Transport and the request's goroutines together. http.NoBody
\*          cannot count its Close, so it stays 0 for one
Client(body) ==
    [side |-> "client", body |-> body, hdr |-> "new", sender |-> "none", strm |-> "open", ctx |-> FALSE,
     rsp |-> "wait", blocked |-> FALSE, closes |-> 0, reused |-> FALSE]

\* expect    the request asked for 100 Continue
\* pending   continuePending
\* final     the handler set the final status
\* reset     the send side is canceled
\* explicit  a 100 Continue from WriteHeader was sent
\* auto      100 Continue frames that Read sent
\* lateAuto  Read sent one after the final status
\* partial   part of a 100 Continue was sent
Server(expect) ==
    [side |-> "server", expect |-> expect, pending |-> expect, final |-> FALSE, reset |-> FALSE,
     explicit |-> FALSE, auto |-> 0, lateAuto |-> FALSE, partial |-> FALSE]

Init ==
    \/ \E body \in {"real", "nobody"} : st = Client(body)
    \/ \E expect \in BOOLEAN : st = Server(expect)

-----------------------------------------------------------------------------
\* The client's goroutines, as functions of the client record.

Started(c) == c.sender # "none"

Sending(c) == c.sender \in {"read", "write"}

\* senderDone is closed.
SenderDone(c) ==
    \/ c.sender = "done"
    \/ c.hdr \in {"failed", "unencodable"}
    \/ c.hdr = "sent" /\ c.body = "nobody"

\* The request ended in a way that must close its body.
Ended(c) == c.ctx \/ c.rsp \in {"done", "failed"} \/ c.strm = "canceled"

\* The goroutine that watches the request still waits for its end.
Watching(c) == ~c.ctx /\ c.rsp \notin {"done", "failed"} /\ ~(c.rsp = "eof" /\ SenderDone(c))

\* closeOnceBody.Close: the body's Close runs once, however many callers there are.
CloseOnce(c) == IF c.closes = 0 THEN [c EXCEPT !.closes = 1] ELSE c

\* Transport and doRequest close through the owner that Transport gives the body. http.NoBody has none.
OwnerClose(c) == IF c.body = "real" THEN CloseOnce(c) ELSE c

CancelWrite(c) == IF c.strm = "open" THEN [c EXCEPT !.strm = "canceled"] ELSE c

StreamClose(c) == IF c.strm = "open" THEN [c EXCEPT !.strm = "closed"] ELSE c

\* sendRequestBody returns, and its deferred Close runs.
SenderExit(c) == CloseOnce([c EXCEPT !.sender = "done"])

\* A read of the body failed: cancelingReader resets the stream.
SenderFails(c) == SenderExit(CancelWrite(c))

\* closeBody, which the watching goroutine and the stream context's AfterFunc call. A Read that is blocked in
\* the body returns an error once the body is closed.
CloseBody(c) ==
    IF c.body = "nobody" THEN c
    ELSE IF Started(c) THEN IF c.sender = "read" THEN SenderFails(CloseOnce(c)) ELSE CloseOnce(c)
    ELSE IF SenderDone(c) THEN c
    ELSE [c EXCEPT !.blocked = TRUE]

\* The stream's send side is canceled. The AfterFunc on the stream's context runs while it is registered, which
\* is until the watching goroutine returns. A blocked Write of the body fails.
StreamCanceled(c, registered) ==
    IF c.strm # "open" THEN c
    ELSE LET reset == CancelWrite(c)
             closed == IF registered THEN CloseBody(reset) ELSE reset
         IN IF closed.sender = "write" THEN SenderExit(closed) ELSE closed

\* RoundTrip returns an error: it waits for the watching goroutine, and Transport closes the request's body.
RoundTripFails(c) ==
    LET waited == IF Watching(c) THEN CloseBody(c) ELSE c
    IN [OwnerClose(waited) EXCEPT !.rsp = "failed"]

-----------------------------------------------------------------------------
\* The calls, each a name and an argument, and when each one can happen.

ClientCalls ==
    {<<name, "-">> : name \in
        {"EncodeHeadersOK", "EncodeHeadersErr", "HeaderWriteOK", "HeaderWriteErr", "CancelRequest",
         "ServerStopSending", "RespFinal", "RespFail", "RespCleanEOF", "RespErrOrClose", "SendBodyChunk",
         "ChunkWritten", "BodyEOF", "BodyReadErr", "ReuseWithNewBody"}}

\* "none" is a write of which no byte left, as when a write deadline has passed.
ServerCalls ==
    {<<"HandlerWriteHeaderFinal", "-">>}
    \cup {<<"HandlerWriteHeader100", result>> : result \in {"ok", "none"}}
    \cup {<<"ServerFirstBodyReadAuto100", result>> : result \in {"ok", "none"}}
    \cup {<<"Partial1xxWriteErr", writer>> : writer \in {"handler", "read"}}

Calls == ClientCalls \cup ServerCalls

\* Only for a call of the half that st holds.
Can(call) ==
    CASE call[1] \in {"EncodeHeadersOK", "EncodeHeadersErr"} -> st.hdr = "new"
      [] call[1] \in {"HeaderWriteOK", "HeaderWriteErr"} -> st.hdr = "writing"
      [] call[1] = "CancelRequest" -> st.hdr \in {"writing", "sent", "failed"} /\ ~st.ctx /\ st.rsp # "failed"
      [] call[1] = "ServerStopSending" -> st.hdr \in {"writing", "sent"} /\ st.strm = "open"
      [] call[1] \in {"RespFinal", "RespFail"} -> st.hdr \in {"sent", "failed"} /\ st.rsp = "wait"
      [] call[1] = "RespCleanEOF" -> st.rsp = "open" /\ ~st.ctx
      [] call[1] = "RespErrOrClose" -> st.rsp \in {"open", "eof"}
      [] call[1] \in {"SendBodyChunk", "BodyEOF", "BodyReadErr"} -> st.sender = "read"
      [] call[1] = "ChunkWritten" -> st.sender = "write"
      [] call[1] = "ReuseWithNewBody" -> st.body = "real" /\ st.rsp = "done" /\ ~st.reused
      [] call[1] \in {"HandlerWriteHeaderFinal", "HandlerWriteHeader100"} -> ~st.final
      [] call[1] = "ServerFirstBodyReadAuto100" -> st.pending
      [] call[1] = "Partial1xxWriteErr" ->
            ~st.reset /\ (IF call[2] = "handler" THEN ~st.final ELSE st.pending)

ClientCan(name) == st.side = "client" /\ Can(<<name, "-">>)

ServerCan(name, arg) == st.side = "server" /\ Can(<<name, arg>>)

-----------------------------------------------------------------------------
\* Client steps.

EncodeHeadersOK ==
    /\ ClientCan("EncodeHeadersOK")
    /\ st' = [st EXCEPT !.hdr = "writing"]

\* Nothing was sent, so no response comes: the client resets the stream and returns.
EncodeHeadersErr ==
    /\ ClientCan("EncodeHeadersErr")
    /\ st' = RoundTripFails(StreamCanceled([st EXCEPT !.hdr = "unencodable"], TRUE))

\* A goroutine starts sending the body, or the client ends a request without one. A closeBody that waited
\* for this goes on. After a cancel the response cannot be read.
HeaderWriteOK ==
    /\ ClientCan("HeaderWriteOK")
    /\ LET sent == [st EXCEPT !.hdr = "sent", !.blocked = FALSE]
           sender == [sent EXCEPT !.sender = "read"]
           after == IF sent.body = "nobody" THEN StreamClose(sent)
                    ELSE IF st.blocked THEN CloseBody(sender) ELSE sender
       IN st' = IF st.ctx THEN RoundTripFails(after) ELSE after

\* The header was not written, so no goroutine sends the body, and the client closes it. A response may still come.
HeaderWriteErr ==
    /\ ClientCan("HeaderWriteErr")
    /\ LET failed == [st EXCEPT !.hdr = "failed", !.blocked = FALSE]
           reset == StreamCanceled(failed, Watching(st) \/ st.blocked)
           after == OwnerClose(IF st.blocked THEN CloseBody(reset) ELSE reset)
       IN st' = IF st.ctx THEN RoundTripFails(after) ELSE after

\* The request's context is canceled.
CancelRequest ==
    /\ ClientCan("CancelRequest")
    /\ LET canceled == [st EXCEPT !.ctx = TRUE]
           after == IF Watching(st) THEN CloseBody(StreamCanceled(canceled, TRUE)) ELSE canceled
       IN st' = IF after.hdr \in {"sent", "failed"} /\ after.rsp = "wait" THEN RoundTripFails(after) ELSE after

\* The server stops reading the request, or the connection closes.
ServerStopSending ==
    /\ ClientCan("ServerStopSending")
    /\ st' = StreamCanceled(st, Watching(st) \/ st.blocked)

RespFinal ==
    /\ ClientCan("RespFinal")
    /\ st' = [st EXCEPT !.rsp = "open"]

\* Reading the response header failed, which resets the stream.
RespFail ==
    /\ ClientCan("RespFail")
    /\ st' = RoundTripFails(StreamCanceled(st, Watching(st)))

\* The response ends cleanly. The body may still be on its way.
RespCleanEOF ==
    /\ ClientCan("RespCleanEOF")
    /\ st' = [st EXCEPT !.rsp = "eof"]

\* The application closes the response, or a read of it fails.
RespErrOrClose ==
    /\ ClientCan("RespErrOrClose")
    /\ LET done == [st EXCEPT !.rsp = "done"]
       IN st' = IF Watching(st) THEN CloseBody(done) ELSE done

\* The body's Read returns data, and the sender writes it.
SendBodyChunk ==
    /\ ClientCan("SendBodyChunk")
    /\ st' = [st EXCEPT !.sender = "write"]

\* The write ends. If the body was closed meanwhile, the next Read fails.
ChunkWritten ==
    /\ ClientCan("ChunkWritten")
    /\ st' = IF st.closes = 0 THEN [st EXCEPT !.sender = "read"] ELSE SenderFails(st)

BodyEOF ==
    /\ ClientCan("BodyEOF")
    /\ st' = StreamClose(SenderExit(st))

BodyReadErr ==
    /\ ClientCan("BodyReadErr")
    /\ st' = SenderFails(st)

\* The application reuses the request with a new body after it closed the response.
ReuseWithNewBody ==
    /\ ClientCan("ReuseWithNewBody")
    /\ st' = [st EXCEPT !.reused = TRUE]

-----------------------------------------------------------------------------
\* Server steps.

\* WriteHeader(100). A write that fails leaves the 100 Continue pending.
HandlerWriteHeader100(result) ==
    /\ ServerCan("HandlerWriteHeader100", result)
    /\ st' = IF result = "ok" /\ ~st.reset THEN [st EXCEPT !.explicit = TRUE, !.pending = FALSE] ELSE st

HandlerWriteHeaderFinal ==
    /\ ServerCan("HandlerWriteHeaderFinal", "-")
    /\ st' = [st EXCEPT !.final = TRUE, !.pending = FALSE]

\* Read while the 100 Continue is pending. A write that fails makes Read return the error.
ServerFirstBodyReadAuto100(result) ==
    /\ ServerCan("ServerFirstBodyReadAuto100", result)
    /\ st' = IF result = "ok" /\ ~st.reset
             THEN [st EXCEPT !.pending = FALSE, !.auto = @ + 1, !.lateAuto = st.lateAuto \/ st.final]
             ELSE st

\* Part of a 100 Continue leaves and the rest does not.
Partial1xxWriteErr(writer) ==
    /\ ServerCan("Partial1xxWriteErr", writer)
    /\ st' = [st EXCEPT !.partial = TRUE, !.reset = TRUE]

-----------------------------------------------------------------------------

Refuse(call) ==
    /\ (call \in ClientCalls) = (st.side = "client")
    /\ ~Can(call)
    /\ UNCHANGED st

Next ==
    \/ EncodeHeadersOK
    \/ EncodeHeadersErr
    \/ HeaderWriteOK
    \/ HeaderWriteErr
    \/ CancelRequest
    \/ ServerStopSending
    \/ RespFinal
    \/ RespFail
    \/ RespCleanEOF
    \/ RespErrOrClose
    \/ SendBodyChunk
    \/ ChunkWritten
    \/ BodyEOF
    \/ BodyReadErr
    \/ ReuseWithNewBody
    \/ \E result \in {"ok", "none"} : HandlerWriteHeader100(result)
    \/ HandlerWriteHeaderFinal
    \/ \E result \in {"ok", "none"} : ServerFirstBodyReadAuto100(result)
    \/ \E writer \in {"handler", "read"} : Partial1xxWriteErr(writer)
    \/ \E call \in Calls : Refuse(call)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* Properties.

\* The request's body is closed at most once, and once the request is over or its header was not written, exactly
\* once. Before that, only a goroutine that sends it is unblocked by closing it: when the request ends, which a
\* clean end of the response does not do.
InvBodyCloseOwnership ==
    st.side = "client" =>
        /\ st.closes <= 1
        /\ st.body = "nobody" => ~Started(st) /\ st.closes = 0
        /\ st.body = "real" /\ (st.hdr = "failed" \/ st.rsp \in {"done", "failed"}) => st.closes = 1
        /\ ~Started(st) /\ st.hdr # "failed" /\ st.rsp # "failed" => st.closes = 0
        /\ st.sender = "done" => st.closes = 1
        /\ Started(st) /\ Ended(st) => st.closes = 1
        /\ Sending(st) /\ ~Ended(st) => st.closes = 0
        /\ st.blocked => st.hdr = "writing"

\* A header that cannot be encoded fails the request at once.
InvEncodeErrReturnsPromptly ==
    st.side = "client" /\ st.hdr = "unencodable" => st.rsp = "failed" /\ ~Started(st) /\ ~st.blocked

InvAuto100AtMostOnce ==
    st.side = "server" => st.auto <= 1 /\ ~st.lateAuto

\* A client that waits for 100 Continue is not left waiting: it stays pending until one was sent or the final
\* status answers the request.
InvContinueClearsOnlyWhenSent ==
    st.side = "server" /\ st.expect /\ ~st.pending => st.explicit \/ st.auto > 0 \/ st.final

InvPartial1xxResets ==
    st.side = "server" /\ st.partial => st.reset

-----------------------------------------------------------------------------
\* Witnesses: each must be violated, which shows that the state can be reached.

NoUploadPastCleanEOF ==
    ~(st.side = "client" /\ st.rsp = "eof" /\ Sending(st))

NoBodyClosedWithAnswer ==
    ~(st.side = "client" /\ st.body = "real" /\ st.hdr = "failed" /\ st.rsp = "done" /\ st.closes = 1)

NoExplicitContinue ==
    ~(st.side = "server" /\ st.expect /\ st.explicit /\ st.auto = 0)

NoPartialReset ==
    ~(st.side = "server" /\ st.partial /\ st.reset)
====
