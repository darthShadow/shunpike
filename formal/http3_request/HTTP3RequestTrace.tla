------------------------- MODULE HTTP3RequestTrace -------------------------
\* Accepts a run that a Go test recorded on the real code: each entry of Trace is <<call, argument, the state
\* after>>, and <<"Reset", "-", state>> starts another request. Only calls that happen are recorded. The run is
\* accepted when TraceNotDone is violated.
EXTENDS HTTP3Request, TraceData, Sequences

CONSTANT Planned
VARIABLE idx

ASSUME Planned > 0 /\ Len(Trace) = Planned

InitStates == {Client(body) : body \in {"real", "nobody"}} \cup {Server(expect) : expect \in BOOLEAN}

Step(call, arg) ==
    \/ call = "EncodeHeadersOK" /\ EncodeHeadersOK
    \/ call = "EncodeHeadersErr" /\ EncodeHeadersErr
    \/ call = "HeaderWriteOK" /\ HeaderWriteOK
    \/ call = "HeaderWriteErr" /\ HeaderWriteErr
    \/ call = "CancelRequest" /\ CancelRequest
    \/ call = "ServerStopSending" /\ ServerStopSending
    \/ call = "RespFinal" /\ RespFinal
    \/ call = "RespFail" /\ RespFail
    \/ call = "RespCleanEOF" /\ RespCleanEOF
    \/ call = "RespErrOrClose" /\ RespErrOrClose
    \/ call = "SendBodyChunk" /\ SendBodyChunk
    \/ call = "ChunkWritten" /\ ChunkWritten
    \/ call = "BodyEOF" /\ BodyEOF
    \/ call = "BodyReadErr" /\ BodyReadErr
    \/ call = "ReuseWithNewBody" /\ ReuseWithNewBody
    \/ call = "HandlerWriteHeader100" /\ HandlerWriteHeader100(arg)
    \/ call = "HandlerWriteHeaderFinal" /\ HandlerWriteHeaderFinal
    \/ call = "ServerFirstBodyReadAuto100" /\ ServerFirstBodyReadAuto100(arg)
    \/ call = "Partial1xxWriteErr" /\ Partial1xxWriteErr(arg)

Entry(e) ==
    \/ e[1] = "Reset" /\ e[3] \in InitStates /\ st' = e[3]
    \/ Step(e[1], e[2]) /\ st' = e[3]

TraceInit == Init /\ idx = 1
TraceNext ==
    \/ idx <= Len(Trace) /\ Entry(Trace[idx]) /\ idx' = idx + 1
    \/ idx > Len(Trace) /\ UNCHANGED <<st, idx>>
TraceNotDone == idx <= Len(Trace)
TraceSpec == TraceInit /\ [][TraceNext]_<<st, idx>>
=============================================================================
