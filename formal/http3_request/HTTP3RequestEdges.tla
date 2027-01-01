---- MODULE HTTP3RequestEdges ----
\* The model's steps, each printing the edge it generates: the state, the call with its argument and whether it
\* happens, and the state after. A replay on the code reads them.
EXTENDS HTTP3Request, TLC

Edge(event) == PrintT(<<"EDGE", st, event, st', "END">>)

Done(name, arg) == Edge(<<name, arg, "ok">>)

EdgeNext ==
    \/ EncodeHeadersOK /\ Done("EncodeHeadersOK", "-")
    \/ EncodeHeadersErr /\ Done("EncodeHeadersErr", "-")
    \/ HeaderWriteOK /\ Done("HeaderWriteOK", "-")
    \/ HeaderWriteErr /\ Done("HeaderWriteErr", "-")
    \/ CancelRequest /\ Done("CancelRequest", "-")
    \/ ServerStopSending /\ Done("ServerStopSending", "-")
    \/ RespFinal /\ Done("RespFinal", "-")
    \/ RespFail /\ Done("RespFail", "-")
    \/ RespCleanEOF /\ Done("RespCleanEOF", "-")
    \/ RespErrOrClose /\ Done("RespErrOrClose", "-")
    \/ SendBodyChunk /\ Done("SendBodyChunk", "-")
    \/ ChunkWritten /\ Done("ChunkWritten", "-")
    \/ BodyEOF /\ Done("BodyEOF", "-")
    \/ BodyReadErr /\ Done("BodyReadErr", "-")
    \/ ReuseWithNewBody /\ Done("ReuseWithNewBody", "-")
    \/ \E result \in {"ok", "none"} : HandlerWriteHeader100(result) /\ Done("HandlerWriteHeader100", result)
    \/ HandlerWriteHeaderFinal /\ Done("HandlerWriteHeaderFinal", "-")
    \/ \E result \in {"ok", "none"} :
          ServerFirstBodyReadAuto100(result) /\ Done("ServerFirstBodyReadAuto100", result)
    \/ \E writer \in {"handler", "read"} : Partial1xxWriteErr(writer) /\ Done("Partial1xxWriteErr", writer)
    \/ \E call \in Calls : Refuse(call) /\ Edge(<<call[1], call[2], "no">>)

EdgeSpec == Init /\ [][EdgeNext]_vars
====
