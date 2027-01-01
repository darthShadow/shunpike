-------------------------- MODULE HTTP3PoolEdges --------------------------
(***************************************************************************)
(* HTTP3Pool with every step it generates printed once: the states before  *)
(* and after it and the step's name and parameter. It adds no variable, so *)
(* the state graph is the model's own.                                     *)
(***************************************************************************)
EXTENDS HTTP3Pool, TLC

Edge(e) ==
    PrintT(<<"EDGE",
             ident, rebound, draining, watched, tclosed, rq, ent, conn,
             sconn, closing, phase, leased, ranRevoked,
             e,
             ident', rebound', draining', watched', tclosed', rq', ent', conn',
             sconn', closing', phase', leased', ranRevoked',
             "END">>)

EdgeNext ==
    \/ \E r \in Reqs : Resolve(r) /\ Edge(<<"Resolve", r>>)
    \/ \E r \in Reqs : AskAgain(r) /\ Edge(<<"AskAgain", r>>)
    \/ \E r \in Reqs : Answer(r) /\ Edge(<<"Answer", r>>)
    \/ \E r \in Reqs : Refuse(r) /\ Edge(<<"Refuse", r>>)
    \/ \E r \in Reqs : Admit(r) /\ Edge(<<"Admit", r>>)
    \/ \E r \in Reqs : Get(r) /\ Edge(<<"Get", r>>)
    \/ \E c \in ConnIds : DialCheck(c) /\ Edge(<<"DialCheck", c>>)
    \/ \E c \in ConnIds : DialOk(c) /\ Edge(<<"DialOk", c>>)
    \/ \E c \in ConnIds : DialFail(c) /\ Edge(<<"DialFail", c>>)
    \/ \E c \in ConnIds : DropFailed(c) /\ Edge(<<"DropFailed", c>>)
    \/ \E r \in Reqs : DialError(r) /\ Edge(<<"DialError", r>>)
    \/ \E r \in Reqs : Open(r) /\ Edge(<<"Open", r>>)
    \/ \E r \in Reqs : Unusable(r) /\ Edge(<<"Unusable", r>>)
    \/ \E r \in Reqs : Respond(r) /\ Edge(<<"Respond", r>>)
    \/ \E r \in Reqs : Reject(r) /\ Edge(<<"Reject", r>>)
    \/ \E r \in Reqs : Lost(r) /\ Edge(<<"Lost", r>>)
    \/ \E r \in Reqs : CloseBody(r) /\ Edge(<<"CloseBody", r>>)
    \/ \E r \in Reqs : AskAfterFailure(r) /\ Edge(<<"AskAfterFailure", r>>)
    \/ IdentityChange /\ Edge(<<"IdentityChange">>)
    \/ Rebind /\ Edge(<<"Rebind">>)
    \/ Drain /\ Edge(<<"Drain">>)
    \/ DrainClose /\ Edge(<<"DrainClose">>)
    \/ \E c \in ConnIds : CloseIdle(c) /\ Edge(<<"CloseIdle", c>>)
    \/ TransportClose /\ Edge(<<"TransportClose">>)
    \/ \E c \in ConnIds : ConnDies(c) /\ Edge(<<"ConnDies", c>>)
    \/ \E c \in ConnIds : GraceExpire(c) /\ Edge(<<"GraceExpire", c>>)
    \/ \E s \in SConns : Enter(s) /\ Edge(<<"Enter", s>>)
    \/ \E s \in SConns : Reach(s) /\ Edge(<<"Reach", s>>)
    \/ \E s \in SConns : Leave(s) /\ Edge(<<"Leave", s>>)
    \/ \E s \in SConns : Revoke(s) /\ Edge(<<"Revoke", s>>)
    \/ \E s \in SConns : Handle(s) /\ Edge(<<"Handle", s>>)
    \/ Stop /\ Edge(<<"Stop">>)
    \/ Passed /\ Edge(<<"Passed">>)
    \/ Stopped /\ Edge(<<"Stopped">>)
    \/ Terminal /\ Edge(<<"Terminal">>)

EdgeSpec == Init /\ [][EdgeNext]_vars
=============================================================================
