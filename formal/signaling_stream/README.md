# Signaling Stream Model

A TLA+ model of a signaling stream from dial to close, in two parts that share no state: a `derphttp.Client` that connects over `StreamDial`, and a signaling stream on a WebSocket, whose reader calls `Read` on the `net.Conn` of `wsconn` and whose closer calls the WebSocket's `CloseNow`. TLC checks it. The module is `SignalingStream.tla`; `SignalingStream.cfg` is its search and `Wide.cfg` the release run's.

## Property and Harm

A client that keeps an abandoned stream open holds a server connection and its transport until something else ends them. A handshake or a `Read` that waits on a silent peer for ever stops the client from reconnecting. A `Close` that waits on the peer holds the client's lock, and every other call with it. A watchdog that outlives a successful connect closes a working connection when a context that no longer matters ends.

| Property | Kind | Meaning |
|---|---|---|
| `EventualCloseAbandonedStream` | liveness | Every handshake ends, including one whose server says nothing, a stream being closed does not stay the current one, and the `Close` of a stream that became an earlier one lands. |
| `InvSuccessDisarmsWatchdog` | invariant | A connect that reports success has disarmed its watchdog. A handshake that finishes after the watchdog fired fails. |
| `InvConnectedStreamKept` | invariant | A connected client's stream stays open until the client gives it up, so the end of a context closes nothing after a success. |
| `InvNoAbandonedOpen` | invariant | A stream that the client gave up on, or that a closed client holds, has had its `Close` called. |
| `InvReport` | invariant | `ConnectedState` says closed exactly after `Close`, connecting during an attempt, connected after a success, and none of these after a failure. |
| `InvWrongFrameTerminatesSilentPeer` | invariant | A `Read` that meets a frame of the wrong type returns and drops the connection, although the peer sends half of it and stops. |
| `InvExpiredReadEnds` | invariant | A read deadline that passes at any point of a `Read` ends it: once the read timer's callback has run, no `Read` waits. |
| `InvCloseReturns` | invariant | In every state, `Close` of a signaling stream returns with no further step and leaves the connection dropped with no `Read` waiting, whatever the peer has half sent. |

`InvCloseReturns` only restates `CloseConnR`'s own return values, so the search over orders adds nothing to it; `TestFormalReadReplay`, `TestFormalReadTraces` and `TestWebSocketDialerCloseDoesNotWait` hold it on the code.

Earlier streams are a count. For the liveness property, the history variable `followed` marks one of them, chosen freely when it becomes an earlier stream, and stays set until its `Close` lands.

## Tool and Command

TLC, as `scripts/verify-formal.sh` pins it. From the repository root:

```sh
bash scripts/verify-formal.sh --model signaling_stream
bash scripts/verify-formal.sh --model signaling_stream --wide
```

The first command checks `SignalingStream.cfg` and its three witnesses, replays the model's calls on the code, and checks two recorded runs. The second runs TLC alone on `Wide.cfg`; GitHub's release run (by hand, weekly and on a tag) runs every file in `wide_configs`.

- **Replay.** `EdgeEnum.cfg` prints every call a test can make, from every state between calls (`SignalingStreamEdges.tla`). `TestFormalStreamReplay` and `TestFormalReadReplay` take a real `Client` and a real `netConn` to each of those states and make every call there, inside a `testing/synctest` bubble with an in-memory stream. Each call's outcome and resulting state must be the model's. With an attempt in flight, the replay calls `Close` and nothing else that would end it. The watchdog's state is not observable and shows only in whether a stream was closed. A field of `Client` or `netConn` that no test classifies fails the replay.
- **Recorded runs.** `TestFormalStreamTraces` runs a `Client` against a real DERP server over `net.Pipe`, inside a `testing/synctest` bubble, so that each step is recorded after every goroutine has had its turn. `TestFormalReadTraces` runs two WebSocket peers over loopback TCP; the conn reads its connection through a pipe of the test, so that a `Read` is recorded as waiting only once it waits there. `SignalingStreamTrace.tla` accepts each recorded run. `TraceDial.cfg` and `TraceRead.cfg` fix the number of events.

The table form is none. Every step of the connect side is a call the replay makes. On the read side a test makes a `Read` and a deadline whole (`ReadR`, `ReadDeadlineR`), so the steps inside them (`ReadEnter`, `ReadCheck`, `ReadWait`, `ReadExpire`, `ReadCancel`) are matched to the code by reading, and the last test below holds the order of a `Read`'s mark and its check.

Three tests hold what the model and the replay cannot see:

- `TestWebSocketDialerCloseDoesNotWait` (`engine`) closes a client whose server has sent half of a message. The replay calls `CloseNow` itself, so only this test shows that the dialer's stream does. The model has a half frame that no `Read` took; this message is one that a `Read` took part of.
- `TestConnectFailsAfterWatchdog` (`derp/derphttp` in the Tailscale fork) ends a connect's context as its handshake finishes, over `StreamDial` and over a TCP connection, which shares the watchdog and is otherwise outside the model.
- `TestFormalCallMarksItselfBeforeItReadsItsDeadline` (`net/wsconn` in the Tailscale fork) holds that `Read` and `Write` mark themselves in progress before they read their deadlines. The model does not have `Write`, and it is not derived from the code of `Read`. No test can stop a call between the mark and the check, so this one marks a call as in progress, lets its deadline count as passed, and shows that a second call meets the mark first.

## Bounds

| Bound | Value | Rests On |
|---|---|---|
| Earlier streams whose `Close` has not taken effect (`MaxOld`) | 1; 2 in `Wide.cfg` | A comparison of states and edges in the lab found that a second one adds states, each with two, so 1 is not enough for 2; more than 2 is not checked |
| Earlier streams followed at one time (`followed`) | 1 | Earlier streams are alike, and the followed one is chosen freely |
| Frames the peer sent that nothing took | 1 | The model holds one as a value; a queue of them is not checked |
| `Read` calls in flight | 1 | `netConn.Read` holds `readMu` |
| Read deadlines that pass | 1 | No step sets a second one, so it is not checked |

One `Connect` runs at a time: a second one waits on the client's lock and is no step.

In the lab (Linux amd64, 4 CPUs, one TLC worker); the time is TLC's, and for `EdgeEnum.cfg` that of the replays:

| Configuration | States Generated | Distinct States | Depth | Time |
|---|---|---|---|---|
| `SignalingStream.cfg` | 1,575 | 150 | 9 | under 1 s |
| `EdgeEnum.cfg` | 642 | 64 | - | under 1 s |
| `Wide.cfg` | 2,106 | 196 | 12 | under 1 s |

## Trusted Assumptions

- `StreamDial` returns a stream, or an error, whether or not it honors its context. The liveness property assumes nothing about when it returns.
- Every `Close` that was called takes effect: the current stream's, and each earlier stream's. The liveness property shows that no step takes a stream's `Close` away, not that a `Close` returns.
- A stream's `Close` returns without waiting for the peer and ends the reads that wait on it, at some later step. `StreamDial` asks this of every stream.
- A context that ends after the watchdog was stopped closes nothing, which is the case of a context that ends after `connect` returned.
- `github.com/coder/websocket` behaves as version 1.8.15 does: `CloseNow` closes the transport, reads nothing and returns. Closing a TLS transport can send an alert, which gives up after 5 s. A context that is canceled ends a read that waits, and the library closes the connection under it. The library is not a covered file. A new version needs a rereading of its `close.go`, `conn.go` and `read.go`.
- Go's atomic operations take effect in one order that every goroutine sees, as the Go memory model states. The steps of a `Read` and of the timer's callback interleave on that ground.
- A goroutine with a step left takes it. `InvExpiredReadEnds` forbids only a `Read` that waits.
- A read deadline passes once. Setting another after it, which clears `afterReadDeadline`, is no step.
- The write side of `netConn`, its own `Close`, pings, the TLS and HTTP-upgrade paths of `Client` and its mesh calls are outside the model. One test holds the order in which `Read` and `Write` mark themselves in progress and read their deadlines.

## Covered Code

| Model step | Code |
|---|---|
| `Connect` | `tailscale.com/derp/derphttp/derphttp_client.go:386-423` (`connect`: the lock, the closed and already-connected returns, `Connecting`) |
| `DialOK`, `DialError` | `:430-449` (the attempt's 10 s context and the client's cancel), `:475-502` (the dial and the watchdog) |
| `ServerKey`, `BadGreeting` | `:503-530` (the handshake; on success the watchdog is stopped, which fails after it fired, then `connected`), `:460-470` (the error path's `Close`) |
| `Deadline`, `CallerCancel` | `:430-449`, `:701-706` (`closeConnOnContext`) |
| `CloseLands` | the stream's `Close` taking effect; the callers are `:460-470`, `:701-706`, `:1263-1279` and `:1291-1302` |
| `ReadFails` | `:1232-1253` (`RecvDetail`), `:1291-1302` (`closeForReconnect`) |
| `CloseClient` | `:1263-1279` (`Close`: cancel before the lock, then the stream's `Close`) |
| `ReadEnter`, `ReadCheck` | `tailscale.com/net/wsconn/wsconn.go:144-155` (`netConn.Read`: the lock, `reading`, then `afterReadDeadline`) |
| `ReadWait`, `PeerMessage`, `PeerHalfWrong`, `PeerClose`, `PeerDrop` | `:157-188` (the end of file, the library's read with `readContext`, the wrong type's `CloseNow` at `:176`) |
| `ReadExpire`, `ReadCancel` | `:78-83` (the read timer sets `afterReadDeadline`, then cancels a `Read` in flight) |
| A whole `ReadDeadline` | `:229-237` (`SetReadDeadline`) |
| `CloseConn` | `engine/signaling.go` (`signalingStream.Close`, which is `CloseNow`) |

## Fingerprint

The sha256 of one `<sha256>  <name>` line per covered file, sorted by name. `bash scripts/verify-formal.sh --model signaling_stream --fingerprint` prints it.

Fingerprint: adfa161f951cfd511af23748d339df537a3eacb6eebb0aac6fc198c5474692f7
