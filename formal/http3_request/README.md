# HTTP/3 Request Model

A TLA+ model of one HTTP/3 request in the quic-go fork: who closes the request body on the client, and how `100 Continue` goes out on the server. TLC checks it. The module is `HTTP3Request.tla`; `HTTP3Request.cfg` is its one configuration.

The two halves run on different hosts and share no state. A behavior starts as one or the other, so the state count is their sum.

## Property and Harm

The model checks these invariants:

| Invariant | Harm when it fails | Meaning |
|---|---|---|
| `InvBodyCloseOwnership` | A goroutine stays blocked in the body's `Read`, a running upload is cut off, a body is closed twice, or a body stays open with its file or producer. | The request's body is closed at most once, by `Transport` and the request's goroutines together. It is closed exactly once when the request fails, when its response is closed or fails, and when its header was not written, also if a response then arrives. While a goroutine sends it, it is closed when the request is canceled or the request stream is reset, and a clean end of the response does not close it. Until the header's fate is known, nothing closes it. A request without a body (`http.NoBody` without trailers) starts no sender. |
| `InvEncodeErrReturnsPromptly` | `RoundTrip` waits for a response that never comes. | A header that cannot be encoded fails the request at once, with no sender. |
| `InvAuto100AtMostOnce` | A `100 Continue` follows the final status, or `Read` sends one at every call. | `Request.Body.Read` sends at most one, and none after the handler set the final status. The handler's own `WriteHeader(100)` may run before it or repeat. |
| `InvContinueClearsOnlyWhenSent` | The client waits for a `100 Continue` that never comes, while the handler waits for the body. | For a request that asked for it, the server stops owing a `100 Continue` only once one was sent or the final status was set. |
| `InvPartial1xxResets` | A later header continues a broken frame. | A `100 Continue` that leaves only in part resets the stream. |

`Transport` gives the client a copy of the request whose body closes once, and closes it itself when `RoundTrip` fails. So `closes` counts the calls on the application's body, whoever asks for them. The model is of a request that went through `Transport`: a program that calls `ClientConn.RoundTrip` itself closes a body that the client didn't start to send.

Four witness configurations show that the states behind these properties are reached. Each must be violated:

| Configuration | State Reached |
|---|---|
| `WitnessUploadPastCleanEOF.cfg` | The response ended cleanly and the body is still being sent. |
| `WitnessBodyClosedWithAnswer.cfg` | The header write failed, the response arrived and was closed, and the body is closed. |
| `WitnessExplicitContinue.cfg` | The request asked for `100 Continue`, the handler sent it and `Read` sent none. |
| `WitnessPartialReset.cfg` | A `100 Continue` left in part and the stream is reset. |

## Tool and Command

TLC v1.7.4, pinned and verified by `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model http3_request
```

That runs the model, replays its edges on the code and checks a recorded run. The two Go tests are in the fork's `http3/request_formal_test.go`, so the `quic-go` that `go.mod` names must hold that file.

## Bounds and Trusted Assumptions

One request with one response, or one server request. There is no other bound, so `wide_configs` is empty.

The model assumes:

- **A step is one event and everything the request's goroutines do in answer to it**, up to where each next blocks. It does not interleave two goroutines inside one answer, and so does not cover a `select` that finds two cases ready. `sync.Once` around the body's `Close` and the two channels that are closed once make the outcomes it can see the same.
- **A body's `Close` makes a blocked `Read` return an error.** `http.Request.Body` requires that `Close` can run during a `Read`. An `io.EOF` there would end the upload cleanly instead of resetting the stream.
- **The request stream's context keeps its first cause.** `Close` leaves `quic.ErrStreamClosed` there, and `CancelWrite`, `STOP_SENDING` and a closed connection leave another (quic-go's `send_stream.go`). A blocked `Write` fails when the stream is reset.
- **After the request's context is canceled, no response is read.** The client has canceled the read side.
- **The server's two writers of `100 Continue` do not overlap.** `continueMu` is held across the write while one is pending.

Not covered:

- `Transport`'s retry on another connection, and `GOAWAY`. `TestTransportConnectionRedial` in the fork's `http3/transport_test.go` holds that each body of a retried request is closed once.
- Informational responses that the client receives, trailers, gzip, datagrams, `CONNECT`.
- Reading the request on the server, and writing the response body.

## Edges and Tables

The model has no step table. `HTTP3RequestEdges.tla` with `EdgeEnum.cfg` prints every edge, each as the state, the call with its argument and `"ok"` or `"no"`, and the state after. Every call of a half is a step in every state of that half: a call that cannot happen is `Refuse`, which leaves the state.

## Code Tie

`TestFormalRequestReplay` takes every edge on the code. It follows a shortest path to the edge's state, compares the code with the model after each step, and checks that the test's own guard for each call agrees with the model on whether the call can happen; of the refused calls, only those named below are also made on the code. `TestFormalRequestTraces` records 400 entries of seeded random walks, and TLC accepts them through `HTTP3RequestTrace.tla` with `TraceRequest.cfg`.

The client half is a `Transport` and a QUIC server on a simulated network in virtual time:

- The server's stream window is 1 KiB and the request header is larger, so writing it blocks. The server reads it to let the write succeed, or sends `STOP_SENDING` to make it fail. `httptrace` hooks hold the client after the header write, so that other events happen while the model's header is still being written.
- The test answers the body's `Read` and counts every `Close` call on the body itself, whether the client or `Transport` makes it. `http.NoBody` cannot count.
- The `Close` after a failed header write runs in a goroutine of its own, so a response can come back while it runs. The model's `Close` takes no time: the Go test `TestRequestHeaderWriteFailureSlowClose` alone holds that the response does not wait for it.
- After the application reuses the request with a new body, neither the client nor `Transport` closes that body. The model has no counter for it: the Go test alone holds this.
- `blocked` is a goroutine with a frame inside `roundTrip`'s `closeBody`. `strm` is the cause on the client stream's context.
- A response is closed, or a read of it fails after the server resets it. The model has one step for both, and the replay takes both.
- A call that the model refuses is made where the code allows it (canceling again, `STOP_SENDING` again, closing a closed response), and must change nothing.

The server half runs the real request handling with the stream that the response writes to replaced by one whose writes succeed, fail, or take one byte. Every server call is made whether or not the model refuses it. A `WriteHeader(100)` that succeeds writes exactly one frame, and a refused or failed one writes none.

The replay fails if a field of `responseWriter`, `requestBody`, `closeOnceBody`, `cancelingReader`, `hijackableBody` or `RequestStream` is neither read as part of the state nor listed with the reason the model leaves it out. It also fails if any one of these is not reached: an upload that goes on after a clean end of the response, a response after a failed header write that finds the body closed, a `Read` that sends no `100 Continue` after the handler's own, and a cut-off 1xx header that resets the stream.

## Covered Code

Each step cites the code it stands for.

| Model Step | Code |
|---|---|
| `EncodeHeadersOK`, `EncodeHeadersErr` | `github.com/quic-go/quic-go/http3/request_writer.go:40-51` (nothing is written unless the whole header encodes), `github.com/quic-go/quic-go/http3/client.go:486-501` (`doRequest`: reset, `close(senderDone)`, return) |
| `HeaderWriteOK` | `github.com/quic-go/quic-go/http3/client.go:510-552` (the sender starts, or the stream is closed), `github.com/quic-go/quic-go/http3/stream.go:700-709` (`sentRequest`) |
| `HeaderWriteErr` | `github.com/quic-go/quic-go/http3/client.go:502-508` (`sendingReqFailed`, and the close of `Transport`'s body) and `:550-552` |
| `closeBody` (in several steps) | `github.com/quic-go/quic-go/http3/client.go:334-345`, the stream context's `AfterFunc` `:349-358`, `closeOnceBody` `:442-459` |
| `CancelRequest` | `github.com/quic-go/quic-go/http3/client.go:359-362` and `:368-370` |
| `ServerStopSending` | `github.com/quic-go/quic-go/http3/client.go:352-357` |
| `RespFinal`, `RespFail` | `github.com/quic-go/quic-go/http3/client.go:554-583` (the response loop) and `:384-388` (the error return), `github.com/quic-go/quic-go/http3/stream.go:232-263` (a failed read resets the stream) |
| `OwnerClose` | `github.com/quic-go/quic-go/http3/transport.go:216-247` (`RoundTripOpt` and `ownBody`), `github.com/quic-go/quic-go/http3/client.go:503-508` |
| `RespCleanEOF` | `github.com/quic-go/quic-go/http3/body.go:146-163`, `github.com/quic-go/quic-go/http3/client.go:364-375` |
| `RespErrOrClose` | `github.com/quic-go/quic-go/http3/body.go:150-178` |
| `SendBodyChunk`, `ChunkWritten`, `BodyEOF`, `BodyReadErr` | `github.com/quic-go/quic-go/http3/client.go:425-438` (`cancelingReader`), `:461-482` (`sendRequestBody`), `:528-547` (the sending goroutine), `github.com/quic-go/quic-go/http3/stream.go:444-450` (`Close`) |
| `ReuseWithNewBody` | `github.com/quic-go/quic-go/http3/client.go:312-318` and `:518-526` (the goroutines keep the body and the request's fields from the start) |
| `HandlerWriteHeader100`, `HandlerWriteHeaderFinal` | `github.com/quic-go/quic-go/http3/response_writer.go:100-153` |
| `ServerFirstBodyReadAuto100` | `github.com/quic-go/quic-go/http3/body.go:105-112`, `github.com/quic-go/quic-go/http3/response_writer.go:158-194` |
| `Partial1xxWriteErr` | `github.com/quic-go/quic-go/http3/response_writer.go:183-189` (`Read`) and `:293-302` (the handler) |
| `pending` at the start | `github.com/quic-go/quic-go/http3/server_conn.go:167-171`; requests reach it through `github.com/quic-go/quic-go/http3/server.go:600-606` |

## Fingerprint

A change to a covered file ends the check with exit 3 before TLC runs. `bash scripts/verify-formal.sh --model http3_request --fingerprint` prints each covered file's sha256 and this line.

Fingerprint: 7344ed1e5d1cedd3539eefc105a78a03598ce8d09fd3b635f9a7fb9e69664a24
