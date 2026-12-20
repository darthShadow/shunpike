// Package peersvc serves and calls shunpike's peer services: an index, ping,
// the responder's link statistics, and download and upload tests. Nothing is
// served until a host mounts a Responder, and active tests also need a
// budget.
package peersvc

import (
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
)

// protocolName is the ALPN name of the services' own protocol.
const protocolName = "shunpike-svc/1"

// Wire constants shared by the responder and the client.
const (
	// headerTest is the request header that marks an active test. Browsers
	// cannot add it to a cross-site request without a CORS preflight.
	headerTest = "Shunpike-Test"
	// headerConn carries the responder's ConnID of the connection that
	// carried the request. Only engine mounts set it.
	headerConn = "Shunpike-Conn"
	// cacheControl is set on every response so no cache stores a measurement.
	cacheControl = "no-store, no-transform"
	// wireVersion is the version of the index document.
	wireVersion = 1
	// payloadBlock is the size of the random block uploads copy from; a download repeats its first downSlice bytes.
	payloadBlock = 1 << 20
	// deadlineGrace is how long a test's deadline outlasts its time limit.
	deadlineGrace = time.Second
	// replyAllowance is what an upload adds to deadlineGrace when it waits for
	// the responder's reply with no RTT to scale by.
	replyAllowance = 5 * time.Second
	// replyWaitMax caps the wait for an upload's reply, whatever the RTT.
	replyWaitMax = 30 * time.Second
	// windowSize is the width of one goodput window of an upload report.
	windowSize = 250 * time.Millisecond
)

// Protocol returns the services' own engine protocol, ALPN "shunpike-svc/1".
// They use HTTP/3 framing, so the close code is H3_NO_ERROR.
func Protocol() engine.Protocol {
	return engine.Protocol{Name: protocolName, CloseCode: peerhttp3.H3().CloseCode}
}
