package peersvc

import (
	"errors"
	"time"

	"github.com/darthShadow/shunpike/engine"
)

// TestRequest bounds a test. Both fields are required.
type TestRequest struct {
	Bytes int64
	Time  time.Duration
}

// Direction is the way a test's payload travels.
type Direction string

// The values of Direction.
const (
	Down Direction = "down"
	Up   Direction = "up"
)

// Target is the mount a test ran on.
type Target string

// The values of Target.
const (
	TargetOwn     Target = "own"     // a separate services connection
	TargetShared  Target = "shared"  // the app's HTTP/3 connection
	TargetRegular Target = "regular" // no shunpike path
)

// Stop says why a test ended. StopBytes and StopTime are normal ends.
type Stop string

// The values of Stop.
const (
	StopBytes       Stop = "bytes"        // reached TestRequest.Bytes
	StopTime        Stop = "time"         // reached TestRequest.Time
	StopPathChanged Stop = "path_changed" // the peer's epoch changed
	StopLeaseEnded  Stop = "lease_ended"  // the peer's lease ended: the host closed the connection for it, or the engine holds none
	StopCanceled    Stop = "canceled"     // ctx ended
	StopError       Stop = "error"        // any other failure
)

// Window is the receiver's goodput over one 250 ms interval.
type Window struct {
	End   time.Duration // since the first byte
	Bytes int64
}

// TestResult is one test. This package builds the results it returns from a
// start and an end reading of the peer's link.
type TestResult struct {
	Direction Direction
	Target    Target
	Stop      Stop
	Bytes     int64 // payload bytes the receiver counted, or the client wrote when Confirmed is false
	// Confirmed: the receiver counted Bytes. False on an upload whose
	// responder could not report, such as after the lease ended.
	Confirmed bool
	Elapsed   time.Duration // receiver's first byte to last byte
	// FirstByte is the time to the receiver's first byte. A download counts it
	// from just before the request is sent, dial included; an upload counts it
	// from the responder's start of the test, as the responder reports it.
	FirstByte  time.Duration
	Windows    []Window
	StartEpoch uint64 // zero for TargetRegular
	EndEpoch   uint64
	StartPath  engine.PathStatus
	EndPath    engine.PathStatus
	// RelayedReceived is the receiver's count of the peer's packets received
	// by relay during the test. Zero for TargetRegular.
	RelayedReceived uint64
	// Sender is the responder's statistics of the connection that carried a
	// download, when the stats response named the same connection.
	Sender *engine.ConnStats
}

// PingResult is a run of sequential ping requests.
type PingResult struct {
	Samples          []time.Duration
	Min, Median, Max time.Duration
	// ConnChanged: the responder reported more than one connection across
	// the samples, so they did not all measure one connection.
	ConnChanged bool
}

// RemoteStats is the responder's view of the connection that carried the
// request and of the requesting peer's link. Both are nil on a regular
// path.
type RemoteStats struct {
	Conn *engine.ConnStats `json:"conn"`
	Link *engine.Link      `json:"link"`
}

// Index lists what the responder serves to this principal.
type Index struct {
	Version        int           `json:"version"`
	Services       []string      `json:"services"`
	MaxBytes       int64         `json:"max_bytes"`
	MaxTime        time.Duration `json:"max_time_ns"`
	RemainingBytes int64         `json:"remaining_bytes"`
}

// The errors a Client maps a responder's refusal to. A plain 404 is none of
// them.
var (
	ErrUnsupported = errors.New("peersvc: responder does not serve this")
	ErrForbidden   = errors.New("peersvc: refused by the responder")
	ErrBudget      = errors.New("peersvc: budget spent")
	ErrBusy        = errors.New("peersvc: a test is already running")
	ErrPathChanged = errors.New("peersvc: path changed during the test")
)

// Error codes of the {"error":...} refusal document.
const (
	codeBudget = "budget"
	codeBusy   = "busy"
)

// errorBody is the wire form of every refusal. RetryAfterMS is set only by a
// budget refusal.
type errorBody struct {
	Error        string `json:"error"`
	RetryAfterMS *int64 `json:"retry_after_ms,omitempty"`
}

// meter counts a receiver's bytes in windows of windowSize from the first
// byte. The responder's upload report and the client's download share it, so
// both sides count a test the same way.
type meter struct {
	start       time.Time // when the test began; the first byte is timed from it
	first, last time.Time
	bytes       int64
	open        int64 // bytes in the open window
	idx         int64 // index of the open window
	closed      []Window
}

// add counts k bytes that arrived at now. A read's bytes belong to the window
// in which it returned.
func (m *meter) add(now time.Time, k int) {
	if m.bytes == 0 {
		m.first = now
	}
	m.last = now
	for m.idx < int64(now.Sub(m.first)/windowSize) {
		m.idx++
		m.closed = append(m.closed, Window{End: time.Duration(m.idx) * windowSize, Bytes: m.open})
		m.open = 0
	}
	m.bytes += int64(k)
	m.open += int64(k)
}

// report returns the first byte to last byte time, the start to first byte
// time and every window, the last of which ends with the last byte. All are
// zero before the first byte.
func (m *meter) report() (elapsed, firstByte time.Duration, windows []Window) {
	if m.bytes == 0 {
		return 0, 0, []Window{}
	}
	elapsed = m.last.Sub(m.first)
	return elapsed, m.first.Sub(m.start), append(m.closed, Window{End: elapsed, Bytes: m.open})
}
