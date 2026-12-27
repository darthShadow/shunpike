// Package speedtest answers whether a route is fast enough for a needed rate,
// and measures the speed a route keeps.
//
// NewHandler is the server: one http.Handler that a host mounts on its direct
// HTTP/3 server and on its regular HTTPS server. Tester is the client, over a
// direct engine connection (RouteDirect, HTTP/3) or regular HTTPS
// (RouteRegular, HTTP/1.1). Test transfers never use HTTP/2, and a relayed path
// is never tested. Every test sends data, at most 200 MB. A Check's time limit
// is 5 seconds and a FullSpeed's 8: the client ends a download that long after
// the first byte it gets, and the server stops sending that long after the
// request. The server ends an upload that long after the first byte it gets, or
// 6 or 9 seconds after the request if that comes first. A pause at that moment
// can hold the end back, never past those 6 or 9 seconds. A test that hears
// nothing for 2 seconds takes no more bytes, even if some arrive afterwards.
//
// Tester knows nothing about metered networks. A caller decides for itself
// whether a test may spend the network's data.
package speedtest

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
)

// Route is the way a test reaches the server.
type Route int

// The values of Route.
const (
	RouteDirect  Route = iota + 1 // Shunpike direct QUIC (HTTP/3)
	RouteRegular                  // Regular HTTPS (HTTP/1.1)
)

// Direction is the way a test's data moves, seen from the client.
type Direction int

// The values of Direction.
const (
	Download Direction = iota + 1
	Upload
)

// Verdict is the answer of a Check.
type Verdict int

// The values of Verdict. VerdictYes means the route carried the needed rate
// while the test ran. On a link that starts fast and then slows down, that says
// nothing about the speed it keeps: FullSpeed measures that.
const (
	VerdictYes Verdict = iota + 1
	VerdictNo
	VerdictUnknown
)

// Reason says why a Check's verdict is VerdictUnknown.
type Reason string

// The values of Reason.
const (
	ReasonTimeout          Reason = "timeout"
	ReasonBytesCap         Reason = "bytes_cap"
	ReasonBusy             Reason = "busy"
	ReasonPathChanged      Reason = "path_changed"
	ReasonLeaseEnded       Reason = "lease_ended"
	ReasonRelayedRefused   Reason = "relayed_refused"
	ReasonProxyBuffered    Reason = "proxy_buffered"
	ReasonUnsupportedProto Reason = "unsupported_protocol"
	ReasonUnsupported      Reason = "unsupported"
	// The rate settled below the need, but its range still reaches it.
	ReasonNearThreshold Reason = "near_threshold"
)

// EstimateKind says how to read a CheckResult's rate fields.
type EstimateKind int

// The values of EstimateKind.
const (
	EstimateUnknown EstimateKind = iota // no usable rate (see Reason)
	EstimateAtLeast                     // route carried at least neededBps (RateBps is neededBps, not capacity)
	EstimateAbout                       // settled rate below neededBps (RateBps +/- 10% half-width)
	EstimateRange                       // hit cap without settling; RangeLowBps..RangeHighBps holds the span
)

// StopReason says which limit ended a FullSpeed test.
type StopReason string

// The values of StopReason.
const (
	StopTime  StopReason = "time"
	StopBytes StopReason = "bytes"
)

// The errors of a test. A BusyError matches ErrBusy.
var (
	ErrBusy             = errors.New("speedtest: busy")
	ErrPathChanged      = errors.New("speedtest: path changed")
	ErrLeaseEnded       = errors.New("speedtest: lease ended")
	ErrRelayedRefused   = errors.New("speedtest: relayed path refused")
	ErrUnsupportedProto = errors.New("speedtest: unsupported protocol")
	ErrUnsupported      = errors.New("speedtest: unsupported")
	ErrStalled          = errors.New("speedtest: stalled")
	// An upload's timing was grossly compressed on the way to the server, as a
	// proxy that buffers does.
	ErrProxyBuffered = errors.New("speedtest: transfer timing compressed in transit")
)

// Progress is one live measurement update, sent from the sixth block of a test
// on. A block is at least 50 ms of the transfer. During Check, Bps is capped at
// neededBps. During FullSpeed, Bps is the trailing 1 s rate (or elapsed span
// while under 1 s) and Settled flips true once the first settled estimate lands.
type Progress struct {
	Bps      int64         // current live rate in bit/s (always > 0)
	Bytes    int64         // cumulative payload bytes at the measuring end
	Duration time.Duration // elapsed time since first byte
	Settled  bool          // true once the first settled estimate has landed
}

type progressKey struct{}

// WithProgress attaches an optional live progress callback to ctx for one Check
// or FullSpeed call. Calls to fn are strictly serialized (never concurrent),
// never occur after Check or FullSpeed returns, and may run on an internal
// goroutine (callers must not assume caller-goroutine affinity). fn must return
// promptly. Passing nil clears any inherited callback.
func WithProgress(ctx context.Context, fn func(Progress)) context.Context {
	return context.WithValue(ctx, progressKey{}, fn)
}

// progressOf is the callback WithProgress attached to ctx, or nil.
func progressOf(ctx context.Context) func(Progress) {
	fn, _ := ctx.Value(progressKey{}).(func(Progress))
	return fn
}

// Config says how a Tester reaches one server. The direct route needs Engine,
// Peer, TLSPin and DirectURL, and the regular route needs RegularURL. A route
// that lacks them is unconfigured. Both URLs must be https, without user
// information, a query or a fragment.
type Config struct {
	Engine       *engine.Engine
	Peer         protocol.NodeKey
	TLSPin       string
	DirectURL    string        // scheme, Host authority, and mount prefix
	DirectPolicy engine.Policy // zero value uses engine.DefaultDialPolicy()
	// RegularTransport carries the regular route. Nil is a default transport
	// that uses the environment's proxy. NewTester clones it and pins the clone
	// to HTTP/1.1, so it refuses one with DialTLSContext or DialTLS set.
	RegularTransport *http.Transport
	RegularURL       string // full base URL on regular HTTPS
	// Auth, when set, adds headers or cookies to each request to DirectURL or
	// RegularURL, and to nothing else. If it fails, that request is not sent. It
	// must return when the request's context ends.
	Auth func(*http.Request) error
}

// CheckResult is the answer of a Check.
type CheckResult struct {
	Verdict      Verdict
	Reason       Reason        // when err == nil: empty iff Verdict != VerdictUnknown
	Kind         EstimateKind  // how to read RateBps, RangeLowBps, RangeHighBps
	RateBps      int64         // neededBps on EstimateAtLeast; MSER mean on About/Range; 0 on Unknown
	RangeLowBps  int64         // lower bound on EstimateAbout and EstimateRange; 0 otherwise
	RangeHighBps int64         // upper bound on EstimateAbout and EstimateRange; 0 otherwise
	Bytes        int64         // payload bytes delivered at the measuring end
	Duration     time.Duration // first byte to decision
	UnloadedRTT  time.Duration // minimum of 3 unloaded pings; 0 on a Watcher's download check
	LoadedRTT    time.Duration // median of loaded pings (0 if unavailable, and on a Watcher's download check)
	PathEpoch    uint64        // direct link epoch (0 on RouteRegular)
	RetryAfter   time.Duration // set when Reason == ReasonBusy
}

// FullResult is the speed a route keeps.
type FullResult struct {
	KeptBps     int64         // rate over the last KeptSpan of the test
	KeptSpan    time.Duration // a quarter of the test, at least 1 s or half of a short one
	EarlyBps    int64         // first settled MSER rate (0 if never settled)
	Slowed      bool          // true iff EarlyBps > 0 and KeptBps < 0.80 * EarlyBps
	Bytes       int64         // payload bytes at stop
	Duration    time.Duration // first byte to stop
	StopReason  StopReason    // StopTime or StopBytes; stalls/EOFs return error
	UnloadedRTT time.Duration
	LoadedRTT   time.Duration
	PathEpoch   uint64
}

// BusyError is the server's refusal of a test while another one runs, or while
// the caller asks too often.
type BusyError struct{ RetryAfter time.Duration }

// Error describes the refusal.
func (e *BusyError) Error() string {
	return ErrBusy.Error() + ": retry in " + e.RetryAfter.String()
}

// Is matches ErrBusy.
func (e *BusyError) Is(target error) bool { return target == ErrBusy }
