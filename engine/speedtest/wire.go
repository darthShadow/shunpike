package speedtest

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The wire form of the three endpoints, relative to the handler's mount:
//
//	GET /ping[?id=<id>]                                          204
//	GET /down?mode=check&need=<bit/s>                            200, paced data
//	GET /down?mode=full                                          200, unpaced data
//	PUT /up?mode=check&need=<bit/s>&rtt_ms=<ms>[&settle=1]       200, a reply
//	PUT /up?mode=full&rtt_ms=<ms>                                200, a reply
//
// Every request carries testHeader with the value 1. A check upload with
// settle=1 is judged by eventRule, and one without it by evaluator. An upload
// may carry an id of 1 to 64 ASCII letters and digits; its sender's pings with
// that id get the live number in progressHeader.
const (
	testHeader = "Shunpike-Test"
	// progressHeader is <bps>,<bytes>,<duration in ns>,<settled as 0 or 1>.
	progressHeader = "Shunpike-Test-Progress"
	maxIDLen       = 64

	pathPing = "/ping"
	pathDown = "/down"
	pathUp   = "/up"

	modeCheck = "check"
	modeFull  = "full"
)

// The limits both ends share.
const (
	minNeedBps = 100_000
	maxNeedBps = 10_000_000_000
	// paceFactor is how much faster than the needed rate a check sends.
	paceFactor = 1.15
	// maxTestBytes is the most payload one test moves.
	maxTestBytes = 200_000_000

	// A test lasts at most its horizon from its first byte. The server's
	// deadline for it is the horizon and grace from the request.
	checkHorizon = 5 * time.Second
	fullHorizon  = 8 * time.Second
	grace        = time.Second
	// A full test that moves nothing for stallAfter has stalled.
	stallAfter = 2 * time.Second
	// stallRead is the read size of a test, at both ends. A read of an HTTP/1.1
	// body waits until it is full or its chunk ends, so a transfer above
	// stallRead per stallAfter (65 kbit/s) shows as moving.
	stallRead = 16 << 10

	blockSize = 1 << 20
	maxChunk  = 64 << 10
	maxReply  = 4 << 10
	// maxClientRTT bounds the round trip an upload check declares.
	maxClientRTT = time.Second
)

// stopEOF is the stop of an upload whose body ended before any limit, which
// leaves the test incomplete.
const stopEOF StopReason = "eof"

// block is the random payload both directions repeat.
var block = sync.OnceValue(func() []byte {
	b := make([]byte, blockSize)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return b
})

// params are the query of a test request.
type params struct {
	full   bool
	need   int64         // bit/s of a check
	rtt    time.Duration // the round trip an upload declares
	settle bool          // an upload check asks for eventRule
	id     string        // names an upload to its sender's pings
}

// parseID reads the optional id of an upload or a ping.
func parseID(q url.Values) (string, error) {
	if !q.Has("id") {
		return "", nil
	}
	id := q.Get("id")
	bad := func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z')
	}
	if id == "" || len(id) > maxIDLen || strings.ContainsFunc(id, bad) {
		return "", errors.New("speedtest: id is not 1 to 64 letters and digits")
	}
	return id, nil
}

// parsePing reads the query of a ping.
func parsePing(rawQuery string) (id string, err error) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", fmt.Errorf("speedtest: query: %w", err)
	}
	return parseID(q)
}

// parseParams reads the query of a download, or of an upload.
func parseParams(upload bool, rawQuery string) (params, error) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return params{}, fmt.Errorf("speedtest: query: %w", err)
	}
	var p params
	if p.id, err = parseID(q); err != nil {
		return params{}, err
	}
	switch q.Get("mode") {
	case modeFull:
		p.full = true
	case modeCheck:
		p.need, err = strconv.ParseInt(q.Get("need"), 10, 64)
		if err != nil || p.need < minNeedBps || p.need > maxNeedBps {
			return params{}, errors.New("speedtest: need is missing or out of range")
		}
		if v := q.Get("settle"); upload && v != "" {
			if v != "1" {
				return params{}, errors.New("speedtest: settle is not 1")
			}
			p.settle = true
		}
	default:
		return params{}, errors.New("speedtest: mode must be check or full")
	}
	if v := q.Get("rtt_ms"); upload && v != "" {
		ms, err := strconv.ParseFloat(v, 64)
		if err != nil || math.IsNaN(ms) {
			return params{}, errors.New("speedtest: rtt_ms is not a number")
		}
		ms = min(max(ms, 0), float64(maxClientRTT/time.Millisecond))
		p.rtt = time.Duration(ms * float64(time.Millisecond))
	}
	return p, nil
}

// reply is the outcome of a test, a check's verdict or a full test's stop. It is
// also the JSON answer to an upload. Bps is the rate of the result, and Bytes
// and Duration are what the measuring end received.
type reply struct {
	Verdict  Verdict       `json:"verdict,omitempty"`
	Reason   Reason        `json:"reason,omitempty"`
	Stop     StopReason    `json:"stop,omitempty"`
	Bps      int64         `json:"bps"`
	Bytes    int64         `json:"bytes"`
	Duration time.Duration `json:"duration_ns"`

	Kind         EstimateKind  `json:"kind,omitempty"`
	RangeLowBps  int64         `json:"range_low_bps,omitempty"`
	RangeHighBps int64         `json:"range_high_bps,omitempty"`
	KeptSpan     time.Duration `json:"kept_span_ns,omitempty"`
	EarlyBps     int64         `json:"early_bps,omitempty"`
	Slowed       bool          `json:"slowed,omitempty"`
}

// named puts a check's reply in the shape CheckResult promises: a yes names the
// need, never the rate of the sender's pace, and a reply without a kind, which
// a server may send, names no other rate.
func (r reply) named(need int64) reply {
	switch {
	case r.Verdict == VerdictYes:
		r.Kind, r.Bps, r.RangeLowBps, r.RangeHighBps = EstimateAtLeast, need, 0, 0
	case r.Kind == EstimateUnknown:
		r.Bps, r.RangeLowBps, r.RangeHighBps = 0, 0, 0
	}
	return r
}

func (r reply) check() CheckResult {
	return CheckResult{
		Verdict: r.Verdict, Reason: r.Reason, Kind: r.Kind,
		RateBps: r.Bps, RangeLowBps: r.RangeLowBps, RangeHighBps: r.RangeHighBps,
		Bytes: r.Bytes, Duration: r.Duration,
	}
}

func (r reply) fullResult() FullResult {
	return FullResult{
		KeptBps: r.Bps, KeptSpan: r.KeptSpan, EarlyBps: r.EarlyBps, Slowed: r.Slowed,
		Bytes: r.Bytes, Duration: r.Duration, StopReason: r.Stop,
	}
}

// parseReply decodes the answer to a check upload, or to a full one. limit is
// the most bytes the server can have counted.
func parseReply(b []byte, full bool, limit int64) (reply, error) {
	bad := errors.New("speedtest: malformed reply")
	if len(b) > maxReply {
		return reply{}, bad
	}
	var r reply
	if err := json.Unmarshal(b, &r); err != nil {
		return reply{}, fmt.Errorf("speedtest: malformed reply: %w", err)
	}
	if r.Bps < 0 || r.Bytes < 0 || r.Bytes > limit || r.Duration < 0 ||
		r.Kind < EstimateUnknown || r.Kind > EstimateRange ||
		r.RangeLowBps < 0 || r.RangeHighBps < r.RangeLowBps ||
		r.KeptSpan < 0 || r.EarlyBps < 0 {
		return reply{}, bad
	}
	if full {
		if r.Verdict != 0 || r.Reason != "" || r.Kind != EstimateUnknown || (r.Stop != StopTime && r.Stop != StopBytes && r.Stop != stopEOF) {
			return reply{}, bad
		}
		return r, nil
	}
	var ok bool
	switch r.Verdict {
	case VerdictYes, VerdictNo:
		ok = r.Reason == ""
	case VerdictUnknown:
		ok = r.Reason == ReasonTimeout || r.Reason == ReasonBytesCap || r.Reason == ReasonProxyBuffered ||
			r.Reason == ReasonNearThreshold && r.Kind != EstimateUnknown
	}
	if !ok || r.Stop != "" {
		return reply{}, bad
	}
	return r, nil
}

// formatProgress writes the value of progressHeader.
func formatProgress(p Progress) string {
	settled := "0"
	if p.Settled {
		settled = "1"
	}
	return strconv.FormatInt(p.Bps, 10) + "," + strconv.FormatInt(p.Bytes, 10) + "," +
		strconv.FormatInt(int64(p.Duration), 10) + "," + settled
}

// parseProgress reads the value of progressHeader. It reports false for any
// value that formatProgress would not write for a live test.
func parseProgress(v string) (Progress, bool) {
	fields := strings.Split(v, ",")
	if len(fields) != 4 {
		return Progress{}, false
	}
	var n [3]int64
	for i := range n {
		var err error
		if n[i], err = strconv.ParseInt(fields[i], 10, 64); err != nil || n[i] <= 0 {
			return Progress{}, false
		}
	}
	if n[1] > maxTestBytes || time.Duration(n[2]) > fullHorizon {
		return Progress{}, false
	}
	p := Progress{Bps: n[0], Bytes: n[1], Duration: time.Duration(n[2]), Settled: fields[3] == "1"}
	// ParseInt also takes a sign and leading zeros, and any last field but "1"
	// reads as unsettled. Only the form formatProgress writes passes.
	if formatProgress(p) != v {
		return Progress{}, false
	}
	return p, true
}
