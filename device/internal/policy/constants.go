package policy

import "time"

// Starting values of the lab-set constants. Each is a design starting value
// that a conformance cell replaces; a comment that names a cell and run date
// marks a value that cell set, and the others were not measured.
const (
	// UDPProbeDelay is how long after coordination first succeeds on an engine
	// the watch waits for a ready path before it probes STUN for a network that
	// blocks UDP; the probe gets twice as long.
	UDPProbeDelay = 3 * time.Second
	// PathSearchBound is how long an Automatic start waits, counted from when
	// the engine began to look for a direct path: it started, lost its path,
	// or met a new route epoch or a suspend. A search that has had a counting
	// credential and working coordination this long without a direct path writes
	// path_not_found. A starting value for the lab to set.
	PathSearchBound = 8 * time.Second
	// PathMissExpiry is how long path_not_found keeps Automatic starts from
	// waiting on its route epoch. A starting value for the lab to set.
	PathMissExpiry = 10 * time.Minute
	// PathWaitBudget is how long a probe and a route a reopen lists wait for a
	// ready path, counted from the call. A starting value for the lab to set.
	PathWaitBudget = 8 * time.Second
	// StrictStartBudget is how long a strict Advise waits for a credential and a
	// ready path: enrollment takes a server round trip. A starting value for the
	// lab to set.
	StrictStartBudget = 10 * time.Second
	// ProgressWindow is how long a direct route's reads can make no progress on
	// a path that is not direct before the watch cancels them.
	ProgressWindow = time.Second
	// SlowWindow is the read time over which goodput is compared with the need.
	// It is the floor: a link with a long round trip gets a longer window (see
	// SlowWindowFor).
	//
	// Two low windows in a row start the automatic speed check, so the pair is
	// the time a slow Direct path runs before the rule can act, and a consumer's
	// start buffer has to outlast it plus the check. The pair's 3 s were set
	// from conformance cell 2 (slow UDP), tuning run 2026-12-13, on the 150 and
	// 350 ms links.
	SlowWindow = 1500 * time.Millisecond
	// SlowWindowRTTs is how many round trips of the direct path a goodput window
	// spans, once that is longer than SlowWindow. A cold QUIC connection needs a
	// number of round trips to ramp, not a number of seconds. A starting value for
	// the lab to set.
	SlowWindowRTTs = 8
	// MaxSlowWindow caps the window, and so the read time a slow Direct path plays
	// before the rule can act. It binds above a 625 ms round trip. A starting
	// value for the lab to set.
	MaxSlowWindow = 5 * time.Second
	// MinSinceRead is the least direct read time after a low window that counts
	// as evidence the path recovered. A starting value for the lab to set.
	MinSinceRead = time.Second
	// DirectUnavailableCooldown is the lifetime of the direct_unavailable fact.
	DirectUnavailableCooldown = time.Minute
	// UDPBlockedExpiry is the lifetime of the udp_blocked fact.
	UDPBlockedExpiry = 5 * time.Minute
	// UDPSlowExpiry is the lifetime of the udp_slow fact.
	UDPSlowExpiry = 10 * time.Minute
	// EnrollRetryMin is the wait after the first enrollment the app could not
	// answer; each deferral in a row doubles it up to EnrollRetryMax. It is no less
	// than the server's fixed Retry-After of 5 s. A starting value for the lab to
	// set.
	EnrollRetryMin = 5 * time.Second
	// EnrollRetryMax caps the enrollment back-off. A starting value for the lab to
	// set.
	EnrollRetryMax = time.Minute
	// MinCheckKbps is the least need the automatic speed check tests: a speed
	// test server refuses a lower rate.
	MinCheckKbps = 100
)
