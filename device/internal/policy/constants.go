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
	// MaxCheckKbps is the most need it tests: a speed test refuses a higher rate.
	MaxCheckKbps = 10_000_000
)
