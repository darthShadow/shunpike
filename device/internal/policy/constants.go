package policy

import "time"

// Starting values of the lab-set constants. Each is a design starting value
// that a conformance cell replaces; a comment that names a cell and run date
// marks a value that cell set, and the others were not measured.
const (
	// ReadinessBudget is how long a strict Advise and a waiting route wait for
	// a ready path.
	ReadinessBudget = 3 * time.Second
	// ProgressWindow is how long a direct route's reads can make no progress on
	// a path that is not direct before the watch cancels them.
	ProgressWindow = time.Second
	// SlowWindow is the read time over which goodput is compared with the need.
	// It is the floor: a link with a long round trip gets a longer window (see
	// SlowWindowFor).
	//
	// Set from conformance cell 2 (slow UDP), tuning run 2026-12-13, on the 150
	// and 350 ms links. The window is the time a slow Direct path plays before
	// the rule can act, so the player's start buffer has to outlast it plus the
	// sample. At 3 s the rule switched to regular on every link and left the
	// control link on Direct.
	SlowWindow = 3 * time.Second
	// SlowWindowRTTs is how many round trips of the direct path a goodput window
	// spans, once that is longer than SlowWindow. A cold QUIC connection needs a
	// number of round trips to ramp, not a number of seconds. A starting value for
	// the lab to set.
	SlowWindowRTTs = 16
	// MaxSlowWindow caps the window, and so the read time a slow Direct path plays
	// before the rule can act. It binds above a 625 ms round trip. A starting
	// value for the lab to set.
	MaxSlowWindow = 10 * time.Second
	// MinSinceRead is the least direct read time after a low window that counts
	// as evidence the path recovered. A starting value for the lab to set.
	MinSinceRead = time.Second
	// SlowMarginPct is how far a regular reading must exceed the direct one, in
	// percent of the direct reading, to demote a route.
	SlowMarginPct = 125
	// ReadingTTL is how long a reading counts as fresh.
	ReadingTTL = 5 * time.Minute
	// DirectUnavailableCooldown is the lifetime of the direct_unavailable fact.
	DirectUnavailableCooldown = time.Minute
	// UDPBlockedExpiry is the lifetime of the udp_blocked fact.
	UDPBlockedExpiry = 5 * time.Minute
	// UDPSlowExpiry is the lifetime of the udp_slow fact.
	UDPSlowExpiry = 10 * time.Minute
	// SampleMaxBytes and SampleMaxMs cap the read an ActionSample asks for.
	//
	// Set from conformance cell 2 (slow UDP), tuning run 2026-12-13. On the 40
	// ms link the byte cap ends the sample in about 0.4 s (4 MiB at about 88
	// Mbit/s). On the 350 ms link with 1 percent loss a cold sample is slow to
	// start, so the time cap is the longer 8 s and it still leaves the reading
	// a lower bound. At 350 ms the player stalled 3.1 to 3.8 s before the
	// switch whatever the cap, because the window plus the sample outlast its
	// start buffer there; a shorter cap does not remove that stall.
	SampleMaxBytes = 4 << 20
	SampleMaxMs    = 8_000
)
