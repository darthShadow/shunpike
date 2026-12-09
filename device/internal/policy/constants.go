package policy

import "time"

// Starting values of the lab-set constants. Each is a design starting value
// that a conformance cell replaces; none was measured.
const (
	// ReadinessBudget is how long a strict Advise and a waiting route wait for
	// a ready path.
	ReadinessBudget = 3 * time.Second
	// ProgressWindow is how long a direct route's reads can make no progress on
	// a path that is not direct before the watch cancels them.
	ProgressWindow = time.Second
	// SlowWindow is the read time over which goodput is compared with the need.
	SlowWindow = 5 * time.Second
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
	SampleMaxBytes = 500 << 20
	SampleMaxMs    = 10_000
)
