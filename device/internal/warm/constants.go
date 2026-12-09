package warm

import "time"

// Cold is the warm table's column. The conformance cell for a cold engine's
// time to readiness sets it; until that run, a likely intent warms the engine.
const Cold = ColdMisses

// Starting values of the lab-set constants. Each is a design starting value
// that a conformance cell replaces; none was measured.
const (
	// CommittedTTL bounds a committed intent whose route never opens.
	CommittedTTL = 30 * time.Second
	// LikelyTTL is how long one likely intent warms the engine.
	LikelyTTL = time.Minute
	// Grace is how long the engine stays after the last route closes, for autoplay.
	Grace = 10 * time.Second
	// SuspendGap is the wall-clock gap between two ticks that counts as a suspend.
	SuspendGap = 5 * time.Second
	// RebindBound is how long a rebound engine has to confirm the path again
	// before it restarts in a new generation.
	RebindBound = 10 * time.Second
	// StartRetry is the wait after a failed start.
	StartRetry = 2 * time.Second
)
