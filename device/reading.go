package device

import (
	"errors"
	"fmt"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

// RecordReading records a finished throughput measurement. It returns ErrStale
// for a sample whose request is gone or whose route epoch ended, and for a
// reading that began before the current route epoch, and ErrInvalid for a
// reading that cannot be one.
//
// A sample satisfies its ActionSample. A regular reading on one connection that
// beats a route's direct goodput by the margin demotes that route (udp_slow);
// a regular reading over h3 ends the rule for the epoch, because it would
// measure the same transport as the direct path.
func (c *Client) RecordReading(r Reading) error {
	if r.Kbps < 0 || r.Bytes < 0 || r.Ms <= 0 || r.Lanes < 1 {
		return fmt.Errorf("%w: a reading needs non-negative kbps and bytes, a positive time and one lane", ErrInvalid)
	}
	switch r.Source {
	case "manual", "quick", "sample":
	default:
		return fmt.Errorf("%w: a reading's source is manual, quick or sample", ErrInvalid)
	}
	switch r.Protocol {
	case "h1", "h2", "h3":
	default:
		return fmt.Errorf("%w: a reading's protocol is h1, h2 or h3", ErrInvalid)
	}
	if r.Source == "sample" && r.Direct {
		return fmt.Errorf("%w: a sample is a regular reading", ErrInvalid)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	var sampled *route
	if r.Source == "sample" {
		for _, rt := range c.routes {
			if rt.sampleID != "" && rt.sampleID == r.SampleID {
				sampled = rt
			}
		}
		if sampled == nil || sampled.sampleEpoch != c.state.Epoch() {
			return ErrStale
		}
	}
	now := c.now()
	err := c.state.Record(r.Direct, policy.Reading{Kbps: r.Kbps, Lanes: r.Lanes, Protocol: r.Protocol, Started: time.UnixMilli(r.StartedUnixMs)}, now)
	if errors.Is(err, policy.ErrEpoch) {
		return ErrStale
	}
	stored := r
	if r.Direct {
		c.readDirect = &stored
	} else {
		c.readRegular = &stored
	}
	if sampled != nil {
		sampled.sampleID = ""
		c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionSample && a.SampleID == r.SampleID })
	}
	if !r.Direct {
		c.judgeLocked(r, sampled)
	}
	c.settleLocked()
	return nil
}

// judgeLocked applies a regular reading to the routes it can judge: the sampled
// route, or else every route with a direct window below its need.
func (c *Client) judgeLocked(r Reading, sampled *route) {
	if c.strict || c.local || currentPlatform().LowPower {
		return
	}
	for id, rt := range c.routes {
		if sampled != nil && rt != sampled {
			continue
		}
		if rt.slowDone || rt.failed || rt.directKbps <= 0 || rt.epoch != c.state.Epoch() {
			continue
		}
		switch {
		case r.Protocol == "h3":
			rt.slowDone = true
		case r.Lanes == 1:
			rt.slowDone = true
			if policy.Beats(policy.Reading{Kbps: r.Kbps}, policy.Reading{Kbps: rt.directKbps}) {
				c.failLocked(id, policy.SiteSlow, "")
			}
		}
	}
}

// Comparison returns the latest direct and regular readings of the current
// route epoch, and whether they can be compared.
func (c *Client) Comparison() Comparison {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	var out Comparison
	if d := c.state.Direct(now); d != nil && c.readDirect != nil {
		out.Direct = &ComparedReading{Reading: *c.readDirect, AgeS: int64(now.Sub(d.Taken) / time.Second)}
	}
	if g := c.state.Regular(now); g != nil && c.readRegular != nil {
		out.Regular = &ComparedReading{Reading: *c.readRegular, AgeS: int64(now.Sub(g.Taken) / time.Second)}
	}
	out.Comparable, out.Reason = c.state.Comparable(now)
	return out
}
