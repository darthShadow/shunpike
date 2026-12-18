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
		if r.Bytes < policy.SampleMinBytes {
			c.retireSampleLocked(r.SampleID)
			c.settleLocked()
			return nil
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

// FailSample says the app could not take the sample sampleID asked for. It
// retires the ActionSample and writes no reading. The route keeps the sample it
// was given, so it never asks again; a one-lane regular reading recorded later
// still judges it. It returns ErrStale when the sample is gone.
func (c *Client) FailSample(sampleID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	pending := false
	for _, a := range c.actions {
		pending = pending || (a.Kind == ActionSample && a.SampleID == sampleID)
	}
	if !pending {
		return ErrStale
	}
	c.retireSampleLocked(sampleID)
	c.settleLocked()
	return nil
}

// retireSampleLocked drops the ActionSample for sampleID and clears it from its
// route. The route keeps the sample it was given and writes no reading.
func (c *Client) retireSampleLocked(sampleID string) {
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionSample && a.SampleID == sampleID })
	for _, rt := range c.routes {
		if rt.sampleID == sampleID {
			rt.sampleID = ""
		}
	}
}

// judgeLocked applies a regular reading to the routes it can judge: the sampled
// route, or else every route with a direct window below its need.
//
// The route's own sample ends its slow-UDP rule, judged or not: a sample that
// finds no low reading, because a later window met the need, has nothing left
// to judge. A low reading of 0 kbps is not judged and leaves the rule armed.
func (c *Client) judgeLocked(r Reading, sampled *route) {
	if c.strict || c.local {
		return
	}
	for id, rt := range c.routes {
		if sampled != nil && rt != sampled {
			continue
		}
		if rt.slowDone || rt.failed {
			continue
		}
		if rt.low == nil {
			if rt == sampled {
				rt.slowDone = true
			}
			continue
		}
		if rt.low.kbps <= 0 {
			continue
		}
		h3 := r.Protocol == "h3"
		if !h3 && r.Lanes != 1 {
			continue // neither branch judges this reading
		}
		evidence, since, read := c.evidenceLocked(rt)
		rt.slowDone = true
		demote := false
		if !h3 {
			demote = evidence < rt.need && policy.Beats(policy.Reading{Kbps: r.Kbps}, policy.Reading{Kbps: evidence})
			if demote {
				c.failLocked(rt.ref(), policy.SiteSlow, "")
			}
		}
		c.log.Debug("slow judgment", "route", id, "regular_kbps", r.Kbps, "low_kbps", rt.low.kbps, "since_kbps", since, "since_read", read, "demoted", demote)
	}
}

// evidenceLocked returns what a regular reading is judged against for route rt:
// the higher of its low window and the goodput of every direct read since that
// window, once those reads add up to policy.MinSinceRead. It also returns that
// goodput and the read time behind it, for the log. A regular reading made
// beside the direct reads understates Direct on a shared bottleneck, so the low
// window keeps today's protection; the maximum can only prevent a demotion. The
// route must have a low reading.
func (c *Client) evidenceLocked(rt *route) (evidence, since int64, read time.Duration) {
	evidence = rt.low.kbps
	now, ok := c.gw.Totals(rt.ref())
	if !ok {
		return evidence, 0, 0
	}
	read = now.Read - rt.low.at.Read
	if read < policy.MinSinceRead {
		return evidence, 0, read
	}
	since = int64(float64(now.Bytes-rt.low.at.Bytes) * 8 / read.Seconds() / 1000)
	return max(evidence, since), since, read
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
