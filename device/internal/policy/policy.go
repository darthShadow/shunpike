// Package policy holds the rules that decide which path an app should use: the
// advice order, the network facts, the slow-UDP comparison and the outcome of a
// failure. It has no clock, engine or lock of its own: the caller
// serializes access and supplies the time, so every decision replays exactly.
package policy

import (
	"errors"
	"slices"
	"time"
)

// Fact is a negative observation about the current network. Only this package
// reads one; callers see labels.
type Fact string

// The network facts.
const (
	UDPBlocked        Fact = "udp_blocked"
	UDPSlow           Fact = "udp_slow"
	DirectUnavailable Fact = "direct_unavailable"
)

// The reasons advice gives for regular. A reason a caller supplies for a
// refusal is used as it is.
const (
	ReasonLocal           = "local_route"
	ReasonNoCredential    = "no_credential"
	ReasonHostUnavailable = "host_unavailable"
	ReasonPathUnconfirmed = "path_unconfirmed"
	ReasonPathNotFound    = "path_not_found"
)

// ErrEpoch means a reading started before the current route epoch began.
var ErrEpoch = errors.New("reading spans a route epoch change")

// Reading is a finished throughput measurement.
type Reading struct {
	Kbps     int64
	Lanes    int
	Protocol string
	Started  time.Time // when the measurement began
	Taken    time.Time // when it was recorded; State sets it
}

// Inputs is everything Decide reads besides the State.
type Inputs struct {
	HostAvailable bool
	Refused       string // the reason given to a credential refusal; empty when none
	Credential    bool   // a credential counts for advice
	Strict        bool
	Local         bool
	PathDirect    bool // the host's path is confirmed direct
}

// Decision is the advice rules' answer.
type Decision struct {
	Direct        bool
	RequireHTTP11 bool
	Reason        string // why the answer is regular; empty for direct
	// Wait is set when Direct holds because the client is strict: the caller
	// asks for a credential, then waits for it and for the path before it answers
	// the app.
	Wait bool
}

// State is the evidence of one route epoch.
type State struct {
	epoch      int64
	epochSince time.Time
	facts      map[Fact]time.Time // fact to expiry
	regular    *Reading
	direct     *Reading
	// missUntil is when the path_not_found memo ends; zero when none holds.
	missUntil time.Time
}

// New returns a State whose epoch is zero and began at now.
func New(now time.Time) *State {
	return &State{epochSince: now, facts: map[Fact]time.Time{}}
}

// Epoch returns the current route epoch.
func (s *State) Epoch() int64 { return s.epoch }

// SetEpoch makes e the current route epoch. A change drops every fact, reading
// and path_not_found memo of the old epoch and reports true.
func (s *State) SetEpoch(e int64, now time.Time) bool {
	if e == s.epoch {
		return false
	}
	s.epoch, s.epochSince = e, now
	s.facts = map[Fact]time.Time{}
	s.regular, s.direct = nil, nil
	s.missUntil = time.Time{}
	return true
}

// NoteMiss writes the path_not_found memo for the current epoch: a search found
// no direct path. It is not a network fact: Decide answers it only after
// PathDirect, so a path that shows up later wins at once, and it ends at
// PathMissExpiry, at ClearMiss or with the epoch.
func (s *State) NoteMiss(now time.Time) { s.missUntil = now.Add(PathMissExpiry) }

// ClearMiss ends the path_not_found memo.
func (s *State) ClearMiss() { s.missUntil = time.Time{} }

// Missed reports whether the path_not_found memo holds at now.
func (s *State) Missed(now time.Time) bool { return now.Before(s.missUntil) }

// Note records f for epoch, which is the epoch the evidence was observed on.
// Evidence of another epoch writes nothing and Note reports false.
func (s *State) Note(epoch int64, f Fact, now time.Time) bool {
	if epoch != s.epoch {
		return false
	}
	var ttl time.Duration
	switch f {
	case UDPBlocked:
		ttl = UDPBlockedExpiry
	case UDPSlow:
		ttl = UDPSlowExpiry
	case DirectUnavailable:
		ttl = DirectUnavailableCooldown
	default:
		return false
	}
	s.facts[f] = now.Add(ttl)
	return true
}

// Has reports whether f is live at now.
func (s *State) Has(f Fact, now time.Time) bool {
	exp, ok := s.facts[f]
	return ok && now.Before(exp)
}

// Facts returns the live facts, sorted.
func (s *State) Facts(now time.Time) []Fact {
	var out []Fact
	for f, exp := range s.facts {
		if now.Before(exp) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// Record stores r as the latest reading of its class. It refuses a reading
// that started before the current epoch began.
func (s *State) Record(direct bool, r Reading, now time.Time) error {
	if r.Started.Before(s.epochSince) {
		return ErrEpoch
	}
	r.Taken = now
	if direct {
		s.direct = &r
	} else {
		s.regular = &r
	}
	return nil
}

func fresh(r *Reading, now time.Time) bool {
	return r != nil && now.Sub(r.Taken) < ReadingTTL
}

// DropDirect forgets the stored direct reading of this epoch.
func (s *State) DropDirect() { s.direct = nil }

// Regular returns the latest regular reading of this epoch while it is fresh.
func (s *State) Regular(now time.Time) *Reading {
	if fresh(s.regular, now) {
		r := *s.regular
		return &r
	}
	return nil
}

// Direct returns the latest direct reading of this epoch while it is fresh.
func (s *State) Direct(now time.Time) *Reading {
	if fresh(s.direct, now) {
		r := *s.direct
		return &r
	}
	return nil
}

// Comparable reports whether the stored pair can be compared: both fresh, from
// this epoch, one connection each. When it cannot, reason says why.
func (s *State) Comparable(now time.Time) (ok bool, reason string) {
	d, r := s.Direct(now), s.Regular(now)
	switch {
	case d == nil && r == nil:
		return false, "no_readings"
	case d == nil:
		return false, "no_direct_reading"
	case r == nil:
		return false, "no_regular_reading"
	case d.Lanes != 1 || r.Lanes != 1:
		return false, "multiple_connections"
	}
	return true, ""
}

// Beats reports whether a regular reading exceeds a direct one by the margin
// that justifies leaving the direct path.
//
// A regular reading of 0 kbps never beats anything: it is no evidence that
// regular is faster.
func Beats(regular, direct Reading) bool {
	return regular.Kbps > 0 && regular.Kbps*100 >= direct.Kbps*SlowMarginPct
}

// SlowWindowFor returns the goodput window for a direct path whose lowest round
// trip is rtt: SlowWindowRTTs round trips, within SlowWindow and MaxSlowWindow.
// An unknown round trip (zero or less) gets SlowWindow.
func SlowWindowFor(rtt time.Duration) time.Duration {
	switch {
	case rtt <= 0:
		return SlowWindow
	case rtt > MaxSlowWindow/SlowWindowRTTs:
		return MaxSlowWindow
	}
	return max(SlowWindow, SlowWindowRTTs*rtt)
}

// Decide applies the advice rules in order. The first three rules end the
// answer; strict mode ends it next, ahead of the credential rule because a
// strict start waits for enrollment; then the credential, the facts and the path,
// and after a path that is not direct, the path_not_found memo.
func (s *State) Decide(in Inputs, now time.Time) Decision {
	switch {
	case in.Local:
		return Decision{Reason: ReasonLocal}
	case !in.HostAvailable:
		return Decision{Reason: ReasonHostUnavailable}
	case in.Refused != "":
		return Decision{Reason: in.Refused}
	case in.Strict:
		return Decision{Direct: true, Wait: true}
	case !in.Credential:
		return Decision{Reason: ReasonNoCredential}
	}
	for _, f := range []Fact{UDPBlocked, UDPSlow} {
		if s.Has(f, now) {
			return Decision{RequireHTTP11: true, Reason: string(f)}
		}
	}
	if s.Has(DirectUnavailable, now) {
		return Decision{Reason: string(DirectUnavailable)}
	}
	if in.PathDirect {
		return Decision{Direct: true}
	}
	if s.Missed(now) {
		return Decision{Reason: ReasonPathNotFound}
	}
	return Decision{Reason: ReasonPathUnconfirmed}
}

// StrictStart answers a strict client once its start wait is over: Direct when a
// credential counts and the path is confirmed. Otherwise the answer is not
// Direct, and its reason says what the start still lacks, in Decide's order: the
// credential, a live fact, then the unconfirmed path. A strict client has no
// regular path, so the caller turns that answer into a stop.
func (s *State) StrictStart(in Inputs, now time.Time) Decision {
	switch {
	case in.Credential && in.PathDirect:
		return Decision{Direct: true}
	case !in.Credential:
		return Decision{Reason: ReasonNoCredential}
	}
	for _, f := range []Fact{UDPBlocked, UDPSlow, DirectUnavailable} {
		if s.Has(f, now) {
			return Decision{Reason: string(f)}
		}
	}
	return Decision{Reason: ReasonPathUnconfirmed}
}

// Site is where a direct route failed.
type Site int

// The failure sites.
const (
	// SiteOpen is a route opened with no confirmed path.
	SiteOpen Site = iota + 1
	// SiteRead is a path lost while reads were open.
	SiteRead
	// SiteMisdirected is an upstream 421.
	SiteMisdirected
	// SiteSlow is a regular reading that beat the direct one by the margin.
	SiteSlow
)

// Outcome is what a failure asks of the app.
type Outcome struct {
	Action        Action
	Reason        string
	RequireHTTP11 bool
}

// Action is the app-visible result of a failure.
type Action int

// The failure actions.
const (
	// None means the app's own route covers the failure.
	None Action = iota
	// Fallback means the app plays the route on its own stack.
	Fallback
	// Stop means the app stops the route.
	Stop
)

// Failure decides what a failure at site asks of the app. A Local route covers
// every failure. Otherwise a strict client stops and any other falls back; the
// reason names the site, and HTTP/1.1 is required only when the cause is UDP.
func Failure(site Site, strict, local bool) Outcome {
	var reason string
	switch site {
	case SiteOpen:
		reason = "no_path"
	case SiteRead:
		reason = "path_lost"
	case SiteMisdirected:
		reason = "direct_unavailable"
	case SiteSlow:
		reason = string(UDPSlow)
	default:
		reason = "path_lost"
	}
	switch {
	case local:
		return Outcome{Action: None, Reason: reason}
	case strict:
		return Outcome{Action: Stop, Reason: reason}
	}
	return Outcome{Action: Fallback, Reason: reason, RequireHTTP11: site == SiteSlow}
}
