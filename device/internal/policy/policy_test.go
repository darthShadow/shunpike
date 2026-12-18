package policy

import (
	"fmt"
	"math"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

// allInputs yields every combination of the advice inputs.
func allInputs(yield func(Inputs)) {
	for bits := 0; bits < 1<<6; bits++ {
		refused := ""
		if bits&(1<<5) != 0 {
			refused = "device_limit"
		}
		yield(Inputs{
			HostAvailable: bits&1 != 0,
			Credential:    bits&2 != 0,
			Strict:        bits&4 != 0,
			Local:         bits&8 != 0,
			PathDirect:    bits&16 != 0,
			Refused:       refused,
		})
	}
}

// states yields a State for every subset of the facts, with and without a slow
// regular reading.
func states(yield func(name string, s *State)) {
	facts := []Fact{UDPBlocked, UDPSlow, DirectUnavailable}
	for subset := 0; subset < 1<<len(facts); subset++ {
		for _, slow := range []bool{false, true} {
			s := New(t0)
			for i, f := range facts {
				if subset&(1<<i) != 0 {
					s.Note(0, f, t0)
				}
			}
			if slow {
				if err := s.Record(false, Reading{Kbps: 1000, Lanes: 1, Started: t0}, t0); err != nil {
					panic(err)
				}
			}
			yield(fmt.Sprintf("facts=%03b slow=%v", subset, slow), s)
		}
	}
}

// A strict client with an available host, no refusal and no Local route is
// advised direct whatever the credential, facts or path say, and it waits for
// the credential and the path.
func TestStrictAdviceIsDirectOutsideLocal(t *testing.T) {
	states(func(name string, s *State) {
		allInputs(func(in Inputs) {
			d := s.Decide(in, t0)
			applies := in.Strict && in.HostAvailable && in.Refused == "" && !in.Local
			if applies && (!d.Direct || !d.Wait || d.RequireHTTP11) {
				t.Fatalf("%s %+v: strict advice = %+v, want direct with a wait", name, in, d)
			}
			if !in.Strict && d.Wait {
				t.Fatalf("%s %+v: a client that is not strict waits: %+v", name, in, d)
			}
		})
	})
}

// No failure site and no flag combination makes a strict client fall back.
func TestStrictFailureNeverFallsBack(t *testing.T) {
	for _, site := range []Site{SiteOpen, SiteRead, SiteMisdirected, SiteSlow} {
		for _, local := range []bool{false, true} {
			got := Failure(site, true, local)
			want := Stop
			if local {
				want = None
			}
			if got.Action != want {
				t.Errorf("site %d strict local=%v: action %d, want %d", site, local, got.Action, want)
			}
			if got.Action == Fallback {
				t.Errorf("site %d strict local=%v: strict client falls back", site, local)
			}
		}
	}
}

func TestFailureFallbackNamesItsReason(t *testing.T) {
	cases := []struct {
		site   Site
		reason string
		http11 bool
	}{
		{SiteOpen, "no_path", false},
		{SiteRead, "path_lost", false},
		{SiteMisdirected, "direct_unavailable", false},
		{SiteSlow, "udp_slow", true},
	}
	for _, c := range cases {
		got := Failure(c.site, false, false)
		if got.Action != Fallback || got.Reason != c.reason || got.RequireHTTP11 != c.http11 {
			t.Errorf("site %d: %+v, want fallback %q http11=%v", c.site, got, c.reason, c.http11)
		}
	}
}

func TestAdviceOrder(t *testing.T) {
	ok := Inputs{HostAvailable: true, Credential: true, PathDirect: true}
	cases := []struct {
		name   string
		in     func(Inputs) Inputs
		setup  func(*State)
		direct bool
		reason string
		http11 bool
	}{
		{"direct on a confirmed path", func(i Inputs) Inputs { return i }, nil, true, "", false},
		{"unconfirmed path", func(i Inputs) Inputs { i.PathDirect = false; return i }, nil, false, ReasonPathUnconfirmed, false},
		{"local route", func(i Inputs) Inputs { i.Local = true; return i }, nil, false, ReasonLocal, false},
		{"no host", func(i Inputs) Inputs { i.HostAvailable = false; return i }, nil, false, ReasonHostUnavailable, false},
		{"refused", func(i Inputs) Inputs { i.Refused = "device_limit"; return i }, nil, false, "device_limit", false},
		{"no credential", func(i Inputs) Inputs { i.Credential = false; return i }, nil, false, ReasonNoCredential, false},
		{"strict with no credential waits for one", func(i Inputs) Inputs { i.Credential, i.Strict = false, true; return i }, nil, true, "", false},
		{"udp blocked", func(i Inputs) Inputs { return i }, func(s *State) { s.Note(0, UDPBlocked, t0) }, false, "udp_blocked", true},
		{"udp slow", func(i Inputs) Inputs { return i }, func(s *State) { s.Note(0, UDPSlow, t0) }, false, "udp_slow", true},
		{"direct unavailable", func(i Inputs) Inputs { return i }, func(s *State) { s.Note(0, DirectUnavailable, t0) }, false, "direct_unavailable", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := New(t0)
			if c.setup != nil {
				c.setup(s)
			}
			d := s.Decide(c.in(ok), t0)
			if d.Direct != c.direct || d.Reason != c.reason || d.RequireHTTP11 != c.http11 {
				t.Fatalf("advice %+v, want direct=%v reason=%q http11=%v", d, c.direct, c.reason, c.http11)
			}
		})
	}
}

// path_not_found is the last advice rule: for every input and fact set it
// replaces path_unconfirmed and nothing else, so a confirmed path, a Local route,
// a missing credential, a refusal, strict mode and every fact answer as they do
// without the memo.
func TestPathNotFoundReplacesOnlyPathUnconfirmed(t *testing.T) {
	allInputs(func(in Inputs) {
		states(func(name string, plain *State) {
			memo := New(t0)
			for _, f := range []Fact{UDPBlocked, UDPSlow, DirectUnavailable} {
				if plain.Has(f, t0) {
					memo.Note(0, f, t0)
				}
			}
			memo.NoteMiss(t0)
			want := plain.Decide(in, t0)
			if want.Reason == ReasonPathUnconfirmed {
				want.Reason = ReasonPathNotFound
			}
			if got := memo.Decide(in, t0); got != want {
				t.Fatalf("%s %+v: with the memo %+v, want %+v", name, in, got, want)
			}
		})
	})
}

// The memo ends at PathMissExpiry, at ClearMiss and with the route epoch; the
// same epoch set again keeps it.
func TestPathNotFoundEnds(t *testing.T) {
	in := Inputs{HostAvailable: true, Credential: true}
	cases := []struct {
		name string
		end  func(*State) time.Time // returns the instant to ask at
	}{
		{"one tick before the expiry", func(*State) time.Time { return t0.Add(PathMissExpiry - time.Nanosecond) }},
		{"the same epoch again", func(s *State) time.Time { s.SetEpoch(0, t0); return t0 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := New(t0)
			s.NoteMiss(t0)
			if got := s.Decide(in, c.end(s)).Reason; got != ReasonPathNotFound {
				t.Fatalf("reason = %q, want %q", got, ReasonPathNotFound)
			}
		})
	}
	ends := []struct {
		name string
		end  func(*State) time.Time
	}{
		{"expiry", func(*State) time.Time { return t0.Add(PathMissExpiry) }},
		{"ClearMiss", func(s *State) time.Time { s.ClearMiss(); return t0 }},
		{"a new epoch", func(s *State) time.Time { s.SetEpoch(1, t0); return t0 }},
	}
	for _, c := range ends {
		t.Run(c.name, func(t *testing.T) {
			s := New(t0)
			s.NoteMiss(t0)
			if got := s.Decide(in, c.end(s)).Reason; got != ReasonPathUnconfirmed {
				t.Fatalf("reason = %q, want %q", got, ReasonPathUnconfirmed)
			}
		})
	}
}

// After its start wait a strict client is Direct only on a credential and a
// confirmed path; otherwise the reason names what is still missing.
func TestStrictStartNamesWhatIsMissing(t *testing.T) {
	cases := []struct {
		name   string
		in     Inputs
		fact   Fact
		direct bool
		reason string
	}{
		{"credential and path", Inputs{Credential: true, PathDirect: true}, "", true, ""},
		{"a fact does not outweigh a confirmed path", Inputs{Credential: true, PathDirect: true}, UDPBlocked, true, ""},
		{"no credential", Inputs{PathDirect: true}, UDPBlocked, false, ReasonNoCredential},
		{"no path", Inputs{Credential: true}, "", false, ReasonPathUnconfirmed},
		{"udp blocked", Inputs{Credential: true}, UDPBlocked, false, "udp_blocked"},
		{"udp slow", Inputs{Credential: true}, UDPSlow, false, "udp_slow"},
		{"direct unavailable", Inputs{Credential: true}, DirectUnavailable, false, "direct_unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := New(t0)
			if c.fact != "" {
				s.Note(0, c.fact, t0)
			}
			d := s.StrictStart(c.in, t0)
			if d.Direct != c.direct || d.Reason != c.reason || d.Wait || d.RequireHTTP11 {
				t.Fatalf("StrictStart = %+v, want direct=%v reason=%q", d, c.direct, c.reason)
			}
		})
	}
}

func TestFactsExpire(t *testing.T) {
	s := New(t0)
	s.Note(0, DirectUnavailable, t0)
	if !s.Has(DirectUnavailable, t0.Add(DirectUnavailableCooldown-time.Second)) {
		t.Fatal("the cooldown ended early")
	}
	if s.Has(DirectUnavailable, t0.Add(DirectUnavailableCooldown)) {
		t.Fatal("the cooldown did not end")
	}
}

// Evidence observed on an old route epoch writes nothing for the new one.
func TestOldEpochEvidenceWritesNothing(t *testing.T) {
	s := New(t0)
	if !s.SetEpoch(1, t0) {
		t.Fatal("SetEpoch(1) reported no change")
	}
	if s.Note(0, UDPBlocked, t0) {
		t.Fatal("a failure of epoch 0 wrote a fact on epoch 1")
	}
	if got := s.Facts(t0); len(got) != 0 {
		t.Fatalf("facts = %v, want none", got)
	}
	if !s.Note(1, UDPBlocked, t0) || len(s.Facts(t0)) != 1 {
		t.Fatal("a failure of the current epoch wrote no fact")
	}
	s.SetEpoch(2, t0)
	if got := s.Facts(t0); len(got) != 0 {
		t.Fatalf("a new epoch kept facts %v", got)
	}
}

func TestEpochChangeDropsReadings(t *testing.T) {
	s := New(t0)
	if err := s.Record(false, Reading{Kbps: 500, Lanes: 1, Started: t0}, t0); err != nil {
		t.Fatal(err)
	}
	s.SetEpoch(1, t0.Add(time.Second))
	if s.Regular(t0.Add(time.Second)) != nil {
		t.Fatalf("epoch change kept reading %v", s.Regular(t0.Add(time.Second)))
	}
	if err := s.Record(false, Reading{Kbps: 500, Lanes: 1, Started: t0}, t0.Add(2*time.Second)); err != ErrEpoch {
		t.Fatalf("a reading that started before the epoch: err = %v, want ErrEpoch", err)
	}
}

func TestBeatsNeedsTheMargin(t *testing.T) {
	d := Reading{Kbps: 10000}
	if Beats(Reading{Kbps: 12499}, d) || !Beats(Reading{Kbps: 12500}, d) {
		t.Fatal("margin boundary is not 125 percent")
	}
	// A regular reading of 0 kbps is no evidence that regular is faster, even
	// against a direct reading of 0.
	if Beats(Reading{Kbps: 0}, Reading{Kbps: 0}) {
		t.Fatal("a regular reading of 0 kbps beats a direct reading of 0 kbps")
	}
}

// The window is SlowWindowRTTs round trips, never below SlowWindow or above
// MaxSlowWindow, and never shorter for a longer round trip.
func TestSlowWindowFor(t *testing.T) {
	for _, tc := range []struct {
		rtt, want time.Duration
	}{
		{math.MinInt64, SlowWindow},
		{-time.Second, SlowWindow},
		{0, SlowWindow},
		{40 * time.Millisecond, SlowWindow},
		{150 * time.Millisecond, SlowWindow},
		{187500 * time.Microsecond, SlowWindow}, // 16 round trips are exactly 3 s
		{350 * time.Millisecond, 5600 * time.Millisecond},
		{625 * time.Millisecond, MaxSlowWindow},
		{626 * time.Millisecond, MaxSlowWindow},
		{time.Hour, MaxSlowWindow},
		{math.MaxInt64, MaxSlowWindow}, // no overflow in the multiplication
	} {
		if got := SlowWindowFor(tc.rtt); got != tc.want {
			t.Errorf("SlowWindowFor(%s)=%s, want %s", tc.rtt, got, tc.want)
		}
	}
	prev := SlowWindowFor(0)
	for rtt := time.Duration(0); rtt <= 2*time.Second; rtt += time.Millisecond {
		w := SlowWindowFor(rtt)
		if w < SlowWindow || w > MaxSlowWindow || w < prev {
			t.Fatalf("SlowWindowFor(%s)=%s after %s, want a value in [%s, %s] that does not fall", rtt, w, prev, SlowWindow, MaxSlowWindow)
		}
		prev = w
	}
}

func TestComparableNeedsFreshSingleConnectionPair(t *testing.T) {
	s := New(t0)
	if ok, _ := s.Comparable(t0); ok {
		t.Fatal("empty state is comparable")
	}
	if err := s.Record(true, Reading{Kbps: 1, Lanes: 1, Started: t0}, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(false, Reading{Kbps: 1, Lanes: 4, Started: t0}, t0); err != nil {
		t.Fatal(err)
	}
	if ok, why := s.Comparable(t0); ok || why != "multiple_connections" {
		t.Fatalf("comparable = %v %q, want multiple_connections", ok, why)
	}
	if err := s.Record(false, Reading{Kbps: 1, Lanes: 1, Started: t0}, t0); err != nil {
		t.Fatal(err)
	}
	if ok, why := s.Comparable(t0); !ok || why != "" {
		t.Fatalf("comparable = %v %q, want true", ok, why)
	}
	if ok, _ := s.Comparable(t0.Add(ReadingTTL)); ok {
		t.Fatal("a stale pair is comparable")
	}
}
