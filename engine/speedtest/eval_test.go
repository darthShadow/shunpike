package speedtest

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// replay gives a saved download to an evaluator, one sample at a time, and
// returns its decision.
func replay(t *testing.T, name string) (decision, bool) {
	t.Helper()
	var trace struct {
		NeedBps int64      `json:"need_bps"`
		RTT     int64      `json:"rtt_ns"`
		Samples [][2]int64 `json:"samples"` // milliseconds, total bytes
	}
	readJSON(t, name, &trace)
	eval := newEvaluator(trace.NeedBps, time.Duration(trace.RTT))
	var m meter
	start := time.Unix(0, 0)
	m.add(start, 1) // the first byte, at time zero
	for _, s := range trace.Samples {
		m.add(start.Add(time.Duration(s[0])*time.Millisecond), int(s[1]-m.total))
		if d, ok := eval.step(&m); ok {
			return d, true
		}
	}
	return decision{}, false
}

// Bursts after a loss run above the need on a link that cannot carry it.
func TestCheckRefusesLossyLinkBurst(t *testing.T) {
	if d, _ := replay(t, "lossy.json"); d.verdict == VerdictYes {
		t.Fatalf("verdict yes on a link slower than the need: %+v", d)
	}
}

// A buffering proxy releases far more than the sender's pace allows.
func TestCheckSeesBufferingProxy(t *testing.T) {
	d, ok := replay(t, "proxy.json")
	if !ok || d.verdict != VerdictUnknown || d.reason != ReasonProxyBuffered {
		t.Fatalf("got %+v, %v; want unknown, proxy_buffered", d, ok)
	}
}

// A full test that stopped moving has no speed, however fast it started.
func TestKeptSpeedRefusesStall(t *testing.T) {
	var trace struct {
		Mbps     []float64 `json:"mbps_per_second"`
		LastByte int64     `json:"last_byte_ms"`
		Elapsed  int64     `json:"elapsed_ms"`
	}
	readJSON(t, "stall.json", &trace)
	var m meter
	start := time.Unix(0, 0)
	m.add(start, 1)
	for second, mbps := range trace.Mbps {
		from := int64(second) * 1000
		span := min(from+1000, trace.LastByte) - from
		if mbps == 0 || span <= 0 {
			continue
		}
		// The second's bytes, spread over the part of it that saw any.
		const steps = 100
		for i := int64(1); i <= steps; i++ {
			m.add(start.Add(time.Duration(from+span*i/steps)*time.Millisecond), int(mbps*1e6/8/steps))
		}
	}
	bps, _, err := kept(&m, start.Add(time.Duration(trace.Elapsed)*time.Millisecond))
	if !errors.Is(err, ErrStalled) || bps != 0 {
		t.Fatalf("kept() = %d bit/s, %v; want 0, ErrStalled", bps, err)
	}
}

// ruleTrace is a download as it arrived.
type ruleTrace struct {
	NeedBps int64      `json:"need_bps"` // 0 for a full test
	RTT     int64      `json:"rtt_ns"`
	Samples [][2]int64 `json:"samples"` // nanoseconds from the first byte, total bytes
}

// replayRule gives a trace to a new eventRule, one arrival at a time, until it
// decides.
func replayRule(tr ruleTrace) (rule *eventRule, m *meter, out reply, decided bool) {
	rule, m = newEventRule(tr.NeedBps, time.Duration(tr.RTT)), new(meter)
	start := time.Unix(0, 0)
	if tr.Samples[0][0] > 0 {
		m.add(start, 1) // the first byte, at time zero
	}
	for _, s := range tr.Samples {
		m.add(start.Add(time.Duration(s[0])), int(s[1]-m.total))
		if out, decided = rule.step(m); decided {
			break
		}
	}
	return rule, m, out, decided
}

// steady appends one arrival of bytes every step until the time until.
func steady(samples [][2]int64, step, until time.Duration, bytes int64) [][2]int64 {
	last := samples[len(samples)-1]
	for at := time.Duration(last[0]) + step; at <= until; at += step {
		last = [2]int64{int64(at), last[1] + bytes}
		samples = append(samples, last)
	}
	return samples
}

// checkShape holds every check's answer to what CheckResult promises.
func checkShape(t *testing.T, r reply) {
	t.Helper()
	if (r.Reason == "") != (r.Verdict != VerdictUnknown) {
		t.Errorf("verdict %d with reason %q", r.Verdict, r.Reason)
	}
	if r.Kind == EstimateRange && r.RangeHighBps == 0 {
		t.Errorf("an empty range: %+v", r)
	}
	if r.Kind == EstimateUnknown && (r.Bps != 0 || r.RangeLowBps != 0 || r.RangeHighBps != 0) {
		t.Errorf("a rate without a kind: %+v", r)
	}
}

// TestEventRule replays downloads through the rule of interactive tests. What
// rests on the rule's blocks is exact.
func TestEventRule(t *testing.T) {
	var saved struct {
		NearNeed ruleTrace `json:"near_need"`
		Lossy    ruleTrace `json:"lossy"`
		Slowing  ruleTrace `json:"slowing"`
		Buffered ruleTrace `json:"buffered"`
	}
	readJSON(t, "event.json", &saved)

	const ms = time.Millisecond
	first := [][2]int64{{0, 1}}
	// 20 Mbit/s for 200 ms, then 9: at 500 ms the average still carries a need
	// of 10, as the newest blocks settle below it.
	tie := ruleTrace{NeedBps: 10_000_000, RTT: int64(20 * ms), Samples: steady(steady(first, 10*ms, 200*ms, 25_000), 10*ms, 500*ms, 11_250)}
	// Five blocks are too few for a rate.
	short := ruleTrace{NeedBps: 25_000_000, RTT: int64(20 * ms), Samples: steady(first, 100*ms, 500*ms, 10_000)}
	// A need inside the settled interval, which neither answer can claim.
	inside := saved.NearNeed
	inside.NeedBps = 97_000_000

	for _, c := range []struct {
		name    string
		trace   ruleTrace
		limit   Reason // the limit that ends a trace the rule does not decide
		want    reply
		blocks  int
		dropped int
		span    time.Duration
	}{
		{"near the need", saved.NearNeed, "", reply{
			Verdict: VerdictNo, Kind: EstimateAbout, Bps: 96_040_744, RangeLowBps: 94_939_286, RangeHighBps: 97_142_202,
			Bytes: 6_160_384, Duration: 561 * ms,
		}, 10, 4, 333 * ms},
		{"near the threshold", inside, "", reply{
			Verdict: VerdictUnknown, Reason: ReasonNearThreshold, Kind: EstimateAbout, Bps: 96_040_744, RangeLowBps: 94_939_286, RangeHighBps: 97_142_202,
			Bytes: 6_160_384, Duration: 561 * ms,
		}, 10, 4, 333 * ms},
		{"lossy", saved.Lossy, ReasonTimeout, reply{
			Verdict: VerdictNo, Kind: EstimateRange, Bps: 11_576_275, RangeLowBps: 9_482_176, RangeHighBps: 13_670_373,
			Bytes: 6_632_154, Duration: 4913 * ms,
		}, 23, 2, 4274 * ms},
		{"buffered", saved.Buffered, "", reply{
			Verdict: VerdictUnknown, Reason: ReasonProxyBuffered, Bytes: 1_500_000, Duration: 120 * ms,
		}, 1, 0, 0},
		{"yes wins a tie", tie, "", reply{
			Verdict: VerdictYes, Kind: EstimateAtLeast, Bps: 10_000_000, Bytes: 837_501, Duration: 500 * ms,
		}, 9, 4, 250 * ms},
		{"under six blocks", short, ReasonTimeout, reply{
			Verdict: VerdictUnknown, Reason: ReasonTimeout, Bytes: 50_001, Duration: 500 * ms,
		}, 5, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			rule, m, got, decided := replayRule(c.trace)
			if decided != (c.limit == "") {
				t.Fatalf("decided = %t: %+v", decided, got)
			}
			if !decided {
				got = rule.capped(m, c.limit)
			}
			checkShape(t, got)
			if got != c.want {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
			if len(rule.blocks) != c.blocks || rule.latest.dropped != c.dropped || rule.latest.span != c.span {
				t.Errorf("%d blocks, %d dropped, %v kept; want %d, %d, %v", len(rule.blocks), rule.latest.dropped, rule.latest.span, c.blocks, c.dropped, c.span)
			}
			// At the byte cap, a mean at or above the need may be the pace.
			if rule.latest.high > 0 {
				rule.need = int64(rule.latest.mean)
				capped := rule.capped(m, ReasonBytesCap)
				checkShape(t, capped)
				if capped.Kind != EstimateUnknown || capped.Reason != ReasonBytesCap {
					t.Errorf("at the byte cap, above the need: %+v", capped)
				}
			}
		})
	}

	// The same rule follows a full test: one that slows down says so, and a
	// steady one does not.
	nearFull := saved.NearNeed
	nearFull.NeedBps = 0
	for _, c := range []struct {
		name    string
		trace   ruleTrace
		early   int64 // 0 to accept any settled rate
		kept    int64 // within 1%, since a meter merges arrivals under 5 ms apart
		slowed  bool
		span    time.Duration
		bytes   int64
		elapsed time.Duration
	}{
		{"full, slowing", saved.Slowing, 55_188_210, 23_954_492, true, 1232500 * time.Microsecond, 24_268_793, 4930 * ms},
		{"full, steady", nearFull, 0, 0, false, 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			rule, m, _, decided := replayRule(c.trace)
			if decided {
				t.Fatal("a full test ended early")
			}
			got, err := rule.keep(m, m.last, StopTime)
			if err != nil || got.Slowed != c.slowed || got.EarlyBps <= 0 {
				t.Fatalf("got %+v, %v; want slowed %t", got, err, c.slowed)
			}
			if c.early == 0 {
				return
			}
			if off := got.Bps - c.kept; off > c.kept/100 || off < -c.kept/100 {
				t.Errorf("kept %d bit/s, want %d", got.Bps, c.kept)
			}
			if got.EarlyBps != c.early || got.KeptSpan != c.span || got.Bytes != c.bytes || got.Duration != c.elapsed {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// FuzzParseAndDecode covers what each end reads from the other: a test's query,
// a ping's, an upload's reply and the live number on a ping's answer.
func FuzzParseAndDecode(f *testing.F) {
	f.Add(false, "mode=check&need=25000000", []byte(`{"verdict":1,"bps":1,"bytes":1,"duration_ns":1}`))
	f.Add(true, "mode=check&need=25000000&rtt_ms=1e9", []byte(`{"verdict":3,"reason":"timeout","bps":0,"bytes":0,"duration_ns":0}`))
	// Each query is bad in one way only, so that no other refusal hides it.
	f.Add(true, "mode=check&need=9223372036854775807", []byte(`{"stop":"time","bps":1,"bytes":1001,"duration_ns":1}`))
	f.Add(true, "mode=check&need=25000000&rtt_ms=NaN", []byte(`{}`))
	f.Add(true, "mode=full", []byte(`{"stop":"bytes","bps":-1,"bytes":-1,"duration_ns":-1}`))
	f.Add(true, "mode=check&need=25000000&settle=1&id=0aZ9", []byte(`{"verdict":2,"kind":2,"bps":5,"range_low_bps":4,"range_high_bps":6,"bytes":1,"duration_ns":1}`))
	f.Add(true, "mode=check&need=25000000&settle=2", []byte(`{"verdict":3,"reason":"near_threshold","bps":1,"bytes":1,"duration_ns":1}`))
	f.Add(true, "mode=full&rtt_ms=20&id=a-b", []byte(`{"verdict":3,"reason":"near_threshold","kind":2,"bps":1,"range_low_bps":2,"range_high_bps":1,"bytes":1,"duration_ns":1}`))
	f.Add(true, "mode=full&id=", []byte(`{"stop":"time","bps":1,"bytes":1,"duration_ns":1,"kept_span_ns":1,"early_bps":2,"slowed":true}`))
	// A reply without a kind, whose rate a check must not show.
	f.Add(true, "id=00000000000000000000000000000000000000000000000000000000000000000", []byte(`{"verdict":1,"bps":28750000,"bytes":1,"duration_ns":1}`))
	f.Add(false, "id=ab", []byte("25000000,1000,300000000,1"))
	f.Add(false, "id=%zz", []byte("1,200000001,1,0"))
	f.Fuzz(func(t *testing.T, upload bool, query string, body []byte) {
		goodID := func(id string) bool {
			return len(id) <= 64 && strings.Trim(id, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
		}
		if p, err := parseParams(upload, query); err == nil {
			if !p.full && (p.need < 100_000 || p.need > 10_000_000_000) {
				t.Errorf("need %d accepted", p.need)
			}
			if p.rtt < 0 || p.rtt > time.Second {
				t.Errorf("round trip %v accepted", p.rtt)
			}
			if p.settle && (p.full || !upload) || !goodID(p.id) {
				t.Errorf("query accepted: %+v", p)
			}
		}
		if id, err := parsePing(query); err == nil && !goodID(id) {
			t.Errorf("ping id %q accepted", id)
		}
		if p, ok := parseProgress(string(body)); ok {
			if p.Bps <= 0 || p.Bytes <= 0 || p.Bytes > maxTestBytes || p.Duration <= 0 || p.Duration > fullHorizon {
				t.Errorf("progress accepted: %+v", p)
			}
			if again, ok := parseProgress(formatProgress(p)); !ok || again != p {
				t.Errorf("progress %+v reads back as %+v, %t", p, again, ok)
			}
		}
		const limit = 1000
		for _, full := range []bool{false, true} {
			r, err := parseReply(body, full, limit)
			if err != nil {
				continue
			}
			if r.Bps < 0 || r.Bytes < 0 || r.Bytes > limit || r.Duration < 0 || r.KeptSpan < 0 || r.EarlyBps < 0 {
				t.Errorf("reply accepted: %+v", r)
			}
			if r.Kind < EstimateUnknown || r.Kind > EstimateRange || r.RangeLowBps < 0 || r.RangeHighBps < r.RangeLowBps {
				t.Errorf("estimate accepted: %+v", r)
			}
			if full && (r.Verdict != 0 || r.Kind != EstimateUnknown || r.Stop != StopTime && r.Stop != StopBytes && r.Stop != stopEOF) {
				t.Errorf("full reply accepted: %+v", r)
			}
			if full {
				continue
			}
			if r.Verdict < VerdictYes || r.Verdict > VerdictUnknown || r.Stop != "" || r.Reason == ReasonNearThreshold && r.Kind == EstimateUnknown {
				t.Errorf("check reply accepted: %+v", r)
			}
			switch n := r.named(100); {
			case n.Verdict == VerdictYes && (n.Kind != EstimateAtLeast || n.Bps != 100):
				t.Errorf("a yes names a rate other than the need: %+v", n)
			case n.Kind == EstimateUnknown && (n.Bps != 0 || n.RangeLowBps != 0 || n.RangeHighBps != 0):
				t.Errorf("a rate without a kind: %+v", n)
			}
		}
	})
}
