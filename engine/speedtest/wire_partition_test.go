package speedtest

import (
	"strings"
	"testing"
	"time"
)

// Each class of test query is read as the wire form says, or refused.
func TestQueryPartition(t *testing.T) {
	longest := strings.Repeat("a", 64)
	t.Run("ping", func(t *testing.T) {
		for _, row := range []struct {
			query, id string
			ok        bool
		}{
			{"", "", true},
			{"other=1", "", true},
			{"id=a", "a", true},
			{"id=AZaz09", "AZaz09", true},
			{"id=" + longest, longest, true},
			{"id=", "", false},
			{"id=" + longest + "a", "", false},
			{"id=a-b", "", false},
			{"id=a+b", "", false},
			{"id=%C3%A9", "", false},
			{"id=%zz", "", false},
			{"id=a;x=1", "", false},
		} {
			id, err := parsePing(row.query)
			if (err == nil) != row.ok || id != row.id {
				t.Errorf("parsePing(%q) = %q, %v; want %q, accepted: %t", row.query, id, err, row.id, row.ok)
			}
		}
	})

	const need = "mode=check&need=25000000"
	check := params{need: 25_000_000}
	withRTT := func(d time.Duration) params { return params{need: 25_000_000, rtt: d} }
	for _, row := range []struct {
		name   string
		upload bool
		query  string
		want   params
		ok     bool
	}{
		{"full download", false, "mode=full", params{full: true}, true},
		{"full upload", true, "mode=full&rtt_ms=20&id=u1", params{full: true, rtt: 20 * time.Millisecond, id: "u1"}, true},
		{"check download", false, need, check, true},
		{"check upload, every parameter", true, need + "&rtt_ms=1.5&settle=1&id=u1", params{need: 25_000_000, rtt: 1500 * time.Microsecond, settle: true, id: "u1"}, true},
		{"smallest need", false, "mode=check&need=100000", params{need: 100_000}, true},
		{"largest need", false, "mode=check&need=10000000000", params{need: 10_000_000_000}, true},
		{"unknown parameter", false, need + "&x=1", check, true},
		{"download reads no rtt_ms or settle", false, need + "&rtt_ms=fast&settle=2", check, true},
		{"full test reads no need or settle", true, "mode=full&need=1&settle=2", params{full: true}, true},
		{"empty settle", true, need + "&settle=", check, true},
		{"no rtt_ms", true, need, check, true},
		{"empty rtt_ms", true, need + "&rtt_ms=", check, true},
		{"negative rtt_ms", true, need + "&rtt_ms=-5", check, true},
		{"negative infinite rtt_ms", true, need + "&rtt_ms=-Inf", check, true},
		{"rtt_ms at the bound", true, need + "&rtt_ms=1000", withRTT(time.Second), true},
		{"rtt_ms over the bound", true, need + "&rtt_ms=1001", withRTT(time.Second), true},
		{"infinite rtt_ms", true, need + "&rtt_ms=Inf", withRTT(time.Second), true},

		{name: "no query"},
		{name: "empty mode", query: "mode="},
		{name: "other mode", query: "mode=Check&need=25000000"},
		{name: "no need", query: "mode=check"},
		{name: "need under the range", query: "mode=check&need=99999"},
		{name: "need over the range", query: "mode=check&need=10000000001"},
		{name: "negative need", query: "mode=check&need=-25000000"},
		{name: "need past int64", query: "mode=check&need=9223372036854775808"},
		{name: "need with an exponent", query: "mode=check&need=1e6"},
		{name: "need with a fraction", query: "mode=check&need=25000000.0"},
		{name: "settle that is not 1", upload: true, query: need + "&settle=2"},
		{name: "rtt_ms NaN", upload: true, query: need + "&rtt_ms=NaN"},
		{name: "rtt_ms not a number", upload: true, query: need + "&rtt_ms=fast"},
		{name: "rtt_ms past float64", upload: true, query: need + "&rtt_ms=1e999"},
		{name: "bad id on a check", query: need + "&id=a-b"},
		{name: "bad id on a full test", upload: true, query: "mode=full&id="},
		{name: "bad escape", query: "mode=full&x=%zz"},
		{name: "semicolon", query: "mode=full;x=1"},
	} {
		got, err := parseParams(row.upload, row.query)
		if (err == nil) != row.ok || got != row.want {
			t.Errorf("%s: parseParams(%t, %q) = %+v, %v; want %+v, accepted: %t", row.name, row.upload, row.query, got, err, row.want, row.ok)
		}
	}
}

// Each class of upload reply is decoded whole, or refused. A check's reply and a
// full test's are told apart: neither passes as the other.
func TestReplyPartition(t *testing.T) {
	const limit = 1000
	const checkBody, fullBody = `{"verdict":1}`, `{"stop":"time"}`
	padded := func(body string, n int) string { return body + strings.Repeat(" ", n-len(body)) }
	for _, row := range []struct {
		name string
		body string
		want reply
	}{
		{"yes", `{"verdict":1}`, reply{Verdict: VerdictYes}},
		{"no", `{"verdict":2}`, reply{Verdict: VerdictNo}},
		{"timeout", `{"verdict":3,"reason":"timeout"}`, reply{Verdict: VerdictUnknown, Reason: ReasonTimeout}},
		{"proxy buffered", `{"verdict":3,"reason":"proxy_buffered"}`, reply{Verdict: VerdictUnknown, Reason: ReasonProxyBuffered}},
		{
			"every field of a check",
			`{"verdict":3,"reason":"bytes_cap","kind":3,"bps":5,"range_low_bps":4,"range_high_bps":6,"bytes":1000,"duration_ns":7}`,
			reply{Verdict: VerdictUnknown, Reason: ReasonBytesCap, Kind: EstimateRange, Bps: 5, RangeLowBps: 4, RangeHighBps: 6, Bytes: limit, Duration: 7},
		},
		{"near the threshold", `{"verdict":3,"reason":"near_threshold","kind":1}`, reply{Verdict: VerdictUnknown, Reason: ReasonNearThreshold, Kind: EstimateAtLeast}},
		{"unknown field", `{"verdict":1,"later":{"x":1}}`, reply{Verdict: VerdictYes}},
		{"largest reply", padded(checkBody, maxReply), reply{Verdict: VerdictYes}},
		{"stopped by time", fullBody, reply{Stop: StopTime}},
		{"stopped by the end of the body", `{"stop":"eof"}`, reply{Stop: stopEOF}},
		{
			"every field of a full test",
			`{"stop":"bytes","bps":5,"bytes":1000,"duration_ns":7,"kept_span_ns":6,"early_bps":4,"slowed":true}`,
			reply{Stop: StopBytes, Bps: 5, Bytes: limit, Duration: 7, KeptSpan: 6, EarlyBps: 4, Slowed: true},
		},
	} {
		full := row.want.Stop != ""
		if got, err := parseReply([]byte(row.body), full, limit); err != nil || got != row.want {
			t.Errorf("%s: parseReply(full %t) = %+v, %v; want %+v", row.name, full, got, err, row.want)
		}
		if got, err := parseReply([]byte(row.body), !full, limit); err == nil {
			t.Errorf("%s: parseReply(full %t) accepted %+v", row.name, !full, got)
		}
	}

	// A reply that is not one JSON object within maxReply, or has a field out of
	// range, is refused by a check and by a full test.
	for _, full := range []bool{false, true} {
		valid := checkBody
		if full {
			valid = fullBody
		}
		for _, body := range []string{
			"", "{", "null", "[]", "{}", valid + "x", valid + "{}", padded(valid, maxReply+1),
		} {
			if got, err := parseReply([]byte(body), full, limit); err == nil {
				t.Errorf("parseReply(%.40q of %d bytes, full %t) accepted %+v", body, len(body), full, got)
			}
		}
		for _, field := range []string{
			`"bps":-1`, `"bps":1.5`, `"bps":9223372036854775808`, `"bytes":-1`, `"bytes":1001`, `"duration_ns":-1`,
			`"kind":-1`, `"kind":4`, `"range_low_bps":-1`, `"range_low_bps":2,"range_high_bps":1`,
			`"kept_span_ns":-1`, `"early_bps":-1`,
		} {
			body := strings.TrimSuffix(valid, "}") + "," + field + "}"
			if got, err := parseReply([]byte(body), full, limit); err == nil {
				t.Errorf("parseReply(%s, full %t) accepted %+v", body, full, got)
			}
		}
	}
	for _, body := range []string{
		`{"verdict":-1}`, `{"verdict":4}`, `{"verdict":"yes"}`,
		`{"verdict":1,"reason":"timeout"}`, `{"verdict":2,"reason":"timeout"}`,
		`{"verdict":3}`, `{"verdict":3,"reason":"busy"}`, `{"verdict":3,"reason":"near_threshold"}`,
		`{"verdict":1,"stop":"time"}`,
	} {
		if got, err := parseReply([]byte(body), false, limit); err == nil {
			t.Errorf("parseReply(%s) accepted %+v for a check", body, got)
		}
	}
	for _, body := range []string{
		`{"stop":"stall"}`, `{"stop":"time","verdict":1}`, `{"stop":"time","reason":"timeout"}`, `{"stop":"time","kind":1}`,
	} {
		if got, err := parseReply([]byte(body), true, limit); err == nil {
			t.Errorf("parseReply(%s) accepted %+v for a full test", body, got)
		}
	}
}

// Each class of live number is read as the value formatProgress writes, or
// refused.
func TestProgressPartition(t *testing.T) {
	for _, row := range []struct {
		value string
		want  Progress
	}{
		{"1,1,1,0", Progress{Bps: 1, Bytes: 1, Duration: 1}},
		{"25000000,1000,300000000,1", Progress{Bps: 25_000_000, Bytes: 1000, Duration: 300 * time.Millisecond, Settled: true}},
		{"9223372036854775807,200000000,8000000000,1", Progress{Bps: 1<<63 - 1, Bytes: 200_000_000, Duration: 8 * time.Second, Settled: true}},
	} {
		if got, ok := parseProgress(row.value); !ok || got != row.want || formatProgress(got) != row.value {
			t.Errorf("parseProgress(%q) = %+v, %t; want %+v", row.value, got, ok, row.want)
		}
	}
	for _, value := range []string{
		"", "1,1,1", "1,1,1,0,0", "1,1,1,", "1,1,1,2", "1,1,1,true", ",1,1,0",
		"0,1,1,0", "1,0,1,0", "1,1,0,0", "-1,1,1,0", "1,-1,1,0", "1,1,-1,0",
		"9223372036854775808,1,1,0", "1,200000001,1,0", "1,1,8000000001,0",
		"1.5,1,1,0", "1e3,1,1,0", "x,1,1,0", " 1,1,1,0", "1, 1,1,0", "1,1,1,0 ",
		"+1,1,1,0", "1,+1,1,0", "1,1,+1,0", "01,1,1,0", "1,01,1,0", "1,1,01,0", "1,1,1,00",
	} {
		if got, ok := parseProgress(value); ok {
			t.Errorf("parseProgress(%q) accepted %+v", value, got)
		}
	}
}
