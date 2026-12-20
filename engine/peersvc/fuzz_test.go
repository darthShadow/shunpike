package peersvc

import (
	"strings"
	"testing"

	"github.com/darthShadow/shunpike/engine"
)

// Kinds of reply the fuzz target decodes, one per decoder of the client.
const (
	fuzzIndex = iota
	fuzzStats
	fuzzUpload
	fuzzRefusal
	fuzzKinds
)

// fuzzUploadLimit is the bytes the fuzzed upload report is checked against.
const fuzzUploadLimit = 1 << 20

// FuzzClientDecodeJSON feeds the client's four decoders malformed and hostile
// documents. None may panic, and none may accept a negative duration or count,
// a count above what the client sent, or an index of another version.
func FuzzClientDecodeJSON(f *testing.F) {
	seeds := []struct {
		kind uint8
		doc  string
	}{
		{fuzzIndex, `{"version":1,"services":["index","ping","stats","down","up"],"max_bytes":1048576,"max_time_ns":10000000000,"remaining_bytes":4096}`},
		{fuzzIndex, `{"version":1,"services":null,"max_bytes":-1,"max_time_ns":-1,"remaining_bytes":-1}`},
		{fuzzIndex, `{"version":1,"max_time_ns":9223372036854775808}`},
		{fuzzIndex, `{"version":2}`},
		{fuzzIndex, `null`},
		{fuzzStats, `{"conn":null,"link":null}`},
		{fuzzStats, `{"conn":{"id":1,"protocol":"shunpike-svc/1","handshake_ns":1,"min_rtt_ns":2,"latest_rtt_ns":3,"smoothed_rtt_ns":4,"rtt_variation_ns":5},"link":{"path":{"class":"direct","time_to_direct_ns":6,"min_rtt_ns":7},"epoch":3,"conns":[{"id":2,"min_rtt_ns":8}]}}`},
		{fuzzStats, `{"conn":{"min_rtt_ns":-1},"link":{"path":{"time_to_direct_ns":-1},"conns":[{"smoothed_rtt_ns":-1}]}}`},
		{fuzzStats, `{"conn":[],"link":"x"}`},
		{fuzzUpload, `{"bytes":10,"elapsed_ns":1000,"first_byte_ns":10,"windows":[{"end_ns":250000000,"bytes":4},{"end_ns":300000000,"bytes":6}],"eof":true,"relayed_received":3}`},
		{fuzzUpload, `{"bytes":-1,"elapsed_ns":-1,"first_byte_ns":-1,"windows":[{"end_ns":-1,"bytes":-1}],"eof":false,"relayed_received":null}`},
		{fuzzUpload, `{"bytes":9223372036854775807,"elapsed_ns":9223372036854775807,"first_byte_ns":0,"windows":[]}`},
		{fuzzUpload, `{"bytes":1,"windows":[{"end_ns":1,"bytes":1}]}{"bytes":2}`},
		{fuzzRefusal, `{"error":"budget","retry_after_ms":1500}`},
		{fuzzRefusal, `{"error":"budget","retry_after_ms":-5}`},
		{fuzzRefusal, `{"error":"busy"}`},
		{fuzzRefusal, `<html>502 Bad Gateway</html>`},
		{fuzzIndex, strings.Repeat(`[`, 10000)},
		{fuzzUpload, `{"windows":` + strings.Repeat(`[`, 10000) + `}`},
	}
	for _, s := range seeds {
		f.Add(s.kind, []byte(s.doc))
	}
	f.Fuzz(func(t *testing.T, kind uint8, doc []byte) {
		switch kind % fuzzKinds {
		case fuzzIndex:
			x, err := parseIndex(doc)
			if err == nil && (x.Version != wireVersion || x.MaxBytes < 0 || x.MaxTime < 0 || x.RemainingBytes < 0) {
				t.Fatalf("index %+v accepted from %q", x, doc)
			}
		case fuzzStats:
			s, err := parseStats(doc)
			if err != nil {
				return
			}
			conns := []*engine.ConnStats{s.Conn}
			if s.Link != nil {
				if s.Link.Path.TimeToDirect < 0 || s.Link.Path.MinRTT < 0 {
					t.Fatalf("link path %+v accepted from %q", s.Link.Path, doc)
				}
				for i := range s.Link.Conns {
					conns = append(conns, &s.Link.Conns[i])
				}
			}
			for _, c := range conns {
				if c != nil && (c.Handshake < 0 || c.MinRTT < 0 || c.LatestRTT < 0 || c.SmoothedRTT < 0 || c.RTTVariation < 0) {
					t.Fatalf("connection statistics %+v accepted from %q", *c, doc)
				}
			}
		case fuzzUpload:
			u, err := parseUpload(doc, fuzzUploadLimit)
			if err != nil {
				return
			}
			if u.Bytes < 0 || u.Bytes > fuzzUploadLimit || u.ElapsedNS < 0 || u.FirstByteNS < 0 {
				t.Fatalf("upload report %+v accepted from %q", u, doc)
			}
			for _, w := range u.Windows {
				if w.EndNS < 0 || w.Bytes < 0 {
					t.Fatalf("window %+v accepted from %q", w, doc)
				}
			}
		case fuzzRefusal:
			if e := parseRefusal(doc); e.RetryAfterMS != nil && *e.RetryAfterMS < 0 {
				t.Fatalf("retry wait %d accepted from %q", *e.RetryAfterMS, doc)
			}
		}
	})
}
