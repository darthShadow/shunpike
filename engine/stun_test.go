package engine

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"tailscale.com/net/netcheck"
	"tailscale.com/tailcfg"
	"tailscale.com/types/opt"
)

func TestSTUNReportKeepsEndpointsSeenOnce(t *testing.T) {
	e := testEngine(t, Config{})
	empty := func(r STUNReport) bool {
		return r.At.IsZero() && r.Endpoints == nil && r.MappingVariesByDest == TriUnknown
	}
	if got := stunReport(nil); !empty(got) {
		t.Fatalf("stunReport(nil) = %+v, want the zero STUNReport", got)
	}
	// Each STUN server answered once, on a different port: a mapping that
	// varies by destination. STUNEndpoints leaves out the second endpoint.
	first := netip.MustParseAddrPort("203.0.113.5:40001")
	second := netip.MustParseAddrPort("203.0.113.5:40002")
	v6 := netip.MustParseAddrPort("[2001:db8::5]:40001")
	report := &netcheck.Report{
		GlobalV4:              first,
		GlobalV6:              v6,
		GlobalV4Counters:      map[netip.AddrPort]int{first: 1, second: 1},
		GlobalV6Counters:      map[netip.AddrPort]int{v6: 1},
		MappingVariesByDestIP: opt.NewBool(true),
	}
	want := []netip.AddrPort{first, second, v6}
	// Later than any time a netcheck of the engine's own records, so this report
	// replaces one that netcheck stored first.
	at := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)
	var got STUNReport
	var stun []netip.AddrPort
	// A netcheck the engine runs itself can replace the stored report, so
	// record this one again until it is the one both reads see.
	holdsWithin(5*time.Second, func() bool {
		e.magic.AddNetcheckReportForTest(&tailcfg.DERPMap{}, report, at)
		got = e.STUNReport()
		stun = e.STUNEndpoints()
		return got.At.Equal(at) && slices.Equal(got.Endpoints, want) && got.MappingVariesByDest == TriYes &&
			slices.Equal(stun, []netip.AddrPort{first, v6})
	})
	if !got.At.Equal(at) || !slices.Equal(got.Endpoints, want) || got.MappingVariesByDest != TriYes {
		t.Fatalf("STUNReport() = %+v; want At %v, Endpoints %v, TriYes", got, at, want)
	}
	if !slices.Equal(stun, []netip.AddrPort{first, v6}) {
		t.Fatalf("STUNEndpoints() = %v, want %v", stun, []netip.AddrPort{first, v6})
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if got := e.STUNReport(); !empty(got) {
		t.Fatalf("STUNReport() after Close = %+v, want the zero STUNReport", got)
	}
}
