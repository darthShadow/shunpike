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

func TestSTUNMappingKeepsEndpointsSeenOnce(t *testing.T) {
	e := testEngine(t, Config{})
	if got, varies := e.STUNMapping(); len(got) != 0 || varies != TriUnknown {
		t.Fatalf("STUNMapping before the first report = %v, %v; want none, TriUnknown", got, varies)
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
	var got, stun []netip.AddrPort
	var varies Tri
	// A netcheck the engine runs itself can replace the stored report, so
	// record this one again until it is the one both reads see.
	holdsWithin(5*time.Second, func() bool {
		report.Now = time.Now().Add(time.Hour)
		e.magic.AddNetcheckReportForTest(&tailcfg.DERPMap{}, report, time.Now())
		got, varies = e.STUNMapping()
		stun = e.STUNEndpoints()
		return slices.Equal(got, want) && varies == TriYes && slices.Equal(stun, []netip.AddrPort{first, v6})
	})
	if !slices.Equal(got, want) || varies != TriYes {
		t.Fatalf("STUNMapping() = %v, %v; want %v, TriYes", got, varies, want)
	}
	if !slices.Equal(stun, []netip.AddrPort{first, v6}) {
		t.Fatalf("STUNEndpoints() = %v, want %v", stun, []netip.AddrPort{first, v6})
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if got, varies := e.STUNMapping(); len(got) != 0 || varies != TriUnknown {
		t.Fatalf("STUNMapping after Close = %v, %v; want none, TriUnknown", got, varies)
	}
}
