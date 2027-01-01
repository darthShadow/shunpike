package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestNetmapVersionPartition hashes one netmap in every order of its hosts,
// regions and endpoints against canonical JSON written out from SPEC.md. Two
// hosts share a label, so their node keys decide their order.
func TestNetmapVersionPartition(t *testing.T) {
	// One endpoint of each class the order divides: ports as numbers, addresses
	// as numbers, and every IPv4 address before every IPv6 one.
	var endpoints []netip.AddrPort
	for _, text := range []string{"9.0.0.1:9", "9.0.0.1:10", "10.0.0.2:1", "[::ffff:1.1.1.1]:5", "[2001:db8::1]:443"} {
		endpoints = append(endpoints, netip.MustParseAddrPort(text))
	}
	regions := []Region{
		{ID: -1, Code: "a", URL: "https://a.example/signal"},
		{ID: 2, Code: "b", URL: "https://b.example/signal"},
		{ID: 10, Code: "c", URL: "https://c.example/signal"},
	}
	hosts := []Host{
		{Label: "a", NodeKey: NodeKey{5}, DiscoKey: DiscoKey{6}, HomeRegion: 2},
		{Label: "a.b", NodeKey: NodeKey{4}, DiscoKey: DiscoKey{6}, HomeRegion: 10, Origin: "a<b>&c", Confirmation: &Confirmation{
			Peer: NodeKey{7}, DiscoKey: DiscoKey{8}, Endpoint: netip.MustParseAddrPort("192.0.2.1:443"),
		}},
		{Label: "b", NodeKey: NodeKey{2}, DiscoKey: DiscoKey{6}, HomeRegion: 2},
		{Label: "b", NodeKey: NodeKey{3}, DiscoKey: DiscoKey{6}, HomeRegion: -1},
	}
	// key writes the text of the key whose first byte is first.
	key := func(prefix, first string) string { return `"` + prefix + first + strings.Repeat("00", 31) + `"` }
	node := func(first string) string { return key("nodekey:", first) }
	disco := func(first string) string { return key("discokey:", first) }
	canonical := `{"version":"","lease_seconds":90,"refresh_seconds":30,"regions":[` +
		`{"id":-1,"code":"a","url":"https://a.example/signal"},` +
		`{"id":2,"code":"b","url":"https://b.example/signal"},` +
		`{"id":10,"code":"c","url":"https://c.example/signal"}],"hosts":[` +
		`{"label":"a","node_key":` + node("05") + `,"disco_key":` + disco("06") + `,"endpoints":[],"home_region":2},` +
		`{"label":"a.b","node_key":` + node("04") + `,"disco_key":` + disco("06") + `,"endpoints":[],"home_region":10,` +
		`"origin":"a\u003cb\u003e\u0026c","confirmation":{"peer":` + node("07") + `,"disco_key":` + disco("08") + `,"endpoint":"192.0.2.1:443"}},` +
		`{"label":"b","node_key":` + node("02") + `,"disco_key":` + disco("06") + `,"endpoints":[],"home_region":2},` +
		`{"label":"b","node_key":` + node("03") + `,"disco_key":` + disco("06") + `,"endpoints":` +
		`["9.0.0.1:9","9.0.0.1:10","10.0.0.2:1","[::ffff:1.1.1.1]:5","[2001:db8::1]:443"],"home_region":-1}]}`
	sum := sha256.Sum256([]byte(canonical))
	want := base64.RawURLEncoding.EncodeToString(sum[:])

	for _, regionOrder := range partitionOrders(regions) {
		for _, endpointOrder := range partitionOrders(endpoints) {
			ordered := slices.Clone(hosts)
			ordered[3].Endpoints = endpointOrder
			for _, hostOrder := range partitionOrders(ordered) {
				m := Netmap{LeaseSeconds: 90, RefreshSeconds: 30, Regions: regionOrder, Hosts: hostOrder}
				if got := NetmapVersion(m); got != want {
					var labels []string
					for _, host := range hostOrder {
						labels = append(labels, host.Label+"/"+host.NodeKey.String()[len("nodekey:"):][:2])
					}
					t.Fatalf("hosts %v: version = %q, want %q", labels, got, want)
				}
			}
		}
	}
}

// partitionOrders returns every order of items, each in its own slice.
func partitionOrders[T any](items []T) [][]T {
	if len(items) == 0 {
		return [][]T{nil}
	}
	var orders [][]T
	for i, first := range items {
		rest := slices.Delete(slices.Clone(items), i, i+1)
		for _, order := range partitionOrders(rest) {
			orders = append(orders, append([]T{first}, order...))
		}
	}
	return orders
}
