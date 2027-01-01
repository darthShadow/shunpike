package protocol

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestValidatePartition puts every validation rule through each class of value
// it divides: keys, labels, endpoints, counts, uniqueness, timings and regions.
func TestValidatePartition(t *testing.T) {
	// A full sample sets every field, so a walk over its encoding reaches every
	// object a message can hold.
	t.Run("full-samples", func(t *testing.T) {
		for _, sample := range []any{partitionRegistration(2, 2), partitionNetmap(2, 2)} {
			partitionSet(t, fmt.Sprintf("%T", sample), reflect.ValueOf(sample))
		}
	})
	t.Run("keys", testKeyClasses)
	t.Run("labels", testLabelClasses)
	t.Run("endpoints", testEndpointClasses)
	t.Run("counts", testCountClasses)
	t.Run("unique", testUniqueClasses)
	t.Run("timings", testTimingClasses)
	t.Run("regions", testRegionClasses)
}

// testKeyClasses puts the zero key and each of the 14 low-order encodings into
// every place a message carries a key.
func testKeyClasses(t *testing.T) {
	bad := map[string][32]byte{"zero": {}}
	high := strings.Repeat("ff", 30)
	for name, text := range map[string]string{
		"zero-point": strings.Repeat("00", 32),
		"one":        "01" + strings.Repeat("00", 31),
		"order-8a":   "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"order-8b":   "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"p-1":        "ec" + high + "7f",
		"p":          "ed" + high + "7f",
		"p+1":        "ee" + high + "7f",
	} {
		var key [32]byte
		if n, err := hex.Decode(key[:], []byte(text)); err != nil || n != len(key) {
			t.Fatalf("encoding %s: %d bytes, %v", name, n, err)
		}
		if name != "zero-point" { // Its bit-255-clear form is the zero key.
			bad[name] = key
		}
		key[31] |= 0x80
		bad[name+"-bit255"] = key
	}
	if len(bad) != 14 {
		t.Fatalf("%d refused keys, want the 14 low-order encodings, one of them zero", len(bad))
	}
	registration := func(set func(*Registration, [32]byte)) func([32]byte) error {
		return func(key [32]byte) error {
			r := partitionRegistration(1, 1)
			set(&r, key)
			return r.Validate()
		}
	}
	netmap := func(set func(*Host, [32]byte)) func([32]byte) error {
		return func(key [32]byte) error {
			m := partitionNetmap(1, 1)
			set(&m.Hosts[0], key)
			return m.Validate()
		}
	}
	confirmation := func(set func(*Confirmation, [32]byte)) func([32]byte) error {
		return func(key [32]byte) error {
			c := partitionRegistration(0, 1).Confirmations[0]
			set(&c, key)
			return c.Validate()
		}
	}
	for place, validate := range map[string]func([32]byte) error{
		"registration-node-key":   registration(func(r *Registration, k [32]byte) { r.NodeKey = k }),
		"registration-disco-key":  registration(func(r *Registration, k [32]byte) { r.DiscoKey = k }),
		"registration-peer":       registration(func(r *Registration, k [32]byte) { r.Confirmations[0].Peer = k }),
		"registration-peer-disco": registration(func(r *Registration, k [32]byte) { r.Confirmations[0].DiscoKey = k }),
		"host-node-key":           netmap(func(h *Host, k [32]byte) { h.NodeKey = k }),
		"host-disco-key":          netmap(func(h *Host, k [32]byte) { h.DiscoKey = k }),
		"host-peer":               netmap(func(h *Host, k [32]byte) { h.Confirmation.Peer = k }),
		"host-peer-disco":         netmap(func(h *Host, k [32]byte) { h.Confirmation.DiscoKey = k }),
		"confirmation-peer":       confirmation(func(c *Confirmation, k [32]byte) { c.Peer = k }),
		"confirmation-disco-key":  confirmation(func(c *Confirmation, k [32]byte) { c.DiscoKey = k }),
	} {
		t.Run(place, func(t *testing.T) {
			partitionVerdict(t, "ordinary key", validate([32]byte{2, 9}), true)
			for name, key := range bad {
				t.Run(name, func(t *testing.T) {
					partitionVerdict(t, name, validate(key), false)
				})
			}
		})
	}
}

// testLabelClasses puts every byte value at every position of a longest label.
func testLabelClasses(t *testing.T) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789._:-"
	check := func(label string, want bool) {
		t.Helper()
		if got := ValidLabel(label); got != want {
			t.Fatalf("ValidLabel(%q) = %v, want %v", label, got, want)
		}
		m := partitionNetmap(1, 0)
		m.Hosts[0].Label = label
		partitionVerdict(t, fmt.Sprintf("label %q", label), m.Validate(), want)
	}
	check("", false)
	check("a", true)
	check(strings.Repeat("a", maxLabelBytes), true)
	check(strings.Repeat("a", maxLabelBytes+1), false)
	for b := range 256 {
		want := strings.IndexByte(alphabet, byte(b)) >= 0
		check(string([]byte{byte(b)}), want)
		for i := range maxLabelBytes {
			label := []byte(strings.Repeat("a", maxLabelBytes))
			label[i] = byte(b)
			if got := ValidLabel(string(label)); got != want {
				t.Fatalf("byte %#02x at %d: ValidLabel = %v, want %v", b, i, got, want)
			}
		}
	}
}

// testEndpointClasses puts each address class, with each port class, into every
// place a message carries an endpoint.
func testEndpointClasses(t *testing.T) {
	addresses := map[string]bool{
		"0.0.0.0": false, "::": false, "::ffff:0.0.0.0": false,
		"224.0.0.0": false, "239.255.255.255": false, "::ffff:224.0.0.1": false,
		"ff00::": false, "ff02::1": false,
		// The two reserved addresses, their neighbors and their mapped forms.
		"127.3.3.40": false, "127.3.3.41": false, "127.3.3.39": true, "127.3.3.42": true,
		"::ffff:127.3.3.40": true, "::ffff:127.3.3.41": true,
		"0.0.0.1": true, "127.0.0.1": true, "10.0.0.1": true, "192.0.2.1": true,
		"169.254.0.1": true, "223.255.255.255": true, "240.0.0.0": true, "255.255.255.255": true,
		"::1": true, "fe80::1": true, "fe80::1%eth0": true, "fd00::1": true,
		"2001:db8::1": true, "::ffff:192.0.2.1": true,
	}
	carriers := map[string]func(netip.AddrPort) error{
		"registration": func(e netip.AddrPort) error {
			r := partitionRegistration(1, 0)
			r.Endpoints[0] = e
			return r.Validate()
		},
		"confirmation": func(e netip.AddrPort) error {
			r := partitionRegistration(0, 1)
			r.Confirmations[0].Endpoint = e
			return r.Validate()
		},
		"host": func(e netip.AddrPort) error {
			m := partitionNetmap(1, 1)
			m.Hosts[0].Endpoints[0] = e
			return m.Validate()
		},
		"host-confirmation": func(e netip.AddrPort) error {
			m := partitionNetmap(1, 0)
			m.Hosts[0].Confirmation.Endpoint = e
			return m.Validate()
		},
	}
	check := func(endpoint netip.AddrPort, want bool) {
		t.Helper()
		if got := ValidEndpoint(endpoint); got != want {
			t.Fatalf("ValidEndpoint(%v) = %v, want %v", endpoint, got, want)
		}
		for place, validate := range carriers {
			partitionVerdict(t, fmt.Sprintf("%s endpoint %v", place, endpoint), validate(endpoint), want)
		}
	}
	check(netip.AddrPort{}, false)
	for text, ok := range addresses {
		for _, port := range []uint16{0, 1, math.MaxUint16} {
			check(netip.AddrPortFrom(netip.MustParseAddr(text), port), ok && port != 0)
		}
	}
	for i := range MaxEndpoints {
		r := partitionRegistration(MaxEndpoints, 0)
		r.Endpoints[i] = netip.AddrPort{}
		partitionVerdict(t, fmt.Sprintf("registration endpoint %d", i), r.Validate(), false)
		m := partitionNetmap(1, MaxEndpoints)
		m.Hosts[0].Endpoints[i] = netip.AddrPort{}
		partitionVerdict(t, fmt.Sprintf("host endpoint %d", i), m.Validate(), false)
	}
}

func testCountClasses(t *testing.T) {
	for _, n := range []int{0, MaxEndpoints, MaxEndpoints + 1} {
		partitionVerdict(t, fmt.Sprintf("%d registration endpoints", n), partitionRegistration(n, 0).Validate(), n <= MaxEndpoints)
		partitionVerdict(t, fmt.Sprintf("%d host endpoints", n), partitionNetmap(1, n).Validate(), n <= MaxEndpoints)
	}
	for _, n := range []int{0, MaxConfirmations, MaxConfirmations + 1} {
		partitionVerdict(t, fmt.Sprintf("%d confirmations", n), partitionRegistration(0, n).Validate(), n <= MaxConfirmations)
	}
	for _, n := range []int{0, maxHosts, maxHosts + 1} {
		partitionVerdict(t, fmt.Sprintf("%d hosts", n), partitionNetmap(n, 0).Validate(), n <= maxHosts)
	}
}

// testUniqueClasses repeats an identity between every two places that must
// differ, and makes each entry name its own owner.
func testUniqueClasses(t *testing.T) {
	const n = 3
	for i := range n {
		r := partitionRegistration(0, n)
		r.Confirmations[i].Peer = r.NodeKey
		partitionVerdict(t, fmt.Sprintf("confirmation %d of self", i), r.Validate(), false)
		m := partitionNetmap(n, 0)
		m.Hosts[i].Confirmation.Peer = m.Hosts[i].NodeKey
		partitionVerdict(t, fmt.Sprintf("host %d confirms itself", i), m.Validate(), false)
		for j := range i {
			r := partitionRegistration(0, n)
			r.Confirmations[i].Peer = r.Confirmations[j].Peer
			partitionVerdict(t, fmt.Sprintf("confirmations %d and %d share a peer", j, i), r.Validate(), false)
			m := partitionNetmap(n, 0)
			m.Hosts[i].Label = m.Hosts[j].Label
			partitionVerdict(t, fmt.Sprintf("hosts %d and %d share a label", j, i), m.Validate(), false)
			m = partitionNetmap(n, 0)
			m.Hosts[i].NodeKey = m.Hosts[j].NodeKey
			partitionVerdict(t, fmt.Sprintf("hosts %d and %d share a node key", j, i), m.Validate(), false)
		}
	}
}

// testTimingClasses tries every pair of lease and refresh values around their
// bounds, and the extremes of the type.
func testTimingClasses(t *testing.T) {
	values := func(last int) []int {
		all := []int{math.MinInt, math.MaxInt}
		for v := -1; v <= last; v++ {
			all = append(all, v)
		}
		return all
	}
	refreshes := values(maxLeaseSeconds/3 + 2)
	for _, lease := range values(maxLeaseSeconds + 2) {
		for _, refresh := range refreshes {
			m := Netmap{LeaseSeconds: lease, RefreshSeconds: refresh}
			want := lease >= 10 && lease <= 600 && refresh >= 1 && refresh <= lease && 3*refresh <= lease
			if err := m.Validate(); (err == nil) != want || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Fatalf("lease %d, refresh %d: error = %v, want accept %v", lease, refresh, err, want)
			}
		}
	}
}

func testRegionClasses(t *testing.T) {
	// A server refuses user information and fragments when it starts; the wire
	// rule accepts them.
	urls := map[string]bool{
		"https://a.example/signal": true, "https://a.example": true,
		"HTTPS://a.example/signal": true, "https://192.0.2.1:8443/signal": true,
		"https://[2001:db8::1]/signal": true, "https://a.example/signal?x=1": true,
		"https://user@a.example/signal": true, "https://a.example/signal#part": true,
		"": false, "http://a.example/signal": false, "wss://a.example/signal": false,
		"/signal": false, "a.example/signal": false, "//a.example/signal": false,
		"https:a.example": false, "https:///signal": false, "https://:443/signal": false,
		"https://a.example:port/signal": false, "https://[2001:db8::1/signal": false,
		"https://a.example/%zz": false,
	}
	for text, want := range urls {
		m := partitionNetmap(0, 0)
		m.Regions[0].URL = text
		partitionVerdict(t, fmt.Sprintf("region URL %q", text), m.Validate(), want)
	}
	for _, ids := range [][]int{nil, {0}, {-1}, {1, 2}, {1, 1}, {1, 2, 1}} {
		unique := len(slices.Compact(slices.Sorted(slices.Values(ids)))) == len(ids)
		var regions []Region
		for _, id := range ids {
			regions = append(regions, Region{ID: id, URL: "https://a.example/signal"})
		}
		for _, home := range []int{-1, 0, 1, 2, 3} {
			m := partitionNetmap(1, 0)
			m.Regions, m.Hosts[0].HomeRegion = regions, home
			want := unique && (slices.Contains(ids, home) || (len(ids) == 0 && home == 0))
			partitionVerdict(t, fmt.Sprintf("regions %v, home %d", ids, home), m.Validate(), want)
		}
	}
}

func partitionVerdict(t *testing.T, class string, err error, accept bool) {
	t.Helper()
	if accept && err != nil {
		t.Fatalf("%s: unexpected error: %v", class, err)
	}
	if !accept && !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: error = %v, want ErrInvalid", class, err)
	}
}

// partitionSet fails for any field at any depth of value that holds its zero.
func partitionSet(t *testing.T, path string, value reflect.Value) {
	t.Helper()
	if value.IsZero() {
		t.Fatalf("%s is not set", path)
	}
	switch value.Kind() {
	case reflect.Pointer:
		partitionSet(t, path, value.Elem())
	case reflect.Struct:
		for field, member := range value.Fields() {
			if field.IsExported() {
				partitionSet(t, path+"."+field.Name, member)
			}
		}
	case reflect.Slice:
		if value.Len() == 0 {
			t.Fatalf("%s is empty", path)
		}
		// Every element of a sample is built alike.
		partitionSet(t, path+"[0]", value.Index(0))
	}
}

// partitionEndpoints returns n distinct valid endpoints, never nil.
func partitionEndpoints(n int) []netip.AddrPort {
	endpoints := make([]netip.AddrPort, n)
	for i := range endpoints {
		endpoints[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 443)
	}
	return endpoints
}

// partitionKey returns a valid key that differs for each role and index.
func partitionKey(role byte, i int) [32]byte {
	return [32]byte{2, role, byte(i), byte(i >> 8)}
}

// partitionRegistration returns a registration that is valid while both counts
// are within their limits.
func partitionRegistration(endpoints, confirmations int) Registration {
	r := Registration{NodeKey: partitionKey(1, 0), DiscoKey: partitionKey(2, 0), Endpoints: partitionEndpoints(endpoints)}
	for i := range confirmations {
		r.Confirmations = append(r.Confirmations, Confirmation{
			Peer:     partitionKey(3, i),
			DiscoKey: partitionKey(4, i),
			Endpoint: netip.MustParseAddrPort("192.0.2.1:443"),
		})
	}
	return r
}

// partitionNetmap returns a netmap with two regions and every host field set,
// valid while both counts are within their limits.
func partitionNetmap(hosts, endpoints int) Netmap {
	m := Netmap{
		Version:        "sample",
		LeaseSeconds:   90,
		RefreshSeconds: 30,
		Regions: []Region{
			{ID: 1, Code: "a", URL: "https://a.example/signal"},
			{ID: 2, Code: "b", URL: "https://b.example/signal"},
		},
		Hosts: make([]Host, hosts),
	}
	for i := range m.Hosts {
		m.Hosts[i] = Host{
			Label:      fmt.Sprintf("%0*d", maxLabelBytes, i),
			NodeKey:    partitionKey(5, i),
			DiscoKey:   partitionKey(6, i),
			Endpoints:  partitionEndpoints(endpoints),
			HomeRegion: 1 + i%2,
			Origin:     "https://origin.example",
			Confirmation: &Confirmation{
				Peer:     partitionKey(7, 0),
				DiscoKey: partitionKey(8, 0),
				Endpoint: netip.MustParseAddrPort("192.0.2.1:443"),
			},
		}
	}
	return m
}
