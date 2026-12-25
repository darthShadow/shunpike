package protocol

import (
	"crypto/ecdh"
	"fmt"
	"net/netip"
	"net/url"
	"sync"
)

const (
	// MaxEndpoints is the most unicast UDP endpoints a registration or a host
	// carries.
	MaxEndpoints = 64
	// MaxConfirmations is the most peer confirmations a registration carries.
	MaxConfirmations = 64

	maxHosts        = 256
	maxLabelBytes   = 64
	minLeaseSeconds = 10
	maxLeaseSeconds = 600
)

// Validate returns ErrInvalid for a malformed registration; it never mutates r.
func (r Registration) Validate() error {
	if r.NodeKey.IsZero() || r.DiscoKey.IsZero() {
		return fmt.Errorf("%w: registration requires nonzero node and discovery keys", ErrInvalid)
	}
	if err := rejectLowOrder(r.NodeKey, r.DiscoKey); err != nil {
		return err
	}
	if err := validateEndpoints(r.Endpoints); err != nil {
		return err
	}
	if len(r.Confirmations) > MaxConfirmations {
		return fmt.Errorf("%w: more than %d confirmations", ErrInvalid, MaxConfirmations)
	}
	peers := make(map[NodeKey]bool, len(r.Confirmations))
	for _, c := range r.Confirmations {
		if err := c.Validate(); err != nil {
			return err
		}
		if c.Peer == r.NodeKey || peers[c.Peer] {
			return fmt.Errorf("%w: self or duplicate confirmation peer", ErrInvalid)
		}
		peers[c.Peer] = true
	}
	return nil
}

// Validate returns ErrInvalid for a malformed netmap; it never mutates m.
func (m Netmap) Validate() error {
	if m.LeaseSeconds < minLeaseSeconds || m.LeaseSeconds > maxLeaseSeconds || m.RefreshSeconds < 1 || m.RefreshSeconds > m.LeaseSeconds/3 {
		return fmt.Errorf("%w: lease or refresh bounds", ErrInvalid)
	}
	if len(m.Hosts) > maxHosts {
		return fmt.Errorf("%w: more than %d hosts", ErrInvalid, maxHosts)
	}
	regions := make(map[int]bool, len(m.Regions))
	for _, region := range m.Regions {
		parsed, err := url.Parse(region.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || regions[region.ID] {
			return fmt.Errorf("%w: region URL or duplicate ID", ErrInvalid)
		}
		regions[region.ID] = true
	}
	labels := make(map[string]bool, len(m.Hosts))
	keys := make(map[NodeKey]bool, len(m.Hosts))
	for _, host := range m.Hosts {
		if !ValidLabel(host.Label) || host.NodeKey.IsZero() || host.DiscoKey.IsZero() {
			return fmt.Errorf("%w: host label or identity", ErrInvalid)
		}
		if err := rejectLowOrder(host.NodeKey, host.DiscoKey); err != nil {
			return err
		}
		if labels[host.Label] || keys[host.NodeKey] {
			return fmt.Errorf("%w: duplicate host label or node key", ErrInvalid)
		}
		labels[host.Label], keys[host.NodeKey] = true, true
		if (len(m.Regions) == 0 && host.HomeRegion != 0) || (len(m.Regions) > 0 && !regions[host.HomeRegion]) {
			return fmt.Errorf("%w: unknown home region", ErrInvalid)
		}
		if err := validateEndpoints(host.Endpoints); err != nil {
			return err
		}
		if host.Confirmation != nil {
			if err := host.Confirmation.Validate(); err != nil {
				return err
			}
			if host.Confirmation.Peer == host.NodeKey {
				return fmt.Errorf("%w: host confirms itself", ErrInvalid)
			}
		}
	}
	return nil
}

// ValidLabel reports whether label is a valid host label: 1 to 64 bytes of
// lowercase letters, digits and the characters . _ : and -.
func ValidLabel(label string) bool {
	if len(label) == 0 || len(label) > maxLabelBytes {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func validateEndpoints(endpoints []netip.AddrPort) error {
	if len(endpoints) > MaxEndpoints {
		return fmt.Errorf("%w: more than %d endpoints", ErrInvalid, MaxEndpoints)
	}
	for _, endpoint := range endpoints {
		if !ValidEndpoint(endpoint) {
			return fmt.Errorf("%w: invalid unicast endpoint", ErrInvalid)
		}
	}
	return nil
}

// The two loopback addresses the engine reserves. It refuses either as a peer's
// direct address, and refuses a whole peer set that holds one, so the wire rule
// refuses them too: one registration naming either would otherwise stop the
// engine from installing every other device's peer entry.
var (
	reservedRelayAddr = netip.AddrFrom4([4]byte{127, 3, 3, 40})
	reservedAddr      = netip.AddrFrom4([4]byte{127, 3, 3, 41})
)

// ValidEndpoint applies the wire rule for an endpoint: valid, a nonzero port,
// after unmapping neither unspecified nor multicast, and neither 127.3.3.40 nor
// 127.3.3.41. The two reserved addresses are compared as written, as the engine
// compares them, so the same address in IPv4-mapped IPv6 form passes both.
func ValidEndpoint(endpoint netip.AddrPort) bool {
	addr := endpoint.Addr().Unmap()
	return endpoint.IsValid() && endpoint.Port() != 0 && !addr.IsUnspecified() && !addr.IsMulticast() &&
		endpoint.Addr() != reservedRelayAddr && endpoint.Addr() != reservedAddr
}

// Validate returns an error wrapping ErrInvalid for zero or low-order peer or
// discovery keys or an invalid unicast endpoint. It never mutates c.
func (c Confirmation) Validate() error {
	if c.Peer.IsZero() || c.DiscoKey.IsZero() || !ValidEndpoint(c.Endpoint) {
		return fmt.Errorf("%w: confirmation identity or endpoint", ErrInvalid)
	}
	return rejectLowOrder(c.Peer, c.DiscoKey)
}

// lowOrderProbe is a fixed X25519 private key whose scalar is 2^254, which is
// already clamped. Its product with a public key is all zero exactly when the
// key's order is a power of two: the points of order 2, 4 and 8 on the curve or
// its twist, which are the low-order points. A key of any other order has an
// odd prime factor that 2^254 does not share.
//
// crypto/ecdh refuses an all-zero product as a low-order peer key, and
// golang.org/x/crypto/nacl/box.Precompute, which magicsock calls with a peer's
// discovery key, panics on that refusal. Using the same X25519 here makes the
// check match that refusal for every encoding, including the non-canonical ones:
// X25519 ignores bit 255 and reduces u modulo 2^255-19.
var lowOrderProbe = sync.OnceValues(func() (*ecdh.PrivateKey, error) {
	scalar := make([]byte, 32)
	scalar[31] = 0x40
	return ecdh.X25519().NewPrivateKey(scalar)
})

// rejectLowOrder returns an error wrapping ErrInvalid for the first key that is
// a low-order X25519 point, which no peer can use for a shared secret. It
// returns a plain error when the platform cannot run X25519 at all.
func rejectLowOrder(keys ...[32]byte) error {
	probe, err := lowOrderProbe()
	if err != nil {
		return fmt.Errorf("x25519 probe: %w", err)
	}
	for _, key := range keys {
		public, err := ecdh.X25519().NewPublicKey(key[:])
		if err != nil {
			return fmt.Errorf("x25519 public key: %w", err)
		}
		if _, err := probe.ECDH(public); err != nil {
			return fmt.Errorf("%w: low-order X25519 key", ErrInvalid)
		}
	}
	return nil
}
