package protocol

import (
	"fmt"
	"net/netip"
	"net/url"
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
		if !validLabel(host.Label) || host.NodeKey.IsZero() || host.DiscoKey.IsZero() {
			return fmt.Errorf("%w: host label or identity", ErrInvalid)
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

func validLabel(label string) bool {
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

// ValidEndpoint applies the wire rule for an endpoint: valid, a nonzero port,
// and after unmapping neither unspecified nor multicast.
func ValidEndpoint(endpoint netip.AddrPort) bool {
	addr := endpoint.Addr().Unmap()
	return endpoint.IsValid() && endpoint.Port() != 0 && !addr.IsUnspecified() && !addr.IsMulticast()
}

// Validate returns an error wrapping ErrInvalid for zero peer or discovery keys
// or an invalid unicast endpoint. It never mutates c.
func (c Confirmation) Validate() error {
	if c.Peer.IsZero() || c.DiscoKey.IsZero() || !ValidEndpoint(c.Endpoint) {
		return fmt.Errorf("%w: confirmation identity or endpoint", ErrInvalid)
	}
	return nil
}
