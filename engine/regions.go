package engine

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"

	"tailscale.com/tailcfg"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

func validateRegions(rs []protocol.Region) error {
	seen := map[int]bool{}
	for _, r := range rs {
		if r.ID < 0 || seen[r.ID] {
			return errors.New("regions require unique nonnegative IDs")
		}
		seen[r.ID] = true
		if err := secureURL(r.URL); err != nil {
			return fmt.Errorf("region %d: %w", r.ID, err)
		}
	}
	return nil
}

// regionIDLocked reserves 1..len(STUNServers) for STUN. Protocol IDs use
// sequential IDs above that range, including protocol region zero.
//
// +checklocks:e.mu
func (e *Engine) regionIDLocked(id int) tailcfg.DERPRegionID {
	if internal, ok := e.regionIDs[id]; ok {
		return internal
	}
	internal := tailcfg.DERPRegionID(len(e.config.STUNServers) + len(e.regionIDs) + 1)
	e.regionIDs[id] = internal
	return internal
}

// SetRegions atomically replaces listed HTTPS signaling regions. A missing home
// region is synthesized for Signaling.Dial. Closed engines return net.ErrClosed.
func (e *Engine) SetRegions(rs []protocol.Region) error {
	if err := validateRegions(rs); err != nil {
		return err
	}
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	dm := &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
	if len(e.config.STUNServers) > 0 {
		var err error
		dm, err = stunMap(e.config.STUNServers)
		if err != nil {
			return err
		}
		dm.OmitDefaultRegions = true
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return net.ErrClosed
	}
	e.regions = slices.Clone(rs)
	all := slices.Clone(rs)
	if s := e.config.Signaling; s != nil {
		found := false
		for _, r := range all {
			if r.ID == s.RegionID {
				found = true
				break
			}
		}
		if !found {
			all = append(all, protocol.Region{ID: s.RegionID, Code: "signaling"})
		}
	}
	// With Signaling the engine forces its home region below, so netcheck has
	// nothing to measure in a signaling region. Left in the probe plan a region
	// answers no STUN, and with fewer than three STUN servers every network
	// report then waits out netcheck's whole timeout.
	forcedHome := e.config.Signaling != nil
	for _, r := range all {
		id := e.regionIDLocked(r.ID)
		host := "signaling.invalid"
		port := 443
		path := ""
		if r.URL != "" {
			u, _ := url.Parse(r.URL)
			host = u.Hostname()
			path = u.RequestURI()
			if u.Port() != "" {
				port, _ = strconv.Atoi(u.Port())
			}
		}
		n := &tailcfg.DERPNode{Name: strconv.Itoa(int(id)) + "a", RegionID: id, HostName: host, DERPPort: port, STUNPort: -1}
		// Include the full URL in the definition so a path-only replacement
		// also reconnects the region; the dial hook supplies the exact URL.
		dm.Regions[id] = &tailcfg.DERPRegion{RegionID: id, RegionCode: r.Code, RegionName: r.URL + path, Nodes: []*tailcfg.DERPNode{n}, NoMeasureNoHome: forcedHome}
	}
	var home tailcfg.DERPRegionID
	if s := e.config.Signaling; s != nil {
		home = e.regionIDLocked(s.RegionID)
	}
	e.mu.Unlock()
	if e.magic != nil {
		e.magic.SetDERPMap(dm)
		if home != 0 {
			e.magic.ForceSetNearestDERP(home)
		}
	}
	return nil
}
