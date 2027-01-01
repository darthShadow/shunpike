//go:build !race

// Left out of race runs: one ordered history at a time gives the detector next to nothing, and it slows this search many times over.

package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// TestExploreNetworkState drives the engine's regions, registration, network
// changes and advertised endpoints through the events below until no event
// reaches a new state, and compares every step with a reference that keeps the
// last accepted list of each kind. It fails when an event never showed an
// outcome named for it. Events run one at a time, so this says nothing about an
// event that arrives while another runs. The lease and the direct path outlive
// the run, so it says nothing about either one running out.
//
// The socket layer is one closed magicsock.Conn, shared by every engine here.
// Closed, it stores what the engine hands it and does no network work.
func TestExploreNetworkState(t *testing.T) {
	f := newExploreFixture(t)
	// magicsock reconnects a region only when its definition changes, so a URL
	// that differs in its path alone must change the map.
	w := f.world(t, exploreConfig{})
	var moved [2]*tailcfg.DERPMap
	for i, r := range []exploreRegion{exploreRegionA, exploreRegionAMoved} {
		if err := w.e.SetRegions([]protocol.Region{r.Region}); err != nil {
			t.Fatal(err)
		}
		moved[i] = *f.magicDERPMap
	}
	if reflect.DeepEqual(moved[0], moved[1]) {
		t.Fatalf("a new URL path left magicsock's map as it was: %s", exploreDERPMap(moved[1], exploreText[tailcfg.DERPNode]{}))
	}
	t.Run("signaling", func(t *testing.T) {
		outcomes := maps.Clone(exploreRegionOutcomes)
		maps.Copy(outcomes, exploreOtherOutcomes)
		f.explore(t, exploreConfig{stun: true, signaling: true}, slices.Concat(exploreRegionEvents(), exploreStaticEvents(),
			exploreReportEvents(), exploreNetworkEvents(), []exploreEvent{explorePong, exploreClose}), outcomes)
	})
	// With no signaling region taking the first ID, the IDs follow the order in
	// which the lists first name the regions.
	t.Run("no signaling", func(t *testing.T) {
		f.explore(t, exploreConfig{}, append(exploreRegionEvents(), exploreClose), exploreRegionOutcomes)
	})
}

// The outcomes each event must be seen to have, as exploreOutcome names them:
// those of the events both configurations run, and those of the rest.
var (
	exploreAccepted  = []string{"quiet", "closed"}
	exploreReported  = []string{"registration", "quiet"}
	exploreRebound   = []string{"rebind", "rebind, path dropped", "quiet"}
	exploreQuietOnly = []string{"quiet"}

	exploreRegionOutcomes = map[string][]string{
		"regions-none": exploreAccepted, "regions-a": exploreAccepted, "regions-a-moved": exploreAccepted,
		"regions-b": exploreAccepted, "regions-a-b": exploreAccepted, "regions-refused": {"refused"},
		"close": exploreQuietOnly,
	}
	exploreOtherOutcomes = map[string][]string{
		"static-x": exploreAccepted, "static-y": exploreAccepted, "static-clear": exploreAccepted,
		"static-refused": {"refused", "closed"},
		"report-local":   exploreReported, "report-mapped": exploreReported,
		"net-same": exploreQuietOnly, "net-other-interface": {"reconnect"},
		"net-default-address": exploreRebound, "rebind": exploreRebound, "network-changed": exploreQuietOnly,
		"direct-pong": {"first path", "quiet"},
	}
)

// exploreRegion is a region a list can name, with the parts of its URL that the
// engine's node for it must carry.
type exploreRegion struct {
	protocol.Region
	host string
	port int
}

const exploreSignalingRegion = 7

var (
	exploreRegionA      = exploreRegion{protocol.Region{ID: 0, Code: "a", URL: "https://a.example/derp"}, "a.example", 443}
	exploreRegionAMoved = exploreRegion{protocol.Region{ID: 0, Code: "a", URL: "https://a.example/moved"}, "a.example", 443}
	exploreRegionB      = exploreRegion{protocol.Region{ID: exploreSignalingRegion, Code: "b", URL: "https://b.example:8443/signal?x=1"}, "b.example", 8443}
)

var (
	exploreStaticX = netip.MustParseAddrPort("203.0.113.1:41641")
	exploreStaticY = netip.MustParseAddrPort("203.0.113.2:41641")
	explorePath    = netip.MustParseAddrPort("192.0.2.77:41641")
)

const exploreRTT = 10 * time.Millisecond

type exploreConfig struct{ stun, signaling bool }

// exploreFixture holds what every engine of one run shares and never changes.
type exploreFixture struct {
	private    NodePrivate
	public     protocol.NodeKey
	magic      *magicsock.Conn
	monitor    *netmon.Monitor
	disco      *confirmationDisco
	peer       *tailcfg.Node
	lease      protocol.Confirmation
	first      time.Time
	expires    time.Time
	validUntil mono.Time
	// The three kinds of network change: nothing to do, an address on an
	// interface other than the default route's, and one on the default route's.
	quiet, other, moved *netmon.ChangeDelta
	base                *netmon.State
	engine              exploreAudit[Engine]

	// What the engines handed magic, read where magicsock keeps it.
	magicDERPMap *(*tailcfg.DERPMap)
	magicHome    *tailcfg.DERPRegionID
	magicStatic  *views.Slice[netip.AddrPort]
	// fixed is the unchanged fields of a new engine, by configuration.
	fixed map[exploreConfig]string
}

func newExploreFixture(t *testing.T) *exploreFixture {
	t.Helper()
	donor := newMonitoredEngine(t, true)
	if err := donor.Close(); err != nil {
		t.Fatal(err)
	}
	private := NodePrivateFromBytes(key.NewNode().Raw32())
	peer := &tailcfg.Node{Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public()}
	f := &exploreFixture{
		private: private, public: private.Public(), magic: donor.magic, monitor: netmon.NewStatic(),
		disco: &confirmationDisco{key: key.NewDisco().Public()}, peer: peer,
		lease: protocol.Confirmation{Peer: private.Public(), Endpoint: explorePath},
		first: time.Now(), expires: time.Now().Add(24 * time.Hour), validUntil: mono.Now().Add(time.Hour),
		magicDERPMap: exploreMagic[*tailcfg.DERPMap](t, donor.magic, "derpMap"),
		magicHome:    exploreMagic[tailcfg.DERPRegionID](t, donor.magic, "myDerp"),
		magicStatic:  exploreMagic[views.Slice[netip.AddrPort]](t, donor.magic, "staticEndpoints"),
		fixed:        map[exploreConfig]string{},
	}
	state := func(addrs map[string]string) *netmon.State {
		s := &netmon.State{DefaultRouteInterface: "eth0", HaveV4: true, Interface: map[string]netmon.Interface{}, InterfaceIPs: map[string][]netip.Prefix{}}
		for name, addr := range addrs {
			s.Interface[name] = netmon.Interface{Interface: &net.Interface{Name: name, Flags: net.FlagUp}}
			s.InterfaceIPs[name] = []netip.Prefix{netip.MustParsePrefix(addr)}
		}
		return s
	}
	f.base = state(map[string]string{"eth0": "192.0.2.10/24"})
	delta := func(to *netmon.State) *netmon.ChangeDelta {
		d, err := netmon.NewChangeDelta(f.base, to, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	f.quiet = delta(f.base)
	f.other = delta(state(map[string]string{"eth0": "192.0.2.10/24", "br-new": "10.99.0.1/24"}))
	f.moved = delta(state(map[string]string{"eth0": "192.0.2.20/24"}))
	f.engine = newExploreAudit(t, exploreEngineFields(t, f))
	return f
}

// exploreWorld is one engine and the reference for it.
type exploreWorld struct {
	f   *exploreFixture
	cfg exploreConfig
	e   *Engine

	// dial is the hook the engine gave magicsock for the signaling region, and
	// dialed the URL the last call of it asked for.
	dial   func(context.Context, string) (net.Conn, error)
	dialed string

	exploreRef
	returned error // what the last event's call returned
}

// exploreRef is the reference's state.
type exploreRef struct {
	closed    bool
	regions   []exploreRegion // the last accepted list
	used      []int           // region IDs in the order the engine first needed them
	static    []netip.AddrPort
	reported  []tailcfg.Endpoint // the last list magicsock reported
	path      netip.AddrPort     // the peer's direct path, if any
	direct    bool               // a direct path was recorded at some time
	rtt       time.Duration
	confirmed bool // the peer's lease still carries its confirmation
}

var errExploreDialed = errors.New("dial recorded")

// world starts an engine as New does, without sockets, holding one leased peer.
func (f *exploreFixture) world(t *testing.T, cfg exploreConfig) *exploreWorld {
	t.Helper()
	// Without a map magicsock drops the home region it is then asked to take.
	f.magic.SetDERPMap(nil)
	f.magic.ForceSetNearestDERP(1)
	f.magic.SetStaticEndpoints(views.Slice[netip.AddrPort]{})
	w := &exploreWorld{f: f, cfg: cfg, exploreRef: exploreRef{confirmed: true}}
	c := Config{PrivateKey: f.private}
	if cfg.stun {
		c.STUNServers = []string{"192.0.2.1:3478"}
	}
	if cfg.signaling {
		c.Signaling = &Signaling{RegionID: exploreSignalingRegion, Dial: func(_ context.Context, url string) (net.Conn, error) {
			w.dialed = url
			return nil, errExploreDialed
		}}
		w.used = []int{exploreSignalingRegion}
	}
	e := newEngineState(c)
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.disco, e.monitor = f.disco, f.monitor
	var opts magicsock.Options
	e.configurePolicy(&opts)
	for _, region := range opts.SignalingRegions {
		w.dial = region.Dial
	}
	e.magic = f.magic
	w.e = e
	if err := e.checkPort(true); err != nil {
		t.Fatal(err)
	}
	lease := f.lease
	e.peers[f.peer.Key] = f.peer.View()
	e.peerConfig[f.peer.Key] = Peer{NodeKey: nodeKey(f.peer.Key), DiscoKey: discoKey(f.peer.DiscoKey), Expires: f.expires, Confirmation: &lease}
	e.discovery[f.peer.Key] = directDiscovery{first: f.first}
	if err := e.SetRegions(nil); err != nil {
		t.Fatal(err)
	}
	exploreSignaled(e.endpointChanged)
	if _, ok := f.fixed[cfg]; !ok {
		f.fixed[cfg] = f.engine.encode(e, exploreUnchanged, true)
	}
	return w
}

// exploreEffects is what a step shows besides the state it leaves.
type exploreEffects struct {
	registration bool // RegistrationChanged received a value
	lease        bool // the expiry loop was woken
	network      bool // the connections opened before the step were left
	rebound      bool // and they were told of a rebind
	epoch        bool // the peer's path got a new epoch
}

type exploreEvent struct {
	name string
	// run calls the engine, moves the reference on and returns the effects the
	// step must have, or how the call answered wrongly.
	run func(*exploreWorld) (exploreEffects, error)
}

func exploreRegionEvent(name string, refused bool, list ...exploreRegion) exploreEvent {
	return exploreEvent{name, func(w *exploreWorld) (exploreEffects, error) {
		given := make([]protocol.Region, len(list))
		for i, r := range list {
			given[i] = r.Region
		}
		err := w.e.SetRegions(given)
		w.returned = err
		switch {
		case refused:
			// The list is checked before the closed state is read.
			if err == nil || errors.Is(err, net.ErrClosed) {
				return exploreEffects{}, fmt.Errorf("SetRegions(%v) = %v, want the list refused", given, err)
			}
		case w.closed:
			if !errors.Is(err, net.ErrClosed) {
				return exploreEffects{}, fmt.Errorf("SetRegions on a closed engine = %v, want net.ErrClosed", err)
			}
		case err != nil:
			return exploreEffects{}, fmt.Errorf("SetRegions(%v) = %w", given, err)
		default:
			w.regions = slices.Clone(list)
			for _, r := range list {
				if !slices.Contains(w.used, r.ID) {
					w.used = append(w.used, r.ID)
				}
			}
		}
		clear(given) // the engine keeps its own copy
		return exploreEffects{}, nil
	}}
}

func exploreRegionEvents() []exploreEvent {
	return []exploreEvent{
		exploreRegionEvent("regions-none", false),
		exploreRegionEvent("regions-a", false, exploreRegionA),
		exploreRegionEvent("regions-a-moved", false, exploreRegionAMoved),
		exploreRegionEvent("regions-b", false, exploreRegionB),
		exploreRegionEvent("regions-a-b", false, exploreRegionA, exploreRegionB),
		exploreRegionEvent("regions-refused", true, exploreRegionA, exploreRegionA),
	}
}

func exploreStaticEvent(name string, refused bool, list ...netip.AddrPort) exploreEvent {
	return exploreEvent{name, func(w *exploreWorld) (exploreEffects, error) {
		given := slices.Clone(list)
		err := w.e.SetAdvertisedEndpoints(given)
		w.returned = err
		switch {
		case w.closed:
			if !errors.Is(err, net.ErrClosed) {
				return exploreEffects{}, fmt.Errorf("SetAdvertisedEndpoints on a closed engine = %v, want net.ErrClosed", err)
			}
		case refused:
			if !errors.Is(err, protocol.ErrInvalid) {
				return exploreEffects{}, fmt.Errorf("SetAdvertisedEndpoints(%v) = %v, want protocol.ErrInvalid", given, err)
			}
		case err != nil:
			return exploreEffects{}, fmt.Errorf("SetAdvertisedEndpoints(%v) = %w", given, err)
		default:
			w.static = slices.Clone(list)
		}
		clear(given) // the engine keeps its own copy
		return exploreEffects{}, nil
	}}
}

func exploreStaticEvents() []exploreEvent {
	return []exploreEvent{
		exploreStaticEvent("static-x", false, exploreStaticX),
		exploreStaticEvent("static-y", false, exploreStaticY, exploreStaticX),
		exploreStaticEvent("static-clear", false),
		exploreStaticEvent("static-refused", true, exploreStaticY, netip.MustParseAddrPort("203.0.113.3:0")),
	}
}

// exploreReportEvent is magicsock reporting the endpoints it now has.
func exploreReportEvent(name string, list []tailcfg.Endpoint) exploreEvent {
	return exploreEvent{name, func(w *exploreWorld) (exploreEffects, error) {
		given := slices.Clone(list)
		changed := !slices.Equal(w.reported, list)
		w.e.endpointsUpdated(given)
		w.reported = slices.Clone(list)
		clear(given) // the engine keeps its own copy
		return exploreEffects{registration: changed}, nil
	}}
}

func exploreReportEvents() []exploreEvent {
	endpoint := func(t tailcfg.EndpointType, addr string) tailcfg.Endpoint {
		return tailcfg.Endpoint{Addr: netip.MustParseAddrPort(addr), Type: t}
	}
	// Each list names what Registration prefers last.
	return []exploreEvent{
		exploreReportEvent("report-local", []tailcfg.Endpoint{
			endpoint(tailcfg.EndpointLocal, "[fd00::1]:41641"),
			endpoint(tailcfg.EndpointUnknownType, "192.0.2.9:41641"),
			endpoint(tailcfg.EndpointLocal, "192.0.2.10:41641"),
			endpoint(tailcfg.EndpointSTUN, "[2001:db8::1]:41641"),
			endpoint(tailcfg.EndpointExplicitConf, "198.51.100.2:41641"),
		}),
		exploreReportEvent("report-mapped", []tailcfg.Endpoint{
			endpoint(tailcfg.EndpointLocal, "192.0.2.10:41641"),
			endpoint(tailcfg.EndpointPortmapped, "198.51.100.3:41641"),
			endpoint(tailcfg.EndpointSTUN4LocalPort, "198.51.100.4:41641"),
		}),
	}
}

// rebind is what Rebind does to the reference.
func (w *exploreWorld) rebind() exploreEffects {
	if w.closed {
		return exploreEffects{}
	}
	held := w.path.IsValid()
	w.path, w.rtt, w.confirmed = netip.AddrPort{}, 0, false
	return exploreEffects{registration: true, network: true, rebound: true, epoch: held}
}

func exploreNetworkEvents() []exploreEvent {
	return []exploreEvent{
		{"net-same", func(w *exploreWorld) (exploreEffects, error) {
			w.e.networkChanged(w.f.base, w.f.quiet)
			return exploreEffects{}, nil
		}},
		{"net-other-interface", func(w *exploreWorld) (exploreEffects, error) {
			w.e.networkChanged(w.f.base, w.f.other)
			// Also after Close: this path does not ask whether the engine is closed.
			return exploreEffects{network: true}, nil
		}},
		{"net-default-address", func(w *exploreWorld) (exploreEffects, error) {
			w.e.networkChanged(w.f.base, w.f.moved)
			return w.rebind(), nil
		}},
		{"rebind", func(w *exploreWorld) (exploreEffects, error) {
			w.e.Rebind()
			return w.rebind(), nil
		}},
		// It only asks the monitor to look again, and a static one does not.
		{"network-changed", func(w *exploreWorld) (exploreEffects, error) {
			w.e.NetworkChanged()
			return exploreEffects{}, nil
		}},
	}
}

var explorePong = exploreEvent{"direct-pong", func(w *exploreWorld) (exploreEffects, error) {
	w.e.directPathPublished(w.f.peer.Key, magicsock.DirectPath{Addr: explorePath, Disco: w.f.peer.DiscoKey, ValidUntil: w.f.validUntil, Latency: exploreRTT, Changed: true})
	if w.closed {
		return exploreEffects{}, nil
	}
	first := !w.path.IsValid()
	w.path, w.direct, w.rtt = explorePath, true, exploreRTT
	return exploreEffects{registration: first, lease: first, epoch: first}, nil
}}

var exploreClose = exploreEvent{"close", func(w *exploreWorld) (exploreEffects, error) {
	w.closed = true
	return exploreEffects{}, w.e.Close()
}}

func exploreSignaled(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (w *exploreWorld) epoch() uint64 {
	if pl := w.e.links.peers[w.f.peer.Key]; pl != nil {
		return pl.epoch
	}
	return 0
}

// step runs ev, compares everything it shows with the reference and returns its
// effects.
func (w *exploreWorld) step(ev exploreEvent) (exploreEffects, error) {
	network, rebound, epoch := w.e.network, w.e.rebound, w.epoch()
	want, err := ev.run(w)
	if err != nil {
		return want, err
	}
	got := exploreEffects{exploreSignaled(w.e.endpointChanged), exploreSignaled(w.e.leaseChanged), network.Err() != nil, rebound.Err() != nil, w.epoch() != epoch}
	if got != want {
		return got, fmt.Errorf("effects = %+v, want %+v", got, want)
	}
	return got, w.verifyState()
}

func (w *exploreWorld) verifyState() error {
	if w.e.network.Err() != nil || w.e.rebound.Err() != nil {
		return errors.New("an ended network context was not replaced")
	}
	if got, want := w.f.engine.encode(w.e, exploreUnchanged, true), w.f.fixed[w.cfg]; got != want {
		return fmt.Errorf("a field that no event changes did:\n%q\nwas:\n%q", got, want)
	}
	if err := w.verifyRegions(); err != nil {
		return err
	}
	if got := w.f.magicStatic.AsSlice(); !slices.Equal(got, w.static) {
		return fmt.Errorf("static endpoints = %v, want %v", got, w.static)
	}
	if err := w.verifyPath(); err != nil {
		return err
	}
	return w.verifyRegistration()
}

// exploreOutcome names what a call returned and caused.
func exploreOutcome(returned error, got exploreEffects) string {
	switch {
	case errors.Is(returned, net.ErrClosed):
		return "closed"
	case returned != nil:
		return "refused"
	case got.rebound && got.epoch:
		return "rebind, path dropped"
	case got.rebound:
		return "rebind"
	case got.network:
		return "reconnect"
	case got.lease:
		return "first path"
	case got.registration:
		return "registration"
	default:
		return "quiet"
	}
}

// regionID is the ID magicsock knows a region by: the IDs from 1 belong to the
// STUN servers, and each region takes the next one when first needed.
func (w *exploreWorld) regionID(id int) tailcfg.DERPRegionID {
	stun := 0
	if w.cfg.stun {
		stun = 1
	}
	return tailcfg.DERPRegionID(stun + slices.Index(w.used, id) + 1)
}

func (w *exploreWorld) derpMap() *tailcfg.DERPMap {
	dm := &tailcfg.DERPMap{OmitDefaultRegions: true, Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
	if w.cfg.stun {
		dm.Regions[1] = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "stun-1", Nodes: []*tailcfg.DERPNode{
			{Name: "stun-1", RegionID: 1, HostName: "192.0.2.1", STUNPort: 3478, STUNOnly: true, IPv4: "192.0.2.1", IPv6: "none"},
		}}
	}
	listed := slices.Clone(w.regions)
	if w.cfg.signaling && !slices.ContainsFunc(listed, func(r exploreRegion) bool { return r.ID == exploreSignalingRegion }) {
		listed = append(listed, exploreRegion{Region: protocol.Region{ID: exploreSignalingRegion, Code: "signaling"}, host: "signaling.invalid", port: 443})
	}
	for _, r := range listed {
		id := w.regionID(r.ID)
		dm.Regions[id] = &tailcfg.DERPRegion{RegionID: id, RegionCode: r.Code, NoMeasureNoHome: w.cfg.signaling, Nodes: []*tailcfg.DERPNode{
			{Name: strconv.Itoa(int(id)) + "a", RegionID: id, HostName: r.host, DERPPort: r.port, STUNPort: -1},
		}}
	}
	return dm
}

// exploreUnnamed is dm without the region names, which the engine chooses.
func exploreUnnamed(dm *tailcfg.DERPMap) *tailcfg.DERPMap {
	if dm == nil {
		return nil
	}
	out := *dm
	out.Regions = make(map[tailcfg.DERPRegionID]*tailcfg.DERPRegion, len(dm.Regions))
	for id, r := range dm.Regions {
		unnamed := *r
		unnamed.RegionName = ""
		out.Regions[id] = &unnamed
	}
	return &out
}

func (w *exploreWorld) verifyRegions() error {
	listed := func(a protocol.Region, b exploreRegion) bool { return a == b.Region }
	if !slices.EqualFunc(w.e.regions, w.regions, listed) {
		return fmt.Errorf("regions = %v, want %v", w.e.regions, w.regions)
	}
	ids := map[int]tailcfg.DERPRegionID{}
	for _, id := range w.used {
		ids[id] = w.regionID(id)
	}
	if !maps.Equal(w.e.regionIDs, ids) {
		return fmt.Errorf("region IDs = %v, want %v", w.e.regionIDs, ids)
	}
	if got, want := *w.f.magicDERPMap, w.derpMap(); !reflect.DeepEqual(exploreUnnamed(got), want) {
		return fmt.Errorf("magicsock's map = %s, want %s", exploreDERPMap(got, exploreText[tailcfg.DERPNode]{}), exploreDERPMap(want, exploreText[tailcfg.DERPNode]{}))
	}
	var home tailcfg.DERPRegionID
	if w.cfg.signaling {
		home = w.regionID(exploreSignalingRegion)
	}
	if got := *w.f.magicHome; got != home {
		return fmt.Errorf("magicsock's home region = %d, want %d", got, home)
	}
	if !w.cfg.signaling {
		if w.dial != nil {
			return errors.New("a signaling dial hook without signaling")
		}
		return nil
	}
	url := ""
	for _, r := range w.regions {
		if r.ID == exploreSignalingRegion {
			url = r.URL
		}
	}
	if _, err := w.dial(context.Background(), ""); !errors.Is(err, errExploreDialed) || w.dialed != url {
		return fmt.Errorf("signaling dial asked for %q with %v, want %q", w.dialed, err, url)
	}
	return nil
}

func (w *exploreWorld) verifyPath() error {
	got, held := w.e.paths[w.f.peer.Key]
	want := len(w.e.paths) == 0
	if w.path.IsValid() {
		want = held && len(w.e.paths) == 1 && got.addr == w.path && got.disco == w.f.peer.DiscoKey && got.validUntil == w.f.validUntil && !got.lastPong.IsZero()
	}
	if !want {
		return fmt.Errorf("direct paths = %+v, want %v", w.e.paths, w.path)
	}
	d := w.e.discovery[w.f.peer.Key]
	if !d.first.Equal(w.f.first) || d.direct.IsZero() == w.direct || d.minRTT != w.rtt || d.rttAt.IsValid() != (w.rtt != 0) {
		return fmt.Errorf("discovery = %+v, want direct %t and minimum round trip %v", d, w.direct, w.rtt)
	}
	if got := w.e.peerConfig[w.f.peer.Key].Confirmation != nil; got != w.confirmed {
		return fmt.Errorf("lease confirmation held = %t, want %t", got, w.confirmed)
	}
	if pl := w.e.links.peers[w.f.peer.Key]; w.direct && !w.path.IsValid() && (pl == nil || pl.cause != causeRebind) {
		return fmt.Errorf("link of a path a rebind removed = %+v", pl)
	}
	return nil
}

var exploreSources = map[tailcfg.EndpointType]EndpointSource{
	tailcfg.EndpointLocal: SourceLocal, tailcfg.EndpointSTUN: SourceSTUN, tailcfg.EndpointPortmapped: SourcePortMapped,
	tailcfg.EndpointSTUN4LocalPort: SourceSTUNLocalPort, tailcfg.EndpointExplicitConf: SourceAdvertised,
}

// endpoints is the order Registration and Endpoints must list the last report
// in: observed and configured addresses, then other IPv4, then other IPv6.
func (w *exploreWorld) endpoints() []Endpoint {
	var found, v4, v6 []Endpoint
	for _, ep := range w.reported {
		out := Endpoint{Addr: ep.Addr, Source: exploreSources[ep.Type]}
		switch {
		case ep.Type != tailcfg.EndpointLocal && ep.Type != tailcfg.EndpointUnknownType:
			found = append(found, out)
		case ep.Addr.Addr().Is4():
			v4 = append(v4, out)
		default:
			v6 = append(v6, out)
		}
	}
	return slices.Concat(found, v4, v6)
}

func (w *exploreWorld) verifyRegistration() error {
	listed, listedErr := w.e.Endpoints()
	got, err := w.e.Registration()
	if w.closed {
		if !errors.Is(listedErr, net.ErrClosed) || !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("Endpoints and Registration on a closed engine = %v and %v, want net.ErrClosed", listedErr, err)
		}
		return nil
	}
	if err != nil || listedErr != nil {
		return fmt.Errorf("Endpoints and Registration = %w", errors.Join(listedErr, err))
	}
	endpoints := w.endpoints()
	if !slices.Equal(listed, endpoints) {
		return fmt.Errorf("Endpoints = %v, want %v", listed, endpoints)
	}
	want := protocol.Registration{NodeKey: w.f.public, DiscoKey: discoKey(w.f.disco.key), Endpoints: []netip.AddrPort{}}
	for _, ep := range endpoints {
		want.Endpoints = append(want.Endpoints, ep.Addr)
	}
	if w.path.IsValid() {
		want.Confirmations = []protocol.Confirmation{{Peer: nodeKey(w.f.peer.Key), DiscoKey: discoKey(w.f.peer.DiscoKey), Endpoint: w.path}}
	}
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("Registration = %+v, want %+v", got, want)
	}
	return nil
}

// exploreMagic finds a field of magicsock.Conn that has no accessor. Its type
// is checked, so a change in the fork fails here.
func exploreMagic[T any](t *testing.T, c *magicsock.Conn, name string) *T {
	t.Helper()
	field := reflect.ValueOf(c).Elem().FieldByName(name)
	if !field.IsValid() || field.Type() != reflect.TypeFor[T]() {
		t.Fatalf("magicsock.Conn has no field %s of type %v", name, reflect.TypeFor[T]())
	}
	return (*T)(unsafe.Pointer(field.UnsafeAddr()))
}

// exploreText formats each distinct value once: the search encodes the same few
// values many thousand times. The whole value is the lookup key, so no field of
// it can be left out.
type exploreText[T comparable] map[T]string

func (m exploreText[T]) of(v T) string {
	s, ok := m[v]
	if !ok {
		s = fmt.Sprintf("%+v;", v)
		m[v] = s
	}
	return s
}

func (m exploreText[T]) list(vs []T) string {
	s := strconv.Itoa(len(vs)) + ":"
	for _, v := range vs {
		s += m.of(v)
	}
	return s
}

func exploreDERPMap(dm *tailcfg.DERPMap, nodes exploreText[tailcfg.DERPNode]) string {
	if dm == nil {
		return "none"
	}
	b := strconv.AppendBool(make([]byte, 0, 512), dm.OmitDefaultRegions)
	for _, id := range dm.RegionIDs() {
		r := dm.Regions[id]
		b = strconv.AppendInt(append(b, " ["...), int64(r.RegionID), 10)
		b = strconv.AppendQuote(append(b, ' '), r.RegionCode)
		b = strconv.AppendQuote(append(b, ' '), r.RegionName)
		b = strconv.AppendBool(append(b, ' '), r.NoMeasureNoHome)
		for _, n := range r.Nodes {
			b = append(append(b, ' '), nodes.of(*n)...)
		}
		b = append(b, ']')
	}
	return string(b)
}

// exploreFields says how each field of a struct enters the state key. A nil
// encoder leaves the field out.
type exploreFields[T any] map[string]func(*T) string

// exploreAudit is a struct's fields, every one of them classified.
type exploreAudit[T any] struct {
	names  []string
	fields exploreFields[T]
}

func newExploreAudit[T any](t *testing.T, fields exploreFields[T]) exploreAudit[T] {
	t.Helper()
	typ := reflect.TypeFor[T]()
	a := exploreAudit[T]{fields: fields}
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if _, ok := fields[name]; !ok {
			t.Fatalf("field audit: %s.%s is not classified", typ.Name(), name)
		}
		a.names = append(a.names, name)
	}
	if len(fields) != len(a.names) {
		t.Fatalf("field audit: %s classifies %d fields and has %d", typ.Name(), len(fields), len(a.names))
	}
	return a
}

// encode writes the fields that are in the set names, or with in false those
// that are not.
func (a exploreAudit[T]) encode(v *T, names map[string]bool, in bool) string {
	var b strings.Builder
	for _, name := range a.names {
		if enc := a.fields[name]; enc != nil && names[name] == in {
			b.WriteString(name)
			b.WriteByte('=')
			b.WriteString(enc(v))
			b.WriteByte(';')
		}
	}
	return b.String()
}

func (a exploreAudit[T]) all(v *T) string { return a.encode(v, nil, false) }

// exploreUnchanged names the fields of Engine that no event changes. They stay
// out of the state key, and every step compares them with their first value.
var exploreUnchanged = map[string]bool{
	"config": true, "private": true, "disco": true, "packets": true, "packetsPtr": true, "bus": true, "health": true,
	"monitor": true, "unregister": true, "peers": true, "pongWaits": true, "lastPort": true, "portDriftLogged": true,
	"timerWake": true, "permitEnded": true, "closeErr": true, "transport": true, "listener": true, "protocols": true,
	"peerConns": true, "connCount": true, "handshaking": true, "nextConnID": true, "draining": true, "drainingCh": true, "installed": true,
}

func exploreEnded(ch chan struct{}) string {
	select {
	case <-ch:
		return "closed"
	default:
		return "open"
	}
}

// exploreEngineFields classifies Engine and the structs it keeps the explored
// state in. A time is encoded as set or unset: every deadline outlives the run,
// so two set times have the same future.
func exploreEngineFields(t *testing.T, f *exploreFixture) exploreFields[Engine] {
	t.Helper()
	nodes := exploreText[tailcfg.DERPNode]{}
	regions := exploreText[protocol.Region]{}
	reported := exploreText[tailcfg.Endpoint]{}
	addrs := exploreText[netip.AddrPort]{}
	set := func(at time.Time) string { return strconv.FormatBool(!at.IsZero()) }
	path := newExploreAudit(t, exploreFields[directPath]{
		"addr": func(p *directPath) string { return p.addr.String() },
		"disco": func(p *directPath) string {
			k := discoKey(p.disco)
			return string(k[:])
		},
		"validUntil": func(p *directPath) string { return strconv.FormatBool(!p.validUntil.IsZero()) },
		"lastPong":   func(p *directPath) string { return set(p.lastPong) },
	})
	discovery := newExploreAudit(t, exploreFields[directDiscovery]{
		"first":  func(d *directDiscovery) string { return set(d.first) },
		"direct": func(d *directDiscovery) string { return set(d.direct) },
		"minRTT": func(d *directDiscovery) string { return strconv.FormatInt(int64(d.minRTT), 10) },
		"rttAt":  func(d *directDiscovery) string { return d.rttAt.String() },
	})
	peer := newExploreAudit(t, exploreFields[Peer]{
		"NodeKey":      func(p *Peer) string { return string(p.NodeKey[:]) },
		"DiscoKey":     func(p *Peer) string { return string(p.DiscoKey[:]) },
		"Endpoints":    func(p *Peer) string { return addrs.list(p.Endpoints) },
		"HomeRegion":   func(p *Peer) string { return strconv.Itoa(p.HomeRegion) },
		"Expires":      func(p *Peer) string { return set(p.Expires) },
		"Confirmation": func(p *Peer) string { return strconv.FormatBool(p.Confirmation != nil) },
	})
	link := newExploreAudit(t, exploreFields[peerLink]{
		// An epoch is compared only for equality and a new one is larger than
		// all before it, so its value changes nothing that happens later.
		"epoch":      func(p *peerLink) string { return strconv.FormatBool(p.epoch != 0) },
		"epochStart": func(p *peerLink) string { return set(p.epochStart) },
		"cause":      func(p *peerLink) string { return strconv.Itoa(int(p.cause)) },
		"refused":    func(p *peerLink) string { return strconv.FormatBool(p.refused) },
		"dials":      func(p *peerLink) string { return strconv.Itoa(len(p.dials)) },
	})
	links := newExploreAudit(t, exploreFields[linkState]{
		"next": nil, // the source of epochs, for the reason above
		"peers": func(s *linkState) string {
			out := strconv.Itoa(len(s.peers))
			for _, pl := range s.peers {
				out += "{" + link.all(pl) + "}"
			}
			return out
		},
		"watchers": func(s *linkState) string { return strconv.Itoa(len(s.watchers)) },
	})
	return exploreFields[Engine]{
		"config": func(e *Engine) string {
			signaling := "none"
			if s := e.config.Signaling; s != nil {
				signaling = strconv.Itoa(s.RegionID)
			}
			return signaling + " " + strings.Join(e.config.STUNServers, ",") + " " +
				strconv.Itoa(int(e.config.Port)) + " " + strconv.FormatBool(e.config.StaticNetwork)
		},
		"private": func(e *Engine) string { return e.private.scalar.UntypedHexString() },
		// What the engine handed magicsock. Its other fields do not come back.
		"magic": func(e *Engine) string {
			if e.magic != f.magic {
				return "another socket layer"
			}
			static := addrs.list(f.magicStatic.AsSlice())
			return exploreDERPMap(*f.magicDERPMap, nodes) + " " + strconv.Itoa(int(*f.magicHome)) + " " + static
		},
		"disco": func(e *Engine) string {
			k := discoKey(e.disco.DiscoPublicKey())
			return string(k[:])
		},
		"packets":    func(e *Engine) string { return strconv.FormatBool(e.packets != nil) },
		"packetsPtr": func(e *Engine) string { return strconv.FormatBool(e.packetsPtr.Load() != nil) },
		"bus":        func(e *Engine) string { return strconv.FormatBool(e.bus != nil) },
		"health":     func(e *Engine) string { return strconv.FormatBool(e.health != nil) },
		"monitor": func(e *Engine) string {
			return strconv.FormatUint(uint64(uintptr(unsafe.Pointer(e.monitor))), 16)
		},
		"unregister": func(e *Engine) string { return strconv.FormatBool(e.unregister != nil) },
		"ctx":        func(e *Engine) string { return strconv.FormatBool(e.ctx.Err() != nil) },
		"cancel":     nil, // ends ctx
		"workers":    nil, // no loop runs
		"mu":         nil,
		"applyMu":    nil,
		"peers": func(e *Engine) string {
			out := strconv.Itoa(len(e.peers))
			for k, n := range e.peers {
				node, disco := nodeKey(k), discoKey(n.DiscoKey())
				out += string(node[:]) + string(disco[:])
			}
			return out
		},
		"peerConfig": func(e *Engine) string {
			out := strconv.Itoa(len(e.peerConfig))
			for _, p := range e.peerConfig {
				out += "{" + peer.all(&p) + "}"
			}
			return out
		},
		"paths": func(e *Engine) string {
			out := strconv.Itoa(len(e.paths))
			for _, p := range e.paths {
				out += "{" + path.all(&p) + "}"
			}
			return out
		},
		"discovery": func(e *Engine) string {
			out := strconv.Itoa(len(e.discovery))
			for _, d := range e.discovery {
				out += "{" + discovery.all(&d) + "}"
			}
			return out
		},
		"links":     func(e *Engine) string { return links.all(&e.links) },
		"pongWaits": func(e *Engine) string { return strconv.Itoa(len(e.pongWaits)) },
		"regions":   func(e *Engine) string { return regions.list(e.regions) },
		"regionIDs": func(e *Engine) string { return fmt.Sprint(e.regionIDs) },
		// Each step takes what the channels hold.
		"endpointChanged": func(e *Engine) string { return strconv.Itoa(len(e.endpointChanged)) },
		"leaseChanged":    func(e *Engine) string { return strconv.Itoa(len(e.leaseChanged)) },
		"endpoints":       func(e *Engine) string { return reported.list(e.endpoints) },
		"lastPort":        func(e *Engine) string { return strconv.Itoa(int(e.lastPort)) },
		"portDriftLogged": func(e *Engine) string { return strconv.FormatBool(e.portDriftLogged) },
		"timerWake":       func(e *Engine) string { return strconv.FormatBool(e.timerWake != nil) },
		"permitEnded":     func(e *Engine) string { return strconv.FormatBool(e.permitEnded.Load()) },
		"once":            nil, // Close alone uses it, and sets closed
		"closed":          func(e *Engine) string { return strconv.FormatBool(e.closed) },
		"closeErr":        func(e *Engine) string { return fmt.Sprint(e.closeErr) },
		"transport":       func(e *Engine) string { return strconv.FormatBool(e.transport != nil) },
		"listener":        func(e *Engine) string { return strconv.FormatBool(e.listener != nil) },
		"protocols":       func(e *Engine) string { return strconv.Itoa(len(e.protocols)) },
		"peerConns":       func(e *Engine) string { return strconv.Itoa(len(e.peerConns)) },
		"connCount":       func(e *Engine) string { return strconv.Itoa(e.connCount) },
		"handshaking":     func(e *Engine) string { return strconv.Itoa(len(e.handshaking)) },
		"nextConnID":      func(e *Engine) string { return strconv.FormatUint(uint64(e.nextConnID), 10) },
		"draining":        func(e *Engine) string { return strconv.FormatBool(e.draining) },
		"drainingCh":      func(e *Engine) string { return exploreEnded(e.drainingCh) },
		// Only whether a network context has ended is ever read, and a step
		// fails if it leaves an ended one in place.
		"network":       func(e *Engine) string { return strconv.FormatBool(e.network.Err() != nil) },
		"endNetwork":    nil, // ends network
		"rebound":       func(e *Engine) string { return strconv.FormatBool(e.rebound.Err() != nil) },
		"endRebound":    nil, // ends rebound
		"drained":       func(e *Engine) string { return exploreEnded(e.drained) },
		"drainedClosed": func(e *Engine) string { return strconv.FormatBool(e.drainedClosed) },
		"handlers":      nil, // no handler runs
		// Only coordination clients write it, and no event here is one.
		"installed": func(e *Engine) string { return strconv.FormatUint(e.installed.Number, 10) },
	}
}

// exploreStep is what two histories with one key must agree on for an event.
// Every event is a call that can be made in any state, so every history allows
// every event.
type exploreStep struct {
	returned string // the error the call returned
	effects  exploreEffects
	ref      exploreRef
	to       int // the state of the key left, -1 for one never visited
}

// explore visits every state the events reach, breadth first, so a failure
// names a shortest history. A state is reached again by replaying its history
// on a new engine. Afterwards every other history that reached a known state is
// extended by each event and must give the step the first one gave: a field
// left out of the key, or simplified in it, that matters shows there. Last,
// every outcome named for an event must have happened.
func (f *exploreFixture) explore(t *testing.T, cfg exploreConfig, events []exploreEvent, outcomes map[string][]string) {
	t.Helper()
	type node struct {
		history []byte
		steps   []exploreStep
	}
	type arrival struct {
		history []byte
		node    int
	}
	names := func(history []byte) string {
		var out []string
		for _, i := range history {
			out = append(out, events[i].name)
		}
		return strings.Join(out, " ")
	}
	happened := map[string]bool{}
	// after replays history, runs event i and returns the step, without its
	// state, and the key it leaves.
	after := func(history []byte, i int) (exploreStep, string) {
		w := f.world(t, cfg)
		for _, earlier := range history {
			if _, err := events[earlier].run(w); err != nil {
				t.Fatalf("%v, after: %s", err, names(history))
			}
			exploreSignaled(w.e.endpointChanged)
			exploreSignaled(w.e.leaseChanged)
		}
		w.returned = nil
		got, err := w.step(events[i])
		if err != nil {
			t.Fatalf("%v, after: %s %s", err, names(history), events[i].name)
		}
		happened[events[i].name+": "+exploreOutcome(w.returned, got)] = true
		step := exploreStep{effects: got, ref: w.exploreRef}
		if w.returned != nil {
			step.returned = w.returned.Error()
		}
		return step, f.engine.encode(w.e, exploreUnchanged, false)
	}

	nodes := []*node{{}}
	seen := map[string]int{f.engine.encode(f.world(t, cfg).e, exploreUnchanged, false): 0}
	var arrivals []arrival
	for n := 0; n < len(nodes); n++ {
		from := nodes[n]
		for i := range events {
			step, k := after(from.history, i)
			history := append(slices.Clone(from.history), byte(i))
			to, ok := seen[k]
			if ok {
				arrivals = append(arrivals, arrival{history, to})
			} else {
				to = len(nodes)
				seen[k] = to
				nodes = append(nodes, &node{history: history})
			}
			step.to = to
			from.steps = append(from.steps, step)
		}
		if len(nodes) > 20000 {
			t.Fatalf("over 20000 states: a field in the key grows without bound, as in %s", names(from.history))
		}
	}
	compared := 0
	for _, a := range arrivals {
		for i := range events {
			got, k := after(a.history, i)
			to, ok := seen[k]
			if !ok {
				to = -1
			}
			got.to = to
			if want := nodes[a.node].steps[i]; !reflect.DeepEqual(got, want) {
				t.Fatalf("merge check: two histories with one key differ after %s: %q and %q: %+v and %+v",
					events[i].name, names(nodes[a.node].history), names(a.history), want, got)
			}
			compared++
		}
	}
	if compared == 0 {
		t.Fatal("merge check: no merge was compared")
	}
	for _, ev := range events {
		if len(outcomes[ev.name]) == 0 {
			t.Errorf("event %s has no outcome named for it", ev.name)
		}
	}
	for name, list := range outcomes {
		for _, outcome := range list {
			if !happened[name+": "+outcome] {
				t.Errorf("never happened: %s: %s", name, outcome)
			}
		}
	}
	t.Logf("fixpoint: states=%d transitions=%d merge-checked=%d compared=%d", len(nodes), len(nodes)*len(events), len(arrivals), compared)
}
