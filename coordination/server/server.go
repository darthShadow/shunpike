package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// The defaults of Options.
const (
	defaultMaxDevicesPerAccount  = 32
	defaultPresenceTTL           = 90 * time.Second
	defaultNetmapRefreshInterval = 30 * time.Second
	defaultLeaseDuration         = 90 * time.Second
	defaultHoldTimeout           = 25 * time.Second
	defaultReconcileInterval     = 5 * time.Second
)

// Options configures storage, regions and independent lease/presence deadlines.
// Zero durations select the documented defaults; Clock nil uses time.Now.
// Logger nil discards logs. MaxDevicesPerAccount zero selects 32.
// HoldTimeout must stay below protocol.NetmapRequestTimeout, and LeaseDuration,
// in the whole seconds a netmap carries, must be more than twice HoldTimeout plus
// one second. New does not check PresenceTTL against RefreshInterval: leave
// margin above RefreshInterval (30 s by default), or healthy devices expire
// between registration refreshes.
type Options struct {
	Store                Store
	Regions              []protocol.Region
	Clock                func() time.Time
	Logger               *slog.Logger
	MaxDevicesPerAccount int
	PresenceTTL          time.Duration
	RefreshInterval      time.Duration
	LeaseDuration        time.Duration
	HoldTimeout          time.Duration
	ReconcileInterval    time.Duration
}

type netmapWaiters struct {
	changed chan struct{}
	readers int
}

// Server coordinates enrolled devices and live hosts over a shared Store.
// Run observes external host writes; Wake and WakeAll support external notices.
type Server struct {
	o              Options
	mu             sync.Mutex
	waiters        map[DeviceRef]*netmapWaiters
	confirmationMu sync.Mutex
}

// New validates options without reading the store. Missing storage, invalid
// durations, holds reaching the client timeout, leases of twice the hold plus one
// second or less and regions an engine refuses are refused: a negative ID, and a
// URL that is not HTTPS or carries user information or a fragment.
func New(o Options) (*Server, error) {
	if o.Store == nil {
		return nil, fmt.Errorf("%w: missing store", protocol.ErrInvalid)
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.MaxDevicesPerAccount == 0 {
		o.MaxDevicesPerAccount = defaultMaxDevicesPerAccount
	}
	if o.PresenceTTL == 0 {
		o.PresenceTTL = defaultPresenceTTL
	}
	if o.RefreshInterval == 0 {
		o.RefreshInterval = defaultNetmapRefreshInterval
	}
	if o.LeaseDuration == 0 {
		o.LeaseDuration = defaultLeaseDuration
	}
	if o.HoldTimeout == 0 {
		o.HoldTimeout = defaultHoldTimeout
	}
	if o.ReconcileInterval == 0 {
		o.ReconcileInterval = defaultReconcileInterval
	}
	if o.MaxDevicesPerAccount < 1 || o.PresenceTTL < 0 || o.RefreshInterval < 0 || o.LeaseDuration < 0 || o.HoldTimeout < 0 || o.HoldTimeout >= protocol.NetmapRequestTimeout || o.ReconcileInterval < 0 {
		return nil, fmt.Errorf("%w: coordination option bounds", protocol.ErrInvalid)
	}
	o.Regions = slices.Clone(o.Regions)
	if err := (protocol.Netmap{LeaseSeconds: int(o.LeaseDuration / time.Second), RefreshSeconds: int(o.RefreshInterval / time.Second), Regions: o.Regions}).Validate(); err != nil {
		return nil, err
	}
	// A lease runs from the start of the netmap request whose answer renews it. When
	// nothing changes, that answer takes a hold, the client waits one second before
	// it asks again, and the next answer, which renews the lease, takes another.
	if o.LeaseDuration.Truncate(time.Second) <= 2*o.HoldTimeout+time.Second {
		return nil, fmt.Errorf("%w: lease %s is not more than twice the hold %s plus 1s", protocol.ErrInvalid, o.LeaseDuration.Truncate(time.Second), o.HoldTimeout)
	}
	// The wire check accepts these; an engine does not.
	for _, r := range o.Regions {
		u, err := url.Parse(r.URL)
		if err != nil || r.ID < 0 || u.User != nil || u.Fragment != "" {
			return nil, fmt.Errorf("%w: region %d needs a nonnegative ID and a URL without user information or fragment", protocol.ErrInvalid, r.ID)
		}
	}
	return &Server{o: o, waiters: make(map[DeviceRef]*netmapWaiters)}, nil
}

// Enroll atomically reserves a live device lease and opaque policy, storing
// replacing instead when the write displaces another key. It returns the
// displaced key, or the zero key, and wakes ref's held netmaps. A store admission
// error returns the zero key; a k that another enrollment or a live host holds is
// ErrNodeKeyConflict. Callers separately disconnect the displaced key's
// region connections and remove it from their engine.
func (s *Server) Enroll(ctx context.Context, ref DeviceRef, k protocol.NodeKey, policy, replacing []byte, leaseExpires time.Time) (protocol.NodeKey, error) {
	now := s.o.Clock()
	if ref.Account == "" || ref.Device == "" || k.IsZero() || !now.Before(leaseExpires) {
		return protocol.NodeKey{}, fmt.Errorf("%w: enrollment identity or deadline", protocol.ErrInvalid)
	}
	displaced, err := s.o.Store.PutDeviceReplacing(ctx, Device{Ref: ref, NodeKey: k, Policy: policy, LeaseExpires: leaseExpires}, replacing, s.o.MaxDevicesPerAccount, now)
	if err != nil {
		return protocol.NodeKey{}, fmt.Errorf("enroll device: %w", err)
	}
	s.Wake(ref)
	return displaced, nil
}

// maxWithdrawAttempts bounds Withdraw's read-then-delete loop under concurrent writers.
const maxWithdrawAttempts = 3

// Withdraw removes ref's entry whatever it holds. It reads the entry and deletes
// it only while unchanged, reading again when a concurrent write changed it, up
// to 3 attempts. It returns every distinct node key it read, so the caller can
// evict each; a missing entry returns none. On an error it still returns the
// keys read so far. An entry that keeps changing returns an error wrapping
// ErrUnavailable. It wakes ref's held netmaps when it removed an entry. Callers
// separately disconnect region connections and remove the keys from their engine.
func (s *Server) Withdraw(ctx context.Context, ref DeviceRef) ([]protocol.NodeKey, error) {
	var read []protocol.NodeKey
	for range maxWithdrawAttempts {
		now := s.o.Clock()
		d, err := s.o.Store.Device(ctx, ref, now)
		if errors.Is(err, ErrNotFound) {
			return read, nil
		}
		if err != nil {
			return read, fmt.Errorf("withdraw device: %w", err)
		}
		if !slices.Contains(read, d.NodeKey) {
			read = append(read, d.NodeKey)
		}
		removed, err := s.o.Store.DeleteDeviceIf(ctx, ref, d.NodeKey, d.Policy, now)
		if err != nil {
			return read, fmt.Errorf("withdraw device: %w", err)
		}
		if removed {
			s.Wake(ref)
			return read, nil
		}
	}
	return read, fmt.Errorf("withdraw device: entry changed during %d attempts: %w", maxWithdrawAttempts, ErrUnavailable)
}

// WithdrawIf removes ref's entry only while it holds k and policy, and wakes
// ref's held netmaps when it removed one.
func (s *Server) WithdrawIf(ctx context.Context, ref DeviceRef, k protocol.NodeKey, policy []byte) (bool, error) {
	removed, err := s.o.Store.DeleteDeviceIf(ctx, ref, k, policy, s.o.Clock())
	if err != nil {
		return false, fmt.Errorf("withdraw device: %w", err)
	}
	if removed {
		s.Wake(ref)
	}
	return removed, nil
}

// Authorize requires a live credential and matching live enrollment. Missing
// enrollment returns ErrUnauthorized; storage outages remain storage errors.
func (s *Server) Authorize(ctx context.Context, p Principal) (Device, error) {
	now := s.o.Clock()
	if !now.Before(p.Expires) {
		return Device{}, ErrUnauthorized
	}
	d, err := s.o.Store.Device(ctx, p.Ref, now)
	if errors.Is(err, ErrNotFound) {
		return Device{}, ErrUnauthorized
	}
	if err != nil {
		return Device{}, fmt.Errorf("authorize device: %w", err)
	}
	if d.NodeKey != p.NodeKey || !now.Before(d.LeaseExpires) {
		return Device{}, ErrUnauthorized
	}
	return d, nil
}

// Register validates the body and principal identity, then stores independent
// presence for PresenceTTL. It never creates an enrollment and wakes this device.
func (s *Server) Register(ctx context.Context, p Principal, reg protocol.Registration) error {
	if err := reg.Validate(); err != nil {
		return err
	}
	if _, err := s.Authorize(ctx, p); err != nil {
		return err
	}
	if reg.NodeKey != p.NodeKey {
		return ErrUnauthorized
	}
	now := s.o.Clock()
	err := s.o.Store.PutRegistration(ctx, p.Ref, reg, now.Add(s.o.PresenceTTL), now)
	if errors.Is(err, ErrNotFound) {
		return ErrUnauthorized
	}
	if err != nil {
		return fmt.Errorf("register device: %w", err)
	}
	s.Wake(p.Ref)
	return nil
}

func (s *Server) watch(ref DeviceRef) (<-chan struct{}, func()) {
	s.mu.Lock()
	w := s.waiters[ref]
	if w == nil {
		w = &netmapWaiters{changed: make(chan struct{})}
		s.waiters[ref] = w
	}
	w.readers++
	ch := w.changed
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.readers--
		if w.readers == 0 {
			delete(s.waiters, ref)
		}
	}
}
func (s *Server) view(ctx context.Context, p Principal) (protocol.Netmap, error) {
	d, err := s.Authorize(ctx, p)
	if err != nil {
		return protocol.Netmap{}, err
	}
	now := s.o.Clock()
	hosts, err := s.o.Store.Hosts(ctx, now)
	if err != nil {
		return protocol.Netmap{}, fmt.Errorf("read hosts: %w", err)
	}
	cs, err := s.o.Store.Confirmations(ctx, p.Ref, now)
	if err != nil {
		return protocol.Netmap{}, fmt.Errorf("read confirmations: %w", err)
	}
	m := protocol.Netmap{LeaseSeconds: int(s.o.LeaseDuration / time.Second), RefreshSeconds: int(s.o.RefreshInterval / time.Second), Regions: slices.Clone(s.o.Regions), Hosts: make([]protocol.Host, 0, len(hosts))}
	home := 0
	if len(m.Regions) > 0 {
		home = m.Regions[0].ID
	}
	for _, h := range hosts {
		ph := protocol.Host{Label: h.Label, NodeKey: h.NodeKey, DiscoKey: h.DiscoKey, Endpoints: slices.Clone(h.Endpoints), HomeRegion: home, Origin: h.Origin}
		if c, ok := cs[h.Label]; ok && d.Registration != nil && c.Peer == d.NodeKey && c.DiscoKey == d.Registration.DiscoKey {
			ph.Confirmation = &c
		}
		m.Hosts = append(m.Hosts, ph)
	}
	m.Version = protocol.NetmapVersion(m)
	return m, nil
}

// Netmap returns only live hosts, regions and timing hints. An empty or different
// version returns immediately. An equal version holds until a wake, HoldTimeout, or
// cancellation, then reauthorizes and reads the current view.
func (s *Server) Netmap(ctx context.Context, p Principal, sinceVersion string) (protocol.Netmap, error) {
	changed, unwatch := s.watch(p.Ref)
	defer unwatch()
	m, err := s.view(ctx, p)
	if err != nil {
		return protocol.Netmap{}, err
	}
	if sinceVersion == "" || m.Version != sinceVersion {
		return m, nil
	}
	timer := time.NewTimer(s.o.HoldTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return protocol.Netmap{}, ctx.Err()
	case <-changed:
	case <-timer.C:
	}
	return s.view(ctx, p)
}

// PutHost validates and renews a host's presence for PresenceTTL. It wakes all held
// netmaps only when the stored host is new or its node key, disco key, endpoints
// or origin differ, or another label holds its node key; an unchanged entry renews
// presence without a wake. The caller publishes the host again on change and
// refresh.
//
// A live host key has one label: the write removes another label's entry for
// h.NodeKey ([Store]). A warning is logged when the read before the write shows
// that label. A replaced host that still runs takes the key back at its next
// write.
//
// The write removes a device enrolled under h.NodeKey ([Store]). Register and
// Netmap then return ErrUnauthorized for it, and it cannot enroll the key again
// while the host is live. A caller with its own Directory and signaling region
// applies the write to both: [Directory.InvalidateNonHost], then a disconnect of
// the key's region connections. A Directory refresh drops the cached device
// later, but closes no stream.
func (s *Server) PutHost(ctx context.Context, h HostEntry) error {
	home := 0
	if len(s.o.Regions) > 0 {
		home = s.o.Regions[0].ID
	}
	m := protocol.Netmap{LeaseSeconds: int(s.o.LeaseDuration / time.Second), RefreshSeconds: int(s.o.RefreshInterval / time.Second), Regions: s.o.Regions, Hosts: []protocol.Host{{Label: h.Label, NodeKey: h.NodeKey, DiscoKey: h.DiscoKey, Endpoints: h.Endpoints, HomeRegion: home, Origin: h.Origin}}}
	if err := m.Validate(); err != nil {
		return err
	}
	now := s.o.Clock()
	hosts, err := s.o.Store.Hosts(ctx, now)
	if err != nil {
		return fmt.Errorf("read hosts: %w", err)
	}
	unchanged := slices.ContainsFunc(hosts, func(old HostEntry) bool {
		return old.Label == h.Label && old.NodeKey == h.NodeKey && old.DiscoKey == h.DiscoKey && old.Origin == h.Origin && slices.Equal(old.Endpoints, h.Endpoints)
	})
	if i := slices.IndexFunc(hosts, func(old HostEntry) bool { return old.Label != h.Label && old.NodeKey == h.NodeKey }); i >= 0 {
		s.o.Logger.WarnContext(ctx, "host key moves to another label", slog.String("label", h.Label), slog.String("replaced", hosts[i].Label))
		unchanged = false
	}
	h.PresenceExpires = now.Add(s.o.PresenceTTL)
	if err := s.o.Store.PutHost(ctx, h, now); err != nil {
		return fmt.Errorf("put host: %w", err)
	}
	if !unchanged {
		s.WakeAll()
	}
	return nil
}

// DeleteHost removes a host and wakes all held netmaps after storage succeeds.
func (s *Server) DeleteHost(ctx context.Context, label string) error {
	if err := s.o.Store.DeleteHost(ctx, label); err != nil {
		return fmt.Errorf("delete host: %w", err)
	}
	s.WakeAll()
	return nil
}

// SetConfirmation stores a host's confirmation of c.Peer until now + PresenceTTL.
// Equal live identity renews its deadline without a wake or version change.
// Invalid c returns an error wrapping protocol.ErrInvalid before store access or wake.
func (s *Server) SetConfirmation(ctx context.Context, hostLabel string, c protocol.Confirmation) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.confirmationMu.Lock()
	defer s.confirmationMu.Unlock()
	now := s.o.Clock()
	d, err := s.o.Store.DeviceByNodeKey(ctx, c.Peer, now)
	if err != nil {
		return fmt.Errorf("confirmation device: %w", err)
	}
	cs, err := s.o.Store.Confirmations(ctx, d.Ref, now)
	if err != nil {
		return fmt.Errorf("read confirmation: %w", err)
	}
	old, exists := cs[hostLabel]
	if err := s.o.Store.PutConfirmation(ctx, hostLabel, d.Ref, &c, now.Add(s.o.PresenceTTL), now); err != nil {
		return fmt.Errorf("store confirmation: %w", err)
	}
	if !exists || old != c {
		s.Wake(d.Ref)
	}
	return nil
}

// ClearConfirmation removes this host's confirmation and wakes the device.
// A missing device returns ErrNotFound; no enrollment is recreated.
func (s *Server) ClearConfirmation(ctx context.Context, hostLabel string, device protocol.NodeKey) error {
	s.confirmationMu.Lock()
	defer s.confirmationMu.Unlock()
	now := s.o.Clock()
	d, err := s.o.Store.DeviceByNodeKey(ctx, device, now)
	if err != nil {
		return fmt.Errorf("confirmation device: %w", err)
	}
	if err := s.o.Store.PutConfirmation(ctx, hostLabel, d.Ref, nil, time.Time{}, now); err != nil {
		return fmt.Errorf("clear confirmation: %w", err)
	}
	s.Wake(d.Ref)
	return nil
}

// Wake releases all currently held netmaps for ref; it records no future event.
func (s *Server) Wake(ref DeviceRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w := s.waiters[ref]; w != nil {
		close(w.changed)
		w.changed = make(chan struct{})
	}
}

// WakeAll releases every currently held netmap, including external-store writes.
func (s *Server) WakeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.waiters {
		close(w.changed)
		w.changed = make(chan struct{})
	}
}

func (s *Server) hostVersion(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, storeReadTimeout)
	defer cancel()
	hosts, err := s.o.Store.Hosts(ctx, s.o.Clock())
	if err != nil {
		return "", err
	}
	m := protocol.Netmap{}
	for _, h := range hosts {
		m.Hosts = append(m.Hosts, protocol.Host{Label: h.Label, NodeKey: h.NodeKey, DiscoKey: h.DiscoKey, Endpoints: h.Endpoints, Origin: h.Origin})
	}
	return protocol.NetmapVersion(m), nil
}

// Run rereads the host view every ReconcileInterval and wakes held netmaps on changes.
// Each read has a 2-second timeout, so one that hangs does not stop later reads
// when the store honors its context. Store outages retain the last version for
// comparison. Cancellation returns nil.
func (s *Server) Run(ctx context.Context) error {
	version, err := s.hostVersion(ctx)
	if err != nil {
		s.o.Logger.WarnContext(ctx, "read host view", slog.Any("error", err))
	}
	ticker := time.NewTicker(s.o.ReconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			next, err := s.hostVersion(ctx)
			if err != nil {
				s.o.Logger.WarnContext(ctx, "reconcile host view", slog.Any("error", err))
				continue
			}
			if next != version {
				version = next
				s.WakeAll()
			}
		}
	}
}
