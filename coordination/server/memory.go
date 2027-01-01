package server

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

type storedConfirmation struct {
	value   protocol.Confirmation
	expires time.Time
}
type storedHostOwner struct {
	owner       HostOwner
	retainUntil time.Time
}
type memoryStore struct {
	mu sync.Mutex
	// +checklocks:mu
	devices map[DeviceRef]Device
	// +checklocks:mu
	byNode map[protocol.NodeKey]DeviceRef
	// +checklocks:mu
	accounts map[AccountID]map[DeviceRef]struct{}
	// +checklocks:mu
	hosts map[string]HostEntry
	// +checklocks:mu
	confirmations map[DeviceRef]map[string]storedConfirmation
	// Every listed host and stored confirmation has its label's record in owners.
	// +checklocks:mu
	owners map[string]storedHostOwner
	// +checklocks:mu
	ownersSwept time.Time
}

// NewMemoryStore returns an empty concurrency-safe store with atomic indices.
// Stored slices and registrations never alias values supplied or returned.
func NewMemoryStore() Store {
	return &memoryStore{devices: make(map[DeviceRef]Device), byNode: make(map[protocol.NodeKey]DeviceRef), accounts: make(map[AccountID]map[DeviceRef]struct{}), hosts: make(map[string]HostEntry), confirmations: make(map[DeviceRef]map[string]storedConfirmation), owners: make(map[string]storedHostOwner)}
}

func cloneRegistration(r protocol.Registration) protocol.Registration {
	r.Endpoints = slices.Clone(r.Endpoints)
	r.Confirmations = slices.Clone(r.Confirmations)
	return r
}
func cloneDevice(d Device, now time.Time) Device {
	d.Policy = slices.Clone(d.Policy)
	if d.Registration != nil && now.Before(d.PresenceExpires) {
		r := cloneRegistration(*d.Registration)
		d.Registration = &r
	} else {
		d.Registration = nil
	}
	return d
}
func cloneHost(h HostEntry) HostEntry { h.Endpoints = slices.Clone(h.Endpoints); return h }

// hostHolds reports whether a live host holds k. The caller holds mu.
//
// +checklocks:m.mu
func (m *memoryStore) hostHolds(k protocol.NodeKey, now time.Time) bool {
	for _, h := range m.hosts {
		if h.NodeKey == k && now.Before(h.PresenceExpires) {
			return true
		}
	}
	return false
}

// +checklocks:m.mu
func (m *memoryStore) deleteDevice(ref DeviceRef) {
	if d, ok := m.devices[ref]; ok {
		if m.byNode[d.NodeKey] == ref {
			delete(m.byNode, d.NodeKey)
		}
	}
	delete(m.devices, ref)
	delete(m.confirmations, ref)
	delete(m.accounts[ref.Account], ref)
	if len(m.accounts[ref.Account]) == 0 {
		delete(m.accounts, ref.Account)
	}
}
func (m *memoryStore) PutDeviceReplacing(ctx context.Context, d Device, replacing []byte, maxPerAccount int, now time.Time) (protocol.NodeKey, error) {
	if err := ctx.Err(); err != nil {
		return protocol.NodeKey{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hostHolds(d.NodeKey, now) {
		return protocol.NodeKey{}, ErrNodeKeyConflict
	}
	if ref, ok := m.byNode[d.NodeKey]; ok && ref != d.Ref {
		if held, exists := m.devices[ref]; exists && now.Before(held.LeaseExpires) {
			return protocol.NodeKey{}, ErrNodeKeyConflict
		}
		m.deleteDevice(ref)
	}
	// The same account index drives both admission and enumeration.
	for ref := range m.accounts[d.Ref.Account] {
		if !now.Before(m.devices[ref].LeaseExpires) {
			m.deleteDevice(ref)
		}
	}
	old, exists := m.devices[d.Ref]
	if !exists && len(m.accounts[d.Ref.Account]) >= maxPerAccount {
		return protocol.NodeKey{}, ErrDeviceLimit
	}
	var displaced protocol.NodeKey
	if exists && old.NodeKey != d.NodeKey {
		displaced = old.NodeKey
		if len(replacing) > 0 {
			d.Policy = replacing
		}
		m.deleteDevice(d.Ref)
	} else if exists {
		d.Registration = old.Registration
		d.PresenceExpires = old.PresenceExpires
	}
	d = cloneDevice(d, now)
	if m.accounts[d.Ref.Account] == nil {
		m.accounts[d.Ref.Account] = make(map[DeviceRef]struct{})
	}
	m.devices[d.Ref] = d
	m.byNode[d.NodeKey] = d.Ref
	m.accounts[d.Ref.Account][d.Ref] = struct{}{}
	return displaced, nil
}
func (m *memoryStore) Device(ctx context.Context, ref DeviceRef, now time.Time) (Device, error) {
	if err := ctx.Err(); err != nil {
		return Device{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) {
		return Device{}, ErrNotFound
	}
	return cloneDevice(d, now), nil
}
func (m *memoryStore) DeviceByNodeKey(ctx context.Context, k protocol.NodeKey, now time.Time) (Device, error) {
	if err := ctx.Err(); err != nil {
		return Device{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ref, ok := m.byNode[k]
	if !ok {
		return Device{}, ErrNotFound
	}
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) {
		return Device{}, ErrNotFound
	}
	return cloneDevice(d, now), nil
}
func (m *memoryStore) ListDevices(ctx context.Context, account AccountID, now time.Time) ([]Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]Device, 0, len(m.accounts[account]))
	for ref := range m.accounts[account] {
		d := m.devices[ref]
		if now.Before(d.LeaseExpires) {
			result = append(result, cloneDevice(d, now))
		}
	}
	slices.SortFunc(result, func(a, b Device) int { return strings.Compare(string(a.Ref.Device), string(b.Ref.Device)) })
	return result, nil
}
func (m *memoryStore) DeleteDeviceIf(ctx context.Context, ref DeviceRef, nodeKey protocol.NodeKey, policy []byte, now time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) || d.NodeKey != nodeKey || !bytes.Equal(d.Policy, policy) {
		return false, nil
	}
	m.deleteDevice(ref)
	return true, nil
}
func (m *memoryStore) PutRegistration(ctx context.Context, ref DeviceRef, reg protocol.Registration, presenceExpires, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) || d.NodeKey != reg.NodeKey {
		return ErrNotFound
	}
	reg = cloneRegistration(reg)
	d.Registration = &reg
	d.PresenceExpires = presenceExpires
	m.devices[ref] = d
	return nil
}

// retainAfter is when an owner record may be forgotten after a write at now of
// something that expires at deadline.
func retainAfter(deadline, now time.Time) time.Time {
	if deadline.Before(now) {
		deadline = now
	}
	return deadline.Add(HostOwnerRetention)
}

// ownerAt returns label's owner record, forgetting it first when its retention
// has passed at now. The caller holds mu.
//
// +checklocks:m.mu
func (m *memoryStore) ownerAt(label string, now time.Time) (storedHostOwner, bool) {
	rec, ok := m.owners[label]
	if ok && !now.Before(rec.retainUntil) {
		delete(m.owners, label)
		m.deleteHost(label)
		return storedHostOwner{}, false
	}
	return rec, ok
}

// ownedBy returns label's owner record if owner holds it at now. The caller
// holds mu.
//
// +checklocks:m.mu
func (m *memoryStore) ownedBy(label string, owner HostOwner, now time.Time) (storedHostOwner, error) {
	rec, ok := m.ownerAt(label, now)
	switch {
	case owner == "":
		return rec, ErrStaleHost
	case !ok:
		return rec, ErrHostUnclaimed
	case rec.owner != owner:
		return rec, ErrStaleHost
	}
	return rec, nil
}

// sweepOwners forgets every owner record whose retention has passed, so a label
// that is never used again does not stay. It runs at most once in a quarter of
// HostOwnerRetention of now. The caller holds mu.
//
// +checklocks:m.mu
func (m *memoryStore) sweepOwners(now time.Time) {
	if now.Before(m.ownersSwept.Add(HostOwnerRetention / 4)) {
		return
	}
	m.ownersSwept = now
	for label, rec := range m.owners {
		if !now.Before(rec.retainUntil) {
			delete(m.owners, label)
			delete(m.hosts, label)
		}
	}
	// One pass over the confirmations, however many labels went.
	for ref, cs := range m.confirmations {
		maps.DeleteFunc(cs, func(label string, _ storedConfirmation) bool {
			_, held := m.owners[label] // +checklocksignore: DeleteFunc calls this at once, under m.mu
			return !held
		})
		if len(cs) == 0 {
			delete(m.confirmations, ref)
		}
	}
}

// listHost stores the live h and takes its key from the device and from every
// other label. A label whose host is live is released with its entry. A lapsed
// entry goes alone, so that no read at an earlier time lists the key twice. The
// caller holds mu.
//
// +checklocks:m.mu
func (m *memoryStore) listHost(h HostEntry, now time.Time) {
	if ref, ok := m.byNode[h.NodeKey]; ok {
		m.deleteDevice(ref)
	}
	for label, old := range m.hosts {
		if label == h.Label || old.NodeKey != h.NodeKey {
			continue
		}
		if now.Before(old.PresenceExpires) {
			m.release(label, m.owners[label])
		} else {
			delete(m.hosts, label)
		}
	}
	m.hosts[h.Label] = cloneHost(h)
}

// release removes label's entry and confirmations and gives its record an owner
// that no host holds, with the same retention. The caller holds mu.
//
// +checklocks:m.mu
func (m *memoryStore) release(label string, rec storedHostOwner) {
	m.deleteHost(label)
	rec.owner = NewHostOwner()
	m.owners[label] = rec
}
func (m *memoryStore) HostOwner(ctx context.Context, label string, now time.Time) (HostOwner, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepOwners(now)
	rec, _ := m.ownerAt(label, now)
	return rec.owner, nil
}
func (m *memoryStore) ClaimHost(ctx context.Context, h HostEntry, prev, owner HostOwner, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if owner == "" {
		return ErrStaleHost
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepOwners(now)
	rec, _ := m.ownerAt(h.Label, now)
	if rec.owner == owner {
		return nil
	}
	if rec.owner != prev {
		return ErrStaleHost
	}
	m.deleteHost(h.Label)
	m.owners[h.Label] = storedHostOwner{owner, retainAfter(h.PresenceExpires, now)}
	if now.Before(h.PresenceExpires) {
		m.listHost(h, now)
	}
	return nil
}
func (m *memoryStore) PutHost(ctx context.Context, h HostEntry, owner HostOwner, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepOwners(now)
	rec, err := m.ownedBy(h.Label, owner, now)
	if err != nil {
		return err
	}
	if retain := retainAfter(h.PresenceExpires, now); retain.After(rec.retainUntil) {
		rec.retainUntil = retain
		m.owners[h.Label] = rec
	}
	if !now.Before(h.PresenceExpires) {
		delete(m.hosts, h.Label)
		return nil
	}
	m.listHost(h, now)
	return nil
}
func (m *memoryStore) DeleteHost(ctx context.Context, label string, owner HostOwner) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.owners[label]
	if !ok || rec.owner != owner {
		return ErrStaleHost
	}
	m.release(label, rec)
	return nil
}

// deleteHost removes label's entry and confirmations. m.mu is held.
//
// +checklocks:m.mu
func (m *memoryStore) deleteHost(label string) {
	delete(m.hosts, label)
	for _, cs := range m.confirmations {
		delete(cs, label)
	}
}
func (m *memoryStore) Hosts(ctx context.Context, now time.Time) ([]HostEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepOwners(now)
	result := make([]HostEntry, 0, len(m.hosts))
	for _, h := range m.hosts {
		if now.Before(h.PresenceExpires) {
			result = append(result, cloneHost(h))
		}
	}
	slices.SortFunc(result, func(a, b HostEntry) int { return strings.Compare(a.Label, b.Label) })
	return result, nil
}
func (m *memoryStore) PutConfirmation(ctx context.Context, label string, owner HostOwner, ref DeviceRef, c *protocol.Confirmation, expires, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.ownedBy(label, owner, now)
	if err != nil {
		return err
	}
	if c == nil || !now.Before(expires) {
		delete(m.confirmations[ref], label)
		return nil
	}
	if m.confirmations[ref] == nil {
		m.confirmations[ref] = make(map[string]storedConfirmation)
	}
	m.confirmations[ref][label] = storedConfirmation{*c, expires}
	if retain := retainAfter(expires, now); retain.After(rec.retainUntil) {
		rec.retainUntil = retain
		m.owners[label] = rec
	}
	return nil
}
func (m *memoryStore) Confirmations(ctx context.Context, ref DeviceRef, now time.Time) (map[string]protocol.Confirmation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make(map[string]protocol.Confirmation)
	for label, c := range m.confirmations[ref] {
		if now.Before(c.expires) {
			result[label] = c.value
		}
	}
	return result, nil
}
