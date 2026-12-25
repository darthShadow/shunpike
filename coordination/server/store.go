// Package server provides coordination storage, enrollment and peer discovery.
package server

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// AccountID identifies the caller's account namespace.
type AccountID string

// DeviceID identifies one enrollment within an account.
type DeviceID string

// DeviceRef identifies an enrollment across accounts.
type DeviceRef struct {
	Account AccountID
	Device  DeviceID
}

// Principal is a credential verified by the caller, valid until Expires.
type Principal struct {
	Ref     DeviceRef
	NodeKey protocol.NodeKey
	Expires time.Time
}

// Device holds an enrollment lease and its independently expiring presence.
type Device struct {
	Ref             DeviceRef
	NodeKey         protocol.NodeKey
	Policy          []byte
	LeaseExpires    time.Time
	Registration    *protocol.Registration
	PresenceExpires time.Time
}

// HostEntry describes one host until PresenceExpires.
type HostEntry struct {
	Label           string
	NodeKey         protocol.NodeKey
	DiscoKey        protocol.DiscoKey
	Endpoints       []netip.AddrPort
	Origin          string
	PresenceExpires time.Time
}

// Store operations are atomic and return caller-owned values. Expiry at now is
// absent. Device leases and registration presence have independent deadlines.
//
// A live host outranks every device for its node key. A host is live while now is
// before its PresenceExpires and it is not deleted. PutDeviceReplacing under a
// live host's key fails with ErrNodeKeyConflict, and PutHost with a live host
// removes the device that holds its key. The two are serialized against each
// other for one key, also in a store that keeps hosts and devices apart: the
// later one sees the earlier. So the host holds a key claimed by both at once,
// whichever write applies first. Deleting a host or changing its key releases its
// old key.
type Store interface {
	// PutDeviceReplacing writes d, enforcing the live account cap and global
	// node-key uniqueness. It returns ErrNodeKeyConflict, writing nothing, when
	// another live enrollment holds d.NodeKey, or when a live host does, for a new
	// entry, a renewal and a key change alike. A write that changes ref's key
	// changes the key index and clears registration; one that keeps the key keeps
	// the registration and its presence deadline. It returns the node key the
	// write displaced, read in the same atomic step, or the zero key when ref had
	// no live entry or kept its key.
	// When the write displaces a key and replacing is non-empty, the store keeps
	// replacing instead of d.Policy in that step, so the entry never stands with a
	// policy chosen for the key it displaced.
	PutDeviceReplacing(ctx context.Context, d Device, replacing []byte, maxPerAccount int, now time.Time) (displaced protocol.NodeKey, err error)
	// Device returns ErrNotFound for a missing or expired lease.
	Device(ctx context.Context, ref DeviceRef, now time.Time) (Device, error)
	// DeviceByNodeKey resolves an unexpired lease or returns ErrNotFound.
	DeviceByNodeKey(ctx context.Context, k protocol.NodeKey, now time.Time) (Device, error)
	// ListDevices returns live leases sorted by Ref.Device, empty when none.
	ListDevices(ctx context.Context, account AccountID, now time.Time) ([]Device, error)
	// DeleteDeviceIf removes ref's live entry, its indices and its confirmations
	// only while the entry holds nodeKey and, byte for byte, policy. It reports
	// whether it removed one.
	DeleteDeviceIf(ctx context.Context, ref DeviceRef, nodeKey protocol.NodeKey, policy []byte, now time.Time) (removed bool, err error)
	// PutRegistration returns ErrNotFound unless ref has a live lease with the
	// same node key.
	PutRegistration(ctx context.Context, ref DeviceRef, reg protocol.Registration, presenceExpires, now time.Time) error
	// PutHost stores a host until its presence deadline. When that deadline is
	// after now, the same atomic step removes the enrollment that holds h.NodeKey,
	// whatever its account, with its indices, registration and confirmations, and
	// every other label's host entry that holds h.NodeKey, with its
	// confirmations, and the write succeeds. So a live host key has one label and
	// the last write wins. Other enrollments and hosts stay.
	PutHost(ctx context.Context, h HostEntry, now time.Time) error
	// DeleteHost removes the host and its confirmations.
	DeleteHost(ctx context.Context, label string) error
	// Hosts returns live hosts sorted by label.
	Hosts(ctx context.Context, now time.Time) ([]HostEntry, error)
	// PutConfirmation stores a host's confirmation until expires; nil deletes it.
	PutConfirmation(ctx context.Context, hostLabel string, ref DeviceRef, c *protocol.Confirmation, expires, now time.Time) error
	// Confirmations returns live confirmations indexed by host label.
	Confirmations(ctx context.Context, ref DeviceRef, now time.Time) (map[string]protocol.Confirmation, error)
}

var (
	// ErrNotFound means the requested entry is absent or expired.
	ErrNotFound = errors.New("coordination entry not found")
	// ErrDeviceLimit means the account has reached its live enrollment cap.
	ErrDeviceLimit = errors.New("device limit reached")
	// ErrNodeKeyConflict means another live enrollment or a live host holds the node key.
	ErrNodeKeyConflict = errors.New("node key already enrolled")
	// ErrUnauthorized means the principal does not hold a live enrollment.
	ErrUnauthorized = errors.New("unauthorized principal")
	// ErrUnavailable means storage cannot currently evaluate the operation.
	ErrUnavailable = errors.New("coordination store unavailable")
)
