// Package server provides coordination storage, enrollment and peer discovery.
package server

import (
	"context"
	"crypto/rand"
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

// HostOwner identifies one host's ownership claim on a label.
// Callers mint a fresh non-empty value once per host start with NewHostOwner.
type HostOwner string

// HostOwnerRetention is how long a store retains a label's owner or tombstone
// record after its last stored host presence or confirmation deadline passes
// (or after a write with an already-expired deadline). Once now reaches or
// passes that retention deadline with no live host entry or live confirmation,
// the store forgets the record so idle or ephemeral labels cannot accumulate
// without bound.
const HostOwnerRetention = time.Hour

// NewHostOwner returns a cryptographically random non-empty HostOwner.
func NewHostOwner() HostOwner { return HostOwner(rand.Text()) }

// Store operations are atomic and return caller-owned values. Expiry at now is
// absent. Device leases and registration presence have independent deadlines.
//
// When several processes write one store, its author picks one clock for the
// owner record's deadline and uses it for setting and judging alike. Either the
// store's own clock decides, and the caller's now only turns a deadline into a
// lifetime; or the callers' clocks decide, and the author makes sure that they
// never differ by anything near HostOwnerRetention. A caller whose clock runs
// ahead by more than that reads a live owner as absent, and could claim a label
// that is in use. A store on its own clock runs the conformance suite with that
// clock set to each call's now.
//
// Host writes are fenced by owner. Each label has one owner record, and only its
// current owner changes the label's host entry, confirmations or record. A claim,
// a delete and the loss of the label's key to another label change the owner.
// Once ClaimHost or DeleteHost returns, Hosts and Confirmations return nothing
// that an earlier owner wrote. A store can meet this by keeping the owner with
// each entry and confirmation and returning only those of the current one, which
// leaves removing the rest as later cleanup. Such a store keeps three rules:
//   - A read takes the owner record and what it returns in one atomic step.
//   - A write, and a check of which host holds a node key, ignores what an
//     earlier owner left.
//   - Cleanup removes an item only if the step that removes it also sees that the
//     item holds the old owner, or that the label still holds the released value
//     that the cleanup follows, which no host owns. Without that check it can
//     remove what a later owner wrote.
//
// A store whose writes run beside each other keeps these rules:
//   - A write locks the label's owner record before it reads it. ClaimHost alone
//     creates an absent record, in that locking step, so two claims of an unused
//     label meet on one row or key. A blank record reads as "".
//   - A write that changed nothing, such as a delete that finds no row, says
//     nothing about the owner. The write compares the owner itself.
//   - A released owner value is random, as NewHostOwner returns it. A counter can
//     repeat a value after the store restarts.
//   - A write that takes several locks takes its node key's first, then the
//     labels' in one fixed order, and then reads again which labels hold the key.
//     A renewal that holds its label and waits for the key would otherwise
//     deadlock with a claim of that key that waits for the label.
//   - Claims and writes for one live node key are serialized across all hosts
//     and devices, by a unique constraint on the live key or a lock on it. A
//     lock per label is not enough, because two labels without a record have no
//     common row to lock.
//
// A live host outranks every device for its node key. A host is live while now is
// before its PresenceExpires and it is not deleted. PutDeviceReplacing under a
// live host's key fails with ErrNodeKeyConflict, and ClaimHost or PutHost with a
// live host removes the device that holds its key. A host write and a device
// write are serialized against each other for one key, also in a store that keeps
// hosts and devices apart: the later one sees the earlier. So the host holds a
// key claimed by both at once, whichever write applies first. Deleting a host or
// changing its key releases its old key.
//
// Hosts never returns one node key under two labels, whatever now it is given. So
// a ClaimHost or PutHost with a live host removes every other label's entry under
// its key. A label whose host is still live is released with its confirmations. A
// lapsed entry goes alone, and its label keeps its owner and confirmations.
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
	// HostOwner returns the current opaque HostOwner recorded for label at now, or
	// "" when the store holds no record for label or its owner record has expired
	// (no live host entry or live confirmation and !now.Before(retainUntil)). It
	// never creates an owner record.
	HostOwner(ctx context.Context, label string, now time.Time) (HostOwner, error)
	// ClaimHost atomically claims label for owner and writes h as its first host
	// entry. Any existing owner record whose retainUntil is at or before now (with
	// no live entry or live confirmation) is treated as absent (""):
	//   - If owner is empty, it mutates nothing and returns ErrStaleHost.
	//   - If the label's active recorded owner already equals owner, it mutates
	//     nothing and returns nil (idempotent replay).
	//   - If the label's active recorded owner equals prev ("" matches only an
	//     absent or retention-expired record), it atomically sets the label's owner
	//     to owner, sets retainUntil = max(h.PresenceExpires, now) + HostOwnerRetention,
	//     makes any prior owner's host entry and confirmations invisible to Hosts
	//     and Confirmations, and stores h when now.Before(h.PresenceExpires)
	//     (evicting any device holding h.NodeKey and any other label's entry under
	//     h.NodeKey; a label whose host is live has its owner rotated to a fresh
	//     unheld non-empty value while preserving its retainUntil, and a lapsed
	//     entry goes alone). Claiming with an already-expired h is legal and leaves
	//     no live host entry while allowing confirmations for owner until
	//     retainUntil.
	//   - Otherwise it mutates nothing and returns ErrStaleHost.
	//
	// The store cannot tell a late claim from a new one: it takes any claim whose
	// prev matches what it then records, however long ago the claim was sent and
	// whether or not its caller still waits for it. Such a claim records owner and
	// lists h until h.PresenceExpires, even when h's host has been replaced, has
	// stopped or never started. prev matches again when the owner it names claims
	// the label anew, and "" matches after the store loses or forgets the record.
	ClaimHost(ctx context.Context, h HostEntry, prev, owner HostOwner, now time.Time) error
	// PutHost writes h only while owner is the label's active current owner at now.
	// Empty owner returns ErrStaleHost; an absent or retention-expired label record
	// ("") returns ErrHostUnclaimed; any other mismatch returns ErrStaleHost.
	// Checked before expiry handling. On success, extends retainUntil to at least
	// max(h.PresenceExpires, now) + HostOwnerRetention. When now.Before(h.PresenceExpires),
	// it removes the enrollment that holds h.NodeKey, whatever its account, with
	// its indices, registration and confirmations, and it displaces any other
	// label's live host holding h.NodeKey, with its confirmations, rotating each
	// displaced label's owner to a fresh unheld non-empty value while preserving
	// its retainUntil. It removes another label's lapsed entry under h.NodeKey
	// alone. So a host key has one label and the last write wins. Other
	// enrollments and hosts stay. When h is already expired, the write removes the
	// label's host entry.
	PutHost(ctx context.Context, h HostEntry, owner HostOwner, now time.Time) error
	// DeleteHost removes label's host entry, makes its confirmations invisible,
	// and rotates label's recorded owner to a fresh unheld non-empty value (never
	// "") only while owner is the label's current owner, preserving label's
	// existing retainUntil so DeleteHost needs no now argument and the tombstone
	// expires after HostOwnerRetention past the last stored deadline. Empty or
	// mismatched owner (including an absent record) mutates nothing and returns
	// ErrStaleHost. A record past its retainUntil counts as present here until the
	// store has dropped it, and stays expired for every call that takes now.
	DeleteHost(ctx context.Context, label string, owner HostOwner) error
	// Hosts returns live hosts sorted by label.
	Hosts(ctx context.Context, now time.Time) ([]HostEntry, error)
	// PutConfirmation writes or clears hostLabel's confirmation for ref only while
	// owner is the label's active current owner at now. Empty owner returns
	// ErrStaleHost; an absent or retention-expired label record ("") returns
	// ErrHostUnclaimed; any other mismatch returns ErrStaleHost. Checked for nil
	// and expired writes alike. When c != nil and now.Before(expires), extends
	// retainUntil to at least max(expires, now) + HostOwnerRetention.
	PutConfirmation(ctx context.Context, hostLabel string, owner HostOwner, ref DeviceRef, c *protocol.Confirmation, expires, now time.Time) error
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
	// ErrStaleHost means the supplied HostOwner is empty or does not match the
	// label's recorded owner (another host owns the label, or the label was
	// cleanly deleted or displaced).
	ErrStaleHost = errors.New("stale host owner")
	// ErrHostUnclaimed means the store holds no active owner record for the label
	// (never claimed, all store records were lost, or the record expired after
	// HostOwnerRetention with no live entry).
	ErrHostUnclaimed = errors.New("host label unclaimed")
)
