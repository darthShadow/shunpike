package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
)

// renewalReadTimeout bounds the store read that confirms a renewal's entry.
const renewalReadTimeout = 2 * time.Second

// refLock serializes one device's store write and its local eviction.
type refLock struct {
	held chan struct{} // holds one token while a caller owns the device
	// users carries no lock mark: the checker cannot name Coordination.refMu from
	// a refLock.
	users int // callers waiting or holding; guarded by Coordination.refMu
}

// lockRef waits for ref's lock, or for ctx to end, and returns the function that
// releases it. A canceled ctx never takes the lock.
func (c *Coordination) lockRef(ctx context.Context, ref server.DeviceRef) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.refMu.Lock()
	l := c.refs[ref]
	if l == nil {
		l = &refLock{held: make(chan struct{}, 1)}
		c.refs[ref] = l
	}
	l.users++
	c.refMu.Unlock()
	release := func() {
		c.refMu.Lock()
		l.users--
		if l.users == 0 {
			delete(c.refs, ref)
		}
		c.refMu.Unlock()
	}
	select {
	case l.held <- struct{}{}:
		return func() {
			<-l.held
			release()
		}, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// cachedKeys returns the node keys this process's directory holds for ref, other
// than keep.
func (c *Coordination) cachedKeys(ref server.DeviceRef, keep protocol.NodeKey) []protocol.NodeKey {
	var keys []protocol.NodeKey
	for _, e := range c.dir.Devices() {
		if e.Ref == ref && e.NodeKey != keep {
			keys = append(keys, e.NodeKey)
		}
	}
	return keys
}

// evict removes each key from this process: from the directory, from the
// attached Host's peers and from the signaling streams. It runs under the global
// mutation lock, which the Host's peer sync shares, so an older snapshot of the
// directory cannot put an evicted key back. Directory.Invalidate also makes a
// directory read in flight for the key read again. A zero key is skipped.
func (c *Coordination) evict(keys ...protocol.NodeKey) {
	keys = slices.DeleteFunc(slices.Clone(keys), protocol.NodeKey.IsZero)
	slices.SortFunc(keys, func(a, b protocol.NodeKey) int { return bytes.Compare(a[:], b[:]) })
	keys = slices.Compact(keys)
	if len(keys) == 0 {
		return
	}
	c.lockMutation()
	defer c.unlockMutation()
	for _, k := range keys {
		c.dir.Invalidate(k)
	}
	if a := c.currentHost(); a != nil {
		a.sink.applyPeers(c.dir.Devices())
	}
	if c.region != nil {
		for _, k := range keys {
			c.region.Disconnect(k)
		}
	}
}

// dropDevice removes what this process shows for ref after a store write that may
// have removed or replaced it: every key held for ref and every key of also. A
// read in flight that returns ref reads again. The attached Host's peers follow
// even when no key is known, and the revocation sweep wakes to close the stream of
// a key that is not.
func (c *Coordination) dropDevice(ref server.DeviceRef, also ...protocol.NodeKey) {
	c.dir.Recheck(ref)
	keys := append(c.cachedKeys(ref, protocol.NodeKey{}), also...)
	c.evict(keys...)
	if len(keys) == 0 {
		c.syncHost()
	}
	signal(c.sweepWake)
}

// followRenewal brings the entry held for ref under k to the policy and lease
// Enroll wrote. It reads k only when the held entry has another policy or lasts
// past the lease. A reload that leaves such an entry as it was either failed or
// found that another replica wrote the same rights back; one more store read
// tells which, and unless the store holds them k is evicted until its next
// registration or lookup. In every case the attached Host's peers follow before
// it returns.
func (c *Coordination) followRenewal(ctx context.Context, ref server.DeviceRef, k protocol.NodeKey, policy []byte, leaseExpires time.Time) {
	before, ok := c.held(ref, k)
	if ok && (!bytes.Equal(before.Policy, policy) || before.Expires.After(leaseExpires)) {
		c.dir.Reload(ctx, k)
		after, ok := c.held(ref, k)
		if ok && bytes.Equal(after.Policy, before.Policy) && after.Expires.Equal(before.Expires) && !c.storeHolds(ctx, after) {
			c.evict(k)
			return
		}
	}
	c.syncHost()
}

// storeHolds reports whether the store has e's device, rights and deadline now.
func (c *Coordination) storeHolds(ctx context.Context, e server.PeerEntry) bool {
	sctx, cancel := context.WithTimeout(ctx, renewalReadTimeout)
	defer cancel()
	d, err := c.store.DeviceByNodeKey(sctx, e.NodeKey, c.now())
	if err != nil || d.Ref != e.Ref || !bytes.Equal(d.Policy, e.Policy) {
		return false
	}
	until := d.LeaseExpires
	if d.PresenceExpires.Before(until) {
		until = d.PresenceExpires
	}
	return until.Equal(e.Expires)
}

// held returns this process's directory entry for ref under k.
func (c *Coordination) held(ref server.DeviceRef, k protocol.NodeKey) (server.PeerEntry, bool) {
	for _, e := range c.dir.Devices() {
		if e.Ref == ref && e.NodeKey == k {
			return e, true
		}
	}
	return server.PeerEntry{}, false
}

// evictDisplaced drops what this process holds for a device that a host write
// under k removed from the store: a cached device or miss, a device or miss from
// a read in flight, and the device streams. A cached host stays. A Host calls it
// after each write of its entry that the store acknowledges, and with nothing to
// drop it closes no stream and reads no store. The Host's peer sync never
// installs the Host's own key, so no peers change here.
func (c *Coordination) evictDisplaced(k protocol.NodeKey) {
	if c.dir.InvalidateNonHost(k) && c.region != nil {
		c.region.Disconnect(k)
	}
}

// Enroll writes ref's lease through Server.Enroll and evicts the key it
// displaced, and every other key this process holds for ref, from the local
// directory, the attached Host's peers and the signaling region. When it renews k
// with another policy or a shorter lease, the directory and the attached Host's
// peers have the new one before Enroll returns. If the read that brings it fails,
// Enroll evicts k and still returns success; the device comes back at its next
// registration or lookup. When k moved to ref from another device, this process
// shows ref's entry or none under it, never that device's.
//
// A store error evicts every key held for ref and returns the error; the write
// may have applied, and a caller that needs it gone calls WithdrawIf with the
// bytes it wrote. An argument refused before any store call (wrapping
// protocol.ErrInvalid) evicts nothing.
//
// Enroll takes ref's lock, so one device's writes and evictions run one at a time
// in this process. The wait honors ctx, the store write is bounded to 10 s and
// each of the at most two reads after it to 2 s.
func (c *Coordination) Enroll(ctx context.Context, ref server.DeviceRef, k protocol.NodeKey, policy, replacing []byte, leaseExpires time.Time) (displaced protocol.NodeKey, err error) {
	unlock, err := c.lockRef(ctx, ref)
	if err != nil {
		return protocol.NodeKey{}, fmt.Errorf("enroll device: wait for the device: %w", err)
	}
	defer unlock()
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	displaced, err = c.srv.Enroll(sctx, ref, k, policy, replacing, leaseExpires)
	if err != nil {
		if !errors.Is(err, protocol.ErrInvalid) {
			c.dropDevice(ref)
		}
		return protocol.NodeKey{}, err
	}
	c.dir.Recheck(ref)
	keys := c.cachedKeys(ref, k)
	if displaced != k {
		keys = append(keys, displaced)
	}
	c.evict(keys...)
	written := policy
	if !displaced.IsZero() && len(replacing) > 0 {
		written = replacing
	}
	// With nothing held for ref under k, what the directory has under it, or is
	// reading, can be the device k moved from. The key's streams stay: each frame
	// is checked against the entry then held.
	if _, ok := c.held(ref, k); !ok {
		c.dir.Invalidate(k)
	}
	c.followRenewal(ctx, ref, k, written, leaseExpires)
	return displaced, nil
}

// Withdraw removes ref's entry through Server.Withdraw and evicts every key it
// read and every key this process holds for ref. Once it returns success, this
// process does not show the removed enrollment again until a later Enroll, and
// the attached Host's peers have followed. The stream of a key this process did
// not know forwards nothing and closes at the next revocation sweep, which
// Withdraw wakes. A store error evicts the same keys, then returns the error; an
// entry that keeps changing past 3 attempts returns an error wrapping
// server.ErrUnavailable.
//
// Withdraw takes ref's lock and bounds its store calls as Enroll does.
func (c *Coordination) Withdraw(ctx context.Context, ref server.DeviceRef) error {
	unlock, err := c.lockRef(ctx, ref)
	if err != nil {
		return fmt.Errorf("withdraw device: wait for the device: %w", err)
	}
	defer unlock()
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	read, err := c.srv.Withdraw(sctx, ref)
	c.dropDevice(ref, read...)
	return err
}

// WithdrawIf removes ref's entry only while it holds k and policy, and evicts
// k when it removed one. A store error evicts k, then returns the error. When
// nothing is removed and no error occurs, k is not evicted, as it may hold a
// newer policy: reads returning ref retry within their deadline and a refresh
// already holding its entry rereads the key. It takes ref's lock and bounds its
// store call as Enroll does.
func (c *Coordination) WithdrawIf(ctx context.Context, ref server.DeviceRef, k protocol.NodeKey, policy []byte) (bool, error) {
	unlock, err := c.lockRef(ctx, ref)
	if err != nil {
		return false, fmt.Errorf("withdraw device: wait for the device: %w", err)
	}
	defer unlock()
	sctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	removed, err := c.srv.WithdrawIf(sctx, ref, k, policy)
	c.dir.Recheck(ref)
	switch {
	case err != nil:
		c.evict(k)
		return false, err
	case removed:
		c.evict(k)
	}
	return removed, nil
}
