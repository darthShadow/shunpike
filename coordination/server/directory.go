package server

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

const (
	// storeReadTimeout bounds each store read of a directory and of Server.Run.
	storeReadTimeout = 2 * time.Second

	// The defaults of DirectoryOptions.
	defaultMaxEntries               = 4096
	defaultMissTTL                  = 2 * time.Second
	defaultDirectoryRefreshInterval = 10 * time.Second
)

// DirectoryOptions sets the cache bound, negative-cache lifetime and refresh
// period. Zero selects 4096 entries, 2 s misses and 10 s refresh; nil Clock uses
// time.Now. Nonpositive explicit limits use those defaults as well.
type DirectoryOptions struct {
	MaxEntries      int
	MissTTL         time.Duration
	RefreshInterval time.Duration
	Clock           func() time.Time
}

// PeerEntry is a live device or host view. Device Policy is opaque; hosts have
// nil Policy and a zero Ref. Expires is the earliest lease/presence deadline.
type PeerEntry struct {
	NodeKey   protocol.NodeKey
	Ref       DeviceRef
	IsHost    bool
	DiscoKey  protocol.DiscoKey
	Endpoints []netip.AddrPort
	Policy    []byte
	Expires   time.Time
}

// The fields of cacheEntry and directoryRead carry no lock mark: the checker
// cannot name Directory.mu from them. The marks on Directory.lru, entries and
// pending check those containers, not a value taken from them.
type cacheEntry struct {
	key       protocol.NodeKey
	peer      *PeerEntry
	missUntil time.Time
}

// directoryRead is the one read of a key in flight. Whatever passes it marks it
// to read again, so its answer is never older than one already shown or written.
type directoryRead struct {
	key  protocol.NodeKey
	done chan struct{} // closed once the read has landed or given up
	// again marks a read whose key was invalidated, reloaded or refreshed, or
	// that a refresh pass found in flight.
	again bool
	// recheck names the devices whose answer from this read may predate a write.
	recheck []DeviceRef
}

// Directory keeps a bounded LRU and coalesces asynchronous misses per node key.
// Call Run to refresh held entries; Lookup and Devices also reject local expiry.
// Changed has one reader and coalesces unread notifications.
type Directory struct {
	st Store
	o  DirectoryOptions
	mu sync.Mutex
	// +checklocks:mu
	lru list.List
	// +checklocks:mu
	entries map[protocol.NodeKey]*list.Element
	// +checklocks:mu
	pending map[protocol.NodeKey]*directoryRead
	changed chan struct{}
}

// NewDirectory constructs an empty cache. Lookup performs no synchronous store
// I/O.
func NewDirectory(st Store, o DirectoryOptions) *Directory {
	if o.MaxEntries <= 0 {
		o.MaxEntries = defaultMaxEntries
	}
	if o.MissTTL <= 0 {
		o.MissTTL = defaultMissTTL
	}
	if o.RefreshInterval <= 0 {
		o.RefreshInterval = defaultDirectoryRefreshInterval
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	return &Directory{st: st, o: o, entries: make(map[protocol.NodeKey]*list.Element), pending: make(map[protocol.NodeKey]*directoryRead), changed: make(chan struct{}, 1)}
}
func clonePeer(p PeerEntry) PeerEntry {
	p.Endpoints = slices.Clone(p.Endpoints)
	p.Policy = slices.Clone(p.Policy)
	return p
}
func devicePeer(d Device, now time.Time) (PeerEntry, bool) {
	if d.Registration == nil || !now.Before(d.LeaseExpires) || !now.Before(d.PresenceExpires) {
		return PeerEntry{}, false
	}
	expiry := d.LeaseExpires
	if d.PresenceExpires.Before(expiry) {
		expiry = d.PresenceExpires
	}
	return PeerEntry{NodeKey: d.NodeKey, Ref: d.Ref, DiscoKey: d.Registration.DiscoKey, Endpoints: slices.Clone(d.Registration.Endpoints), Policy: slices.Clone(d.Policy), Expires: expiry}, true
}
func hostPeer(h HostEntry) PeerEntry {
	return PeerEntry{NodeKey: h.NodeKey, IsHost: true, DiscoKey: h.DiscoKey, Endpoints: slices.Clone(h.Endpoints), Expires: h.PresenceExpires}
}
func (d *Directory) notify() {
	select {
	case d.changed <- struct{}{}:
	default:
	}
}

// +checklocks:d.mu
func (d *Directory) remove(e *list.Element) {
	c := e.Value.(*cacheEntry)
	delete(d.entries, c.key)
	d.lru.Remove(e)
	if c.peer != nil {
		d.notify()
	}
}

// +checklocks:d.mu
func (d *Directory) prune(now time.Time) {
	for _, e := range d.entries {
		c := e.Value.(*cacheEntry)
		if c.peer != nil && !now.Before(c.peer.Expires) || c.peer == nil && !now.Before(c.missUntil) {
			d.remove(e)
		}
	}
}
func peerEqual(a, b PeerEntry) bool {
	return a.NodeKey == b.NodeKey && a.Ref == b.Ref && a.IsHost == b.IsHost && a.DiscoKey == b.DiscoKey && slices.Equal(a.Endpoints, b.Endpoints) && slices.Equal(a.Policy, b.Policy) && a.Expires.Equal(b.Expires)
}

// +checklocks:d.mu
func (d *Directory) put(k protocol.NodeKey, p *PeerEntry, now time.Time) {
	c := &cacheEntry{key: k, missUntil: now.Add(d.o.MissTTL)}
	if p != nil {
		copy := clonePeer(*p)
		c.peer = &copy
	}
	if e := d.entries[k]; e != nil {
		old := e.Value.(*cacheEntry)
		// An equal answer replaces the value too, so a refresh pass that began
		// before it leaves the entry alone.
		e.Value = c
		same := old.peer == nil && c.peer == nil || old.peer != nil && c.peer != nil && peerEqual(*old.peer, *c.peer)
		if !same {
			d.notify()
		}
		return
	}
	d.entries[k] = d.lru.PushFront(c)
	if c.peer != nil {
		d.notify()
	}
	for d.lru.Len() > d.o.MaxEntries {
		d.remove(d.lru.Back())
	}
}

// Lookup returns a caller-owned cache hit. A miss returns false immediately and
// starts at most one store read for k. Absent keys stay negative for MissTTL;
// unavailable storage never creates a positive or negative cache entry.
// A shared read retains the caller's context values but has its own 2-second
// timeout; canceling one caller does not cancel the read for other waiters.
func (d *Directory) Lookup(ctx context.Context, k protocol.NodeKey) (PeerEntry, bool) {
	d.mu.Lock()
	now := d.o.Clock()
	if e := d.entries[k]; e != nil {
		c := e.Value.(*cacheEntry)
		if c.peer != nil && !now.Before(c.peer.Expires) || c.peer == nil && !now.Before(c.missUntil) {
			d.remove(e)
		}
	}
	if e := d.entries[k]; e != nil {
		d.lru.MoveToFront(e)
		c := e.Value.(*cacheEntry)
		if c.peer != nil {
			p := clonePeer(*c.peer)
			d.mu.Unlock()
			return p, true
		}
		d.mu.Unlock()
		return PeerEntry{}, false
	}
	if d.pending[k] == nil && ctx.Err() == nil {
		d.start(ctx, k)
	}
	d.mu.Unlock()
	return PeerEntry{}, false
}

// start begins the read of k. It keeps ctx's values and has one timeout of its
// own for every time it reads. d.mu is held and no read of k is in flight.
//
// +checklocks:d.mu
func (d *Directory) start(ctx context.Context, k protocol.NodeKey) *directoryRead {
	r := &directoryRead{key: k, done: make(chan struct{})}
	d.pending[k] = r
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeReadTimeout)
	go func() {
		defer cancel()
		d.load(readCtx, r)
	}()
	return r
}

// LookupWait returns the entry for k after waiting for the one coalesced read
// that Lookup started or joined. It leaves Changed to its single reader and
// never retries an unavailable read. A cache hit returns at once. It returns
// ErrUnauthorized for a key the store does not hold, ErrUnavailable when the
// read did not finish or failed, and the context's error when ctx ends first.
func (d *Directory) LookupWait(ctx context.Context, k protocol.NodeKey) (PeerEntry, error) {
	if p, ok := d.Lookup(ctx, k); ok {
		return p, nil
	}
	d.mu.Lock()
	if read := d.pending[k]; read != nil {
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return PeerEntry{}, ctx.Err()
		case <-read.done:
		}
		d.mu.Lock()
	}
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return PeerEntry{}, err
	}
	// A shared read can finish at the deadline before ctx.Err is published.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return PeerEntry{}, context.DeadlineExceeded
	}
	now := d.o.Clock()
	if e := d.entries[k]; e != nil {
		entry := e.Value.(*cacheEntry)
		if entry.peer != nil && now.Before(entry.peer.Expires) {
			d.lru.MoveToFront(e)
			return clonePeer(*entry.peer), nil
		}
		if entry.peer == nil && now.Before(entry.missUntil) {
			return PeerEntry{}, ErrUnauthorized
		}
	}
	return PeerEntry{}, ErrUnavailable
}

func (d *Directory) read(ctx context.Context, k protocol.NodeKey, now time.Time) (PeerEntry, bool, error) {
	device, err := d.st.DeviceByNodeKey(ctx, k, now)
	if err == nil {
		p, ok := devicePeer(device, now)
		return p, ok, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return PeerEntry{}, false, err
	}
	hosts, err := d.st.Hosts(ctx, now)
	if err != nil {
		return PeerEntry{}, false, err
	}
	for _, h := range hosts {
		if h.NodeKey == k && now.Before(h.PresenceExpires) {
			return hostPeer(h), true, nil
		}
	}
	return PeerEntry{}, false, nil
}
func (d *Directory) load(ctx context.Context, r *directoryRead) {
	for {
		p, ok, err := d.read(ctx, r.key, d.o.Clock())
		if d.land(ctx, r, p, ok, err) {
			return
		}
	}
}

// land ends r with one answer of the store. It returns false when the answer was
// passed in flight and r has time to read again. A passed or failed answer
// leaves the cache as it is.
func (d *Directory) land(ctx context.Context, r *directoryRead, p PeerEntry, ok bool, err error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	stale := r.again || err == nil && ok && !p.IsHost && slices.Contains(r.recheck, p.Ref)
	if stale && ctx.Err() == nil {
		r.again, r.recheck = false, nil
		return false
	}
	delete(d.pending, r.key)
	defer close(r.done)
	if stale || err != nil {
		return true
	}
	now := d.o.Clock()
	if ok && now.Before(p.Expires) {
		d.put(r.key, &p, now)
	} else {
		d.put(r.key, nil, now)
	}
	return true
}

// Invalidate removes a cached key. A read of k in flight reads again within its
// own timeout, so what it returned before this call reaches neither the cache
// nor a waiting LookupWait. Removing a peer fires Changed.
func (d *Directory) Invalidate(k protocol.NodeKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r := d.pending[k]; r != nil {
		r.again = true
	}
	if e := d.entries[k]; e != nil {
		d.remove(e)
	}
}

// InvalidateNonHost is for a caller that has just written a live host under k,
// which removes any device from that key ([Store]). It drops a cached device or
// miss and keeps a cached host. A read of k in flight reads again within its own
// timeout, so what it returned before the write reaches neither the cache nor a
// waiting LookupWait. The method reads no store itself. It reports whether it
// dropped an entry or found a read in flight. Removing a peer fires Changed.
func (d *Directory) InvalidateNonHost(k protocol.NodeKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	acted := false
	if r := d.pending[k]; r != nil {
		r.again = true
		acted = true
	}
	if e := d.entries[k]; e != nil {
		if c := e.Value.(*cacheEntry); c.peer == nil || !c.peer.IsHost {
			d.remove(e)
			acted = true
		}
	}
	return acted
}

// Recheck is for a caller that has just changed ref in the store. Each read in
// flight that returns a device of ref reads again, and a refresh pass that is
// already running does not apply its own answer to the entries held for ref; it
// reads their keys again. Recheck drops no entry and reads no store. A caller
// that must remove what is held at once then reads Devices and calls Invalidate
// for each key of ref that must go.
func (d *Directory) Recheck(ref DeviceRef) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range d.pending {
		r.recheck = append(r.recheck, ref)
	}
	for _, e := range d.entries {
		if c := e.Value.(*cacheEntry); c.peer != nil && !c.peer.IsHost && c.peer.Ref == ref {
			held := *c
			e.Value = &held // a running refresh pass tells this from a new answer by the shared peer
		}
	}
}

// Reload reads k from the store and replaces its cached entry in place. The old
// entry stays visible until the read lands, and Changed fires only when the new
// entry differs. A failed read keeps the old entry. A read of k already in
// flight is joined and reads again. The read has its own 2-second timeout;
// Reload returns when it lands or when ctx ends. Use Invalidate to drop a key.
func (d *Directory) Reload(ctx context.Context, k protocol.NodeKey) {
	d.mu.Lock()
	r := d.readAgain(ctx, k)
	d.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-r.done:
	}
}

// readAgain makes the read of k in flight read again, or starts one. d.mu is held.
//
// +checklocks:d.mu
func (d *Directory) readAgain(ctx context.Context, k protocol.NodeKey) *directoryRead {
	r := d.pending[k]
	if r == nil {
		return d.start(ctx, k)
	}
	r.again = true
	return r
}

// Devices returns copies of held live device entries, sorted by node key.
// Expired entries are removed and fire Changed, including during a store outage.
func (d *Directory) Devices() []PeerEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.prune(d.o.Clock())
	result := make([]PeerEntry, 0, len(d.entries))
	for _, e := range d.entries {
		c := e.Value.(*cacheEntry)
		if c.peer != nil && !c.peer.IsHost {
			result = append(result, clonePeer(*c.peer))
		}
	}
	slices.SortFunc(result, func(a, b PeerEntry) int { return slices.Compare(a.NodeKey[:], b.NodeKey[:]) })
	return result
}

// Changed returns the capacity-1 channel for add, removal, disco key, endpoint,
// policy and expiry changes. Notifications never block and unread events coalesce.
func (d *Directory) Changed() <-chan struct{} { return d.changed }

type accountBatch struct {
	devices map[protocol.NodeKey]Device
	err     error
}

// refresh is one pass over the held entries. The peers its successful reads
// leave, once the reads it waits for have landed, are no older than its start.
func (d *Directory) refresh(ctx context.Context) {
	d.mu.Lock()
	// A read in flight may hold an answer from before this pass.
	var reads []*directoryRead
	for _, r := range d.pending {
		r.again = true
		reads = append(reads, r)
	}
	held := make(map[protocol.NodeKey]*cacheEntry, len(d.entries))
	accounts := make(map[AccountID]accountBatch)
	needHosts := false
	for k, e := range d.entries {
		c := e.Value.(*cacheEntry)
		held[k] = c
		if c.peer != nil && !c.peer.IsHost {
			accounts[c.peer.Ref.Account] = accountBatch{}
		} else {
			needHosts = true
		}
	}
	d.mu.Unlock()
	now := d.o.Clock()
	// One account read refreshes all held devices belonging to that account.
	for account := range accounts {
		readCtx, cancel := context.WithTimeout(ctx, storeReadTimeout)
		ds, err := d.st.ListDevices(readCtx, account, now)
		cancel()
		batch := accountBatch{devices: make(map[protocol.NodeKey]Device, len(ds)), err: err}
		for _, device := range ds {
			batch.devices[device.NodeKey] = device
		}
		accounts[account] = batch
	}
	var hosts []HostEntry
	var hostsErr error
	if needHosts {
		readCtx, cancel := context.WithTimeout(ctx, storeReadTimeout)
		hosts, hostsErr = d.st.Hosts(readCtx, now)
		cancel()
	}
	byHost := make(map[protocol.NodeKey]HostEntry, len(hosts))
	for _, h := range hosts {
		byHost[h.NodeKey] = h
	}
	d.mu.Lock()
	now = d.o.Clock()
	for k, old := range held {
		e := d.entries[k]
		if e == nil {
			continue
		}
		if cur := e.Value.(*cacheEntry); cur != old {
			// Every answer put stores its own peer, so a shared one was only
			// rechecked and still shows what this pass noted.
			if cur.peer != nil && cur.peer == old.peer {
				reads = append(reads, d.readAgain(ctx, k))
			}
			continue
		}
		var p PeerEntry
		var ok bool
		var err error
		if old.peer != nil && !old.peer.IsHost {
			batch := accounts[old.peer.Ref.Account]
			err = batch.err
			if device, found := batch.devices[k]; found && device.Ref == old.peer.Ref {
				p, ok = devicePeer(device, now)
			}
		} else {
			err = hostsErr
			if h, found := byHost[k]; found && now.Before(h.PresenceExpires) {
				p, ok = hostPeer(h), true
			}
		}
		if err != nil {
			continue
		}
		// A read of k that began before this answer may hold an older one.
		if r := d.pending[k]; r != nil {
			r.again = true
		}
		if ok {
			d.put(k, &p, now)
		} else if old.peer != nil {
			d.remove(e)
		}
	}
	d.prune(now)
	d.mu.Unlock()
	// Ending the pass after these reads also keeps the next one from making a
	// read start over before it has landed, however short the interval.
	for _, r := range reads {
		select {
		case <-ctx.Done():
			return
		case <-r.done:
		}
	}
}

// Run refreshes held devices in one batch per account and held hosts in one
// scan every RefreshInterval. A pass also makes each read in flight at its start
// read again, and it ends once those reads have. Each store read has a 2-second
// timeout, so one that hangs does not stop later refreshes when the store honors
// its context. Failed reads retain entries only until their own expiry.
// Cancellation returns nil; it does not clear the cache or close Changed.
func (d *Directory) Run(ctx context.Context) error {
	ticker := time.NewTicker(d.o.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			d.refresh(ctx)
		}
	}
}
