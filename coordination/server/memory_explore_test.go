//go:build !race

// The explorer is left out of race builds: its walks start no overlapping calls, and
// the race detector makes them many times slower.

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/maphash"
	"iter"
	"maps"
	"net/netip"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// TestMemoryStoreExplore drives the memory store through every state that a set of
// calls reaches, and checks each call against exploreModel, a second store written
// from the Store contract. A state is reached again by replaying its events on a new
// store, so nothing of the store is copied. The clock only moves forward, so after
// every step the walk also reads with a time from before every write, as a delayed
// caller does.
//
// Every call that can change the store is an event with fixed arguments. One walk
// over two labels, two node keys, two devices and every passage of time is too large
// for a test run, so each walk in exploreWalks limits one of these and is complete
// within the rest. Two states that differ only in which label, node key or device is
// which count as one, which assumes that the store treats the two alike. The merge
// check then extends every other history that reached a known state by every event,
// and requires the same result, the same state of the model and the same next state.
// A history whose store, model and hosts are identical to one already met is not
// checked or extended again.
//
// A step is one call or one wait. A short wait is a fifth of HostOwnerRetention, and a
// long wait is all of it. No walk covers:
//   - with one account, two labels and device calls: more than 9 steps with short
//     waits, or two or more long waits;
//   - with two accounts: more than 8 steps with short waits, or two or more long
//     waits;
//   - a host entry, confirmation or registration that is still live after a wait;
//   - a write that carries an earlier time than a call already made;
//   - calls that overlap, since the calls run one after another.
func TestMemoryStoreExplore(t *testing.T) {
	exploreAudit[memoryStore](t, exploreStoreFields)
	exploreAudit[storedHostOwner](t, exploreOwnerFields)
	exploreAudit[storedConfirmation](t, exploreConfirmationFields)
	exploreAudit[Device](t, exploreDeviceFields)
	exploreAudit[HostEntry](t, exploreHostFields)

	// Every replay builds a new store and little of it lives on, so the collector
	// runs a quarter as often. The walks are done before the cleanup runs.
	percent := debug.SetGCPercent(400)
	t.Cleanup(func() { debug.SetGCPercent(percent) })

	for _, b := range exploreWalks() {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel() // the walks share nothing that changes
			exploreWalk(t, b)
		})
	}
}

// exploreWalks lists the walks.
func exploreWalks() []*exploreBounds {
	const tick, long = HostOwnerRetention / 5, HostOwnerRetention
	one, two, other := DeviceRef{"a", "1"}, DeviceRef{"a", "2"}, DeviceRef{"b", "1"}
	labels, account, accounts := []string{"a", "b"}, []DeviceRef{one, two}, []DeviceRef{one, other}

	// The outcomes that a walk's limits rule out.
	devices := []string{"enrollment accepted", "enrollment displaced a key", "enrollment refused for its key", "enrollment refused at the cap",
		"registration accepted", "registration refused", "removal removed", "removal kept", "host took a device's key",
		"wait lapsed an enrollment", "enrollment outlasted a wait", "wait lapsed one enrollment and not another"}
	alone := "enrollment refused at the cap" // each account has one device
	lapses := []string{"wait lapsed an enrollment", "wait lapsed one enrollment and not another"}

	// A tick is shorter than the time between two sweeps.
	fine := exploreBounds{step: tick, host: tick, confirmation: tick, lease: 2 * tick, presence: tick, labels: labels, refs: account}
	// A long step lapses every host, confirmation and registration written before it.
	coarse := exploreBounds{step: long, host: long, confirmation: long, lease: 2 * long, presence: long, labels: labels, refs: account}

	oneLabel := fine
	oneLabel.name, oneLabel.labels = "one label", labels[:1]
	oneLabel.never = []string{"key moved between labels"}

	hostsOnly := fine
	hostsOnly.name, hostsOnly.never = "no device calls", devices
	hostsOnly.without = []exploreOp{exploreEnroll, exploreRegister, exploreRemove}

	shortTwo := fine
	shortTwo.name, shortTwo.maxCalls, shortTwo.refs = "8 calls, two accounts", 8, accounts
	shortTwo.never = []string{alone}

	longer := fine
	longer.name, longer.maxCalls = "9 calls, one account", 9

	// With no step taken, this walk holds every history of a clock that stands.
	oneStep := coarse
	oneStep.name, oneStep.maxTicks, oneStep.never = "one long step, one account", 1, lapses

	// Here each enrollment lapses in the step or outlasts it, whatever the other one
	// does, so that a lapsed and a live device of either account meet the other's calls.
	oneStepTwo := oneStep
	oneStepTwo.name, oneStepTwo.refs = "one long step, two accounts", accounts
	oneStepTwo.lease, oneStepTwo.lasting = long, 2*long
	oneStepTwo.never = []string{alone}

	// The longest first, so that the CPUs stay shared until the end.
	return []*exploreBounds{&oneStep, &oneStepTwo, &longer, &oneLabel, &shortTwo, &hostsOnly}
}

// exploreBounds is what one walk can do.
type exploreBounds struct {
	name string
	// The clock moves by step, and each write lasts the given time from now.
	step, host, confirmation, lease, presence time.Duration
	// lasting, when set, is a second length that each enrollment can have instead of
	// lease. It outlasts the step that ends a lease.
	lasting time.Duration
	labels  []string
	refs    []DeviceRef
	without []exploreOp
	// maxCalls ends every history after that many calls, and maxTicks allows that
	// many steps of the clock. Zero is no limit.
	maxCalls, maxTicks int
	// never names the outcomes that these bounds rule out.
	never []string

	events []exploreEvent
	index  map[exploreEvent]int
	perms  []explorePerm
}

// exploreStart is when every replay begins, so no write lasts until before it.
var exploreStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type exploreOp int

const (
	exploreTick exploreOp = iota
	exploreWipe
	exploreHosts
	exploreHostOwner
	exploreClaim      // a new host, in place of the current owner
	exploreClaimAgain // the label's last host, with the owner it holds
	exploreClaimExpired
	exploreClaimStale // a new host that read an owner which is no longer current
	explorePut
	explorePutExpired
	explorePutStranger
	explorePutNoOwner
	exploreDelete
	exploreConfirm
	exploreConfirmExpired
	exploreUnconfirm
	exploreConfirmStranger
	exploreConfirmNoOwner
	exploreEnroll        // arg is the account cap
	exploreEnrollLasting // the same, with the walk's lasting lease
	exploreRegister
	exploreRemove // arg is the policy
)

var exploreOpNames = [...]string{"tick", "wipe", "hosts", "hostOwner", "claim", "claimAgain", "claimExpired", "claimStale",
	"put", "putExpired", "putStranger", "putNoOwner", "delete", "confirm", "confirmExpired", "unconfirm", "confirmStranger",
	"confirmNoOwner", "enroll", "enrollLasting", "register", "remove"}

var explorePolicies = [...]string{"direct", "replaced"}

// exploreEvent is one call. A field that the call does not take is -1.
type exploreEvent struct {
	op                   exploreOp
	label, key, ref, arg int
}

// explorePerm renames labels, node keys and devices; 1 swaps the two.
type explorePerm struct{ label, key, ref int }

func (p explorePerm) event(e exploreEvent) exploreEvent {
	if e.label >= 0 {
		e.label ^= p.label
	}
	if e.key >= 0 {
		e.key ^= p.key
	}
	if e.ref >= 0 {
		e.ref ^= p.ref
	}
	return e
}

func (b *exploreBounds) build() {
	add := func(op exploreOp, label, key, ref, arg int) {
		if !slices.Contains(b.without, op) {
			b.events = append(b.events, exploreEvent{op, label, key, ref, arg})
		}
	}
	for l := range b.labels {
		add(exploreHostOwner, l, -1, -1, -1)
		add(exploreDelete, l, -1, -1, -1)
		for k := range 2 {
			for _, op := range []exploreOp{exploreClaim, exploreClaimAgain, exploreClaimExpired, exploreClaimStale,
				explorePut, explorePutExpired, explorePutStranger, explorePutNoOwner} {
				add(op, l, k, -1, -1)
			}
		}
		for r := range b.refs {
			for _, op := range []exploreOp{exploreConfirm, exploreConfirmExpired, exploreUnconfirm, exploreConfirmStranger, exploreConfirmNoOwner} {
				add(op, l, -1, r, -1)
			}
		}
	}
	// The cap judges only the account's other devices, so it needs two values only
	// when the two devices share an account.
	caps := []int{1}
	if len(b.refs) == 2 && b.refs[0].Account == b.refs[1].Account {
		caps = []int{1, 2}
	}
	for r := range b.refs {
		for k := range 2 {
			for _, limit := range caps {
				add(exploreEnroll, -1, k, r, limit)
				if b.lasting > 0 {
					add(exploreEnrollLasting, -1, k, r, limit)
				}
			}
			add(exploreRegister, -1, k, r, -1)
			for policy := range explorePolicies {
				add(exploreRemove, -1, k, r, policy)
			}
		}
	}
	add(exploreHosts, -1, -1, -1, -1)
	add(exploreWipe, -1, -1, -1, -1)
	add(exploreTick, -1, -1, -1, -1)
	b.index = map[exploreEvent]int{}
	for i, e := range b.events {
		b.index[e] = i
	}
	swaps := func(two bool) []int {
		if two {
			return []int{0, 1}
		}
		return []int{0}
	}
	for _, label := range swaps(len(b.labels) == 2) {
		for _, key := range swaps(true) {
			for _, ref := range swaps(len(b.refs) == 2) {
				b.perms = append(b.perms, explorePerm{label, key, ref})
			}
		}
	}
}

func (b *exploreBounds) call(e exploreEvent) string {
	var args []string
	if e.label >= 0 {
		args = append(args, b.labels[e.label])
	}
	if e.ref >= 0 {
		args = append(args, string(b.refs[e.ref].Account)+"/"+string(b.refs[e.ref].Device))
	}
	if e.key >= 0 {
		args = append(args, "key"+strconv.Itoa(e.key+1))
	}
	switch e.op {
	case exploreEnroll, exploreEnrollLasting:
		args = append(args, "cap "+strconv.Itoa(e.arg))
	case exploreRemove:
		args = append(args, explorePolicies[e.arg])
	}
	if len(args) == 0 {
		return exploreOpNames[e.op]
	}
	return exploreOpNames[e.op] + "(" + strings.Join(args, ",") + ")"
}

func (b *exploreBounds) names(path string) string {
	names := make([]string, len(path))
	for i := range len(path) {
		names[i] = b.call(b.events[path[i]])
	}
	return strings.Join(names, " ")
}

// The outcomes that the calls can have, one bit each.
var exploreOutcomes = [...]string{
	"claim accepted", "claim refused as stale",
	"put accepted", "put refused as stale", "put refused as unclaimed",
	"delete accepted", "delete refused",
	"confirmation accepted", "confirmation refused as stale", "confirmation refused as unclaimed",
	"enrollment accepted", "enrollment displaced a key", "enrollment refused for its key", "enrollment refused at the cap",
	"registration accepted", "registration refused", "removal removed", "removal kept",
	"record expired at its label's call", "sweep dropped another label's record", "key moved between labels",
	"host took a device's key",
	"wait lapsed an enrollment", "enrollment outlasted a wait", "wait lapsed one enrollment and not another",
}

// exploreResult is what a call returned.
type exploreResult struct {
	err       error
	displaced protocol.NodeKey
	removed   bool
	owner     string // HostOwner's answer: none, held or another
	hosts     []HostEntry
}

// exploreWorld is one replay: the store, the model, the clock and the owners that
// hosts hold.
type exploreWorld struct {
	b     *exploreBounds
	st    *memoryStore
	model *exploreModel
	now   time.Time
	// For each label, the owner of the last host that claimed it.
	held     [2]HostOwner
	minted   int
	path     string
	ticks    int
	outcomes uint32
}

// exploreFailure carries a failed check out of a walking goroutine.
type exploreFailure string

func (b *exploreBounds) replay(path string) *exploreWorld {
	w := &exploreWorld{b: b, now: exploreStart}
	w.wipe()
	for i := range len(path) {
		w.path = path[:i+1]
		w.do(b.events[path[i]])
	}
	return w
}

// mayWait says whether the walk's bounds allow the clock another step.
func (w *exploreWorld) mayWait() bool { return w.b.maxTicks == 0 || w.ticks < w.b.maxTicks }

// wipe starts an empty store. Hosts keep what they hold.
func (w *exploreWorld) wipe() {
	w.st = NewMemoryStore().(*memoryStore)
	w.model = &exploreModel{labels: map[string]*exploreLabel{}, devices: map[DeviceRef]Device{}}
}

func (w *exploreWorld) fail(format string, args ...any) {
	panic(exploreFailure(fmt.Sprintf(format+", after: %s", append(args, w.b.names(w.path))...)))
}

// expect formats the call only when it fails: it runs for every call of every replay.
func (w *exploreWorld) expect(got, want error, call, label, who string) {
	if errors.Is(got, want) {
		return
	}
	if who != "" {
		who = " by " + who
	}
	w.fail("%s(%s)%s: %v, want %v", call, label, who, got, want)
}

func (w *exploreWorld) mint() HostOwner {
	w.minted++
	return HostOwner("owner-" + strconv.Itoa(w.minted))
}

// bind learns the value that replaced an owner on a released label. It must be one
// that no caller and no other label has.
func (w *exploreWorld) bind() {
	for name, l := range w.model.labels {
		if !l.held || l.owner != "" {
			continue
		}
		got := w.st.owners[name].owner
		used := got == "" || got == "stranger" || strings.HasPrefix(string(got), "owner-")
		for _, label := range w.b.labels {
			used = used || got == w.model.label(label).owner
		}
		if used {
			w.fail("released label %s: owner %q is not a new value", name, got)
		}
		l.owner = got
	}
}

// current is the owner that the label has now, or "" without one.
func (w *exploreWorld) current(label string) HostOwner {
	if l := w.model.label(label); l.held && w.now.Before(l.until) {
		return l.owner
	}
	return ""
}

// do makes the call e, checks it against the model and notes the outcomes it had.
func (w *exploreWorld) do(e exploreEvent) (r exploreResult) {
	var (
		label string
		ref   DeviceRef
		held  [2]bool
		keys  [2]protocol.NodeKey
	)
	if e.label >= 0 {
		label = w.b.labels[e.label]
	}
	if e.ref >= 0 {
		ref = w.b.refs[e.ref]
	}
	for i, name := range w.b.labels {
		l := w.model.label(name)
		held[i] = l.held
		if l.host != nil {
			keys[i] = l.host.NodeKey
		}
	}
	swept, devices := w.model.swept, len(w.model.devices)
	key := byte(e.key + 1)
	switch e.op {
	case exploreTick:
		// Past the limit the clock stays: the key holds the count, so that two
		// states with one key agree on it.
		if w.mayWait() {
			before := w.now
			w.now = w.now.Add(w.b.step)
			if w.b.maxTicks > 0 {
				w.ticks++
			}
			w.noteWait(before)
		}
	case exploreWipe:
		w.wipe()
		return r
	case exploreHosts:
		r.hosts = w.hostsAsOf(w.now)
	case exploreHostOwner:
		switch got := w.hostOwner(label); got {
		case "":
			r.owner = "none"
		case w.held[e.label]:
			r.owner = "held"
		default:
			r.owner = "another"
		}
	case exploreClaim:
		r.err = w.takeOver(e.label, "a new host", key, w.b.host, w.current(label))
	case exploreClaimExpired:
		r.err = w.takeOver(e.label, "a new host, too late", key, 0, w.current(label))
	case exploreClaimStale:
		r.err = w.takeOver(e.label, "a host with a stale read", key, w.b.host, "stranger")
	case exploreClaimAgain:
		r.err = w.claim(label, "its host again", key, w.b.host, w.current(label), w.held[e.label])
	case explorePut:
		r.err = w.put(label, "its host", key, w.b.host, w.held[e.label])
	case explorePutExpired:
		r.err = w.put(label, "its host, too late", key, 0, w.held[e.label])
	case explorePutStranger:
		r.err = w.put(label, "a stranger", key, w.b.host, "stranger")
	case explorePutNoOwner:
		r.err = w.put(label, "an empty owner", key, w.b.host, "")
	case exploreDelete:
		r.err = w.del(label, "its host", w.held[e.label])
	case exploreConfirm:
		r.err = w.confirm(label, "its host", w.held[e.label], ref, w.confirmationOf(label), w.now.Add(w.b.confirmation))
	case exploreConfirmExpired:
		r.err = w.confirm(label, "its host, too late", w.held[e.label], ref, w.confirmationOf(label), w.now)
	case exploreUnconfirm:
		r.err = w.confirm(label, "its host", w.held[e.label], ref, nil, time.Time{})
	case exploreConfirmStranger:
		r.err = w.confirm(label, "a stranger", "stranger", ref, w.confirmationOf(label), w.now.Add(w.b.confirmation))
	case exploreConfirmNoOwner:
		r.err = w.confirm(label, "an empty owner", "", ref, w.confirmationOf(label), w.now.Add(w.b.confirmation))
	case exploreEnroll:
		r.displaced, r.err = w.enroll(ref, key, w.b.lease, e.arg)
	case exploreEnrollLasting:
		// Once no step can follow, the two lengths behave alike, and one stands for both.
		lease := w.b.lease
		if w.mayWait() {
			lease = w.b.lasting
		}
		r.displaced, r.err = w.enroll(ref, key, lease, e.arg)
	case exploreRegister:
		r.err = w.register(ref, key)
	case exploreRemove:
		r.removed = w.deleteIf(ref, key, []byte(explorePolicies[e.arg]))
	}
	w.bind()
	w.note(e, r, held, keys, swept, devices)
	return r
}

// noteWait records what the step from before did to the live enrollments.
func (w *exploreWorld) noteWait(before time.Time) {
	var lapsed, outlasted bool
	for _, d := range w.model.devices {
		if before.Before(d.LeaseExpires) {
			live := w.now.Before(d.LeaseExpires)
			lapsed, outlasted = lapsed || !live, outlasted || live
		}
	}
	for i, happened := range [...]bool{lapsed, outlasted, lapsed && outlasted} {
		if happened {
			w.outcomes |= 1 << (22 + i)
		}
	}
}

// note records which outcomes the call just made had.
func (w *exploreWorld) note(e exploreEvent, r exploreResult, held [2]bool, keys [2]protocol.NodeKey, swept time.Time, devices int) {
	seen := func(i int) { w.outcomes |= 1 << i }
	by := func(accepted, stale, unclaimed int) {
		switch {
		case r.err == nil:
			seen(accepted)
		case errors.Is(r.err, ErrHostUnclaimed):
			seen(unclaimed)
		default:
			seen(stale)
		}
	}
	host := false
	switch e.op {
	case exploreClaim, exploreClaimAgain, exploreClaimExpired, exploreClaimStale:
		by(0, 1, 1)
		host = r.err == nil
	case explorePut, explorePutExpired, explorePutStranger, explorePutNoOwner:
		by(2, 3, 4)
		host = r.err == nil
	case exploreDelete:
		by(5, 6, 6)
	case exploreConfirm, exploreConfirmExpired, exploreUnconfirm, exploreConfirmStranger, exploreConfirmNoOwner:
		by(7, 8, 9)
	case exploreEnroll, exploreEnrollLasting:
		switch {
		case errors.Is(r.err, ErrNodeKeyConflict):
			seen(12)
		case errors.Is(r.err, ErrDeviceLimit):
			seen(13)
		case r.displaced != (protocol.NodeKey{}):
			seen(11)
		default:
			seen(10)
		}
	case exploreRegister:
		if r.err == nil {
			seen(14)
		} else {
			seen(15)
		}
	case exploreRemove:
		if r.removed {
			seen(16)
		} else {
			seen(17)
		}
	}
	for i, name := range w.b.labels {
		l := w.model.label(name)
		switch {
		case held[i] && !l.held && i == e.label && w.model.swept.Equal(swept):
			seen(18)
		case held[i] && !l.held && i != e.label:
			seen(19)
		}
		if host && i != e.label && keys[i] == node(byte(e.key+1)) && (l.host == nil || l.host.NodeKey != keys[i]) {
			seen(20)
		}
	}
	if host && len(w.model.devices) < devices {
		seen(21)
	}
}

func (w *exploreWorld) entry(label string, key byte, life time.Duration) HostEntry {
	return HostEntry{Label: label, NodeKey: node(key), DiscoKey: disco(key), Endpoints: []netip.AddrPort{endpoint(key)}, PresenceExpires: w.now.Add(life)}
}

// confirmationOf differs by label, so that one stored under the wrong label shows.
func (w *exploreWorld) confirmationOf(label string) *protocol.Confirmation {
	return &protocol.Confirmation{Peer: node(9), DiscoKey: disco(9), Endpoint: endpoint(byte(slices.Index(w.b.labels, label) + 1))}
}

func (w *exploreWorld) hostOwner(label string) HostOwner {
	got, err := w.st.HostOwner(context.Background(), label, w.now)
	w.expect(err, nil, "HostOwner", label, "")
	if want := w.model.hostOwner(label, w.now); got != want {
		w.fail("HostOwner(%s) = %q, want %q", label, got, want)
	}
	return got
}

func (w *exploreWorld) claim(label, who string, key byte, life time.Duration, prev, owner HostOwner) error {
	h := w.entry(label, key, life)
	err := w.st.ClaimHost(context.Background(), h, prev, owner, w.now)
	w.expect(err, w.model.claim(h, prev, owner, w.now), "ClaimHost", label, who)
	return err
}

// takeOver is a host that starts and claims a label in place of prev.
func (w *exploreWorld) takeOver(label int, who string, key byte, life time.Duration, prev HostOwner) error {
	owner := w.mint()
	err := w.claim(w.b.labels[label], who, key, life, prev, owner)
	if err == nil {
		w.held[label] = owner
	}
	return err
}

func (w *exploreWorld) put(label, who string, key byte, life time.Duration, owner HostOwner) error {
	h := w.entry(label, key, life)
	err := w.st.PutHost(context.Background(), h, owner, w.now)
	call := "PutHost"
	if life == 0 {
		call = "expired PutHost"
	}
	w.expect(err, w.model.put(h, owner, w.now), call, label, who)
	return err
}

func (w *exploreWorld) del(label, who string, owner HostOwner) error {
	err := w.st.DeleteHost(context.Background(), label, owner)
	w.expect(err, w.model.del(label, owner), "DeleteHost", label, who)
	return err
}

func (w *exploreWorld) confirm(label, who string, owner HostOwner, ref DeviceRef, c *protocol.Confirmation, expires time.Time) error {
	err := w.st.PutConfirmation(context.Background(), label, owner, ref, c, expires, w.now)
	w.expect(err, w.model.confirm(label, owner, ref, c, expires, w.now), "PutConfirmation", label, who)
	return err
}

func (w *exploreWorld) hostsAsOf(at time.Time) []HostEntry {
	got, err := w.st.Hosts(context.Background(), at)
	w.expect(err, nil, "Hosts", "", "")
	labels := map[protocol.NodeKey]string{}
	for _, h := range got {
		if other, ok := labels[h.NodeKey]; ok {
			w.fail("Hosts as of +%s lists one node key under %s and %s", at.Sub(exploreStart), other, h.Label)
		}
		labels[h.NodeKey] = h.Label
	}
	if want := w.model.hosts(at); !slices.EqualFunc(got, want, func(a, b HostEntry) bool { return reflect.DeepEqual(a, b) }) {
		w.fail("Hosts as of +%s = %+v, want %+v", at.Sub(exploreStart), got, want)
	}
	return got
}

// delayed reads as a caller whose time is from before every write. No entry has lapsed
// for it, so it is shown every one that the store still holds.
func (w *exploreWorld) delayed() {
	w.hostsAsOf(exploreStart)
	w.reads(exploreStart)
}

func (w *exploreWorld) device(ref DeviceRef, key byte, lease time.Duration) Device {
	return Device{Ref: ref, NodeKey: node(key), Policy: []byte(explorePolicies[0]), LeaseExpires: w.now.Add(lease)}
}

func (w *exploreWorld) enroll(ref DeviceRef, key byte, lease time.Duration, limit int) (protocol.NodeKey, error) {
	replacing := []byte(explorePolicies[1])
	got, err := w.st.PutDeviceReplacing(context.Background(), w.device(ref, key, lease), replacing, limit, w.now)
	want, wantErr := w.model.enroll(w.device(ref, key, lease), replacing, limit, w.now)
	w.expect(err, wantErr, "PutDeviceReplacing", string(ref.Device), "")
	if got != want {
		w.fail("PutDeviceReplacing displaced %s, want %s", got, want)
	}
	return got, err
}

func (w *exploreWorld) register(ref DeviceRef, key byte) error {
	reg, expires := registration(key), w.now.Add(w.b.presence)
	err := w.st.PutRegistration(context.Background(), ref, reg, expires, w.now)
	w.expect(err, w.model.register(ref, reg, expires, w.now), "PutRegistration", string(ref.Device), "")
	return err
}

func (w *exploreWorld) deleteIf(ref DeviceRef, key byte, policy []byte) bool {
	got, err := w.st.DeleteDeviceIf(context.Background(), ref, node(key), policy, w.now)
	w.expect(err, nil, "DeleteDeviceIf", string(ref.Device), "")
	if want := w.model.deleteIf(ref, node(key), policy, w.now); got != want {
		w.fail("DeleteDeviceIf removed=%v, want %v", got, want)
	}
	return got
}

// probe makes, in every state, the calls that cannot change the store: calls with a
// canceled context, reads, and writes that the store refuses before it looks at a
// deadline.
func (w *exploreWorld) probe() {
	w.canceled()
	w.reads(w.now)
	for _, label := range w.b.labels {
		_ = w.del(label, "a stranger", "stranger") // the call checks its own error
		_ = w.del(label, "an empty owner", "")
		_ = w.claim(label, "an empty owner", 1, w.b.host, "", "")
	}
	w.matches()
}

func (w *exploreWorld) canceled() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	label, ref := w.b.labels[0], w.b.refs[0]
	key, policy := byte(1), []byte(explorePolicies[0])
	if d, ok := w.model.devices[ref]; ok {
		key, policy = d.NodeKey[31], d.Policy
	}
	// The label's current owner and the device's current entry, so that a call that
	// ignores the context changes something.
	owner, h := w.model.label(label).owner, w.entry(label, 2, w.b.host)
	expect := func(call string, err error) {
		w.expect(err, context.Canceled, call, label, "a canceled context")
	}
	_, err := w.st.PutDeviceReplacing(ctx, w.device(ref, 2, w.b.lease), nil, 2, w.now)
	expect("PutDeviceReplacing", err)
	_, err = w.st.Device(ctx, ref, w.now)
	expect("Device", err)
	_, err = w.st.DeviceByNodeKey(ctx, node(key), w.now)
	expect("DeviceByNodeKey", err)
	_, err = w.st.ListDevices(ctx, ref.Account, w.now)
	expect("ListDevices", err)
	_, err = w.st.DeleteDeviceIf(ctx, ref, node(key), policy, w.now)
	expect("DeleteDeviceIf", err)
	expect("PutRegistration", w.st.PutRegistration(ctx, ref, registration(key), w.now.Add(w.b.presence), w.now))
	_, err = w.st.HostOwner(ctx, label, w.now)
	expect("HostOwner", err)
	expect("ClaimHost", w.st.ClaimHost(ctx, h, owner, "canceled", w.now))
	expect("PutHost", w.st.PutHost(ctx, h, owner, w.now))
	expect("DeleteHost", w.st.DeleteHost(ctx, label, owner))
	_, err = w.st.Hosts(ctx, w.now)
	expect("Hosts", err)
	expect("PutConfirmation", w.st.PutConfirmation(ctx, label, owner, ref, w.confirmationOf(label), w.now.Add(w.b.confirmation), w.now))
	_, err = w.st.Confirmations(ctx, ref, w.now)
	expect("Confirmations", err)
}

// reads checks, as of at, every read that changes nothing. HostOwner and Hosts drop
// expired records, so they are events or separate calls.
func (w *exploreWorld) reads(at time.Time) {
	ctx := context.Background()
	same := func(a, b Device) bool { return reflect.DeepEqual(a, b) }
	for _, ref := range w.b.refs {
		cs, err := w.st.Confirmations(ctx, ref, at)
		w.expect(err, nil, "Confirmations", string(ref.Device), "")
		if want := w.model.confirmations(ref, at); !maps.Equal(cs, want) {
			w.fail("Confirmations = %+v, want %+v", cs, want)
		}
		got, err := w.st.Device(ctx, ref, at)
		want, wantErr := w.model.device(ref, at)
		w.expect(err, wantErr, "Device", string(ref.Device), "")
		if !same(got, want) {
			w.fail("Device = %+v, want %+v", got, want)
		}
		list, err := w.st.ListDevices(ctx, ref.Account, at)
		w.expect(err, nil, "ListDevices", string(ref.Account), "")
		if want := w.model.list(ref.Account, at); !slices.EqualFunc(list, want, same) {
			w.fail("ListDevices = %+v, want %+v", list, want)
		}
	}
	for _, key := range []byte{1, 2} {
		got, err := w.st.DeviceByNodeKey(ctx, node(key), at)
		want, wantErr := w.model.byKey(node(key), at)
		w.expect(err, wantErr, "DeviceByNodeKey", strconv.Itoa(int(key)), "")
		if !same(got, want) {
			w.fail("DeviceByNodeKey = %+v, want %+v", got, want)
		}
	}
}

// matches compares all that the store holds with the model, and checks that no live
// host's key is enrolled.
func (w *exploreWorld) matches() {
	s, m := w.st, w.model
	records, hosts, confirmations := 0, 0, 0
	for _, label := range w.b.labels {
		l := m.label(label)
		rec, ok := s.owners[label]
		if ok != l.held {
			w.fail("owner record of %s: held=%v, want %v", label, ok, l.held)
		}
		if ok {
			records++
			if rec.owner != l.owner || !rec.retainUntil.Equal(l.until) {
				w.fail("owner record of %s: %q until %s, want %q until %s", label, rec.owner, rec.retainUntil, l.owner, l.until)
			}
		}
		h, listed := s.hosts[label]
		if listed != (l.host != nil) || listed && !reflect.DeepEqual(h, *l.host) {
			w.fail("host of %s: %+v listed=%v, want %+v", label, h, listed, l.host)
		}
		if listed {
			hosts++
		}
		for _, ref := range w.b.refs {
			got, ok := s.confirmations[ref][label]
			want, wantOK := l.confirmed[ref]
			if ok != wantOK || got.value != want.value || !got.expires.Equal(want.expires) {
				w.fail("confirmation of %s under %s: %+v stored=%v, want %+v stored=%v", ref.Device, label, got, ok, want, wantOK)
			}
			if ok {
				confirmations++
			}
		}
	}
	stored := 0
	for _, cs := range s.confirmations {
		stored += len(cs)
	}
	if len(s.owners) != records || len(s.hosts) != hosts || stored != confirmations {
		w.fail("store holds %d records, %d hosts and %d confirmations, want %d, %d and %d",
			len(s.owners), len(s.hosts), stored, records, hosts, confirmations)
	}

	indexed := 0
	for _, refs := range s.accounts {
		indexed += len(refs)
	}
	if len(s.devices) != len(m.devices) || len(s.byNode) != len(m.devices) || indexed != len(m.devices) {
		w.fail("store holds %d devices, %d keys and %d account entries, want %d of each", len(s.devices), len(s.byNode), indexed, len(m.devices))
	}
	for ref, want := range m.devices {
		got, ok := s.devices[ref]
		_, inAccount := s.accounts[ref.Account][ref]
		if !ok || got.Ref != ref || got.NodeKey != want.NodeKey || !bytes.Equal(got.Policy, want.Policy) || !got.LeaseExpires.Equal(want.LeaseExpires) ||
			!reflect.DeepEqual(got.Registration, want.Registration) || !got.PresenceExpires.Equal(want.PresenceExpires) {
			w.fail("device %s/%s: %+v, want %+v", ref.Account, ref.Device, got, want)
		}
		if s.byNode[got.NodeKey] != ref || !inAccount {
			w.fail("device %s/%s is missing from an index", ref.Account, ref.Device)
		}
	}

	for label, h := range s.hosts {
		if ref, ok := s.byNode[h.NodeKey]; ok && w.now.Before(h.PresenceExpires) {
			w.fail("the key of live host %s is also enrolled by %s", label, ref.Device)
		}
	}
}

// exploreKey writes the text of a state under one renaming. Owners are numbered in
// the order the text names them. The key form counts times from now and stops at
// zero: no call judges how long ago a deadline passed. The concrete form keeps
// that and every field, and tells whether two replays are identical.
type exploreKey struct {
	b        *exploreBounds
	p        explorePerm
	now      time.Time
	concrete bool
	out      []byte
	owners   []HostOwner
}

func (k *exploreKey) text(s string) { k.out = append(append(k.out, s...), ';') }
func (k *exploreKey) num(n int64)   { k.out = append(strconv.AppendInt(k.out, n, 36), ';') }
func (k *exploreKey) flag(b bool) {
	if b {
		k.out = append(k.out, '+')
	} else {
		k.out = append(k.out, '-')
	}
}
func (k *exploreKey) label(i int) string { return k.b.labels[i^k.p.label] }
func (k *exploreKey) ref(i int) DeviceRef {
	return k.b.refs[i^k.p.ref]
}
func (k *exploreKey) node(n protocol.NodeKey) {
	v := int(n[31])
	if v == 1 || v == 2 {
		v = ((v - 1) ^ k.p.key) + 1
	}
	k.num(int64(v))
}
func (k *exploreKey) refName(ref DeviceRef) {
	k.num(int64(slices.Index(k.b.refs, ref) ^ k.p.ref))
}

// deadline keeps an unset time apart from a passed one: a delayed read shows both.
func (k *exploreKey) deadline(t time.Time) {
	if t.IsZero() {
		k.out = append(k.out, 'z', ';')
		return
	}
	left := t.Sub(k.now)
	if !k.concrete {
		left = max(left, 0)
	}
	k.num(int64(left / time.Second))
}
func (k *exploreKey) owner(o HostOwner) {
	if o == "" {
		k.out = append(k.out, 'n', ';')
		return
	}
	i := slices.Index(k.owners, o)
	if i < 0 {
		i = len(k.owners)
		k.owners = append(k.owners, o)
	}
	k.num(int64(i))
}

func (k *exploreKey) swept(t time.Time) {
	if !t.IsZero() {
		t = t.Add(HostOwnerRetention / 4)
	}
	k.deadline(t)
}

// state writes the steps the clock took, the hosts' owners and the store.
func (w *exploreWorld) state(k *exploreKey) {
	k.num(int64(w.ticks))
	for i := range w.b.labels {
		k.owner(w.held[i^k.p.label])
	}
	exploreEncode(k, exploreStoreOrder, w)
}

func (w *exploreWorld) modelState(k *exploreKey) {
	var empty exploreLabel
	for i := range w.b.labels {
		l := w.model.labels[k.label(i)]
		if l == nil {
			l = &empty
		}
		k.flag(l.held)
		k.owner(l.owner)
		k.deadline(l.until)
		k.flag(l.host != nil)
		if l.host != nil {
			exploreEncode(k, exploreHostOrder, *l.host)
		}
		for j := range w.b.refs {
			c, ok := l.confirmed[k.ref(j)]
			k.flag(ok)
			if ok {
				k.deadline(c.expires)
			}
		}
	}
	k.swept(w.model.swept)
	for j := range w.b.refs {
		d, ok := w.model.devices[k.ref(j)]
		k.flag(ok)
		if ok {
			exploreEncode(k, exploreDeviceOrder, d)
		}
	}
}

func exploreError(err error) string {
	for i, known := range []error{ErrStaleHost, ErrHostUnclaimed, ErrNodeKeyConflict, ErrDeviceLimit, ErrNotFound} {
		if errors.Is(err, known) {
			return strconv.Itoa(i)
		}
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

var exploreSeed = maphash.MakeSeed()

// outcome hashes what the call returned and the model it left, as renamed by p.
func (w *exploreWorld) outcome(p explorePerm, r exploreResult) uint64 {
	k := &exploreKey{b: w.b, p: p, now: w.now, out: make([]byte, 0, 256)}
	k.text(exploreError(r.err))
	k.node(r.displaced)
	k.flag(r.removed)
	k.text(r.owner)
	for i := range w.b.labels {
		name := k.label(i)
		at := slices.IndexFunc(r.hosts, func(h HostEntry) bool { return h.Label == name })
		k.flag(at >= 0)
		if at >= 0 {
			exploreEncode(k, exploreHostOrder, r.hosts[at])
		}
	}
	w.modelState(k)
	return maphash.Bytes(exploreSeed, k.out)
}

// canonical returns the state's text under the renaming that gives the least one.
func (w *exploreWorld) canonical() (string, uint8) {
	var best, spare []byte
	chosen := 0
	for i, p := range w.b.perms {
		k := &exploreKey{b: w.b, p: p, now: w.now, out: spare[:0]}
		w.state(k)
		if i == 0 || bytes.Compare(k.out, best) < 0 {
			best, spare, chosen = k.out, best, i
		} else {
			spare = k.out
		}
	}
	return string(best), uint8(chosen)
}

func (w *exploreWorld) identity() [16]byte {
	k := &exploreKey{b: w.b, now: w.now, concrete: true, out: make([]byte, 0, 512)}
	w.state(k)
	w.modelState(k)
	sum := sha256.Sum256(k.out)
	return [16]byte(sum[:16])
}

// exploreNext is what one call led to.
type exploreNext struct {
	key      string
	identity [16]byte
	outcome  uint64
	perm     uint8
	event    uint8 // the event's index after the source state's renaming
}

// exploreArrival is a history that reached a known state along another way.
type exploreArrival struct {
	state int32
	perm  uint8
	path  string
}

type exploreWalker struct {
	b       *exploreBounds
	ids     map[string]int32
	paths   []string
	perms   []uint8
	next    []int32  // the successor of each state and renamed event
	results []uint64 // and the outcome
	// The state of each replay already met. An identical one has been checked and,
	// where it was not the first to reach its state, extended.
	seen     map[[16]byte]int32
	arrivals []exploreArrival
	ran      []atomic.Bool // by event
	outcomes atomic.Uint32
}

// successors yields what each call leads to after path, which w has replayed. A
// call that leaves the replay identical leaves it fit for the next call, so path
// is replayed again only after a call that changed something.
func (x *exploreWalker) successors(w *exploreWorld, path string, source uint8) iter.Seq2[int, exploreNext] {
	return func(yield func(int, exploreNext) bool) {
		from, at := w, w.identity()
		for e := range len(x.b.events) {
			if from == nil {
				from = x.b.replay(path)
			}
			n := x.transition(from, path, e, source)
			if n.identity != at {
				from = nil
			}
			if !yield(e, n) {
				return
			}
		}
	}
}

// transition makes the call e on w, which has replayed path.
func (x *exploreWalker) transition(w *exploreWorld, path string, e int, source uint8) exploreNext {
	b := x.b
	w.path = path + string([]byte{byte(e)})
	r := w.do(b.events[e])
	if !x.ran[e].Load() {
		x.ran[e].Store(true)
	}
	var n exploreNext
	n.identity = w.identity()
	n.outcome = w.outcome(b.perms[source], r)
	n.event = uint8(b.index[b.perms[source].event(b.events[e])])
	x.outcomes.Or(w.outcomes)
	// seen is written only while no call of this function runs.
	if _, identical := x.seen[n.identity]; identical {
		return n
	}
	n.key, n.perm = w.canonical()
	w.delayed()
	w.matches()
	return n
}

// exploreParallel runs f for 0 to n-1 on every CPU. Of the checks that fail it
// reports the one with the lowest index, so that a fault reads the same on every run.
func exploreParallel(t *testing.T, n int, f func(i int)) {
	var (
		next    atomic.Int64
		failed  atomic.Bool
		mu      sync.Mutex
		first   = n
		message exploreFailure
		wait    sync.WaitGroup
	)
	call := func(i int) {
		defer func() {
			switch r := recover().(type) {
			case nil:
			case exploreFailure:
				failed.Store(true)
				mu.Lock()
				defer mu.Unlock()
				if i < first {
					first, message = i, r
				}
			default:
				panic(r)
			}
		}()
		f(i)
	}
	for range runtime.GOMAXPROCS(0) {
		wait.Go(func() {
			// Every index below one that failed was taken before it, and is finished.
			for !failed.Load() {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				call(i)
			}
		})
	}
	wait.Wait()
	if failed.Load() {
		t.Fatal(string(message))
	}
}

func exploreHeap() float64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.Sys-m.HeapReleased) / (1 << 30)
}

// exploreWalk visits every state the events reach, then extends every other history
// that reached a known state. It fails when it cannot finish within its limits.
func exploreWalk(t *testing.T, b *exploreBounds) {
	const chunk, maxStates, maxHeap, maxTime = 256, 4_000_000, 4.0, 8 * time.Minute
	b.build()
	began := time.Now()
	x := &exploreWalker{b: b, ids: map[string]int32{}, seen: map[[16]byte]int32{}}
	events := len(b.events)
	x.ran = make([]atomic.Bool, events)
	// open says whether a history may make another call.
	open := func(path string) bool { return b.maxCalls == 0 || len(path) < b.maxCalls }
	root := b.replay("")
	key, perm := root.canonical()
	x.ids[key], x.paths, x.perms = 0, []string{""}, []uint8{perm}
	x.seen[root.identity()] = 0

	expanded := 0
	capped := func() {
		if heap := exploreHeap(); time.Since(began) > maxTime || len(x.paths) > maxStates || heap > maxHeap {
			t.Fatalf("not finished within %s, %d states and %.0f GB: states=%d expanded=%d other-histories=%d elapsed=%s heap=%.2fGB",
				maxTime, maxStates, maxHeap, len(x.paths), expanded, len(x.arrivals), time.Since(began).Round(time.Millisecond), heap)
		}
	}

	// The states come in the order of their depth, so the first closed one ends the walk.
	for expanded < len(x.paths) && open(x.paths[expanded]) {
		level := len(x.paths)
		for expanded < level {
			end := min(expanded+chunk, level)
			found := make([]exploreNext, (end-expanded)*events)
			exploreParallel(t, end-expanded, func(i int) {
				path, source := x.paths[expanded+i], x.perms[expanded+i]
				w := b.replay(path)
				w.probe()
				for e, n := range x.successors(w, path, source) {
					found[i*events+e] = n
				}
			})
			x.next = append(x.next, make([]int32, len(found))...)
			x.results = append(x.results, make([]uint64, len(found))...)
			for i, n := range found {
				state, e := expanded+i/events, i%events
				id, identical := x.seen[n.identity]
				if !identical {
					path := x.paths[state] + string([]byte{byte(e)})
					var known bool
					if id, known = x.ids[n.key]; known {
						x.arrivals = append(x.arrivals, exploreArrival{id, n.perm, path})
					} else {
						id = int32(len(x.paths))
						x.ids[n.key] = id
						x.paths = append(x.paths, path)
						x.perms = append(x.perms, n.perm)
					}
					x.seen[n.identity] = id
				}
				x.next[state*events+int(n.event)], x.results[state*events+int(n.event)] = id, n.outcome
			}
			expanded = end
			capped()
		}
	}
	exploreParallel(t, len(x.paths)-expanded, func(i int) { b.replay(x.paths[expanded+i]).probe() })
	x.arrivals = slices.DeleteFunc(x.arrivals, func(a exploreArrival) bool { return !open(a.path) })

	for merged := 0; merged < len(x.arrivals); {
		end := min(merged+chunk, len(x.arrivals))
		exploreParallel(t, end-merged, func(i int) {
			a := x.arrivals[merged+i]
			for e, n := range x.successors(b.replay(a.path), a.path, a.perm) {
				id, known := x.seen[n.identity]
				if !known {
					id, known = x.ids[n.key]
				}
				at := int(a.state)*events + int(n.event)
				if !known || x.next[at] != id || x.results[at] != n.outcome {
					what := "next state"
					if known && x.next[at] == id {
						what = "result or model"
					}
					panic(exploreFailure(fmt.Sprintf("merge check: two histories with one key differ in the %s of %s\n  first: %s\n  other: %s",
						what, b.call(b.events[e]), b.names(x.paths[a.state]), b.names(a.path))))
				}
			}
		})
		merged = end
		capped()
	}
	t.Logf("fixpoint: events=%d states=%d expanded=%d merged=%d renamings=%d elapsed=%s heap=%.2fGB",
		events, len(x.paths), expanded, len(x.arrivals), len(b.perms), time.Since(began).Round(time.Millisecond), exploreHeap())

	// The floor of the work done. It counts nothing that grows with the store.
	var missing []string
	for i, name := range exploreOutcomes {
		if x.outcomes.Load()&(1<<i) == 0 && !slices.Contains(b.never, name) {
			missing = append(missing, name)
		}
	}
	for e := range x.ran {
		if !x.ran[e].Load() {
			missing = append(missing, b.call(b.events[e]))
		}
	}
	if len(x.arrivals) == 0 {
		missing = append(missing, "a merge comparison")
	}
	if len(missing) > 0 {
		t.Errorf("never happened: %q", missing)
	}
}

// exploreFields says how each field of a struct enters the two forms of a state. A
// concrete-only field is left out of the key for the reason beside it, and the merge
// check shows that this loses nothing. Only a lock has no entry in either form.
type exploreFields[V any] map[string]func(k *exploreKey, v V)

func exploreConcrete[V any](f func(k *exploreKey, v V)) func(*exploreKey, V) {
	return func(k *exploreKey, v V) {
		if k.concrete {
			f(k, v)
		}
	}
}

var exploreStoreFields = exploreFields[*exploreWorld]{
	"mu": nil, // a lock
	"devices": func(k *exploreKey, w *exploreWorld) {
		for i := range w.b.refs {
			d, ok := w.st.devices[k.ref(i)]
			k.flag(ok)
			if ok {
				exploreEncode(k, exploreDeviceOrder, d)
			}
		}
	},
	"byNode": func(k *exploreKey, w *exploreWorld) {
		for i := range 2 {
			ref, ok := w.st.byNode[node(byte((i^k.p.key)+1))]
			k.flag(ok)
			if ok {
				k.refName(ref)
			}
		}
	},
	"accounts": func(k *exploreKey, w *exploreWorld) {
		for i := range w.b.refs {
			ref := k.ref(i)
			_, ok := w.st.accounts[ref.Account][ref]
			k.flag(ok)
		}
	},
	"hosts": func(k *exploreKey, w *exploreWorld) {
		for i := range w.b.labels {
			h, ok := w.st.hosts[k.label(i)]
			k.flag(ok)
			if ok {
				exploreEncode(k, exploreHostOrder, h)
			}
		}
	},
	"confirmations": func(k *exploreKey, w *exploreWorld) {
		for i := range w.b.refs {
			for j := range w.b.labels {
				c, ok := w.st.confirmations[k.ref(i)][k.label(j)]
				k.flag(ok)
				if ok {
					exploreEncode(k, exploreConfirmationOrder, c)
				}
			}
		}
	},
	"owners": func(k *exploreKey, w *exploreWorld) {
		for i := range w.b.labels {
			rec, ok := w.st.owners[k.label(i)]
			k.flag(ok)
			if ok {
				exploreEncode(k, exploreOwnerOrder, rec)
			}
		}
	},
	"ownersSwept": func(k *exploreKey, w *exploreWorld) { k.swept(w.st.ownersSwept) },
}

var exploreDeviceFields = exploreFields[Device]{
	// The map key.
	"Ref":          exploreConcrete(func(k *exploreKey, d Device) { k.refName(d.Ref) }),
	"NodeKey":      func(k *exploreKey, d Device) { k.node(d.NodeKey) },
	"Policy":       func(k *exploreKey, d Device) { k.text(string(d.Policy)) },
	"LeaseExpires": func(k *exploreKey, d Device) { k.deadline(d.LeaseExpires) },
	// A lapsed registration still shows to a delayed read. Its content follows the
	// node key.
	"Registration": func(k *exploreKey, d Device) {
		k.flag(d.Registration != nil)
		if k.concrete && d.Registration != nil {
			k.out = fmt.Append(k.out, *d.Registration)
		}
	},
	"PresenceExpires": func(k *exploreKey, d Device) { k.deadline(d.PresenceExpires) },
}

var exploreHostFields = exploreFields[HostEntry]{
	// The map key.
	"Label":   exploreConcrete(func(k *exploreKey, h HostEntry) { k.text(h.Label) }),
	"NodeKey": func(k *exploreKey, h HostEntry) { k.node(h.NodeKey) },
	// Follows NodeKey in every write here.
	"DiscoKey": exploreConcrete(func(k *exploreKey, h HostEntry) { k.out = append(k.out, h.DiscoKey[:]...) }),
	// Follows NodeKey in every write here.
	"Endpoints": exploreConcrete(func(k *exploreKey, h HostEntry) { k.out = fmt.Append(k.out, h.Endpoints) }),
	// No event sets it.
	"Origin":          exploreConcrete(func(k *exploreKey, h HostEntry) { k.text(h.Origin) }),
	"PresenceExpires": func(k *exploreKey, h HostEntry) { k.deadline(h.PresenceExpires) },
}

var exploreOwnerFields = exploreFields[storedHostOwner]{
	"owner":       func(k *exploreKey, r storedHostOwner) { k.owner(r.owner) },
	"retainUntil": func(k *exploreKey, r storedHostOwner) { k.deadline(r.retainUntil) },
}

var exploreConfirmationFields = exploreFields[storedConfirmation]{
	// Every write under one label has the same value.
	"value":   exploreConcrete(func(k *exploreKey, c storedConfirmation) { k.out = fmt.Append(k.out, c.value) }),
	"expires": func(k *exploreKey, c storedConfirmation) { k.deadline(c.expires) },
}

var (
	exploreStoreOrder        = exploreOrdered[memoryStore](exploreStoreFields)
	exploreDeviceOrder       = exploreOrdered[Device](exploreDeviceFields)
	exploreHostOrder         = exploreOrdered[HostEntry](exploreHostFields)
	exploreOwnerOrder        = exploreOrdered[storedHostOwner](exploreOwnerFields)
	exploreConfirmationOrder = exploreOrdered[storedConfirmation](exploreConfirmationFields)
)

// exploreOrdered returns the entries for T's fields in declaration order.
func exploreOrdered[T, V any](fields exploreFields[V]) []func(*exploreKey, V) {
	typ := reflect.TypeFor[T]()
	ordered := make([]func(*exploreKey, V), typ.NumField())
	for i := range ordered {
		ordered[i] = fields[typ.Field(i).Name]
	}
	return ordered
}

func exploreEncode[V any](k *exploreKey, ordered []func(*exploreKey, V), v V) {
	for _, encode := range ordered {
		if encode != nil {
			encode(k, v)
		}
	}
}

// exploreAudit fails on a field of T that has no entry, on an entry without a field,
// and on a nil entry for anything but a lock: the merge check cannot see a field
// that both forms of a state leave out.
func exploreAudit[T, V any](t *testing.T, fields exploreFields[V]) {
	t.Helper()
	typ := reflect.TypeFor[T]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		encode, ok := fields[field.Name]
		if !ok {
			t.Fatalf("field audit: %s.%s is not classified", typ.Name(), field.Name)
		}
		if encode == nil && field.Type != reflect.TypeFor[sync.Mutex]() {
			t.Fatalf("field audit: %s.%s has no encoder", typ.Name(), field.Name)
		}
	}
	if typ.NumField() != len(fields) {
		t.Fatalf("field audit: %s has %d fields and %d entries", typ.Name(), typ.NumField(), len(fields))
	}
}

// exploreModel is the Store contract written a second time, kept by label. Where the
// contract leaves a choice it takes the memory store's: an expired owner record is
// dropped at the label's next call with a time, or by a sweep, which runs at most
// once in a quarter of HostOwnerRetention.
type exploreModel struct {
	swept   time.Time
	labels  map[string]*exploreLabel
	devices map[DeviceRef]Device // a lapsed one stays until a write drops it
}

type exploreLabel struct {
	held      bool // the store has an owner record
	owner     HostOwner
	until     time.Time
	host      *HostEntry
	confirmed map[DeviceRef]storedConfirmation
}

func (m *exploreModel) label(name string) *exploreLabel {
	if m.labels[name] == nil {
		m.labels[name] = &exploreLabel{}
	}
	return m.labels[name]
}

func (l *exploreLabel) expire(now time.Time) {
	if l.held && !now.Before(l.until) {
		*l = exploreLabel{}
	}
}

// extend keeps the record for HostOwnerRetention past deadline, or past now when the
// deadline has passed, and never shortens it.
func (l *exploreLabel) extend(deadline, now time.Time) {
	if now.After(deadline) {
		deadline = now
	}
	if until := deadline.Add(HostOwnerRetention); until.After(l.until) {
		l.until = until
	}
}

// release drops what the owner wrote. The record keeps its deadline and takes a new
// owner that the model learns from the store.
func (l *exploreLabel) release() {
	l.owner, l.host, l.confirmed = "", nil, nil
}

func (l *exploreLabel) owns(owner HostOwner, now time.Time) error {
	l.expire(now)
	switch {
	case owner == "":
		return ErrStaleHost
	case !l.held:
		return ErrHostUnclaimed
	case l.owner != owner:
		return ErrStaleHost
	}
	return nil
}

func (m *exploreModel) sweep(now time.Time) {
	if now.Sub(m.swept) < HostOwnerRetention/4 {
		return
	}
	m.swept = now
	for _, l := range m.labels {
		l.expire(now)
	}
}

func (m *exploreModel) hostOwner(name string, now time.Time) HostOwner {
	m.sweep(now)
	l := m.label(name)
	l.expire(now)
	return l.owner
}

func (m *exploreModel) claim(h HostEntry, prev, owner HostOwner, now time.Time) error {
	if owner == "" {
		return ErrStaleHost
	}
	m.sweep(now)
	l := m.label(h.Label)
	l.expire(now)
	switch l.owner {
	case owner:
		return nil
	case prev:
	default:
		return ErrStaleHost
	}
	*l = exploreLabel{held: true, owner: owner}
	l.extend(h.PresenceExpires, now)
	if now.Before(h.PresenceExpires) {
		m.listHost(h, now)
	}
	return nil
}

func (m *exploreModel) put(h HostEntry, owner HostOwner, now time.Time) error {
	m.sweep(now)
	l := m.label(h.Label)
	if err := l.owns(owner, now); err != nil {
		return err
	}
	l.extend(h.PresenceExpires, now)
	if !now.Before(h.PresenceExpires) {
		l.host = nil
		return nil
	}
	m.listHost(h, now)
	return nil
}

// listHost gives the live host h its node key: the device that holds it goes, and so
// does every other label's entry under it. A label whose host is still live is
// released. A lapsed entry goes alone, and its label keeps its owner and
// confirmations.
func (m *exploreModel) listHost(h HostEntry, now time.Time) {
	for ref, d := range m.devices {
		if d.NodeKey == h.NodeKey {
			m.remove(ref)
		}
	}
	for name, l := range m.labels {
		switch {
		case name == h.Label || l.host == nil || l.host.NodeKey != h.NodeKey:
		case now.Before(l.host.PresenceExpires):
			l.release()
		default:
			l.host = nil
		}
	}
	m.label(h.Label).host = &h
}

func (m *exploreModel) del(name string, owner HostOwner) error {
	l := m.label(name)
	if !l.held || l.owner != owner {
		return ErrStaleHost
	}
	l.release()
	return nil
}

func (m *exploreModel) confirm(name string, owner HostOwner, ref DeviceRef, c *protocol.Confirmation, expires, now time.Time) error {
	l := m.label(name)
	if err := l.owns(owner, now); err != nil {
		return err
	}
	if c == nil || !now.Before(expires) {
		delete(l.confirmed, ref)
		return nil
	}
	if l.confirmed == nil {
		l.confirmed = map[DeviceRef]storedConfirmation{}
	}
	l.confirmed[ref] = storedConfirmation{*c, expires}
	l.extend(expires, now)
	return nil
}

func (m *exploreModel) hosts(now time.Time) []HostEntry {
	m.sweep(now)
	var listed []HostEntry
	for _, name := range slices.Sorted(maps.Keys(m.labels)) {
		if h := m.labels[name].host; h != nil && now.Before(h.PresenceExpires) {
			listed = append(listed, *h)
		}
	}
	return listed
}

func (m *exploreModel) confirmations(ref DeviceRef, now time.Time) map[string]protocol.Confirmation {
	live := map[string]protocol.Confirmation{}
	for name, l := range m.labels {
		if c, ok := l.confirmed[ref]; ok && now.Before(c.expires) {
			live[name] = c.value
		}
	}
	return live
}

// remove drops an enrollment with its confirmations.
func (m *exploreModel) remove(ref DeviceRef) {
	delete(m.devices, ref)
	for _, l := range m.labels {
		delete(l.confirmed, ref)
	}
}

func (m *exploreModel) enroll(d Device, replacing []byte, limit int, now time.Time) (protocol.NodeKey, error) {
	var none protocol.NodeKey
	for _, l := range m.labels {
		if l.host != nil && l.host.NodeKey == d.NodeKey && now.Before(l.host.PresenceExpires) {
			return none, ErrNodeKeyConflict
		}
	}
	for ref, other := range m.devices {
		if ref != d.Ref && other.NodeKey == d.NodeKey && now.Before(other.LeaseExpires) {
			return none, ErrNodeKeyConflict
		}
	}
	// A lapsed enrollment goes when another takes its key or when its account is
	// written.
	for ref, other := range m.devices {
		if ref != d.Ref && other.NodeKey == d.NodeKey || ref.Account == d.Ref.Account && !now.Before(other.LeaseExpires) {
			m.remove(ref)
		}
	}
	old, exists := m.devices[d.Ref]
	if !exists && len(m.list(d.Ref.Account, now)) >= limit {
		return none, ErrDeviceLimit
	}
	displaced := none
	switch {
	case exists && old.NodeKey != d.NodeKey:
		displaced = old.NodeKey
		d.Policy = replacing
		m.remove(d.Ref)
	case exists && old.Registration != nil && now.Before(old.PresenceExpires):
		d.Registration, d.PresenceExpires = old.Registration, old.PresenceExpires
	case exists:
		d.PresenceExpires = old.PresenceExpires
	}
	m.devices[d.Ref] = d
	return displaced, nil
}

func (m *exploreModel) register(ref DeviceRef, reg protocol.Registration, expires, now time.Time) error {
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) || d.NodeKey != reg.NodeKey {
		return ErrNotFound
	}
	d.Registration, d.PresenceExpires = &reg, expires
	m.devices[ref] = d
	return nil
}

func (m *exploreModel) deleteIf(ref DeviceRef, key protocol.NodeKey, policy []byte, now time.Time) bool {
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) || d.NodeKey != key || !bytes.Equal(d.Policy, policy) {
		return false
	}
	m.remove(ref)
	return true
}

func (m *exploreModel) device(ref DeviceRef, now time.Time) (Device, error) {
	d, ok := m.devices[ref]
	if !ok || !now.Before(d.LeaseExpires) {
		return Device{}, ErrNotFound
	}
	if !now.Before(d.PresenceExpires) {
		d.Registration = nil
	}
	return d, nil
}

func (m *exploreModel) byKey(key protocol.NodeKey, now time.Time) (Device, error) {
	for ref, d := range m.devices {
		if d.NodeKey == key {
			return m.device(ref, now)
		}
	}
	return Device{}, ErrNotFound
}

func (m *exploreModel) list(account AccountID, now time.Time) []Device {
	var live []Device
	for ref := range m.devices {
		if d, err := m.device(ref, now); err == nil && ref.Account == account {
			live = append(live, d)
		}
	}
	slices.SortFunc(live, func(a, b Device) int { return strings.Compare(string(a.Ref.Device), string(b.Ref.Device)) })
	return live
}
