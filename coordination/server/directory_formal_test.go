package server

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// The local rules of Directory, as formal/directory_revocation reads them. Each
// local state of one node key is built in a real Directory, one of its methods
// runs on it, and what the method leaves is the row's result.

const revocationTable = "testdata/directory_revocation_table.tla"

var updateRevocationTable = flag.Bool("update-directory_revocation-table", false, "write "+revocationTable)

var (
	revocationNow = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	revocationKey = protocol.NodeKey{30: 1, 31: 1}
)

// revocationLocal is one key's local state: the cached entry ("no", "miss" or a
// device), the read in flight with its answer ("absent" or a device), whether it
// reads again and whether its device was rechecked, and what the refresh pass in
// flight does with the key's entry: "rechecked" reads the key again.
type revocationLocal struct {
	entry      string
	on         bool
	answer     string
	again, hit bool
	slot       string
}

func (l revocationLocal) String() string {
	return fmt.Sprintf("<<%q, <<%s, %q, %s, %s>>, %q>>", l.entry, revocationBool(l.on), l.answer, revocationBool(l.again), revocationBool(l.hit), l.slot)
}

// revocationResult is what one method leaves. read is "off", "same" for the
// attempt that was in flight or "new" for one that reads the store again.
type revocationResult struct {
	entry, read string
	again, hit  bool
	slot        string
}

func (r revocationResult) String() string {
	return fmt.Sprintf("<<%q, %q, %s, %s, %q>>", r.entry, r.read, revocationBool(r.again), revocationBool(r.hit), r.slot)
}

func revocationBool(b bool) string { return strings.ToUpper(fmt.Sprint(b)) }

// revocationLocals is every local state, in the order the table lists them.
func revocationLocals() []revocationLocal {
	devices := []string{"d1", "d2"}
	reads := []revocationLocal{{answer: "absent"}}
	for _, again := range []bool{false, true} {
		reads = append(reads, revocationLocal{on: true, answer: "absent", again: again})
		for _, d := range devices {
			for _, hit := range []bool{false, true} {
				reads = append(reads, revocationLocal{on: true, answer: d, again: again, hit: hit})
			}
		}
	}
	var all []revocationLocal
	for _, entry := range []string{"no", "miss", "d1", "d2"} {
		slots := []string{"none"}
		switch entry {
		case "miss":
			slots = append(slots, "miss")
		case "d1", "d2":
			slots = append(slots, "keep", "gone", "rechecked")
		}
		for _, read := range reads {
			for _, slot := range slots {
				l := read
				l.entry, l.slot = entry, slot
				all = append(all, l)
			}
		}
	}
	return all
}

// revocationStore holds each read until the test releases it. The read then
// returns err, or for a refresh pass devices.
type revocationStore struct {
	Store
	arrived, release chan struct{}
	devices          []Device
	err              error
}

func (s *revocationStore) wait(ctx context.Context) error {
	s.arrived <- struct{}{}
	select {
	case <-s.release:
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *revocationStore) DeviceByNodeKey(ctx context.Context, _ protocol.NodeKey, _ time.Time) (Device, error) {
	return Device{}, s.wait(ctx)
}

func (s *revocationStore) ListDevices(ctx context.Context, _ AccountID, _ time.Time) ([]Device, error) {
	err := s.wait(ctx)
	return s.devices, err
}

func (s *revocationStore) Hosts(ctx context.Context, _ time.Time) ([]HostEntry, error) {
	return nil, s.wait(ctx)
}

func revocationRef(device string) DeviceRef {
	return DeviceRef{Account: "a", Device: DeviceID(device)}
}

func revocationPeer(device string) *PeerEntry {
	return &PeerEntry{NodeKey: revocationKey, Ref: revocationRef(device), Expires: revocationNow.Add(time.Hour)}
}

type revocationRig struct {
	d  *Directory
	st *revocationStore
}

func newRevocationRig() revocationRig {
	st := &revocationStore{arrived: make(chan struct{}, 1), release: make(chan struct{})}
	return revocationRig{d: NewDirectory(st, DirectoryOptions{Clock: func() time.Time { return revocationNow }}), st: st}
}

func (r revocationRig) setEntry(entry string) {
	switch entry {
	case "no":
		if e := r.d.entries[revocationKey]; e != nil {
			r.d.remove(e)
		}
	case "miss":
		r.d.put(revocationKey, nil, revocationNow)
	default:
		r.d.put(revocationKey, revocationPeer(entry), revocationNow)
	}
}

func (r revocationRig) setRead(l revocationLocal) *directoryRead {
	if !l.on {
		return nil
	}
	read := &directoryRead{key: revocationKey, done: make(chan struct{}), again: l.again}
	if l.hit {
		read.recheck = []DeviceRef{revocationRef(l.answer)}
	}
	r.d.pending[revocationKey] = read
	return read
}

func (r revocationRig) value() *cacheEntry {
	if e := r.d.entries[revocationKey]; e != nil {
		return e.Value.(*cacheEntry)
	}
	return nil
}

// result reads what a method left of l, whose entry was held as before and whose
// read in flight was read.
func (r revocationRig) result(l revocationLocal, before *cacheEntry, read *directoryRead) revocationResult {
	got := revocationResult{entry: "no", read: "off", slot: "none"}
	value := r.value()
	switch {
	case value == nil:
	case value.peer == nil:
		got.entry = "miss"
	default:
		got.entry = string(value.peer.Ref.Device)
	}
	switch current := r.d.pending[revocationKey]; {
	case current == nil:
	case current != read:
		got.read = "new"
	default:
		got.read, got.again = "same", current.again
		got.hit = slices.Contains(current.recheck, revocationRef(l.answer))
	}
	// The pass holds the value it saw; a replaced or dropped one is no longer its,
	// unless it was only rechecked and so shares the peer.
	switch {
	case value == nil || before == nil:
	case value == before:
		got.slot = l.slot
	case value.peer != nil && value.peer == before.peer && l.slot != "none":
		got.slot = "rechecked"
	}
	return got
}

// finish releases a read that the row's method started and waits for it to end.
func (r revocationRig) finish(before *directoryRead) {
	current := r.d.pending[revocationKey]
	if current == nil || current == before {
		return
	}
	<-r.st.arrived
	r.st.err = ErrUnavailable
	r.st.release <- struct{}{}
	<-current.done
}

// revocationCall runs call on l and reports what it left.
func revocationCall(l revocationLocal, call func(revocationRig)) revocationResult {
	r := newRevocationRig()
	r.setEntry(l.entry)
	read := r.setRead(l)
	before := r.value()
	call(r)
	got := r.result(l, before, read)
	r.finish(read)
	return got
}

// revocationLand ends l's read with its answer, with an error, or with its answer
// past the read's deadline.
func revocationLand(t *testing.T, l revocationLocal, how string) revocationResult {
	r := newRevocationRig()
	r.setEntry(l.entry)
	read := r.setRead(l)
	before := r.value()
	ctx := t.Context()
	var peer PeerEntry
	var err error
	ok := l.answer != "absent"
	if ok {
		peer = *revocationPeer(l.answer)
	}
	switch how {
	case "error":
		peer, ok, err = PeerEntry{}, false, ErrUnavailable
	case "late":
		ended, cancel := context.WithCancel(ctx)
		cancel()
		ctx = ended
	}
	landed := r.d.land(ctx, read, peer, ok, err)
	got := r.result(l, before, read)
	if !landed && got.read == "same" && !read.again && len(read.recheck) == 0 {
		got.read, got.hit = "new", false
	}
	return got
}

// revocationNote starts a refresh pass beside l's read and reports what the
// pass has done to the key before it applies anything.
func revocationNote(t *testing.T, l revocationLocal) revocationResult {
	var got revocationResult
	synctest.Test(t, func(t *testing.T) {
		r := newRevocationRig()
		r.setEntry(l.entry)
		read := r.setRead(l)
		before := r.value()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.d.refresh(ctx)
		}()
		// The pass waits in its store read, or, holding nothing, for the read.
		synctest.Wait()
		got = r.result(l, before, read)
		cancel()
		<-done
	})
	return got
}

// revocationCommit runs one refresh pass that holds l's slot for the key, and
// gives the key l's entry and read before the pass applies what it read. found
// is the pass's answer for a rechecked entry; "keep" and "gone" name their own.
func revocationCommit(t *testing.T, l revocationLocal, found bool) revocationResult {
	var got revocationResult
	synctest.Test(t, func(t *testing.T) {
		r := newRevocationRig()
		// A pass that holds nothing for the key's value holds an earlier one.
		held := l.entry
		if l.slot == "none" {
			held = "d1"
		}
		r.setEntry(held)
		if l.slot == "keep" || l.slot == "rechecked" && found {
			lease := revocationNow.Add(time.Hour)
			r.st.devices = []Device{{Ref: revocationRef(l.entry), NodeKey: revocationKey, LeaseExpires: lease, PresenceExpires: lease, Registration: &protocol.Registration{NodeKey: revocationKey}}}
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.d.refresh(ctx)
		}()
		<-r.st.arrived
		switch l.slot {
		case "none":
			r.setEntry(l.entry)
		case "rechecked":
			r.d.Recheck(revocationRef(l.entry))
		}
		read := r.setRead(l)
		r.st.release <- struct{}{}
		// The pass has applied its answer: it returned, or waits for the read it
		// needs. Either way it holds nothing.
		synctest.Wait()
		got = r.result(l, nil, read)
		r.finish(read)
		cancel()
		<-done
	})
	return got
}

// revocationRows renders one set of the table.
func revocationRows(b *strings.Builder, name string, rows []string) {
	fmt.Fprintf(b, "%s == {\n  %s\n}\n", name, strings.Join(rows, ",\n  "))
}

func revocationRow(key, value any) string { return fmt.Sprintf("<< %v, %v >>", key, value) }

// revocationCompare fails when the committed table differs from got.
func revocationCompare(t *testing.T, path string, update bool, got string) {
	t.Helper()
	if update {
		requireNoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		requireNoError(t, os.WriteFile(path, []byte(got), 0o644))
		return
	}
	want, err := os.ReadFile(path)
	requireNoError(t, err)
	if got == string(want) {
		return
	}
	code, committed := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	line := 0
	for line < len(code) && line < len(committed) && code[line] == committed[line] {
		line++
	}
	at := func(lines []string) string {
		if line < len(lines) {
			return lines[line]
		}
		return "(end)"
	}
	t.Fatalf("%s differs at line %d\ncode:      %s\ncommitted: %s", path, line+1, at(code), at(committed))
}

func TestDirectoryRevocationTable(t *testing.T) {
	locals := revocationLocals()
	var lookup, reload, invalidate, recheck, landOK, landError, landLate, note, commit []string
	for _, l := range locals {
		lookup = append(lookup, revocationRow(l, revocationCall(l, func(r revocationRig) {
			r.d.Lookup(t.Context(), revocationKey)
		})))
		reload = append(reload, revocationRow(l, revocationCall(l, func(r revocationRig) {
			// An ended context makes Reload return without waiting for the read.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			r.d.Reload(ctx, revocationKey)
		})))
		invalidate = append(invalidate, revocationRow(l, revocationCall(l, func(r revocationRig) {
			r.d.Invalidate(revocationKey)
		})))
		if l.on {
			landOK = append(landOK, revocationRow(l, revocationLand(t, l, "ok")))
			landError = append(landError, revocationRow(l, revocationLand(t, l, "error")))
			landLate = append(landLate, revocationRow(l, revocationLand(t, l, "late")))
		}
		if l.slot == "none" {
			note = append(note, revocationRow(l, revocationNote(t, l)))
		}
		applied := revocationCommit(t, l, false)
		if l.slot == "rechecked" {
			if found := revocationCommit(t, l, true); found != applied {
				t.Errorf("a pass treats the rechecked %v as %v when it finds the device and %v when it does not", l, found, applied)
			}
		}
		commit = append(commit, revocationRow(l, applied))
	}
	for _, device := range []string{"d1", "d2"} {
		for _, l := range locals {
			recheck = append(recheck, revocationRow(fmt.Sprintf("<<%q, %v>>", device, l), revocationCall(l, func(r revocationRig) {
				r.d.Recheck(revocationRef(device))
			})))
		}
	}

	var b strings.Builder
	b.WriteString("---- MODULE directory_revocation_table ----\n\\* Generated by TestDirectoryRevocationTable; do not edit.\n")
	revocationRows(&b, "LookupRows", lookup)
	revocationRows(&b, "ReloadRows", reload)
	revocationRows(&b, "InvalidateRows", invalidate)
	revocationRows(&b, "RecheckRows", recheck)
	revocationRows(&b, "LandOkRows", landOK)
	revocationRows(&b, "LandErrorRows", landError)
	revocationRows(&b, "LandLateRows", landLate)
	revocationRows(&b, "NoteRows", note)
	revocationRows(&b, "CommitRows", commit)
	b.WriteString("====\n")
	revocationCompare(t, revocationTable, *updateRevocationTable, b.String())
}
