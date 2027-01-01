package server

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// formal/host_handover/HostHandover.tla does not model the store: it reads the store's answers from
// testdata/host_handover_table.tla. This test makes each of the model's calls on a memory store in every state the
// model gives a label, and holds the file to the answers. It also holds the store to what the model's steps for passing
// time assume: an expired entry or confirmation answers as a missing one, and a record past its retention as no record.
// A read dated before a write, as a delayed one is, still returns what had expired by then, so the test also holds that
// such a read never finds the key a write listed under a second label.

var updateHandoverTable = flag.Bool("update-host_handover-table", false, "write "+handoverTablePath)

const (
	handoverTablePath = "testdata/host_handover_table.tla"
	handoverLabel     = "L1"
	handoverOtherName = "L2"
	handoverLife      = 30 * time.Second
)

var (
	handoverNow = time.Unix(1_800_000_000, 0)
	handoverRef = DeviceRef{Account: "account", Device: "device"}
	// handoverOwners are the table's owner values. "rel" is a released value the store still records, "dead" one it no
	// longer records.
	handoverOwners = map[string]HostOwner{"none": "", "o1": "owner-1", "o2": "owner-2", "rel": "released",
		"dead": "dead", "other": "owner-other"}
	handoverKeys   = map[string]protocol.NodeKey{"k1": {1}, "k2": {2}, "unrelated": {3}}
	handoverBefore = protocol.Confirmation{Peer: protocol.NodeKey{4}}
	handoverAfter  = protocol.Confirmation{Peer: protocol.NodeKey{5}}
)

// handoverInput is the left side of a row, in the table's order.
type handoverInput struct {
	call, by, prev string
	expired        bool
	key            string
	record, entry  string
	confirmed      bool
	other          bool // another label's live entry holds key
}

// handoverOutput is the right side of a row. "keep" leaves what was there.
type handoverOutput struct {
	result, record, entry, confirmation string
	released                            bool // the other label was released
}

func handoverBool(b bool) string { return strings.ToUpper(fmt.Sprint(b)) }

func (in handoverInput) String() string {
	return fmt.Sprintf("<<%q, %q, %q, %s, %q, %q, %q, %s, %s>>", in.call, in.by, in.prev, handoverBool(in.expired),
		in.key, in.record, in.entry, handoverBool(in.confirmed), handoverBool(in.other))
}

func (out handoverOutput) String() string {
	return fmt.Sprintf("<<%q, %q, %q, %q, %s>>", out.result, out.record, out.entry, out.confirmation,
		handoverBool(out.released))
}

// handoverInputs is every row's left side. Only a recorded owner has an entry or a confirmation.
func handoverInputs() []handoverInput {
	type state struct {
		record, entry string
		confirmed     bool
	}
	states := []state{{"none", "none", false}, {"rel", "none", false}}
	for _, owner := range []string{"o1", "o2"} {
		for _, entry := range []string{"none", "k1", "k2"} {
			states = append(states, state{owner, entry, false}, state{owner, entry, true})
		}
	}
	flags := []bool{false, true}
	var all []handoverInput
	for _, by := range []string{"o1", "o2"} {
		for _, s := range states {
			for _, expired := range flags {
				for _, key := range []string{"k1", "k2"} {
					for _, other := range flags {
						for _, prev := range []string{"none", "o1", "o2", "rel", "dead"} {
							all = append(all, handoverInput{"claim", by, prev, expired, key, s.record, s.entry, s.confirmed, other})
						}
						all = append(all, handoverInput{"put", by, "-", expired, key, s.record, s.entry, s.confirmed, other})
					}
				}
				all = append(all, handoverInput{"set", by, "-", expired, "-", s.record, s.entry, s.confirmed, false})
			}
			for _, call := range []string{"clear", "del"} {
				all = append(all, handoverInput{call, by, "-", false, "-", s.record, s.entry, s.confirmed, false})
			}
		}
	}
	return all
}

// handoverAge is how much time has passed over a row's starting state.
type handoverAge int

const (
	handoverLive      handoverAge = iota
	handoverLapsed                // every entry and confirmation has expired
	handoverForgotten             // and every record's retention has passed
)

// handoverStore returns a memory store in in's starting state. The other label is always listed and confirmed, under
// in's key or an unrelated one.
func handoverStore(in handoverInput, age handoverAge) *memoryStore {
	m := NewMemoryStore().(*memoryStore)
	// No sweep runs within the call: a record goes only when the call reads it.
	m.ownersSwept = handoverNow
	deadline, retain := handoverNow.Add(handoverLife), handoverNow.Add(HostOwnerRetention)
	switch age {
	case handoverLapsed:
		deadline = handoverNow
	case handoverForgotten:
		deadline, retain = handoverNow.Add(-HostOwnerRetention), handoverNow
	}
	m.confirmations[handoverRef] = map[string]storedConfirmation{}
	list := func(label, owner string, key protocol.NodeKey, listed, confirmed bool) {
		m.owners[label] = storedHostOwner{handoverOwners[owner], retain}
		if listed {
			m.hosts[label] = HostEntry{Label: label, NodeKey: key, Origin: "before", PresenceExpires: deadline}
		}
		if confirmed {
			m.confirmations[handoverRef][label] = storedConfirmation{handoverBefore, deadline}
		}
	}
	if in.record != "none" {
		list(handoverLabel, in.record, handoverKeys[in.entry], in.entry != "none", in.confirmed)
	}
	otherKey := "unrelated"
	if in.other {
		otherKey = in.key
	}
	list(handoverOtherName, "other", handoverKeys[otherKey], true, true)
	return m
}

// handoverDo makes in's call on m and returns its result.
func handoverDo(t *testing.T, m *memoryStore, in handoverInput) string {
	t.Helper()
	ctx := t.Context()
	deadline := handoverNow.Add(2 * handoverLife)
	if in.expired {
		deadline = handoverNow
	}
	owner := handoverOwners[in.by]
	h := HostEntry{Label: handoverLabel, NodeKey: handoverKeys[in.key], Origin: "new", PresenceExpires: deadline}
	var err error
	switch in.call {
	case "claim":
		err = m.ClaimHost(ctx, h, handoverOwners[in.prev], owner, handoverNow)
	case "put":
		err = m.PutHost(ctx, h, owner, handoverNow)
	case "set":
		err = m.PutConfirmation(ctx, handoverLabel, owner, handoverRef, &handoverAfter, deadline, handoverNow)
	case "clear":
		err = m.PutConfirmation(ctx, handoverLabel, owner, handoverRef, nil, deadline, handoverNow)
	case "del":
		err = m.DeleteHost(ctx, handoverLabel, owner)
	default:
		t.Fatalf("no call %q", in.call)
	}
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrStaleHost):
		return "stale"
	case errors.Is(err, ErrHostUnclaimed):
		return "unclaimed"
	}
	t.Fatalf("%v: %v", in, err)
	return ""
}

type handoverEntry struct {
	origin string
	key    protocol.NodeKey
}

// handoverShown is what a caller can read of one label; a zero value is nothing.
type handoverShown struct {
	owner        HostOwner
	entry        handoverEntry
	confirmation protocol.Confirmation
}

func handoverRead(t *testing.T, m *memoryStore, label string) handoverShown {
	t.Helper()
	owner, err := m.HostOwner(t.Context(), label, handoverNow)
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := m.Hosts(t.Context(), handoverNow)
	if err != nil {
		t.Fatal(err)
	}
	confirmations, err := m.Confirmations(t.Context(), handoverRef, handoverNow)
	if err != nil {
		t.Fatal(err)
	}
	shown := handoverShown{owner: owner, confirmation: confirmations[label]}
	for _, h := range hosts {
		if h.Label == label {
			shown.entry = handoverEntry{h.Origin, h.NodeKey}
		}
	}
	return shown
}

// handoverClass names an owner value as the table does: one the store minted itself is a released one.
func handoverClass(owner HostOwner) string {
	for _, name := range []string{"none", "o1", "o2"} {
		if handoverOwners[name] == owner {
			return name
		}
	}
	return "rel"
}

// handoverAnswer is the right side of in's row: what the call changed, as a caller reads it.
func handoverAnswer(t *testing.T, in handoverInput) handoverOutput {
	t.Helper()
	start := handoverStore(in, handoverLive)
	before, otherBefore := handoverRead(t, start, handoverLabel), handoverRead(t, start, handoverOtherName)
	m := handoverStore(in, handoverLive)
	out := handoverOutput{result: handoverDo(t, m, in), record: "keep", entry: "keep", confirmation: "keep"}
	after, otherAfter := handoverRead(t, m, handoverLabel), handoverRead(t, m, handoverOtherName)
	if after.owner != before.owner {
		out.record = handoverClass(after.owner)
	}
	switch after.entry {
	case before.entry:
	case handoverEntry{}:
		out.entry = "none"
	case handoverEntry{"new", handoverKeys[in.key]}:
		out.entry = in.key
	default:
		t.Fatalf("%v left the entry %+v, which the table cannot say", in, after.entry)
	}
	switch after.confirmation {
	case before.confirmation:
	case protocol.Confirmation{}:
		out.confirmation = "none"
	case handoverAfter:
		out.confirmation = "new"
	default:
		t.Fatalf("%v left the confirmation %+v, which the table cannot say", in, after.confirmation)
	}
	want := otherBefore
	if otherAfter.owner != otherBefore.owner {
		out.released = true
		want = handoverShown{owner: otherAfter.owner}
		if handoverClass(otherAfter.owner) != "rel" {
			t.Fatalf("%v gave the other label the owner %q", in, otherAfter.owner)
		}
	}
	if otherAfter != want {
		t.Fatalf("%v left the other label %+v, want %+v", in, otherAfter, want)
	}
	return out
}

// handoverAged holds in's call on an aged state to the same call on the state without what has expired.
func handoverAged(t *testing.T, in handoverInput, age handoverAge) {
	t.Helper()
	bare := in
	bare.entry, bare.confirmed, bare.other = "none", false, false
	if age == handoverForgotten {
		bare.record = "none"
	}
	call := func(in handoverInput, age handoverAge) (result string, shown handoverShown, released bool) {
		start := handoverRead(t, handoverStore(in, age), handoverOtherName)
		m := handoverStore(in, age)
		result = handoverDo(t, m, in)
		shown = handoverRead(t, m, handoverLabel)
		if shown.entry.origin == "new" {
			handoverOneLabel(t, m, in)
		}
		shown.owner = handoverOwners[handoverClass(shown.owner)]
		return result, shown, handoverRead(t, m, handoverOtherName).owner != start.owner
	}
	result, shown, released := call(in, age)
	wantResult, want, wantReleased := call(bare, handoverLive)
	// DeleteHost takes no time, so it still finds a record that no other call has made the store drop.
	if in.call == "del" && age == handoverForgotten {
		wantResult = result
	}
	if result != wantResult || shown != want || released != wantReleased {
		t.Fatalf("%v at age %d: %s %+v released=%t, without what expired %s %+v released=%t", in, age, result, shown,
			released, wantResult, want, wantReleased)
	}
}

// handoverOneLabel fails when a read dated before everything expired returns the listed key under two labels, which
// protocol validation refuses.
func handoverOneLabel(t *testing.T, m *memoryStore, in handoverInput) {
	t.Helper()
	hosts, err := m.Hosts(t.Context(), handoverNow.Add(-3*HostOwnerRetention))
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, h := range hosts {
		if h.NodeKey == handoverKeys[in.key] {
			labels = append(labels, h.Label)
		}
	}
	if len(labels) != 1 {
		t.Fatalf("%v: a read dated before the call returns the key %s under %d labels: %v", in, in.key, len(labels), labels)
	}
}

// handoverFields fails when a type the states are built from has a field the builder does not know.
func handoverFields(t *testing.T, typ reflect.Type, want ...string) {
	t.Helper()
	got := make([]string, typ.NumField())
	for i := range got {
		got[i] = typ.Field(i).Name
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%v has the fields %v, handoverStore knows %v", typ, got, want)
	}
}

func TestHostHandoverStoreTable(t *testing.T) {
	handoverFields(t, reflect.TypeFor[memoryStore](), "mu", "devices", "byNode", "accounts", "hosts", "confirmations",
		"owners", "ownersSwept")
	handoverFields(t, reflect.TypeFor[storedHostOwner](), "owner", "retainUntil")
	handoverFields(t, reflect.TypeFor[storedConfirmation](), "value", "expires")

	var table bytes.Buffer
	table.WriteString(`------------------------- MODULE host_handover_table -------------------------
(* The memory store's answers, one row for each call in each state of a label. Generated by
   TestHostHandoverStoreTable in coordination/server; do not edit. Run that test with -update-host_handover-table.

   <<call, owner, prev, what it carries has expired, key, record, entry, confirmed,
     another label's live entry holds the key>>, <<result, record, entry, confirmation, the other label is released>> *)
StoreRows == {
`)
	inputs := handoverInputs()
	for i, in := range inputs {
		out := handoverAnswer(t, in)
		handoverAged(t, in, handoverLapsed)
		handoverAged(t, in, handoverForgotten)
		separator := ","
		if i == len(inputs)-1 {
			separator = ""
		}
		fmt.Fprintf(&table, "    <<%v, %v>>%s\n", in, out, separator)
	}
	table.WriteString("}\n=============================================================================\n")

	if *updateHandoverTable {
		if err := os.MkdirAll(filepath.Dir(handoverTablePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(handoverTablePath, table.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	held, err := os.ReadFile(handoverTablePath)
	if err != nil {
		t.Fatalf("%v: write it with -update-host_handover-table", err)
	}
	got, want := strings.Split(table.String(), "\n"), strings.Split(string(held), "\n")
	for i := range max(len(got), len(want)) {
		var g, w string
		if i < len(got) {
			g = got[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if g != w {
			t.Fatalf("%s line %d does not hold the store's answer\n store: %s\n file:  %s", handoverTablePath, i+1, g, w)
		}
	}
}
