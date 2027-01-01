package engine

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/magicsock"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

var updatePathPublicationTable = flag.Bool("update-path_publication-table", false,
	"write testdata/path_publication_table.tla from the code")

const pathTableFile = "testdata/path_publication_table.tla"

var (
	pathTableAddr  = netip.MustParseAddrPort("192.0.2.1:41641")
	pathTableOther = netip.MustParseAddrPort("192.0.2.2:41641")
	pathTableBools = []bool{false, true}
)

// pathTableSetup is one concrete state of the engine and one value magicsock publishes to it.
type pathTableSetup struct {
	push        string // pong, progress, hold or clear
	had         bool   // the engine holds a record of the peer
	recCurrent  bool   // the record names the peer's current disco key
	recAddr     bool   // the record names the pushed address
	recTimely   bool   // the record's ValidUntil is in the future
	lease       string // valid, lapsed, closed (the engine) or ended (the packet permit)
	pushCurrent bool   // the push names the peer's current disco key
}

// row is the abstract input of the model's Write rule that s stands for.
func (s pathTableSetup) row() (had, live, same, eligible bool) {
	leased := s.lease == "valid"
	clear := s.push == "clear"
	live = s.had && leased && s.recCurrent && s.recTimely
	same = !clear && s.had && s.recAddr && s.recCurrent == s.pushCurrent
	eligible = clear || leased && s.pushCurrent
	return s.had, live, same, eligible
}

// run pushes the value of s and reports what the engine did: whether the record was stored, removed or kept,
// whether a stored record's pong time is new or old, and whether the peer's path epoch advanced.
func (s pathTableSetup) run(t *testing.T) (rec, stamp string, advanced bool) {
	t.Helper()
	e, keys := confirmationEngine(1)
	k := keys[0]
	current, old := e.peers[k].DiscoKey(), key.NewDisco().Public()
	disco := func(isCurrent bool) key.DiscoPublic {
		if isCurrent {
			return current
		}
		return old
	}
	switch s.lease {
	case "lapsed":
		p := e.peerConfig[k]
		p.Expires = time.Now().Add(-time.Second)
		e.peerConfig[k] = p
	case "closed":
		e.closed = true
	case "ended":
		e.config.PacketPermitDeadline = func() time.Time { return time.Now().Add(-time.Second) }
	}
	before := directPath{addr: pathTableOther, disco: disco(s.recCurrent), validUntil: mono.Now().Add(-time.Second),
		lastPong: time.Now().Add(-time.Hour)}
	if s.recAddr {
		before.addr = pathTableAddr
	}
	if s.recTimely {
		before.validUntil = mono.Now().Add(time.Hour)
	}
	if s.had {
		e.paths[k] = before
	}
	p := magicsock.DirectPath{Addr: pathTableAddr, Disco: disco(s.pushCurrent), ValidUntil: mono.Now().Add(2 * time.Hour),
		Latency: time.Millisecond, Changed: true, FromProgress: s.push == "progress"}
	switch s.push {
	case "hold":
		// A hold push only ever shortens a record.
		p.Hold, p.ValidUntil = true, mono.Now().Add(30*time.Minute)
	case "clear":
		p = magicsock.DirectPath{}
	}
	epoch := e.links.peer(k).epoch
	start := time.Now()
	e.directPathPublished(k, p)
	advanced = e.links.peer(k).epoch != epoch

	after, present := e.paths[k]
	switch {
	case s.had && !present:
		return "removed", "none", advanced
	case !present:
		return "kept", "none", advanced
	case s.had && after.addr == before.addr && after.disco == before.disco && after.lastPong.Equal(before.lastPong) &&
		(s.push == "hold" || after.validUntil == before.validUntil):
		return "kept", "none", advanced
	}
	if after.addr != p.Addr || after.disco != p.Disco || after.validUntil != p.ValidUntil {
		t.Fatalf("%+v: stored %v %v until %v, pushed %v %v until %v", s, after.addr, after.disco, after.validUntil,
			p.Addr, p.Disco, p.ValidUntil)
	}
	switch {
	case s.had && after.lastPong.Equal(before.lastPong):
		return "stored", "old", advanced
	case !after.lastPong.Before(start):
		return "stored", "new", advanced
	}
	t.Fatalf("%+v: stored the pong time %v, neither the record's %v nor the push's", s, after.lastPong, before.lastPong)
	return "", "", false
}

func pathTableBool(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }

// pathTableWriteRows runs every concrete setup and groups the outcomes by the row each stands for. All setups of a row
// must give one outcome: the model's rule reads nothing but the row.
func pathTableWriteRows(t *testing.T) []string {
	t.Helper()
	outcomes := map[string]string{}
	from := map[string]pathTableSetup{}
	for _, push := range []string{"pong", "progress", "hold", "clear"} {
		for _, lease := range []string{"valid", "lapsed", "closed", "ended"} {
			// Each of the 32 values of bits sets the five yes-or-no inputs.
			for bits := range 32 {
				s := pathTableSetup{push: push, lease: lease, had: bits&1 != 0, recCurrent: bits&2 != 0,
					recAddr: bits&4 != 0, recTimely: bits&8 != 0, pushCurrent: bits&16 != 0}
				had, live, same, eligible := s.row()
				row := fmt.Sprintf("%q, %s, %s, %s, %s", push, pathTableBool(had), pathTableBool(live),
					pathTableBool(same), pathTableBool(eligible))
				rec, stamp, advanced := s.run(t)
				outcome := fmt.Sprintf("%q, %q, %s", rec, stamp, pathTableBool(advanced))
				if prev, ok := outcomes[row]; ok && prev != outcome {
					t.Fatalf("row <<%s>>: %+v gives %s, %+v gives %s", row, from[row], prev, s, outcome)
				}
				outcomes[row], from[row] = outcome, s
			}
		}
	}
	var rows []string
	for _, push := range []string{"pong", "progress", "hold", "clear"} {
		for bits := range 16 {
			row := fmt.Sprintf("%q, %s, %s, %s, %s", push, pathTableBool(bits&8 != 0), pathTableBool(bits&4 != 0),
				pathTableBool(bits&2 != 0), pathTableBool(bits&1 != 0))
			if outcome, ok := outcomes[row]; ok {
				rows = append(rows, fmt.Sprintf("<<%s, %s>>", row, outcome))
				delete(outcomes, row)
			}
		}
	}
	if len(outcomes) != 0 {
		t.Fatalf("rows outside the table's order: %v", outcomes)
	}
	return rows
}

// pathTableReadyRows runs Engine.Ready's test of the engine's state over a record that is live, lapsed or missing, a
// call that began before or after the record's pong time, and a confirmation that names this engine or does not.
func pathTableReadyRows(t *testing.T) []string {
	t.Helper()
	outcomes := map[string]bool{}
	for _, record := range []string{"live", "lapsed", "none"} {
		for _, since := range pathTableBools {
			for _, confirmation := range []string{"ours", "none", "other peer", "other key", "unusable endpoint"} {
				e, keys := confirmationEngine(1)
				k := keys[0]
				r := directPath{addr: pathTableAddr, disco: e.peers[k].DiscoKey(), validUntil: mono.Now().Add(time.Hour),
					lastPong: time.Now()}
				if record == "lapsed" {
					r.validUntil = mono.Now().Add(-time.Second)
				}
				if record != "none" {
					e.paths[k] = r
				}
				start := r.lastPong
				if !since {
					start = start.Add(time.Nanosecond)
				}
				c := &protocol.Confirmation{Peer: e.PublicKey(), DiscoKey: e.DiscoKey(), Endpoint: pathTableOther}
				switch confirmation {
				case "none":
					c = nil
				case "other peer":
					c.Peer = nodeKey(key.NewNode().Public())
				case "other key":
					c.DiscoKey = discoKey(key.NewDisco().Public())
				case "unusable endpoint":
					c.Endpoint = netip.AddrPort{}
				}
				p := e.peerConfig[k]
				p.Confirmation = c
				e.peerConfig[k] = p
				e.mu.RLock()
				ready := e.readyLocked(k, start)
				e.mu.RUnlock()
				row := fmt.Sprintf("%s, %s, %s", pathTableBool(record == "live"), pathTableBool(since),
					pathTableBool(confirmation == "ours"))
				if prev, ok := outcomes[row]; ok && prev != ready {
					t.Fatalf("row <<%s>>: record %s with confirmation %s gives %t, another state of the row %t", row, record,
						confirmation, ready, prev)
				}
				outcomes[row] = ready
			}
		}
	}
	var rows []string
	for bits := range 8 {
		row := fmt.Sprintf("%s, %s, %s", pathTableBool(bits&4 != 0), pathTableBool(bits&2 != 0), pathTableBool(bits&1 != 0))
		rows = append(rows, fmt.Sprintf("<<%s, %s>>", row, pathTableBool(outcomes[row])))
	}
	return rows
}

// TestPathPublicationTable writes, as a TLA+ module, what the engine does with each value magicsock publishes and when
// Engine.Ready returns, and compares it with the module formal/path_publication checks its own rules against.
func TestPathPublicationTable(t *testing.T) {
	// The table speaks of these fields of a record and no others. A new one needs a place in the rows above.
	audited := []string{"addr", "disco", "validUntil", "lastPong"}
	record := reflect.TypeFor[directPath]()
	for i := range record.NumField() {
		if name := record.Field(i).Name; !slices.Contains(audited, name) {
			t.Fatalf("directPath.%s is not classified", name)
		}
	}
	got := fmt.Sprintf(`---------------------- MODULE path_publication_table ----------------------
\* Written by engine/path_formal_test.go from the code:
\*   go test ./engine -run '^TestPathPublicationTable$' -update-path_publication-table
\* <<push, had a record, it was live, same address and key, peer eligible, record, pong time, epoch advanced>>
WriteRows == {
  %s
}

\* <<live direct path, pong time not before the call, peer's confirmation, ready>>
ReadyRows == {
  %s
}
=============================================================================
`, strings.Join(pathTableWriteRows(t), ",\n  "), strings.Join(pathTableReadyRows(t), ",\n  "))
	if *updatePathPublicationTable {
		if err := os.WriteFile(pathTableFile, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(pathTableFile)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		file, code := strings.Split(string(want), "\n"), strings.Split(got, "\n")
		n := 0
		for n < len(file)-1 && n < len(code)-1 && file[n] == code[n] {
			n++
		}
		t.Fatalf("%s line %d differs from the code, which gives %q for %q", pathTableFile, n+1, code[n], file[n])
	}
}
