package signaling

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/server"
)

// The stream registration and forwarder rules of Region, as
// formal/directory_revocation reads them. Each state of two device streams, or of
// two forwarders, is put into a real Region, one event runs on it, and what the
// event leaves is the row's result.

const revocationRegionTable = "../server/testdata/directory_revocation_region_table.tla"

var updateRevocationRegionTable = flag.Bool("update-directory_revocation-table", false, "write "+revocationRegionTable)

// revocationStream is one device stream: its status and the name of its node key.
// "checked" passed admission and is not yet registered. "dropped" closed before
// admission, "cclosed" between admission and registration, and "closed" after
// it. "stale" is closed and holds the registration of its key.
type revocationStream struct{ status, key string }

var revocationFree = revocationStream{"free", "none"}

func (s revocationStream) String() string { return fmt.Sprintf("<<%q, %q>>", s.status, s.key) }

func (s revocationStream) registered() bool { return s.status == "admitted" || s.status == "stale" }

var revocationStreamKeys = []string{"k1", "k2"}

// revocationStreamPairs is every state of two streams in which one key has at
// most one registration.
func revocationStreamPairs() [][2]revocationStream {
	states := []revocationStream{revocationFree}
	for _, status := range []string{"pending", "checked", "admitted", "dropped", "cclosed", "closed", "stale"} {
		for _, k := range revocationStreamKeys {
			states = append(states, revocationStream{status, k})
		}
	}
	var pairs [][2]revocationStream
	for _, a := range states {
		for _, b := range states {
			if !a.registered() || !b.registered() || a.key != b.key {
				pairs = append(pairs, [2]revocationStream{a, b})
			}
		}
	}
	return pairs
}

type revocationRegion struct {
	f     *regionFixture
	peers map[string]server.Principal
}

// build leaves the region holding exactly the two streams, and returns their
// connections, nil for a free stream.
func (g revocationRegion) build(t *testing.T, streams [2]revocationStream) [2]*regionConn {
	r := g.f.r
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.all)
	clear(r.connections)
	var conns [2]*regionConn
	for i, s := range streams {
		if s == revocationFree {
			continue
		}
		ctx, cancel := context.WithCancel(t.Context())
		conn, _ := net.Pipe()
		c := &regionConn{Conn: conn, r: r, ctx: ctx, cancel: cancel, p: g.peers[s.key]}
		switch s.status {
		case "pending", "checked":
			r.all[c] = struct{}{}
		case "admitted":
			r.all[c] = struct{}{}
			c.source = c.p.NodeKey
			r.connections[c.source] = c
		case "stale":
			c.source = c.p.NodeKey
			r.connections[c.source] = c
		case "closed":
			c.source = c.p.NodeKey
		}
		conns[i] = c
	}
	return conns
}

// status reads what an event left of the stream c, which was before.
func (g revocationRegion) status(c *regionConn, before revocationStream) revocationStream {
	if c == nil {
		return before
	}
	r := g.f.r
	r.mu.Lock()
	defer r.mu.Unlock()
	_, open := r.all[c]
	bound := !c.source.IsZero()
	registered := bound && r.connections[c.source] == c
	after := before
	switch {
	case open && registered:
		after.status = "admitted"
	case open && bound:
		after.status = "replaced" // no row of the model's domain has this
	case open:
	case registered:
		after.status = "stale"
	case bound:
		after.status = "closed"
	case before.status == "pending":
		after.status = "dropped"
	case before.status == "checked":
		after.status = "cclosed"
	}
	return after
}

func revocationRegionRows(t *testing.T) []string {
	f := newRegionFixture(t)
	g := revocationRegion{f: f, peers: map[string]server.Principal{"k1": f.p, "k2": f.addDevice(t, key.NewNode(), disco(93), "second")}}
	var rows []string
	row := func(event, subject string, pair [2]revocationStream, run func([2]*regionConn)) {
		conns := g.build(t, pair)
		run(conns)
		rows = append(rows, fmt.Sprintf("<< <<%q, %q, %v, %v>>, <<%v, %v>> >>", event, subject, pair[0], pair[1], g.status(conns[0], pair[0]), g.status(conns[1], pair[1])))
	}
	for _, pair := range revocationStreamPairs() {
		for i, name := range []string{"s1", "s2"} {
			if status := pair[i].status; status == "checked" || status == "cclosed" {
				row("Register", name, pair, func(c [2]*regionConn) { requireNoError(t, c[i].admit(c[i].p.NodeKey)) })
			}
			if pair[i] != revocationFree {
				row("Close", name, pair, func(c [2]*regionConn) { requireNoError(t, c[i].Close()) })
			}
		}
		for _, k := range revocationStreamKeys {
			row("Disconnect", k, pair, func([2]*regionConn) { f.r.Disconnect(g.peers[k].NodeKey) })
		}
	}
	g.build(t, [2]revocationStream{revocationFree, revocationFree})
	return rows
}

func revocationSet(names []string) string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	return "{" + strings.Join(quoted, ", ") + "}"
}

// revocationForwarded registers have for the host key, applies event to the
// forwarder which, and returns the forwarders then registered. Each one a packet
// reaches is removed until a packet reaches none.
func revocationForwarded(t *testing.T, event, which string, have []string) []string {
	f := newRegionFixture(t)
	names := []string{"f1", "f2"}
	forwarders := make(map[string]*regionForwarder, len(names))
	for _, name := range names {
		forwarders[name] = &regionForwarder{packets: make(chan regionForwarded, 1)}
	}
	hk := regionNode(f.host)
	for _, name := range have {
		f.r.AddForwarder(hk, forwarders[name])
	}
	if event == "Add" {
		f.r.AddForwarder(hk, forwarders[which])
	} else {
		f.r.RemoveForwarder(hk, forwarders[which])
	}
	c, rd := f.client(t, f.device, f.p, nil)
	var left []string
	for range len(names) + 1 {
		requireNoError(t, c.Send(f.host.Public(), regionPacket(f.disco)))
		// The region forwards on the stream's own read loop, so the pong follows.
		regionBarrier(t, f.ctx, c, rd)
		reached := ""
		for _, name := range names {
			select {
			case <-forwarders[name].packets:
				reached = name
			default:
			}
		}
		if reached == "" {
			break
		}
		left = append(left, reached)
		f.r.RemoveForwarder(hk, forwarders[reached])
	}
	slices.Sort(left)
	return left
}

func TestDirectoryRevocationRegionTable(t *testing.T) {
	regionRows := revocationRegionRows(t)
	var forwarderRows []string
	for _, event := range []string{"Add", "Remove"} {
		for _, which := range []string{"f1", "f2"} {
			for _, have := range [][]string{nil, {"f1"}, {"f2"}, {"f1", "f2"}} {
				after := revocationForwarded(t, event, which, have)
				forwarderRows = append(forwarderRows, fmt.Sprintf("<< <<%q, %q, %s>>, %s >>", event, which, revocationSet(have), revocationSet(after)))
			}
		}
	}

	got := "---- MODULE directory_revocation_region_table ----\n\\* Generated by TestDirectoryRevocationRegionTable; do not edit.\n" +
		"RegionRows == {\n  " + strings.Join(regionRows, ",\n  ") + "\n}\n" +
		"ForwarderRows == {\n  " + strings.Join(forwarderRows, ",\n  ") + "\n}\n====\n"
	if *updateRevocationRegionTable {
		requireNoError(t, os.MkdirAll(filepath.Dir(revocationRegionTable), 0o755))
		requireNoError(t, os.WriteFile(revocationRegionTable, []byte(got), 0o644))
		return
	}
	want, err := os.ReadFile(revocationRegionTable)
	requireNoError(t, err)
	code, committed := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range max(len(code), len(committed)) {
		if i >= len(code) || i >= len(committed) || code[i] != committed[i] {
			t.Fatalf("%s differs from the region at line %d", revocationRegionTable, i+1)
		}
	}
}
