package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// The ties of formal/engine_admission to this package. TestEngineAdmissionTable holds the admission decisions to
// testdata/engine_admission_table.tla, which the model checks against its own rule. TestEngineAdmissionReplay makes
// every step of the model on a real engine, over QUIC connections on an in-memory network.

var updateAdmissionTable = flag.Bool("update-engine_admission-table", false, "write testdata/engine_admission_table.tla from the engine's decisions")

const (
	admissionALPN = "admission/1"
	// admissionLong outlasts every test, so no timer of the engine or of quic-go decides anything here.
	admissionLong = 1000 * time.Hour
	// The bounds of formal/engine_admission/EdgeEnum.cfg.
	admissionCap      = 2
	admissionAttempts = 3
)

// The stages of an attempt, as the model numbers them.
const (
	admissionGone = iota
	admissionInReserved
	admissionInDead
	admissionInReleased
	admissionInAdmitted
	admissionInEnded
	admissionInHandler
	admissionOutReserved
	admissionOutAdmitted
	admissionOutEnded
	admissionStages
)

var admissionPolicy = Policy{Loss: LossOff, IdleTimeout: admissionLong}

func admissionQUIC() *quic.Config {
	return &quic.Config{HandshakeIdleTimeout: admissionLong, MaxIdleTimeout: admissionLong, DisablePathMTUDiscovery: true}
}

// admissionOutcome names a refusal as the model does.
func admissionOutcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrShutdown):
		return "shutdown"
	case errors.Is(err, ErrNoLease):
		return "nolease"
	case errors.Is(err, ErrProtocolRefused):
		return "proto"
	case errors.Is(err, net.ErrClosed), errors.Is(err, ErrTransport) && strings.Contains(err.Error(), "ended before admission"):
		return "ended"
	case errors.Is(err, ErrTransport) && strings.Contains(err.Error(), "cap reached"):
		return "cap"
	}
	return err.Error()
}

// admissionNet delivers datagrams between sockets by node key, over channels, so that synctest sees every wait.
type admissionNet struct {
	mu      sync.Mutex
	sockets map[string]*admissionSocket
}

type admissionDatagram struct {
	from net.Addr
	data []byte
}

type admissionSocket struct {
	network *admissionNet
	addr    Addr
	in      chan admissionDatagram
	done    chan struct{}
	once    sync.Once
	// hold, when set, runs before a read deadline takes effect, which is where Transport.Close passes.
	hold func()

	mu      sync.Mutex
	expired chan struct{}
}

func (n *admissionNet) socket(k protocol.NodeKey) *admissionSocket {
	s := &admissionSocket{network: n, addr: Addr{Key: k}, in: make(chan admissionDatagram, 1024), done: make(chan struct{}), expired: make(chan struct{})}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sockets == nil {
		n.sockets = map[string]*admissionSocket{}
	}
	n.sockets[s.addr.String()] = s
	return s
}

func (s *admissionSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	s.mu.Lock()
	expired := s.expired
	s.mu.Unlock()
	select {
	case d := <-s.in:
		return copy(p, d.data), d.from, nil
	case <-expired:
		return 0, nil, os.ErrDeadlineExceeded
	case <-s.done:
		return 0, nil, net.ErrClosed
	}
}

func (s *admissionSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	s.network.mu.Lock()
	peer := s.network.sockets[to.String()]
	s.network.mu.Unlock()
	if peer != nil {
		select {
		case peer.in <- admissionDatagram{from: s.addr, data: slices.Clone(p)}:
		default:
		}
	}
	return len(p), nil
}

func (s *admissionSocket) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && s.hold != nil {
		s.hold()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.expired:
		if t.IsZero() {
			s.expired = make(chan struct{})
		}
	default:
		if !t.IsZero() {
			close(s.expired)
		}
	}
	return nil
}

func (s *admissionSocket) Close() error                   { s.once.Do(func() { close(s.done) }); return nil }
func (s *admissionSocket) LocalAddr() net.Addr            { return s.addr }
func (s *admissionSocket) SetDeadline(t time.Time) error  { return s.SetReadDeadline(t) }
func (*admissionSocket) SetWriteDeadline(time.Time) error { return nil }

// admissionFixture is what every world shares: the identities and their certificates.
type admissionFixture struct {
	listen, dial protocol.NodeKey // the addresses of the engine's two sockets
	peers        [2]protocol.NodeKey
	discos       [2]protocol.DiscoKey
	engineTLS    *tls.Config
	client       *tls.Config // a peer's dial of the engine, which holds it to its pin as the engine's own dials do
	peerTLS      [2]*tls.Config
	pins         [2]string
}

func newAdmissionFixture(t *testing.T) *admissionFixture {
	t.Helper()
	node := func() protocol.NodeKey { return nodeKey(key.NewNode().Public()) }
	f := &admissionFixture{listen: node(), dial: node(), engineTLS: testTLS(t)}
	for p := range f.peers {
		f.peers[p] = node()
		f.discos[p] = discoKey(key.NewDisco().Public())
		f.peerTLS[p] = testTLS(t)
		f.pins[p] = spkiPin(t, f.peerTLS[p])
	}
	verify, err := pinVerifier(spkiPin(t, f.engineTLS))
	if err != nil {
		t.Fatal(err)
	}
	f.client = &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: verify, NextProtos: []string{admissionALPN}, CurvePreferences: []tls.CurveID{tls.X25519}}
	return f
}

// TestEngineAdmissionTable makes every admission decision on the real code, from every bounded local state, and
// compares the results with the committed table.
func TestEngineAdmissionTable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newAdmissionFixture(t)
		network := &admissionNet{}
		serverSocket, clientSocket := network.socket(f.listen), network.socket(f.peers[0])
		server, client := &quic.Transport{Conn: serverSocket}, &quic.Transport{Conn: clientSocket}
		ln, err := server.Listen(&tls.Config{Certificates: f.engineTLS.Certificates, NextProtos: []string{admissionALPN}, MinVersion: tls.VersionTLS13}, admissionQUIC())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = client.Close()
			_ = server.Close()
			_ = clientSocket.Close()
			_ = serverSocket.Close()
		}()
		connect := func() (*quic.Conn, *quic.Conn) {
			t.Helper()
			dialed, err := client.Dial(context.Background(), serverSocket.addr, f.client.Clone(), admissionQUIC())
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := ln.Accept(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return dialed, accepted
		}

		var rows []string
		bools := []bool{false, true}
		word := func(b bool) string { return strings.ToUpper(strconv.FormatBool(b)) }
		for _, call := range []string{"connContext", "reserveDial", "admitAccepted", "admitDialed"} {
			admit := strings.HasPrefix(call, "admit")
			for _, draining := range bools {
				for _, closed := range bools {
					for _, leased := range bools {
						for _, served := range bools {
							for _, bound := range []int{1, 2} {
								for n := range 3 {
									for h := range 3 {
										for _, held := range bools {
											for _, ended := range bools {
												if (held || ended) && !admit || held && h == 0 {
													continue
												}
												row := admissionRow{call: call, draining: draining, closed: closed, served: served, bound: bound, n: n, h: h, held: held}
												// An engine without a lease is so in three ways, which must decide alike.
												leases := []string{"live"}
												if !leased {
													leases = []string{"absent", "expired", "permit ended"}
												}
												in := fmt.Sprintf("<<%q, %s, %s, %s, %s, %d, %d, %d, %s, %s>>", call, word(draining), word(closed), word(leased), word(served), bound, n, h, word(held), word(ended))
												out := ""
												for _, lease := range leases {
													row.lease = lease
													var raw, dialed *quic.Conn
													if admit {
														dialed, raw = connect()
													}
													if ended {
														_ = dialed.CloseWithError(0, "")
														synctest.Wait()
													}
													got := row.decide(t, f, raw)
													if admit {
														_ = dialed.CloseWithError(0, "")
														synctest.Wait()
													}
													if out != "" && got != out {
														t.Fatalf("row %s: an engine with no lease (%s) decides %s, another way of having none %s", in, lease, got, out)
													}
													out = got
												}
												rows = append(rows, "  <<"+in+", "+out+">>")
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}

		var releases []string
		for _, held := range bools {
			for h := range 3 {
				if held && h == 0 {
					continue
				}
				e := newEngineState(Config{})
				k := nodePublic(f.peers[0])
				slot := admissionSlot(e, k, h, held)
				slot.release()
				releases = append(releases, fmt.Sprintf("  <<<<%s, %d>>, %d>>", word(held), h, handshakingOf(e, k)))
			}
		}
		admissionCompare(t, "testdata/engine_admission_table.tla", admissionTableText(rows, releases))
	})
}

type admissionRow struct {
	call             string
	draining, closed bool
	lease            string
	served           bool
	bound, n, h      int
	held             bool
}

// admissionSlot puts h handshakes on k and returns a slot: one of the h when held, else one already freed.
func admissionSlot(e *Engine, k key.NodePublic, h int, held bool) *handshakeSlot {
	e.mu.Lock()
	defer e.mu.Unlock()
	others := h
	if held {
		others--
	}
	if others > 0 {
		e.handshaking[k] = others
	}
	if held {
		return e.reserveHandshakeLocked(k)
	}
	return &handshakeSlot{e: e, k: k, done: true}
}

// decide builds an engine in the row's state, makes its call and returns <<outcome, handshakes, connections>>.
func (r admissionRow) decide(t *testing.T, f *admissionFixture, raw *quic.Conn) string {
	t.Helper()
	k := nodePublic(f.peers[0])
	c := Config{
		Serve:              &ServeConfig{TLS: f.engineTLS, Policy: admissionPolicy, MaxConnsPerPeer: r.bound},
		RelayedDataAllowed: func(protocol.NodeKey) bool { return true },
	}
	if r.lease == "permit ended" {
		c.PacketPermitDeadline = func() time.Time { return time.Time{} }
	}
	e := newEngineState(c)
	e.draining, e.closed = r.draining, r.closed
	switch r.lease {
	case "live", "permit ended":
		e.peerConfig[k] = Peer{NodeKey: f.peers[0], Expires: time.Now().Add(admissionLong)}
	case "expired":
		e.peerConfig[k] = Peer{NodeKey: f.peers[0], Expires: time.Now()}
	}
	proto := Protocol{Name: admissionALPN, CloseCode: 9}
	if r.served {
		e.protocols[admissionALPN] = &protocolEntry{proto: proto, serve: func(*Conn) {}}
	}
	for i := range r.n {
		id := ConnID(1000 + i)
		e.registerConnLocked(&Conn{id: id, peerKey: k})
	}
	slot := admissionSlot(e, k, r.h, r.held)

	var err error
	switch r.call {
	case "connContext":
		_, err = e.connContext(t.Context(), &quic.ClientInfo{RemoteAddr: Addr{Key: f.peers[0]}})
	case "reserveDial":
		_, _, _, err = e.reserveDial(k)
	case "admitAccepted":
		_, err = e.admit(raw, k, Protocol{}, false, slot, false, 0)
	case "admitDialed":
		_, err = e.admit(raw, k, proto, true, slot, true, 0)
	}
	return fmt.Sprintf("<<%q, %d, %d>>", admissionOutcome(err), handshakingOf(e, k), connCountOf(e, k))
}

func admissionTableText(rows, releases []string) string {
	const head = `---- MODULE engine_admission_table ----
\* Written by TestEngineAdmissionTable from the engine's own decisions; do not edit. To write it again:
\*   go test ./engine -run '^TestEngineAdmissionTable$' -update-engine_admission-table
\* A row of Rows is <<<<call, draining, closed, leased, protocol registered, cap, connections, handshakes, slot held,
\* connection ended>>, <<outcome, handshakes after, connections after>>>>. A row of Releases is
\* <<<<slot held, handshakes>>, after>>.
EXTENDS Naturals

Rows == {
`
	return head + strings.Join(rows, ",\n") + "\n}\n\nReleases == {\n" + strings.Join(releases, ",\n") + "\n}\n====\n"
}

func admissionCompare(t *testing.T, path, got string) {
	t.Helper()
	if *updateAdmissionTable {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range min(len(g), len(w)) {
		if g[i] != w[i] {
			t.Fatalf("%s line %d is\n%s\nand the engine decides\n%s", path, i+1, w[i], g[i])
		}
	}
	t.Fatalf("%s has %d lines and the engine's decisions make %d", path, len(w), len(g))
}

// admissionEngineFields says what the replay does with each field of Engine: "seen" fields are part of the state it
// compares with the model, "set" ones it sets once and admission never changes, "unread" ones no admission decision
// reads. A field not listed fails the replay.
var admissionEngineFields = map[string]string{
	"peerConfig": "seen", "protocols": "seen", "peerConns": "seen", "connCount": "seen", "handshaking": "seen",
	"draining": "seen", "drained": "seen", "drainedClosed": "seen", "closed": "seen",

	"config": "set", "ctx": "set", "cancel": "set", "transport": "set", "listener": "set",

	// The network and the paths over it: admission asks only for the lease, which is in peerConfig.
	"private": "unread", "magic": "unread", "disco": "unread", "packets": "unread", "packetsPtr": "unread",
	"bus": "unread", "health": "unread", "monitor": "unread", "unregister": "unread", "peers": "unread",
	"paths": "unread", "discovery": "unread", "links": "unread", "pongWaits": "unread", "regions": "unread",
	"regionIDs": "unread", "endpointChanged": "unread", "leaseChanged": "unread", "endpoints": "unread",
	"lastPort": "unread", "portDriftLogged": "unread", "timerWake": "unread", "network": "unread",
	"endNetwork": "unread", "rebound": "unread", "endRebound": "unread",
	// PacketPermitDeadline is unset here, so the permit never ends; the table covers an ended one.
	"permitEnded": "unread",
	// Synchronization, and what Close returns. The replay sees the handlers Close waits for through its own.
	"workers": "unread", "mu": "unread", "applyMu": "unread", "once": "unread", "handlers": "unread", "closeErr": "unread",
	// Names connections, which the model does not tell apart, and tells handlers to finish.
	"nextConnID": "unread", "drainingCh": "unread",
	// Which coordination run installed the peers. Admission reads the peers themselves, in peerConfig.
	"installed": "unread",
}

var admissionSlotFields = map[string]string{"e": "set", "k": "set", "done": "seen"}

func admissionAudit(t *testing.T, typ reflect.Type, classes map[string]string) {
	t.Helper()
	names := map[string]bool{}
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		names[name] = true
		if classes[name] == "" {
			t.Fatalf("%s.%s is not classified: decide whether admission reads it, and see it in the model if so", typ.Name(), name)
		}
	}
	for name := range classes {
		if !names[name] {
			t.Fatalf("%s has no field %s", typ.Name(), name)
		}
	}
}

// admissionCall is one call of the model: an event without its outcome.
type admissionCall struct {
	name string
	p    int // 1 or 2, or 0 for a call of the engine
	arg  string
}

type admissionEdge struct {
	call    admissionCall
	outcome string
	to      int
}

type admissionGraph struct {
	states []string
	ids    map[string]int
	edges  [][]admissionEdge
	count  int // edges in all
}

var (
	admissionBegin = regexp.MustCompile(`<<\s*"EDGE",`)
	admissionEnd   = regexp.MustCompile(`,\s*"END"\s*>>`)
	admissionDone  = regexp.MustCompile(`(?m)^(\d+) states generated, \d+ distinct states found, 0 states left on queue\.$`)
)

// admissionSplit returns the elements of a TLA+ tuple written without spaces.
func admissionSplit(tuple string) []string {
	inner := strings.TrimSuffix(strings.TrimPrefix(tuple, "<<"), ">>")
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(inner); i++ {
		switch {
		case strings.HasPrefix(inner[i:], "<<"):
			depth, i = depth+1, i+1
		case strings.HasPrefix(inner[i:], ">>"):
			depth, i = depth-1, i+1
		case inner[i] == ',' && depth == 0:
			out, from = append(out, inner[from:i]), i+1
		}
	}
	return append(out, inner[from:])
}

func admissionTuple(elements ...string) string { return "<<" + strings.Join(elements, ",") + ">>" }

func admissionNumbers(counts []int) string {
	out := make([]string, len(counts))
	for i, n := range counts {
		out[i] = strconv.Itoa(n)
	}
	return admissionTuple(out...)
}

func (g *admissionGraph) id(state string) int {
	if id, ok := g.ids[state]; ok {
		return id
	}
	g.ids[state] = len(g.states)
	g.states = append(g.states, state)
	g.edges = append(g.edges, nil)
	return len(g.states) - 1
}

// readAdmissionGraph reads TLC's printed edges: seven variables, the event and the seven variables after it. TLC lays
// a long tuple out over several lines. Every state it generates but the initial one is an edge, so a skipped one is
// counted.
func readAdmissionGraph(t *testing.T, path string) *admissionGraph {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	g := &admissionGraph{ids: map[string]int{}}
	chunks := admissionBegin.Split(text, -1)[1:]
	for _, chunk := range chunks {
		stop := admissionEnd.FindStringIndex(chunk)
		if stop == nil {
			t.Fatalf("an edge with no end: %q", chunk)
		}
		parts := admissionSplit(admissionTuple(strings.Join(strings.Fields(chunk[:stop[0]]), "")))
		if len(parts) != 15 {
			t.Fatalf("cannot read the edge %q", chunk[:stop[0]])
		}
		from, to := g.id(admissionTuple(parts[:7]...)), g.id(admissionTuple(parts[8:]...))
		event := admissionSplit(parts[7])
		if len(event) != 4 {
			t.Fatalf("cannot read the event %q", parts[7])
		}
		p, err := strconv.Atoi(event[1])
		if err != nil {
			t.Fatalf("cannot read the event %q: %v", parts[7], err)
		}
		call := admissionCall{name: strings.Trim(event[0], `"`), p: p, arg: strings.Trim(event[2], `"`)}
		if slices.ContainsFunc(g.edges[from], func(e admissionEdge) bool { return e.call == call }) {
			t.Fatalf("state %s has two edges for %v", g.states[from], call)
		}
		g.edges[from] = append(g.edges[from], admissionEdge{call: call, outcome: strings.Trim(event[3], `"`), to: to})
	}
	total := admissionDone.FindStringSubmatch(text)
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	if n, err := strconv.Atoi(total[1]); err != nil || len(chunks) != n-1 {
		t.Fatalf("printed edges read: %d, TLC generated %s states, one of them initial", len(chunks), total[1])
	}
	g.count = len(chunks)
	return g
}

// calls returns every call the test makes from state. It is the test's own account of what can happen, so that a step
// missing from the edges shows.
func admissionCalls(t *testing.T, state string) []admissionCall {
	t.Helper()
	v := admissionSplit(state)
	eng, proto := strings.Trim(v[0], `"`), v[2] == "TRUE"
	lease, att := admissionSplit(v[1]), admissionSplit(v[5])
	closed := eng == "closing" || eng == "closed"
	var counts [2][admissionStages]int
	total := 0
	for p := range counts {
		for i, text := range admissionSplit(att[p]) {
			n, err := strconv.Atoi(text)
			if err != nil {
				t.Fatalf("cannot read the state %s: %v", state, err)
			}
			counts[p][i+1] = n
			total += n
		}
	}
	var calls []admissionCall
	add := func(name string, p int, arg string) { calls = append(calls, admissionCall{name, p, arg}) }
	handlers := 0
	for i := range counts {
		p, at := i+1, counts[i]
		handlers += at[admissionInAdmitted] + at[admissionInEnded] + at[admissionInHandler]
		if total < admissionAttempts {
			add("Reserve", p, "connContext")
			add("Reserve", p, "reserveDial")
		}
		for _, stage := range []struct {
			name   string
			stages []int
		}{
			{"Admit", []int{admissionInReserved, admissionInDead, admissionInReleased, admissionOutReserved}},
			{"Release", []int{admissionInDead, admissionInEnded, admissionInHandler}},
			{"DialFail", []int{admissionOutReserved}},
			{"Drop", []int{admissionInReleased}},
			{"ConnClose", []int{admissionInReserved, admissionInAdmitted, admissionOutAdmitted}},
			{"Remove", []int{admissionInEnded, admissionOutEnded}},
			{"HandlerReturn", []int{admissionInAdmitted, admissionInHandler}},
		} {
			for _, s := range stage.stages {
				if at[s] > 0 {
					add(stage.name, p, strconv.Itoa(s))
				}
			}
		}
		held := strings.Trim(lease[i], `"`)
		if !closed && held != "valid" {
			add("Register", p, "0")
		}
		if held == "valid" {
			add("Expire", p, "0")
		}
		if held != "none" {
			add("Unregister", p, "0")
		}
	}
	if eng == "running" && !proto {
		add("Handle", 0, "0")
	}
	if proto {
		add("Unhandle", 0, "0")
	}
	if eng == "running" {
		add("Shutdown", 0, "0")
	}
	if !closed {
		add("Close", 0, "0")
	}
	if eng == "closing" && handlers == 0 {
		add("CloseReturn", 0, "0")
	}
	return calls
}

// admissionWalk is the work of one engine: a shortest path from the initial state to state from, and then calls made
// there. Either every call that stays in that state, or one that leaves it.
type admissionWalk struct {
	from  int
	edges []admissionEdge
}

// walks plans one engine for each edge that leaves its state and one for each state's other edges. paths holds, for
// each state, the edges of a shortest path to it.
func (g *admissionGraph) walks(t *testing.T) (paths [][]admissionEdge, walks []admissionWalk) {
	t.Helper()
	paths = make([][]admissionEdge, len(g.states))
	seen := make([]bool, len(g.states))
	seen[0] = true
	order := []int{0}
	for i := 0; i < len(order); i++ {
		from := order[i]
		var stay []admissionEdge
		for _, e := range g.edges[from] {
			if e.to == from {
				stay = append(stay, e)
				continue
			}
			walks = append(walks, admissionWalk{from: from, edges: []admissionEdge{e}})
			if !seen[e.to] {
				seen[e.to] = true
				paths[e.to] = append(slices.Clone(paths[from]), e)
				order = append(order, e.to)
			}
		}
		if len(stay) > 0 {
			walks = append(walks, admissionWalk{from: from, edges: stay})
		}
	}
	if len(order) != len(g.states) {
		t.Fatalf("the model has %d states and its edges reach %d from the initial one", len(g.states), len(order))
	}
	return paths, walks
}

// replay makes the calls of path and then of walk on a new engine, and compares the outcome and the whole state after
// each.
func (g *admissionGraph) replay(t *testing.T, f *admissionFixture, path []admissionEdge, walk admissionWalk) {
	t.Helper()
	w := newAdmissionWorld(t, f)
	defer w.close()
	if state := w.observe(); state != g.states[0] {
		t.Fatalf("a new engine shows %s, which is not the model's initial state", state)
	}
	at := 0
	for _, e := range slices.Concat(path, walk.edges) {
		from := g.states[at]
		if got := w.do(e.call); got != e.outcome {
			t.Fatalf("from %s, %v: outcome %s, the model has %s", from, e.call, got, e.outcome)
		}
		if got := w.observe(); got != g.states[e.to] {
			t.Fatalf("from %s, %v:\nthe engine shows %s\nthe model has   %s", from, e.call, got, g.states[e.to])
		}
		at = e.to
	}
}

// admissionAttempt is one connection the test started, with what it holds of it.
type admissionAttempt struct {
	p int // 0 or 1

	// Incoming: the peer's end, the engine's, the slot connContext reserved and the end of the context it got.
	client, raw *quic.Conn
	slot        *handshakeSlot
	end         context.CancelFunc
	offered     bool // the engine has been handed raw

	// Outgoing: the dial, held in the peer's handshake until gate is written.
	alpn     string
	cancel   context.CancelFunc
	gate     chan error
	result   chan error
	returned bool
	conn     *Conn
}

type admissionConnContext struct {
	slot *handshakeSlot
	end  context.CancelFunc
	err  error
}

type admissionRemote struct {
	socket *admissionSocket
	tr     *quic.Transport
}

// admissionWorld is one engine with its two peers.
type admissionWorld struct {
	t         *testing.T
	f         *admissionFixture
	e         *Engine
	sockets   [2]*admissionSocket // the engine's: listening and dialing
	server    *quic.Transport
	ln        *quic.Listener
	remotes   [2]admissionRemote
	attempts  []*admissionAttempt // those still counted by the model
	all       []*admissionAttempt
	release   chan struct{} // closed to let Close pass its transport
	opened    bool
	done      chan error // Close or Shutdown returns on it; nil before either starts
	stop      context.CancelFunc
	returned  bool
	unhandle  func()
	dialCount int

	mu       sync.Mutex
	calls    []admissionConnContext
	gates    map[string]chan error
	accepted map[string]*quic.Conn // the peer's end of each dial, by ALPN
	running  map[*quic.Conn]chan struct{}
	atClose  bool // Close has reached the engine's transport
}

func newAdmissionWorld(t *testing.T, f *admissionFixture) *admissionWorld {
	t.Helper()
	w := &admissionWorld{t: t, f: f, release: make(chan struct{}), gates: map[string]chan error{}, accepted: map[string]*quic.Conn{}, running: map[*quic.Conn]chan struct{}{}}
	network := &admissionNet{}
	w.sockets = [2]*admissionSocket{network.socket(f.listen), network.socket(f.dial)}
	// Close closes its transport after it has waited for every handler; holding it there keeps it from returning.
	w.sockets[1].hold = func() {
		w.mu.Lock()
		w.atClose = true
		w.mu.Unlock()
		<-w.release
	}
	e := newEngineState(Config{
		Serve:              &ServeConfig{TLS: f.engineTLS, Policy: admissionPolicy, MaxConnsPerPeer: admissionCap},
		RelayedDataAllowed: func(protocol.NodeKey) bool { return true },
	})
	e.ctx, e.cancel = context.WithCancel(context.Background())
	w.server = &quic.Transport{Conn: w.sockets[0], ConnContext: w.connContext}
	config := admissionPolicy.quicConfig(false)
	config.HandshakeIdleTimeout = admissionLong
	ln, err := w.server.Listen(e.serveTLS(), config)
	if err != nil {
		t.Fatal(err)
	}
	e.listener, e.transport = ln, &quic.Transport{Conn: w.sockets[1]}
	w.e, w.ln = e, ln
	for p := range w.remotes {
		socket := network.socket(f.peers[p])
		tr := &quic.Transport{Conn: socket}
		peer, err := tr.Listen(&tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: w.peerHandshake(f.peerTLS[p])}, admissionQUIC())
		if err != nil {
			t.Fatal(err)
		}
		w.remotes[p] = admissionRemote{socket: socket, tr: tr}
		go func() {
			for {
				c, err := peer.Accept(context.Background())
				if err != nil {
					return
				}
				w.mu.Lock()
				w.accepted[c.ConnectionState().TLS.NegotiatedProtocol] = c
				w.mu.Unlock()
			}
		}()
	}
	return w
}

// peerHandshake holds each dial of the engine until the test writes its gate.
func (w *admissionWorld) peerHandshake(identity *tls.Config) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		w.mu.Lock()
		gate := w.gates[hello.SupportedProtos[0]]
		w.mu.Unlock()
		if err := <-gate; err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: identity.Certificates, NextProtos: hello.SupportedProtos, MinVersion: tls.VersionTLS13}, nil
	}
}

// connContext is the engine's own, on a context that the test ends: quic-go ends the one it passes when the connection
// ends, and the model takes the release that follows as a step of its own.
func (w *admissionWorld) connContext(quicCtx context.Context, info *quic.ClientInfo) (context.Context, error) {
	ctx, end := context.WithCancel(context.Background())
	admitted, err := w.e.connContext(ctx, info)
	call := admissionConnContext{end: end, err: err}
	if err == nil {
		call.slot, _ = admitted.Value(handshakeSlotKey{}).(*handshakeSlot)
		quicCtx = context.WithValue(quicCtx, handshakeSlotKey{}, call.slot)
	}
	w.mu.Lock()
	w.calls = append(w.calls, call)
	w.mu.Unlock()
	if err != nil {
		end()
		return nil, err
	}
	return quicCtx, nil
}

// serve runs until the test ends it, past the end of its connection, so that the model's handler-still-running states
// happen.
func (w *admissionWorld) serve(c *Conn) {
	done := make(chan struct{})
	w.mu.Lock()
	w.running[c.raw] = done
	w.mu.Unlock()
	<-done
}

func (w *admissionWorld) handler(raw *quic.Conn) chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.running[raw]
}

// entry returns peer p's registry entry for raw, or nil.
func (w *admissionWorld) entry(p int, raw *quic.Conn) *Conn {
	w.e.mu.RLock()
	defer w.e.mu.RUnlock()
	for _, c := range w.e.peerConns[nodePublic(w.f.peers[p])] {
		if c.raw == raw {
			return c
		}
	}
	return nil
}

// endRegistered has the peer close a registered connection and leaves it in the registry, where it is until the
// engine's removal runs. That removal runs on a goroutine of its own, which the test cannot hold back, so the entry
// steps aside while it runs. The Remove step then calls removeConn itself.
func (w *admissionWorld) endRegistered(p int, raw, peer *quic.Conn) {
	w.t.Helper()
	k := nodePublic(w.f.peers[p])
	c := w.entry(p, raw)
	w.e.mu.Lock()
	delete(w.e.peerConns[k], c.id)
	w.e.mu.Unlock()
	_ = peer.CloseWithError(0, "closed by the peer")
	synctest.Wait()
	w.e.mu.Lock()
	w.e.peerConns[k][c.id] = c
	w.e.mu.Unlock()
}

// stage reads an attempt's stage off the connection, its slot, the registry and its handler.
func (w *admissionWorld) stage(a *admissionAttempt) int {
	if a.gate != nil {
		if !a.returned {
			return admissionOutReserved
		}
		switch {
		case a.conn == nil || w.entry(a.p, a.conn.raw) == nil:
			return admissionGone
		case a.conn.raw.Context().Err() == nil:
			return admissionOutAdmitted
		}
		return admissionOutEnded
	}
	if a.offered {
		switch {
		case w.handler(a.raw) == nil:
			return admissionGone
		case w.entry(a.p, a.raw) == nil:
			return admissionInHandler
		case a.raw.Context().Err() == nil:
			return admissionInAdmitted
		}
		return admissionInEnded
	}
	w.e.mu.RLock()
	held := !a.slot.done
	w.e.mu.RUnlock()
	switch alive := a.raw.Context().Err() == nil; {
	case held && alive:
		return admissionInReserved
	case held:
		return admissionInDead
	case !alive:
		return admissionInReleased
	}
	w.t.Fatal("a live connection that the engine has not admitted lost its slot")
	return admissionGone
}

// collect takes what a dial and Close have returned.
func (w *admissionWorld) collect() {
	for _, a := range w.attempts {
		if a.gate != nil && !a.returned {
			select {
			case err := <-a.result:
				w.t.Fatalf("a dial returned %v in a step that does not end it", err)
			default:
			}
		}
	}
	if w.done == nil || w.returned {
		return
	}
	select {
	case err := <-w.done:
		if err != nil && !errors.Is(err, context.Canceled) {
			w.t.Fatalf("Close = %v", err)
		}
		w.returned = true
	default:
	}
}

// observe returns the model's state as the engine shows it, in TLC's spelling.
func (w *admissionWorld) observe() string {
	w.t.Helper()
	w.collect()
	e := w.e
	e.mu.RLock()
	closed, draining, drained, served := e.closed, e.draining, e.drainedClosed, len(e.protocols) > 0
	lease := []string{`"none"`, `"none"`}
	reserved, active := []int{0, 0}, []int{0, 0}
	registered := 0
	for p, k := range w.f.peers {
		peer := nodePublic(k)
		// Every decision refuses on a closed engine before it reads a lease, so the model drops the leases then.
		if held, ok := e.peerConfig[peer]; ok && !closed {
			lease[p] = `"lapsed"`
			if time.Now().Before(held.Expires) {
				lease[p] = `"valid"`
			}
		}
		reserved[p], active[p] = e.handshaking[peer], len(e.peerConns[peer])
		registered += active[p]
	}
	count := e.connCount
	e.mu.RUnlock()
	if count != registered {
		w.t.Fatalf("connCount is %d and the registry holds %d", count, registered)
	}

	att := [2][]int{make([]int, admissionStages-1), make([]int, admissionStages-1)}
	handlers := 0
	w.attempts = slices.DeleteFunc(w.attempts, func(a *admissionAttempt) bool {
		s := w.stage(a)
		if s == admissionGone {
			return true
		}
		if s == admissionInAdmitted || s == admissionInEnded || s == admissionInHandler {
			handlers++
		}
		att[a.p][s-1]++
		return false
	})

	eng := "running"
	switch {
	case closed && w.returned:
		eng = "closed"
	case closed:
		eng = "closing"
		w.mu.Lock()
		atClose := w.atClose
		w.mu.Unlock()
		if atClose != (handlers == 0) {
			w.t.Fatalf("with %d handlers running, Close has reached its transport: %v", handlers, atClose)
		}
	case draining:
		eng = "draining"
	}
	drainCount := "0"
	if drained {
		drainCount = "1"
	}
	// A closed engine keeps its protocols, which nothing reads any more.
	return admissionTuple(strconv.Quote(eng), admissionTuple(lease...), strings.ToUpper(strconv.FormatBool(served && !closed)),
		admissionNumbers(reserved), admissionNumbers(active),
		admissionTuple(admissionNumbers(att[0]), admissionNumbers(att[1])), drainCount)
}

// at returns the oldest attempt of peer p at stage s.
func (w *admissionWorld) at(p, s int) *admissionAttempt {
	for _, a := range w.attempts {
		if a.p == p && w.stage(a) == s {
			return a
		}
	}
	w.t.Fatalf("no attempt of peer %d at stage %d", p+1, s)
	return nil
}

func (w *admissionWorld) reserveIncoming(p int) string {
	w.e.mu.RLock()
	closed := w.e.closed
	w.e.mu.RUnlock()
	info := &quic.ClientInfo{RemoteAddr: Addr{Key: w.f.peers[p]}}
	if closed {
		// The listener is closed: nothing reaches ConnContext through it any more.
		_, err := w.e.connContext(w.t.Context(), info)
		return admissionOutcome(err)
	}
	client, err := w.remotes[p].tr.Dial(context.Background(), w.sockets[0].addr, w.f.client.Clone(), admissionQUIC())
	synctest.Wait()
	w.mu.Lock()
	calls := w.calls
	w.calls = nil
	w.mu.Unlock()
	if len(calls) != 1 {
		w.t.Fatalf("one dial made %d calls of ConnContext (dial: %v)", len(calls), err)
	}
	if calls[0].err != nil {
		if err == nil {
			w.t.Fatal("a refused dial succeeded")
		}
		return admissionOutcome(calls[0].err)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := w.ln.Accept(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	if calls[0].slot == nil {
		w.t.Fatal("ConnContext accepted a connection and reserved no slot")
	}
	a := &admissionAttempt{p: p, client: client, raw: raw, slot: calls[0].slot, end: calls[0].end}
	w.attempts, w.all = append(w.attempts, a), append(w.all, a)
	return "ok"
}

func (w *admissionWorld) reserveOutgoing(p int) string {
	w.dialCount++
	ctx, cancel := context.WithCancel(context.Background())
	a := &admissionAttempt{p: p, alpn: "dial/" + strconv.Itoa(w.dialCount), cancel: cancel, gate: make(chan error, 1), result: make(chan error, 1)}
	w.mu.Lock()
	w.gates[a.alpn] = a.gate
	w.mu.Unlock()
	w.all = append(w.all, a)
	go func() {
		c, err := w.e.dial(ctx, w.f.peers[p], Protocol{Name: a.alpn, CloseCode: 7}, w.f.pins[p], admissionPolicy,
			func(qc *quic.Config) { qc.HandshakeIdleTimeout = admissionLong })
		a.conn = c
		a.result <- err
	}()
	synctest.Wait()
	select {
	case err := <-a.result:
		if err == nil {
			w.t.Fatal("a dial returned before its peer answered")
		}
		return admissionOutcome(err)
	default:
	}
	w.attempts = append(w.attempts, a)
	return "ok"
}

// finish lets a held dial end and returns what it returned.
func (w *admissionWorld) finish(a *admissionAttempt, act func()) error {
	act()
	synctest.Wait()
	select {
	case err := <-a.result:
		a.returned = true
		return err
	default:
		w.t.Fatal("the dial did not return")
		return nil
	}
}

// admit hands an accepted connection to the engine. A connection that has already ended shows no reason of its
// refusal, so only that it was refused is returned.
func (w *admissionWorld) admit(a *admissionAttempt) string {
	alive := a.raw.Context().Err() == nil
	a.offered = true
	w.e.accept(a.raw)
	synctest.Wait()
	switch {
	case w.handler(a.raw) != nil:
		return "ok"
	case !alive:
		return "refused"
	}
	cause, ok := errors.AsType[*quic.ApplicationError](context.Cause(a.raw.Context()))
	if !ok {
		w.t.Fatalf("a refused connection ended with %v", context.Cause(a.raw.Context()))
	}
	reason, ok := map[string]string{
		"engine shutting down": "shutdown", "no peer lease": "nolease",
		"peer connection cap reached": "cap", "protocol unregistered": "proto",
	}[cause.ErrorMessage]
	if !ok {
		return cause.ErrorMessage
	}
	return reason
}

// peers changes the peer set as SetPeers and the expiry loop do, keeping the leases that have lapsed.
func (w *admissionWorld) peerSet(change func(map[key.NodePublic]Peer)) {
	w.e.mu.RLock()
	next := maps.Clone(w.e.peerConfig)
	w.e.mu.RUnlock()
	change(next)
	w.e.applyMu.Lock()
	defer w.e.applyMu.Unlock()
	if err := w.e.applyPeersLocked(next, time.Now()); err != nil {
		w.t.Fatal(err)
	}
}

func (w *admissionWorld) startClose(run func() error) {
	w.done = make(chan error, 1)
	go func() { w.done <- run() }()
}

// do makes one call of the model, lets every goroutine block and returns the outcome.
func (w *admissionWorld) do(c admissionCall) string {
	p := c.p - 1
	stage, _ := strconv.Atoi(c.arg)
	switch c.name {
	case "Reserve":
		if c.arg == "connContext" {
			return w.reserveIncoming(p)
		}
		return w.reserveOutgoing(p)
	case "Admit":
		a := w.at(p, stage)
		if stage != admissionOutReserved {
			return w.admit(a)
		}
		err := w.finish(a, func() { a.gate <- nil })
		return admissionOutcome(err)
	case "DialFail":
		a := w.at(p, stage)
		if err := w.finish(a, a.cancel); err == nil {
			w.t.Fatal("a canceled dial returned a connection")
		}
		a.gate <- errors.New("the dial was given up")
	case "Release":
		w.at(p, stage).end()
	case "Drop":
		a := w.at(p, stage)
		w.attempts = slices.DeleteFunc(w.attempts, func(b *admissionAttempt) bool { return a == b })
	case "ConnClose":
		a := w.at(p, stage)
		switch stage {
		case admissionInReserved:
			_ = a.client.CloseWithError(0, "closed by the peer")
		case admissionInAdmitted:
			w.endRegistered(p, a.raw, a.client)
		case admissionOutAdmitted:
			w.mu.Lock()
			end := w.accepted[a.alpn]
			w.mu.Unlock()
			if end == nil {
				w.t.Fatal("the peer has no end of the admitted connection")
			}
			w.endRegistered(p, a.conn.raw, end)
		}
	case "Remove":
		a := w.at(p, stage)
		raw := a.raw
		if stage == admissionOutEnded {
			raw = a.conn.raw
		}
		w.e.removeConn(w.entry(p, raw))
	case "HandlerReturn":
		a := w.at(p, stage)
		w.mu.Lock()
		done := w.running[a.raw]
		delete(w.running, a.raw)
		w.mu.Unlock()
		close(done)
	case "Register":
		w.peerSet(func(next map[key.NodePublic]Peer) {
			next[nodePublic(w.f.peers[p])] = Peer{NodeKey: w.f.peers[p], DiscoKey: w.f.discos[p], Expires: time.Now().Add(admissionLong)}
		})
	case "Expire":
		w.e.mu.Lock()
		peer := w.e.peerConfig[nodePublic(w.f.peers[p])]
		peer.Expires = time.Now()
		w.e.peerConfig[nodePublic(w.f.peers[p])] = peer
		w.e.mu.Unlock()
	case "Unregister":
		w.peerSet(func(next map[key.NodePublic]Peer) { delete(next, nodePublic(w.f.peers[p])) })
	case "Handle":
		unhandle, err := w.e.Handle(Protocol{Name: admissionALPN, CloseCode: 9}, w.serve)
		if err != nil {
			return err.Error()
		}
		w.unhandle = unhandle
	case "Unhandle":
		w.unhandle()
	case "Shutdown":
		ctx, cancel := context.WithCancel(context.Background())
		w.stop = cancel
		w.startClose(func() error { return w.e.Shutdown(ctx) })
	case "Close":
		// A Shutdown already waits: its ended context makes it call Close. A second caller would wait on a lock, which
		// synctest does not count as blocked.
		if w.stop != nil {
			w.stop()
		} else {
			w.startClose(w.e.Close)
		}
	case "CloseReturn":
		w.open()
		synctest.Wait()
		w.collect()
		if !w.returned {
			w.t.Fatal("Close did not return")
		}
	default:
		w.t.Fatalf("no such call: %v", c)
	}
	synctest.Wait()
	w.canceled()
	return "ok"
}

// canceled takes what the dials return that Close canceled.
func (w *admissionWorld) canceled() {
	w.e.mu.RLock()
	closed := w.e.closed
	w.e.mu.RUnlock()
	if !closed {
		return
	}
	for _, a := range w.attempts {
		if a.gate != nil && !a.returned {
			select {
			case err := <-a.result:
				if err == nil {
					w.t.Fatal("a dial that Close canceled returned a connection")
				}
				a.returned = true
			default:
				w.t.Fatal("Close left a dial running")
			}
		}
	}
}

func (w *admissionWorld) open() {
	if !w.opened {
		w.opened = true
		close(w.release)
	}
}

// close ends everything the world started, so that its bubble can end.
func (w *admissionWorld) close() {
	for _, a := range w.all {
		if a.gate != nil {
			a.cancel()
			select {
			case a.gate <- errors.New("the world is closing"):
			default:
			}
			continue
		}
		a.end()
	}
	w.mu.Lock()
	for raw, done := range w.running {
		close(done)
		delete(w.running, raw)
	}
	w.mu.Unlock()
	switch {
	case w.stop != nil:
		w.stop()
	case w.done == nil:
		w.startClose(w.e.Close)
	}
	w.open()
	synctest.Wait()
	for _, r := range w.remotes {
		_ = r.tr.Close()
		_ = r.socket.Close()
	}
	_ = w.server.Close()
	for _, s := range w.sockets {
		_ = s.Close()
	}
	w.e.endNetwork()
	w.e.endRebound()
}

// TestEngineAdmissionReplay makes every call from every state of the model on a real engine, which must show the
// model's outcome and next state. It reaches each state by a shortest path from a new engine. Engines share nothing, so
// as many run at once as there are processors.
func TestEngineAdmissionReplay(t *testing.T) {
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	admissionAudit(t, reflect.TypeFor[Engine](), admissionEngineFields)
	admissionAudit(t, reflect.TypeFor[handshakeSlot](), admissionSlotFields)

	g := readAdmissionGraph(t, path)
	for id, state := range g.states {
		calls := admissionCalls(t, state)
		for _, c := range calls {
			if !slices.ContainsFunc(g.edges[id], func(e admissionEdge) bool { return e.call == c }) {
				t.Fatalf("state %s has no edge for %v", state, c)
			}
		}
		if len(g.edges[id]) != len(calls) {
			t.Fatalf("state %s has edges for %d calls and the test knows %d", state, len(g.edges[id]), len(calls))
		}
	}

	f := newAdmissionFixture(t)
	paths, walks := g.walks(t)
	workers := runtime.GOMAXPROCS(0)
	var next, steps atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for !t.Failed() {
				i := int(next.Add(1)) - 1
				if i >= len(walks) {
					return
				}
				walk := walks[i]
				synctest.Test(t, func(t *testing.T) { g.replay(t, f, paths[walk.from], walk) })
				steps.Add(int64(len(paths[walk.from]) + len(walk.edges)))
			}
		})
	}
	wg.Wait()
	t.Logf("%d states, %d edges, each made on the code after a shortest path: %d engines, %d at a time, %d steps",
		len(g.states), g.count, len(walks), workers, steps.Load())
}
