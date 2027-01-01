package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine"
)

// The replay of the edges of formal/host_handover/HostHandoverEdges.tla on two Hosts. Every step the model can take
// from every one of its states is made on the code, which must allow the same steps and show the model's next state and
// outcome. Each store request of a Host waits at handoverGate until a step answers it, past its deadline: the deadline of
// a request changes nothing, and what cancels it still ends it.

const (
	handoverTTL  = 27 * time.Second // of host entries and confirmations; a Host writes again every third of it
	handoverTick = 10 * time.Second // longer than that third and than every retry delay
	handoverFar  = 1000 * time.Hour // of the timers that no step of the model stands for
	// handoverWalk bounds the steps made on one rig. Each lapse moves the store's clock on by little more than
	// handoverTTL, and the records must not reach their retention unless a step forgets them.
	handoverWalk = 100
	// handoverNear bounds the states searched for a step left near the one a rig stands in.
	handoverNear = 256
)

const (
	handoverPub = iota
	handoverCnf
	handoverRead
)

var (
	handoverBegin = []byte(`<<"EDGE",`)
	handoverEnd   = []byte(`,"END">>`)
	handoverSep   = []byte(`,"|",`)
	handoverDone  = regexp.MustCompile(`^(\d+) states generated, (\d+) distinct states found, 0 states left on queue\.$`)
	handoverHosts = [2]string{"H1", "H2"}
	handoverSlots = map[string]int{"pub": handoverPub, "cnf": handoverCnf}
	// handoverKinds are the steps of the model. The listing must hold each of them, or the replay says nothing about it.
	handoverKinds = strings.Fields("Start AttachRefused ReadServe ReadFail Serve Lose Delay Hold Deliver Arrive Tick" +
		" Toggle PermitEnd Cancel Crash Shutdown DrainDone Close Wipe Lapse Slow Forget Heal Done")
	errHandover = errors.New("handover: no answer")
)

type (
	handoverSet     []any
	handoverHostKey struct{}
)

// handoverParse reads one TLA+ value as TLC prints it, without white space, and returns what follows it.
func handoverParse(s string) (any, string, error) {
	list := func(s, end string, item func(string) (string, error)) (string, error) {
		for !strings.HasPrefix(s, end) {
			rest, err := item(s)
			if err != nil {
				return "", err
			}
			s = strings.TrimPrefix(rest, ",")
		}
		return s[len(end):], nil
	}
	values := func(s, end string) ([]any, string, error) {
		all := []any{}
		rest, err := list(s, end, func(s string) (string, error) {
			v, rest, err := handoverParse(s)
			all = append(all, v)
			return rest, err
		})
		return all, rest, err
	}
	switch {
	case strings.HasPrefix(s, `"`):
		if text, rest, ok := strings.Cut(s[1:], `"`); ok {
			return text, rest, nil
		}
	case strings.HasPrefix(s, "<<"):
		return values(s[2:], ">>")
	case strings.HasPrefix(s, "{"):
		all, rest, err := values(s[1:], "}")
		return handoverSet(all), rest, err
	case strings.HasPrefix(s, "TRUE"):
		return true, s[4:], nil
	case strings.HasPrefix(s, "FALSE"):
		return false, s[5:], nil
	default:
		end := 0
		for end < len(s) && s[end] >= '0' && s[end] <= '9' {
			end++
		}
		if n, err := strconv.Atoi(s[:end]); err == nil {
			return n, s[end:], nil
		}
	}
	return nil, "", fmt.Errorf("cannot read %.40q", s)
}

// handoverCanonical writes v so that equal values give equal text: TLC prints a set in any order.
func handoverCanonical(v any) string {
	join := func(vs []any) []string {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = handoverCanonical(v)
		}
		return out
	}
	switch v := v.(type) {
	case []any:
		return "<<" + strings.Join(join(v), ",") + ">>"
	case handoverSet:
		items := join(v)
		slices.Sort(items)
		return "{" + strings.Join(items, ",") + "}"
	case bool:
		return strings.ToUpper(strconv.FormatBool(v))
	}
	return fmt.Sprint(v)
}

// handoverState is one state of the model: what the Hosts and the store must show in it, and its fault mix.
type handoverState struct {
	seen    handoverSeen
	scen    string
	faults  map[string]bool
	net     int
	initial bool
	edges   map[string]handoverEdge // by step
}

type handoverEdge struct {
	outcome string
	to      int
}

type handoverReqSeen struct {
	Kind, Prev, Held string
	Old              bool
}

type handoverHostSeen struct {
	Phase, Read string
	Pub, Cnf    handoverReqSeen
	// Stale, Live, Failed and Ready are what the Host holds; Event is a link event it has not taken. Refused says that
	// Start failed because another host holds the label.
	Stale, Live, Failed, Ready, Event, Refused bool
}

type handoverLabelSeen struct {
	Record, Entry string
	Confirmed     bool
}

type handoverSeen struct {
	Hosts          [2]handoverHostSeen
	Labels         [2]handoverLabelSeen
	Net            string
	Healed, Ticked bool
}

// The bits of a host's truth values that the code shows, as Bits of HostHandoverEdges.tla packs them.
const (
	handoverStale = 1 << iota
	handoverLive
	handoverFailed
	handoverPermit
	handoverEvent
	handoverRefused = 1 << 12
)

// handoverExpect maps the seven variables of a state, printed by position, to what the code must show in it.
func handoverExpect(vars []any) *handoverState {
	mix, store, hs := vars[0].([]any), vars[1].([]any), vars[2].([]any)
	net, heal := vars[3].(handoverSet), vars[4].(int)
	s := &handoverState{scen: mix[0].(string), faults: map[string]bool{}, net: mix[2].(int),
		edges: map[string]handoverEdge{}}
	for _, f := range mix[1].(handoverSet) {
		s.faults[f.(string)] = true
	}
	s.initial = hs[0].([]any)[0] == "idle"
	// A request is 0, or <<kind, prev, old, bold, learned, held, prew, blind>>.
	request := func(v any) handoverReqSeen {
		r, ok := v.([]any)
		if !ok {
			return handoverReqSeen{}
		}
		held := r[5].(string)
		if held == "-" {
			held = ""
		}
		return handoverReqSeen{Kind: r[0].(string), Prev: r[1].(string), Held: held, Old: r[2] == 1}
	}
	for i := range handoverHosts {
		// <<pc, got, prev, pub, cnf, hit, bits>>
		x := hs[i].([]any)
		out := &s.seen.Hosts[i]
		pc, bits := x[0].(string), x[6].(int)
		switch pc {
		case "idle", "gone", "run":
			out.Phase = pc
		case "drain", "sdel":
			out.Phase = "stopping"
		default:
			out.Phase = "starting"
		}
		switch pc {
		case "rdOwner", "rrOwner", "rrAgain":
			out.Read = "owner"
		case "rdHosts", "rrHosts":
			out.Read = "hosts"
		}
		out.Pub, out.Cnf = request(x[3]), request(x[4])
		out.Stale = bits&handoverStale != 0
		// Start has returned once the Host is gone.
		out.Refused = pc == "gone" && bits&handoverRefused != 0
		if out.Phase == "run" || out.Phase == "stopping" {
			out.Live, out.Failed = bits&handoverLive != 0, bits&handoverFailed != 0
		}
		if pc == "run" && !out.Stale && bits&handoverPermit != 0 {
			out.Ready, out.Event = out.Live, bits&handoverEvent != 0
		}
	}
	// <<record, entry's key, entry's writer, confirmation>> of each label.
	for i := range s.seen.Labels {
		l := store[4*i : 4*i+4]
		s.seen.Labels[i] = handoverLabelSeen{Record: l[0].(string), Entry: l[1].(string), Confirmed: l[3] != "none"}
	}
	// A request on its way is <<host, kind, prev, old, learned, prew, blind>>.
	var names []string
	for _, v := range net {
		o := v.([]any)
		names = append(names, strings.Join([]string{o[0].(string), o[1].(string), o[2].(string),
			handoverCanonical(o[3] == 1)}, " "))
	}
	slices.Sort(names)
	s.seen.Net = strings.Join(slices.Compact(names), ";")
	s.seen.Healed, s.seen.Ticked = heal&1 != 0, heal&2 != 0
	return s
}

// handoverStep names the step of an event <<step, arguments, outcome>> and returns its outcome.
func handoverStep(event any) (step, outcome string) {
	var words []string
	var add func(any)
	add = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, v := range v {
				add(v)
			}
		case string:
			words = append(words, v)
		default:
			words = append(words, handoverCanonical(v))
		}
	}
	parts := event.([]any)
	add(parts[:len(parts)-1])
	return strings.Join(words, " "), parts[len(parts)-1].(string)
}

// handoverGraph reads the states and edges TLC printed, line by line: TLC lays a long tuple out over several lines, and
// prints a state once for each of its edges, so only a text not seen before is parsed. Every state TLC generates but the
// initial ones is an edge, so a skipped edge is counted, and the states read must be as many as TLC told apart.
func handoverGraph(t *testing.T, path string) []*handoverState {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }() // only read
	parse := func(text []byte) any {
		v, rest, err := handoverParse(string(text))
		if err != nil || rest != "" {
			t.Fatalf("cannot read %.200q: %v", text, err)
		}
		return v
	}
	var states []*handoverState
	ids, printed := map[string]int{}, map[string]int{}
	state := func(text []byte) int {
		if id, ok := printed[string(text)]; ok {
			return id
		}
		vars, ok := parse(text).([]any)
		if !ok || len(vars) != 7 {
			t.Fatalf("a state is not 7 variables: %.200q", text)
		}
		canonical := handoverCanonical(vars)
		id, ok := ids[canonical]
		if !ok {
			id = len(states)
			ids[canonical] = id
			states = append(states, handoverExpect(vars))
		}
		printed[string(text)] = id
		return id
	}
	type event struct{ step, outcome string }
	events := map[string]event{}
	edges := 0
	edge := func(text []byte) {
		parts := bytes.Split(text, handoverSep)
		if len(parts) != 3 {
			t.Fatalf("an edge of %d parts: %.200q", len(parts), text)
		}
		from := state(parts[0])
		e, ok := events[string(parts[1])]
		if !ok {
			e.step, e.outcome = handoverStep(parse(parts[1]))
			events[string(parts[1])] = e
		}
		next := handoverEdge{e.outcome, state(parts[2])}
		if old, ok := states[from].edges[e.step]; ok && old != next {
			t.Fatalf("a state has two edges for %s", e.step)
		}
		states[from].edges[e.step] = next
		edges++
	}
	var total [][]byte
	var text []byte // what was read since the last edge, without white space
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<24)
	for lines.Scan() {
		line := lines.Bytes()
		if m := handoverDone.FindSubmatch(line); m != nil {
			total = [][]byte{bytes.Clone(m[1]), bytes.Clone(m[2])}
		}
		seen := max(len(text)-len(handoverEnd), 0)
		for _, c := range line {
			if c != ' ' && c != '\t' && c != '\r' {
				text = append(text, c)
			}
		}
		for {
			at := bytes.Index(text[seen:], handoverEnd)
			if at < 0 {
				break
			}
			end := seen + at
			begin := bytes.LastIndex(text[:end], handoverBegin)
			if begin < 0 {
				t.Fatalf("an edge with no start: %.200q", text[:end])
			}
			edge(text[begin+len(handoverBegin) : end])
			text = text[:copy(text, text[end+len(handoverEnd):])]
			seen = 0
		}
		// Outside an edge only what may be the start of one is kept.
		if !bytes.Contains(text, handoverBegin) && !bytes.HasSuffix(text, []byte("<<")) {
			text = text[:0]
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(text, handoverBegin) {
		t.Fatalf("an edge with no end: %.200q", text)
	}
	if total == nil {
		t.Fatal("TLC did not finish the search")
	}
	initial := 0
	for _, s := range states {
		if s.initial {
			initial++
		}
	}
	if n, err := strconv.Atoi(string(total[0])); err != nil || edges != n-initial {
		t.Fatalf("printed edges read: %d, TLC generated %s states, %d of them initial", edges, total[0], initial)
	}
	if n, err := strconv.Atoi(string(total[1])); err != nil || len(states) != n {
		t.Fatalf("printed states read: %d, TLC told %s apart", len(states), total[1])
	}
	return states
}

// handoverRequest is a store request of a Host that no step has answered.
type handoverRequest struct {
	host, slot   int
	kind         string
	entry        server.HostEntry
	label        string
	prev, owner  server.HostOwner
	ref          server.DeviceRef
	confirmation *protocol.Confirmation
	expires      time.Time // of what the request carries
	held         string    // the store's answer while its delivery waits
	err          error     // that answer's error
	ctx          context.Context
	waited       bool // a Tick passed while it waited
	byEvent      bool // of a confirmation write: a link event began it
	reply        chan error
}

// handoverGate is the store of both Coordinations. It holds each request of a Host until a step answers it; every other
// call goes to the memory store at once.
type handoverGate struct {
	server.Store // the memory store, which a wipe replaces
	w            *handoverRig
}

// HostOwner and Hosts answer a held read at the store's time when a step serves it, not when the Host sent it. A Host
// reads the entries after the owner, and after a refused claim reads the owner once more when it saw a live entry: no
// read of the entries follows that one until the Host has claimed again.
func (g *handoverGate) HostOwner(ctx context.Context, label string, now time.Time) (server.HostOwner, error) {
	i, ofHost := ctx.Value(handoverHostKey{}).(int)
	again := false
	if ofHost {
		again = g.w.entriesRead[i].CompareAndSwap(true, false)
		if err := g.w.hold(ctx, &handoverRequest{host: i, slot: handoverRead, kind: "owner"}); err != nil {
			return "", err
		}
		now, ctx = g.w.clock, context.WithoutCancel(ctx)
	}
	owner, err := g.Store.HostOwner(ctx, label, now)
	if ofHost && err == nil && !again {
		g.w.hostsNext[i].Store(true)
	}
	return owner, err
}

// Hosts holds the read of the entries that follows a Host's read of the owner; a write's own read of them passes.
func (g *handoverGate) Hosts(ctx context.Context, now time.Time) ([]server.HostEntry, error) {
	if i, ok := ctx.Value(handoverHostKey{}).(int); ok && g.w.hostsNext[i].CompareAndSwap(true, false) {
		if err := g.w.hold(ctx, &handoverRequest{host: i, slot: handoverRead, kind: "hosts"}); err != nil {
			return nil, err
		}
		now, ctx = g.w.clock, context.WithoutCancel(ctx)
		g.w.entriesRead[i].Store(true)
	}
	return g.Store.Hosts(ctx, now)
}

func (g *handoverGate) ClaimHost(ctx context.Context, h server.HostEntry, prev, owner server.HostOwner, _ time.Time) error {
	i, ok := ctx.Value(handoverHostKey{}).(int)
	if !ok {
		return errHandover
	}
	g.w.entriesRead[i].Store(false)
	g.w.mu.Lock()
	g.w.owners[i] = owner
	if g.w.claimedAt[i].IsZero() {
		g.w.claimedAt[i] = g.w.clock
	}
	g.w.mu.Unlock()
	return g.w.hold(ctx, &handoverRequest{host: i, slot: handoverPub, kind: "claim", entry: h, label: h.Label,
		prev: prev, owner: owner, expires: h.PresenceExpires})
}

// write holds a request that names its Host by owner alone, as the removal after a failed Start does.
func (g *handoverGate) write(ctx context.Context, r *handoverRequest) error {
	g.w.mu.Lock()
	r.host = slices.Index(g.w.owners[:], r.owner)
	g.w.mu.Unlock()
	if r.host < 0 {
		return errHandover
	}
	return g.w.hold(ctx, r)
}

func (g *handoverGate) PutHost(ctx context.Context, h server.HostEntry, owner server.HostOwner, _ time.Time) error {
	return g.write(ctx, &handoverRequest{slot: handoverPub, kind: "put", entry: h, label: h.Label, owner: owner,
		expires: h.PresenceExpires})
}

func (g *handoverGate) DeleteHost(ctx context.Context, label string, owner server.HostOwner) error {
	return g.write(ctx, &handoverRequest{slot: handoverPub, kind: "del", label: label, owner: owner})
}

func (g *handoverGate) PutConfirmation(ctx context.Context, label string, owner server.HostOwner, ref server.DeviceRef, c *protocol.Confirmation, expires, _ time.Time) error {
	r := &handoverRequest{slot: handoverCnf, kind: "clear", label: label, owner: owner, ref: ref}
	if c != nil {
		held := *c
		r.kind, r.confirmation, r.expires = "set", &held, expires
	}
	return g.write(ctx, r)
}

// handoverRig is two Coordinations over one store, each with one Host's engine, and what a step needs to remember.
type handoverRig struct {
	t      *testing.T
	s      *handoverState // the initial state, for the fault mix
	gate   *handoverGate
	mem    server.Store
	clock  time.Time // of the store; only a lapse moves it
	device server.DeviceRef

	coords  [2]*Coordination
	engines [2]*fakeEngine
	ctxs    [2]context.Context
	cancels [2]context.CancelFunc
	results [2]chan handoverStarted
	hosts   [2]*Host // nil for a failed Start
	called  [2]bool
	over    [2]bool // Start returned
	refused [2]bool // Start failed because another host holds the label
	crashed [2]bool
	permit  [2]atomic.Bool
	confirm [2]bool // the engine holds a direct path to the device
	// accepted holds once a claim of the Host was answered with success.
	accepted [2]bool

	mu     sync.Mutex // guards owners, claimedAt, pending, canceled and closed against the Hosts' goroutines
	owners [2]server.HostOwner
	// claimedAt is the store's time of the Host's first claim.
	claimedAt [2]time.Time
	pending   [2][3]*handoverRequest
	canceled  []*handoverRequest
	closed    bool
	hostsNext [2]atomic.Bool
	// entriesRead holds from a Host's read of the entries to its next claim.
	entriesRead [2]atomic.Bool

	net            []*handoverRequest
	healed, ticked bool
}

// handoverStarted is what a Start returned.
type handoverStarted struct {
	host *Host
	err  error
}

// hold makes r wait for a step's answer. A canceled request stays on its way; a deadline that passes while it waits
// changes nothing, because only a step answers.
func (w *handoverRig) hold(ctx context.Context, r *handoverRequest) error {
	if err := ctx.Err(); errors.Is(err, context.Canceled) {
		return err
	}
	w.mu.Lock()
	if w.closed || w.crashed[r.host] {
		w.mu.Unlock()
		return errHandover
	}
	if w.pending[r.host][r.slot] != nil {
		w.mu.Unlock()
		w.t.Errorf("%s has two requests of one kind at once: %s", handoverHosts[r.host], r.kind)
		return errHandover
	}
	r.ctx, r.reply = ctx, make(chan error, 1)
	w.pending[r.host][r.slot] = r
	w.mu.Unlock()
	done := ctx.Done()
	for {
		select {
		case err := <-r.reply:
			return err
		case <-done:
			if !errors.Is(ctx.Err(), context.Canceled) {
				done = nil
				continue
			}
			w.mu.Lock()
			w.pending[r.host][r.slot] = nil
			w.canceled = append(w.canceled, r)
			w.mu.Unlock()
			return ctx.Err()
		}
	}
}

func (w *handoverRig) answer(r *handoverRequest, err error) {
	w.mu.Lock()
	w.pending[r.host][r.slot] = nil
	w.mu.Unlock()
	r.reply <- err
}

func (w *handoverRig) request(i, slot int) *handoverRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pending[i][slot]
}

func (w *handoverRig) now() time.Time { return w.clock }

func handoverConfirmationOfDevice() protocol.Confirmation {
	return protocol.Confirmation{Peer: node(9), DiscoKey: disco(9),
		Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 9}), 4242)}
}

// wipe replaces the store with an empty one that holds the enrolled device.
func (w *handoverRig) wipe() {
	w.mem = server.NewMemoryStore()
	w.gate.Store = w.mem
	_, err := w.mem.PutDeviceReplacing(context.Background(), server.Device{Ref: w.device, NodeKey: node(9),
		LeaseExpires: w.clock.Add(10 * 365 * 24 * time.Hour)}, nil, 8, w.clock)
	requireNoError(w.t, err)
}

func newHandoverRig(t *testing.T, s *handoverState) *handoverRig {
	t.Helper()
	w := &handoverRig{t: t, s: s, clock: time.Now(), device: server.DeviceRef{Account: "account", Device: "device"}}
	w.gate = &handoverGate{w: w}
	w.wipe()
	for i := range handoverHosts {
		key := byte(1)
		if i == 1 && s.scen == "newkey" {
			key = 2
		}
		w.engines[i] = newFakeEngine(key)
		w.engines[i].setDrain(true)
		w.permit[i].Store(true)
		w.results[i] = make(chan handoverStarted, 1)
		w.ctxs[i], w.cancels[i] = context.WithCancel(context.WithValue(context.Background(), handoverHostKey{}, i))
		c, err := NewCoordination(CoordinationConfig{
			Server: server.Options{Store: w.gate, PresenceTTL: handoverTTL, ReconcileInterval: handoverFar,
				Clock: w.now},
			Directory: server.DirectoryOptions{RefreshInterval: handoverFar},
		})
		requireNoError(t, err)
		w.coords[i] = c
	}
	synctest.Wait()
	return w
}

func (w *handoverRig) label(i int) string {
	if i == 1 && w.s.scen == "cross" {
		return "l2"
	}
	return "l1"
}

func (w *handoverRig) config(i int) Config {
	return Config{Label: w.label(i), Engine: engine.Config{PacketPermitDeadline: func() time.Time {
		if w.permit[i].Load() {
			return time.Now().Add(time.Hour)
		}
		return time.Time{}
	}}}
}

// close ends every goroutine of the rig.
func (w *handoverRig) close() {
	w.mu.Lock()
	w.closed = true
	var waiting []*handoverRequest
	for i := range w.pending {
		for _, r := range w.pending[i] {
			if r != nil {
				waiting = append(waiting, r)
			}
		}
	}
	w.mu.Unlock()
	for _, r := range waiting {
		w.answer(r, errHandover)
	}
	for i := range handoverHosts {
		w.cancels[i]()
		if w.called[i] {
			_ = w.engines[i].Close()
		}
	}
	synctest.Wait()
	w.collect()
	for i := range handoverHosts {
		if w.hosts[i] != nil {
			_ = w.hosts[i].Close()
		}
		requireNoError(w.t, w.coords[i].Close())
	}
	synctest.Wait()
}

// collect takes the Hosts whose Start returned.
func (w *handoverRig) collect() {
	for i := range handoverHosts {
		select {
		case r := <-w.results[i]:
			w.hosts[i], w.over[i], w.refused[i] = r.host, true, errors.Is(r.err, server.ErrStaleHost)
		default:
		}
	}
}

func (w *handoverRig) phase(i int) string {
	switch {
	case !w.called[i]:
		return "idle"
	case w.crashed[i]:
		return "gone"
	case !w.over[i]:
		return "starting"
	case w.hosts[i] == nil:
		return "gone"
	}
	h := w.hosts[i]
	select {
	case <-h.done:
		return "gone"
	default:
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return "stopping"
	}
	return "run"
}

// ownerName names an owner value on label as the model does.
func (w *handoverRig) ownerName(owner server.HostOwner, label string) string {
	switch owner {
	case "":
		return "none"
	case w.owners[0]:
		return "o1"
	case w.owners[1]:
		return "o2"
	}
	if held, err := w.mem.HostOwner(context.Background(), label, w.clock); err == nil && held == owner {
		return "rel"
	}
	return "dead"
}

func (w *handoverRig) describe(r *handoverRequest) handoverReqSeen {
	seen := handoverReqSeen{Kind: r.kind, Prev: "-", Held: r.held}
	if r.kind == "claim" {
		seen.Prev = w.ownerName(r.prev, r.label)
	}
	if r.kind == "claim" || r.kind == "put" || r.kind == "set" {
		seen.Old = !w.clock.Before(r.expires)
	}
	return seen
}

// orphanName names a request on its way as the model's events do.
func (w *handoverRig) orphanName(r *handoverRequest) string {
	seen := w.describe(r)
	return strings.Join([]string{handoverHosts[r.host], seen.Kind, seen.Prev, handoverCanonical(seen.Old)}, " ")
}

func (w *handoverRig) orphanNames() []string {
	names := make([]string, len(w.net))
	for i, r := range w.net {
		names[i] = w.orphanName(r)
	}
	return names
}

func (w *handoverRig) room(r *handoverRequest) bool {
	return len(w.net) < w.s.net || slices.Contains(w.orphanNames(), w.orphanName(r))
}

func (w *handoverRig) orphan(r *handoverRequest) {
	if w.room(r) {
		r.held = ""
		w.net = append(w.net, r)
	}
}

// ends reports that the Host has canceled r: Start's context ended, both loops were stopped, or Close cut the removal.
func (w *handoverRig) ends(r *handoverRequest) bool {
	h := w.hosts[r.host]
	if h == nil {
		// The removal after a failed Start has its own context.
		return r.kind != "del" && w.ctxs[r.host].Err() != nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.kind == "del" {
		return h.cut
	}
	return h.stale || h.stopping
}

// endExpired ends the requests that the Host has canceled after their deadline passed: the context of such a request
// no longer shows the cancel. It reports whether it ended one.
func (w *handoverRig) endExpired() bool {
	ended := false
	for i := range handoverHosts {
		for slot := range w.pending[i] {
			r := w.request(i, slot)
			if r == nil || r.ctx.Err() == nil || !w.ends(r) {
				continue
			}
			w.mu.Lock()
			w.pending[i][slot] = nil
			w.canceled = append(w.canceled, r)
			w.mu.Unlock()
			r.reply <- context.Canceled
			ended = true
		}
	}
	return ended
}

// settle takes what a step left: returned Starts, canceled requests, the publication's before the confirmation's, and
// requests on their way that nothing now tells apart.
func (w *handoverRig) settle() {
	synctest.Wait()
	w.collect()
	for w.endExpired() {
		synctest.Wait()
		w.collect()
	}
	w.mu.Lock()
	canceled := w.canceled
	w.canceled = nil
	w.mu.Unlock()
	slices.SortStableFunc(canceled, func(a, b *handoverRequest) int { return a.slot - b.slot })
	for _, r := range canceled {
		// A read carries nothing, and an answer that was held is already applied.
		if r.slot != handoverRead && r.held == "" {
			w.orphan(r)
		}
	}
	var kept []*handoverRequest
	seen := map[string]bool{}
	for _, r := range w.net {
		if name := w.orphanName(r); !seen[name] {
			seen[name] = true
			kept = append(kept, r)
		}
	}
	w.net = kept
}

func (w *handoverRig) see() handoverSeen {
	var s handoverSeen
	ctx := context.Background()
	for i := range handoverHosts {
		out := &s.Hosts[i]
		out.Phase = w.phase(i)
		out.Refused = out.Phase == "gone" && w.refused[i]
		if r := w.request(i, handoverRead); r != nil {
			out.Read = r.kind
		}
		if r := w.request(i, handoverPub); r != nil {
			out.Pub = w.describe(r)
		}
		if r := w.request(i, handoverCnf); r != nil {
			out.Cnf = w.describe(r)
		}
		h := w.hosts[i]
		if h == nil {
			continue
		}
		h.mu.Lock()
		out.Stale = h.stale
		if out.Phase == "run" || out.Phase == "stopping" {
			out.Live, out.Failed = w.clock.Before(h.liveUntil), h.publishErr != nil
		}
		h.mu.Unlock()
		if out.Phase == "run" {
			out.Ready = h.Status().Ready
			if !out.Stale && w.permit[i].Load() {
				out.Event = len(w.engines[i].events) > 0
			}
		}
	}
	confirmations, err := w.mem.Confirmations(ctx, w.device, w.clock)
	requireNoError(w.t, err)
	entries, err := w.mem.Hosts(ctx, w.clock)
	requireNoError(w.t, err)
	for l, label := range [2]string{"l1", "l2"} {
		owner, err := w.mem.HostOwner(ctx, label, w.clock)
		requireNoError(w.t, err)
		out := &s.Labels[l]
		out.Record, out.Entry = w.ownerName(owner, label), "none"
		for _, e := range entries {
			if e.Label == label {
				out.Entry = map[protocol.NodeKey]string{node(1): "k1", node(2): "k2"}[e.NodeKey]
			}
		}
		_, out.Confirmed = confirmations[label]
	}
	names := w.orphanNames()
	slices.Sort(names)
	s.Net = strings.Join(names, ";")
	s.Healed, s.Ticked = w.healed, w.ticked
	return s
}

// steps names every step the code can take now, under the guards of the model's fault mix.
func (w *handoverRig) steps() []string {
	var all []string
	fault := func(name string) bool { return w.s.faults[name] && !w.healed }
	add := func(ok bool, words ...string) {
		if ok {
			all = append(all, strings.Join(words, " "))
		}
	}
	attached, running, gone := false, false, true
	// No Tick passes while a link change's write holds a link event behind it, and a claim can turn slow once.
	eventWaits, canSlow := false, false
	for i, name := range handoverHosts {
		phase := w.phase(i)
		pub, cnf, read := w.request(i, handoverPub), w.request(i, handoverCnf), w.request(i, handoverRead)
		removing := pub != nil && pub.kind == "del"
		starting := phase == "starting" && !removing
		draining := phase == "stopping" && !removing
		h := w.hosts[i]
		stale := h != nil && h.isStale()
		add(!w.healed && phase == "idle" && (i == 0 || w.called[0]), "Start", name)
		add(fault("attach") && phase != "idle" && phase != "gone", "AttachRefused", name)
		add(read != nil, "ReadServe", name)
		add(fault("readfail") && read != nil, "ReadFail", name)
		for slot, r := range []*handoverRequest{pub, cnf} {
			if r == nil {
				continue
			}
			s := [2]string{"pub", "cnf"}[slot]
			fresh := r.held == ""
			add(fresh, "Serve", name, s)
			add(fault("lose") && fresh, "Lose", name, s)
			add(fault("delay") && fresh && w.room(r), "Delay", name, s)
			add((fault("hold") || i == 0 && slot == handoverCnf && fault("holdcnf1")) && fresh && r.kind != "del",
				"Hold", name, s)
			add(!fresh, "Deliver", name, s)
		}
		event := phase == "run" && !stale && w.permit[i].Load() && len(w.engines[i].events) > 0
		add((fault("conf") || i == 0 && fault("conf1")) &&
			(starting || phase == "run" && !stale && w.permit[i].Load() && !event && (cnf == nil || !cnf.byEvent || !cnf.waited)),
			"Toggle", name)
		add(fault([2]string{"permit1", "permit2"}[i]) && w.permit[i].Load() && (starting || phase == "run" || draining),
			"PermitEnd", name)
		add(fault("cancel") && starting, "Cancel", name)
		add(fault("crash") && phase != "idle" && phase != "gone", "Crash", name)
		add(fault("stop") && phase == "run", "Shutdown", name)
		add(draining, "DrainDone", name)
		add(fault("close") && (phase == "run" || phase == "stopping"), "Close", name)
		eventWaits = eventWaits || event && cnf != nil && cnf.byEvent
		canSlow = canSlow || starting && !w.claimedAt[i].IsZero() && !w.accepted[i] &&
			w.clock.Before(w.claimedAt[i].Add(handoverTTL/3))
		attached = attached || phase != "idle" && phase != "gone"
		running = running || phase == "run"
		gone = gone && phase == "gone"
	}
	for _, name := range w.orphanNames() {
		add(true, "Arrive", name)
	}
	add(!eventWaits && attached, "Tick")
	add(fault("slow") && canSlow, "Slow")
	add(fault("wipe"), "Wipe")
	add(fault("lapse"), "Lapse")
	add(fault("forget"), "Forget")
	add(fault("heal") && running, "Heal")
	add(gone && len(w.net) == 0, "Done")
	slices.Sort(all)
	return all
}

// apply makes r's call on the store at the store's time now.
func (w *handoverRig) apply(r *handoverRequest) (string, error) {
	ctx := context.Background()
	var err error
	switch r.kind {
	case "claim":
		err = w.mem.ClaimHost(ctx, r.entry, r.prev, r.owner, w.clock)
	case "put":
		err = w.mem.PutHost(ctx, r.entry, r.owner, w.clock)
	case "set", "clear":
		err = w.mem.PutConfirmation(ctx, r.label, r.owner, r.ref, r.confirmation, r.expires, w.clock)
	case "del":
		err = w.mem.DeleteHost(ctx, r.label, r.owner)
	}
	switch {
	case err == nil:
		return "ok", nil
	case errors.Is(err, server.ErrStaleHost):
		return "stale", err
	case errors.Is(err, server.ErrHostUnclaimed):
		return "unclaimed", err
	}
	w.t.Fatalf("%s: %v", r.kind, err)
	return "", nil
}

// do takes the step and returns its outcome: the store's answer, or "-".
func (w *handoverRig) do(step string) string {
	words := strings.Fields(step)
	outcome, i := "-", 0
	if len(words) > 1 {
		i = slices.Index(handoverHosts[:], words[1])
	}
	var r *handoverRequest
	if len(words) == 3 {
		r = w.request(i, handoverSlots[words[2]])
	}
	// What may begin a confirmation write in this step: the write before it, and a link event queued behind that one.
	var before [2]*handoverRequest
	var queued [2]bool
	for h := range handoverHosts {
		before[h], queued[h] = w.request(h, handoverCnf), len(w.engines[h].events) > 0
	}
	switch words[0] {
	case "Start":
		w.called[i] = true
		ctx, c, cfg, open, result := w.ctxs[i], w.coords[i], w.config(i), w.engines[i].opener(), w.results[i]
		go func() {
			h, err := start(ctx, c, cfg, open)
			result <- handoverStarted{h, err}
		}()
	case "AttachRefused":
		_, err := start(w.ctxs[i], w.coords[i], w.config(i), w.engines[i].opener())
		if !errors.Is(err, errHostAttached) {
			w.t.Fatalf("a second Start returned %v", err)
		}
	case "ReadServe":
		w.answer(w.request(i, handoverRead), nil)
	case "ReadFail":
		w.answer(w.request(i, handoverRead), errHandover)
	case "Serve":
		var err error
		outcome, err = w.apply(r)
		w.accepted[i] = w.accepted[i] || r.kind == "claim" && err == nil
		w.answer(r, err)
	case "Lose":
		outcome, _ = w.apply(r)
		w.answer(r, errHandover)
	case "Delay":
		w.orphan(r)
		w.answer(r, errHandover)
	case "Hold":
		outcome, r.err = w.apply(r)
		r.held = outcome
	case "Deliver":
		w.accepted[i] = w.accepted[i] || r.kind == "claim" && r.err == nil
		w.answer(r, r.err)
	case "Arrive":
		name := strings.Join(words[1:], " ")
		at := slices.Index(w.orphanNames(), name)
		o := w.net[at]
		w.net = slices.Delete(w.net, at, at+1)
		outcome, _ = w.apply(o)
	case "Tick":
		quiet := true
		for i := range handoverHosts {
			for slot := range w.pending[i] {
				if r := w.request(i, slot); r != nil {
					quiet, r.waited = false, true
				}
			}
		}
		w.ticked = w.healed && (w.ticked || quiet)
		time.Sleep(handoverTick)
	case "Toggle":
		w.confirm[i] = !w.confirm[i]
		if w.confirm[i] {
			w.engines[i].setConfirmations(handoverConfirmationOfDevice())
		} else {
			w.engines[i].setConfirmations()
		}
		if w.phase(i) == "run" {
			w.engines[i].events <- engine.LinkEvent{}
		}
	case "PermitEnd":
		w.permit[i].Store(false)
		w.confirm[i] = false
		w.engines[i].setConfirmations()
	case "Cancel":
		w.cancels[i]()
	case "Crash":
		w.mu.Lock()
		w.crashed[i] = true
		waiting := w.pending[i]
		w.mu.Unlock()
		for slot, r := range waiting {
			if r == nil {
				continue
			}
			if slot != handoverRead && r.held == "" {
				w.orphan(r)
			}
			w.answer(r, errHandover)
		}
		w.cancels[i]()
		// A Host whose Start returned runs on until it is closed, with every request refused.
		if h := w.hosts[i]; h != nil {
			go func() { _ = h.Close() }()
		}
	case "Shutdown":
		h := w.hosts[i]
		go func() { _ = h.Shutdown(context.Background()) }()
	case "DrainDone":
		_ = w.engines[i].Close()
	case "Close":
		h := w.hosts[i]
		go func() { _ = h.Close() }()
	case "Wipe":
		w.wipe()
	case "Lapse":
		w.clock = w.clock.Add(handoverTTL + time.Second)
	case "Slow":
		w.clock = w.clock.Add(handoverTTL / 3)
	case "Forget":
		w.clock = w.clock.Add(server.HostOwnerRetention + handoverTTL + time.Second)
		// The store drops a record at the first read past its retention.
		for _, label := range []string{"l1", "l2"} {
			_, err := w.mem.HostOwner(context.Background(), label, w.clock)
			requireNoError(w.t, err)
		}
	case "Heal":
		w.healed, w.ticked, w.net = true, false, nil
	case "Done":
	default:
		w.t.Fatalf("the test has no step %q", step)
	}
	w.settle()
	for h := range handoverHosts {
		if cnf := w.request(h, handoverCnf); cnf != nil && cnf != before[h] {
			cnf.byEvent = queued[h] || words[0] == "Toggle" && h == i
		}
	}
	return outcome
}

// check takes step from the model's state from and holds the code to the edge.
func (w *handoverRig) check(states []*handoverState, from int, step string, path []string) int {
	w.t.Helper()
	edge := states[from].edges[step]
	outcome := w.do(step)
	if got, want := w.see(), states[edge.to].seen; outcome != edge.outcome || got != want {
		w.t.Fatalf("the code differs from the model (%s, scenario %s):\n steps: %q\n then %s gives %q\n code  %+v\n model %q\n model %+v",
			slices.Sorted(maps.Keys(w.s.faults)), w.s.scen, path, step, outcome, got, edge.outcome, want)
	}
	return edge.to
}

// handoverRoute is a shortest way of fewer than room steps from at to a state with a step left, among the nearest
// handoverNear states, or nil.
func handoverRoute(states []*handoverState, all, left [][]string, at, room int) []string {
	type hop struct {
		state, before, length int
		step                  string
	}
	queue := []hop{{state: at, before: -1}}
	seen := map[int]bool{at: true}
	for i := 0; i < len(queue) && len(queue) < handoverNear; i++ {
		h := queue[i]
		if h.length+1 >= room {
			return nil
		}
		for _, step := range all[h.state] {
			to := states[h.state].edges[step].to
			if seen[to] {
				continue
			}
			seen[to] = true
			queue = append(queue, hop{to, i, h.length + 1, step})
			if len(left[to]) > 0 {
				var route []string
				for j := len(queue) - 1; queue[j].before >= 0; j = queue[j].before {
					route = append(route, queue[j].step)
				}
				slices.Reverse(route)
				return route
			}
		}
	}
	return nil
}

// handoverReplay makes every step from every state. The states reached from one initial state are those of one fault
// mix and scenario, apart from all others, so the mixes are walked at the same time. In each, a rig takes a shortest
// path to a state with a step left and then goes on from where its steps lead, through steps already made where a state
// with one left is near.
func handoverReplay(t *testing.T, states []*handoverState) {
	t.Helper()
	type way struct {
		root, from int
		step       string
	}
	ways := map[int]way{}
	var order, roots []int
	for id, s := range states {
		if s.initial {
			ways[id] = way{root: id, from: -1}
			order = append(order, id)
			roots = append(roots, id)
		}
	}
	all := make([][]string, len(states))
	targets := map[int][]int{} // by root
	for i := 0; i < len(order); i++ {
		from := order[i]
		targets[ways[from].root] = append(targets[ways[from].root], from)
		all[from] = slices.Sorted(maps.Keys(states[from].edges))
		for _, step := range all[from] {
			to := states[from].edges[step].to
			if _, ok := ways[to]; !ok {
				ways[to] = way{ways[from].root, from, step}
				order = append(order, to)
			}
		}
	}
	if len(order) != len(states) {
		t.Fatalf("the model has %d states, its edges reach %d from the initial ones", len(states), len(order))
	}
	// left and checked are indexed by state, so each mix writes its own elements only.
	left := slices.Clone(all)
	checked := make([]bool, len(states)) // the state's steps are the code's
	var rigs, edges, walked atomic.Int64
	walk := func(t *testing.T, root int) {
		began := time.Now()
		for _, target := range targets[root] {
			for len(left[target]) > 0 {
				var path []string
				for at := target; ways[at].from >= 0; at = ways[at].from {
					path = append(path, ways[at].step)
				}
				slices.Reverse(path)
				synctest.Test(t, func(t *testing.T) {
					w := newHandoverRig(t, states[root])
					defer w.close()
					rigs.Add(1)
					at := root
					var taken []string
					take := func(step string) {
						at = w.check(states, at, step, taken)
						taken = append(taken, step)
						walked.Add(1)
					}
					for _, step := range path {
						take(step)
					}
					for {
						if len(left[at]) == 0 {
							route := handoverRoute(states, all, left, at, handoverWalk-len(taken))
							if route == nil {
								return
							}
							for _, step := range route {
								take(step)
							}
						}
						// A rig makes at least one new step, however long its path.
						if len(taken) > len(path) && len(taken) >= handoverWalk {
							return
						}
						if !checked[at] {
							if got, want := w.steps(), all[at]; !slices.Equal(got, want) {
								t.Fatalf("the code and the model take different steps after %q (scenario %s):\n code  %q\n model %q",
									taken, states[root].scen, got, want)
							}
							checked[at] = true
						}
						step := left[at][0]
						left[at] = left[at][1:]
						take(step)
						edges.Add(1)
					}
				})
				if t.Failed() {
					t.FailNow()
				}
			}
		}
		steps := 0
		for _, id := range targets[root] {
			steps += len(all[id])
		}
		t.Logf("replay: %s: states=%d edges=%d walked in %s", t.Name(), len(targets[root]), steps,
			time.Since(began).Round(time.Second))
	}
	t.Run("walk", func(t *testing.T) {
		for _, root := range roots {
			s := states[root]
			name := strings.Join(slices.Sorted(maps.Keys(s.faults)), "+") + " " + s.scen
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				walk(t, root)
			})
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	t.Logf("replay: states=%d edges=%d rigs=%d steps taken=%d", len(states), edges.Load(), rigs.Load(), walked.Load())
}

func TestHostHandoverReplay(t *testing.T) {
	// What the replay compares is read from these fields; a new one may hold state it does not look at.
	typ := reflect.TypeFor[Host]()
	fields := make([]string, typ.NumField())
	for i := range fields {
		fields[i] = typ.Field(i).Name
	}
	known := strings.Fields("coord att label owner claimSent wake origin home gate log life lifeCancel dialOpen" +
		" loopCancel loops syncCancel syncDone closers mu eng key ready stopping cut stale claims cancelDelete installed" +
		" peers lastPublish publishErr dialed stopErr done liveUntil")
	if !slices.Equal(fields, known) {
		t.Fatalf("Host has the fields %v, the replay knows %v", fields, known)
	}
	path := os.Getenv("SHUNPIKE_FORMAL_GRAPH")
	if path == "" {
		t.Skip("SHUNPIKE_FORMAL_GRAPH is unset: scripts/verify-formal.sh runs this test")
	}
	began := time.Now()
	states := handoverGraph(t, path)
	t.Logf("replay: listing read in %s", time.Since(began).Round(time.Second))
	began = time.Now()
	handoverReplay(t, states)
	t.Logf("replay: walked in %s", time.Since(began).Round(time.Second))
	listed := map[string]int{}
	for _, s := range states {
		for step := range s.edges {
			kind, _, _ := strings.Cut(step, " ")
			listed[kind]++
		}
	}
	for _, kind := range handoverKinds {
		if listed[kind] == 0 {
			t.Errorf("the listing holds no step %s", kind)
		}
	}
	info, err := os.Stat(path)
	requireNoError(t, err)
	t.Logf("replay: listing bytes=%d, edges by step=%v", info.Size(), listed)
}
