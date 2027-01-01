package speedtest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/engine"
)

// The explorers below drive one part of the package through every event from
// every state it reaches, until no event reaches a new state. A history is
// replayed from nothing on the fake clock of a synctest bubble, so nothing of
// the code under test is copied.
//
// What an explorer expects is written here in numbers of its own: no expected
// limit, count or status is one of the package's constants. Its wire names and
// read and chunk sizes only shape what is fed in.
//
// They cover the listed events only, one at a time: no event arrives while the
// code is still working on another.

// The limits the explorers expect. A test lasts at most its horizon from its
// first byte, and grace more from its request; a silence ends it; and a
// Tester's whole run ends at its ceiling.
const (
	wantCheckHorizon = 5 * time.Second
	wantFullHorizon  = 8 * time.Second
	wantGrace        = time.Second
	wantSilence      = 2 * time.Second
	wantCheckCeiling = 10 * time.Second
	wantFullCeiling  = 15 * time.Second
	wantCooldown     = 60 * time.Second
)

// exploreWorld is the code under test and what one history has done to it.
type exploreWorld interface {
	broken() string  // what the state breaks, or ""; asked after every event
	observe() string // the same, asked once at the end of a history
	did() string     // what the last event made the code return and cause
	ref() string     // the state of the explorer's own reference
	key() string     // the state: worlds of one key have the same futures
	close()          // ends what the history left running
}

// exploreEvent is one thing that can happen to a world.
type exploreEvent[W exploreWorld] struct {
	name string
	on   func(W) bool   // whether it can happen now
	do   func(W) string // makes it happen; returns what went wrong, or ""
}

// sight is what one history shows.
type sight struct {
	key, ref, did string
	on            []bool // by event: whether it can happen next
}

// explore walks every state the events reach, by breadth. Every further history
// that reaches a known state is then extended by every event it allows, and
// must agree with the first one: on whether the event can happen, on what it
// did, on the reference and on the state it leads to. It fails when an event
// never ran, or when there was no such history to compare.
func explore[W exploreWorld](t *testing.T, newWorld func() W, events []exploreEvent[W]) {
	t.Helper()
	names := func(path []byte) string {
		out := make([]string, len(path))
		for i, e := range path {
			out[i] = events[e].name
		}
		return strings.Join(out, "; ")
	}
	look := func(path []byte) sight {
		t.Helper()
		w := newWorld()
		fail := func(msg string, upTo []byte) {
			t.Helper()
			w.close() // a bubble cannot end with a test still running
			t.Fatalf("invariant: %s, after: %s", msg, names(upTo))
		}
		for i, e := range path {
			msg := events[e].do(w)
			if msg == "" {
				msg = w.broken()
			}
			if msg != "" {
				fail(msg, path[:i+1])
			}
		}
		out := sight{key: w.key(), ref: w.ref(), on: make([]bool, len(events))}
		if len(path) > 0 {
			out.did = w.did()
		}
		for e := range events {
			out.on[e] = events[e].on(w)
		}
		if msg := w.observe(); msg != "" {
			fail(msg, path)
		}
		w.close()
		return out
	}

	type step struct {
		state int
		did   string
	}
	type arrival struct {
		state int
		path  []byte
		sight sight
	}
	var others []arrival // every further history that reached a known state
	var next [][]step    // by state and event
	paths := [][]byte{nil}
	first := []sight{look(nil)} // by state: what its first history shows
	index := map[string]int{first[0].key: 0}
	ran := make([]bool, len(events))
	transitions, longest := 0, 0
	for i := 0; i < len(paths); i++ {
		if len(paths) > 100_000 {
			t.Fatalf("no fixpoint within %d states", len(paths))
		}
		row := make([]step, len(events))
		for e, on := range first[i].on {
			if !on {
				continue
			}
			path := append(slices.Clip(paths[i]), byte(e))
			got := look(path)
			j, known := index[got.key]
			if known {
				others = append(others, arrival{j, path, got})
			} else {
				j = len(paths)
				index[got.key] = j
				paths, first = append(paths, path), append(first, got)
				longest = max(longest, len(path))
			}
			row[e], ran[e] = step{j, got.did}, true
			transitions++
		}
		next = append(next, row)
	}

	for _, a := range others {
		differ := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("merge check: two histories with one key differ %s\n  first: %s\n  other: %s",
				fmt.Sprintf(format, args...), names(paths[a.state]), names(a.path))
		}
		want := first[a.state]
		if a.sight.ref != want.ref {
			differ("in the reference: %q and %q", want.ref, a.sight.ref)
		}
		for e := range events {
			if a.sight.on[e] != want.on[e] {
				differ("on whether %q can happen", events[e].name)
			}
			if !want.on[e] {
				continue
			}
			got, then := look(append(slices.Clip(a.path), byte(e))), next[a.state][e]
			if got.did != then.did {
				differ("in what %q did: %q and %q", events[e].name, then.did, got.did)
			}
			if j, known := index[got.key]; !known || j != then.state {
				differ("in the state after %q", events[e].name)
			}
			if got.ref != first[then.state].ref {
				differ("in the reference after %q", events[e].name)
			}
		}
	}

	for e, ok := range ran {
		if !ok {
			t.Errorf("event %q never ran", events[e].name)
		}
	}
	if len(others) == 0 {
		t.Error("no two histories reached one state, so nothing was merge-checked")
	}
	t.Logf("fixpoint: states=%d transitions=%d longest-path=%d merge-checked=%d",
		len(paths), transitions, longest, len(others))
}

// outcomes are what the histories of an explorer have brought about.
type outcomes map[string]bool

// require fails the test for each of these that no history brought about.
func (o outcomes) require(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if !o[name] {
			t.Errorf("no history brought about %q", name)
		}
	}
}

// audit fails on a field of S that fields does not classify, and on a
// classification whose field is gone. A field's entry says how it enters a
// state's key, and a nil entry that it does not.
func audit[S, F any](t *testing.T, fields map[string]F) {
	t.Helper()
	typ := reflect.TypeFor[S]()
	for i := range typ.NumField() {
		if _, ok := fields[typ.Field(i).Name]; !ok {
			t.Fatalf("field audit: %s.%s is not classified", typ.Name(), typ.Field(i).Name)
		}
	}
	if typ.NumField() != len(fields) {
		t.Fatalf("field audit: %d fields of %s are classified, it has %d", len(fields), typ.Name(), typ.NumField())
	}
}

// encode is what the classified fields of v say.
func encode[V any](v V, fields map[string]func(V) string) string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if f := fields[name]; f != nil {
			b.WriteString(name + "=" + f(v) + ";")
		}
	}
	return b.String()
}

// left is the time from now to at, or "passed" once at is behind. A limit that
// is now itself reads apart from one behind, since nextEdge still has the
// instant after it to go to.
func left(at time.Time) string {
	if d := time.Until(at); d >= 0 {
		return d.String()
	}
	return "passed"
}

// nextEdge is the first instant after now that is a nanosecond before, at, or a
// nanosecond after one of these limits.
func nextEdge(limits ...time.Time) (next time.Time, ok bool) {
	now := time.Now()
	for _, limit := range limits {
		for _, at := range []time.Time{limit.Add(-time.Nanosecond), limit, limit.Add(time.Nanosecond)} {
			if at.After(now) && (next.IsZero() || at.Before(next)) {
				next = at
			}
		}
	}
	return next, !next.IsZero()
}

// sleepUntil lets the clock reach at, and what is due then run.
func sleepUntil(at time.Time) {
	time.Sleep(time.Until(at))
	synctest.Wait()
}

// stubWriter is the ResponseWriter of one request. With a gate, each write of a
// served payload waits for the gate to say how it ends.
type stubWriter struct {
	header          http.Header
	statuses        []int
	body            bytes.Buffer // what was written without the gate
	writes          int          // the writes that did not wait for the gate
	sent            int          // the payload bytes the gate let through
	gate            <-chan ioResult
	readBy, writeBy time.Time // the deadlines last set
}

// ioResult is what a pending read or write returns.
type ioResult struct {
	n   int // the bytes a read gives
	err error
}

func newStubWriter() *stubWriter { return &stubWriter{header: http.Header{}} }

func (w *stubWriter) Header() http.Header                 { return w.header }
func (w *stubWriter) WriteHeader(code int)                { w.statuses = append(w.statuses, code) }
func (w *stubWriter) Flush()                              {}
func (w *stubWriter) SetReadDeadline(at time.Time) error  { w.readBy = at; return nil }
func (w *stubWriter) SetWriteDeadline(at time.Time) error { w.writeBy = at; return nil }

func (w *stubWriter) Write(p []byte) (int, error) {
	if len(w.statuses) == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.gate != nil && w.statuses[0] == http.StatusOK {
		if r := <-w.gate; r.err != nil {
			return 0, r.err
		}
		w.sent += len(p)
		return len(p), nil
	}
	w.writes++
	return w.body.Write(p)
}

// stubBody is the body of an upload. Each read waits to be told how it ends.
// After the reply, the server's reads find the end.
type stubBody struct {
	reply *stubWriter
	in    <-chan ioResult
}

func (b stubBody) Read(p []byte) (int, error) {
	if len(b.reply.statuses) > 0 {
		return 0, io.EOF
	}
	r := <-b.in
	return min(r.n, len(p)), r.err
}

// stubRequest is a request of user for target, as the server receives it.
func stubRequest(ctx context.Context, method, target, user string, body io.Reader) *http.Request {
	req, err := http.NewRequestWithContext(ctx, method, "https://server.test"+target, body)
	if err != nil {
		panic(err) // every target is written in this file
	}
	req.Header.Set(testHeader, "1")
	req.Header.Set("X-User", user)
	return req
}

var errClientGone = errors.New("the client is gone")

// Five callers, one more than the four checks a server runs at once, so that a
// full test can run beside all four.
var slotUsers = [...]string{"a", "b", "c", "d", "e"}

// slotCap is the server's byte cap in the slot explorer: more than a live number
// takes, and soon reached.
const slotCap = 256 << 10

type slotKind int

const (
	noTest slotKind = iota
	checkDownload
	checkUpload
	fullDownload
	fullUpload
)

func (k slotKind) String() string {
	return [...]string{"no test", "check download", "check upload", "full download", "full upload"}[k]
}

func (k slotKind) upload() bool { return k == checkUpload || k == fullUpload }
func (k slotKind) full() bool   { return k == fullDownload || k == fullUpload }

func (k slotKind) horizon() time.Duration {
	if k.full() {
		return wantFullHorizon
	}
	return wantCheckHorizon
}

func (k slotKind) target() string {
	path, mode := pathDown, "?mode=full"
	if !k.full() {
		// A need this high keeps a paced download from waiting between writes.
		mode = "?mode=check&need=" + strconv.FormatInt(maxNeedBps, 10)
	}
	if k.upload() {
		path = pathUp
		if !k.full() {
			mode += "&settle=1"
		}
	}
	return path + mode
}

// slotClass is what a caller holds. An event picks its caller by it: the
// handler only looks a caller up by name, so which caller holds what does not
// matter, and the merge check replays the histories that differ in it.
type slotClass struct {
	kind  slotKind
	shown bool // the upload has published a live number
}

func (c slotClass) String() string {
	if c.shown {
		return "a caller with a " + c.kind.String() + " that shows its number"
	}
	return "a caller with " + c.kind.String()
}

var slotClasses = []slotClass{
	{kind: noTest},
	{kind: checkDownload},
	{kind: checkUpload},
	{kind: fullDownload},
	{kind: fullUpload},
	{kind: fullUpload, shown: true},
}

// slotTest is one request for a test, inside ServeHTTP until done is closed.
//
// No clock moves while more than one test is held, or while a test is held that
// is not the one an event times, but for the event that ends them all. So a held
// test's age, and what it has received, follow from its class.
type slotTest struct {
	slotClass
	cancel      context.CancelFunc
	in          chan ioResult // ends its pending read or write
	done        chan struct{}
	reply       *stubWriter
	got         int64     // the bytes of an upload the server counts
	first, last time.Time // when the first and the newest of them arrived
}

func (h *slotTest) ended() bool {
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

// feed ends the pending read or write with r, and waits for the handler to
// block again or to return.
func (h *slotTest) feed(r ioResult) {
	select {
	case h.in <- r:
	case <-h.done:
	}
	synctest.Wait()
}

// send gives an upload n bytes now, which the server counts.
func (h *slotTest) send(n int) {
	if h.got == 0 {
		h.first = time.Now()
	}
	h.got, h.last = h.got+int64(n), time.Now()
	h.feed(ioResult{n: n})
}

// result is what a test's request got back.
func (h *slotTest) result() string {
	out := fmt.Sprintf("status %v", h.reply.statuses)
	if v := h.reply.header.Get("Retry-After"); v != "" {
		out += ", retry after " + v
	}
	if h.reply.sent > 0 {
		out += fmt.Sprintf(", %d bytes of payload", h.reply.sent)
	}
	if h.kind.upload() && slices.Equal(h.reply.statuses, []int{http.StatusOK}) {
		var r reply
		if err := json.Unmarshal(h.reply.body.Bytes(), &r); err != nil {
			return out + ", a reply that does not parse: " + err.Error()
		}
		out += fmt.Sprintf(", reply verdict %d %q stop %q, %d bytes in %v", r.Verdict, r.Reason, r.Stop, r.Bytes, r.Duration)
		if h.reply.writes != 1 {
			out += fmt.Sprintf(", %d writes", h.reply.writes)
		}
	}
	return out
}

// The results an upload can get.
func uploadReply(verdict Verdict, reason Reason, stop StopReason, n int64, d time.Duration) string {
	return fmt.Sprintf("status [200], reply verdict %d %q stop %q, %d bytes in %v", verdict, reason, stop, n, d)
}

const stalled = "status [408]"

type slotWorld struct {
	s    *server
	held [len(slotUsers)]*slotTest // by caller: the test that should be running
	all  []*slotTest
	out  string
	seen outcomes
}

func newSlotWorld(seen outcomes) *slotWorld {
	s := NewHandler(userAuth).(*server)
	s.maxBytes = slotCap
	return &slotWorld{s: s, seen: seen}
}

func (w *slotWorld) class(p int) slotClass {
	if h := w.held[p]; h != nil {
		return h.slotClass
	}
	return slotClass{kind: noTest}
}

// find is the first caller of class c, or -1.
func (w *slotWorld) find(c slotClass) int {
	for p := range slotUsers {
		if w.class(p) == c {
			return p
		}
	}
	return -1
}

func (w *slotWorld) running() (checks, fulls int) {
	for _, h := range w.held {
		switch {
		case h == nil:
		case h.kind.full():
			fulls++
		default:
			checks++
		}
	}
	return checks, fulls
}

// alone reports whether caller p's test is the only one held.
func (w *slotWorld) alone(p int) bool {
	checks, fulls := w.running()
	return w.held[p] != nil && checks+fulls == 1
}

// start asks for a test. A caller runs one at a time, and the server runs at
// most 4 checks and 1 full test.
func (w *slotWorld) start(p int, k slotKind) string {
	user := slotUsers[p]
	checks, fulls := w.running()
	want := w.held[p] == nil && (k.full() && fulls < 1 || !k.full() && checks < 4)

	ctx, cancel := context.WithCancel(context.Background())
	h := &slotTest{
		slotClass: slotClass{kind: k}, cancel: cancel,
		in: make(chan ioResult), done: make(chan struct{}), reply: newStubWriter(),
	}
	method, body := http.MethodGet, io.Reader(nil)
	if k.upload() {
		method, body = http.MethodPut, stubBody{reply: h.reply, in: h.in}
	} else {
		h.reply.gate = h.in
	}
	req := stubRequest(ctx, method, k.target()+"&id=up"+user, user, body)
	w.all = append(w.all, h)
	start := time.Now()
	go func() {
		defer close(h.done)
		w.s.ServeHTTP(h.reply, req)
	}()
	synctest.Wait()

	served := !h.ended()
	if served != want {
		return fmt.Sprintf("served=%t for a %s to %s, with %d checks and %d full tests running",
			served, k, w.class(p), checks, fulls)
	}
	if served {
		by := start.Add(k.horizon() + wantGrace)
		if !h.reply.readBy.Equal(by) || !h.reply.writeBy.Equal(by) {
			return fmt.Sprintf("a %s has deadlines %v and %v after its request, want %v",
				k, h.reply.readBy.Sub(start), h.reply.writeBy.Sub(start), by.Sub(start))
		}
		w.held[p], w.out = h, "served"
		w.seen["served"] = true
		return ""
	}
	retry := "5"
	if k.full() {
		retry = "8"
	}
	switch {
	case w.held[p] != nil:
		w.seen["refused: the caller has a test"] = true
	case k.full():
		w.seen["refused: the full test is taken"] = true
	default:
		w.seen["refused: the checks are taken"] = true
	}
	w.out = h.result()
	if refused := "status [429], retry after " + retry; w.out != refused {
		return fmt.Sprintf("a refused %s got %s, want %s", k, w.out, refused)
	}
	return ""
}

// goesOn checks that h is still running.
func goesOn(h *slotTest) string {
	if h.ended() {
		return fmt.Sprintf("a %s ended with %s, want it running", h.kind, h.result())
	}
	return ""
}

// ends checks that caller p's test has ended, with this result.
func (w *slotWorld) ends(p int, label, want string) string {
	h := w.held[p]
	if !h.ended() {
		return fmt.Sprintf("a %s goes on, want it ended with %s", h.kind, want)
	}
	w.held[p] = nil
	w.seen[label] = true
	w.out = h.result()
	if w.out != want {
		return fmt.Sprintf("a %s ended by %s with %s, want %s", h.kind, label, w.out, want)
	}
	return ""
}

func (w *slotWorld) cancelTest(p int) string {
	h := w.held[p]
	h.cancel()
	h.feed(ioResult{err: errClientGone})
	// A client that goes gets no result. A download's status had left already.
	want := "status [200]"
	if h.kind.upload() {
		want = "status []"
	}
	return w.ends(p, "cancel", want)
}

// byteCapDown lets a download's writes through: the fourth chunk reaches the cap.
func (w *slotWorld) byteCapDown(p int) string {
	h := w.held[p]
	for range 3 {
		h.feed(ioResult{})
		if msg := goesOn(h); msg != "" {
			return msg
		}
	}
	h.feed(ioResult{})
	return w.ends(p, "the byte cap of a download", "status [200], 262144 bytes of payload")
}

// fill brings an upload to the byte cap, which does not end it.
func fill(h *slotTest) string {
	for h.got < slotCap {
		h.send(int(min(stallRead, slotCap-h.got)))
		if msg := goesOn(h); msg != "" {
			return msg
		}
	}
	return ""
}

func (w *slotWorld) pastCap(p int) string {
	h := w.held[p]
	if msg := fill(h); msg != "" {
		return msg
	}
	h.feed(ioResult{n: 1})
	return w.ends(p, "a byte past the cap", "status [413]")
}

func (w *slotWorld) endAtCap(p int) string {
	h := w.held[p]
	if msg := fill(h); msg != "" {
		return msg
	}
	h.feed(ioResult{err: io.EOF})
	d := h.last.Sub(h.first)
	want := uploadReply(VerdictUnknown, ReasonBytesCap, "", slotCap, d)
	if h.kind.full() {
		want = uploadReply(0, "", StopBytes, slotCap, d)
	}
	return w.ends(p, "a body that ends at the cap", want)
}

func (w *slotWorld) endEarly(p int) string {
	h := w.held[p]
	h.feed(ioResult{err: io.EOF})
	var d time.Duration
	if h.got > 0 {
		d = h.last.Sub(h.first)
	}
	want := uploadReply(VerdictUnknown, ReasonTimeout, "", h.got, d)
	if h.kind.full() {
		// A full test with nothing to keep has stalled.
		want = stalled
		if h.got > 0 {
			want = uploadReply(0, "", stopEOF, h.got, d)
		}
	}
	return w.ends(p, "an early end of body", want)
}

// timeDown lets a download write until just before its horizon, and then at it.
func (w *slotWorld) timeDown(p int) string {
	h := w.held[p]
	start := time.Now()
	sleepUntil(start.Add(h.kind.horizon() - time.Nanosecond))
	h.feed(ioResult{})
	if msg := goesOn(h); msg != "" {
		return msg
	}
	sleepUntil(start.Add(h.kind.horizon()))
	h.feed(ioResult{})
	return w.ends(p, "the time limit of a download", "status [200], 131072 bytes of payload")
}

// timeUp keeps an upload moving until its horizon from the first byte.
func (w *slotWorld) timeUp(p int) string {
	h := w.held[p]
	if h.got == 0 {
		h.send(1 << 10)
	}
	at := h.first.Add(h.kind.horizon())
	for time.Until(at) > time.Second {
		sleepUntil(time.Now().Add(time.Second))
		h.send(1 << 10)
		if msg := goesOn(h); msg != "" {
			return msg
		}
	}
	sleepUntil(at.Add(-time.Nanosecond))
	h.send(1 << 10)
	if msg := goesOn(h); msg != "" {
		return msg
	}
	sleepUntil(at)
	h.send(1 << 10)
	want := uploadReply(VerdictUnknown, ReasonTimeout, "", h.got, h.kind.horizon())
	if h.kind.full() {
		want = uploadReply(0, "", StopTime, h.got, h.kind.horizon())
	}
	return w.ends(p, "the time limit of an upload", want)
}

// silence sends an upload data just inside 2 s of the data before, which counts,
// and then data 2 s later, which does not.
func (w *slotWorld) silence(p int) string {
	h := w.held[p]
	if h.got == 0 {
		h.send(1 << 10)
	}
	sleepUntil(h.last.Add(wantSilence - time.Nanosecond))
	h.send(1 << 10)
	if msg := goesOn(h); msg != "" {
		return msg
	}
	if h.kind.full() && !h.reply.readBy.Equal(h.last.Add(wantSilence)) {
		return fmt.Sprintf("a full upload's read deadline is %v after its newest data, want 2s", h.reply.readBy.Sub(h.last))
	}
	sleepUntil(h.last.Add(wantSilence))
	h.feed(ioResult{n: 1 << 10})
	want := uploadReply(VerdictUnknown, ReasonTimeout, "", h.got, time.Since(h.first))
	if h.kind.full() {
		want = stalled
	}
	return w.ends(p, "silence", want)
}

// expireAll lets every held test's time run out, and then each pending read or
// write return.
func (w *slotWorld) expireAll() string {
	time.Sleep(10 * time.Second)
	var results []string
	for p, h := range w.held {
		if h == nil {
			continue
		}
		var want string
		switch {
		case !h.kind.upload():
			h.feed(ioResult{})
			want = "status [200], 65536 bytes of payload"
		case h.kind.full():
			h.feed(ioResult{err: os.ErrDeadlineExceeded})
			want = stalled
		default:
			h.feed(ioResult{err: os.ErrDeadlineExceeded})
			want = uploadReply(VerdictUnknown, ReasonTimeout, "", 0, 0)
		}
		class := h.slotClass
		if msg := w.ends(p, "every test's time running out", want); msg != "" {
			return msg
		}
		results = append(results, class.String()+": "+w.out)
	}
	slices.Sort(results)
	w.out = strings.Join(results, "; ")
	return ""
}

// publish gives a full upload enough data over enough time to have a live
// number.
func (w *slotWorld) publish(p int) string {
	h := w.held[p]
	for range 7 {
		time.Sleep(100 * time.Millisecond)
		h.send(16 << 10)
	}
	h.shown, w.out = true, "published"
	w.seen["a live number"] = true
	return goesOn(h)
}

func (w *slotWorld) broken() string {
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	running := 0
	for p, user := range slotUsers {
		h, slot := w.held[p], w.s.active[user]
		switch {
		case h == nil && slot != nil:
			return "a slot stays taken after its test ended"
		case h == nil:
			continue
		case h.ended():
			return "a test ended with no event to end it"
		case slot == nil:
			return "a running test holds no slot"
		case (slot.snap.Load() != nil) != h.shown:
			return "a slot's live number is not what its upload published"
		}
		running++
	}
	checks, fulls := w.running()
	if len(w.s.active) != running || w.s.checks != checks || w.s.fulls != fulls {
		return fmt.Sprintf("%d slots, %d checks and %d full tests are counted for %d, %d and %d running",
			len(w.s.active), w.s.checks, w.s.fulls, running, checks, fulls)
	}
	return ""
}

// observe pings as each caller: a ping shows the live number of the caller's
// own upload and of no other.
func (w *slotWorld) observe() string {
	for p, user := range slotUsers {
		for _, id := range []string{user, slotUsers[(p+1)%len(slotUsers)]} {
			reply := newStubWriter()
			w.s.ServeHTTP(reply, stubRequest(context.Background(), http.MethodGet, pathPing+"?id=up"+id, user, nil))
			want := id == user && w.class(p).shown
			if got := reply.header.Get(progressHeader); (got != "") != want || !slices.Equal(reply.statuses, []int{http.StatusNoContent}) {
				return fmt.Sprintf("ping of %s for the upload of %s: status %v, live number %q, want one: %t",
					user, id, reply.statuses, got, want)
			}
		}
	}
	return ""
}

func (w *slotWorld) did() string { return w.out }

func (w *slotWorld) ref() string {
	out := make([]string, len(slotUsers))
	for p := range slotUsers {
		out[p] = w.class(p).String()
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func (w *slotWorld) close() {
	for _, h := range w.all {
		h.cancel()
		for !h.ended() {
			h.feed(ioResult{err: errClientGone})
		}
	}
}

// slots is the callers' states in a fixed order, whoever holds which.
func (w *slotWorld) slots() string {
	out := make([]string, len(slotUsers))
	for p, user := range slotUsers {
		out[p] = w.class(p).String()
		if slot := w.s.active[user]; slot != nil {
			out[p] += " {" + encode(callerSlot{user, slot}, activeSlotFields) + "}"
		}
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

type callerSlot struct {
	user string
	slot *activeSlot
}

var activeSlotFields = map[string]func(callerSlot) string{
	"id": func(c callerSlot) string { return strconv.FormatBool(c.slot.id == "up"+c.user) },
	// Only whether there is a live number: a ping echoes it, and nothing else
	// reads it.
	"snap": func(c callerSlot) string { return strconv.FormatBool(c.slot.snap.Load() != nil) },
}

var slotServerFields = map[string]func(*slotWorld) string{
	// Fixed for a world, and the lock.
	"authorize": nil,
	"maxBytes":  nil,
	"mu":        nil,
	// The ping buckets. No event of this explorer pings, and the pings that end
	// a history are fewer than a bucket holds. TestPingBucketExplore explores
	// them.
	"pings": nil,
	"swept": nil,

	"active": (*slotWorld).slots,
	"checks": func(w *slotWorld) string { return strconv.Itoa(w.s.checks) },
	"fulls":  func(w *slotWorld) string { return strconv.Itoa(w.s.fulls) },
}

func (w *slotWorld) key() string { return encode(w, slotServerFields) }

func slotEvents() []exploreEvent[*slotWorld] {
	var events []exploreEvent[*slotWorld]
	for _, c := range slotClasses {
		addIf := func(what string, on func(w *slotWorld, p int) bool, do func(w *slotWorld, p int) string) {
			events = append(events, exploreEvent[*slotWorld]{
				name: what + " by " + c.String(),
				on: func(w *slotWorld) bool {
					p := w.find(c)
					return p >= 0 && on(w, p)
				},
				do: func(w *slotWorld) string { return do(w, w.find(c)) },
			})
		}
		add := func(what string, do func(w *slotWorld, p int) string) {
			addIf(what, func(*slotWorld, int) bool { return true }, do)
		}
		// timed lets the clock move, so it runs only on a test held alone.
		timed := func(what string, do func(w *slotWorld, p int) string) { addIf(what, (*slotWorld).alone, do) }
		// A start that must be refused is an event too.
		for _, k := range []slotKind{checkDownload, checkUpload, fullDownload, fullUpload} {
			add("start of a "+k.String(), func(w *slotWorld, p int) string { return w.start(p, k) })
		}
		if c.kind == noTest {
			continue
		}
		add("cancel", (*slotWorld).cancelTest)
		if !c.kind.upload() {
			add("byte cap", (*slotWorld).byteCapDown)
			timed("time limit", (*slotWorld).timeDown)
			continue
		}
		add("a byte past the cap", (*slotWorld).pastCap)
		add("end of body at the cap", (*slotWorld).endAtCap)
		add("end of body", (*slotWorld).endEarly)
		timed("time limit", (*slotWorld).timeUp)
		timed("silence", (*slotWorld).silence)
		if c == (slotClass{kind: fullUpload}) {
			timed("live number", (*slotWorld).publish)
		}
	}
	return append(events, exploreEvent[*slotWorld]{
		name: "every test's time runs out",
		on: func(w *slotWorld) bool {
			checks, fulls := w.running()
			return checks+fulls > 0
		},
		do: (*slotWorld).expireAll,
	})
}

func TestSpeedTestSlotsExplore(t *testing.T) {
	audit[server](t, slotServerFields)
	audit[activeSlot](t, activeSlotFields)
	synctest.Test(t, func(t *testing.T) {
		seen := outcomes{}
		explore(t, func() *slotWorld { return newSlotWorld(seen) }, slotEvents())
		seen.require(t, "served", "a live number",
			"refused: the caller has a test", "refused: the checks are taken", "refused: the full test is taken",
			"cancel", "the byte cap of a download", "a byte past the cap", "a body that ends at the cap",
			"an early end of body", "the time limit of a download", "the time limit of an upload", "silence",
			"every test's time running out")
	})
}

// pingWorld checks the handler's ping buckets against buckets of its own: 16
// pings that refill at 8 a second.
type pingWorld struct {
	s     *server
	users []string
	pings []*http.Request // by caller
	left  []float64       // by caller: the pings it has left
	swept time.Time       // when a ping last had to drop the refilled buckets
	out   string
	seen  outcomes
}

func newPingWorld(users []string, seen outcomes) *pingWorld {
	w := &pingWorld{s: NewHandler(userAuth).(*server), users: users, seen: seen}
	for _, user := range users {
		w.pings = append(w.pings, stubRequest(context.Background(), http.MethodGet, pathPing, user, nil))
		w.left = append(w.left, 16)
	}
	return w
}

func (w *pingWorld) ping(p int) string {
	now := time.Now()
	due, left := now.Sub(w.swept) >= time.Second, w.left[p]
	others := len(w.s.pings)
	if w.s.pings[w.users[p]] != nil {
		others--
	}
	reply := newStubWriter()
	w.s.ServeHTTP(reply, w.pings[p])
	served := slices.Equal(reply.statuses, []int{http.StatusNoContent})
	refused := slices.Equal(reply.statuses, []int{http.StatusTooManyRequests}) && reply.header.Get("Retry-After") == "1"
	w.out = fmt.Sprintf("status %v, retry after %q", reply.statuses, reply.header.Get("Retry-After"))
	if served != (left >= 1) || served == refused {
		return fmt.Sprintf("ping %s: status %v with %v pings left", w.users[p], reply.statuses, left)
	}
	if served {
		w.left[p]--
		w.seen["a ping served"] = true
	} else {
		w.seen["a ping refused"] = true
	}
	if due {
		// A ping a second or more after the last such one drops every other
		// bucket that has refilled.
		w.swept = now
		for q, other := range w.users {
			if q != p && w.left[q] == 16 && w.s.pings[other] != nil {
				return "the refilled bucket of " + other + " stays in the map"
			}
		}
		after := len(w.s.pings)
		if w.s.pings[w.users[p]] != nil {
			after--
		}
		if after < others {
			w.seen["another caller's bucket dropped"] = true
		}
	}
	return ""
}

func (w *pingWorld) wait(d time.Duration) string {
	time.Sleep(d)
	for p := range w.left {
		w.left[p] = min(16, w.left[p]+d.Seconds()*8)
	}
	w.out = ""
	return ""
}

// holds is what a bucket has now, its refill included.
func holds(b *bucket) float64 { return min(16, b.tokens+time.Since(b.at).Seconds()*8) }

func (w *pingWorld) broken() string {
	held := 0
	for p, user := range w.users {
		have := 16.0 // no bucket is a full one
		if b := w.s.pings[user]; b != nil {
			held++
			have = holds(b)
		}
		if have != w.left[p] {
			return fmt.Sprintf("the bucket of %s holds %v pings, want %v", user, have, w.left[p])
		}
	}
	if len(w.s.pings) != held {
		return "the map holds a bucket for nobody"
	}
	if len(w.s.active) != 0 || w.s.checks != 0 || w.s.fulls != 0 {
		return "a ping takes a slot"
	}
	return ""
}

// observe checks that a caller with less than a ping is refused, and served once
// its bucket has refilled to one. A refusal changes no state, so only a probe of
// each state can follow one with a wait and a ping.
func (w *pingWorld) observe() string {
	for p := range w.users {
		if w.left[p] >= 1 {
			continue
		}
		if msg := w.ping(p); msg != "" {
			return msg
		}
		w.wait(time.Duration((1 - w.left[p]) / 8 * float64(time.Second)))
		if msg := w.ping(p); msg != "" {
			return msg
		}
		w.seen["a ping served after a refusal"] = true
	}
	return ""
}

func (w *pingWorld) close()      {}
func (w *pingWorld) did() string { return w.out }
func (w *pingWorld) key() string { return encode(w, pingServerFields) }

func (w *pingWorld) ref() string {
	return fmt.Sprintf("left %v, last sweep %v ago", w.left, min(time.Since(w.swept), time.Second))
}

// A bucket's futures depend only on what it holds now: refilling in two steps
// gives what refilling in one does. So at enters the key through tokens.
var bucketFields = map[string]func(*bucket) string{
	"tokens": func(b *bucket) string { return strconv.FormatFloat(holds(b), 'g', -1, 64) },
	"at":     nil,
}

var pingServerFields = map[string]func(*pingWorld) string{
	// Fixed for a world, and the lock.
	"authorize": nil,
	"maxBytes":  nil,
	"mu":        nil,

	"active": func(w *pingWorld) string { return strconv.Itoa(len(w.s.active)) },
	"checks": func(w *pingWorld) string { return strconv.Itoa(w.s.checks) },
	"fulls":  func(w *pingWorld) string { return strconv.Itoa(w.s.fulls) },
	"pings": func(w *pingWorld) string {
		out := strconv.Itoa(len(w.s.pings))
		for _, user := range w.users {
			if b := w.s.pings[user]; b != nil {
				out += "," + encode(b, bucketFields)
			} else {
				out += ",none"
			}
		}
		return out
	},
	// A sweep is due from a second on, however long ago the last one was.
	"swept": func(w *pingWorld) string { return min(time.Since(w.s.swept), time.Second).String() },
}

func pingEvents(users []string, tick time.Duration) []exploreEvent[*pingWorld] {
	always := func(*pingWorld) bool { return true }
	var events []exploreEvent[*pingWorld]
	for p, user := range users {
		events = append(events, exploreEvent[*pingWorld]{"ping " + user, always, func(w *pingWorld) string { return w.ping(p) }})
	}
	for _, d := range []time.Duration{tick, time.Second} {
		events = append(events, exploreEvent[*pingWorld]{"wait " + d.String(), always, func(w *pingWorld) string { return w.wait(d) }})
	}
	return events
}

func TestPingBucketExplore(t *testing.T) {
	audit[server](t, pingServerFields)
	audit[bucket](t, bucketFields)
	seen := outcomes{}
	for _, c := range []struct {
		users []string
		tick  time.Duration
	}{
		// One caller in steps of half a ping, for the edge between a refusal
		// and a ping.
		{[]string{"a"}, time.Second / 16},
		// Two callers, for what one caller's ping does to the other's bucket.
		{[]string{"a", "b"}, time.Second / 8},
	} {
		synctest.Test(t, func(t *testing.T) {
			explore(t, func() *pingWorld { return newPingWorld(c.users, seen) }, pingEvents(c.users, c.tick))
		})
	}
	seen.require(t, "a ping served", "a ping refused", "a ping served after a refusal", "another caller's bucket dropped")
}

// The byte caps of the Tester explorer's runs: a download's few writes reach the
// one, and the other is more than one read of the upload's source.
const (
	testerDownCap = 4 << 10
	testerUpCap   = 256 << 10
)

// testerKind is one way a Tester runs a test.
type testerKind struct {
	name   string
	full   bool
	legacy bool // a Watcher's check
	dir    Direction
}

var testerKinds = []testerKind{
	{name: "check download", dir: Download},
	{name: "check upload", dir: Upload},
	{name: "watcher's download check", dir: Download, legacy: true},
	{name: "watcher's upload check", dir: Upload, legacy: true},
	{name: "full download", dir: Download, full: true},
	{name: "full upload", dir: Upload, full: true},
}

// payloadRequest is the request that carries a test's data, as the scripted
// server holds it.
type payloadRequest struct {
	conn net.Conn
	req  *http.Request
}

// testerWorld is a Tester running one test on the regular route, against a
// server that does what the events say, and what the Tester must return.
type testerWorld struct {
	kind   testerKind
	tester *Tester
	start  time.Time // when the test started and, its pings taking no time, sent its payload request
	cancel context.CancelFunc
	done   chan struct{}
	got    string // what the call returned, set before done is closed

	payload chan payloadRequest
	sent    payloadRequest
	asked   atomic.Bool  // the payload request has arrived
	pings   atomic.Int32 // the unloaded pings answered
	mu      sync.Mutex
	conns   []net.Conn
	serving sync.WaitGroup

	replied     bool  // a download's reply has started
	total       int64 // the bytes of a download that have arrived
	first, last time.Time
	taken       bool          // the server has read the upload's body
	writeSpan   time.Duration // the time over which the upload was handed out
	want        string        // what the call must return, "" while the test runs
	out         string
	seen        outcomes
}

func newTesterWorld(t *testing.T, kind testerKind, seen outcomes) *testerWorld {
	w := &testerWorld{kind: kind, done: make(chan struct{}), payload: make(chan payloadRequest, 1), seen: seen}
	tester, err := NewTester(Config{RegularURL: "https://a.invalid", RegularTransport: &http.Transport{DialContext: w.dial}})
	if err != nil {
		t.Fatal(err)
	}
	if tester.maxBytes != 200_000_000 {
		t.Fatalf("a test moves at most %d bytes, want 200000000", tester.maxBytes)
	}
	tester.regular.Scheme = "http"
	tester.maxBytes = testerDownCap
	if kind.dir == Upload {
		tester.maxBytes = testerUpCap
	}
	w.tester, w.start = tester, time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	go func() {
		defer close(w.done)
		switch {
		case kind.full:
			res, err := tester.FullSpeed(ctx, RouteRegular, kind.dir)
			w.got = fullResultText(res, err)
		case kind.legacy:
			res, err := tester.checkLegacy(ctx, RouteRegular, kind.dir, maxNeedBps)
			w.got = checkResultText(res, err)
		default:
			res, err := tester.Check(ctx, RouteRegular, kind.dir, maxNeedBps)
			w.got = checkResultText(res, err)
		}
	}()
	synctest.Wait()
	fail := func(format string, args ...any) {
		t.Helper()
		w.close() // a bubble cannot end with a test still running
		t.Fatalf(format, args...)
	}
	select {
	case w.sent = <-w.payload:
	default:
		fail("a %s sent no payload request", kind.name)
	}
	pings := int32(4)
	if kind.legacy && kind.dir == Download {
		pings = 0 // it takes its round trip from the download's reply
	}
	if got := w.pings.Load(); got != pings {
		fail("a %s sent %d pings before its payload request, want %d", kind.name, got, pings)
	}
	return w
}

func (w *testerWorld) dial(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	w.mu.Lock()
	w.conns = append(w.conns, server)
	w.mu.Unlock()
	w.serving.Go(func() { w.serve(server) })
	return client, nil
}

// serve answers the pings of one connection and hands the payload request to
// the events. A ping that samples the loaded round trip stays unanswered.
func (w *testerWorld) serve(conn net.Conn) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.URL.Path != pathPing {
			w.asked.Store(true)
			w.payload <- payloadRequest{conn, req}
			return
		}
		if w.asked.Load() {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		w.pings.Add(1)
		if _, err := io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
			return
		}
	}
}

func errText(err error) string {
	busy, isBusy := errors.AsType[*BusyError](err)
	switch {
	case errors.Is(err, context.Canceled):
		return "error: canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "error: the test's ceiling"
	case errors.Is(err, ErrStalled):
		return "error: stalled"
	case isBusy && errors.Is(err, ErrBusy):
		return "error: busy, retry after " + busy.RetryAfter.String()
	case errors.Is(err, ErrProxyBuffered):
		return "error: held back by a proxy"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "error: unexpected EOF"
	case strings.Contains(err.Error(), "malformed reply"):
		return "error: malformed reply"
	}
	return "another error: " + err.Error()
}

func checkText(v Verdict, reason Reason, kind EstimateKind, n int64, d, retry time.Duration) string {
	return fmt.Sprintf("verdict %d %q, kind %d, %d bytes in %v, retry after %v", v, reason, kind, n, d, retry)
}

func checkResultText(r CheckResult, err error) string {
	if err != nil {
		if r != (CheckResult{Verdict: VerdictUnknown}) {
			return fmt.Sprintf("%s with the result %+v", errText(err), r)
		}
		return errText(err)
	}
	return checkText(r.Verdict, r.Reason, r.Kind, r.Bytes, r.Duration, r.RetryAfter)
}

func fullText(stop StopReason, n int64, d, kept time.Duration) string {
	return fmt.Sprintf("stop %q, %d bytes in %v, the last %v kept", stop, n, d, kept)
}

func fullResultText(r FullResult, err error) string {
	if err != nil {
		if r != (FullResult{}) {
			return fmt.Sprintf("%s with the result %+v", errText(err), r)
		}
		return errText(err)
	}
	return fullText(r.StopReason, r.Bytes, r.Duration, r.KeptSpan)
}

func (w *testerWorld) horizon() time.Duration {
	if w.kind.full {
		return wantFullHorizon
	}
	return wantCheckHorizon
}

func (w *testerWorld) ceiling() time.Duration {
	if w.kind.full {
		return wantFullCeiling
	}
	return wantCheckCeiling
}

// end records what the call must return now, and why.
func (w *testerWorld) end(why, want string) {
	w.seen[why] = true
	w.want = want
}

// silent ends a test that heard nothing for 2 s.
func (w *testerWorld) silent() {
	if w.kind.full {
		w.end("stalled", "error: stalled")
		return
	}
	w.end("silent", checkText(VerdictUnknown, ReasonTimeout, EstimateUnknown, w.total, time.Since(w.first), 0))
}

// keep ends a full download that a limit stopped, d after its first byte. It
// keeps the rate of the last quarter, but of at least 1 s or half of a shorter
// test, and has stalled when nothing arrived in that span.
func (w *testerWorld) keep(stop StopReason, why string, at time.Time) {
	if w.total == 0 {
		w.end("stalled", "error: stalled")
		return
	}
	d := at.Sub(w.first)
	span := max(d/4, min(time.Second, d/2))
	if span > 0 && at.Sub(w.last) >= span || d >= wantSilence && at.Sub(w.last) >= wantSilence {
		w.end("stalled", "error: stalled")
		return
	}
	w.end(why, fullText(stop, w.total, d, span))
}

// expired ends a download at one of its time limits.
func (w *testerWorld) expired() {
	if w.kind.full {
		w.keep(StopTime, "stop time", time.Now())
		return
	}
	var d time.Duration
	if w.total > 0 {
		// A check has no timer for silence, so it notices one only here.
		if time.Since(w.last) >= wantSilence {
			w.silent()
			return
		}
		d = w.last.Sub(w.first)
	}
	w.end("timeout", checkText(VerdictUnknown, ReasonTimeout, EstimateUnknown, w.total, d, 0))
}

// due applies the limits that the clock alone has reached.
func (w *testerWorld) due() {
	now := time.Now()
	switch {
	case w.want != "":
	case !now.Before(w.start.Add(w.ceiling())):
		if w.kind.full {
			w.end("ceiling", "error: the test's ceiling")
		} else {
			w.end("ceiling", checkText(VerdictUnknown, ReasonTimeout, EstimateUnknown, 0, 0, 0))
		}
	case w.kind.dir == Upload:
	case w.total == 0 && !now.Before(w.start.Add(w.horizon()+wantGrace)):
		w.expired()
	case w.total > 0 && !now.Before(w.first.Add(w.horizon())):
		w.expired()
	case w.total > 0 && w.kind.full && !now.Before(w.last.Add(wantSilence)):
		w.silent()
	}
}

// limits are the instants at which what the test does can change.
func (w *testerWorld) limits() []time.Time {
	out := []time.Time{w.start.Add(w.ceiling())}
	switch {
	case w.kind.dir == Upload && w.taken:
	case w.kind.dir == Upload:
		// A proxy is blamed only for an upload that was handed out over 1.5 s
		// (1 s for a full test) more than drainTime, and the source ends at the
		// horizon and grace.
		blame := 2 * time.Second
		if w.kind.full {
			blame = 1500 * time.Millisecond
		}
		out = append(out, w.start.Add(blame), w.start.Add(w.horizon()+wantGrace))
	case w.total == 0:
		out = append(out, w.start.Add(w.horizon()), w.start.Add(w.horizon()+wantGrace))
	default:
		out = append(out, w.start.Add(w.horizon()), w.first.Add(w.horizon()), w.last.Add(wantSilence))
	}
	return out
}

func (w *testerWorld) wait() string {
	at, _ := nextEdge(w.limits()...)
	sleepUntil(at)
	w.due()
	return ""
}

// answer writes the reply's head, and body, in one write.
func (w *testerWorld) answer(head, body string) string {
	if _, err := io.WriteString(w.sent.conn, head+body); err != nil {
		return "the reply did not reach the client: " + err.Error()
	}
	synctest.Wait()
	return ""
}

func (w *testerWorld) startReply() string {
	if w.replied {
		return ""
	}
	w.replied = true
	return w.answer("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", "")
}

// refuse answers the payload request with a status and no result.
func (w *testerWorld) refuse(status string) string {
	return w.answer("HTTP/1.1 "+status+"\r\nConnection: close\r\nRetry-After: 5\r\nContent-Length: 1\r\n\r\n", "x")
}

func (w *testerWorld) busy() string {
	if w.kind.full {
		w.end("busy", "error: busy, retry after 5s")
	} else {
		w.end("busy", checkText(VerdictUnknown, ReasonBusy, EstimateUnknown, 0, 0, 5*time.Second))
	}
	return w.refuse("429 Too Many Requests")
}

func (w *testerWorld) stall() string {
	w.end("stalled", "error: stalled")
	return w.refuse("408 Request Timeout")
}

func (w *testerWorld) cancelTest() string {
	w.end("canceled", "error: canceled")
	w.cancel()
	synctest.Wait()
	return ""
}

// data writes n bytes of a download, in one write.
func (w *testerWorld) data(n int64) string {
	if msg := w.startReply(); msg != "" {
		return msg
	}
	// Data that ends a silence is not counted.
	heard := w.total == 0 || time.Since(w.last) < wantSilence
	if heard {
		if w.total == 0 {
			w.first = time.Now()
		}
		w.total, w.last = w.total+n, time.Now()
	}
	switch {
	case !heard:
		w.silent()
	case w.total < testerDownCap:
	case w.kind.full:
		w.keep(StopBytes, "stop bytes", w.last)
	default:
		w.end("byte cap", checkText(VerdictUnknown, ReasonBytesCap, EstimateUnknown, w.total, w.last.Sub(w.first), 0))
	}
	return w.answer("", string(make([]byte, n)))
}

// moving writes every second until the test ends, twice as much each time, so
// that no rate of it has stopped rising.
func (w *testerWorld) moving() string {
	for n := int64(1); w.want == ""; n *= 2 {
		if msg := w.data(n); msg != "" {
			return msg
		}
		if w.want == "" {
			sleepUntil(time.Now().Add(time.Second))
			w.due()
		}
	}
	return ""
}

// uneven writes 10 and then 300 bytes, over and over, every 100 ms up to the
// cap: a rate that never settles, and far below the need.
func (w *testerWorld) uneven() string {
	for i := 0; w.want == ""; i++ {
		if i > 0 {
			sleepUntil(time.Now().Add(100 * time.Millisecond))
			w.due()
			if w.want != "" {
				break
			}
		}
		n := min([]int64{10, 300}[i%2], testerDownCap-w.total)
		last := w.total+n == testerDownCap
		if msg := w.data(n); msg != "" {
			return msg
		}
		// The blocks of a rate that did not settle bound it below the need, so
		// Check says no at the cap. A Watcher's check names no estimate.
		if last && !w.kind.full && !w.kind.legacy {
			w.want = checkText(VerdictNo, "", EstimateRange, testerDownCap, w.last.Sub(w.first), 0)
			w.seen["a no"] = true
		}
	}
	return ""
}

func (w *testerWorld) endReply() string {
	if msg := w.startReply(); msg != "" {
		return msg
	}
	switch {
	case w.total > 0 && time.Since(w.last) >= wantSilence:
		w.silent()
	case time.Since(w.start) >= w.horizon():
		// The server ends a download at its own limit, from the request.
		w.expired()
	default:
		w.end("unexpected EOF", "error: unexpected EOF")
	}
	if err := w.sent.conn.Close(); err != nil {
		return err.Error()
	}
	synctest.Wait()
	return ""
}

// take reads the upload's body to its end.
func (w *testerWorld) take() string {
	age := time.Since(w.start)
	n, err := io.Copy(io.Discard, w.sent.req.Body)
	if err != nil {
		return "the upload's body did not end: " + err.Error()
	}
	synctest.Wait()
	w.taken = true
	switch {
	case age < w.horizon()+wantGrace:
		if n != testerUpCap {
			return fmt.Sprintf("the server got %d bytes of an upload, want the cap of %d", n, testerUpCap)
		}
		w.writeSpan, w.out = age, "the whole cap"
		w.seen["an upload stopped at the byte cap"] = true
	default:
		if n >= testerUpCap {
			return fmt.Sprintf("the server got %d bytes of an upload past its time, want fewer than the cap", n)
		}
		w.writeSpan, w.out = 0, "less than the cap"
		w.seen["an upload stopped at its time limit"] = true
	}
	return ""
}

// finish answers an upload with r, and records what the call must return: a
// proxy that released the upload late is blamed when the reply's duration is
// under half of what the client saw.
func (w *testerWorld) finish(r reply, why, want string) string {
	saw := w.writeSpan - 500*time.Millisecond
	least := 1500 * time.Millisecond
	if w.kind.full {
		least = time.Second
	}
	switch {
	case why == "malformed reply":
	case saw >= least && (w.kind.full || r.Bytes > 0) && r.Duration < saw/2:
		why, want = "proxy", "error: held back by a proxy"
		if !w.kind.full {
			want = checkText(VerdictUnknown, ReasonProxyBuffered, EstimateUnknown, r.Bytes, r.Duration, 0)
		}
	}
	w.end(why, want)
	body, err := json.Marshal(r)
	if err != nil {
		return err.Error()
	}
	return w.answer("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n", string(body))
}

// timed is a reply that says the upload took d.
func (w *testerWorld) timed(d time.Duration) string {
	if w.kind.full {
		r := reply{Stop: StopTime, Bps: 1000, Bytes: testerUpCap, Duration: d, KeptSpan: time.Second}
		return w.finish(r, "stop time", fullText(StopTime, testerUpCap, d, time.Second))
	}
	r := reply{Verdict: VerdictYes, Bytes: testerUpCap, Duration: d}
	return w.finish(r, "a yes", checkText(VerdictYes, "", EstimateAtLeast, testerUpCap, d, 0))
}

// half is half of what the client saw the upload take, past drainTime.
func (w *testerWorld) half() time.Duration { return max(0, (w.writeSpan-500*time.Millisecond)/2) }

func (w *testerWorld) countsNothing() string {
	if w.kind.full {
		return w.finish(reply{Stop: StopTime}, "stop time", fullText(StopTime, 0, 0, 0))
	}
	r := reply{Verdict: VerdictUnknown, Reason: ReasonTimeout}
	return w.finish(r, "timeout", checkText(VerdictUnknown, ReasonTimeout, EstimateUnknown, 0, 0, 0))
}

func (w *testerWorld) endedEarly() string {
	r := reply{Stop: stopEOF, Bytes: testerUpCap, Duration: w.writeSpan}
	if w.kind.full {
		return w.finish(r, "unexpected EOF", "error: unexpected EOF")
	}
	return w.finish(r, "malformed reply", "error: malformed reply")
}

func (w *testerWorld) countsPastCap() string {
	r := reply{Verdict: VerdictYes, Bytes: testerUpCap + 1, Duration: w.writeSpan}
	if w.kind.full {
		r = reply{Stop: StopBytes, Bytes: testerUpCap + 1, Duration: w.writeSpan}
	}
	return w.finish(r, "malformed reply", "error: malformed reply")
}

func (w *testerWorld) ended() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

func (w *testerWorld) broken() string {
	switch {
	case w.want == "" && w.ended():
		return fmt.Sprintf("a %s ended with %s, want it running", w.kind.name, w.got)
	case w.want == "":
		return ""
	case !w.ended():
		return fmt.Sprintf("a %s goes on, want %s", w.kind.name, w.want)
	case w.got != w.want:
		return fmt.Sprintf("a %s returned %s, want %s", w.kind.name, w.got, w.want)
	}
	return ""
}

func (w *testerWorld) observe() string { return "" }

func (w *testerWorld) did() string {
	if w.want != "" {
		return w.got
	}
	return w.out
}

func (w *testerWorld) ref() string {
	if w.want != "" {
		return "ended: " + w.want
	}
	out := fmt.Sprintf("running for %v", time.Since(w.start))
	if w.replied {
		out += ", replied"
	}
	if w.total > 0 {
		out += fmt.Sprintf(", %d bytes, the first %v ago and the newest %v ago", w.total, time.Since(w.first), time.Since(w.last))
	}
	if w.taken {
		out += fmt.Sprintf(", the body handed out over %v", w.writeSpan)
	}
	return out
}

func (w *testerWorld) key() string { return w.ref() + "; " + encode(w.tester, testerFields) }

func (w *testerWorld) close() {
	w.cancel()
	synctest.Wait()
	w.mu.Lock()
	for _, c := range w.conns {
		_ = c.Close()
	}
	w.mu.Unlock()
	<-w.done
	w.serving.Wait()
	_ = w.tester.Close()
}

var testerFields = map[string]func(*Tester) string{
	// Fixed for a world, and the lock. No explorer closes its Tester while it
	// still explores it.
	"cfg":       nil,
	"direct":    nil,
	"regular":   nil,
	"transport": nil,
	"maxBytes":  nil,
	"ctx":       nil,
	"stop":      nil,
	"mu":        nil,

	"watchers": func(t *Tester) string { return strconv.Itoa(len(t.watchers)) },
	"probing":  func(t *Tester) string { return strconv.FormatBool(t.probing) },
	"quiet":    func(t *Tester) string { return left(t.quiet) },
}

func testerEvents(kind testerKind) []exploreEvent[*testerWorld] {
	var events []exploreEvent[*testerWorld]
	add := func(name string, on func(*testerWorld) bool, do func(*testerWorld) string) {
		events = append(events, exploreEvent[*testerWorld]{
			name: name,
			on:   func(w *testerWorld) bool { return w.want == "" && on(w) },
			do: func(w *testerWorld) string {
				w.out = ""
				return do(w)
			},
		})
	}
	always := func(*testerWorld) bool { return true }
	add("wait", always, (*testerWorld).wait)
	add("cancel", always, (*testerWorld).cancelTest)
	if kind.dir == Download {
		// A first byte exactly a horizon before the ceiling would leave two
		// timers due at one instant.
		heard := func(w *testerWorld) bool { return w.total > 0 || time.Since(w.start) != w.ceiling()-w.horizon() }
		silentSoFar := func(w *testerWorld) bool { return w.total == 0 && heard(w) }
		unreplied := func(w *testerWorld) bool { return !w.replied }
		add("the reply starts", unreplied, func(w *testerWorld) string { return w.startReply() })
		add("the server is busy", unreplied, (*testerWorld).busy)
		add("2 KiB of data", silentSoFar, func(w *testerWorld) string { return w.data(2 << 10) })
		add("data to one byte short of the cap",
			func(w *testerWorld) bool { return w.total < testerDownCap-1 && heard(w) },
			func(w *testerWorld) string { return w.data(testerDownCap - 1 - w.total) })
		add("data to the cap", heard, func(w *testerWorld) string { return w.data(testerDownCap - w.total) })
		add("data past the cap", heard, func(w *testerWorld) string { return w.data(testerDownCap - w.total + 1) })
		add("data that keeps moving", silentSoFar, (*testerWorld).moving)
		add("uneven data up to the cap", silentSoFar, (*testerWorld).uneven)
		add("the reply ends", always, (*testerWorld).endReply)
		return events
	}
	taken := func(w *testerWorld) bool { return w.taken }
	add("the server takes the body", func(w *testerWorld) bool { return !w.taken }, (*testerWorld).take)
	add("the server is busy", always, (*testerWorld).busy)
	add("the server says the upload stalled", always, (*testerWorld).stall)
	add("a reply of half the time the upload took", taken, func(w *testerWorld) string { return w.timed(w.half()) })
	add("a reply of 1 ns less than that", taken, func(w *testerWorld) string { return w.timed(max(0, w.half()-time.Nanosecond)) })
	add("a reply that counts no byte", taken, (*testerWorld).countsNothing)
	add("a reply that says the body ended early", taken, (*testerWorld).endedEarly)
	add("a reply that counts a byte past the cap", taken, (*testerWorld).countsPastCap)
	return events
}

// TestTesterExplore runs Check, a Watcher's check and FullSpeed on the regular
// route, each way, against every order of what a server and the clock can do
// around the byte and time limits.
func TestTesterExplore(t *testing.T) {
	audit[Tester](t, testerFields)
	seen := outcomes{}
	for _, kind := range testerKinds {
		t.Run(kind.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				explore(t, func() *testerWorld { return newTesterWorld(t, kind, seen) }, testerEvents(kind))
			})
		})
	}
	if t.Failed() {
		return
	}
	seen.require(t, "a yes", "a no", "timeout", "byte cap", "silent", "proxy", "busy", "stalled", "unexpected EOF",
		"ceiling", "canceled", "stop time", "stop bytes", "malformed reply",
		"an upload stopped at the byte cap", "an upload stopped at its time limit")
}

// gateRef is what one Watcher must do about the check of the regular route.
type gateRef struct {
	behind, done, running, closed, ctxEnded bool
	held                                    time.Time // a yes counts until then
	epoch                                   uint64
	probes                                  int32
	results                                 []string
}

// gateWorld is two Watchers of one Tester, their checks answered by the events,
// and what each must do. A Watcher is either a second and more behind its need
// or not behind at all, on a path that shows no round trip.
type gateWorld struct {
	tester  *Tester
	w       [2]*watched
	refs    [2]gateRef
	probing bool      // a check is running
	quiet   time.Time // no check starts before this
	out     string
	seen    outcomes
}

func newGateWorld(t *testing.T, seen outcomes) *gateWorld {
	w := &gateWorld{tester: watchTester(t), seen: seen}
	for i := range w.w {
		w.w[i] = watch(t, w.tester, 0)
		w.refs[i].epoch = 1
	}
	return w
}

func resultText(verdict Verdict, leave bool, epoch uint64) string {
	return fmt.Sprintf("verdict %d, leave %t, epoch %d", verdict, leave, epoch)
}

func (w *gateWorld) fallBehind(i int) string {
	r := &w.refs[i]
	before := len(w.w[i].results)
	probes := w.w[i].probes.Load()
	w.w[i].report(10*time.Second, 0)
	synctest.Wait()
	now := time.Now()
	switch {
	case r.closed || r.ctxEnded:
		w.seen["no check for a closed or ended Watcher"] = true
	default:
		r.behind = true
		switch {
		case now.Before(r.held) && !r.running:
			r.held, r.done = time.Time{}, true
			r.results = append(r.results, resultText(0, true, r.epoch))
			w.seen["a held yes delivered"] = true
		case r.running:
			w.seen["no second check while one runs"] = true
		case r.done:
			w.seen["no second check in one slow spell"] = true
		case w.probing:
			w.seen["no check while another Watcher's runs"] = true
		case now.Before(w.quiet):
			w.seen["no check within a minute of the last"] = true
		default:
			if !r.held.IsZero() {
				w.seen["a check after a held yes expired"] = true
			}
			r.done, r.running, w.probing = true, true, true
			r.probes++
			w.seen["a check"] = true
		}
	}
	w.wrote(i, probes, before)
	return ""
}

func (w *gateWorld) catchUp(i int) string {
	r := &w.refs[i]
	before := len(w.w[i].results)
	probes := w.w[i].probes.Load()
	w.w[i].report(10*time.Second, 200)
	synctest.Wait()
	if !r.closed && !r.ctxEnded {
		r.behind, r.done = false, false
	}
	w.wrote(i, probes, before)
	return ""
}

// wrote notes what the last event made Watcher i do.
func (w *gateWorld) wrote(i int, probes int32, results int) {
	var out []string
	for _, r := range w.w[i].results[results:] {
		out = append(out, resultText(r.Regular.Verdict, r.Leave, r.PathEpoch-w.refs[i].epoch))
	}
	w.out = fmt.Sprintf("%d checks started, results %q", w.w[i].probes.Load()-probes, out)
}

// over records that Watcher i's check has ended.
func (w *gateWorld) over(i int) {
	w.refs[i].running, w.probing, w.quiet = false, false, time.Now().Add(wantCooldown)
}

func (w *gateWorld) answer(i int, v Verdict) string {
	r := &w.refs[i]
	before, probes := len(w.w[i].results), w.w[i].probes.Load()
	w.w[i].answer(v)
	w.over(i)
	leave := v == VerdictYes && r.behind
	switch {
	case leave:
		// The check may be of an earlier spell; its yes settles this one.
		r.done = true
		w.seen["a yes that leaves"] = true
	case v == VerdictYes:
		r.done, r.held = false, time.Now().Add(wantCooldown)
		w.seen["a yes held"] = true
	default:
		w.seen["a check's no"] = true
	}
	r.results = append(r.results, resultText(v, leave, r.epoch))
	w.wrote(i, probes, before)
	return ""
}

// cancelled records that what ran of Watcher i's check is dropped.
func (w *gateWorld) cancelled(i int, why string) {
	synctest.Wait()
	if w.refs[i].running {
		w.over(i)
		w.seen["a check dropped by "+why] = true
	}
}

func (w *gateWorld) newPath(i int) string {
	r := &w.refs[i]
	before, probes := len(w.w[i].results), w.w[i].probes.Load()
	r.epoch++
	w.w[i].events <- engine.LinkEvent{
		Peer: w.tester.cfg.Peer, Epoch: r.epoch, Path: engine.PathStatus{Class: engine.PathDirect},
	}
	w.cancelled(i, "a new path")
	r.behind, r.done, r.held = false, false, time.Time{}
	w.wrote(i, probes, before)
	return ""
}

func (w *gateWorld) closeWatcher(i int) string {
	before, probes := len(w.w[i].results), w.w[i].probes.Load()
	w.w[i].w.Close()
	w.cancelled(i, "Close")
	w.refs[i].closed, w.refs[i].ctxEnded = true, true // Close ends the context too
	w.wrote(i, probes, before)
	return ""
}

func (w *gateWorld) endContext(i int) string {
	before, probes := len(w.w[i].results), w.w[i].probes.Load()
	w.w[i].w.cancel()
	w.cancelled(i, "the end of its context")
	w.refs[i].ctxEnded = true
	w.wrote(i, probes, before)
	return ""
}

func (w *gateWorld) edges() []time.Time { return []time.Time{w.quiet, w.refs[0].held, w.refs[1].held} }

func (w *gateWorld) wait() string {
	at, _ := nextEdge(w.edges()...)
	sleepUntil(at)
	w.out = ""
	return ""
}

func (w *gateWorld) broken() string {
	w.tester.mu.Lock()
	defer w.tester.mu.Unlock()
	open := 0
	for i := range w.w {
		h, r := w.w[i], &w.refs[i]
		if !r.closed {
			open++
		}
		if got := h.probes.Load(); got != r.probes {
			return fmt.Sprintf("watcher %d has started %d checks, want %d", i, got, r.probes)
		}
		var got []string
		for _, res := range h.results {
			got = append(got, resultText(res.Regular.Verdict, res.Leave, res.PathEpoch))
		}
		if !slices.Equal(got, r.results) {
			return fmt.Sprintf("watcher %d gave the results %q, want %q", i, got, r.results)
		}
	}
	if w.tester.probing != w.probing || left(w.tester.quiet) != left(w.quiet) || len(w.tester.watchers) != open {
		return fmt.Sprintf("the Tester has probing=%t, %s of quiet and %d watchers, want %t, %s and %d",
			w.tester.probing, left(w.tester.quiet), len(w.tester.watchers), w.probing, left(w.quiet), open)
	}
	return ""
}

func (w *gateWorld) observe() string { return "" }
func (w *gateWorld) did() string     { return w.out }

func (w *gateWorld) ref() string {
	out := fmt.Sprintf("probing %t, quiet for %s", w.probing, left(w.quiet))
	for _, r := range w.refs {
		out += fmt.Sprintf("; behind %t, done %t, running %t, closed %t, ended %t, held for %s",
			r.behind, r.done, r.running, r.closed, r.ctxEnded, left(r.held))
	}
	return out
}

var watcherFields = map[string]func(*watched) string{
	// Fixed for a world.
	"t":        nil,
	"need":     nil,
	"onResult": nil,
	"probe":    nil,
	"readPath": nil,
	"cancel":   nil,
	"wg":       nil, // what it waits for shows in stopProbe, delivering and calling

	"ctx": func(h *watched) string { return strconv.FormatBool(h.w.ctx.Err() != nil) },
	// A new path only has to differ from the one before, so the number itself
	// is left out; results are checked to carry the current one.
	"epoch":      nil,
	"rtt":        func(h *watched) string { return h.w.rtt.String() },
	"rttAge":     func(h *watched) string { return h.w.rttAge.String() },
	"rampRead":   func(h *watched) string { return h.w.rampRead.String() },
	"behind":     func(h *watched) string { return h.w.behind.String() },
	"done":       func(h *watched) string { return strconv.FormatBool(h.w.done) },
	"heldUntil":  func(h *watched) string { return left(h.w.heldUntil) },
	"delivering": func(h *watched) string { return strconv.FormatBool(h.w.delivering) },
	"stopProbe":  func(h *watched) string { return strconv.FormatBool(h.w.stopProbe != nil) },
	"closed":     func(h *watched) string { return strconv.FormatBool(h.w.closed) },
	"calling":    func(h *watched) string { return strconv.FormatBool(h.w.calling != 0) },
}

func (w *gateWorld) key() string {
	w.tester.mu.Lock()
	defer w.tester.mu.Unlock()
	out := encode(w.tester, testerFields)
	for _, h := range w.w {
		out += " | " + encode(h, watcherFields)
	}
	return out
}

func (w *gateWorld) close() {
	for _, h := range w.w {
		h.w.Close()
	}
}

func gateEvents() []exploreEvent[*gateWorld] {
	var events []exploreEvent[*gateWorld]
	for i, name := range []string{"the first Watcher", "the second Watcher"} {
		add := func(what string, on func(gateRef) bool, do func(*gateWorld, int) string) {
			events = append(events, exploreEvent[*gateWorld]{
				name: name + ": " + what,
				on:   func(w *gateWorld) bool { return on(w.refs[i]) },
				do:   func(w *gateWorld) string { return do(w, i) },
			})
		}
		always := func(gateRef) bool { return true }
		running := func(r gateRef) bool { return r.running }
		live := func(r gateRef) bool { return !r.closed && !r.ctxEnded }
		add("falls behind", always, (*gateWorld).fallBehind)
		add("catches up", always, (*gateWorld).catchUp)
		add("its check says yes", running, func(w *gateWorld, i int) string { return w.answer(i, VerdictYes) })
		add("its check says no", running, func(w *gateWorld, i int) string { return w.answer(i, VerdictNo) })
		add("its path changes", live, (*gateWorld).newPath)
		add("is closed", func(r gateRef) bool { return !r.closed }, (*gateWorld).closeWatcher)
		add("its context ends", live, (*gateWorld).endContext)
	}
	return append(events, exploreEvent[*gateWorld]{
		name: "wait",
		on: func(w *gateWorld) bool {
			_, ok := nextEdge(w.edges()...)
			return ok
		},
		do: (*gateWorld).wait,
	})
}

// TestWatcherGateExplore checks when two Watchers of one Tester check the
// regular route, and which answers they give.
func TestWatcherGateExplore(t *testing.T) {
	audit[Watcher](t, watcherFields)
	audit[Tester](t, testerFields)
	synctest.Test(t, func(t *testing.T) {
		seen := outcomes{}
		explore(t, func() *gateWorld { return newGateWorld(t, seen) }, gateEvents())
		seen.require(t, "a check", "a yes that leaves", "a yes held", "a held yes delivered", "a check's no",
			"a check after a held yes expired", "no second check while one runs", "no second check in one slow spell",
			"no check while another Watcher's runs", "no check within a minute of the last",
			"no check for a closed or ended Watcher", "a check dropped by a new path", "a check dropped by Close",
			"a check dropped by the end of its context")
	})
}
