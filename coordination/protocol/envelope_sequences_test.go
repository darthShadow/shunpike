package protocol

import (
	"fmt"
	"math"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestEnvelopeSequences compares CheckFrame with a reference written in whole
// numbers, over every sequence of up to envSeqDepth frames from three starting
// budgets: full, empty and half refilled. A frame varies in type, length, first,
// pairLive and the clock step before it, which may go backwards. After every
// frame the verdict, the calls to ConnectionLimit and every field of every budget
// must match.
//
// A binary with the race detector keeps a shorter set where storage is shared:
// every sequence of up to envSeqShortDepth frames, and every one of up to
// envSeqDepth of the frames sharingFrames lists. The test runs on one goroutine,
// so the detector has nothing to find in the longer set.
//
// Every sequence is covered without running each one. CheckFrame is a function of
// its arguments, the pair storage and the window storage, so each frame runs once
// on each content of the two, and storage it is not passed stays as it was.
// Contents are equal only when every field is, token levels bit for bit, with
// times counted from the present: CheckFrame uses the clock only in differences.
// The first two frames of every sequence also run on a second clock origin to
// check that.
func TestEnvelopeSequences(t *testing.T) {
	envSeqAuditFields(t)
	race := envSeqRaceBuild()
	for _, scope := range []envSeqScope{
		{
			name:    "one budget",
			storage: [3]string{"budget"},
			streams: []envSeqStream{{pair: 0, window: 0, limit: envSeqLowered}},
		},
		{
			name:    "pair shared by two connections",
			storage: [3]string{"pair", "first connection", "second connection"},
			streams: []envSeqStream{{pair: 0, window: 1}, {pair: 0, window: 2, limit: envSeqRaised}},
		},
		{
			name:    "connection shared by two pairs",
			storage: [3]string{"first pair", "second pair", "connection"},
			streams: []envSeqStream{{pair: 0, window: 2, limit: envSeqRaised}, {pair: 1, window: 2, limit: envSeqRaised}},
		},
	} {
		t.Run(scope.name, func(t *testing.T) {
			if len(scope.streams) == 1 || !race {
				scope.explore(t, scope.frames(), envSeqDepth)
				return
			}
			scope.explore(t, scope.frames(), envSeqShortDepth)
			scope.explore(t, scope.sharingFrames(), envSeqDepth)
		})
	}
}

// envSeqRaceBuild reports a test binary built with the race detector.
func envSeqRaceBuild() bool {
	info, ok := debug.ReadBuildInfo()
	return ok && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}

const (
	// envSeqDepth is the length of the longest sequence after a starting budget,
	// and envSeqShortDepth that of the longest one over every frame where storage
	// is shared and the race detector is on.
	envSeqDepth      = 6
	envSeqShortDepth = 3
	// envSeqOrigin is the clock origin of the runs, a Unix time in milliseconds.
	envSeqOrigin = int64(1_700_000_000_000)

	// The limits of the runs. Both pair buckets fill from empty in 400 ms, so a
	// 100 ms step refills a quarter of each. The byte bucket holds two middle
	// frames and never the largest one, and the connection window holds five
	// middle frames exactly.
	envSeqFrameBurst      = 2
	envSeqFrameRate       = 5
	envSeqByteBurst       = 1280
	envSeqByteRate        = 3200
	envSeqConnectionBytes = 3200

	// What a stream's ConnectionLimit returns: zero stands for no hook, the
	// lowered one must not apply and the raised one must. The raised one is what
	// two frames past the connection limit add up to, so a sequence lands on it.
	envSeqLowered = 1
	envSeqRaised  = 2 * (envSeqConnectionBytes + 5)

	envSeqClientInfo byte = 2
	envSeqSendPacket byte = 4
	envSeqMalformed  byte = 200
)

var (
	envSeqTypes = []byte{envSeqClientInfo, envSeqSendPacket, envSeqMalformed}
	// The body lengths: the smallest discovery packet with its destination key, a
	// middle one, the largest one, which no pair bucket here can hold, and one
	// that passes the connection limit by itself.
	envSeqLengths = []int{110, 635, 1312, envSeqConnectionBytes}
	envSeqSteps   = []int32{-10, 0, 100, 90_000}
	envSeqSender  = envSeqKey()
)

// envSeqLimits is BudgetLimits for every call.
var envSeqLimits = BudgetLimits{
	PairFrameBurst:  envSeqFrameBurst,
	PairFrameRate:   envSeqFrameRate,
	PairByteBurst:   envSeqByteBurst,
	PairByteRate:    envSeqByteRate,
	ConnectionBytes: envSeqConnectionBytes,
}

// envSeqStream is one caller of CheckFrame: the storage holding its pair buckets
// and its connection window, and what its ConnectionLimit returns. Equal storage
// numbers mean a Budget with no Pair and no Connection.
type envSeqStream struct {
	pair, window int
	limit        int
}

type envSeqScope struct {
	name    string
	storage [3]string
	streams []envSeqStream
}

type envSeqFrame struct {
	stream      int
	frameType   byte
	body        []byte
	first, live bool
	step        int32
}

func (f envSeqFrame) String() string {
	return fmt.Sprintf("stream %d type %d len=%d first=%t live=%t clock=%+dms",
		f.stream, f.frameType, len(f.body), f.first, f.live, f.step)
}

// envSeqLevels is one stored Budget as the reference keeps it. A frame or byte
// token is 1,000 units, so a refill rate per second is units per millisecond. At
// and Start are milliseconds from the present.
type envSeqLevels struct {
	Frames, Bytes, At, Overruns int32
	Used, Start                 int32
	PairOpen, WindowOpen        bool
}

// envSeqRef is a scope's three stored budgets as the reference keeps them.
type envSeqRef [3]envSeqLevels

// envSeqSlot is every field one stored Budget keeps between calls, exactly: the
// token levels as their bits and the times as milliseconds from the present.
type envSeqSlot struct {
	frames, bytes        uint64
	at, start            int32
	used, overruns       int32
	pairOpen, windowOpen bool
}

// budget is the Budget holding c, on a clock whose present is origin.
func (c envSeqSlot) budget(origin int64) Budget {
	b := Budget{
		frames: math.Float64frombits(c.frames), bytes: math.Float64frombits(c.bytes), overruns: int(c.overruns),
		initialized: c.pairOpen, connectionBytes: int(c.used), connectionInitialized: c.windowOpen,
	}
	if c.pairOpen {
		b.at = origin + int64(c.at)
	}
	if c.windowOpen {
		b.connectionAt = origin + int64(c.start)
	}
	return b
}

// after is c once the clock has moved forward by ms.
func (c envSeqSlot) after(ms int32) envSeqSlot {
	if c.pairOpen {
		c.at -= ms
	}
	if c.windowOpen {
		c.start -= ms
	}
	return c
}

// envSeqKeep is what b holds, on a clock whose present is origin.
func envSeqKeep(b *Budget, origin int64) envSeqSlot {
	s := envSeqObserve(b, origin)
	return envSeqSlot{
		frames: math.Float64bits(b.frames), bytes: math.Float64bits(b.bytes), at: s.At, start: s.Start,
		used: s.Used, overruns: s.Overruns, pairOpen: s.PairOpen, windowOpen: s.WindowOpen,
	}
}

// envSeqState numbers the contents of a scope's three storages.
type envSeqState [3]uint32

// envSeqProjection is what a frame of one stream runs on.
type envSeqProjection struct {
	stream       int
	pair, window uint32
}

// envSeqMove is what a frame leaves in the pair and window storage it runs on,
// the clock moved on by its step.
type envSeqMove struct {
	pair, window uint32
	step         int32
	frame        uint16
}

// envSeqSearch runs one scope over one set of frames. It numbers each content
// once, and checks each projection once.
type envSeqSearch struct {
	scope    envSeqScope
	frames   [][]envSeqFrame // by stream
	contents []envSeqSlot
	numbers  map[envSeqSlot]uint32
	shifted  map[uint64]uint32
	// checked maps a projection to its moves, or to -1 when none were kept.
	checked map[envSeqProjection]int32
	moves   [][]envSeqMove
	hooks   []func() int
	asked   int
	calls   int
	// The budgets of the call being made.
	pair, window, call Budget
}

func (s envSeqScope) search(frames []envSeqFrame) *envSeqSearch {
	x := &envSeqSearch{
		scope: s, frames: make([][]envSeqFrame, len(s.streams)), numbers: map[envSeqSlot]uint32{},
		shifted: map[uint64]uint32{}, checked: map[envSeqProjection]int32{}, hooks: make([]func() int, len(s.streams)),
	}
	for _, f := range frames {
		x.frames[f.stream] = append(x.frames[f.stream], f)
	}
	for i, stream := range s.streams {
		if limit := stream.limit; limit != 0 {
			x.hooks[i] = func() int { x.asked++; return limit }
		}
	}
	x.number(envSeqSlot{}) // zero numbers the untouched content
	return x
}

func (x *envSeqSearch) number(c envSeqSlot) uint32 {
	n, ok := x.numbers[c]
	if !ok {
		n = uint32(len(x.contents))
		x.numbers[c] = n
		x.contents = append(x.contents, c)
	}
	return n
}

// shift numbers content n once the clock has moved forward by ms.
func (x *envSeqSearch) shift(n uint32, ms int32) uint32 {
	if n == 0 {
		return 0
	}
	key := uint64(n)<<32 | uint64(uint32(ms))
	to, ok := x.shifted[key]
	if !ok {
		to = x.number(x.contents[n].after(ms))
		x.shifted[key] = to
	}
	return to
}

// run gives the pair and window contents one frame on the clock origin and
// returns what they hold after it, the clock still before the frame's step. A
// non-empty fault says how CheckFrame and the reference differ.
func (x *envSeqSearch) run(pair, window envSeqSlot, frame envSeqFrame, origin int64) (toPair, toWindow envSeqSlot, fault string) {
	x.calls++
	stream := x.scope.streams[frame.stream]
	own := stream.pair == stream.window
	var ref envSeqRef
	x.pair = pair.budget(origin)
	ref[stream.pair] = envSeqLevelsOf(pair)
	b := &x.pair
	if !own {
		x.window = window.budget(origin)
		ref[stream.window] = envSeqLevelsOf(window)
		x.call = Budget{Pair: &x.pair, Connection: &x.window}
		b = &x.call
	}
	b.Limits, b.ConnectionLimit = envSeqLimits, x.hooks[frame.stream]

	want, wantAsked := envSeqExpect(&ref, stream, frame)
	x.asked = 0
	got := CheckFrame(frame.frameType, frame.body, envSeqSender, frame.first, "{}", frame.live, b, origin+int64(frame.step))
	if got != want {
		return pair, window, fmt.Sprintf("verdict %+v, reference %+v", got, want)
	}
	if x.asked != wantAsked {
		return pair, window, fmt.Sprintf("ConnectionLimit asked %d times, reference %d", x.asked, wantAsked)
	}
	// The reference counts from the origin until the clock moves on.
	if held := envSeqObserve(&x.pair, origin); held != ref[stream.pair] {
		return pair, window, fmt.Sprintf("%s holds %+v, reference %+v", x.scope.storage[stream.pair], held, ref[stream.pair])
	}
	toPair = envSeqKeep(&x.pair, origin)
	if own {
		return toPair, toPair, ""
	}
	if held := envSeqObserve(&x.window, origin); held != ref[stream.window] {
		return pair, window, fmt.Sprintf("%s holds %+v, reference %+v", x.scope.storage[stream.window], held, ref[stream.window])
	}
	if held := envSeqObserve(&x.call, origin); held != (envSeqLevels{}) {
		return pair, window, fmt.Sprintf("the Budget passed in holds %+v", held)
	}
	return toPair, envSeqKeep(&x.window, origin), ""
}

// check runs every frame of p's stream on p unless that was done, and with keep
// returns the different things they leave there. With twice each frame also runs
// on a clock that starts at zero. A non-empty fault names the first frame that
// differs.
func (x *envSeqSearch) check(p envSeqProjection, keep, twice bool) (moves []envSeqMove, fault string) {
	if i, ok := x.checked[p]; ok {
		if i >= 0 {
			moves = x.moves[i]
		}
		return moves, ""
	}
	pair, window := x.contents[p.pair], x.contents[p.window]
	for i, frame := range x.frames[p.stream] {
		toPair, toWindow, fault := x.run(pair, window, frame, envSeqOrigin)
		if fault == "" && twice {
			otherPair, otherWindow, otherFault := x.run(pair, window, frame, 0)
			if otherFault != "" || otherPair != toPair || otherWindow != toWindow {
				fault = "a clock that starts at zero changes the result: " + otherFault
			}
		}
		if fault != "" {
			return nil, fmt.Sprintf("%v: %s", frame, fault)
		}
		if !keep {
			continue
		}
		move := envSeqMove{x.number(toPair.after(frame.step)), x.number(toWindow.after(frame.step)), frame.step, uint16(i)}
		if !slices.ContainsFunc(moves, func(m envSeqMove) bool {
			return m.pair == move.pair && m.window == move.window && m.step == move.step
		}) {
			moves = append(moves, move)
		}
	}
	at := int32(-1)
	if keep {
		at = int32(len(x.moves))
		x.moves = append(x.moves, moves)
	}
	x.checked[p] = at
	return moves, ""
}

func (x *envSeqSearch) projection(state envSeqState, stream int) envSeqProjection {
	s := x.scope.streams[stream]
	return envSeqProjection{stream, state[s.pair], state[s.window]}
}

// apply is state after a move of stream. The storage its frame was not passed
// holds what it held, with the clock moved on.
func (x *envSeqSearch) apply(state envSeqState, stream int, move envSeqMove) envSeqState {
	s := x.scope.streams[stream]
	var next envSeqState
	for i := range next {
		switch i {
		case s.pair:
			next[i] = move.pair
		case s.window:
			next[i] = move.window
		default:
			next[i] = x.shift(state[i], move.step)
		}
	}
	return next
}

// envSeqObserve returns what b keeps between calls in the reference's units, on a
// clock whose present is origin. A token level that is not a whole number of
// thousandths gives a number no reference holds.
func envSeqObserve(b *Budget, origin int64) envSeqLevels {
	units := func(tokens float64) int32 {
		u := math.Round(tokens * 1000)
		if math.Abs(tokens*1000-u) > 1e-6 {
			return math.MinInt32
		}
		return int32(u)
	}
	s := envSeqLevels{
		Frames: units(b.frames), Bytes: units(b.bytes), At: int32(b.at), Overruns: int32(b.overruns),
		Used: int32(b.connectionBytes), Start: int32(b.connectionAt),
		PairOpen: b.initialized, WindowOpen: b.connectionInitialized,
	}
	if b.initialized {
		s.At = int32(b.at - origin)
	}
	if b.connectionInitialized {
		s.Start = int32(b.connectionAt - origin)
	}
	return s
}

// envSeqLevelsOf is c as the reference keeps it.
func envSeqLevelsOf(c envSeqSlot) envSeqLevels {
	b := c.budget(0)
	return envSeqObserve(&b, 0)
}

// envSeqExpect applies frame to state under the envelope rules of
// coordination/SPEC.md, on a clock whose present is zero before the frame's step.
// It returns the verdict and how often ConnectionLimit is asked. Every frame
// counts toward the fixed 90 s window, so the count never falls inside one.
//
// A backward clock step itself adds no budget. The later refill counts from the
// earlier time, so it credits again what the clock runs through a second time,
// bounded by the burst. Counting from the later time instead would stop refills
// for as long as the clock had stepped back.
func envSeqExpect(state *envSeqRef, stream envSeqStream, frame envSeqFrame) (Verdict, int) {
	now, size := frame.step, int32(len(frame.body))
	window := &state[stream.window]
	if !window.WindowOpen || now-window.Start >= 90_000 {
		window.WindowOpen, window.Start, window.Used = true, now, 0
	}
	window.Used += size + 5
	asked := 0
	if window.Used > envSeqConnectionBytes {
		if stream.limit != 0 {
			asked = 1
		}
		if int(window.Used) > stream.limit {
			return Verdict{Action: "close", Reason: "connection_budget"}, asked
		}
	}
	switch {
	case frame.first || frame.frameType == envSeqClientInfo:
		if frame.first && frame.frameType == envSeqClientInfo && size >= 72 {
			return Verdict{Action: "accept"}, asked
		}
		return Verdict{Action: "close", Reason: "client_info"}, asked
	case frame.frameType != envSeqSendPacket:
		return Verdict{Action: "close", Reason: "type"}, asked
	case size > 32+1280:
		return Verdict{Action: "close", Reason: "size"}, asked
	case !frame.live:
		return Verdict{Action: "drop", Reason: "pair"}, asked
	}
	pair := &state[stream.pair]
	if !pair.PairOpen {
		pair.PairOpen, pair.At = true, now
		pair.Frames, pair.Bytes = envSeqFrameBurst*1000, envSeqByteBurst*1000
	}
	elapsed := max(0, now-pair.At)
	pair.Frames = int32(min(envSeqFrameBurst*1000, int64(pair.Frames)+int64(elapsed)*envSeqFrameRate))
	pair.Bytes = int32(min(envSeqByteBurst*1000, int64(pair.Bytes)+int64(elapsed)*envSeqByteRate))
	pair.At = now
	cost := (size + 5) * 1000
	if pair.Frames < 1000 || pair.Bytes < cost {
		pair.Overruns++
		if pair.Overruns >= 3 {
			return Verdict{Action: "close", Reason: "budget"}, asked
		}
		return Verdict{Action: "drop", Reason: "budget"}, asked
	}
	pair.Frames -= 1000
	pair.Bytes -= cost
	pair.Overruns = 0
	return Verdict{Action: "accept"}, asked
}

// envSeqKey is the sender's discovery key.
func envSeqKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// envSeqBody is a send-packet body of size bytes: a destination key and a
// discovery packet from envSeqSender. Every frame type carries it.
func envSeqBody(size int) []byte {
	body := make([]byte, size)
	copy(body[32:], "TS\xf0\x9f\x92\xac")
	copy(body[38:], envSeqSender)
	return body
}

// frames lists every frame of the scope.
func (s envSeqScope) frames() []envSeqFrame {
	var bodies [][]byte
	for _, size := range envSeqLengths {
		bodies = append(bodies, envSeqBody(size))
	}
	var frames []envSeqFrame
	for stream := range s.streams {
		for _, frameType := range envSeqTypes {
			for _, body := range bodies {
				for _, first := range []bool{false, true} {
					for _, live := range []bool{true, false} {
						for _, step := range envSeqSteps {
							frames = append(frames, envSeqFrame{stream, frameType, body, first, live, step})
						}
					}
				}
			}
		}
	}
	return frames
}

// sharingFrames are the frames of each stream that differ in what they do to
// storage another stream shares: a send packet of the middle length that takes
// pair tokens, the same one for a pair that is not live, which only counts toward
// the window, and one that passes the window limit by itself. Every other frame
// does one of these with another length or verdict.
func (s envSeqScope) sharingFrames() []envSeqFrame {
	return slices.DeleteFunc(s.frames(), func(f envSeqFrame) bool {
		switch {
		case f.frameType != envSeqSendPacket || f.first:
			return true
		case len(f.body) == envSeqLengths[1]:
			return false
		}
		return len(f.body) != envSeqConnectionBytes || !f.live
	})
}

// envSeqNode is one set of contents reached, and the frame of a stream that led
// to it from parent in the level before. A starting budget has stream -1 and
// parent numbers the start.
type envSeqNode struct {
	state  envSeqState
	parent int32
	stream int8
	frame  uint16
}

// starts returns the three starting budgets: untouched; with the first stream's
// pair buckets emptied by two middle frames; and that 200 ms later, when both
// buckets are half full.
func (x *envSeqSearch) starts(t *testing.T) []envSeqNode {
	drain := envSeqFrame{frameType: envSeqSendPacket, body: envSeqBody(envSeqLengths[1]), live: true}
	stream := x.scope.streams[0]
	var empty envSeqState
	for range 2 {
		pair, window, fault := x.run(x.contents[empty[stream.pair]], x.contents[empty[stream.window]], drain, envSeqOrigin)
		if fault != "" {
			t.Fatalf("emptying the pair buckets: %v: %s", drain, fault)
		}
		empty[stream.pair], empty[stream.window] = x.number(pair), x.number(window)
	}
	half := empty
	for i := range half {
		half[i] = x.shift(half[i], 200)
	}
	nodes := []envSeqNode{{}, {state: empty}, {state: half}}
	for i := range nodes {
		nodes[i].parent, nodes[i].stream = int32(i), -1
	}
	return nodes
}

// path names the start and the frames that led to node i of level depth.
func (x *envSeqSearch) path(levels [][]envSeqNode, depth, i int) string {
	var path []string
	node := levels[depth][i]
	for ; node.stream >= 0; depth-- {
		path = append(path, x.frames[node.stream][node.frame].String())
		node = levels[depth-1][node.parent]
	}
	path = append(path, []string{"full", "empty", "half refilled"}[node.parent])
	slices.Reverse(path)
	return strings.Join(path, "; ")
}

// explore runs every sequence of up to depths frames from each start, and reports
// the first difference of a shortest sequence that has one. States reached after
// depths-1 frames are not kept: the last frame still runs on the pair and window
// contents of each.
func (s envSeqScope) explore(t *testing.T, frames []envSeqFrame, depths int) {
	x := s.search(frames)
	levels := [][]envSeqNode{x.starts(t)}
	seen := map[envSeqState]bool{}
	for _, node := range levels[0] {
		seen[node.state] = true
	}
	began := time.Now()
	report := func(frame, states int) {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		t.Logf("frame %d of %d with %d frames: ran from %d states; %d contents, %d projections, %d calls, %d MiB, %v",
			frame, depths, len(frames), states, len(x.contents), len(x.checked), x.calls,
			mem.Sys>>20, time.Since(began).Round(time.Millisecond))
	}
	for depth := range depths - 1 {
		from := levels[depth]
		// This frame runs from every state before any longer sequence does.
		for i, node := range from {
			for stream := range s.streams {
				if _, fault := x.check(x.projection(node.state, stream), true, depth < 2); fault != "" {
					t.Fatalf("after %s; %s", x.path(levels, depth, i), fault)
				}
			}
		}
		report(depth+1, len(from))
		last := depth == depths-2
		var reached []envSeqNode
		successors := 0
		for i, node := range from {
			for stream := range s.streams {
				moves, _ := x.check(x.projection(node.state, stream), true, false)
				for _, move := range moves {
					next := x.apply(node.state, stream, move)
					if !last {
						if !seen[next] {
							seen[next] = true
							reached = append(reached, envSeqNode{next, int32(i), int8(stream), move.frame})
						}
						continue
					}
					successors++
					for after := range s.streams {
						if _, fault := x.check(x.projection(next, after), false, depth+1 < 2); fault != "" {
							t.Fatalf("after %s; %v; %s", x.path(levels, depth, i), x.frames[stream][move.frame], fault)
						}
					}
				}
			}
		}
		if last {
			report(depths, successors)
		} else {
			levels = append(levels, reached)
		}
	}
}

// envSeqAuditFields fails on a field of Budget this test does not know, which the
// merging of equal budgets would otherwise ignore.
func envSeqAuditFields(t *testing.T) {
	t.Helper()
	known := []string{
		// Set for each call.
		"Limits", "Pair", "Connection", "ConnectionLimit",
		// Kept between calls, and compared after each one.
		"frames", "bytes", "at", "overruns", "initialized",
		"connectionBytes", "connectionAt", "connectionInitialized",
	}
	var fields []string
	for f := range reflect.TypeFor[Budget]().Fields() {
		fields = append(fields, f.Name)
	}
	slices.Sort(fields)
	slices.Sort(known)
	if !slices.Equal(fields, known) {
		t.Fatalf("Budget has fields %v; this test knows %v", fields, known)
	}
}
