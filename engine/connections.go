package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/quic-go/quic-go"
	"tailscale.com/types/key"
)

// defaultMaxConnsPerPeer is ServeConfig.MaxConnsPerPeer when it is zero, and
// the bound of an engine without Serve.
const defaultMaxConnsPerPeer = 16

// handshakeSlotKey carries a connection's handshake slot from ConnContext, on
// the context quic-go derives the connection's own context from, to the
// accept loop.
type handshakeSlotKey struct{}

// handshakeSlot is one in-flight handshake counted against its peer's
// MaxConnsPerPeer. admit consumes it when the connection is admitted or
// refused; the context of a handshake that fails, or of a dial that returns
// early, releases it. Whichever comes first frees the slot, once.
type handshakeSlot struct {
	e *Engine
	k key.NodePublic
	// +checklocks:e.mu
	done bool // guarded by e.mu
}

// reserveHandshakeLocked counts one more in-flight handshake for k. The
// caller holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) reserveHandshakeLocked(k key.NodePublic) *handshakeSlot {
	e.handshaking[k]++
	return &handshakeSlot{e: e, k: k}
}

// consumeLocked frees the slot if it is still held. The caller holds e.mu.
//
// +checklocks:s.e.mu
func (s *handshakeSlot) consumeLocked() {
	if s == nil || s.done {
		return
	}
	s.done = true
	if s.e.handshaking[s.k]--; s.e.handshaking[s.k] <= 0 {
		delete(s.e.handshaking, s.k)
	}
}

// release frees the slot if it is still held.
func (s *handshakeSlot) release() {
	if s == nil {
		return
	}
	s.e.mu.Lock()
	s.consumeLocked()
	s.e.mu.Unlock()
}

// maxConnsPerPeer is the bound on the connections one peer holds open here,
// in both directions and across protocols.
func (e *Engine) maxConnsPerPeer() int {
	if s := e.config.Serve; s != nil && s.MaxConnsPerPeer > 0 {
		return s.MaxConnsPerPeer
	}
	return defaultMaxConnsPerPeer
}

// errPeerCap is what a local refusal on the per-peer bound returns. It wraps
// ErrTransport, so the engine adds no error to its public set.
func errPeerCap() error { return fmt.Errorf("%w: peer connection cap reached", ErrTransport) }

// peerConnCountLocked returns the admitted connections of k. The caller holds
// e.mu.
//
// +checklocksread:e.mu
func (e *Engine) peerConnCountLocked(k key.NodePublic) int { return len(e.peerConns[k]) }

// peerConnsLocked returns k's admitted connections in ID order. The caller
// holds e.mu.
//
// +checklocksread:e.mu
func (e *Engine) peerConnsLocked(k key.NodePublic) []*Conn {
	m := e.peerConns[k]
	cs := make([]*Conn, 0, len(m))
	for _, c := range m {
		cs = append(cs, c)
	}
	slices.SortFunc(cs, func(a, b *Conn) int { return cmpConnID(a.id, b.id) })
	return cs
}

func cmpConnID(a, b ConnID) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// registerConnLocked adds c to the registry. The caller holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) registerConnLocked(c *Conn) {
	m := e.peerConns[c.peerKey]
	if m == nil {
		m = map[ConnID]*Conn{}
		e.peerConns[c.peerKey] = m
	}
	m[c.id] = c
	e.connCount++
}

// removeConn removes c from the registry when its connection ends, and wakes
// a Shutdown that waits for the registry to empty.
func (e *Engine) removeConn(c *Conn) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.peerConns[c.peerKey]
	if _, ok := m[c.id]; !ok {
		return
	}
	delete(m, c.id)
	if len(m) == 0 {
		delete(e.peerConns, c.peerKey)
	}
	e.connCount--
	e.signalDrainedLocked()
}

// signalDrainedLocked closes e.drained, once, when the engine is draining or
// closed and its registry is empty. The caller holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) signalDrainedLocked() {
	if (e.draining || e.closed) && e.connCount == 0 && !e.drainedClosed {
		e.drainedClosed = true
		close(e.drained)
	}
}

// connContext is quic.Transport.ConnContext. quic-go calls it for each
// incoming Initial packet, before it opens the connection's qlog file or
// starts its goroutine, with the peer's engine.Addr as the remote address. A
// non-nil error makes quic-go answer CONNECTION_REFUSED at once. The checks
// repeat in admit, which is the one that holds; this one saves the handshake.
func (e *Engine) connContext(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	a, ok := info.RemoteAddr.(Addr)
	if !ok {
		return nil, errors.New("engine: unexpected peer address")
	}
	k := nodePublic(a.Key)
	e.mu.Lock()
	var refuse error
	switch {
	case e.draining || e.closed:
		refuse = ErrShutdown
	case !e.leasedLocked(k):
		refuse = ErrNoLease
	case len(e.protocols) == 0:
		refuse = ErrProtocolRefused
	case e.peerConnCountLocked(k)+e.handshaking[k] >= e.maxConnsPerPeer():
		refuse = errPeerCap()
	}
	if refuse != nil {
		e.mu.Unlock()
		return nil, refuse
	}
	slot := e.reserveHandshakeLocked(k)
	e.mu.Unlock()
	context.AfterFunc(ctx, slot.release)
	return context.WithValue(ctx, handshakeSlotKey{}, slot), nil
}

// admit is the one admission check, for accepted and dialed connections. In
// one critical section under e.mu it consumes slot, checks that the engine is
// open and not draining, that k holds a live lease and a live packet permit,
// that the connection has not ended, that k holds fewer than MaxConnsPerPeer
// connections, and, for an accepted connection (hasProto false), that the
// protocol it negotiated is still registered, and then adds the connection to
// the registry. A refused connection is closed after e.mu is released, with its
// protocol's close code when the protocol is known and code 0 otherwise, and is
// never handed on.
func (e *Engine) admit(raw *quic.Conn, k key.NodePublic, proto Protocol, hasProto bool, slot *handshakeSlot, dialed bool, handshake time.Duration) (*Conn, error) {
	var negotiated string
	if !hasProto {
		negotiated = raw.ConnectionState().TLS.NegotiatedProtocol
	}
	var serve func(*Conn)
	var refuse error
	var reason string
	e.mu.Lock()
	// The end of a connection frees its slot, and registering it after that
	// would count it beside whatever has reserved the place since. The slot can
	// be freed before raw's own context shows the end, so both are asked.
	ended := (slot != nil && slot.done) || raw.Context().Err() != nil // +checklocksignore: e made the slot, so slot.e.mu is e.mu, held here
	slot.consumeLocked()                                              // +checklocksignore: e made the slot, so slot.e.mu is e.mu, held here
	if !hasProto {
		if entry, ok := e.protocols[negotiated]; ok {
			proto, serve, hasProto = entry.proto, entry.serve, true
		}
	}
	switch {
	case e.draining || e.closed:
		refuse, reason = ErrShutdown, "engine shutting down"
	case !e.leasedLocked(k):
		refuse, reason = ErrNoLease, "no peer lease"
	case ended:
		// A dial holds its slot until here, so its error says how the connection
		// ended. The cause is missing only when the slot went first, on an
		// accepted connection, whose error nothing reads.
		refuse, reason = translateError(context.Cause(raw.Context())), "connection ended"
		if refuse == nil {
			refuse = fmt.Errorf("%w: connection ended before admission", ErrTransport)
		}
	case e.peerConnCountLocked(k) >= e.maxConnsPerPeer():
		refuse, reason = errPeerCap(), "peer connection cap reached"
	case !hasProto:
		refuse, reason = ErrProtocolRefused, "protocol unregistered"
	}
	if refuse != nil {
		e.mu.Unlock()
		_ = raw.CloseWithError(quic.ApplicationErrorCode(proto.CloseCode), reason)
		return nil, refuse
	}
	e.nextConnID++
	c := newConn(e, raw, e.nextConnID, k, proto, serve, dialed, handshake)
	e.registerConnLocked(c)
	e.mu.Unlock()
	// The registry entry goes before the context ends: Conn.Close returns on the
	// context, and a Dial that follows must not count the closed connection.
	context.AfterFunc(raw.Context(), func() {
		e.removeConn(c)
		c.cancel(translateError(context.Cause(raw.Context())))
	})
	return c, nil
}

// closePeer removes k's connections from the registry and closes each with
// its protocol's close code. It holds no lock while it closes.
func (e *Engine) closePeer(k key.NodePublic) {
	e.mu.Lock()
	cs := e.peerConnsLocked(k)
	delete(e.peerConns, k)
	e.connCount -= len(cs)
	e.signalDrainedLocked()
	e.mu.Unlock()
	for _, c := range cs {
		_ = c.raw.CloseWithError(quic.ApplicationErrorCode(c.proto.CloseCode), "lease removed")
	}
}

// takeConnsLocked empties the registry and returns what it held. The caller
// holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) takeConnsLocked() []*Conn {
	var cs []*Conn
	for _, m := range e.peerConns {
		for _, c := range m {
			cs = append(cs, c)
		}
	}
	slices.SortFunc(cs, func(a, b *Conn) int { return cmpConnID(a.id, b.id) })
	e.peerConns = map[key.NodePublic]map[ConnID]*Conn{}
	e.connCount = 0
	return cs
}
