package engine

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/quic-go/quic-go"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
)

// ConnID identifies a connection within one engine. Values are never reused.
type ConnID uint64

// Conn is one admitted QUIC connection with a leased peer. Its handshake
// has completed.
type Conn struct {
	e         *Engine
	raw       *quic.Conn
	id        ConnID
	peerKey   key.NodePublic
	proto     Protocol
	serve     func(*Conn) // the handler of an accepted connection; nil for a dialed one
	dialed    bool
	opened    time.Time
	handshake time.Duration
	datagrams bool // both ends enabled datagrams; fixed once the handshake completes
	ctx       context.Context
	cancel    context.CancelCauseFunc
}

func newConn(e *Engine, raw *quic.Conn, id ConnID, k key.NodePublic, proto Protocol, serve func(*Conn), dialed bool, handshake time.Duration) *Conn {
	ctx, cancel := context.WithCancelCause(context.Background())
	dg := raw.ConnectionState().SupportsDatagrams
	return &Conn{e: e, raw: raw, id: id, peerKey: k, proto: proto, serve: serve, dialed: dialed, opened: time.Now(), handshake: handshake, datagrams: dg.Local && dg.Remote, ctx: ctx, cancel: cancel}
}

// ID returns the connection's identifier.
func (c *Conn) ID() ConnID { return c.id }

// Peer returns the leased peer's node key. On a direct path, the engine maps
// incoming packets to that key by source IP and port. On an accepted
// connection, nothing in the handshake proves the dialer holds the key, so a
// handler must check an application credential before granting access.
func (c *Conn) Peer() protocol.NodeKey { return nodeKey(c.peerKey) }

// Protocol returns the negotiated protocol name.
func (c *Conn) Protocol() string { return c.proto.Name }

// Dialed reports whether this engine opened the connection.
func (c *Conn) Dialed() bool { return c.dialed }

// Context ends when the connection closes. Its cause is a *CloseError for
// an application close, ErrIdleTimeout for an idle timeout,
// ErrProtocolRefused for a refusal, and an error wrapping ErrTransport
// otherwise.
func (c *Conn) Context() context.Context { return c.ctx }

// Draining is closed when Engine.Shutdown starts. A handler finishes its
// work and returns; a dialer closes the connection when it is done.
func (c *Conn) Draining() <-chan struct{} { return c.e.drainingCh }

// OpenStream opens a bidirectional stream, waiting while the peer's stream
// limit is reached until ctx ends.
func (c *Conn) OpenStream(ctx context.Context) (*Stream, error) {
	s, err := c.raw.OpenStreamSync(ctx)
	if err != nil {
		return nil, translateError(err)
	}
	return &Stream{raw: s}, nil
}

// AcceptStream waits for a stream the peer opened.
func (c *Conn) AcceptStream(ctx context.Context) (*Stream, error) {
	s, err := c.raw.AcceptStream(ctx)
	if err != nil {
		return nil, translateError(err)
	}
	return &Stream{raw: s}, nil
}

// SendDatagram returns ErrNoDatagrams unless both ends enabled datagrams,
// and a *DatagramTooLargeError for a datagram above the path's limit. quic-go
// checks only the peer's support, so the engine checks this end's too. The
// usable datagram size starts from the 1200-byte initial QUIC packet size
// minus packet header and tag overhead, and can drop back to that floor after
// an outage or a path MTU shrink, causing larger datagrams to return
// *DatagramTooLargeError. After a brief outage the limit usually climbs back
// as path MTU discovery re-probes; on a narrower path it stays low once
// discovery finishes, because discovery does not re-probe until another reset.
// Once 32 datagrams are queued, it waits with no context until a slot frees or
// the connection closes, so call it off a fixed-rate loop.
func (c *Conn) SendDatagram(b []byte) error {
	if !c.datagrams {
		return ErrNoDatagrams
	}
	return translateError(c.raw.SendDatagram(b))
}

// ReceiveDatagram waits for a datagram from the peer.
func (c *Conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	b, err := c.raw.ReceiveDatagram(ctx)
	return b, translateError(err)
}

// Stats returns the connection's QUIC state. It takes the engine's lock for
// reading to learn when the peer's path epoch began, so call it with no
// engine lock held.
func (c *Conn) Stats() ConnStats { return c.stats(c.e.epochStart(c.peerKey)) }

// stats is Stats judged against epochStart, the start of the peer's current path
// epoch. Engine.Link passes the EpochStart it returns, so each connection's
// SendRate.Stale agrees with it. stats takes no engine lock.
func (c *Conn) stats(epochStart time.Time) ConnStats {
	s := c.raw.ConnectionStats()
	return ConnStats{
		ID: c.id, Protocol: c.proto.Name, Dialed: c.dialed, Opened: c.opened, Handshake: c.handshake,
		MinRTT: s.MinRTT, LatestRTT: s.LatestRTT, SmoothedRTT: s.SmoothedRTT, RTTVariation: s.MeanDeviation,
		CongestionWindow: s.CongestionWindow,
		BytesSent:        s.BytesSent, BytesReceived: s.BytesReceived,
		PacketsSent: s.PacketsSent, PacketsReceived: s.PacketsReceived,
		BytesLost: s.BytesLost, PacketsLost: s.PacketsLost,
		Datagrams: c.datagrams,
		SendRate:  newSendRate(s, epochStart),
		MTU:       s.MTU,
	}
}

// newSendRate converts quic-go's delivery-rate fields, which it reads from one
// snapshot, into a SendRate judged against the start of the peer's path epoch.
// Both times carry Go monotonic clock readings, so Before compares them on the
// monotonic clock.
func newSendRate(s quic.ConnectionStats, epochStart time.Time) SendRate {
	bps := uint64(math.MaxUint64)
	if s.DeliveryRate <= math.MaxUint64/8 {
		bps = s.DeliveryRate * 8
	}
	return SendRate{
		BitsPerSecond: bps,
		AppLimited:    s.DeliveryRateAppLimited,
		SampledAt:     s.DeliveryRateTime,
		Stale:         !s.DeliveryRateTime.IsZero() && s.DeliveryRateTime.Before(epochStart),
	}
}

// Close closes the connection with an application error code and reason. It
// returns once the connection's context has ended and the connection has left
// the engine's registry, so a Dial that follows no longer counts it against
// MaxConnsPerPeer. QUIC cannot carry a code of 1<<62 or more: Close returns an
// error and leaves the connection open.
func (c *Conn) Close(code uint64, reason string) error {
	if err := checkCode(code); err != nil {
		return err
	}
	err := translateError(c.raw.CloseWithError(quic.ApplicationErrorCode(code), reason))
	<-c.ctx.Done()
	return err
}

// maxCode is the largest application error code QUIC carries: a code is a
// variable-length integer of at most 62 bits.
const maxCode = 1<<62 - 1

// checkCode refuses an application error code above maxCode. quic-go panics in
// the connection's goroutine, which no caller can recover, when it packs one.
func checkCode(code uint64) error {
	if code > maxCode {
		return fmt.Errorf("engine: application error code %#x is above the QUIC limit of %#x", code, uint64(maxCode))
	}
	return nil
}

// probeNow notifies the connection that the peer's direct path was validated
// or switched. It calls quic.Conn.ProbeNow to send PTO probes in backoff and
// acknowledge recent 1-RTT packets; see ProbeNow for its limits.
func (c *Conn) probeNow() { c.raw.ProbeNow() }

// Stream is one bidirectional QUIC stream. Write returns a *StreamError after
// a reset, and Read does too unless all stream data through FIN had already
// arrived before a peer reset (see Read).
type Stream struct{ raw *quic.Stream }

// Read reads stream data. It returns io.EOF after the peer closes its write
// side. If all stream bytes through the peer's FIN have already arrived before
// the connection closes (including a local Conn.Close) or before a peer reset,
// Read still delivers those remaining bytes followed by io.EOF. If the stream
// is incomplete, Read returns the close or reset error instead. A local
// CancelRead (including HTTP/3 request cancellation) still stops reads
// immediately.
func (s *Stream) Read(p []byte) (int, error) {
	n, err := s.raw.Read(p)
	return n, translateError(err)
}

// Write writes stream data.
func (s *Stream) Write(p []byte) (int, error) {
	n, err := s.raw.Write(p)
	return n, translateError(err)
}

// Close ends the write side.
func (s *Stream) Close() error { return translateError(s.raw.Close()) }

// CancelRead asks the peer to stop sending, with an application code. QUIC
// cannot carry a code of 1<<62 or more, which is a programming error: CancelRead
// panics in the caller's goroutine with an error that says so and cancels
// nothing.
func (s *Stream) CancelRead(code uint64) {
	if err := checkCode(code); err != nil {
		panic(err)
	}
	s.raw.CancelRead(quic.StreamErrorCode(code))
}

// CancelWrite resets the write side with an application code. A code of 1<<62
// or more panics in the caller's goroutine, as CancelRead does.
func (s *Stream) CancelWrite(code uint64) {
	if err := checkCode(code); err != nil {
		panic(err)
	}
	s.raw.CancelWrite(quic.StreamErrorCode(code))
}

// SetDeadline sets the read and write deadlines.
func (s *Stream) SetDeadline(t time.Time) error { return translateError(s.raw.SetDeadline(t)) }

// SetReadDeadline sets the read deadline.
func (s *Stream) SetReadDeadline(t time.Time) error { return translateError(s.raw.SetReadDeadline(t)) }

// SetWriteDeadline sets the write deadline.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	return translateError(s.raw.SetWriteDeadline(t))
}

// SetPriority sets the send priority: urgency 0 (most urgent) to 7.
func (s *Stream) SetPriority(urgency int8, incremental bool) { s.raw.SetPriority(urgency, incremental) }

// init registers the functions engine/internal/quicconn hands to the packages
// of this module that build on the engine.
func init() {
	quicconn.Register(quicconn.Hooks{
		Raw: func(conn any) *quic.Conn { return conn.(*Conn).raw },
		Dial: func(ctx context.Context, eng any, peer protocol.NodeKey, protoName string, closeCode uint64, pin string, policy any, adjust func(*quic.Config)) (any, error) {
			c, err := eng.(*Engine).dial(ctx, peer, Protocol{Name: protoName, CloseCode: closeCode}, pin, policy.(Policy), adjust)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Draining: func(eng any) <-chan struct{} { return eng.(*Engine).drainingCh },
		Network: func(eng any) context.Context {
			e := eng.(*Engine)
			e.mu.RLock()
			defer e.mu.RUnlock()
			return e.network
		},
		Rebound: func(eng any) context.Context {
			e := eng.(*Engine)
			e.mu.RLock()
			defer e.mu.RUnlock()
			return e.rebound
		},
		Installed: func(eng any) *quicconn.InstallRecord { return &eng.(*Engine).installed },
		LeaseHeld: func(conn any) bool {
			c := conn.(*Conn)
			return c.e.IsPeer(c.Peer())
		},
		TranslateError: translateError,
	})
}
