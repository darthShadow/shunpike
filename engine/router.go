package engine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// ServeConfig configures accepting. TLS supplies the certificate that peers
// pin; the engine clones it, requires TLS 1.3, calls its GetConfigForClient
// first when set, and sets NextProtos to the registered protocol names.
// Policy applies to every accepted connection, whatever its protocol,
// because QUIC fixes a connection's transport parameters before the client
// names its protocol. New refuses a Policy that sets BlockReceiveQueue.
type ServeConfig struct {
	TLS    *tls.Config
	Policy Policy
	// MaxConnsPerPeer bounds the connections one peer holds open on this
	// engine across all protocols. Zero means 16.
	MaxConnsPerPeer int
}

// Protocol names one application protocol on the engine's QUIC endpoint.
type Protocol struct {
	// Name is the TLS ALPN protocol ID, 1 to 255 bytes.
	Name string
	// CloseCode is the application error code of every close the engine
	// starts on this protocol's connections: lease removal, an ended packet
	// permit, refused admission and Close. An accepted connection refused
	// because its protocol was unregistered during the handshake has no
	// protocol to take it from and closes with code 0. QUIC cannot carry a code
	// of 1<<62 or more: Handle and Dial refuse one.
	CloseCode uint64
}

// protocolEntry is one registered protocol and its handler.
type protocolEntry struct {
	proto Protocol
	serve func(*Conn)
}

// validate refuses a ServeConfig that cannot serve: no certificate source, an
// invalid accept policy, a policy whose receive queue waits (one connection's
// wait would pause every peer's connection on the same socket) and a negative
// bound.
func (s *ServeConfig) validate() error {
	switch {
	case s.TLS == nil:
		return errors.New("serve requires a TLS configuration")
	case s.MaxConnsPerPeer < 0:
		return errors.New("serve MaxConnsPerPeer must not be negative")
	}
	if err := s.Policy.Validate(); err != nil {
		return fmt.Errorf("serve policy: %w", err)
	}
	if s.Policy.BlockReceiveQueue {
		return errors.New("serve policy sets BlockReceiveQueue: an engine that serves cannot wait on a full receive queue")
	}
	return nil
}

// Handle registers serve for p.Name. For each admitted connection that
// negotiated p.Name, the engine runs serve in its own goroutine and closes
// the connection with p.CloseCode when serve returns. serve must return
// once the connection's Context ends; Engine.Close waits for it. serve
// should finish its work and return once the connection's Draining channel
// closes. serve must not call Close or Shutdown on the engine: they wait for
// serve to return. The returned function unregisters p.Name: later
// connections asking for it are refused, and connections already admitted
// keep running.
//
// Handle refuses an engine without Serve (ErrNotServing), an empty or
// over-long name, a close code of 1<<62 or more, a name already registered,
// and any call after Shutdown started (ErrShutdown).
func (e *Engine) Handle(p Protocol, serve func(*Conn)) (unregister func(), err error) {
	if e.config.Serve == nil {
		return nil, ErrNotServing
	}
	if serve == nil {
		return nil, errors.New("engine: nil protocol handler")
	}
	if n := len(p.Name); n == 0 || n > 255 {
		return nil, fmt.Errorf("engine: protocol name must be 1 to 255 bytes, got %d", len(p.Name))
	}
	if err := checkCode(p.CloseCode); err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.draining || e.closed {
		return nil, ErrShutdown
	}
	if _, dup := e.protocols[p.Name]; dup {
		return nil, fmt.Errorf("engine: protocol %q already registered", p.Name)
	}
	entry := &protocolEntry{proto: p, serve: serve}
	e.protocols[p.Name] = entry
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Lock()
			if e.protocols[p.Name] == entry {
				delete(e.protocols, p.Name)
			}
			e.mu.Unlock()
		})
	}, nil
}

// protocolNamesLocked returns the registered names in order. The caller holds
// e.mu.
//
// +checklocksread:e.mu
func (e *Engine) protocolNamesLocked() []string {
	names := make([]string, 0, len(e.protocols))
	for name := range e.protocols {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// serveTLS returns the TLS configuration of the listener: a clone of the
// host's that requires TLS 1.3 and, for each handshake, calls the host's own
// GetConfigForClient first and then offers exactly the names registered at
// that moment.
func (e *Engine) serveTLS() *tls.Config {
	base := e.config.Serve.TLS.Clone()
	base.MinVersion = tls.VersionTLS13
	// The clone's hook, read once: the caller's configuration is not read again.
	hostHook := base.GetConfigForClient
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		chosen := base
		if hostHook != nil {
			c, err := hostHook(hello)
			if err != nil {
				return nil, err
			}
			if c != nil {
				chosen = c
			}
		}
		out := chosen.Clone()
		out.MinVersion = tls.VersionTLS13
		out.GetConfigForClient = nil
		e.mu.RLock()
		out.NextProtos = e.protocolNamesLocked()
		e.mu.RUnlock()
		return out, nil
	}
	return base
}

// startServing creates the engine's one QUIC transport over its packet
// adapter and starts its listener and accept loop. New calls it when
// Config.Serve is set, so a peer that dials before any protocol is registered
// is refused at once instead of waiting out a handshake. The transport never
// sets Tracer: its own drop records stay off.
func (e *Engine) startServing() error {
	tr := &quic.Transport{Conn: e.packets, ConnContext: e.connContext}
	ln, err := tr.Listen(e.serveTLS(), e.config.Serve.Policy.quicConfig(false))
	if err != nil {
		_ = tr.Close()
		return fmt.Errorf("listen: %w", err)
	}
	e.mu.Lock()
	e.transport, e.listener = tr, ln
	e.mu.Unlock()
	e.workers.Go(func() { e.acceptLoop(ln) })
	return nil
}

// acceptLoop admits each connection the listener returns, which is only after
// its handshake completed and the peer's Finished arrived, and runs the
// protocol's handler for it.
func (e *Engine) acceptLoop(ln *quic.Listener) {
	for {
		raw, err := ln.Accept(e.ctx)
		if err != nil {
			return
		}
		e.accept(raw)
	}
}

func (e *Engine) accept(raw *quic.Conn) {
	slot, _ := raw.Context().Value(handshakeSlotKey{}).(*handshakeSlot)
	a, ok := raw.RemoteAddr().(Addr)
	if !ok {
		slot.release()
		_ = raw.CloseWithError(0, "unexpected peer address")
		return
	}
	c, err := e.admit(raw, nodePublic(a.Key), Protocol{}, false, slot, false, 0)
	if err != nil {
		return
	}
	e.handlers.Go(func() {
		c.serve(c)
		_ = c.Close(c.proto.CloseCode, "handler returned")
	})
}

// DialConfig selects the protocol, the peer's pinned key and the policy.
type DialConfig struct {
	Protocol Protocol
	// Pin is the base64 SHA-256 digest of the peer's SubjectPublicKeyInfo.
	Pin    string
	Policy Policy
}

// Dial opens a connection to a leased peer and returns after the handshake.
// It returns ErrNoLease when the peer holds no live lease or the packet
// permit has ended, ErrProtocolRefused when the peer does not serve
// d.Protocol.Name or refuses the connection, ErrHandshakeTimeout when the
// handshake does not finish, and ErrShutdown once Shutdown has started. A
// peer whose certificate does not match d.Pin returns an error matching
// ErrPinMismatch and ErrTransport. A dial that this engine refuses because the
// peer already holds as many connections as the engine allows returns an error
// wrapping ErrTransport. A connection that ends before the engine admits it, as
// when the peer closes it right after the handshake, is not returned: Dial
// returns a *CloseError for an application close, ErrProtocolRefused for a
// refusal, ErrIdleTimeout for an idle timeout, and an error wrapping
// ErrTransport otherwise. A protocol name that is not 1 to 255 bytes, a pin that
// is not a base64 SHA-256 digest and a close code of 1<<62 or more return an
// error before any packet.
func (e *Engine) Dial(ctx context.Context, peer protocol.NodeKey, d DialConfig) (*Conn, error) {
	return e.dial(ctx, peer, d.Protocol, d.Pin, d.Policy, nil)
}

// dial is Dial with a hook for the packages of this module that build on the
// engine: adjust changes the QUIC configuration, built from policy, just
// before the dial.
func (e *Engine) dial(ctx context.Context, peer protocol.NodeKey, p Protocol, pin string, policy Policy, adjust func(*quic.Config)) (*Conn, error) {
	if n := len(p.Name); n == 0 || n > 255 {
		return nil, fmt.Errorf("engine: protocol name must be 1 to 255 bytes, got %d", n)
	}
	if err := checkCode(p.CloseCode); err != nil {
		return nil, err
	}
	verify, err := pinVerifier(pin)
	if err != nil {
		return nil, err
	}
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("engine: dial policy: %w", err)
	}
	k := nodePublic(peer)
	tr, slot, stored, err := e.reserveDial(k)
	if err != nil {
		return nil, err
	}
	defer slot.release()
	defer e.stopAwaiting(k, stored)
	// Engine.Close ends a dial that started on any context.
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(e.ctx, cancel)()
	// The pin replaces certificate-chain and hostname trust: VerifyConnection
	// holds the peer to its pinned key, so skipping the default check is safe.
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{p.Name}, VerifyConnection: verify}
	qc := policy.quicConfig(e.config.Serve == nil)
	if adjust != nil {
		adjust(qc)
	}
	// While the peer has no direct path and its relayed data is denied, a flight
	// is discarded unless magicsock still holds an address for the peer, and
	// nothing else tells QUIC that a path came up.
	qc.ResendHandshake = stored
	start := time.Now()
	raw, err := tr.Dial(dctx, Addr{Key: peer}, tlsConf, qc)
	if err != nil {
		if ctx.Err() == nil && e.ctx.Err() != nil {
			return nil, ErrShutdown
		}
		// A silent peer sends nothing, so quic-go's idle check fires before its
		// handshake timeout. translateError cannot tell an idle timeout during
		// the handshake from one after it; here the handshake had not finished.
		if err = translateError(err); errors.Is(err, ErrIdleTimeout) {
			err = ErrHandshakeTimeout
		}
		return nil, err
	}
	return e.admit(raw, k, p, true, slot, true, time.Since(start))
}

// reserveDial checks, under e.mu and before the dial touches the transport,
// that the engine is open and not draining, that k holds a live lease and
// that k holds fewer than MaxConnsPerPeer connections and handshakes, and
// reserves a handshake slot for the dial. When k's relayed data is denied, it
// also returns the channel of awaitStore, which the dial hands to
// stopAwaiting; otherwise that channel is nil.
func (e *Engine) reserveDial(k key.NodePublic) (*quic.Transport, *handshakeSlot, chan struct{}, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.draining || e.closed:
		return nil, nil, nil, ErrShutdown
	case !e.leasedLocked(k):
		return nil, nil, nil, ErrNoLease
	case e.peerConnCountLocked(k)+e.handshaking[k] >= e.maxConnsPerPeer():
		return nil, nil, nil, errPeerCap()
	}
	var stored chan struct{}
	if !e.relayedDataAllowed(nodeKey(k)) {
		stored = e.links.awaitStore(k)
	}
	return e.dialTransportLocked(), e.reserveHandshakeLocked(k), stored, nil
}

// stopAwaiting ends the values on a channel reserveDial returned.
func (e *Engine) stopAwaiting(k key.NodePublic, stored chan struct{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.links.stopAwaiting(k, stored)
}

// dialTransportLocked returns the engine's QUIC transport, creating it at the
// first dial of an engine without Serve. quic-go starts nothing until the
// transport's first dial. The caller holds e.mu.
//
// +checklocks:e.mu
func (e *Engine) dialTransportLocked() *quic.Transport {
	if e.transport == nil {
		e.transport = &quic.Transport{Conn: e.packets}
	}
	return e.transport
}

// pinVerifier validates a base64 SHA-256 SPKI digest, which must decode to 32
// bytes, and returns the TLS verification that holds a peer to it: no
// certificate, or a certificate whose public key hashes differently, fails
// the handshake.
func pinVerifier(pin string) (func(tls.ConnectionState) error, error) {
	want, err := base64.StdEncoding.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("engine: pin must be a base64 SHA-256 digest")
	}
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("%w: peer sent no certificate", ErrPinMismatch)
		}
		got := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(got[:], want) != 1 {
			return ErrPinMismatch
		}
		return nil
	}, nil
}
