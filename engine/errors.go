package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"

	"github.com/quic-go/quic-go"
)

// Errors from Dial, Handle, Conn and Stream. No error they return unwraps
// to a quic-go or Tailscale type.
var (
	ErrNoLease         = errors.New("engine: peer has no live lease")
	ErrProtocolRefused = errors.New("engine: peer does not serve the protocol")
	ErrNoDatagrams     = errors.New("engine: datagrams not negotiated")
	ErrNotServing      = errors.New("engine: no Serve configuration")
	ErrShutdown        = errors.New("engine: shutting down")
	// ErrPinMismatch reports that the peer's certificate public key does not
	// match the configured pin. The handshake fails, and the error also matches
	// ErrTransport.
	ErrPinMismatch = errors.New("engine: peer key does not match the pin")
	// ErrTransport wraps every other QUIC failure, keeping its message.
	ErrTransport = errors.New("engine: QUIC transport error")
)

// ErrIdleTimeout and ErrHandshakeTimeout also match net.ErrClosed, as does
// *CloseError.
var (
	ErrIdleTimeout      error = closedError("engine: connection idle timeout")
	ErrHandshakeTimeout error = closedError("engine: handshake timeout")
)

// closedError is a sentinel for a connection that ended, so it also matches
// net.ErrClosed as quic-go's errors do.
type closedError string

func (e closedError) Error() string { return string(e) }

func (e closedError) Unwrap() error { return net.ErrClosed }

// CloseError reports an application close of a connection. It matches
// net.ErrClosed.
type CloseError struct {
	Code   uint64
	Reason string
	Remote bool // the peer closed the connection
}

func (e *CloseError) Unwrap() error { return net.ErrClosed }

func (e *CloseError) Error() string {
	s := fmt.Sprintf("engine: connection closed by %s with code %#x", role(e.Remote), e.Code)
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

// StreamError reports a stream reset or a stop-sending with an
// application code.
type StreamError struct {
	Code   uint64
	Remote bool // the peer canceled the stream
}

func (e *StreamError) Error() string {
	return fmt.Sprintf("engine: stream canceled by %s with code %#x", role(e.Remote), e.Code)
}

// DatagramTooLargeError reports a datagram above the path's current limit.
type DatagramTooLargeError struct {
	MaxPayload int
}

func (e *DatagramTooLargeError) Error() string {
	return fmt.Sprintf("engine: datagram above the path limit of %d bytes", e.MaxPayload)
}

func role(remote bool) string {
	if remote {
		return "peer"
	}
	return "this engine"
}

const (
	// tlsAlertNoApplicationProtocol is TLS alert 120 as a QUIC crypto error
	// code (RFC 9001 section 4.8): the peer serves none of the offered
	// protocol names.
	tlsAlertNoApplicationProtocol = 0x100 + 120

	// quicDatagramsDisabled is the text quic-go returns, as an untyped
	// error, from a datagram call when datagrams are not negotiated.
	quicDatagramsDisabled = "datagram support disabled"
)

// translateError converts a quic-go error into an engine error, so no
// returned error unwraps to a quic-go or Tailscale type. Every QUIC failure
// without a dedicated engine error wraps ErrTransport and keeps its message,
// and also matches io.EOF and net.ErrClosed when the QUIC error carried them.
// A QUIC error that carries a deadline or a context error is that error.
// Errors that hold no QUIC or Tailscale type pass through unchanged.
func translateError(err error) error {
	if err == nil {
		return nil
	}
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok {
		return &CloseError{Code: uint64(e.ErrorCode), Reason: e.ErrorMessage, Remote: e.Remote}
	}
	if e, ok := errors.AsType[*quic.StreamError](err); ok {
		return &StreamError{Code: uint64(e.ErrorCode), Remote: e.Remote}
	}
	if e, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return &DatagramTooLargeError{MaxPayload: int(e.MaxDatagramPayloadSize)}
	}
	if _, ok := errors.AsType[*quic.IdleTimeoutError](err); ok {
		return ErrIdleTimeout
	}
	if _, ok := errors.AsType[*quic.HandshakeTimeoutError](err); ok {
		return ErrHandshakeTimeout
	}
	if e, ok := errors.AsType[*quic.TransportError](err); ok && (e.ErrorCode == quic.ConnectionRefused || e.ErrorCode == tlsAlertNoApplicationProtocol) {
		return ErrProtocolRefused
	}
	if err.Error() == quicDatagramsDisabled {
		return ErrNoDatagrams
	}
	if holdsForkType(err) {
		// A deadline or cancellation that a fork error carries becomes that
		// error itself, so callers keep matching it with errors.Is and, for a
		// deadline, with Timeout.
		for _, kept := range []error{os.ErrDeadlineExceeded, context.DeadlineExceeded, context.Canceled} {
			if errors.Is(err, kept) {
				return kept
			}
		}
		return &transportError{msg: err.Error(), kept: carriedErrors(err)}
	}
	return err
}

// transportError is a QUIC failure without a dedicated engine error. It
// matches ErrTransport and every error in kept.
type transportError struct {
	msg  string
	kept []error
}

func (e *transportError) Error() string { return ErrTransport.Error() + ": " + e.msg }

func (e *transportError) Unwrap() []error { return append([]error{ErrTransport}, e.kept...) }

// carriedErrors lists the errors that err's unwrap tree matches and that
// translation keeps matchable.
func carriedErrors(err error) []error {
	var kept []error
	for _, k := range []error{io.EOF, net.ErrClosed, ErrPinMismatch} {
		if errors.Is(err, k) {
			kept = append(kept, k)
		}
	}
	return kept
}

// holdsForkType reports whether any error in err's unwrap tree has a type
// declared in the quic-go or Tailscale modules.
func holdsForkType(err error) bool {
	if err == nil {
		return false
	}
	if isForkType(reflect.TypeOf(err)) {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		return holdsForkType(e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if holdsForkType(inner) {
				return true
			}
		}
	}
	return false
}

func isForkType(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return inModule(t.PkgPath(), "github.com/quic-go/quic-go") || inModule(t.PkgPath(), "tailscale.com")
}

func inModule(pkgPath, module string) bool {
	return pkgPath == module || strings.HasPrefix(pkgPath, module+"/")
}
