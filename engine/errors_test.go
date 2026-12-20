package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// forkTypesIn lists the types in err's unwrap tree declared in the quic-go or
// Tailscale modules, dereferencing pointers before reading the package path.
func forkTypesIn(err error) []string {
	if err == nil {
		return nil
	}
	var found []string
	t := reflect.TypeOf(err)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if p := t.PkgPath(); strings.HasPrefix(p, "github.com/quic-go/quic-go") || strings.HasPrefix(p, "tailscale.com") {
		found = append(found, p+"."+t.Name())
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		found = append(found, forkTypesIn(e.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			found = append(found, forkTypesIn(inner)...)
		}
	}
	return found
}

func TestTranslateError(t *testing.T) {
	alert120 := quic.TransportErrorCode(0x100 + 120)
	for _, row := range []struct {
		name  string
		in    error
		check func(t *testing.T, got error)
	}{
		{"stream_reset_remote", &quic.StreamError{StreamID: 4, ErrorCode: 7, Remote: true}, wantStreamError(7, true)},
		{"stream_reset_local", fmt.Errorf("write: %w", &quic.StreamError{StreamID: 8, ErrorCode: 9}), wantStreamError(9, false)},
		{"application_close_remote", &quic.ApplicationError{ErrorCode: 0x42, ErrorMessage: "bye", Remote: true}, wantCloseError(0x42, "bye", true)},
		{"application_close_local", fmt.Errorf("accept: %w", &quic.ApplicationError{ErrorCode: 0x43}), wantCloseError(0x43, "", false)},
		{"idle_timeout", &quic.IdleTimeoutError{}, wantIs(ErrIdleTimeout)},
		{"handshake_timeout", &quic.HandshakeTimeoutError{}, wantIs(ErrHandshakeTimeout)},
		{"datagram_too_large", &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1100}, func(t *testing.T, got error) {
			if e, ok := got.(*DatagramTooLargeError); !ok || e.MaxPayload != 1100 {
				t.Fatalf("got %#v, want *DatagramTooLargeError{1100}", got)
			}
		}},
		{"stateless_reset", &quic.StatelessResetError{}, wantTransport("stateless reset")},
		{"stateless_reset_wrapped", fmt.Errorf("read: %w", &quic.StatelessResetError{}), wantTransport("stateless reset")},
		{"transport_error", &quic.TransportError{ErrorCode: quic.ProtocolViolation, ErrorMessage: "bad frame"}, wantTransport("bad frame")},
		{"version_negotiation", &quic.VersionNegotiationError{}, wantTransport("no compatible QUIC version")},
		{"alpn_alert_local", &quic.TransportError{ErrorCode: alert120}, wantIs(ErrProtocolRefused)},
		{"alpn_alert_remote", &quic.TransportError{ErrorCode: alert120, Remote: true}, wantIs(ErrProtocolRefused)},
		{"connection_refused", &quic.TransportError{ErrorCode: quic.ConnectionRefused, Remote: true}, wantIs(ErrProtocolRefused)},
		{"http3_error_without_cause", &http3.Error{Remote: true, ErrorCode: http3.ErrCodeRequestCanceled}, wantTransport("")},
		{"transport_error_keeps_net_closed", &quic.TransportError{ErrorCode: quic.ProtocolViolation}, wantAll(wantTransport(""), wantIs(net.ErrClosed))},
		{"fork_error_carrying_eof", errors.Join(io.EOF, &quic.StatelessResetError{}), wantAll(wantTransport("stateless reset"), wantIs(io.EOF))},
		{"fork_error_carrying_canceled", errors.Join(&quic.StatelessResetError{}, context.Canceled), wantIs(context.Canceled)},
		{"fork_error_carrying_deadline", fmt.Errorf("read: %w", errors.Join(&quic.StatelessResetError{}, context.DeadlineExceeded)), wantIs(context.DeadlineExceeded)},
		{"fork_error_carrying_os_deadline", errors.Join(&quic.StatelessResetError{}, os.ErrDeadlineExceeded), wantIs(os.ErrDeadlineExceeded)},
		{"already_engine_error", fmt.Errorf("dial: %w", ErrNoLease), wantIs(ErrNoLease)},
		{"already_close_error", &CloseError{Code: 1}, wantCloseError(1, "", false)},
		{"context_canceled", context.Canceled, wantIs(context.Canceled)},
		{"context_deadline", fmt.Errorf("dial: %w", context.DeadlineExceeded), wantIs(context.DeadlineExceeded)},
		{"eof", io.EOF, wantIs(io.EOF)},
		{"os_deadline", os.ErrDeadlineExceeded, wantIs(os.ErrDeadlineExceeded)},
		{"net_closed", net.ErrClosed, wantIs(net.ErrClosed)},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := translateError(row.in)
			row.check(t, got)
			if fork := forkTypesIn(got); len(fork) > 0 {
				t.Fatalf("translated error %q still holds fork types %v", got, fork)
			}
		})
	}
	if got := translateError(nil); got != nil {
		t.Fatalf("translateError(nil) = %v", got)
	}
}

func wantStreamError(code uint64, remote bool) func(*testing.T, error) {
	return func(t *testing.T, got error) {
		t.Helper()
		if e, ok := errors.AsType[*StreamError](got); !ok || e.Code != code || e.Remote != remote {
			t.Fatalf("got %#v, want *StreamError{%d, %v}", got, code, remote)
		}
	}
}

func wantCloseError(code uint64, reason string, remote bool) func(*testing.T, error) {
	return func(t *testing.T, got error) {
		t.Helper()
		if e, ok := errors.AsType[*CloseError](got); !ok || e.Code != code || e.Reason != reason || e.Remote != remote {
			t.Fatalf("got %#v, want *CloseError{%d, %q, %v}", got, code, reason, remote)
		}
	}
}

func wantIs(target error) func(*testing.T, error) {
	return func(t *testing.T, got error) {
		t.Helper()
		if !errors.Is(got, target) {
			t.Fatalf("got %v, want an error matching %v", got, target)
		}
	}
}

// wantTransport expects an error wrapping ErrTransport that keeps the
// original message.
func wantTransport(message string) func(*testing.T, error) {
	return func(t *testing.T, got error) {
		t.Helper()
		if !errors.Is(got, ErrTransport) || !strings.Contains(got.Error(), message) {
			t.Fatalf("got %v, want ErrTransport keeping %q", got, message)
		}
	}
}

func wantAll(checks ...func(*testing.T, error)) func(*testing.T, error) {
	return func(t *testing.T, got error) {
		t.Helper()
		for _, check := range checks {
			check(t, got)
		}
	}
}

// loopbackPair dials a QUIC listener on 127.0.0.1 that negotiates no
// datagrams, using clientConfig for the dialer, and returns both ends.
func loopbackPair(t *testing.T, clientConfig *quic.Config) (client, server *quic.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"test"}}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err = quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"test"}}, clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.CloseWithError(0, "") })
	server, err = ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.CloseWithError(0, "") })
	return client, server
}

func loopbackConn(t *testing.T) *quic.Conn {
	t.Helper()
	client, _ := loopbackPair(t, &quic.Config{})
	return client
}

// TestTranslateErrorClosedConnections translates the three errors quic-go
// returns when a connection ends (the last one built by hand). Each matches net.ErrClosed after
// translation, as it does in quic-go, next to its own engine error.
func TestTranslateErrorClosedConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	t.Run("application_close", func(t *testing.T) {
		client, server := loopbackPair(t, &quic.Config{})
		if err := server.CloseWithError(0x42, "bye"); err != nil {
			t.Fatal(err)
		}
		in := func() error { _, err := client.AcceptStream(ctx); return err }()
		if _, ok := errors.AsType[*quic.ApplicationError](in); !ok {
			t.Fatalf("precondition: %v is not a *quic.ApplicationError", in)
		}
		got := translateError(in)
		wantCloseError(0x42, "bye", true)(t, got)
		wantIs(net.ErrClosed)(t, got)
		wantNoForkTypes(t, got)
	})

	t.Run("idle_timeout", func(t *testing.T) {
		client, _ := loopbackPair(t, &quic.Config{MaxIdleTimeout: 300 * time.Millisecond})
		in := func() error { _, err := client.AcceptStream(ctx); return err }()
		if _, ok := errors.AsType[*quic.IdleTimeoutError](in); !ok {
			t.Fatalf("precondition: %v is not a *quic.IdleTimeoutError", in)
		}
		got := translateError(in)
		wantIs(ErrIdleTimeout)(t, got)
		wantIs(net.ErrClosed)(t, got)
		wantNoForkTypes(t, got)
	})

	// quic-go returns a HandshakeTimeoutError only when the peer keeps the
	// connection from idling out, by sending a packet every HandshakeIdleTimeout
	// or less, for twice that long without finishing the handshake (config.go,
	// connection.go:741-748). A silent peer ends in IdleTimeoutError instead, and
	// quic-go's own test builds the case with a mock, so this row builds the
	// error as Dial returns it.
	t.Run("handshake_timeout", func(t *testing.T) {
		in := fmt.Errorf("dial: %w", &quic.HandshakeTimeoutError{})
		got := translateError(in)
		wantIs(ErrHandshakeTimeout)(t, got)
		wantIs(net.ErrClosed)(t, got)
		wantNoForkTypes(t, got)
	})
}

func wantNoForkTypes(t *testing.T, got error) {
	t.Helper()
	if fork := forkTypesIn(got); len(fork) > 0 {
		t.Fatalf("translated error %q still holds fork types %v", got, fork)
	}
}

// TestTranslateErrorSentinelsMatchNetErrClosed pins the errors translateError returns
// for an ended connection, and their messages.
func TestTranslateErrorSentinelsMatchNetErrClosed(t *testing.T) {
	for _, err := range []error{&CloseError{Code: 1}, ErrIdleTimeout, ErrHandshakeTimeout} {
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("errors.Is(%v, net.ErrClosed) = false", err)
		}
	}
	if ErrIdleTimeout.Error() != "engine: connection idle timeout" || ErrHandshakeTimeout.Error() != "engine: handshake timeout" {
		t.Errorf("sentinel messages changed: %q, %q", ErrIdleTimeout, ErrHandshakeTimeout)
	}
	if errors.Is(ErrIdleTimeout, ErrHandshakeTimeout) {
		t.Error("ErrIdleTimeout matches ErrHandshakeTimeout")
	}
}

// TestTranslateErrorDatagramsDisabled checks the translation against the error
// quic-go returns, which carries no type to match.
func TestTranslateErrorDatagramsDisabled(t *testing.T) {
	sendErr := loopbackConn(t).SendDatagram([]byte("x"))
	if sendErr == nil {
		t.Fatal("SendDatagram succeeded although the peer did not enable datagrams")
	}
	if got := translateError(sendErr); !errors.Is(got, ErrNoDatagrams) {
		t.Fatalf("translateError(%q) = %v, want ErrNoDatagrams", sendErr, got)
	}
}

// TestTranslateErrorKeepsStreamDeadline translates the errors a real stream
// returns at a deadline and at a canceled context. quic-go's deadline error
// is a quic type carrying os.ErrDeadlineExceeded.
func TestTranslateErrorKeepsStreamDeadline(t *testing.T) {
	conn := loopbackConn(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	past := time.Now().Add(-time.Second)

	for _, row := range []struct {
		name string
		fail func(s *quic.Stream) error
	}{
		{"read_deadline", func(s *quic.Stream) error {
			_ = s.SetReadDeadline(past)
			_, err := s.Read(make([]byte, 1))
			return err
		}},
		{"write_deadline", func(s *quic.Stream) error {
			_ = s.SetWriteDeadline(past)
			_, err := s.Write([]byte("x"))
			return err
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			in := row.fail(s)
			if !errors.Is(in, os.ErrDeadlineExceeded) || len(forkTypesIn(in)) == 0 {
				t.Fatalf("precondition: %v should be a quic type carrying os.ErrDeadlineExceeded", in)
			}
			got := translateError(in)
			if !errors.Is(got, os.ErrDeadlineExceeded) {
				t.Fatalf("translated %v does not match os.ErrDeadlineExceeded", got)
			}
			if ne, ok := got.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("translated %#v is not a net.Error with Timeout() true", got)
			}
			if fork := forkTypesIn(got); len(fork) > 0 {
				t.Fatalf("translated error holds fork types %v", fork)
			}
		})
	}

	canceled, stop := context.WithCancel(context.Background())
	stop()
	_, err := conn.OpenStreamSync(canceled)
	if err == nil {
		t.Fatal("OpenStreamSync succeeded with a canceled context")
	}
	if got := translateError(err); !errors.Is(got, context.Canceled) || len(forkTypesIn(got)) > 0 {
		t.Fatalf("translateError(%v) = %v, want context.Canceled without fork types", err, got)
	}
}
