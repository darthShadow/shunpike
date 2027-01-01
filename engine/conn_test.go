package engine

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

// Conn.Close returns only once the connection has left the registry and its
// context has ended, so a Dial that follows is not refused for the connection it
// just closed. The test holds the dialer's e.mu, which blocks the registry
// removal, and closes the connection: Close must wait for the removal, so it
// cannot return while the lock is held. A Close that returns on the connection's
// end alone returns at once, with the connection still registered. The wait for
// the closing to start is a signal, and the grace after it only gives a Close
// that does not wait time to return: it makes the failing side fast, not the
// passing side wrong.
func TestConnCloseWaitsForRegistryRemoval(t *testing.T) {
	rig := newRig(t, rigOpts{dialer: func(c *Config) {
		*c = servingConfig(testTLS(t))
		c.Serve.MaxConnsPerPeer = 1
	}})
	mustHandle(t, rig.host, echoProto, holdHandler)
	ctx := routerCtx(t)
	c := rig.mustDial(t, ctx, echoProto)
	e := c.e
	host := nodePublic(rig.host.PublicKey())

	e.mu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			e.mu.Unlock()
		}
	}
	defer unlock()
	closed := make(chan error, 1)
	go func() { closed <- c.Close(echoProto.CloseCode, "round done") }()
	select {
	case <-c.raw.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not start closing")
	}
	select {
	case err := <-closed:
		t.Fatalf("Close returned before the connection left the registry: err = %v, %d connections registered", err, len(e.peerConns[c.peerKey]))
	case <-time.After(500 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the registry removal could run")
	}
	select {
	case <-c.Context().Done():
	default:
		t.Fatal("Close returned while the connection's Context was still live")
	}
	if n := connCountOf(e, host); n != 0 {
		t.Fatalf("%d connections registered after Close returned, want 0", n)
	}
	rig.mustDial(t, ctx, echoProto) // the one allowed connection is free again
}

// beyondVarint is the smallest application error code QUIC cannot carry: a code
// is a variable-length integer of at most 62 bits, and quic-go panics in the
// connection's goroutine when it packs a larger one. The engine refuses such a
// code with an error before it reaches quic-go.
const beyondVarint = uint64(1) << 62

// Handle and Dial refuse a close code that QUIC cannot carry, and accept the
// largest one that it can.
func TestCloseCodeBeyondVarintRefusedByHandleAndDial(t *testing.T) {
	rig := newRig(t, rigOpts{})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	for _, code := range []uint64{beyondVarint, ^uint64(0)} {
		t.Run(fmt.Sprintf("%#x", code), func(t *testing.T) {
			unregister, err := rig.host.Handle(Protocol{Name: "test-code/1", CloseCode: code}, holdHandler)
			if err == nil {
				unregister()
				t.Errorf("Handle accepted close code %#x", code)
			}
			c, err := rig.dialer.Dial(ctx, rig.host.PublicKey(), routerDial(rig.pin, Protocol{Name: echoProto.Name, CloseCode: code}))
			if err == nil {
				// Closed with a code QUIC carries: the engine would close with the
				// protocol's, which quic-go cannot pack.
				_ = c.Close(0, "unexpected dial")
				t.Errorf("Dial accepted close code %#x", code)
			}
		})
	}
	unregister, err := rig.host.Handle(Protocol{Name: "test-code/1", CloseCode: beyondVarint - 1}, holdHandler)
	if err != nil {
		t.Fatalf("Handle refused the largest close code: %v", err)
	}
	unregister()
	c, err := rig.dialer.Dial(ctx, rig.host.PublicKey(), routerDial(rig.pin, Protocol{Name: echoProto.Name, CloseCode: beyondVarint - 1}))
	if err != nil {
		t.Fatalf("Dial refused the largest close code: %v", err)
	}
	if err := c.Close(0, "done"); err != nil {
		t.Fatalf("Close = %v", err)
	}
}

// Conn.Close refuses a code that QUIC cannot carry and leaves the connection
// open, and the largest code that it can carry closes the connection with it.
// Without the check quic-go panics, so this test ends in that panic.
func TestConnCloseRefusesCodeBeyondVarint(t *testing.T) {
	rig := newRig(t, rigOpts{})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	c := rig.mustDial(t, ctx, echoProto)
	if err := c.Close(beyondVarint, "too large"); err == nil {
		t.Fatalf("Close(%#x) = nil, want an error", beyondVarint)
	}
	if err := echoStream(ctx, c, "still open"); err != nil {
		t.Fatalf("connection after the refused Close: %v", err)
	}
	if err := c.Close(beyondVarint-1, "largest code"); err != nil {
		t.Fatalf("Close(%#x) = %v, want nil", beyondVarint-1, err)
	}
	wantCloseCause(t, ctx, c, beyondVarint-1, "largest code", false)
}

// Stream.CancelRead and Stream.CancelWrite panic in the caller for a code that
// QUIC cannot carry, and accept the largest one that it can. quic-go ignores a
// second cancel of the same side, so the refused calls come after an accepted
// one: a Stream that passes the code on then does nothing and the test fails on
// its own assertion instead of on quic-go's panic in the connection goroutine.
func TestStreamCancelPanicsForCodeBeyondVarint(t *testing.T) {
	rig := newRig(t, rigOpts{})
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	c := rig.mustDial(t, ctx, echoProto)
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.CancelRead(beyondVarint - 1)
	s.CancelWrite(beyondVarint - 1)
	for name, cancel := range map[string]func(uint64){"CancelRead": s.CancelRead, "CancelWrite": s.CancelWrite} {
		got := panicValue(func() { cancel(beyondVarint) })
		if got == nil {
			t.Errorf("%s(%#x) did not panic", name, beyondVarint)
		} else if msg := fmt.Sprint(got); !strings.Contains(msg, "QUIC limit") {
			t.Errorf("%s(%#x) panicked with %q, want a message naming the QUIC limit", name, beyondVarint, msg)
		}
	}
}

// panicValue returns what f panics with, or nil if it returns.
func panicValue(f func()) (v any) {
	defer func() { v = recover() }()
	f()
	return nil
}

// A stream whose data and end have all arrived is still read in full after the
// connection closes, whichever end closed it. A stream still open returns the
// close error instead.
func TestStreamReadCompleteAfterClose(t *testing.T) {
	for _, finished := range []bool{true, false} {
		for _, closer := range []string{"reader", "writer"} {
			t.Run(fmt.Sprintf("finished=%t,closed_by_%s", finished, closer), func(t *testing.T) {
				rig := newRig(t, rigOpts{})
				accepted := make(chan *Conn, 1)
				mustHandle(t, rig.host, echoProto, func(c *Conn) {
					accepted <- c
					holdHandler(c)
				})
				ctx := routerCtx(t)
				writer := rig.mustDial(t, ctx, echoProto)
				var reader *Conn
				select {
				case reader = <-accepted:
				case <-ctx.Done():
					t.Fatal("the connection was not accepted")
				}
				out, err := writer.OpenStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := out.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				if finished {
					if err := out.Close(); err != nil {
						t.Fatal(err)
					}
				}
				in, err := reader.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := in.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				// Peek returns once the bytes, and for a finished stream their end,
				// are in the stream's buffer, and consumes nothing.
				peek, wantErr := make([]byte, 2), error(nil)
				if finished {
					peek, wantErr = make([]byte, 3), io.EOF
				}
				if n, err := in.raw.Peek(peek); n != 2 || !errors.Is(err, wantErr) {
					t.Fatalf("Peek = %d, %v; want 2, %v", n, err, wantErr)
				}

				closing := writer
				if closer == "reader" {
					closing = reader
				}
				if err := closing.Close(echoProto.CloseCode, "done"); err != nil {
					t.Fatalf("Close = %v", err)
				}
				select {
				case <-reader.Context().Done():
				case <-time.After(5 * time.Second):
					t.Fatal("the reader's connection did not end")
				}

				got, err := io.ReadAll(in)
				if finished {
					if err != nil || string(got) != "ok" {
						t.Errorf("read after the close = %q, %v; want %q and the end of the stream", got, err, "ok")
					}
					return
				}
				var closed *CloseError
				if !errors.As(err, &closed) || closed.Code != echoProto.CloseCode || closed.Remote != (closer == "writer") {
					t.Errorf("read of an open stream after the close = %q, %v; want the close error", got, err)
				}
			})
		}
	}
}
