package engine

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	// halfMessageSent is what the server sends of a message twice as long. It is
	// the size of the client's read buffer, so the client's read of it returns.
	halfMessageSent = 4096
	// closeWait is far longer than a close that waits for nothing takes.
	closeWait = 10 * time.Second
)

// TestWebSocketDialerCloseDoesNotWait closes a derphttp.Client whose server has
// sent half of a message and then stays silent. The client closes its stream
// while it holds its lock, so the stream must not wait for the other half.
func TestWebSocketDialerCloseDoesNotWait(t *testing.T) {
	srv := newHalfSendingServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	client, err := derphttp.NewClient(key.NewNode(), srv.URL, logger.Discard, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	client.StreamDial = WebSocketDialer(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil)
	if err = client.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The first frame of the unfinished message.
	msg, err := client.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(derp.KeepAliveMessage); !ok {
		t.Fatalf("Recv returned %T, want a keep-alive", msg)
	}
	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	select {
	case err = <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(closeWait):
		t.Fatal("Close is still waiting for the rest of a message that the server half sent")
	}
}

// newHalfSendingServer serves one signaling stream: the server's side of the
// DERP handshake, then a keep-alive frame at the start of a message that it
// never finishes. The connection stays open until the test ends.
func newHalfSendingServer(t *testing.T) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		held := &hijackRecorder{ResponseWriter: w}
		socket, err := websocket.Accept(held, r, &websocket.AcceptOptions{Subprotocols: []string{"derp"}})
		if err != nil {
			t.Error(err)
			return
		}
		// The test observes the client, not this error.
		defer func() { _ = socket.CloseNow() }()
		if err = sendHalfMessage(r, socket, held); err != nil {
			t.Error(err)
			return
		}
		<-release
	}))
	// Cleanups run last first: the handler is released, then the server closes.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	return srv
}

// sendHalfMessage makes the handshake over socket and then writes the unfinished
// message to the connection under it.
func sendHalfMessage(r *http.Request, socket *websocket.Conn, held *hijackRecorder) error {
	var greeting bytes.Buffer
	payload := key.NewNode().Public().AppendTo([]byte(derp.Magic))
	if err := derp.WriteFrame(bufio.NewWriter(&greeting), derp.FrameServerKey, payload); err != nil {
		return fmt.Errorf("encode the server key: %w", err)
	}
	if err := socket.Write(r.Context(), websocket.MessageBinary, greeting.Bytes()); err != nil {
		return fmt.Errorf("send the server key: %w", err)
	}
	if _, _, err := socket.Read(r.Context()); err != nil {
		return fmt.Errorf("read the client info: %w", err)
	}
	// A WebSocket header for one unmasked binary message: final fragment,
	// binary, a 16-bit length.
	message := binary.BigEndian.AppendUint16([]byte{0x82, 126}, 2*halfMessageSent)
	half := make([]byte, halfMessageSent)
	half[0] = byte(derp.FrameKeepAlive) // and a zero length
	if _, err := held.conn.Write(append(message, half...)); err != nil {
		return fmt.Errorf("send half a message: %w", err)
	}
	return nil
}

// hijackRecorder keeps the connection that the WebSocket takes over.
type hijackRecorder struct {
	http.ResponseWriter
	conn net.Conn
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := h.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("the server cannot hand over its connection")
	}
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return nil, nil, fmt.Errorf("hijack: %w", err)
	}
	h.conn = conn
	return conn, brw, nil
}
