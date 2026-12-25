package signaling

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/coder/websocket"
	"tailscale.com/net/wsconn"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
)

const (
	// derpSubprotocol is the WebSocket subprotocol of a signaling stream.
	derpSubprotocol = "derp"
	// unavailableRetryAfter is the Retry-After, in seconds, of a 503 that a store
	// outage causes.
	unavailableRetryAfter = "5"
)

// OffersDERP reports whether the request headers h offer the derp subprotocol
// among the Sec-WebSocket-Protocol values, compared without case. It is the
// check ServeWebSocket runs first, for a server that must refuse such a request
// before it authorizes or reads a store.
func OffersDERP(h http.Header) bool {
	for _, v := range h.Values("Sec-WebSocket-Protocol") {
		for token := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), derpSubprotocol) {
				return true
			}
		}
	}
	return false
}

// socketConn closes the WebSocket immediately, which the region needs when it
// ends a stream at the principal's expiry or on Disconnect.
type socketConn struct {
	net.Conn
	socket *websocket.Conn
}

func (c *socketConn) Close() error { return c.socket.CloseNow() }

// ServeWebSocket serves the signaling stream of device p over the WebSocket
// upgrade that req asks for, and blocks until the stream ends, as Serve does.
// A request the region refuses never reaches the upgrade, so a refused client
// sees an HTTP status and no WebSocket. The refusals, in order:
//
//   - 400 when the request does not offer the derp subprotocol (OffersDERP); the
//     error wraps protocol.ErrInvalid.
//   - 503 when the region is closed; the error is net.ErrClosed.
//   - 401 when p is not authorized (server.ErrUnauthorized), and 503 with a
//     Retry-After for any other error from authorization, such as a store
//     outage. Authorization runs under req.Context(). The error is the one
//     Server.Authorize returned.
//
// Only an authorized request is upgraded, with the derp subprotocol. A failure
// of the upgrade handshake itself is answered by the handshake and returned.
// The stream then runs as Serve runs it: ClientInfo must prove p.NodeKey and
// authorizes again, and the stream ends with p. The caller must have verified
// the credentials p carries before calling.
func (r *Region) ServeWebSocket(w http.ResponseWriter, req *http.Request, p server.Principal) error {
	if !OffersDERP(req.Header) {
		http.Error(w, "the derp subprotocol is required", http.StatusBadRequest)
		return fmt.Errorf("%w: signaling requires the derp subprotocol", protocol.ErrInvalid)
	}
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return net.ErrClosed
	}
	ctx := req.Context()
	if _, err := r.o.Server.Authorize(ctx, p); err != nil {
		if errors.Is(err, server.ErrUnauthorized) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		} else {
			w.Header().Set("Retry-After", unavailableRetryAfter)
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
		return err
	}
	socket, err := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{derpSubprotocol}})
	if err != nil {
		return fmt.Errorf("accept signaling WebSocket: %w", err)
	}
	conn := &socketConn{Conn: wsconn.NetConn(ctx, socket, websocket.MessageBinary, req.RemoteAddr), socket: socket}
	return r.serve(ctx, conn, p, false, true)
}
