package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/coordination/signaling"
)

// AuthorizeFunc verifies the credential on r and returns the principal it
// proves. An error wrapping server.ErrUnauthorized answers 401: an absent,
// malformed, expired or revoked credential. Any other error answers 503 with a
// Retry-After, for a credential check that could not run.
type AuthorizeFunc func(r *http.Request) (server.Principal, error)

// errSignalingOff is ServeWebSocket's error when signaling is not configured.
var errSignalingOff = errors.New("signaling is not configured")

// Handler returns the coordination routes, which the caller mounts under the
// base URL its devices use: POST /registration, GET /netmap and, with signaling
// on, GET /signal (a WebSocket). A nil auth refuses every request with 401.
//
// GET /signal makes ServeWebSocket's cheap refusals (signaling off, no running
// Host, no derp offer) before it calls auth, so a replica that cannot serve the
// stream spends no credential check on it. A refused request answers 503 or 400
// whether or not it carries a credential.
//
// A cross-site browser POST is refused with 403 before auth runs
// ([http.CrossOriginProtection]), so an application that authenticates by cookie
// or HTTP authentication is safe on the one route that changes state. A client
// that is not a browser sends no Origin or Sec-Fetch-Site header and passes.
//
// Typed API frameworks call Register, Netmap and ServeWebSocket instead, and
// answer in their own error format.
func (c *Coordination) Handler(auth AuthorizeFunc) http.Handler {
	if auth == nil {
		auth = func(*http.Request) (server.Principal, error) { return server.Principal{}, server.ErrUnauthorized }
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /registration", func(w http.ResponseWriter, r *http.Request) {
		p, err := auth(r)
		if err != nil {
			refuse(w, r, err)
			return
		}
		reg, err := protocol.DecodeRegistration(r.Body)
		if err != nil {
			refuse(w, r, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
		defer cancel()
		if err := c.Register(ctx, p, reg); err != nil {
			refuse(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /netmap", func(w http.ResponseWriter, r *http.Request) {
		p, err := auth(r)
		if err != nil {
			refuse(w, r, err)
			return
		}
		// The client gives up after NetmapRequestTimeout; a stalled store holds the
		// request no longer.
		ctx, cancel := context.WithTimeout(r.Context(), protocol.NetmapRequestTimeout)
		defer cancel()
		m, err := c.srv.Netmap(ctx, p, r.URL.Query().Get("version"))
		if err != nil {
			refuse(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(m)
	})
	if c.region != nil {
		mux.HandleFunc("GET /signal", func(w http.ResponseWriter, r *http.Request) {
			a, err := c.admitSignal(w, r)
			if err != nil {
				return
			}
			p, err := auth(r)
			if err != nil {
				refuse(w, r, err)
				return
			}
			// serveSignal has answered the caller by the time it returns; its error
			// only says why the stream ended.
			_ = c.serveSignal(w, r, p, a)
		})
	}
	return http.NewCrossOriginProtection().Handler(mux)
}

// ServeWebSocket serves the signaling stream of device p over the WebSocket
// upgrade that r asks for, and blocks until the stream ends. The caller has
// verified the credentials p carries. A refused request never reaches the
// upgrade, so the client sees an HTTP status and no WebSocket. In order:
//
//  1. Signaling off answers 404 (the error says so). A closed Coordination, or
//     one with no Host attached or a stopping one, answers 503 with a Retry-After
//     (net.ErrClosed, or an error wrapping server.ErrUnavailable): a signaling
//     stream lives in the process that serves it, so only the replica of the
//     Host serves /signal. A request that does not offer the derp subprotocol
//     answers 400 (an error wrapping protocol.ErrInvalid). None of these reads
//     the store.
//  2. Server.Authorize answers 401 for server.ErrUnauthorized, and 503 with a
//     Retry-After for any other error. A refused caller starts no directory read
//     and adds no cache entry.
//  3. Directory.Reload loads p's key into this process's directory. An
//     enrollment and registration that another replica wrote is not cached here
//     until this step.
//  4. The Host that step 1 found must still be the attached, running one, or the
//     request answers 503 with a Retry-After: a Host that began to stop, or was
//     replaced, during steps 2 and 3 admits no new stream.
//  5. Region.ServeWebSocket authorizes again before it accepts the upgrade, which
//     catches a revocation that landed during the reload.
//  6. The stream's ClientInfo authorizes a third time.
//
// The request and its stream end with the Host that step 1 found: when that
// Host closes its signaling streams, or detaches, a request still in steps 2 to 5
// answers 503 and a stream upgraded after the Host's sweep of the streams closes.
func (c *Coordination) ServeWebSocket(w http.ResponseWriter, r *http.Request, p server.Principal) error {
	a, err := c.admitSignal(w, r)
	if err != nil {
		return err
	}
	return c.serveSignal(w, r, p, a)
}

// admitSignal makes the refusals that need no store read and no credential check:
// step 1 of ServeWebSocket. It answers the refused request, and returns the
// attachment of the Host the stream will belong to.
func (c *Coordination) admitSignal(w http.ResponseWriter, r *http.Request) (*attachment, error) {
	if c.region == nil {
		http.NotFound(w, r)
		return nil, errSignalingOff
	}
	a, err := c.runningHost()
	if err != nil {
		unavailable(w)
		return nil, err
	}
	if !signaling.OffersDERP(r.Header) {
		http.Error(w, "the derp subprotocol is required", http.StatusBadRequest)
		return nil, fmt.Errorf("%w: signaling requires the derp subprotocol", protocol.ErrInvalid)
	}
	return a, nil
}

// serveSignal is steps 2 to 6 of ServeWebSocket for a request admitted onto a.
func (c *Coordination) serveSignal(w http.ResponseWriter, r *http.Request, p server.Principal, a *attachment) error {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(a.life, cancel)()
	r = r.WithContext(ctx)

	sctx, scancel := context.WithTimeout(ctx, storeTimeout)
	_, err := c.srv.Authorize(sctx, p)
	scancel()
	if err != nil {
		if a.life.Err() != nil {
			unavailable(w)
			return fmt.Errorf("signaling needs a running host: %w", server.ErrUnavailable)
		}
		refuse(w, r, err)
		return err
	}
	c.dir.Reload(ctx, p.NodeKey)
	if err := c.stillRunning(a); err != nil {
		unavailable(w)
		return err
	}
	return c.region.ServeWebSocket(w, r, p)
}

// refuse answers err with the status that tells the client what to do next. A
// caller that has gone gets no answer. A cancellation that did not come from the
// caller, such as an authorizer's own, answers 503 so the client retries.
func refuse(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, server.ErrUnauthorized):
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	case errors.Is(err, protocol.ErrTooLarge):
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, protocol.ErrInvalid):
		http.Error(w, "invalid", http.StatusBadRequest)
	case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
	default:
		unavailable(w)
	}
}

// unavailable answers 503 with a Retry-After.
func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", retryAfterSeconds)
	http.Error(w, "unavailable", http.StatusServiceUnavailable)
}
