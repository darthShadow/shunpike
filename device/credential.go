package device

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/darthShadow/shunpike/engine"
)

// credential is the coordination credential the app got from its own server.
type credential struct {
	set     bool
	headers http.Header
	expires time.Time
	renewAt time.Time // half way from when it was set to when it expires
	// valid means coordination may present it; counts means it counts for advice.
	// Strict mode's change stops it counting while coordination keeps using it.
	valid  bool
	counts bool
}

// credRequest is the one outstanding credential request. A call that answers
// any other request ID is stale.
type credRequest struct {
	id     string
	reason string
}

// credOKLocked reports whether the credential counts for advice now.
func (c *Client) credOKLocked(now time.Time) bool {
	return c.cred.set && c.cred.counts && now.Before(c.cred.expires)
}

// requestCredentialLocked raises ActionCredential with a new request ID. It
// supersedes any earlier request: an answer to that one is stale.
func (c *Client) requestCredentialLocked(reason string) {
	c.nextReq++
	c.pending = &credRequest{id: "r" + strconv.Itoa(c.nextReq), reason: reason}
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionCredential })
	c.addActionLocked(Action{Kind: ActionCredential, RequestID: c.pending.id, Reason: reason, NodeKey: c.pubKeyLocked()})
}

// clearRequestLocked withdraws the outstanding request.
func (c *Client) clearRequestLocked() {
	c.pending = nil
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionCredential })
}

// demandCredentialLocked asks for a credential when demand needs coordination
// and the Client holds none and has none outstanding or refused.
func (c *Client) demandCredentialLocked() {
	if !c.host.Available || c.cred.counts || c.pending != nil || c.refused != "" {
		return
	}
	reason := "missing"
	if c.cred.set {
		reason = "renew"
	}
	c.requestCredentialLocked(reason)
}

// answerLocked checks that requestID is the outstanding request. A request
// that was superseded, withdrawn or never made is stale.
func (c *Client) answerLocked(requestID string) error {
	if c.closed {
		return ErrClosed
	}
	if c.pending == nil || c.pending.id != requestID {
		return ErrStale
	}
	return nil
}

// SetCredential installs the coordination credential that answers requestID:
// the headers coordination and signaling send, valid until expires. It returns
// ErrStale when the request was superseded. Coordination starts or resumes at
// once; a credential that renews a running one takes effect on the next request.
func (c *Client) SetCredential(requestID string, h http.Header, expires time.Time) error {
	c.mu.Lock()
	if err := c.answerLocked(requestID); err != nil {
		c.mu.Unlock()
		return err
	}
	now := c.now()
	if !expires.After(now) {
		c.mu.Unlock()
		return fmt.Errorf("%w: the credential has already expired", ErrInvalid)
	}
	c.cred = credential{set: true, headers: h.Clone(), expires: expires, renewAt: now.Add(expires.Sub(now) / 2), valid: true, counts: true}
	c.clearRequestLocked()
	c.settleLocked()
	c.mu.Unlock()
	c.ensureCoordination()
	return nil
}

// RefuseCredential answers requestID with a refusal: advice stays regular, with
// reason, until SetHost or SetStrict changes. It returns ErrStale when the
// request was superseded.
func (c *Client) RefuseCredential(requestID, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.answerLocked(requestID); err != nil {
		return err
	}
	if reason == "" {
		reason = "refused"
	}
	c.refused = reason
	c.clearRequestLocked()
	c.settleLocked()
	return nil
}

// RotateKey answers requestID by making a new node key. The credential bound to
// the old key stops counting and ActionCredential "key_rotated" is raised for
// the new one. The engine restarts with the new key. It returns ErrStale when the
// request was superseded.
func (c *Client) RotateKey(requestID string) error {
	c.mu.Lock()
	if err := c.answerLocked(requestID); err != nil {
		c.mu.Unlock()
		return err
	}
	_, _ = rand.Read(c.priv[:])
	c.key = engine.NodePrivateFromBytes(c.priv)
	c.cred.valid, c.cred.counts = false, false
	c.refused = ""
	c.cancelCoordLocked()
	c.requestCredentialLocked("key_rotated")
	c.settleLocked()
	c.mu.Unlock()
	c.warm.Restart()
	return nil
}

// headers supplies every header of every coordination request.
func (c *Client) headers(ctx context.Context) (http.Header, error) {
	h, _, err := c.headersGen(ctx)
	return h, err
}

// headersGen supplies the headers of a signaling request with the coordination
// generation they were read under. The request's status carries that
// generation back, so a status from before a new credential or host changes
// nothing.
func (c *Client) headersGen(context.Context) (http.Header, int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cred.set || !c.cred.valid {
		return nil, c.coord.gen, engine.ErrNoCredential
	}
	return c.cred.headers.Clone(), c.coord.gen, nil
}

// renewLocked raises a renewal request at half of the credential's life, unless
// the app refused one: the refusal holds until SetHost or SetStrict clears it.
func (c *Client) renewLocked(now time.Time) {
	if c.cred.set && c.cred.valid && c.pending == nil && c.refused == "" && c.host.Available && !now.Before(c.cred.renewAt) {
		c.requestCredentialLocked("renew")
	}
}
