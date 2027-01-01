package device

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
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

// enrollBackoff is the wait after an enrollment the app could not answer.
type enrollBackoff struct {
	until  time.Time // no request is raised before it
	last   time.Time // when the last deferral was answered
	defers int       // deferrals in a row; each doubles the wait
	retry  bool      // a deferral still waits for its new request
}

// reset ends the doubling and any wait beyond policy.EnrollRetryMin after the
// last deferral, the least a server's Retry-After asks for; it never moves the
// next request earlier than that. A deferral that still waits for its new
// request keeps waiting for it, so the first tick after the floor raises it.
func (b *enrollBackoff) reset() {
	b.defers = 0
	if b.last.IsZero() {
		b.until = time.Time{}
		return
	}
	b.until = b.last.Add(policy.EnrollRetryMin)
}

// waiting reports whether the back-off holds at now.
func (b enrollBackoff) waiting(now time.Time) bool { return now.Before(b.until) }

// enrollWait is the back-off after the n-th deferral in a row.
func enrollWait(n int) time.Duration {
	if n > 8 {
		return policy.EnrollRetryMax
	}
	return min(policy.EnrollRetryMin<<(n-1), policy.EnrollRetryMax)
}

// credOKLocked reports whether the credential counts for advice now.
//
// +checklocks:c.mu
func (c *Client) credOKLocked(now time.Time) bool {
	return c.cred.set && c.cred.counts && now.Before(c.cred.expires)
}

// requestCredentialLocked raises ActionCredential with a new request ID. It
// supersedes any earlier request: an answer to that one is stale.
//
// +checklocks:c.mu
func (c *Client) requestCredentialLocked(reason string) {
	c.nextReq++
	c.pending = &credRequest{id: "r" + strconv.Itoa(c.nextReq), reason: reason}
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionCredential })
	c.addActionLocked(Action{Kind: ActionCredential, RequestID: c.pending.id, Reason: reason, NodeKey: c.pubKeyLocked()})
}

// clearRequestLocked withdraws the outstanding request.
//
// +checklocks:c.mu
func (c *Client) clearRequestLocked() {
	c.pending = nil
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionCredential })
}

// demandCredentialLocked asks for a credential when demand needs coordination
// and none counts now, and none is outstanding or refused. It asks for nothing
// while an enrollment back-off holds.
//
// +checklocks:c.mu
func (c *Client) demandCredentialLocked() {
	now := c.now()
	if !c.host.Available || c.credOKLocked(now) || c.pending != nil || c.refused != "" || c.enroll.waiting(now) {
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
//
// +checklocks:c.mu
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
// ErrStale when the request was superseded. It ends a credential refusal.
// Coordination starts or resumes at once; a credential that renews a running
// one takes effect on the next request.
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
	if !c.credOKLocked(now) {
		// A ticket that lapsed ends the evidence, even when no settle saw it lapse
		// before this renewal.
		c.search.evidence = time.Time{}
	}
	c.cred = credential{set: true, headers: h.Clone(), expires: expires, renewAt: now.Add(expires.Sub(now) / 2), valid: true, counts: true}
	c.coord.gen++       // a status of a request that carried the replaced one changes nothing
	c.refused = ""      // a credential the app made is no longer refused
	c.enroll.defers = 0 // an enrollment that succeeded ends the run of deferrals
	c.clearRequestLocked()
	c.settleLocked()
	c.mu.Unlock()
	c.ensureCoordination()
	return nil
}

// RefuseCredential answers requestID with a refusal: the held credential stops
// counting for advice, though coordination may present it until it expires,
// and advice stays regular, with reason, until SetHost, a RefreshHost that
// changes the host's identity or availability, SetStrict, RetryEnrollment or
// SetCredential. It returns ErrStale when the request was superseded.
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
	c.cred.counts = false
	c.clearRequestLocked()
	c.settleLocked()
	return nil
}

// DeferCredential answers requestID when the app could not enroll: it retires
// the request and starts a back-off of policy.EnrollRetryMin, doubling with each
// deferral in a row up to policy.EnrollRetryMax. While it holds, no demand and
// no renewal raises a new request. When it ends, the next tick raises one with a
// new ID if demand still needs a credential, or renewal is due. A credential the
// Client already holds stays valid. SetCredential ends the doubling; SetHost,
// RefreshHost on a changed host, SetStrict, RetryEnrollment and a new route
// epoch end the doubling and the wait, but the next request waits at least
// policy.EnrollRetryMin after this deferral. It returns ErrStale when the
// request was superseded or already answered.
func (c *Client) DeferCredential(requestID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.answerLocked(requestID); err != nil {
		return err
	}
	c.enroll.defers++
	c.enroll.last = c.now()
	c.enroll.until = c.enroll.last.Add(enrollWait(c.enroll.defers))
	c.enroll.retry = true
	c.clearRequestLocked()
	c.settleLocked()
	return nil
}

// RetryEnrollment ends a credential refusal and the enrollment back-off's
// doubling, for an act the user started: the next demand asks for a credential.
// The next request still waits until policy.EnrollRetryMin after the last
// deferral, the least a server's Retry-After asks for. Never call it from a
// timer. It does nothing after Close.
func (c *Client) RetryEnrollment() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.refused = ""
	c.enroll.reset()
	c.settleLocked()
}

// retryEnrollLocked raises the request a deferral waits for, once its back-off
// has ended and demand still needs a credential. A renewal is raised by
// renewLocked when it is due.
//
// +checklocks:c.mu
func (c *Client) retryEnrollLocked(now time.Time) {
	if !c.enroll.retry || c.enroll.waiting(now) {
		return
	}
	c.enroll.retry = false
	if c.warm.Wants() {
		c.demandCredentialLocked()
	}
}

// RotateKey answers requestID by making a new node key. The credential bound to
// the old key stops counting and ActionCredential "key_rotated" is raised for
// the new one. The engine restarts with the new key. Save the bytes returned by
// NodeKey before enrolling the new key from that action, or a restart will lose
// it. It returns ErrStale when the request was superseded.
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
	// Marked here, so that a credential that arrives before the restart does not
	// start coordination on the engine that holds the old key.
	c.warm.MarkStale()
	c.requestCredentialLocked("key_rotated")
	c.settleLocked()
	c.mu.Unlock()
	c.warm.Reconcile()
	return nil
}

// headersGen supplies the headers of a coordination request with the
// coordination generation they were read under. The request's status carries that
// generation back, so a status from before a new credential or host changes
// nothing.
func (c *Client) headersGen(context.Context) (http.Header, int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.headersLocked()
}

// engineHeaders is headersGen for the engine launched for host with the node key
// priv. Once the Client has another host identity or key, that engine gets no
// credential: it would present one that is not meant for it, and the answer would
// count against the Client's current run. A new credential for the same host and
// key reaches it.
func (c *Client) engineHeaders(host Host, priv [32]byte) func(context.Context) (http.Header, int64, error) {
	return func(context.Context) (http.Header, int64, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !sameIdentity(c.host, host) || c.priv != priv {
			return nil, c.coord.gen, engine.ErrNoCredential
		}
		return c.headersLocked()
	}
}

// +checklocks:c.mu
func (c *Client) headersLocked() (http.Header, int64, error) {
	if !c.cred.set || !c.cred.valid {
		return nil, c.coord.gen, engine.ErrNoCredential
	}
	return c.cred.headers.Clone(), c.coord.gen, nil
}

// renewLocked raises a renewal request at half of the credential's life, unless
// the app refused one: the refusal holds until SetHost, a RefreshHost that
// changes the host's identity or availability, SetStrict, RetryEnrollment,
// RotateKey or SetCredential ends it. A back-off after a deferral holds it too.
//
// +checklocks:c.mu
func (c *Client) renewLocked(now time.Time) {
	if c.cred.set && c.cred.valid && c.pending == nil && c.refused == "" && c.host.Available && !c.enroll.waiting(now) && !now.Before(c.cred.renewAt) {
		c.requestCredentialLocked("renew")
	}
}
