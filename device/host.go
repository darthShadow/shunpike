package device

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"

	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/device/internal/warm"
)

// validateHost checks an available host's fields. A host that is not available
// carries nothing the Client reads.
func validateHost(h Host) error {
	if !h.Available {
		return nil
	}
	if err := httpsURL(h.Origin, true); err != nil {
		return fmt.Errorf("origin: %w", err)
	}
	if err := httpsURL(h.CoordinationURL, false); err != nil {
		return fmt.Errorf("coordination URL: %w", err)
	}
	if h.SpeedTestURL != "" {
		if err := underOrigin(h.SpeedTestURL, h.Origin); err != nil {
			return fmt.Errorf("speed test URL: %w", err)
		}
	}
	if h.NodeKey.IsZero() {
		return errors.New("node key is empty")
	}
	if digest, err := base64.StdEncoding.DecodeString(h.TLSPin); err != nil || len(digest) != sha256.Size {
		return errors.New("TLS pin is not a base64 SHA-256 digest")
	}
	for _, s := range h.STUNServers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			return errors.New("a STUN server is not host:port")
		}
	}
	if err := policyFor(h).Validate(); err != nil {
		return fmt.Errorf("knobs: %w", err)
	}
	return nil
}

// httpsURL checks that raw is an https URL with a host and no user information,
// query or fragment; an origin has no path either.
func httpsURL(raw string, origin bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("not an https URL without user information, query or fragment")
	}
	if origin && u.Path != "" && u.Path != "/" {
		return errors.New("an origin has no path")
	}
	return nil
}

// underOrigin checks that raw is an https URL with exactly origin's hostname and
// port. Requests for raw carry the app's credentials, so they go nowhere else.
// origin has passed httpsURL.
func underOrigin(raw, origin string) error {
	if err := httpsURL(raw, false); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	o, err := url.Parse(origin)
	if err != nil {
		return err
	}
	if u.Host != o.Host {
		return errors.New("not at the origin's hostname and port")
	}
	return nil
}

// sameIdentity reports whether two hosts need the same engine: same server,
// same key, same pin, same coordination service and STUN servers.
func sameIdentity(a, b Host) bool {
	return a.Available == b.Available && a.Origin == b.Origin && a.CoordinationURL == b.CoordinationURL &&
		a.NodeKey == b.NodeKey && a.TLSPin == b.TLSPin && slices.Equal(a.STUNServers, b.STUNServers)
}

func sameKnobs(a, b Host) bool {
	if (a.ACKDecimation == nil) != (b.ACKDecimation == nil) || (a.ACKDecimation != nil && *a.ACKDecimation != *b.ACKDecimation) {
		return false
	}
	return a.ReceiveWindowMiB == b.ReceiveWindowMiB
}

// SetHost describes the host. A new host identity starts a new engine
// generation and revokes every open route that was opened for another origin,
// node key or pin, since the route's requests would reach the new peer, and
// raises each revoked plan route's fallback or stop action (nothing for a
// one-shot probe); it also ends every stage made for another identity, so that
// stage's Activate returns ErrNotReady. It also clears udp_slow, keeping the
// route epoch and its other facts, and cancels every running speed test and
// automatic check. A changed SpeedTestURL cancels the automatic check.
// A changed knob applies to connections dialed from then on. Every call
// clears a credential refusal and an ActionRefused, ends the enrollment
// back-off's doubling (the next request waits at least policy.EnrollRetryMin
// after the last deferral) and restarts coordination that a refusal stopped. A
// changed identity or availability also ends path_not_found.
func (c *Client) SetHost(h Host) error { return c.setHost(h, false) }

// RefreshHost takes the host description again, as a refetch finds it. It does
// what SetHost does, except that while the host's identity and availability are
// unchanged a credential refusal and the enrollment back-off hold.
func (c *Client) RefreshHost(h Host) error { return c.setHost(h, true) }

// setHost is SetHost, and RefreshHost when refresh is set.
func (c *Client) setHost(h Host, refresh bool) error {
	if err := validateHost(h); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	h.STUNServers = slices.Clone(h.STUNServers)
	h.StopOn = slices.Clone(h.StopOn)
	if h.ACKDecimation != nil {
		v := *h.ACKDecimation
		h.ACKDecimation = &v
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	old := c.host
	c.host = h
	if !sameIdentity(old, h) {
		// The udp_slow fact, the memo and every running test belong to the old
		// host. The engine restarts after the settle below, so the search must not
		// carry the old host's evidence.
		c.state.Forget(policy.UDPSlow)
		c.state.ClearMiss()
		c.search = pathSearch{}
		c.cancelAllActiveLocked()
		c.invalidatePlaybackLocked()
	}
	// The automatic check asks a URL the app no longer names, or its Tester
	// belongs to the old host.
	if !sameIdentity(old, h) || old.SpeedTestURL != h.SpeedTestURL {
		c.dropAutoLocked()
	}
	if !refresh || !sameIdentity(old, h) {
		c.refused = ""
		c.enroll.reset()
	}
	c.coord.stopped = false
	c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionRefused })
	var fx effects
	var revoked []string // the warm keys of the routes revoked here
	for id, rt := range c.routes {
		if !h.Available || rt.origin != h.Origin || rt.key != h.NodeKey || rt.pin != h.TLSPin {
			delete(c.routes, id)
			c.satisfyRouteLocked(id)
			if !rt.oneShot {
				// The player lost its URL, so it needs the fallback or stop that any
				// other dead path raises.
				c.failLocked(rt.ref(), policy.SiteOpen, "no_path")
			}
			fx.add(func() { c.gw.Close(rt.ref()) })
			revoked = append(revoked, rt.warmKey)
		}
	}
	// Every revoked route leaves the gateway before the warm controller hears of
	// any: that may start the new host's engine, which must get none of their
	// requests.
	for _, key := range revoked {
		fx.add(func() { c.warm.Closed(key) })
	}
	// A stage made for another host identity would carry its requests to the new
	// peer, so it ends with the routes that the identity change revokes.
	for _, s := range c.stages {
		if !h.Available || s.origin != h.Origin || s.key != h.NodeKey || s.pin != h.TLSPin {
			c.discardStageLocked(s, &fx)
		}
	}
	// Marked here, so overlapping calls reach the controller in the order they
	// reached the host.
	c.warm.MarkEnabled(h.Available)
	switch {
	case !h.Available:
		c.cancelCoordLocked()
		fx.add(c.warm.Reconcile)
	case old.Available && !sameIdentity(old, h):
		// The engine and its coordination run are the old host's from here on: no
		// caller gets the engine, and no later status of the run acts.
		c.cancelCoordLocked()
		c.warm.MarkStale()
		fx.add(c.warm.Reconcile)
		fx.add(c.ensureCoordination)
	default:
		c.applyKnobsLocked()
		fx.add(c.warm.Reconcile)
		fx.add(c.ensureCoordination)
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
	return nil
}

// applyKnobsLocked gives the running engine's transport the current host's
// knobs when they differ from the ones it has. SetPolicy runs under c.mu, so the
// latest host's knobs are the ones that stay.
//
// +checklocks:c.mu
func (c *Client) applyKnobsLocked() {
	sess, ok := c.warm.Session()
	if !ok || !c.host.Available || sameKnobs(c.launched, c.host) {
		return
	}
	c.launched = c.host
	if err := sess.SetPolicy(policyFor(c.host)); err != nil {
		c.log.Warn("host knobs refused", "error", err)
	}
}

// SetStrict sets strict mode: never fall back, so failures raise ActionStop.
// A change is one transition: the current credential stops counting for
// advice, and ActionCredential ("policy_changed") is raised with a new request
// ID. Advice stays regular ("no_credential") until SetCredential answers that
// request; coordination keeps the old credential meanwhile, so the path stays warm.
// Within policy.EnrollRetryMin after a deferral the change supersedes the old
// request and raises none; the next tick raises one when the floor ends and
// demand still needs a credential.
func (c *Client) SetStrict(strict bool) {
	c.mu.Lock()
	if c.closed || c.strict == strict {
		c.mu.Unlock()
		return
	}
	c.strict = strict
	c.wakeLocked() // a probe's or reopen's wait ends on this even when Status stays as it was
	c.cred.counts = false
	c.refused = ""
	c.enroll.reset()
	if c.host.Available && !c.enroll.waiting(c.now()) {
		c.requestCredentialLocked("policy_changed")
	} else {
		c.clearRequestLocked()
	}
	c.settleLocked()
	c.mu.Unlock()
}

// SetLocalRoute says that the app's own nearer route is in use. While it is,
// advice stays regular (local_route) and no one-shot probe is served over the
// direct path: any open probe closes at once.
func (c *Client) SetLocalRoute(active bool) {
	c.mu.Lock()
	if c.closed || c.local == active {
		c.mu.Unlock()
		return
	}
	c.local = active
	c.wakeLocked() // a probe's or reopen's wait ends on this even when Status stays as it was
	var fx effects
	if active {
		for id, rt := range c.routes {
			if rt.oneShot {
				delete(c.routes, id)
				fx.add(func() {
					c.gw.Close(rt.ref())
					c.warm.Closed(rt.warmKey)
				})
			}
		}
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}

// NoteIntent tells the warm controller how soon the direct path is needed. A
// committed intent, and a likely one that warms the engine, ask for a
// credential when the Client holds none and could use one: the host is
// available, no Local route is active, no credential refusal holds and
// coordination was not stopped. A committed intent starts the engine under the
// same conditions, and when they begin to hold within its time limit. If they
// begin to hold only after the call, the start of the engine asks for the
// credential.
func (c *Client) NoteIntent(i Intent) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	var fx effects
	switch i {
	case IntentCommitted:
		if c.eligibleLocked() {
			c.demandCredentialLocked()
		}
		fx.add(c.warm.Committed)
	case IntentLikely:
		allow := c.passiveLocked()
		if allow && c.warm.Column() == warm.ColdMisses {
			c.demandCredentialLocked()
		}
		fx.add(func() { c.warm.Likely(allow) })
	}
	c.settleLocked()
	c.mu.Unlock()
	fx.run()
}
