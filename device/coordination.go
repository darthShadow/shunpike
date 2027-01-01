package device

import (
	"context"
	"log/slog"
	"net/url"
	"slices"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

// coordState is the Client's coordination run. A result or status changes
// nothing if its run ended, or if it is outside 2xx and has an old generation.
type coordState struct {
	// gen is what a request reads with its headers and its status brings back.
	// A new credential and the end of a run each advance it. A run lives on
	// through a new credential: since is gen as the current run started, so a
	// lower one belongs to an ended run.
	gen, since int64
	cancel     context.CancelFunc
	running    bool
	ok         bool // the first registration and netmap of this run succeeded
	sess       session
	up         session // the engine whose coordination has succeeded once; its UDP watch has started
	stopped    bool    // a status in Host.StopOn stopped it; the next SetHost or RefreshHost restarts it
	retryAfter time.Duration
	// The latest request of the kind failed. Either mark stops the search's
	// evidence until a request of its kind succeeds.
	registerFailed, netmapFailed bool
}

const (
	coordRetryFirst = time.Second
	coordRetryMax   = 30 * time.Second
	coordRetryCap   = time.Minute
)

// coordBackoff is the wait after the attempt-th failed first registration: one
// second, doubling up to thirty, and never less than the service's Retry-After
// (capped at a minute), as coordclient waits after a failed netmap request.
func coordBackoff(attempt int, retryAfter time.Duration) time.Duration {
	wait := coordRetryMax
	if attempt < 6 {
		wait = min(coordRetryFirst<<(attempt-1), coordRetryMax)
	}
	return max(wait, min(retryAfter, coordRetryCap))
}

// cancelCoordLocked ends the current coordination run: later statuses from it
// change nothing.
//
// +checklocks:c.mu
func (c *Client) cancelCoordLocked() {
	if c.coord.cancel != nil {
		c.coord.cancel()
		c.coord.cancel = nil
	}
	c.coord.running, c.coord.ok = false, false
	c.coord.registerFailed, c.coord.netmapFailed = false, false
	c.coord.gen++
	c.coord.since = c.coord.gen
}

// startCoordLocked starts a new coordination run for sess when the Client can
// run it: an available host, a credential coordination may present,
// and no refusal that stopped it.
//
// +checklocks:c.mu
func (c *Client) startCoordLocked(sess session) {
	c.cancelCoordLocked()
	c.coord.sess = sess
	if c.closed || !c.host.Available || !c.cred.set || !c.cred.valid || c.coord.stopped {
		return
	}
	run := c.coord.since
	ctx, cancel := context.WithCancel(context.Background())
	c.coord.cancel, c.coord.running, c.coord.retryAfter = cancel, true, 0
	host := ""
	if u, err := url.Parse(c.host.CoordinationURL); err == nil {
		host = u.Hostname()
	}
	opts := coordclient.Options{
		BaseURL:       c.host.CoordinationURL,
		TLSConfig:     c.tlsFor(host),
		TaggedHeaders: c.headersGen,
		Logger:        c.log,
		Result:        func(r coordclient.Result) { c.onCoordResult(run, r) },
	}
	c.wg.Go(func() { c.coordLoop(ctx, run, sess, opts) })
}

// coordLoop runs coordination until ctx ends. coordclient.Run returns once the
// first registration and netmap succeed and keeps its workers until ctx ends;
// when the first attempt fails it returns the error, and the loop tries again
// after a back-off. A new host cancels the run and starts a new one with no
// wait, as does a credential that arrives when none is running; a renewal
// leaves the run as it is.
func (c *Client) coordLoop(ctx context.Context, run int64, sess session, opts coordclient.Options) {
	for attempt := 1; ctx.Err() == nil; attempt++ {
		err := sess.Coordinate(ctx, opts)
		if err == nil {
			c.mu.Lock()
			if c.coord.since == run {
				c.coord.ok = true
				if c.coord.up != sess {
					c.coord.up = sess
					c.watchReadyLocked(sess)
				}
				// The search's evidence clock starts now, not at the next tick.
				c.settleLocked()
			}
			c.mu.Unlock()
			<-ctx.Done()
			break
		}
		if ctx.Err() != nil {
			break
		}
		c.mu.Lock()
		// The run can be replaced after ctx was read. retryAfter then belongs to
		// its successor.
		if c.coord.since != run {
			c.mu.Unlock()
			break
		}
		wait := coordBackoff(attempt, c.coord.retryAfter)
		c.coord.retryAfter = 0
		c.mu.Unlock()
		c.log.Warn("coordination did not start", "error", err, "wait", wait)
		if !c.sleep(ctx, wait) {
			break
		}
	}
	c.mu.Lock()
	if c.coord.since == run {
		c.coord.running = false
		c.settleLocked()
	}
	c.mu.Unlock()
}

// ensureCoordination starts coordination when it is not running for the current
// engine. It is how a new credential, or a host that a refusal had stopped,
// resumes coordination at once.
func (c *Client) ensureCoordination() {
	c.mu.Lock()
	sess, ok := c.warm.Session()
	if ok && (!c.coord.running || c.coord.sess != sess) {
		c.startCoordLocked(sess)
	}
	c.settleLocked()
	c.mu.Unlock()
}

// onCoordResult handles one finished coordination request of a run, which gen
// names: any generation of that run. It marks the request's kind as failed or
// working, and applies a status outside 2xx. A request that got no answer has
// no status to apply, and a status outside 2xx of a request whose credential has
// been replaced since changes nothing.
func (c *Client) onCoordResult(gen int64, r coordclient.Result) {
	bad := r.Code != 0 && (r.Code < 200 || r.Code > 299)
	c.mu.Lock()
	// An untagged result is taken as carrying the credential in use.
	replaced := bad && r.Tag != 0 && r.Tag != c.coord.gen
	if !c.closed && gen >= c.coord.since && !replaced {
		switch r.Op {
		case "register":
			c.coord.registerFailed = r.Err != nil
		case "netmap":
			c.coord.netmapFailed = r.Err != nil
		}
		if bad {
			c.coordStatusLocked(r.Op, r.Code, r.RetryAfter)
		}
	}
	c.settleLocked()
	c.mu.Unlock()
}

// onCoordStatus handles a signaling request answered outside 2xx. gen is what
// the request read with its headers: a status from before a new credential or
// the end of a run changes nothing.
func (c *Client) onCoordStatus(gen int64, op string, code int, retryAfter time.Duration) {
	c.mu.Lock()
	if gen == c.coord.gen {
		c.coordStatusLocked(op, code, retryAfter)
	}
	c.settleLocked()
	c.mu.Unlock()
}

// coordStatusLocked applies one status of the current run. A 401 is
// HTTP's own meaning: the credential is no good, so coordination stops and a
// new one is requested, unless an enrollment back-off holds the request. A
// status the host listed in StopOn stops coordination and raises ActionRefused.
// Every other status leaves coordclient's back-off to run.
//
// +checklocks:c.mu
func (c *Client) coordStatusLocked(op string, code int, retryAfter time.Duration) {
	if c.closed {
		return
	}
	// A status outside 2xx breaks the search's evidence: coord.ok stays true after
	// the first netmap even when later requests fail, so the clock is reset here.
	// A failed coordination request also keeps it stopped through its mark;
	// signaling reports no success, so its clock restarts at the next settle.
	c.search.evidence = time.Time{}
	switch {
	case code == 401:
		c.cred.valid, c.cred.counts = false, false
		c.cancelCoordLocked()
		// The credential stops counting at once. While an enrollment back-off holds,
		// the request waits for it: the tick raises it when the floor ends and demand
		// lasts, as it does after any reset.
		if (c.pending == nil || c.pending.reason == "renew") && !c.enroll.waiting(c.now()) {
			c.requestCredentialLocked("invalid_token")
		}
	case slices.Contains(c.host.StopOn, code):
		c.coord.stopped = true
		c.cancelCoordLocked()
		c.dropActionsLocked(func(a Action) bool { return a.Kind == ActionRefused })
		c.addActionLocked(Action{Kind: ActionRefused, Op: op, Status: code})
	default:
		c.coord.retryAfter = retryAfter
	}
}

// watchReadyLocked looks for a network that blocks UDP. It starts when the
// engine's coordination first succeeds, and runs once per engine. When the
// engine is not ready within UDPProbeDelay of that moment, a STUN probe that
// gets no reply writes udp_blocked and keeps the engine off until the fact
// expires. A probe is never run when the engine became ready.
//
// +checklocks:c.mu
func (c *Client) watchReadyLocked(sess session) {
	if c.closed {
		return
	}
	key, stun, epoch := c.host.NodeKey, slices.Clone(c.host.STUNServers), c.state.Epoch()
	c.wg.Add(1)
	base, stopBase := context.WithCancel(context.Background())
	ctx, cancel := c.budget(base, policy.UDPProbeDelay)
	go func() {
		defer c.wg.Done()
		defer stopBase()
		defer cancel()
		go func() {
			select {
			case <-c.stop:
				stopBase()
			case <-base.Done():
			}
		}()
		if err := sess.Ready(ctx, key); err == nil || len(stun) == 0 || ctx.Err() == nil {
			return
		}
		// stillBlocked reports whether the engine this watch began on still runs,
		// on the same network, without a direct path.
		stillBlocked := func() bool {
			current, ok := c.warm.Session()
			return !c.closed && ok && current == sess && c.state.Epoch() == epoch && !c.pathDirectLocked()
		}
		c.mu.Lock()
		live := c.coord.ok && stillBlocked()
		c.mu.Unlock()
		if !live {
			return
		}
		pctx, pcancel := context.WithTimeout(base, 2*policy.UDPProbeDelay)
		defer pcancel()
		if !c.probe(pctx, c.log, stun) {
			return
		}
		c.mu.Lock()
		if !stillBlocked() {
			c.mu.Unlock()
			return
		}
		now := c.now()
		wrote := c.state.Note(epoch, policy.UDPBlocked, now)
		if wrote {
			c.warm.MarkBlocked(now.Add(policy.UDPBlockedExpiry))
		}
		c.settleLocked()
		c.mu.Unlock()
		if wrote {
			c.warm.Reconcile()
		}
	}()
}

// probeBlocked reports whether none of the STUN servers answered.
func probeBlocked(ctx context.Context, log *slog.Logger, servers []string) bool {
	rep, err := engine.ProbeNAT(ctx, log, servers)
	return err == nil && !rep.UDP
}
