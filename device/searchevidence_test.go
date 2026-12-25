package device

// The path_not_found memo needs a full PathSearchBound of continuous evidence on
// this host: a counting credential and working coordination, watched without a
// break. Each case here is a break that no tick sees, because the call that
// carries it lands between two ticks and the next settle comes from a caller.

import (
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/darthShadow/shunpike/device/internal/policy"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

// newEvidenceRig is a Client in a bubble whose search began with a credential of
// the given life and working coordination at the start.
func newEvidenceRig(t *testing.T, life time.Duration) *rig {
	t.Helper()
	r := newSearchRig(t)
	r.c.NoteIntent(IntentCommitted)
	r.setTicket(r.find(ActionCredential)[0].RequestID, life)
	r.session(1).answerCoordination()
	synctest.Wait()
	return r
}

// setTicket answers the credential request id with a ticket that lives for life.
func (r *rig) setTicket(id string, life time.Duration) {
	r.t.Helper()
	if err := r.c.SetCredential(id, http.Header{"X-Token": {"t"}}, r.now().Add(life)); err != nil {
		r.t.Fatal(err)
	}
}

// skip moves the rig's clock and the bubble's by d with no tick, as a Client
// whose tick has not run since sees time pass.
func (r *rig) skip(d time.Duration) {
	r.nowNs.Add(int64(d))
	time.Sleep(d)
	synctest.Wait()
}

// A host identity change ends the search: evidence from the old host does not
// write the memo for the new one, even when the change lands after the bound has
// passed and before the next tick.
func TestAHostIdentityChangeEndsTheEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newEvidenceRig(t, time.Hour)
		r.step(7900 * time.Millisecond)
		r.skip(150 * time.Millisecond)
		h := testHost()
		h.NodeKey[0] = 2
		if err := r.c.RefreshHost(h); err != nil {
			t.Fatal(err)
		}
		r.wantReason(policy.ReasonPathUnconfirmed)
	})
}

// A suspend gap ends the search whichever call settles first: a Status call
// before the first tick of the resumed Client does not count the gap as evidence.
func TestASuspendGapSeenByAStatusCallEndsTheEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newEvidenceRig(t, time.Hour)
		r.step(2 * time.Second)
		r.skip(7 * time.Second)
		_ = r.c.Status()
		r.c.tick(r.now())
		r.wantReason(policy.ReasonPathUnconfirmed)
	})
}

// A ticket that expired before its renewal landed breaks the evidence, though no
// tick saw it lapse: the bound counts from the renewal.
func TestARenewalAfterExpiryRestartsTheEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newEvidenceRig(t, 7950*time.Millisecond)
		r.step(7900 * time.Millisecond)
		renew := r.find(ActionCredential)
		if len(renew) != 1 {
			t.Fatalf("credential requests = %+v, want the renewal", r.c.Status().Actions)
		}
		r.skip(150 * time.Millisecond)
		r.setTicket(renew[0].RequestID, time.Hour)
		r.wantReason(policy.ReasonPathUnconfirmed)
		r.step(policy.PathSearchBound)
		r.wantReason(policy.ReasonPathNotFound)
	})
}

// A coordination request that fails stops the evidence: no memo forms while it
// stands failed, and a full bound counts from the next success of its kind.
func TestAFailedRequestStopsTheEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newEvidenceRig(t, time.Hour)
		r.c.SetKeepWarm(true)
		r.step(2 * time.Second)
		result := r.session(1).lastOpts().Result
		result(coordclient.Result{Op: "netmap", Err: errors.New("no answer")})
		r.step(2 * policy.PathSearchBound)
		r.wantReason(policy.ReasonPathUnconfirmed)
		result(coordclient.Result{Op: "register", Code: http.StatusNoContent})
		r.step(policy.PathSearchBound)
		r.wantReason(policy.ReasonPathUnconfirmed)
		result(coordclient.Result{Op: "netmap", Code: http.StatusOK})
		r.step(policy.PathSearchBound - time.Second)
		r.wantReason(policy.ReasonPathUnconfirmed)
		r.step(time.Second)
		r.wantReason(policy.ReasonPathNotFound)
	})
}
