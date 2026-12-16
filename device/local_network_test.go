package device

import (
	"slices"
	"testing"
)

// A denial the engine reports is a Status fact, seen on the next tick, and
// nothing else: advice stays direct, because the host's public candidates
// still carry the path.
func TestLocalNetworkDenialIsAStatusFactAndChangesNoAdvice(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	before := r.c.Status()
	if hasFact(before, FactLocalNetworkDenied) {
		t.Fatalf("the fact is present with no denial: %v", before.Facts)
	}
	r.session(1).denyLocalNetwork()
	r.advance(tickEvery)
	st := r.c.Status()
	if !hasFact(st, FactLocalNetworkDenied) || FactLocalNetworkDenied != "local_network_denied" {
		t.Fatalf("facts = %v, want local_network_denied", st.Facts)
	}
	if st.Generation <= before.Generation {
		t.Fatalf("generation stayed %d: a waiter would not wake", st.Generation)
	}
	if st.Advice != "direct" || st.AdviceReason != "" || hasFact(st, "udp_blocked") {
		t.Fatalf("a denial changed the advice: advice %q reason %q facts %v", st.Advice, st.AdviceReason, st.Facts)
	}
	if !slices.IsSorted(st.Facts) {
		t.Fatalf("facts are not sorted: %v", st.Facts)
	}
}
