package device

import (
	"testing"

	"github.com/darthShadow/shunpike/device/internal/policy"
)

// udp_slow was judged against one host, so a new host identity drops it. A
// SetHost that keeps the identity keeps it.
func TestHostChangeClearsUDPSlow(t *testing.T) {
	r := newRig(t, nil)
	r.ready()
	r.c.mu.Lock()
	r.c.state.Note(r.c.state.Epoch(), policy.UDPSlow, r.c.now())
	r.c.mu.Unlock()

	h := speedHost()
	h.ReceiveWindowMiB = 4 // a knob, not the identity
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	if !hasFact(r.c.Status(), "udp_slow") {
		t.Fatal("a SetHost that keeps the identity dropped udp_slow")
	}

	h.NodeKey[0] = 2
	if err := r.c.SetHost(h); err != nil {
		t.Fatal(err)
	}
	if hasFact(r.c.Status(), "udp_slow") {
		t.Fatalf("udp_slow outlived its host: %v", r.c.Status().Facts)
	}
}
