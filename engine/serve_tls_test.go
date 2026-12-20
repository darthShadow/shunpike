package engine

import (
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
)

// The listener reads the host's GetConfigForClient once, from its own clone: a
// hook the caller sets on its configuration after New is never called.
func TestServeTLSIgnoresHostHookChangedAfterNew(t *testing.T) {
	var original, replaced atomic.Int32
	var host *tls.Config
	rig := newRig(t, rigOpts{tls: func(tc *tls.Config) {
		host = tc
		tc.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			original.Add(1)
			return nil, nil
		}
	}})
	host.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		replaced.Add(1)
		return nil, errors.New("replaced hook called")
	}
	mustHandle(t, rig.host, echoProto, echoHandler)
	ctx := routerCtx(t)
	c, err := rig.dial(ctx, echoProto)
	if err != nil {
		t.Fatalf("Dial after the caller replaced its hook: %v", err)
	}
	if err := echoStream(ctx, c, "hello"); err != nil {
		t.Fatal(err)
	}
	if n := original.Load(); n == 0 {
		t.Error("the hook the engine was given was never called")
	}
	if n := replaced.Load(); n != 0 {
		t.Errorf("the replacement hook was called %d times, want 0", n)
	}
}
