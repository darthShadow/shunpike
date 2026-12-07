package engine

import (
	"testing"

	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"
)

func TestNilRelayedDataPolicyDenies(t *testing.T) {
	e, _ := confirmationEngine(0)
	opts := magicsock.Options{Logf: logger.Discard}
	e.configurePolicy(&opts)
	if opts.RelayedDataAllowed == nil || opts.RelayedDataAllowed(key.NewNode().Public()) {
		t.Fatal("nil policy permits relayed data")
	}
}
