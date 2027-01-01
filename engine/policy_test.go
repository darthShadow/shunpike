package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func checkCommonPolicy(t *testing.T, c *quic.Config) {
	t.Helper()
	if c.CongestionControl != quic.CongestionControlBBRv3 || quic.CongestionControlName(c) != "bbr3" || !c.BBRNoLowerBounds || c.BBRLossThresholdPercent != quic.BBRLossThresholdAutomatic || !c.PMTUBlackHoleDetection || !c.ScaledStreamGapLimit || c.InitialPacketSize != 1200 || c.HandshakeIdleTimeout != 20*time.Second || c.MaxIdleTimeout != 10*time.Second {
		t.Fatalf("unexpected policy: %+v", c)
	}
}

func TestDialPolicyMatchesMeasuredArm(t *testing.T) {
	p := DefaultDialPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Loss != LossAutomatic || p.KeepAlive != 3*time.Second || p.IdleTimeout != 10*time.Second || !p.BlockReceiveQueue || p.Datagrams || p.QlogDir != "" {
		t.Fatalf("dial policy loss/keepalive/idle/queue/datagrams/qlog: %+v", p)
	}
	c := p.quicConfig(true)
	checkCommonPolicy(t, c)
	if c.KeepAlivePeriod != 3*time.Second || !c.ACKDecimation || !c.BlockReceiveQueue || c.InitialStreamReceiveWindow != 4194304 || c.MaxStreamReceiveWindow != 134217728 || c.InitialConnectionReceiveWindow != 6291456 || c.MaxConnectionReceiveWindow != 201326592 {
		t.Fatalf("dial ACK/windows: %+v", c)
	}
}

func TestAcceptPolicyDefaults(t *testing.T) {
	p := DefaultAcceptPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Loss != LossAutomatic || p.KeepAlive != 0 || p.IdleTimeout != 10*time.Second || p.BlockReceiveQueue || p.Datagrams || p.QlogDir != "" {
		t.Fatalf("accept policy loss/keepalive/idle/queue/datagrams/qlog: %+v", p)
	}
	c := p.quicConfig(false)
	checkCommonPolicy(t, c)
	if c.KeepAlivePeriod != 0 || c.ACKDecimation || c.BlockReceiveQueue || c.InitialStreamReceiveWindow != 4194304 || c.MaxStreamReceiveWindow != 134217728 || c.InitialConnectionReceiveWindow != 6291456 || c.MaxConnectionReceiveWindow != 201326592 {
		t.Fatalf("accept ACK/windows: %+v", c)
	}
}

func TestLossProfiles(t *testing.T) {
	for _, row := range []struct {
		loss      LossProfile
		noLower   bool
		threshold uint8
	}{{"", true, quic.BBRLossThresholdAutomatic}, {LossAutomatic, true, quic.BBRLossThresholdAutomatic}, {LossBoth, true, 5}, {LossNoLowerBounds, true, 0}, {LossThreshold, false, 5}, {LossOff, false, 0}} {
		t.Run(string(row.loss), func(t *testing.T) {
			p := DefaultAcceptPolicy()
			p.Loss = row.loss
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			c := p.quicConfig(false)
			if c.BBRNoLowerBounds != row.noLower || c.BBRLossThresholdPercent != row.threshold {
				t.Fatalf("loss fields = %v/%v, want %v/%v", c.BBRNoLowerBounds, c.BBRLossThresholdPercent, row.noLower, row.threshold)
			}
		})
	}
	p := DefaultAcceptPolicy()
	p.Loss = "unknown"
	if err := p.Validate(); err == nil {
		t.Fatal("unknown loss profile accepted")
	}
}

func TestPolicyValidate(t *testing.T) {
	for _, row := range []struct {
		name             string
		initial, maximum uint64
		valid            bool
	}{
		{"defaults", 0, 0, true},
		{"initial_without_maximum", 512 << 10, 0, false},
		{"below_minimum", 512 << 10, 3 << 20, false},
		{"minimum", 512 << 10, 4 << 20, true},
		{"maximum", 512 << 10, 128 << 20, true},
		{"above_maximum", 512 << 10, 129 << 20, false},
		{"missing_initial", 0, 128 << 20, false},
		{"initial_above_maximum", (128 << 20) + 1, 128 << 20, false},
		{"initial_equals_maximum", 128 << 20, 128 << 20, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := DefaultAcceptPolicy()
			p.InitialStreamReceiveWindow, p.MaxStreamReceiveWindow = row.initial, row.maximum
			if err := p.Validate(); (err == nil) != row.valid {
				t.Fatalf("Validate() = %v, valid=%v", err, row.valid)
			}
		})
	}
}

func TestPolicyValidateTimeouts(t *testing.T) {
	for _, row := range []struct {
		name            string
		keepAlive, idle time.Duration
		valid           bool
	}{
		{"no_keepalive", 0, 10 * time.Second, true},
		{"keepalive_below_idle", 3 * time.Second, 10 * time.Second, true},
		{"keepalive_equals_idle", 10 * time.Second, 10 * time.Second, false},
		{"keepalive_above_idle", 11 * time.Second, 10 * time.Second, false},
		{"negative_keepalive", -time.Second, 10 * time.Second, false},
		{"zero_idle", 0, 0, false},
		{"negative_idle", 0, -time.Second, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := DefaultAcceptPolicy()
			p.KeepAlive, p.IdleTimeout = row.keepAlive, row.idle
			if err := p.Validate(); (err == nil) != row.valid {
				t.Fatalf("Validate() = %v, valid=%v", err, row.valid)
			}
		})
	}
}

func TestPolicyTimeoutsReachQUICConfig(t *testing.T) {
	p := DefaultAcceptPolicy()
	p.KeepAlive, p.IdleTimeout, p.Datagrams = 2*time.Second, 7*time.Second, true
	c := p.quicConfig(false)
	if c.KeepAlivePeriod != 2*time.Second || c.MaxIdleTimeout != 7*time.Second || !c.EnableDatagrams {
		t.Fatalf("keepalive/idle/datagrams = %v/%v/%v", c.KeepAlivePeriod, c.MaxIdleTimeout, c.EnableDatagrams)
	}
}

func TestReceiveWindowsFromPolicy(t *testing.T) {
	for _, row := range []struct{ initial, maximum uint64 }{{4 << 20, 128 << 20}, {0, 0}} {
		p := DefaultAcceptPolicy()
		p.InitialStreamReceiveWindow, p.MaxStreamReceiveWindow = row.initial, row.maximum
		c := p.quicConfig(false)
		if c.InitialStreamReceiveWindow != row.initial || c.MaxStreamReceiveWindow != row.maximum || c.InitialConnectionReceiveWindow != row.initial*3/2 || c.MaxConnectionReceiveWindow != row.maximum*3/2 {
			t.Fatalf("windows for %d/%d: %+v", row.initial, row.maximum, c)
		}
	}
}

// TestBlockReceiveQueueRule proves quic-go sees BlockReceiveQueue only for a
// dial on an engine without Serve.
func TestBlockReceiveQueueRule(t *testing.T) {
	for _, row := range []struct {
		serving, policyFlag, want bool
	}{
		{serving: false, policyFlag: false, want: false},
		{serving: false, policyFlag: true, want: true},
		{serving: true, policyFlag: false, want: false},
		{serving: true, policyFlag: true, want: false},
	} {
		p := DefaultDialPolicy()
		p.BlockReceiveQueue = row.policyFlag
		if got := p.quicConfig(!row.serving).BlockReceiveQueue; got != row.want {
			t.Errorf("serving=%v policy.BlockReceiveQueue=%v: config BlockReceiveQueue = %v, want %v", row.serving, row.policyFlag, got, row.want)
		}
	}
}

func TestPolicyQlogDirWritesOneFilePerConnection(t *testing.T) {
	// A qlog directory in the environment must not trace an engine whose
	// Policy sets none.
	t.Setenv("QLOGDIR", t.TempDir())
	if c := DefaultDialPolicy().quicConfig(true); c.Tracer != nil {
		t.Fatal("tracer set without QlogDir")
	}

	dir := filepath.Join(t.TempDir(), "nested", "qlog")
	p := DefaultDialPolicy()
	p.QlogDir = dir
	c := p.quicConfig(true)
	if c.Tracer == nil {
		t.Fatal("no tracer with QlogDir set")
	}
	for _, row := range []struct {
		id       []byte
		isClient bool
		file     string
	}{
		{[]byte{0xab, 0xcd, 0xef, 0x01}, true, "abcdef01_client.sqlog"},
		{[]byte{0x01, 0x02, 0x03, 0x04}, false, "01020304_server.sqlog"},
	} {
		trace := c.Tracer(context.Background(), row.isClient, quic.ConnectionIDFromBytes(row.id))
		if trace == nil {
			t.Fatalf("no trace for %s", row.file)
		}
		// Closing the only producer flushes and closes the file.
		if err := trace.AddProducer().Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, row.file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(data, []byte{0x1e, '{'}) || !bytes.Contains(data, []byte(`"urn:ietf:params:qlog:file:sequential"`)) {
			t.Fatalf("%s is not a qlog sequence: %q", row.file, data)
		}
	}
}
