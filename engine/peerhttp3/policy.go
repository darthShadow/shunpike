// Package peerhttp3 serves HTTP/3 over an engine's admitted peer graph.
package peerhttp3

import (
	"fmt"
	"time"

	"github.com/quic-go/quic-go"
)

// LossProfile selects LossBoth, LossNoLowerBounds, LossThreshold or LossOff.
// Unknown profiles are refused by Policy.Validate. The values are the strings
// the peer command's --loss flag takes.
type LossProfile string

// The values of LossProfile.
const (
	// LossBoth sets BBR's no-lower-bounds switch and its 5 percent loss threshold.
	LossBoth LossProfile = "both"
	// LossNoLowerBounds sets only BBR's no-lower-bounds switch.
	LossNoLowerBounds LossProfile = "no_lower"
	// LossThreshold sets only BBR's 5 percent loss threshold.
	LossThreshold LossProfile = "loss_thresh"
	// LossOff sets neither switch.
	LossOff LossProfile = "off"
)

// Policy selects QUIC loss handling and receive credit. A zero
// MaxStreamReceiveWindow retains default credit; otherwise
// InitialStreamReceiveWindow is positive and no greater than
// MaxStreamReceiveWindow. Connection credit is 1.5 times stream credit.
// BlockReceiveQueue makes the Transport's receive loop wait while a
// connection's queue of unprocessed packets is full, so the kernel socket
// buffer holds the packets instead of the queue dropping them. A client sets
// it; a server must not, because one stalled connection would pause every
// connection on its Transport.
type Policy struct {
	Loss                                               LossProfile
	InitialStreamReceiveWindow, MaxStreamReceiveWindow uint64
	ACKDecimation                                      bool
	ScaledStreamGapLimit                               bool
	BlockReceiveQueue                                  bool
}

// DefaultClientPolicy returns BBRv3 with both loss switches, ACK decimation,
// scaled gaps, a receive queue that waits when full and stream credit growing
// from 4 MiB to 128 MiB.
func DefaultClientPolicy() Policy {
	return Policy{Loss: LossBoth, InitialStreamReceiveWindow: 4 << 20, MaxStreamReceiveWindow: 128 << 20, ACKDecimation: true, ScaledStreamGapLimit: true, BlockReceiveQueue: true}
}

// DefaultServerPolicy returns both loss switches and scaled gaps, default
// receive credit and no ACK decimation.
func DefaultServerPolicy() Policy { return Policy{Loss: LossBoth, ScaledStreamGapLimit: true} }

// Validate refuses unknown loss profiles, maximum credit outside 4-128 MiB
// (except zero), and initial credit inconsistent with the maximum.
func (p Policy) Validate() error {
	switch p.Loss {
	case LossBoth, LossNoLowerBounds, LossThreshold, LossOff:
	default:
		return fmt.Errorf("unknown loss profile %q", p.Loss)
	}
	if p.MaxStreamReceiveWindow != 0 && (p.MaxStreamReceiveWindow < 4<<20 || p.MaxStreamReceiveWindow > 128<<20) {
		return fmt.Errorf("stream window must be zero or 4-128 MiB")
	}
	if p.MaxStreamReceiveWindow == 0 && p.InitialStreamReceiveWindow != 0 {
		return fmt.Errorf("initial window requires a maximum")
	}
	if p.MaxStreamReceiveWindow != 0 && (p.InitialStreamReceiveWindow == 0 || p.InitialStreamReceiveWindow > p.MaxStreamReceiveWindow) {
		return fmt.Errorf("initial window must be positive and at most the maximum")
	}
	return nil
}

// QUICConfig returns a fresh BBRv3 configuration. Call Validate before using
// caller-supplied policies; zero credit fields retain quic-go's defaults.
func (p Policy) QUICConfig() *quic.Config {
	c := &quic.Config{InitialPacketSize: 1200, HandshakeIdleTimeout: 20 * time.Second, MaxIdleTimeout: 10 * time.Second, KeepAlivePeriod: 3 * time.Second, CongestionControl: quic.CongestionControlBBRv3, PMTUBlackHoleDetection: true, ACKDecimation: p.ACKDecimation, ScaledStreamGapLimit: p.ScaledStreamGapLimit, BlockReceiveQueue: p.BlockReceiveQueue}
	c.BBRNoLowerBounds = p.Loss == LossBoth || p.Loss == LossNoLowerBounds
	if p.Loss == LossBoth || p.Loss == LossThreshold {
		c.BBRLossThresholdPercent = 5
	}
	if p.MaxStreamReceiveWindow != 0 {
		c.InitialStreamReceiveWindow = p.InitialStreamReceiveWindow
		c.MaxStreamReceiveWindow = p.MaxStreamReceiveWindow
		c.InitialConnectionReceiveWindow = p.InitialStreamReceiveWindow * 3 / 2
		c.MaxConnectionReceiveWindow = p.MaxStreamReceiveWindow * 3 / 2
	}
	return c
}
