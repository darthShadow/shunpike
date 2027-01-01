package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlogwriter"
)

// LossProfile names how a connection's sender treats packet loss: LossAutomatic,
// LossBoth, LossNoLowerBounds, LossThreshold or LossOff. An empty profile means
// LossAutomatic, and Policy.Validate refuses any other string. The values are
// the strings the peer command's --loss flag takes.
//
// Deprecated: leave Policy.Loss unset, which selects LossAutomatic. A later
// release removes LossProfile.
type LossProfile string

// The values of LossProfile.
const (
	// LossAutomatic has BBR learn how much loss the path has, and set from that
	// how fast it probes and how much loss it tolerates while probing, never less
	// than 5 percent. It turns BBR's loss-driven lower bounds off. An unset
	// Policy.Loss selects it.
	LossAutomatic LossProfile = "automatic"
	// LossBoth turns BBR's loss-driven lower bounds off and fixes its loss
	// threshold at 5 percent.
	//
	// Deprecated: leave Policy.Loss unset, which selects LossAutomatic. A later
	// release removes LossBoth.
	LossBoth LossProfile = "both"
	// LossNoLowerBounds turns BBR's loss-driven lower bounds off and keeps its
	// 2 percent loss threshold.
	//
	// Deprecated: leave Policy.Loss unset, which selects LossAutomatic. A later
	// release removes LossNoLowerBounds.
	LossNoLowerBounds LossProfile = "no_lower"
	// LossThreshold fixes BBR's loss threshold at 5 percent and keeps its
	// loss-driven lower bounds.
	//
	// Deprecated: leave Policy.Loss unset, which selects LossAutomatic. A later
	// release removes LossThreshold.
	LossThreshold LossProfile = "loss_thresh"
	// LossOff keeps BBR's loss-driven lower bounds and its 2 percent loss
	// threshold.
	//
	// Deprecated: leave Policy.Loss unset, which selects LossAutomatic. A later
	// release removes LossOff.
	LossOff LossProfile = "off"
)

// Policy sets the QUIC behavior of a connection. New refuses an invalid
// accept Policy, and Dial refuses an invalid dial Policy.
type Policy struct {
	// Loss selects how the sender treats packet loss. Empty means
	// LossAutomatic.
	//
	// Deprecated: leave Loss unset. A later release removes it.
	Loss LossProfile

	InitialStreamReceiveWindow, MaxStreamReceiveWindow uint64
	ACKDecimation                                      bool
	ScaledStreamGapLimit                               bool
	// BlockReceiveQueue makes the engine's receive path wait, instead of
	// dropping, when this connection already holds 256 unprocessed packets;
	// the socket buffer holds the packets meanwhile. The wait pauses the
	// engine's receive worker for the socket the packet arrived on (IPv4,
	// IPv6 or relay): while it waits, no connection receives packets that
	// arrive there, and path discovery on that socket stops. It takes effect
	// only on an engine without Serve: an engine that serves dials with it
	// off, and New refuses it in ServeConfig.Policy, because one connection's
	// wait would pause other peers' connections. A dialer that holds
	// connections to several peers and prefers drops to pauses leaves it off.
	BlockReceiveQueue bool
	// KeepAlive is the interval of keep-alive PINGs. Zero sends none. A
	// dialer that must keep an idle connection open sets it; a dialer that
	// sends rarely and wants the connection closed when idle leaves it zero.
	KeepAlive time.Duration
	// IdleTimeout closes a connection after this long with no network
	// activity. It must be positive and greater than KeepAlive.
	IdleTimeout time.Duration
	// Datagrams enables RFC 9221 datagrams.
	Datagrams bool
	// QlogDir, when set, writes one qlog file per connection there. A
	// connection waits for its file whenever the file falls behind, so a
	// directory slower than the connection's packet rate slows that
	// connection; other connections never wait for it.
	QlogDir string
}

// DefaultDialPolicy returns BBRv3 with the automatic loss limit, ACK
// decimation, scaled gaps, a receive queue that waits when full, stream credit
// growing from 4 MiB to 128 MiB, a 3 s keepalive and a 10 s idle timeout.
func DefaultDialPolicy() Policy {
	return Policy{Loss: LossAutomatic, InitialStreamReceiveWindow: 4 << 20, MaxStreamReceiveWindow: 128 << 20, ACKDecimation: true, ScaledStreamGapLimit: true, BlockReceiveQueue: true, KeepAlive: 3 * time.Second, IdleTimeout: 10 * time.Second}
}

// DefaultAcceptPolicy returns BBRv3 with the automatic loss limit and scaled
// gaps, stream credit growing from 4 MiB to 128 MiB, no ACK decimation, no
// keepalive and a 10 s idle timeout: the dialer decides whether an idle
// connection stays open. A peer at MaxConnsPerPeer connections can hold up to
// MaxConnsPerPeer times 192 MiB of received stream data that handlers have not
// read, plus up to 256 unprocessed packets of 1,452 bytes per connection. This
// is flow-control credit, not measured memory.
func DefaultAcceptPolicy() Policy {
	return Policy{Loss: LossAutomatic, InitialStreamReceiveWindow: 4 << 20, MaxStreamReceiveWindow: 128 << 20, ScaledStreamGapLimit: true, IdleTimeout: 10 * time.Second}
}

// Validate refuses a loss profile that is neither empty nor a LossProfile
// value, maximum credit outside 4-128 MiB (except zero), initial credit
// inconsistent with the maximum, a non-positive idle timeout, a negative
// keepalive and a keepalive that is not shorter than the idle timeout. A zero
// MaxStreamReceiveWindow retains quic-go's default credit; connection credit is
// 1.5 times stream credit.
func (p Policy) Validate() error {
	switch p.Loss {
	case "", LossAutomatic, LossBoth, LossNoLowerBounds, LossThreshold, LossOff:
	default:
		return fmt.Errorf("unknown loss profile %q", p.Loss)
	}
	if p.MaxStreamReceiveWindow != 0 && (p.MaxStreamReceiveWindow < 4<<20 || p.MaxStreamReceiveWindow > 128<<20) {
		return errors.New("stream window must be zero or 4-128 MiB")
	}
	if p.MaxStreamReceiveWindow == 0 && p.InitialStreamReceiveWindow != 0 {
		return errors.New("initial window requires a maximum")
	}
	if p.MaxStreamReceiveWindow != 0 && (p.InitialStreamReceiveWindow == 0 || p.InitialStreamReceiveWindow > p.MaxStreamReceiveWindow) {
		return errors.New("initial window must be positive and at most the maximum")
	}
	if p.IdleTimeout <= 0 {
		return fmt.Errorf("idle timeout %v must be positive", p.IdleTimeout)
	}
	if p.KeepAlive < 0 {
		return fmt.Errorf("keepalive %v must not be negative", p.KeepAlive)
	}
	if p.KeepAlive >= p.IdleTimeout {
		return fmt.Errorf("keepalive %v must be shorter than the idle timeout %v", p.KeepAlive, p.IdleTimeout)
	}
	return nil
}

// quicConfig returns a fresh QUIC configuration for one connection and is the
// only place the engine builds one. Call Validate first: zero credit fields
// retain quic-go's defaults. allowBlockReceiveQueue is false on an engine
// that serves, so BlockReceiveQueue reaches quic-go only for a dial on an
// engine without Serve. The configuration never sets quic.Transport.Tracer.
func (p Policy) quicConfig(allowBlockReceiveQueue bool) *quic.Config {
	c := &quic.Config{
		InitialPacketSize:      1200,
		HandshakeIdleTimeout:   20 * time.Second,
		MaxIdleTimeout:         p.IdleTimeout,
		KeepAlivePeriod:        p.KeepAlive,
		EnableDatagrams:        p.Datagrams,
		CongestionControl:      quic.CongestionControlBBRv3,
		PMTUBlackHoleDetection: true,
		ACKDecimation:          p.ACKDecimation,
		ScaledStreamGapLimit:   p.ScaledStreamGapLimit,
		BlockReceiveQueue:      p.BlockReceiveQueue && allowBlockReceiveQueue,
	}
	switch p.Loss {
	case "", LossAutomatic:
		c.BBRNoLowerBounds, c.BBRLossThresholdPercent = true, quic.BBRLossThresholdAutomatic
	case LossBoth:
		c.BBRNoLowerBounds, c.BBRLossThresholdPercent = true, 5
	case LossNoLowerBounds:
		c.BBRNoLowerBounds = true
	case LossThreshold:
		c.BBRLossThresholdPercent = 5
	}
	if p.MaxStreamReceiveWindow != 0 {
		c.InitialStreamReceiveWindow = p.InitialStreamReceiveWindow
		c.MaxStreamReceiveWindow = p.MaxStreamReceiveWindow
		c.InitialConnectionReceiveWindow = p.InitialStreamReceiveWindow * 3 / 2
		c.MaxConnectionReceiveWindow = p.MaxStreamReceiveWindow * 3 / 2
	}
	if p.QlogDir != "" {
		c.Tracer = qlogDirTracer(p.QlogDir)
	}
	return c
}

// qlogDirTracer returns a tracer that writes each connection's qlog to
// <dir>/<connection ID>_<client|server>.sqlog, creating dir on first use. A
// connection whose file cannot be created runs untraced.
func qlogDirTracer(dir string) func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
	return func(_ context.Context, isClient bool, connID quic.ConnectionID) qlogwriter.Trace {
		side := "server"
		if isClient {
			side = "client"
		}
		path := filepath.Join(dir, fmt.Sprintf("%s_%s.sqlog", connID, side))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			slog.Warn("engine: qlog directory unavailable, connection runs untraced", "dir", dir, "error", err)
			return nil
		}
		f, err := os.Create(path)
		if err != nil {
			slog.Warn("engine: qlog file unavailable, connection runs untraced", "path", path, "error", err)
			return nil
		}
		trace := qlogwriter.NewConnectionFileSeq(&bufferedFile{Writer: bufio.NewWriter(f), file: f}, isClient, connID)
		go trace.Run()
		return trace
	}
}

// bufferedFile flushes its buffer before it closes the file.
type bufferedFile struct {
	*bufio.Writer
	file *os.File
}

func (b *bufferedFile) Close() error {
	return errors.Join(b.Flush(), b.file.Close())
}
