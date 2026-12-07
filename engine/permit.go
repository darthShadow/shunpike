package engine

import (
	"errors"
	"time"
)

// errPacketPermitEnded keeps its text from before the rename, because an error
// string can reach a log and a string that leaves the process does not change.
var errPacketPermitEnded = errors.New("packet window ended")

// packetPermit reads Config.PacketPermitDeadline and returns the instant the
// permission ends and whether it is still open. A nil PacketPermitDeadline is
// open with no instant. The first read that finds the permission ended latches it
// for the engine's lifetime and wakes the expiry loop, which removes every peer
// from magicsock: magicsock has no disco hook of its own, but it sends no disco
// to, and drops every disco frame from, a key that is not in its peer map.
func (e *Engine) packetPermit() (time.Time, bool) {
	if e.config.PacketPermitDeadline == nil {
		return time.Time{}, true
	}
	if e.permitEnded.Load() {
		return time.Time{}, false
	}
	until := e.config.PacketPermitDeadline()
	if time.Now().Before(until) {
		return until, true
	}
	if e.permitEnded.CompareAndSwap(false, true) {
		signal(e.leaseChanged)
	}
	return time.Time{}, false
}

func (e *Engine) packetPermitOpen() bool {
	_, open := e.packetPermit()
	return open
}
