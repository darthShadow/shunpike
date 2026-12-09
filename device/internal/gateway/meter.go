package gateway

import "time"

// meter measures goodput over windows of upstream read time. Time the gateway
// spends waiting for the player to take bytes is not read time, so a paused or
// full-buffer player never reads as slow.
type meter struct {
	window time.Duration
	bytes  int64
	read   time.Duration
}

// observe adds one upstream read that returned n bytes after d. When the
// window's read time is full it returns the window's kilobits per second and
// starts the next window.
func (m *meter) observe(n int64, d time.Duration) (kbps int64, done bool) {
	if m.window <= 0 {
		return 0, false
	}
	m.bytes += n
	m.read += d
	if m.read < m.window {
		return 0, false
	}
	kbps = int64(float64(m.bytes) * 8 / m.read.Seconds() / 1000)
	m.bytes, m.read = 0, 0
	return kbps, true
}
