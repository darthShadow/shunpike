package engine

import (
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"

	"tailscale.com/control/controlknobs"
	"tailscale.com/hostinfo"
)

// brokenGSO reports whether a Linux kernel can corrupt a UDP GSO group of equal
// packets without returning an error: torvalds/linux b10b446ce7ad, in 7.0 and
// fixed in 7.0.11. Red Hat's 6.12.0 kernels for RHEL 10 have it from build 254
// to 298. Oracle's el10uek kernels count their builds separately and do not.
//
// release is the running kernel's release. signature is the content of Ubuntu's
// /proc/version_signature, empty on other systems. Ubuntu keeps 7.0.0 in the
// release after it takes later stable versions, and names the version it has in
// the signature's last field.
func brokenGSO(release, signature string) bool {
	var major, minor, patch, build int
	if fields := strings.Fields(signature); len(fields) > 0 {
		stable := fields[len(fields)-1]
		if n, _ := fmt.Sscanf(stable, "%d.%d", &major, &minor); n == 2 {
			release = stable
		}
	}
	// A release need not name all four numbers; one it leaves out stays zero.
	if n, _ := fmt.Sscanf(release, "%d.%d.%d-%d", &major, &minor, &patch, &build); n < 2 {
		return false
	}
	switch {
	case major == 7 && minor == 0:
		return patch < 11
	case major == 6 && minor == 12 && patch == 0:
		return build >= 254 && build <= 298 &&
			strings.Contains(release, ".el10") && !strings.Contains(release, "el10uek")
	}
	return false
}

// offloadKnobs returns knobs that turn kernel UDP GSO off for an engine with
// Config.GSO on a kernel that brokenGSO names, and logs that once. Otherwise it
// returns nil, which leaves magicsock's own choice.
func offloadKnobs(gso bool, log *slog.Logger) *controlknobs.Knobs {
	if !gso || runtime.GOOS != "linux" {
		return nil
	}
	release := hostinfo.GetOSVersion()
	signature, _ := os.ReadFile("/proc/version_signature") // only Ubuntu has it
	if !brokenGSO(release, string(signature)) {
		return nil
	}
	if log != nil {
		log.Warn("kernel UDP GSO is off: this Linux release can corrupt grouped sends", slog.String("release", release))
	}
	knobs := new(controlknobs.Knobs)
	knobs.DisableUDPGSO.Store(true)
	return knobs
}
