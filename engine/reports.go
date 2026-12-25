package engine

import "net/netip"

// SocketBufferBytes is magicsock's fixed socket buffer request in bytes.
const SocketBufferBytes = 7 << 20

// Support describes whether a socket facility is available.
type Support uint8

const (
	// SupportUnknown means the probe could not determine support.
	SupportUnknown Support = iota
	// Supported means the socket facility is available.
	Supported
	// Unsupported means the socket facility is unavailable.
	Unsupported
)

// BufferReport records a Linux socket buffer request and its outcome.
// Granted is the raw kernel readback, including Linux's doubling.
// Exactly one of Forced and a nonempty ForceErrno describes the FORCE attempt.
// All fields are zero on other platforms.
type BufferReport struct {
	Requested  int
	Granted    int
	Forced     bool
	ForceErrno string
}

// CapabilityReport describes local facilities without sending network traffic.
// Platform is runtime.GOOS.
// GSO reports what the kernel accepts; an engine leaves kernel GSO off on Linux
// releases that can corrupt grouped sends.
// ReceiveBuffer and SendBuffer describe the IPv4 socket; feature support covers
// IPv4 and IPv6 when IPv6 is available. BBRSender names the sender a BBRv3 configuration selects.
type CapabilityReport struct {
	Platform      string
	GSO           Support
	GRO           Support
	DF            Support
	ReceiveBuffer BufferReport
	SendBuffer    BufferReport
	BBRSender     string
}

// Tri is a result that distinguishes an unmeasured value from yes and no.
type Tri uint8

const (
	// TriUnknown means the probe could not determine a value.
	TriUnknown Tri = iota
	// TriYes means the observed value is true.
	TriYes
	// TriNo means the observed value is false.
	TriNo
)

// NATReport records STUN observations. Unobserved addresses are zero.
// MappingVariesByDest describes IPv4 mapping variation only.
type NATReport struct {
	UDP bool
	// IPv4Reply and IPv6Reply report whether a STUN round trip completed in that
	// family.
	IPv4Reply           bool
	IPv6Reply           bool
	GlobalIPv4          netip.AddrPort
	GlobalIPv6          netip.AddrPort
	MappingVariesByDest Tri
	// IPv4Probed and IPv6Probed report netcheck's IPv4CanSend and IPv6CanSend
	// from the returned report: a probe in that family was sent, or a reply
	// in it arrived, before netcheck took the report.
	IPv4Probed bool
	IPv6Probed bool
	// HasIPv4Address and HasIPv6Address report whether the host had an address in
	// that family when the check ran (netmon interface state).
	HasIPv4Address bool
	HasIPv6Address bool
}

// PortMappingReport records discovered router services without creating a mapping.
// NoGateway means the default gateway lookup failed and no probe packet was sent.
type PortMappingReport struct {
	UPnP      bool
	PMP       bool
	PCP       bool
	NoGateway bool
}
