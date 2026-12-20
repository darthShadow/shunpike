package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"tailscale.com/types/nettype"
)

// PacketListener opens UDP sockets. *net.ListenConfig satisfies it. The
// engine adapts a returned net.PacketConn that lacks the netip.AddrPort
// read and write methods, so any simulated net.PacketConn works.
type PacketListener interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// adaptPacketListener returns a listener whose sockets implement
// nettype.PacketConn, which magicsock asserts on every socket it opens. A
// socket that already implements it passes through unchanged. It returns nil
// for a nil listener.
func adaptPacketListener(l PacketListener) nettype.PacketListener {
	if l == nil {
		return nil
	}
	return netIPListener{inner: l}
}

type netIPListener struct{ inner PacketListener }

func (l netIPListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := l.inner.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if _, ok := pc.(nettype.PacketConn); ok {
		return pc, nil
	}
	return &netIPPacketConn{PacketConn: pc}, nil
}

// netIPPacketConn adds the netip.AddrPort read and write methods to a
// net.PacketConn.
type netIPPacketConn struct{ net.PacketConn }

func (c *netIPPacketConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, addr, err := c.ReadFrom(b)
	if addr == nil {
		return n, netip.AddrPort{}, err
	}
	ap, apErr := addrPortOf(addr)
	if err == nil {
		err = apErr
	}
	return n, ap, err
}

func (c *netIPPacketConn) WriteToUDPAddrPort(b []byte, ap netip.AddrPort) (int, error) {
	return c.WriteTo(b, net.UDPAddrFromAddrPort(ap))
}

// addrPortOf converts the source address of a datagram, unmapping IPv4
// addresses held in their IPv6 form.
func addrPortOf(a net.Addr) (netip.AddrPort, error) {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("packet source %q is not an IP address and port: %w", a.String(), err)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}
