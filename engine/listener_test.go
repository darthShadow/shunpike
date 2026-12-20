package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/types/nettype"
)

// plainConn implements net.PacketConn and nothing else, as a simulated
// network does.
type plainConn struct {
	readAddr net.Addr
	readErr  error
	wrote    []byte
	wroteTo  net.Addr
}

var _ net.PacketConn = (*plainConn)(nil)

func (c *plainConn) ReadFrom(b []byte) (int, net.Addr, error) {
	return copy(b, "ping"), c.readAddr, c.readErr
}

func (c *plainConn) WriteTo(b []byte, a net.Addr) (int, error) {
	c.wrote, c.wroteTo = append([]byte(nil), b...), a
	return len(b), nil
}

func (c *plainConn) Close() error                     { return nil }
func (c *plainConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *plainConn) SetDeadline(time.Time) error      { return nil }
func (c *plainConn) SetReadDeadline(time.Time) error  { return nil }
func (c *plainConn) SetWriteDeadline(time.Time) error { return nil }

// netIPConn also implements nettype.PacketConn.
type netIPConn struct{ plainConn }

var _ nettype.PacketConn = (*netIPConn)(nil)

func (c *netIPConn) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, nil
}

func (c *netIPConn) WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error) { return 0, nil }

type listenFunc func(ctx context.Context, network, address string) (net.PacketConn, error)

func (f listenFunc) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return f(ctx, network, address)
}

type textAddr string

func (a textAddr) Network() string { return "udp" }
func (a textAddr) String() string  { return string(a) }

func TestPacketListenerAdaptsPlainPacketConn(t *testing.T) {
	// magicsock opens sockets through this wrapper, which asserts that each
	// one implements nettype.PacketConn.
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a plain net.PacketConn panicked in ListenPacket: %v", r)
		}
	}()
	plain := &plainConn{}
	l := nettype.MakePacketListenerWithNetIP(adaptPacketListener(listenFunc(func(context.Context, string, string) (net.PacketConn, error) {
		return plain, nil
	})))
	pc, err := l.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}

	for _, row := range []struct {
		name    string
		addr    net.Addr
		err     error
		want    netip.AddrPort
		wantErr bool
	}{
		{name: "udp_addr_4in6_form", addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.7"), Port: 4242}, want: netip.MustParseAddrPort("192.0.2.7:4242")},
		{name: "udp_addr_v6", addr: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 9}, want: netip.MustParseAddrPort("[2001:db8::1]:9")},
		{name: "text_addr", addr: textAddr("10.1.2.3:55"), want: netip.MustParseAddrPort("10.1.2.3:55")},
		{name: "text_addr_not_an_endpoint", addr: textAddr("not-an-endpoint"), wantErr: true},
		{name: "read_error_without_addr", err: net.ErrClosed, wantErr: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			plain.readAddr, plain.readErr = row.addr, row.err
			buf := make([]byte, 16)
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if (err != nil) != row.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, row.wantErr)
			}
			if row.err != nil && !errors.Is(err, row.err) {
				t.Fatalf("err = %v, want %v", err, row.err)
			}
			if from != row.want {
				t.Fatalf("source = %v, want %v", from, row.want)
			}
			if !row.wantErr && string(buf[:n]) != "ping" {
				t.Fatalf("payload = %q", buf[:n])
			}
		})
	}

	dst := netip.MustParseAddrPort("[2001:db8::2]:7")
	if n, err := pc.WriteToUDPAddrPort([]byte("pong"), dst); err != nil || n != 4 {
		t.Fatalf("write = %d, %v", n, err)
	}
	if string(plain.wrote) != "pong" || plain.wroteTo.String() != dst.String() {
		t.Fatalf("WriteTo got %q to %v, want pong to %v", plain.wrote, plain.wroteTo, dst)
	}
}

func TestPacketListenerPassesThroughNetIPPacketConn(t *testing.T) {
	want := &netIPConn{}
	l := adaptPacketListener(listenFunc(func(context.Context, string, string) (net.PacketConn, error) {
		return want, nil
	}))
	got, err := l.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if got != net.PacketConn(want) {
		t.Fatalf("got %T, want the original socket", got)
	}
}

func TestPacketListenerNilAndError(t *testing.T) {
	if l := adaptPacketListener(nil); l != nil {
		t.Fatalf("adaptPacketListener(nil) = %v, want nil", l)
	}
	wantErr := errors.New("bind failed")
	l := adaptPacketListener(listenFunc(func(context.Context, string, string) (net.PacketConn, error) {
		return nil, wantErr
	}))
	if _, err := l.ListenPacket(context.Background(), "udp4", "0.0.0.0:0"); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
}
