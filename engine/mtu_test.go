package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"crypto/tls"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

func TestAdapterPacketLimit(t *testing.T) {
	a, b, _ := engines(t)
	// 1500 - IPv6(40) - UDP(8). Direct magicsock strips its 8-byte headroom.
	payload := bytes.Repeat([]byte{0x40}, 1452)
	delivered, unsubscribe := collectPackets(t, b.packets)
	defer unsubscribe()
	if n, err := a.packets.WriteTo(payload, Addr{Key: b.PublicKey()}); err != nil || n != len(payload) {
		t.Fatalf("limit write=%d, %v; want %d, nil", n, err, len(payload))
	}
	select {
	case got := <-delivered:
		if !bytes.Equal(got, payload) {
			t.Fatalf("limit packet intact=false, length=%d", len(got))
		}
	case <-time.After(time.Second):
		t.Fatal("limit packet was not delivered within 1s")
	}
	if n, err := a.packets.WriteTo(append(payload, 0), Addr{Key: b.PublicKey()}); n != 0 || !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("oversize write=%d, %v; want 0, EMSGSIZE", n, err)
	}
}

// This boundary models either a local EMSGSIZE or a remote link silently
// discarding oversized datagrams, while retaining real QUIC and magicsock I/O.
type smallerMTUConn struct {
	*packetConn
	limit       atomic.Int64
	silent      bool
	refused     atomic.Uint64
	acceptedMax atomic.Uint64
}

func (p *smallerMTUConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if int64(len(b)) > p.limit.Load() {
		p.refused.Add(1)
		if p.silent {
			return len(b), nil
		}
		return 0, syscall.EMSGSIZE
	}
	n, err := p.packetConn.WriteTo(b, addr)
	if err == nil {
		for old := p.acceptedMax.Load(); uint64(n) > old; old = p.acceptedMax.Load() {
			if p.acceptedMax.CompareAndSwap(old, uint64(n)) {
				break
			}
		}
	}
	return n, err
}

func TestAdapterPathMTUDiscovery(t *testing.T) {
	for _, mode := range []string{"1500-link", "smaller-link-EMSGSIZE", "smaller-link-loss"} {
		t.Run(mode, func(t *testing.T) {
			a, b, tlsConfig := engines(t)
			// A rebind must install DF on the replacement sockets too.
			for _, e := range []*Engine{a, b} {
				for _, rebind := range []bool{false, true} {
					if rebind {
						e.magic.Rebind()
					}
					df, err := e.magic.DontFragSetting()
					if err != nil || !df {
						t.Errorf("DF after rebind=%t: %t, %v", rebind, df, err)
					}
				}
			}
			pair(t, a, b)
			limit := 1452
			if mode != "1500-link" {
				limit = 1252
			}
			ap := &smallerMTUConn{packetConn: a.packets, silent: mode == "smaller-link-loss"}
			ap.limit.Store(int64(limit))
			var trace Trace
			qc := testQUICConfig(false)
			qc.Tracer = trace.New
			payload := bytes.Repeat([]byte("QUIC fixture "), 4096)
			srv := &http3.Server{TLSConfig: tlsConfig, QUICConfig: qc, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(payload) })}
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ap) }()
			defer func() {
				_ = srv.Close()
				if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					t.Errorf("serve shutdown: %v", err)
				}
			}()
			rt := testRoundTripper(t, b, a)
			defer func() { _ = rt.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			client := &http.Client{Transport: rt}
			afterRefusal := 0
			for {
				refusedBeforeRequest := ap.refused.Load()
				req, err := http.NewRequestWithContext(ctx, "GET", "https://peerhttp3.invalid/fixture", nil)
				if err != nil {
					t.Fatal(err)
				}
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("body intact=%t err=%v packet_max=%d accepted_max=%d refused=%d", bytes.Equal(got, payload), err, trace.Snapshot().PacketMax, ap.acceptedMax.Load(), ap.refused.Load())
				}
				stats := trace.Snapshot()
				if refusedBeforeRequest > 0 {
					afterRefusal++
				}
				accepted := ap.acceptedMax.Load()
				ready := accepted >= 1430
				if limit < 1452 {
					ready = accepted > 1200 && afterRefusal >= 3
				}
				if ready {
					if stats.PacketMax > 1452 {
						t.Fatalf("packet_max=%d > 1452", stats.PacketMax)
					}
					t.Logf("packet_max=%d accepted_max=%d limit=%d refused=%d subsequent_transfers=%d intact_bytes=%d", stats.PacketMax, accepted, limit, ap.refused.Load(), afterRefusal, len(got))
					break
				}
				if ctx.Err() != nil {
					t.Fatalf("no larger QUIC packet: packet_max=%d, refused=%d", stats.PacketMax, ap.refused.Load())
				}
			}
		})
	}
}

// TestAdapterPathMTUShrinkMidTransfer narrows the path from 1452 bytes to 1252
// while a response is in flight, as a change of network does. The response must
// finish on the same connection with the sender at a size the path carries, and
// the connection must keep serving after the path widens again.
func TestAdapterPathMTUShrinkMidTransfer(t *testing.T) {
	for _, mode := range []string{"EMSGSIZE", "silent-loss"} {
		t.Run(mode, func(t *testing.T) {
			a, b, tlsConfig := engines(t)
			ap := &smallerMTUConn{packetConn: a.packets, silent: mode == "silent-loss"}
			ap.limit.Store(1452)
			prefix := bytes.Repeat([]byte("before the change "), 512)
			suffix := bytes.Repeat([]byte("after the change "), 1<<14)
			release := make(chan struct{})
			var sender atomic.Pointer[quic.Conn]
			var conns atomic.Int32
			srv := &http3.Server{TLSConfig: tlsConfig, QUICConfig: testQUICConfig(false),
				ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
					conns.Add(1)
					sender.Store(c)
					return ctx
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write(prefix)
					if r.URL.Path != "/gated" {
						_, _ = w.Write(suffix)
						return
					}
					w.(http.Flusher).Flush()
					select {
					case <-release:
						_, _ = w.Write(suffix)
					case <-r.Context().Done():
					}
				})}
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ap) }()
			defer func() {
				_ = srv.Close()
				if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					t.Errorf("serve shutdown: %v", err)
				}
			}()
			rt := testRoundTripper(t, b, a)
			defer func() { _ = rt.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			client := &http.Client{Transport: rt}
			want := append(bytes.Clone(prefix), suffix...)
			get := func(path string) *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, "GET", "https://peerhttp3.invalid"+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				res, err := client.Do(req)
				if err != nil {
					t.Fatalf("GET %s: %v", path, err)
				}
				return res
			}
			transfer := func() {
				t.Helper()
				res := get("/whole")
				got, err := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("body of %d bytes intact=%t: %v", len(got), bytes.Equal(got, want), err)
				}
			}

			for {
				transfer()
				mtu := sender.Load().ConnectionStats().MTU
				if ap.acceptedMax.Load() >= 1430 && mtu >= 1430 {
					break
				}
				if ctx.Err() != nil {
					t.Fatalf("the path MTU did not reach 1430: MTU %d, accepted %d", mtu, ap.acceptedMax.Load())
				}
			}

			res := get("/gated")
			defer func() { _ = res.Body.Close() }()
			got := make([]byte, len(prefix))
			if _, err := io.ReadFull(res.Body, got); err != nil {
				t.Fatalf("read the response's start: %v", err)
			}
			refused := ap.refused.Load()
			ap.limit.Store(1252)
			close(release)
			rest, err := io.ReadAll(res.Body)
			got = append(got, rest...)
			mtu := sender.Load().ConnectionStats().MTU
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("the response across the change: %d of %d bytes, intact=%t, sender MTU %d: %v", len(got), len(want), bytes.Equal(got, want), mtu, err)
			}
			if ap.refused.Load() == refused {
				t.Error("the path refused no packet after it narrowed")
			}
			if mtu > 1252 {
				t.Errorf("sender MTU %d after the change, want at most 1252", mtu)
			}
			t.Logf("sender MTU %d, %d packets refused", mtu, ap.refused.Load()-refused)

			ap.limit.Store(1452)
			for range 3 {
				transfer()
			}
			if n := conns.Load(); n != 1 {
				t.Errorf("%d connections served the transfers, want 1", n)
			}
		})
	}
}

// The test uses the measured transport settings directly, without importing peerhttp3.
func testQUICConfig(client bool) *quic.Config {
	c := &quic.Config{CongestionControl: quic.CongestionControlBBRv3, BBRNoLowerBounds: true, BBRLossThresholdPercent: 5, PMTUBlackHoleDetection: true, ScaledStreamGapLimit: true, ACKDecimation: client, InitialPacketSize: 1200, HandshakeIdleTimeout: 20 * time.Second}
	if client {
		c.InitialStreamReceiveWindow = 48 << 20
		c.MaxStreamReceiveWindow = 48 << 20
		c.InitialConnectionReceiveWindow = 64 << 20
		c.MaxConnectionReceiveWindow = 64 << 20
	}
	return c
}
func testRoundTripper(t *testing.T, client, server *Engine) *http3.Transport {
	t.Helper()
	tr := &quic.Transport{Conn: client.packets}
	t.Cleanup(func() { _ = tr.Close() })
	return &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, QUICConfig: testQUICConfig(true), Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		return tr.Dial(ctx, Addr{Key: server.PublicKey()}, tc, qc)
	}}
}

type Trace struct{ packetMax atomic.Uint64 }

func (t *Trace) New(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return t }
func (t *Trace) AddProducer() qlogwriter.Recorder                              { return t }
func (t *Trace) SupportsSchemas(s string) bool                                 { return s == qlog.EventSchema }
func (t *Trace) Close() error                                                  { return nil }
func (t *Trace) RecordEvent(event qlogwriter.Event) {
	if e, ok := event.(qlog.PacketSent); ok {
		n := uint64(e.Raw.Length)
		for old := t.packetMax.Load(); n > old; old = t.packetMax.Load() {
			if t.packetMax.CompareAndSwap(old, n) {
				break
			}
		}
	}
}
func (t *Trace) Snapshot() struct{ PacketMax uint64 } {
	return struct{ PacketMax uint64 }{t.packetMax.Load()}
}
