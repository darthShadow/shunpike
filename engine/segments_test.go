package engine

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/key"
)

type segmentBind struct {
	fixtureBind
	calls     int
	datagrams [][]byte
}

func (b *segmentBind) Send(bufs [][]byte, _ conn.Endpoint, offset int) error {
	b.calls++
	for _, buf := range bufs {
		if offset != 8 {
			panic("missing Geneve headroom")
		}
		// Model the relay writing its header after all segment copies exist.
		copy(buf[:offset], bytes.Repeat([]byte{0xff}, offset))
	}
	for _, buf := range bufs {
		b.datagrams = append(b.datagrams, bytes.Clone(buf[offset:]))
	}
	return nil
}
func TestSegmentedWrite(t *testing.T) {
	b := &segmentBind{fixtureBind: fixtureBind{closed: make(chan struct{})}}
	p := newPacketConn(b, nil, nil)
	defer func() { _ = p.Close() }()
	k := key.NewNode().Public()
	p.setPeers(map[key.NodePublic]conn.Endpoint{k: fixtureEndpoint{}})
	if p.SupportsGSO() {
		t.Fatal("GSO enabled by default")
	}
	p.SetGSO(true)
	if !p.SupportsGSO() {
		t.Fatal("GSO flag ignored")
	}
	payload := []byte("abcdefghij")
	n, err := p.WriteSegments(payload, Addr{Key: nodeKey(k)}, 4)
	if err != nil || n != len(payload) {
		t.Fatalf("write %d, %v", n, err)
	}
	if b.calls != 1 || len(b.datagrams) != 3 {
		t.Fatalf("sends=%d datagrams=%d", b.calls, len(b.datagrams))
	}
	for i, want := range []string{"abcd", "efgh", "ij"} {
		if string(b.datagrams[i]) != want {
			t.Fatalf("segment %d=%q, want %q", i, b.datagrams[i], want)
		}
	}
	if !bytes.Equal(payload, []byte("abcdefghij")) {
		t.Fatal("caller buffer modified")
	}
	c := p.Counters()
	if c.BindSends != 1 || c.SendDatagrams != 3 || c.MeanDatagramsPerSend != 3 {
		t.Fatalf("counters=%+v", c)
	}
	p.SetGSO(false)
	if _, err := p.WriteTo([]byte("old"), Addr{Key: nodeKey(k)}); err != nil {
		t.Fatal(err)
	}
	if b.calls != 2 || string(b.datagrams[3]) != "old" {
		t.Fatal("legacy path changed")
	}
	if _, err := p.WriteSegments(payload, &net.IPAddr{}, 4); err == nil {
		t.Fatal("accepted wrong address")
	}
}

// trainBind is a bind that takes a train whole, as the Tailscale fork's
// magicsock Conn does.
type trainBind struct {
	segmentBind
	trains [][]byte
	sizes  []int
	err    error
}

func (b *trainBind) SendSegments(train []byte, size int, _ conn.Endpoint) error {
	b.trains = append(b.trains, train) // not cloned: the test checks it is the caller's buffer
	b.sizes = append(b.sizes, size)
	return b.err
}

func TestSegmentedWriteHandsTheTrainToABindThatTakesOne(t *testing.T) {
	b := &trainBind{segmentBind: segmentBind{fixtureBind: fixtureBind{closed: make(chan struct{})}}}
	p := newPacketConn(b, nil, nil)
	defer func() { _ = p.Close() }()
	k := key.NewNode().Public()
	p.setPeers(map[key.NodePublic]conn.Endpoint{k: fixtureEndpoint{}})
	p.SetGSO(true)
	addr := Addr{Key: nodeKey(k)}

	payload := []byte("abcdefghij")
	n, err := p.WriteSegments(payload, addr, 4)
	if err != nil || n != len(payload) {
		t.Fatalf("write %d, %v", n, err)
	}
	if len(b.trains) != 1 || b.sizes[0] != 4 || b.calls != 0 {
		t.Fatalf("SendSegments calls=%d sizes=%v, Send calls=%d; want one train of size 4 and no split send", len(b.trains), b.sizes, b.calls)
	}
	if &b.trains[0][0] != &payload[0] || len(b.trains[0]) != len(payload) {
		t.Fatal("the train was copied; want the caller's buffer")
	}
	// A train of three datagrams is one bind send and three datagrams, as when split.
	c := p.Counters()
	if c.BindSends != 1 || c.SendDatagrams != 3 || c.MeanDatagramsPerSend != 3 {
		t.Fatalf("counters=%+v", c)
	}

	// The size limit holds before the bind is asked.
	if _, err := p.WriteSegments(payload, addr, DirectPacketLimit+1); !errors.Is(err, syscall.EMSGSIZE) || len(b.trains) != 1 {
		t.Fatalf("oversized segment: err=%v, trains=%d", err, len(b.trains))
	}

	// An empty payload still goes out as one empty datagram, through Send.
	if n, err := p.WriteSegments(nil, addr, 4); err != nil || n != 0 || b.calls != 1 || len(b.datagrams) != 1 || len(b.datagrams[0]) != 0 || len(b.trains) != 1 {
		t.Fatalf("empty payload: n=%d err=%v sends=%d datagrams=%d trains=%d", n, err, b.calls, len(b.datagrams), len(b.trains))
	}
}

func TestSegmentedWriteErrorsFromATrain(t *testing.T) {
	for _, tt := range []struct {
		name    string
		err     error
		wantErr bool
	}{
		{"network down is a lost packet", errors.New("magicsock: network down"), false},
		{"no path is a lost packet", errors.New("no UDP or DERP addr"), false},
		{"network unreachable is a lost packet", &net.OpError{Op: "write", Err: syscall.ENETUNREACH}, false},
		{"host unreachable is a lost packet", &net.OpError{Op: "write", Err: syscall.EHOSTUNREACH}, false},
		{"any other error is returned", errors.New("boom"), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := &trainBind{segmentBind: segmentBind{fixtureBind: fixtureBind{closed: make(chan struct{})}}, err: tt.err}
			p := newPacketConn(b, nil, nil)
			defer func() { _ = p.Close() }()
			k := key.NewNode().Public()
			p.setPeers(map[key.NodePublic]conn.Endpoint{k: fixtureEndpoint{}})
			payload := []byte("abcdefghij")
			n, err := p.WriteSegments(payload, Addr{Key: nodeKey(k)}, 4)
			if tt.wantErr {
				if !errors.Is(err, tt.err) || n != 0 {
					t.Fatalf("n=%d err=%v, want 0 and %v", n, err, tt.err)
				}
				return
			}
			if err != nil || n != len(payload) {
				t.Fatalf("n=%d err=%v, want %d and nil", n, err, len(payload))
			}
		})
	}
}
