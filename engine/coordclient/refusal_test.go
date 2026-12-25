package coordclient_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/coordclient"
)

// refusingService holds the second netmap answer, before it starts or midway
// through its body, so a refused registration lands while the answer is under way.
type refusingService struct {
	srv    *httptest.Server
	host   protocol.NodeKey
	refuse atomic.Int32  // the status that answers a registration; zero accepts it
	resume chan struct{} // lets the held answer finish
	second chan struct{} // closed when the held request has arrived
	third  chan struct{} // closed when the client asks again
}

func newRefusingService(t *testing.T, midway, holdThird bool) *refusingService {
	t.Helper()
	s := &refusingService{
		host:   engine.NodePrivateFromBytes(key.NewNode().Raw32()).Public(),
		resume: make(chan struct{}),
		second: make(chan struct{}),
		third:  make(chan struct{}),
	}
	netmap := protocol.Netmap{LeaseSeconds: 60, RefreshSeconds: 1, Hosts: []protocol.Host{{
		Label:     "host",
		NodeKey:   s.host,
		DiscoKey:  protocol.DiscoKey{30: 1, 31: 1},
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")},
	}}}
	netmap.Version = protocol.NetmapVersion(netmap)
	body, err := json.Marshal(netmap)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /registration", func(w http.ResponseWriter, _ *http.Request) {
		if code := s.refuse.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	var requests atomic.Int32
	mux.HandleFunc("GET /netmap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		rest := body
		switch n := requests.Add(1); {
		case n == 2:
			if midway {
				_, _ = w.Write(body[:len(body)/2])
				_ = http.NewResponseController(w).Flush()
				rest = body[len(body)/2:]
			}
			close(s.second)
			select {
			case <-s.resume:
			case <-r.Context().Done():
				return
			}
		case n >= 3:
			if n == 3 {
				close(s.third)
			}
			if holdThird || r.URL.Query().Get("version") == netmap.Version {
				<-r.Context().Done()
				return
			}
		}
		_, _ = w.Write(rest)
	})
	s.srv = httptest.NewTLSServer(mux)
	t.Cleanup(func() {
		s.srv.CloseClientConnections()
		s.srv.Close()
	})
	return s
}

func within(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not happen within 10 s", what)
	}
}

// refusedClient runs a client against s until its second netmap answer is held and
// a refused registration has removed its peers.
func refusedClient(t *testing.T, s *refusingService, code int32) *engine.Engine {
	t.Helper()
	e := idleEngine(t)
	if err := coordclient.Run(t.Context(), coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv)}, e); err != nil {
		t.Fatal(err)
	}
	within(t, "the second netmap request", s.second)
	if !e.IsPeer(s.host) {
		t.Fatal("setup: the first netmap made no peer")
	}
	s.refuse.Store(code)
	waitFor(t, "peer expiry after the refusal", 5*time.Second, func() bool { return !e.IsPeer(s.host) })
	return e
}

// TestRefusalOutlivesAnOlderAnswer finishes a netmap answer that began before a
// refusal. It must not bring the peers back.
func TestRefusalOutlivesAnOlderAnswer(t *testing.T) {
	for _, code := range []int32{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(int(code)), func(t *testing.T) {
			t.Parallel()
			s := newRefusingService(t, true, true)
			e := refusedClient(t, s, code)
			close(s.resume)
			// The client asks again only when it is done with the held answer.
			within(t, "the third netmap request", s.third)
			if e.IsPeer(s.host) {
				t.Fatal("an answer that began before the refusal brought the peers back")
			}
		})
	}
}

// TestPeersReturnAfterOneRefusal accepts the client again after one refusal. The
// peers must return without waiting for the netmap request held since before it.
func TestPeersReturnAfterOneRefusal(t *testing.T) {
	for _, code := range []int32{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(int(code)), func(t *testing.T) {
			t.Parallel()
			s := newRefusingService(t, false, false)
			e := refusedClient(t, s, code)
			s.refuse.Store(0)
			waitFor(t, "return of the peers", 5*time.Second, func() bool { return e.IsPeer(s.host) })
		})
	}
}
