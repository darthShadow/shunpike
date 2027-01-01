package coordclient_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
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
			// One refusal only: a later one would remove peers that the held answer brought back.
			s.refuse.Store(0)
			close(s.resume)
			// The client asks again only when it is done with the held answer.
			within(t, "the third netmap request", s.third)
			if e.IsPeer(s.host) {
				t.Fatal("an answer that began before the refusal brought the peers back")
			}
		})
	}
}

// refusingStub answers a request that carries the credential "old" with code, and
// holds every netmap request that names a version until the client ends it, so a
// run applies one netmap only. options names a run's credential and Result hook.
func refusingStub(t *testing.T, code int) (*stub, func(credential string, result func(coordclient.Result)) coordclient.Options) {
	t.Helper()
	s := newStub(t)
	answer := func(r *http.Request) (int, string) {
		if r.Header.Get("Authorization") == "old" {
			return code, ""
		}
		if r.URL.Query().Has("version") {
			<-r.Context().Done()
		}
		return 0, ""
	}
	s.reply.Store(&answer)
	return s, func(credential string, result func(coordclient.Result)) coordclient.Options {
		headers := func(context.Context) (http.Header, error) {
			return http.Header{"Authorization": {credential}}, nil
		}
		return coordclient.Options{BaseURL: s.srv.URL, TLSConfig: tlsFor(s.srv), Headers: headers, Result: result}
	}
}

// TestRefusalLeavesASuccessorsPeers ends a run when it reports a refusal and
// starts its successor on the same engine before the run goes on. The peers the
// successor installs must stay.
func TestRefusalLeavesASuccessorsPeers(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()
			s, options := refusingStub(t, code)
			e := idleEngine(t)
			old, end := context.WithCancel(t.Context())
			defer end()
			var successor error
			installed := false
			// The hook runs after the run has read the refusal and before it removes the peers.
			err := coordclient.Run(old, options("old", func(coordclient.Result) {
				end()
				successor = coordclient.Run(t.Context(), options("new", nil), e)
				installed = e.IsPeer(s.host)
			}), e)
			if err == nil {
				t.Fatal("setup: the refused run started")
			}
			if successor != nil {
				t.Fatalf("setup: the successor did not start: %v", successor)
			}
			if !installed {
				t.Fatal("setup: the successor installed no peer")
			}
			if !e.IsPeer(s.host) {
				t.Fatal("the ended run removed the peers its successor installed")
			}
		})
	}
}

// TestRefusalOfARunThatEndsOnItRemovesThePeers ends a run when it reports a
// refusal and starts no successor. The engine still holds the peers of a run
// before it, and the refusal must remove them.
func TestRefusalOfARunThatEndsOnItRemovesThePeers(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()
			s, options := refusingStub(t, code)
			e := idleEngine(t)
			first, endFirst := context.WithCancel(t.Context())
			defer endFirst()
			if err := coordclient.Run(first, options("new", nil), e); err != nil {
				t.Fatal(err)
			}
			endFirst()
			if !e.IsPeer(s.host) {
				t.Fatal("setup: the first run installed no peer")
			}
			run, end := context.WithCancel(t.Context())
			defer end()
			if err := coordclient.Run(run, options("old", func(coordclient.Result) { end() }), e); err == nil {
				t.Fatal("setup: the refused run started")
			}
			if e.IsPeer(s.host) {
				t.Fatal("the refusal left the peers in place")
			}
		})
	}
}

// TestResultCarriesTheTagOfItsHeader gives each request a header and a tag of
// its own, and refuses the second. Both results must carry their request's tag.
func TestResultCarriesTheTagOfItsHeader(t *testing.T) {
	s := newStub(t)
	answer := func(r *http.Request) (int, string) {
		if r.URL.Path == "/netmap" {
			return http.StatusUnauthorized, ""
		}
		return 0, ""
	}
	s.reply.Store(&answer)
	calls := int64(0)
	var tags []string
	err := coordclient.Run(t.Context(), coordclient.Options{
		BaseURL:   s.srv.URL,
		TLSConfig: tlsFor(s.srv),
		TaggedHeaders: func(context.Context) (http.Header, int64, error) {
			calls++
			return http.Header{"Authorization": {strconv.FormatInt(calls, 10)}}, calls, nil
		},
		Result: func(r coordclient.Result) { tags = append(tags, r.Op+" "+strconv.FormatInt(r.Tag, 10)) },
	}, idleEngine(t))
	if err == nil {
		t.Fatal("setup: the refused run started")
	}
	sent := []string{"register " + s.seen("/registration")[0].Get("Authorization"), "netmap " + s.seen("/netmap")[0].Get("Authorization")}
	if !slices.Equal(tags, sent) {
		t.Fatalf("the results carry %q, and the requests carried %q", tags, sent)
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
