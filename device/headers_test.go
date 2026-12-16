package device

import (
	"errors"
	"net/http"
	"sync"
	"testing"
)

// headerLog records the headers of every upstream request the rig's engine gets.
type headerLog struct {
	mu   sync.Mutex
	seen []http.Header
}

func (l *headerLog) last() http.Header {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seen[len(l.seen)-1]
}

func (r *rig) logHeaders() *headerLog {
	l := &headerLog{}
	r.setUpstream(func(id int, req *http.Request) (*http.Response, error) {
		l.mu.Lock()
		l.seen = append(l.seen, req.Header.Clone())
		l.mu.Unlock()
		return okResponse(id, req), nil
	})
	return l
}

func headerRoute() Route {
	return Route{
		ID:      "a",
		Headers: http.Header{"authorization": {"Bearer one"}, "x-device-id": {"dev-1"}}, // not canonical on purpose
		Resources: []Resource{
			{Path: "/media/a.bin", Headers: http.Header{"x-a": {"a"}}},
			{Path: "/media/b.bin"},
		},
	}
}

func TestSetRouteHeaders(t *testing.T) {
	t.Run("a staged route carries its headers and the caller's maps are copied", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		l := r.logHeaders()
		rt := headerRoute()
		st := r.stage(rt)
		// Write through every value slice the caller holds, under whatever raw key it
		// used, so no key is looked up by a non-canonical literal.
		for _, vs := range rt.Headers {
			vs[0] = "Bearer changed-by-caller"
		}
		rt.Headers.Set("Authorization", "Bearer changed-by-caller")
		if err := st.Activate(); err != nil {
			t.Fatal(err)
		}
		r.expectServing(st.URLs()[0], "the route")
		h := l.last()
		if h.Get("Authorization") != "Bearer one" || h.Get("X-Device-Id") != "dev-1" || h.Get("X-A") != "a" {
			t.Fatalf("upstream saw %v", h)
		}
	})

	// The gateway's own tests cover what a replacement keeps and what it refuses;
	// this proves the call reaches the live route and that nil headers are refused.
	t.Run("a replacement reaches the live route's next request", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		l := r.logHeaders()
		urls, err := r.c.openRoute(headerRoute())
		if err != nil {
			t.Fatal(err)
		}
		ref := r.liveRef("a")
		if err := r.c.SetRouteHeaders(ref, nil, nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("nil headers: %v, want ErrInvalid", err)
		}
		if err := r.c.SetRouteHeaders(ref, http.Header{"authorization": {"Bearer two"}}, nil); err != nil {
			t.Fatal(err)
		}
		r.expectServing(urls[0], "the route")
		if h := l.last(); h.Get("Authorization") != "Bearer two" || h.Get("X-Device-Id") != "" || h.Get("X-A") != "a" {
			t.Fatalf("upstream saw %v, want the new set and the kept resource header", h)
		}
	})

	t.Run("a route that is not the live open is stale", func(t *testing.T) {
		r := newRig(t, nil)
		r.ready()
		if _, err := r.c.openRoute(headerRoute()); err != nil {
			t.Fatal(err)
		}
		ref := r.liveRef("a")
		other := RouteRef{ID: "a", Serial: ref.Serial + 1}
		if err := r.c.SetRouteHeaders(other, http.Header{}, nil); !errors.Is(err, ErrStale) {
			t.Fatalf("another serial: %v, want ErrStale", err)
		}
		reg := r.stage(Route{ID: "b", Regular: true})
		if err := reg.Activate(); err != nil {
			t.Fatal(err)
		}
		if err := r.c.SetRouteHeaders(reg.Ref(), http.Header{}, nil); !errors.Is(err, ErrStale) {
			t.Fatalf("a Regular open: %v, want ErrStale", err)
		}
		r.c.CloseRoute(ref)
		if err := r.c.SetRouteHeaders(ref, http.Header{}, nil); !errors.Is(err, ErrStale) {
			t.Fatalf("a closed route: %v, want ErrStale", err)
		}
	})
}
