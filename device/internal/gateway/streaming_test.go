package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// streamWait bounds each wait for an event that the code under test must cause.
const streamWait = 10 * time.Second

// get sends a GET to the route URL over real loopback HTTP and returns the
// response as soon as its headers arrive.
func get(t *testing.T, target string) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), streamWait)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// holdBody blocks every Read until release closes, then ends.
type holdBody struct{ release chan struct{} }

func (b holdBody) Read([]byte) (int, error) { <-b.release; return 0, io.EOF }
func (holdBody) Close() error               { return nil }

// A response with no length or an event stream reaches the player's headers
// before upstream sends a body byte; a stream that idles for minutes would
// otherwise look like a request that never answered.
func TestHeadersPrecedeTheFirstBodyByteOfAStream(t *testing.T) {
	for _, row := range []struct {
		name   string
		length int64
		typ    string
	}{
		{"unknown length", -1, "video/mp4"},
		{"event stream with a length", 100, "text/event-stream; charset=utf-8"},
	} {
		t.Run(row.name, func(t *testing.T) {
			release := make(chan struct{})
			up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
				resp, _ := reply(r, 200, "", "Content-Type", row.typ)
				resp.ContentLength, resp.Body = row.length, holdBody{release}
				return resp, nil
			}}
			g := newGateway(t, up, nil)
			t.Cleanup(func() { close(release) })
			urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/live"}}})
			if err != nil {
				t.Fatal(err)
			}
			if resp := get(t, urls[0]); resp.StatusCode != 200 {
				t.Fatalf("status %d, want 200", resp.StatusCode)
			}
		})
	}
}

// flushFails is a response writer whose every flush fails, as a player that
// went away does.
type flushFails struct {
	*httptest.ResponseRecorder
}

func (flushFails) FlushError() error { return errors.New("player gone") }

// A flush the player's connection refuses ends the copy: reading on would
// pull the rest of the body from upstream for nobody.
func TestFlushErrorEndsTheCopy(t *testing.T) {
	for _, row := range []struct {
		name      string
		length    int64
		wantReads int32
	}{
		{"header flush of a stream", -1, 0},
		{"chunk flush of a sized body", 10, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			var reads atomic.Int32
			up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
				resp, _ := reply(r, 200, "")
				resp.ContentLength = row.length
				resp.Body = io.NopCloser(readerFunc(func(p []byte) (int, error) {
					if reads.Add(1) > 10 {
						return 0, io.EOF
					}
					p[0] = 'x'
					return 1, nil
				}))
				return resp, nil
			}}
			g := newGateway(t, up, nil)
			urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/f"}}})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(urls[0])
			g.ServeHTTP(flushFails{httptest.NewRecorder()}, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil))
			if got := reads.Load(); got != row.wantReads {
				t.Fatalf("upstream body reads = %d after the flush failed, want %d", got, row.wantReads)
			}
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// endlessBody yields zeros without end and without regard for cancellation,
// as a source that always has data does; closed closes when the gateway lets go.
type endlessBody struct {
	closed chan struct{}
	once   sync.Once
}

func (*endlessBody) Read(p []byte) (int, error) { return len(p), nil }
func (b *endlessBody) Close() error             { b.once.Do(func() { close(b.closed) }); return nil }

// A route that ends, or whose requests are canceled, stops a response that is
// stuck writing to a player that stopped reading, and another route goes on.
func TestRouteEndReleasesAStalledPlayerWrite(t *testing.T) {
	for _, row := range []struct {
		name string
		end  func(g *Gateway, ref RouteRef)
	}{
		{"close", func(g *Gateway, ref RouteRef) { g.Close(ref) }},
		{"cancel", func(g *Gateway, ref RouteRef) { g.Cancel(ref) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			stalled := &endlessBody{closed: make(chan struct{})}
			started := make(chan struct{})
			up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
				if r.Host != "stalled.test" {
					return reply(r, 200, "other body")
				}
				close(started)
				resp, _ := reply(r, 200, "")
				resp.ContentLength, resp.Body = -1, stalled
				return resp, nil
			}}
			g := newGateway(t, up, nil)
			stalledURLs, err := open(g, Spec{ID: "stalled", Host: "stalled.test", Serial: 1, Resources: []Resource{{Path: "/f"}}})
			if err != nil {
				t.Fatal(err)
			}
			otherURLs, err := open(g, Spec{ID: "other", Host: "other.test", Serial: 2, Resources: []Resource{{Path: "/f"}}})
			if err != nil {
				t.Fatal(err)
			}

			// The player asks and never reads, so the response backs up into its
			// socket and the handler blocks in a write.
			u, _ := url.Parse(stalledURLs[0])
			conn, err := net.Dial("tcp", u.Host)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", u.RequestURI(), u.Host); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(streamWait):
				t.Fatal("the stalled request never reached upstream")
			}

			row.end(g, RouteRef{ID: "stalled", Serial: 1})
			select {
			case <-stalled.closed:
			case <-time.After(streamWait):
				t.Fatal("the stalled response was still held after the route ended")
			}

			resp := get(t, otherURLs[0])
			b, err := io.ReadAll(resp.Body)
			if err != nil || strings.TrimSpace(string(b)) != "other body" {
				t.Fatalf("other route served %q, %v", b, err)
			}
		})
	}
}

// trailerBody ends with the trailers upstream sends after it. A transport that
// fills the trailers with the headers (as net/http does) sets announced; one
// that fills them when the body ends (as HTTP/3 does) replaces resp.Trailer.
type trailerBody struct {
	resp     *http.Response
	data     io.Reader
	trailers http.Header
}

func (b *trailerBody) Read(p []byte) (int, error) {
	n, err := b.data.Read(p)
	if err == io.EOF {
		if b.resp.Trailer == nil {
			b.resp.Trailer = b.trailers
		} else {
			for k, vs := range b.trailers {
				b.resp.Trailer[k] = vs
			}
		}
	}
	return n, err
}

func (*trailerBody) Close() error { return nil }

// The trailers upstream sends after the body reach the player after the body,
// also when upstream gave the response a length, which a chunked response to the
// player must replace.
func TestUpstreamTrailersReachThePlayer(t *testing.T) {
	for _, row := range []struct {
		name      string
		announced bool // resp.Trailer holds the keys with the headers
		sized     bool // upstream sent a Content-Length
	}{
		{"keys with the headers", true, false},
		{"trailer field only", false, false},
		{"keys with the headers and a length", true, true},
		{"trailer field and a length", false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
				resp, _ := reply(r, 200, "", "Content-Type", "application/octet-stream", "Trailer", "X-Digest")
				resp.ContentLength = -1
				if row.sized {
					resp.Header.Set("Content-Length", "7")
					resp.ContentLength = 7
				}
				if row.announced {
					resp.Header.Del("Trailer")
					resp.Trailer = http.Header{"X-Digest": nil}
				}
				resp.Body = &trailerBody{resp: resp, data: strings.NewReader("payload"), trailers: http.Header{"X-Digest": {"abc123"}}}
				return resp, nil
			}}
			g := newGateway(t, up, nil)
			urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/f"}}})
			if err != nil {
				t.Fatal(err)
			}
			resp := get(t, urls[0])
			// The client moves the announced names from the Trailer field into resp.Trailer.
			if _, ok := resp.Trailer["X-Digest"]; !ok {
				t.Errorf("trailer X-Digest was not announced before the body: %v", resp.Trailer)
			}
			if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "payload" {
				t.Fatalf("body = %q, %v", b, err)
			}
			if got := resp.Trailer.Get("X-Digest"); got != "abc123" {
				t.Fatalf("trailer X-Digest = %q, want abc123", got)
			}
		})
	}
}

// A field that upstream sends as a header and also announces as a trailer keeps
// its header value for the headers, and the player's trailer holds only what
// upstream sent as a trailer; a field announced with no trailer value stays empty.
func TestAnnouncedTrailerDoesNotRepeatItsHeaderValue(t *testing.T) {
	for _, row := range []struct {
		name     string
		trailers http.Header
		want     []string
	}{
		{"header and trailer", http.Header{"X-Digest": {"from-trailer"}}, []string{"from-trailer"}},
		{"header only", nil, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
				resp, _ := reply(r, 200, "", "Trailer", "X-Digest", "X-Digest", "from-header")
				resp.ContentLength = -1
				resp.Body = &trailerBody{resp: resp, data: strings.NewReader("payload"), trailers: row.trailers}
				return resp, nil
			}}
			g := newGateway(t, up, nil)
			urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/f"}}})
			if err != nil {
				t.Fatal(err)
			}
			resp := get(t, urls[0])
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			if got := resp.Header.Get("X-Digest"); got != "from-header" {
				t.Errorf("header X-Digest = %q, want from-header", got)
			}
			if got := resp.Trailer.Values("X-Digest"); !slices.Equal(got, row.want) {
				t.Errorf("trailer X-Digest = %q, want %q", got, row.want)
			}
		})
	}
}

// A blank name in upstream's trailer announcement does not reach the player's
// Trailer field.
func TestAnnouncedTrailersSkipBlankNames(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		resp, _ := reply(r, 200, "payload", "Trailer", " , X-Digest,")
		resp.Trailer = http.Header{"": nil, "X-Digest": nil}
		return resp, nil
	}}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/f"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := do(g, http.MethodGet, urls[0], nil).Result().Header.Get("Trailer"); got != "X-Digest" {
		t.Fatalf("Trailer field = %q, want X-Digest", got)
	}
}

// flushBlocks is a response writer whose flush holds until release closes, as a
// player on a backed-up connection does; entered closes when the first flush starts.
type flushBlocks struct {
	*httptest.ResponseRecorder
	entered, release chan struct{}
	once             sync.Once
}

func (f *flushBlocks) FlushError() error {
	f.once.Do(func() { close(f.entered) })
	<-f.release
	return nil
}

// A header flush that waits on the player is the player's wait, not upstream's:
// the route is not reported as stalled while it is held.
func TestBlockedHeaderFlushIsNotAnUpstreamStall(t *testing.T) {
	up := &upstream{fn: func(r *http.Request) (*http.Response, error) {
		resp, _ := reply(r, 200, "")
		resp.ContentLength = -1
		return resp, nil
	}}
	g := newGateway(t, up, nil)
	urls, err := open(g, Spec{ID: "p1", Host: "files.test", Resources: []Resource{{Path: "/f"}}})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(urls[0])
	w := &flushBlocks{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil))
	}()
	t.Cleanup(func() { close(w.release); <-done })
	select {
	case <-w.entered:
	case <-time.After(streamWait):
		t.Fatal("the header flush never started")
	}
	if g.Stalled("p1", time.Now().Add(time.Hour), time.Second) {
		t.Fatal("route reported stalled while the player held the header flush")
	}
}
