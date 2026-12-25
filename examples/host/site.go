package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"sync/atomic"
)

const (
	// streamSize is the length of the /stream resource: 4 MiB.
	streamSize = 4 << 20
	// patternMod sets the stream's bytes: byte i is i mod patternMod. A reader
	// recomputes the stream and its digest from this line alone.
	patternMod = 251
	// chunkSize is how many stream bytes one write carries.
	chunkSize = 64 << 10
)

// meta is the JSON body of /meta.
type meta struct {
	Name         string `json:"name"`
	StreamPath   string `json:"stream_path"`
	StreamBytes  int64  `json:"stream_bytes"`
	StreamSHA256 string `json:"stream_sha256"`
}

// site holds the synthetic resources and counts the requests that reach them,
// per transport. The counts let a test see that a request never arrived.
type site struct {
	meta meta
	// direct counts requests that arrived over the direct HTTP/3 path, and regular
	// those that arrived over the HTTPS listener.
	direct, regular atomic.Int64
	// tests counts the calls of the speed test handler's authorize, from either
	// path.
	tests atomic.Int64
}

func newSite() *site {
	h := sha256.New()
	buf := make([]byte, chunkSize)
	for off := 0; off < streamSize; off += chunkSize {
		fillPattern(buf, off)
		h.Write(buf)
	}
	return &site{meta: meta{
		Name:         "shunpike-example",
		StreamPath:   "/stream",
		StreamBytes:  streamSize,
		StreamSHA256: hex.EncodeToString(h.Sum(nil)),
	}}
}

// fillPattern writes the stream bytes that start at offset off into p.
func fillPattern(p []byte, off int) {
	for i := range p {
		p[i] = byte((off + i) % patternMod)
	}
}

// routes returns the application's own routes.
func (s *site) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /meta", s.serveMeta)
	mux.HandleFunc("GET /stream", s.serveStream)
	return mux
}

// counted counts each request that reaches next.
func counted(n *atomic.Int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		next.ServeHTTP(w, r)
	})
}

func (s *site) serveMeta(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.meta)
}

func (s *site) serveStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(streamSize))
	buf := make([]byte, chunkSize)
	for off := 0; off < streamSize; off += chunkSize {
		if r.Context().Err() != nil {
			return
		}
		fillPattern(buf, off)
		if _, err := w.Write(buf); err != nil {
			return
		}
	}
}
