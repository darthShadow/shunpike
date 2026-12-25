package peerhttp3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/internal/quicconn"
)

// H3 is the protocol of HTTP/3 (RFC 9114): ALPN "h3", closed with H3_NO_ERROR
// (RFC 9114, section 8.1). A Transport and a Server use it unless they are
// given another.
func H3() engine.Protocol {
	return engine.Protocol{Name: http3.NextProtoH3, CloseCode: uint64(http3.ErrCodeNoError)}
}

type connKey struct{}

// ConnFromContext returns the admitted connection that carries the request
// whose context is ctx. Contexts that did not come from a Server return false.
// An admitted connection and a live lease do not prove the caller holds
// Conn.Peer() on a direct path, so a handler must check an application
// credential before serving protected requests. HTTP/3 owns the connection's
// streams: a handler must not open or accept streams on it.
func ConnFromContext(ctx context.Context) (*engine.Conn, bool) {
	c, ok := ctx.Value(connKey{}).(*engine.Conn)
	return c, ok
}

// connEntry is one connection the Server tracks from admission to the end of
// its HTTP/3 service.
type connEntry struct {
	conn *engine.Conn
	// enterDone releases the Server's entry barrier. The HTTP/3 server calls
	// ConnContext once its connection count includes the connection, and that
	// call, or the end of service when it never comes, runs it. It is safe to
	// call more than once.
	enterDone func()
}

// Server serves HTTP/3 on the connections its engine admits for one protocol.
// Create it with NewServer; the engine owns the QUIC endpoint.
type Server struct {
	h3        *http3.Server
	proto     engine.Protocol
	drainOnce sync.Once

	mu         sync.Mutex
	unregister func() // set under mu by NewServer, before the first connection is served
	closing    bool
	conns      map[*quic.Conn]*connEntry
	// entering counts the admitted connections that have not yet reached the
	// HTTP/3 server's ConnContext. Shutdown and Close wait for it before they
	// call the HTTP/3 server's own Shutdown or Close, so that server never sees
	// ServeQUICConn race with its shutdown.
	entering sync.WaitGroup
}

// NewServer registers p on e and serves h over HTTP/3 on every connection that
// negotiates p.Name. It returns an error when e or h is nil, or when
// e.Handle refuses the registration (for example ErrNotServing, a name
// already registered, or a shutdown that has started). Each request checks the
// peer's lease again and gets 403 after it is revoked.
//
// The ResponseWriter and request Body that h receives report QUIC failures as
// engine errors, never as quic-go types: an idle timeout is
// engine.ErrIdleTimeout, a stream reset is an *engine.StreamError, a closed
// connection is an *engine.CloseError, and a deadline set through
// http.ResponseController is os.ErrDeadlineExceeded. The ResponseWriter
// implements http.Flusher, io.ReaderFrom and Unwrap, so
// http.ResponseController reaches the stream's SetReadDeadline and
// SetWriteDeadline. Body.Close returns nil, as it does without the wrapper.
//
// h must return once r.Context() ends, and must not call Close, Shutdown,
// e.Close or e.Shutdown synchronously: each waits for handlers.
func NewServer(e *engine.Engine, p engine.Protocol, h http.Handler) (*Server, error) {
	if e == nil {
		return nil, errors.New("peerhttp3: engine required")
	}
	if h == nil {
		return nil, errors.New("peerhttp3: handler required")
	}
	s := &Server{proto: p, conns: make(map[*quic.Conn]*connEntry)}
	s.h3 = &http3.Server{
		ConnContext: s.connContext,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c, ok := ConnFromContext(r.Context()); !ok || !e.IsPeer(c.Peer()) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Body != nil && r.Body != http.NoBody {
				r.Body = errorBody{r.Body}
			}
			h.ServeHTTP(errorWriter{w}, r)
		}),
	}
	// serve takes s.mu first, so a connection admitted at once waits for
	// unregister to be set.
	s.mu.Lock()
	defer s.mu.Unlock()
	unregister, err := e.Handle(p, s.serve)
	if err != nil {
		return nil, err
	}
	s.unregister = unregister
	return s, nil
}

// errorWriter is the ResponseWriter a handler gets. It passes the HTTP/3
// writer's errors through quicconn.TranslateError, so no quic-go type reaches
// the handler.
type errorWriter struct{ http.ResponseWriter }

// Unwrap lets http.ResponseController reach the HTTP/3 writer's deadlines.
func (w errorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w errorWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	return n, quicconn.TranslateError(err)
}

// ReadFrom keeps the HTTP/3 writer's bulk copy when it has one.
func (w errorWriter) ReadFrom(src io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(src)
		return n, quicconn.TranslateError(err)
	}
	return io.Copy(struct{ io.Writer }{w}, src)
}

// Flush has no error to translate and keeps the HTTP/3 writer's own handling.
func (w errorWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// FlushError is the method http.ResponseController.Flush calls first.
func (w errorWriter) FlushError() error {
	return quicconn.TranslateError(http.NewResponseController(w.ResponseWriter).Flush())
}

// errorBody is the request body a handler gets. Close is the HTTP/3 body's,
// which always returns nil.
type errorBody struct{ io.ReadCloser }

func (b errorBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	return n, quicconn.TranslateError(err)
}

// connContext is the HTTP/3 server's ConnContext. The server calls it after it
// counted the connection and before it opens the control stream.
func (s *Server) connContext(ctx context.Context, qc *quic.Conn) context.Context {
	s.mu.Lock()
	entry := s.conns[qc]
	s.mu.Unlock()
	if entry == nil {
		return ctx
	}
	entry.enterDone()
	return context.WithValue(ctx, connKey{}, entry.conn)
}

// serve runs the HTTP/3 server on one admitted connection. The engine closes
// the connection with the protocol's close code once serve returns.
func (s *Server) serve(c *engine.Conn) {
	raw := quicconn.Raw(c)
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	var once sync.Once
	entry := &connEntry{conn: c, enterDone: func() { once.Do(s.entering.Done) }}
	s.conns[raw] = entry
	s.entering.Add(1)
	s.mu.Unlock()

	stopped := make(chan struct{})
	defer func() {
		close(stopped)
		entry.enterDone()
		s.mu.Lock()
		delete(s.conns, raw)
		s.mu.Unlock()
	}()
	go s.watch(c, stopped)
	_ = s.h3.ServeQUICConn(raw)
}

// watch starts the HTTP/3 graceful shutdown, once, when the engine starts to
// drain. It exits when the connection ends or serve returns.
func (s *Server) watch(c *engine.Conn, stopped <-chan struct{}) {
	select {
	case <-c.Context().Done():
	case <-stopped:
	case <-c.Draining():
		// Shutdown sends GOAWAY and waits for the requests in flight, so it runs
		// beside the engine's own wait for the connections to end.
		s.drainOnce.Do(func() { go func() { _ = s.Shutdown(context.Background()) }() })
	}
}

// closeConns closes every tracked connection with the protocol's close code.
// It holds no lock while it closes.
func (s *Server) closeConns() {
	s.mu.Lock()
	conns := make([]*engine.Conn, 0, len(s.conns))
	for _, entry := range s.conns {
		conns = append(conns, entry.conn)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close(s.proto.CloseCode, "server closed")
	}
}

// stopEntering unregisters the protocol, refuses later connections and waits
// until every connection admitted before now has reached the HTTP/3 server.
func (s *Server) stopEntering() {
	s.mu.Lock()
	s.closing = true
	unregister := s.unregister
	s.mu.Unlock()
	unregister()
	s.entering.Wait()
}

// Shutdown unregisters the protocol, sends GOAWAY on every connection and waits
// for the requests in flight to finish. If ctx ends first, it closes every
// connection with the protocol's close code and returns ctx.Err(). The engine
// starts a Shutdown of its own when the engine's Shutdown starts. The handler
// must return once r.Context() ends and must not call Shutdown, Close,
// e.Close or e.Shutdown synchronously.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopEntering()
	// The HTTP/3 server closes with H3_NO_ERROR when its own context ends, so
	// it gets a context that ends only after the connections closed with the
	// protocol's code.
	shutCtx, cancelShut := context.WithCancel(context.Background())
	defer cancelShut()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		s.closeConns()
		cancelShut()
	})
	err := s.h3.Shutdown(shutCtx)
	if !stop() {
		<-closed
		return ctx.Err()
	}
	return err
}

// Close unregisters the protocol and closes every connection at once with the
// protocol's close code, ending the requests in flight. The handler must return
// once r.Context() ends and must not call Close, Shutdown, e.Close or
// e.Shutdown synchronously.
func (s *Server) Close() error {
	s.stopEntering()
	s.closeConns()
	return s.h3.Close()
}
