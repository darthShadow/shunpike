package peerhttp3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/engine"
)

// serverOp is one call a handler makes after its stream or connection failed.
type serverOp struct {
	name string
	// upload sends the request with a body that stays open, and the call reads it.
	upload bool
	// flushFirst makes the handler send its response headers before the failure,
	// so the call writes body data. FlushError is the call that sends them.
	flushFirst bool
	run        func(w http.ResponseWriter, r *http.Request) error
}

// serverFailure is one way the call fails.
type serverFailure struct {
	name string
	// idle is the host's idle timeout. The idle row shortens it, because the
	// host then sees no packet for that long.
	idle time.Duration
	// deadline makes the handler set an expired deadline through
	// http.ResponseController, instead of waiting for a failure.
	deadline bool
	// trigger makes the failure happen once the handler runs.
	trigger func(cancel context.CancelFunc, host *engine.Engine)
	// want returns what the error must be, or "" when err is right.
	want func(err error) string
}

// errorsEngine starts a serving engine that closes an idle connection after idle.
func errorsEngine(t *testing.T, tc *tls.Config, idle time.Duration) *engine.Engine {
	t.Helper()
	p := engine.DefaultAcceptPolicy()
	p.IdleTimeout = idle
	e, err := engine.New(t.Context(), engine.Config{PrivateKey: privateKey(t), StaticNetwork: true, GSO: true, Serve: &engine.ServeConfig{TLS: tc, Policy: p}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

// A handler's writer and request body report each QUIC failure as an engine
// error, whichever call meets it, and a deadline set through
// http.ResponseController still reaches the stream and is os.ErrDeadlineExceeded.
func TestServerErrors(t *testing.T) {
	const payload = "payload"
	ops := []serverOp{
		{name: "Write", flushFirst: true, run: func(w http.ResponseWriter, _ *http.Request) error {
			_, err := w.Write([]byte(payload))
			return err
		}},
		{name: "ReadFrom", flushFirst: true, run: func(w http.ResponseWriter, _ *http.Request) error {
			if rf, ok := w.(io.ReaderFrom); ok {
				_, err := rf.ReadFrom(strings.NewReader(payload))
				return err
			}
			return nil
		}},
		{name: "FlushError", run: func(w http.ResponseWriter, _ *http.Request) error {
			return http.NewResponseController(w).Flush()
		}},
		{name: "BodyRead", upload: true, run: func(_ http.ResponseWriter, r *http.Request) error {
			_, err := r.Body.Read(make([]byte, 16))
			return err
		}},
	}
	failures := []serverFailure{
		{name: "idle timeout", idle: 300 * time.Millisecond, want: func(err error) string {
			if !errors.Is(err, engine.ErrIdleTimeout) {
				return "engine.ErrIdleTimeout"
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "an idle timeout that does not match os.ErrDeadlineExceeded"
			}
			return ""
		}},
		{name: "stream reset", idle: 10 * time.Second, trigger: func(cancel context.CancelFunc, _ *engine.Engine) { cancel() }, want: func(err error) string {
			if _, ok := errors.AsType[*engine.StreamError](err); !ok {
				return "*engine.StreamError"
			}
			return ""
		}},
		{name: "connection close", idle: 10 * time.Second, trigger: func(_ context.CancelFunc, host *engine.Engine) { host.Expire() }, want: func(err error) string {
			if _, ok := errors.AsType[*engine.CloseError](err); !ok {
				return "*engine.CloseError"
			}
			return ""
		}},
		{name: "deadline", idle: 10 * time.Second, deadline: true, want: func(err error) string {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				return "os.ErrDeadlineExceeded"
			}
			if errors.Is(err, engine.ErrIdleTimeout) {
				return "a deadline that does not match engine.ErrIdleTimeout"
			}
			return ""
		}},
	}
	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			for _, f := range failures {
				t.Run(f.name, func(t *testing.T) { checkServerError(t, op, f) })
			}
		})
	}
}

// checkServerError serves one request whose handler makes op's call after f
// failed, and checks the error the call returns.
func checkServerError(t *testing.T, op serverOp, f serverFailure) {
	const handlerWait, testWait = 8 * time.Second, 12 * time.Second
	tc, pin := testTLS(t)
	host := errorsEngine(t, tc, f.idle)
	client := testEngine(t, privateKey(t), 0, nil)
	pair(t, host, client)

	type outcome struct {
		setup    []string // faults in the test's own setup
		err      error    // what the call returned
		closeErr error    // what Body.Close returned
	}
	started := make(chan struct{})
	outcomes := make(chan outcome, 1)
	var once sync.Once
	startServer(t, host, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var o outcome
		// started also closes when setup fails, so the test reports that fault.
		defer func() {
			once.Do(func() { close(started) })
			select {
			case outcomes <- o:
			default:
			}
		}()
		if _, ok := w.(http.Flusher); !ok {
			o.setup = append(o.setup, "the writer is not an http.Flusher")
		}
		if _, ok := w.(io.ReaderFrom); !ok {
			o.setup = append(o.setup, "the writer is not an io.ReaderFrom")
		}
		rc := http.NewResponseController(w)
		if op.flushFirst {
			if err := rc.Flush(); err != nil {
				o.setup = append(o.setup, "flush before the failure: "+err.Error())
				return
			}
		}
		once.Do(func() { close(started) })
		if f.deadline {
			set := rc.SetWriteDeadline
			if op.upload {
				set = rc.SetReadDeadline
			}
			if err := set(time.Now().Add(-time.Second)); err != nil {
				o.setup = append(o.setup, "set the deadline through http.ResponseController: "+err.Error())
				return
			}
		} else {
			select {
			case <-r.Context().Done():
			case <-time.After(handlerWait):
				o.setup = append(o.setup, "the request did not end within "+handlerWait.String())
				return
			}
		}
		o.err = op.run(w, r)
		o.closeErr = r.Body.Close()
	}))

	tr := transportFor(t, client, host.PublicKey(), pin)
	ctx, cancel := context.WithTimeout(t.Context(), 2*testWait)
	method, body := http.MethodGet, io.Reader(nil)
	if op.upload {
		// The upload sends no byte and never ends, so the handler's read has
		// nothing to return but the failure.
		pr, pw := io.Pipe()
		t.Cleanup(func() { _ = pw.Close() })
		method, body = http.MethodPost, pr
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://peer.invalid/errors", body)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if op.upload {
		req.ContentLength = -1
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, err := tr.RoundTrip(req)
		if err != nil {
			return
		}
		// An open response keeps the stream alive until the test ends: closing
		// it would reset the stream, whatever the row is about.
		<-ctx.Done()
		_ = res.Body.Close()
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitFor(t, started, "the handler reaching the failure")
	if f.trigger != nil {
		f.trigger(cancel, host)
	}
	var o outcome
	select {
	case o = <-outcomes:
	case <-time.After(testWait):
		t.Fatalf("the handler did not return within %v", testWait)
	}
	for _, s := range o.setup {
		t.Error(s)
	}
	if len(o.setup) == 0 && o.err == nil {
		t.Fatal("the call returned no error")
	}
	if o.err != nil {
		if bad := forkTypesIn(o.err); len(bad) > 0 {
			t.Errorf("error %v (%T) holds fork types %v", o.err, o.err, bad)
		}
		if want := f.want(o.err); want != "" {
			t.Errorf("error = %v (%T), want %s", o.err, o.err, want)
		}
	}
	if o.closeErr != nil {
		t.Errorf("Body.Close = %v, want nil", o.closeErr)
	}
}
