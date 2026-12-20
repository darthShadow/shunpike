package engine

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// drainBackstop bounds every wait in the drain table: the cases that must end
// early assert they ended far inside it.
const drainBackstop = 20 * time.Second

// shutdownAsync starts e.Shutdown and returns a channel with its result.
func shutdownAsync(e *Engine, ctx context.Context) <-chan error {
	out := make(chan error, 1)
	go func() { out <- e.Shutdown(ctx) }()
	return out
}

// waitAdmitted waits until the host has admitted n connections from the
// dialer: Dial returns when the dialer's handshake completes, which can be
// before the host's.
func waitAdmitted(t *testing.T, ctx context.Context, rig *routerRig, n int) {
	t.Helper()
	k := nodePublic(rig.dialer.PublicKey())
	poll(t, ctx, func() bool { return connCountOf(rig.host, k) == n })
}

func waitDraining(t *testing.T, ctx context.Context, e *Engine) {
	t.Helper()
	select {
	case <-e.drainingCh:
	case <-ctx.Done():
		t.Fatal("Shutdown never started draining")
	}
}

func shutdownResult(t *testing.T, ctx context.Context, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		t.Fatal("Shutdown did not return")
		return nil
	}
}

// Shutdown drains in the order the engine documents: it refuses new work at
// once, lets handlers finish, and closes what is left with each protocol's
// code.
func TestDrainShutdown(t *testing.T) {
	proto := echoProto
	for _, row := range []struct {
		name string
		run  func(t *testing.T, ctx context.Context, rig *routerRig)
	}{
		{"handler returns on Draining", func(t *testing.T, ctx context.Context, rig *routerRig) {
			mustHandle(t, rig.host, proto, func(c *Conn) { <-c.Draining() })
			c := rig.mustDial(t, ctx, proto)
			waitAdmitted(t, ctx, rig, 1)
			start := time.Now()
			done := shutdownAsync(rig.host, context.Background())
			if err := shutdownResult(t, ctx, done); err != nil {
				t.Fatalf("Shutdown = %v, want nil", err)
			}
			if d := time.Since(start); d > drainBackstop/2 {
				t.Fatalf("Shutdown took %v with a handler that returns at once", d)
			}
			wantCloseCause(t, ctx, c, proto.CloseCode, "handler returned", true)
		}},
		{"handler ignores Draining", func(t *testing.T, ctx context.Context, rig *routerRig) {
			mustHandle(t, rig.host, proto, holdHandler)
			c := rig.mustDial(t, ctx, proto)
			waitAdmitted(t, ctx, rig, 1)
			sctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
			defer cancel()
			err := shutdownResult(t, ctx, shutdownAsync(rig.host, sctx))
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Shutdown = %v, want context.DeadlineExceeded", err)
			}
			wantCloseCause(t, ctx, c, proto.CloseCode, "engine closed", true)
		}},
		{"Dial and Handle refuse", func(t *testing.T, ctx context.Context, rig *routerRig) {
			release := make(chan struct{})
			mustHandle(t, rig.host, proto, func(c *Conn) {
				select {
				case <-release:
				case <-c.Context().Done():
				}
			})
			_ = rig.mustDial(t, ctx, proto)
			waitAdmitted(t, ctx, rig, 1)
			done := shutdownAsync(rig.host, context.Background())
			waitDraining(t, ctx, rig.host)
			if _, err := rig.host.Handle(Protocol{Name: "test-late/1", CloseCode: 1}, holdHandler); !errors.Is(err, ErrShutdown) {
				t.Errorf("Handle while draining = %v, want ErrShutdown", err)
			}
			if _, err := rig.host.Dial(ctx, rig.dialer.PublicKey(), routerDial(rig.pin, proto)); !errors.Is(err, ErrShutdown) {
				t.Errorf("Dial while draining = %v, want ErrShutdown", err)
			}
			close(release)
			if err := shutdownResult(t, ctx, done); err != nil {
				t.Fatalf("Shutdown = %v, want nil", err)
			}
		}},
		{"peer dial refused fast", func(t *testing.T, ctx context.Context, rig *routerRig) {
			release := make(chan struct{})
			mustHandle(t, rig.host, proto, func(c *Conn) {
				select {
				case <-release:
				case <-c.Context().Done():
				}
			})
			_ = rig.mustDial(t, ctx, proto)
			waitAdmitted(t, ctx, rig, 1)
			done := shutdownAsync(rig.host, context.Background())
			waitDraining(t, ctx, rig.host)
			start := time.Now()
			_, err := rig.dial(ctx, proto)
			if !errors.Is(err, ErrProtocolRefused) {
				t.Fatalf("peer dial while draining = %v, want ErrProtocolRefused", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("refusal took %v, want a round trip and not a handshake timeout", d)
			}
			close(release)
			if err := shutdownResult(t, ctx, done); err != nil {
				t.Fatalf("Shutdown = %v, want nil", err)
			}
		}},
		{"Close during Shutdown and repeated Shutdown", func(t *testing.T, ctx context.Context, rig *routerRig) {
			mustHandle(t, rig.host, proto, holdHandler)
			c := rig.mustDial(t, ctx, proto)
			waitAdmitted(t, ctx, rig, 1)
			var results []<-chan error
			for range 3 {
				results = append(results, shutdownAsync(rig.host, context.Background()))
			}
			waitDraining(t, ctx, rig.host)
			start := time.Now()
			closed := make(chan error, 1)
			go func() { closed <- rig.host.Close() }()
			if err := shutdownResult(t, ctx, closed); err != nil {
				t.Fatalf("Close = %v", err)
			}
			var wg sync.WaitGroup
			for _, r := range results {
				wg.Go(func() {
					if err := shutdownResult(t, ctx, r); err != nil {
						t.Errorf("Shutdown = %v, want nil", err)
					}
				})
			}
			wg.Wait()
			if d := time.Since(start); d > drainBackstop/2 {
				t.Fatalf("Close ended the waiting Shutdown calls after %v", d)
			}
			if err := rig.host.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown after Close = %v, want nil", err)
			}
			wantCloseCause(t, ctx, c, proto.CloseCode, "engine closed", true)
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), drainBackstop)
			defer cancel()
			row.run(t, ctx, newRig(t, rigOpts{}))
		})
	}
}
