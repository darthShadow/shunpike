# Getting Started

This guide shows three ways to start with Shunpike:

1. Run the complete, working example server and client in [`examples/`](../examples/README.md).
2. Read the `host` and `device` sketches below to see how direct HTTP/3 fits into an existing Go server and client.
3. Run a custom QUIC protocol directly on `engine`.

Before you ship anything built with Shunpike, read [What Your Program Must Handle](INTEGRATION.md).

## Add Shunpike to Your Go Module

Shunpike requires Go `1.27.5` (matching [`go.mod`](../go.mod) and [`examples/go.mod`](../examples/go.mod)).

In your Go module, add Shunpike at a pinned tag (for example `v0.4.0`):

```sh
go get github.com/darthShadow/shunpike@v0.4.0
```

Then copy both fork `replace` lines from [Using Shunpike](../README.md#using-shunpike) into your own `go.mod`. Go ignores `replace` directives inside dependencies, so your module must carry them.

## Option 1: Run the Built-In Examples

The `examples/` module is the fastest way to run a complete end-to-end setup with TLS 1.3, enrollment, direct HTTP/3 transfer, speed tests, and HTTPS fallback:

```sh
git clone https://github.com/darthShadow/shunpike.git
cd shunpike/examples
```

Follow [`examples/README.md`](../examples/README.md) to create a local development certificate and start `examples/host` and `examples/device`. A working run prints `ready` from the host and two JSON lines from the device showing successful enrollment and a SHA-256-verified direct fetch (`"direct":true`).

## Option 2: Embed `host` and `device` for Direct HTTP/3 (Sketches)

The two files below are **sketches**, not standalone copy-paste programs: they show how `host` and `device` plug into your own HTTPS server, login/enrollment API, and client code. For complete runnable binaries (including the full enrollment, withdrawal, and renewal loop), read [`examples/host`](../examples/host) and [`examples/device`](../examples/device).

### Server Sketch (`host`)

A server creates one `host.Coordination` (control plane, no UDP socket) and attaches one `host.Host` (the running UDP/QUIC engine). Mount `coord.Handler(auth)` on your HTTPS server, serve `appRoutes` on both regular HTTPS and `host.Config.HTTP3`, and call `coord.Enroll` / `coord.Withdraw` from your own login and logout handlers. Pass `STUNServers` (as `host:port`) whenever the host sits behind NAT and does not already have a publicly reachable or advertised address.

```go
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/host"
)

// startServer is a sketch showing how to run host.Coordination, host.Host, and
// an HTTPS listener together until ctx is canceled. Wire your own login and
// logout handlers inside appRoutes to call coord.Enroll and coord.Withdraw;
// see examples/host for a runnable server.
func startServer(ctx context.Context, addr string, cert tls.Certificate, stunServers []string, auth host.AuthorizeFunc, appRoutes http.Handler) error {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	coord, err := host.NewCoordination(host.CoordinationConfig{
		Signaling: &host.SignalingConfig{},
		Logger:    logger,
	})
	if err != nil {
		return err
	}
	defer func() { _ = coord.Close() }()

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}

	// Serve appRoutes on both regular HTTPS and direct HTTP/3.
	// Authenticate every protected direct request inside appRoutes;
	// Conn.Peer() does not cryptographically prove who called.
	h, err := host.Start(ctx, coord, host.Config{
		Origin: "https://server.example:8443",
		Engine: engine.Config{
			// For a stable identity across restarts, save 32 random bytes
			// yourself and pass them to engine.NodePrivateFromBytes.
			PrivateKey:  engine.GenerateNodePrivate(),
			STUNServers: stunServers,
			Serve: &engine.ServeConfig{
				TLS:    tlsCfg,
				Policy: engine.DefaultAcceptPolicy(),
			},
		},
		HTTP3:  appRoutes,
		Logger: logger,
	})
	if err != nil {
		return err
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = h.Shutdown(sctx)
	}()

	httpsMux := http.NewServeMux()
	httpsMux.Handle("/direct/", http.StripPrefix("/direct", coord.Handler(auth)))
	// Inside your login/logout handlers on appRoutes, call:
	//   coord.Enroll(ctx, ref, nodeKey, policy, nil, leaseExpires)
	//   coord.Withdraw(ctx, ref)
	httpsMux.Handle("/", appRoutes)

	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return err
	}
	httpsSrv := &http.Server{Handler: httpsMux}
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	go func() {
		<-srvCtx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpsSrv.Shutdown(sctx)
	}()
	if err := httpsSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
```

### Client Sketch (`device`)

On the client side, `device.Client` manages the engine lifecycle, watches coordination, raises `ActionCredential` when it needs a coordination credential from your server's login/enroll API, advises whether to use direct or regular HTTPS, and serves direct GET and HEAD resources through a token-scoped loopback gateway. Pass `STUNServers` in `device.Host` whenever the client sits behind NAT.

```go
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device"
)

// fetchDirect is a sketch showing the device.Client lifecycle: reporting
// platform state, configuring the host and STUN servers, answering
// ActionCredential requests via your server's enroll API, staging a route,
// checking HTTP status, and stripping token-bearing loopback URLs from errors.
// See examples/device/enroll.go for full refusal, logout, and renewal handling.
func fetchDirect(
	ctx context.Context,
	hostKey protocol.NodeKey,
	tlsPin string,
	stunServers []string,
	enroll func(ctx context.Context, nodeKey string) (http.Header, time.Time, error),
) ([]byte, error) {
	// On Android or Apple platforms, wire device/android or device/apple to
	// device.SetPlatformJSON instead of calling SetPlatform by hand.
	device.SetPlatform(device.Platform{
		Foreground:  true,
		NetworkCost: device.NetworkCostUnmetered,
	})

	// Persist these 32 bytes in production so the device keeps one identity.
	var keyBytes [32]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, err
	}
	dev, err := device.New(device.Config{NodeKey: keyBytes[:]})
	if err != nil {
		return nil, err
	}
	defer func() { _ = dev.Close() }()

	if err := dev.SetHost(device.Host{
		Available:       true,
		Origin:          "https://server.example:8443",
		CoordinationURL: "https://server.example:8443/direct",
		NodeKey:         hostKey,
		TLSPin:          tlsPin,
		STUNServers:     stunServers,
	}); err != nil {
		return nil, err
	}
	dev.NoteIntent(device.IntentCommitted)

	loopCtx, cancelLoop := context.WithCancel(ctx)
	defer cancelLoop()
	go func() {
		for {
			st := dev.Status()
			for _, a := range st.Actions {
				if a.Kind != device.ActionCredential {
					continue
				}
				hdr, exp, err := enroll(loopCtx, a.NodeKey)
				if err != nil {
					_ = dev.DeferCredential(a.RequestID)
					continue
				}
				_ = dev.SetCredential(a.RequestID, hdr, exp)
			}
			if _, err := dev.WaitChange(loopCtx, st.Generation); err != nil {
				return
			}
		}
	}()

	if err := dev.AwaitPath(ctx); err != nil {
		return nil, err // Fall back to regular HTTPS.
	}
	if advice := dev.Advise(ctx); !advice.Direct {
		return nil, errors.New("use regular route: " + advice.Reason)
	}

	staged, err := dev.StageRoute(ctx, device.Route{
		ID:        "item-1",
		Wait:      true,
		Resources: []device.Resource{{Path: "/data"}},
	})
	if err != nil {
		var oe *device.OpenError
		if errors.As(err, &oe) {
			dev.CloseRoute(oe.Ref)
		}
		return nil, err
	}
	if err := staged.Activate(); err != nil {
		staged.Discard()
		return nil, err
	}
	defer dev.CloseRoute(staged.Ref())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, staged.URLs()[0], nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// Drop the loopback URL from transport errors because it carries the route token.
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, ue.Err
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("direct gateway returned status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}
```

If you are building for Android or Apple platforms, wire the Kotlin or Swift glue so `device` knows about network changes, metered networks, app visibility, system TLS roots, and secure key storage. See [`device/android/README.md`](../device/android/README.md) and [`device/apple/README.md`](../device/apple/README.md).

## Option 3: Custom QUIC Protocol Directly on `engine`

If your program does not use HTTP/3 or `device`, you can run any custom protocol over `engine.Engine` using its ALPN name.

The standalone example below opens two engines on loopback (so it needs no STUN servers; across NATs, set `engine.Config.STUNServers` as described in [What Your Program Must Handle](INTEGRATION.md#give-both-ends-a-stun-server)), validates peer keys before calling `SetPeers`, registers a custom protocol, and exchanges a message over a QUIC stream. Returning from an `Engine.Handle` callback closes the connection, so keep serving until `c.Context()` ends or `c.Draining()` closes.

```go
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/darthShadow/shunpike/engine"
)

// rejectLowOrder checks that a 32-byte X25519 public key is not a low-order
// point. Callers that pass untrusted peer keys straight to Engine.SetPeers
// (outside coordination/protocol validation) must run this check first.
func rejectLowOrder(raw [32]byte) error {
	var scalar [32]byte
	scalar[31] = 0x40
	probe, err := ecdh.X25519().NewPrivateKey(scalar[:])
	if err != nil {
		return err
	}
	pub, err := ecdh.X25519().NewPublicKey(raw[:])
	if err != nil {
		return err
	}
	if _, err := probe.ECDH(pub); err != nil {
		return errors.New("low-order X25519 key")
	}
	return nil
}

func runCustomProtocol(ctx context.Context, serverCert tls.Certificate) ([]byte, error) {
	leaf, err := x509.ParseCertificate(serverCert.Certificate[0])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	pin := base64.StdEncoding.EncodeToString(sum[:])

	proto := engine.Protocol{Name: "example-echo/1", CloseCode: 1}

	srv, err := engine.New(ctx, engine.Config{
		PrivateKey: engine.GenerateNodePrivate(),
		Serve: &engine.ServeConfig{
			TLS:    &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}},
			Policy: engine.DefaultAcceptPolicy(),
		},
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = srv.Close() }()

	unregister, err := srv.Handle(proto, func(c *engine.Conn) {
		// Returning from the handler closes the connection, so keep accepting
		// streams until the connection ends or the engine begins draining.
		acceptCtx, stopAccept := context.WithCancel(c.Context())
		defer stopAccept()
		go func() {
			select {
			case <-c.Draining():
				stopAccept()
			case <-acceptCtx.Done():
			}
		}()

		var wg sync.WaitGroup
		defer wg.Wait()
		for {
			s, err := c.AcceptStream(acceptCtx)
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(s, s)
				_ = s.Close()
			}()
		}
	})
	if err != nil {
		return nil, err
	}
	defer unregister()

	cli, err := engine.New(ctx, engine.Config{
		PrivateKey: engine.GenerateNodePrivate(),
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = cli.Close() }()

	for _, k := range [][32]byte{
		[32]byte(srv.PublicKey()),
		[32]byte(srv.DiscoKey()),
		[32]byte(cli.PublicKey()),
		[32]byte(cli.DiscoKey()),
	} {
		if err := rejectLowOrder(k); err != nil {
			return nil, err
		}
	}

	lease := time.Now().Add(time.Minute)
	if err := srv.SetPeers([]engine.Peer{{
		NodeKey:   cli.PublicKey(),
		DiscoKey:  cli.DiscoKey(),
		Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), cli.LocalPort())},
		Expires:   lease,
	}}); err != nil {
		return nil, err
	}
	if err := cli.SetPeers([]engine.Peer{{
		NodeKey:   srv.PublicKey(),
		DiscoKey:  srv.DiscoKey(),
		Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srv.LocalPort())},
		Expires:   lease,
	}}); err != nil {
		return nil, err
	}

	conn, err := cli.Dial(ctx, srv.PublicKey(), engine.DialConfig{
		Protocol: proto,
		Pin:      pin,
		Policy:   engine.DefaultDialPolicy(),
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(proto.CloseCode, "done") }()

	s, err := conn.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := s.Write([]byte("hello")); err != nil {
		return nil, err
	}
	if err := s.Close(); err != nil {
		return nil, err
	}
	return io.ReadAll(s)
}
```

## Next Steps

- Read [What Your Program Must Handle](INTEGRATION.md) for required safety checks, STUN setup, authentication rules, and v0.4.0 limits.
- Read [Networks, Limits, and Troubleshooting](NETWORKS.md) to understand NAT traversal, outage recovery, and diagnostics.
- Read [`coordination/SPEC.md`](../coordination/SPEC.md) if you are writing a non-Go coordination client or custom store.
