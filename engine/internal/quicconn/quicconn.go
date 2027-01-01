// Package quicconn is the bridge between package engine and the packages that
// build on it inside this module, such as engine/peerhttp3. It gives them the
// raw QUIC connection, a dial that takes a QUIC configuration adjustment, the
// engine's drain channel and its error translation, none of which package
// engine exports, because the engine's API holds no quic-go type. It also gives
// them the lease check of a connection's peer, the signals that connections
// opened before may be dead, and the engine's record of who installed its peers.
//
// Go's internal rule limits importers to engine/..., and this package imports
// no engine package: engine registers its functions in init, so there is no
// import cycle. Values typed any are *engine.Engine, *engine.Conn and
// engine.Policy.
package quicconn

import (
	"context"
	"sync"

	"github.com/quic-go/quic-go"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// InstallRecord says whose peers an engine has, for callers that take turns on
// one engine, such as successive coordination runs. Each holds Mu while it
// replaces or removes the peers. The zero value is ready.
type InstallRecord struct {
	Mu     sync.Mutex
	Number uint64 // the number of the caller that installed the peers; zero before the first
}

// Hooks are the functions package engine registers once, in init.
type Hooks struct {
	// Raw returns the QUIC connection under a *engine.Conn.
	Raw func(conn any) *quic.Conn
	// Dial runs Engine.Dial's admission, pinning and error translation. It
	// applies adjust, when set, to the QUIC configuration before the dial, and
	// returns a *engine.Conn.
	Dial func(ctx context.Context, eng any, peer protocol.NodeKey, protoName string, closeCode uint64, pin string, policy any, adjust func(*quic.Config)) (any, error)
	// Draining returns the channel Engine.Shutdown closes.
	Draining func(eng any) <-chan struct{}
	// Network returns a context that ends when the TCP connections of the
	// *engine.Engine's clients may be dead.
	Network func(eng any) context.Context
	// Rebound returns a context that ends at the *engine.Engine's next Rebind.
	Rebound func(eng any) context.Context
	// Installed returns the InstallRecord of a *engine.Engine.
	Installed func(eng any) *InstallRecord
	// LeaseHeld reports whether the peer of a *engine.Conn still holds a lease
	// on its engine.
	LeaseHeld func(conn any) bool
	// TranslateError converts a quic-go error into an engine error.
	TranslateError func(err error) error
}

var hooks Hooks

// Register installs the hooks. Package engine calls it once, in init.
func Register(h Hooks) { hooks = h }

// Raw returns the QUIC connection under conn, a *engine.Conn.
func Raw(conn any) *quic.Conn { return hooks.Raw(conn) }

// Dial dials peer on eng, a *engine.Engine, with policy, an engine.Policy,
// and returns a *engine.Conn.
func Dial(ctx context.Context, eng any, peer protocol.NodeKey, protoName string, closeCode uint64, pin string, policy any, adjust func(*quic.Config)) (any, error) {
	return hooks.Dial(ctx, eng, peer, protoName, closeCode, pin, policy, adjust)
}

// Draining returns the channel eng closes when its Shutdown starts.
func Draining(eng any) <-chan struct{} { return hooks.Draining(eng) }

// Network returns a context that ends when a TCP connection opened on eng's
// network may be dead with nothing to say so: at eng's next Rebind, and at a
// network change that asks for new sockets but keeps the UDP ones.
func Network(eng any) context.Context { return hooks.Network(eng) }

// Rebound returns a context that ends when eng next rebinds its sockets. A QUIC
// connection over them that was idle or waiting then may be dead with nothing to
// say so.
func Rebound(eng any) context.Context { return hooks.Rebound(eng) }

// Installed returns eng's InstallRecord, which lives as long as eng.
func Installed(eng any) *InstallRecord { return hooks.Installed(eng) }

// LeaseHeld reports whether the peer of conn, a *engine.Conn, still holds a
// lease.
func LeaseHeld(conn any) bool { return hooks.LeaseHeld(conn) }

// TranslateError returns err as an engine error, so that no quic-go or
// Tailscale type remains in its unwrap chain.
func TranslateError(err error) error { return hooks.TranslateError(err) }
