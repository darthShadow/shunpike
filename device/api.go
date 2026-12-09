package device

import (
	"log/slog"

	"github.com/darthShadow/shunpike/coordination/protocol"
)

// Config creates a Client.
type Config struct {
	NodeKey []byte       // 32-byte node private key; empty makes a new one
	Logger  *slog.Logger // nil discards
}

// Host says how to reach the app's server directly. A zero Host, or
// Available false, makes every advice regular.
type Host struct {
	Available        bool
	Origin           string           // https://host[:port] that the app's URLs name
	CoordinationURL  string           // absolute https base of registration, netmap and signal
	NodeKey          protocol.NodeKey // the host engine's node key
	TLSPin           string           // base64 SHA-256 of the host's SubjectPublicKeyInfo
	STUNServers      []string
	ACKDecimation    *bool // nil keeps the default
	ReceiveWindowMiB int   // 0 keeps the default
	Quiet            bool  // the host follows quiet devices
	StopOn           []int // coordination statuses that stop coordination until the next SetHost and raise ActionRefused
}

// Advice is the answer to Advise.
type Advice struct {
	Direct        bool
	RequireHTTP11 bool
	Reason        string
}

// Route is one request the app wants carried over the direct path, or, with
// Regular, one it plays on its own stack.
type Route struct {
	ID       string // the app's name for it; actions carry it
	NeedKbps int64  // the media's bitrate; 0 when unknown. A plan route, Regular included, records it as this epoch's last need; a route with a one-shot resource (a probe) does not
	Paced    bool   // the host paces delivery; the slow-UDP rule skips it
	// Regular: the app plays this route on its own stack. OpenRoute records
	// NeedKbps, serves nothing, returns no URL and holds no demand; it ends a
	// committed intent's demand, so the warm controller's "regular plan
	// commits" row applies.
	Regular bool
	// Wait: OpenRoute registers the route's demand first, then waits up to the
	// readiness budget for a ready path and opens on it. When none comes, because
	// the host is gone, the app is suspended or the budget ran out, it returns
	// ErrNotReady, drops the demand and raises no action.
	Wait      bool
	Resources []Resource
}

// Resource is one request path the gateway serves for a route.
type Resource struct {
	Path     string    // path at the host, from its root
	RawQuery string    // the resource's query, for QueryExact and QueryIdentity
	Child    bool      // match one more path segment under Path instead of Path
	Query    QueryRule // QueryAny, QueryExact or QueryIdentity
	Extra    []string  // names QueryIdentity also accepts
	OneShot  bool      // one GET, revoked when it ends or 10 s after OpenRoute
}

// Reading is one finished throughput measurement.
type Reading struct {
	Direct        bool
	Kbps, Bytes   int64
	Ms            int64
	StartedUnixMs int64
	Lanes         int
	Source        string // manual, quick, sample
	Protocol      string // h1, h2, h3
	LowerBound    bool
	SampleID      string
}
