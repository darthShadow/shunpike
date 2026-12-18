package device

import "errors"

// Errors a caller branches on. The text of each is its code.
var (
	// ErrStale answers a credential call whose request was superseded.
	ErrStale = errors.New("stale")
	// ErrNotReady answers a StageRoute with Wait that found no ready path: no
	// host, a suspended app or the wait budget ran out. It also answers an
	// Activate of a stage that expired, was discarded or that the recheck at
	// activation refuses. It raises no action.
	ErrNotReady = errors.New("not_ready")
	// ErrNotRunnable answers a StageRoute that cannot carry the route directly;
	// the route's fallback or stop action is already in Status. StageRoute returns
	// it inside an OpenError.
	ErrNotRunnable = errors.New("plan_not_runnable")
	// ErrClosed answers a call on a closed Client.
	ErrClosed = errors.New("closed")
	// ErrInvalid answers an argument the Client refuses; its text goes on after
	// ": " as the detail.
	ErrInvalid = errors.New("invalid_argument")
)

// RouteRef names one open of a route: its ID and the serial the Client minted for
// it. A route opened again under the same ID has a new serial, so a call about
// the retired open reaches nothing of the route that replaced it.
type RouteRef struct {
	ID     string
	Serial uint64
}

// OpenError is the error StageRoute returns when it raised a failure action for
// the stage's own serial. Err wraps ErrNotRunnable.
type OpenError struct {
	Ref RouteRef
	Err error
}

func (e *OpenError) Error() string { return e.Err.Error() }

func (e *OpenError) Unwrap() error { return e.Err }

// Intent says how soon the app will use the direct path.
type Intent int

// The values of Intent.
const (
	// IntentLikely means use is likely soon; the warm controller decides.
	IntentLikely Intent = iota + 1
	// IntentCommitted means use starts now.
	IntentCommitted
)

// QueryRule says which request queries a Resource accepts.
type QueryRule int

// The values of QueryRule.
const (
	// QueryAny accepts every query.
	QueryAny QueryRule = iota
	// QueryExact accepts only Resource.RawQuery, byte for byte.
	QueryExact
	// QueryIdentity accepts a query that carries every parameter of
	// Resource.RawQuery with its value, and no other parameter than those named
	// in Resource.Extra.
	QueryIdentity
)

// ActionKind names what an Action asks of the app.
type ActionKind int

// The values of ActionKind.
const (
	// ActionCredential asks for a new credential: Action.RequestID names the
	// request, Action.Reason says why (missing, renew, invalid_token,
	// policy_changed or key_rotated) and Action.NodeKey is the public key the
	// credential must be bound to. SetCredential, RefuseCredential or RotateKey
	// with that request ID satisfies it.
	ActionCredential ActionKind = iota + 1
	// ActionRefused reports a coordination status the host listed in
	// Host.StopOn: coordination stopped, Action.Op and Action.Status say which
	// request and status. The next SetHost or RefreshHost satisfies it.
	ActionRefused
	// ActionFallback asks the app to play Action.RouteID on its own stack;
	// Action.RequireHTTP11 says whether to pin HTTP/1.1. CloseRoute of the open
	// that raised it, DismissAction or the activation of a stage that replaces the
	// route satisfies it.
	ActionFallback
	// ActionStop asks the app to stop Action.RouteID: strict mode never falls
	// back. CloseRoute of the open that raised it or DismissAction satisfies it.
	ActionStop
	// ActionSample asks the app to read Action.MaxBytes within Action.MaxMs on
	// its own stack and report the result through RecordReading with
	// Action.SampleID. RecordReading, FailSample, DismissAction or CloseRoute of the
	// open that raised it satisfies it.
	ActionSample
	// ActionReopen asks the app to open Action.RouteIDs again after the gateway
	// restarted. The activation of a stage for a route, or DismissAction with that
	// route, satisfies its entry; DismissAction without a route satisfies the whole
	// request.
	ActionReopen
)

// String returns the action kind's label.
func (k ActionKind) String() string {
	switch k {
	case ActionCredential:
		return "credential"
	case ActionRefused:
		return "refused"
	case ActionFallback:
		return "fallback"
	case ActionStop:
		return "stop"
	case ActionSample:
		return "sample"
	case ActionReopen:
		return "reopen"
	}
	return "unknown"
}

// Action is something the Client needs the app to do. It stays in Status.Actions
// until the call that satisfies it.
type Action struct {
	Kind       ActionKind
	ID         string // names the action; stable while it is pending
	Generation int64  // the Status generation that raised it
	// RequestID, Reason and NodeKey describe an ActionCredential. NodeKey is the
	// public key in its "nodekey:" and 64 lowercase hex digit form.
	RequestID string
	Reason    string // credential, fallback and stop reasons
	NodeKey   string
	// RouteID names the route of ActionFallback, ActionStop and ActionSample;
	// RouteIDs lists the routes of ActionReopen.
	RouteID  string
	RouteIDs []string
	// serial is the serial of the open that raised a fallback, stop or sample, so a
	// failed stage's action is told from the live route's of the same ID.
	serial uint64
	// SampleID, MaxBytes, MaxMs and RequireHTTP11 describe an ActionSample;
	// ActionFallback also carries RequireHTTP11.
	SampleID      string
	MaxBytes      int64
	MaxMs         int64
	RequireHTTP11 bool
	// Op and Status describe an ActionRefused: the coordination request
	// ("register", "netmap" or "signal") and the HTTP status it was answered with.
	Op     string
	Status int
}

// FactLocalNetworkDenied is the Status fact that says the operating system
// denied a send to a local-network address, as Android does for an app
// without its local-network permission.
const FactLocalNetworkDenied = "local_network_denied"

// Status is the Client's state as labels: it carries no engine, socket or
// timer. Generation changes whenever anything else in Status does.
type Status struct {
	Generation int64
	Engine     string // off, starting or active
	Path       string // local, direct or regular
	Advice     string // direct or regular
	// AdviceReason says why Advice is regular: local_route, no_credential,
	// host_unavailable, a reason given to RefuseCredential, udp_blocked,
	// udp_slow, direct_unavailable, path_unconfirmed or path_not_found.
	// path_not_found: a search on this route epoch ran policy.PathSearchBound
	// with a counting credential and working coordination and found no path; it
	// ends when a path appears, the epoch changes, the host's identity or
	// availability changes, or policy.PathMissExpiry passes. It is empty when
	// Advice is direct.
	AdviceReason string
	// Offered says the host is available as the Client holds it, whatever the
	// Local route or a refusal says.
	Offered bool
	// Refusal is the reason given to RefuseCredential while that refusal holds;
	// empty when none does. AdviceReason shows local_route over it.
	Refusal string
	// Enrolled says a credential counts for advice now: set, unexpired, and not
	// stopped from counting by a strict-mode change or a refusal.
	Enrolled bool
	// Facts are the live network facts, sorted: udp_blocked, udp_slow,
	// direct_unavailable and local_network_denied. The last one says the OS
	// denied a send to the local network, so the engine skips local candidates
	// until the route epoch changes; it never changes advice.
	Facts []string
	// LowPower mirrors the OS's low power switch. It changes no advice: low power
	// only skips the detail-page pre-warm.
	LowPower bool
	Actions  []Action
}

// ComparedReading is a Reading with its age.
type ComparedReading struct {
	Reading
	AgeS int64
}

// Comparison holds the latest Direct and regular readings of the current route
// epoch. Either can be nil.
type Comparison struct {
	Direct, Regular *ComparedReading
	Comparable      bool   // same route epoch, both fresh, one connection each
	Reason          string // why the pair is not comparable; empty when it is
}

// Interface is one network interface of the platform snapshot.
type Interface struct {
	Name  string   `json:"name"`
	Index int      `json:"index"`
	MTU   int      `json:"mtu"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs"` // CIDR strings
}

// Platform is the process-wide platform state that the platform glue observes.
type Platform struct {
	LowPower bool `json:"low_power"` // the OS's low power switch is on
	// Foreground is false when the app is not on screen. A Client that holds no
	// background media claim (Client.SetBackgroundMedia) then closes its gateway
	// listener, binds nothing and stops its engine, until the app is in the
	// foreground again. This holds on every platform; the glue of one that keeps
	// the engine running in the background leaves Foreground true.
	Foreground bool  `json:"foreground"`
	RouteEpoch int64 `json:"route_epoch"` // raised on each network change the glue observes
	// Interfaces and DefaultRouteInterface are the interface snapshot of a
	// platform whose engine cannot read it (Android).
	Interfaces            []Interface `json:"interfaces,omitempty"`
	DefaultRouteInterface string      `json:"default_route_interface,omitempty"`
}
