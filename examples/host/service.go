package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/engine/peerhttp3"
	"github.com/darthShadow/shunpike/host"
)

const (
	// credentialPrefix starts the value of the credential header.
	credentialPrefix = "Bearer "
	// maxBody bounds a request body of the example routes.
	maxBody = 4 << 10
	// speedTestPath is where the speed test handler is mounted, on the direct path
	// and on the HTTPS listener alike, so a device finds both at one URL.
	speedTestPath = "/speedtest"
)

// auth issues and checks the credentials of enrolled devices, and checks the dev
// token. It is example-only: it keeps no state beyond one random secret, so a
// restart revokes every credential.
type auth struct {
	secret   []byte
	devToken string
	ttl      time.Duration
}

func newAuth(secret []byte, devToken string, ttl time.Duration) *auth {
	return &auth{secret: secret, devToken: devToken, ttl: ttl}
}

// credential is the signed content of a device's credential.
type credential struct {
	Account string `json:"a"`
	Device  string `json:"d"`
	NodeKey string `json:"k"`
	Expires int64  `json:"e"` // Unix milliseconds
}

func (a *auth) mac(payload string) []byte {
	m := hmac.New(sha256.New, a.secret)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// issue signs a credential for ref's device holding k, valid until exp.
func (a *auth) issue(ref server.DeviceRef, k protocol.NodeKey, exp time.Time) (string, error) {
	body, err := json.Marshal(credential{Account: string(ref.Account), Device: string(ref.Device), NodeKey: k.String(), Expires: exp.UnixMilli()})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + base64.RawURLEncoding.EncodeToString(a.mac(payload)), nil
}

// bearer returns the value after "Bearer " in r's Authorization header, or "".
func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), credentialPrefix)
	if !ok {
		return ""
	}
	return v
}

// authorize verifies a device credential. It is the host.AuthorizeFunc of the
// coordination routes: it proves who the caller claims to be, and the store then
// decides whether that device is still enrolled.
func (a *auth) authorize(r *http.Request) (server.Principal, error) {
	payload, sig, ok := strings.Cut(bearer(r), ".")
	if !ok {
		return server.Principal{}, fmt.Errorf("%w: no credential", server.ErrUnauthorized)
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, a.mac(payload)) {
		return server.Principal{}, fmt.Errorf("%w: bad signature", server.ErrUnauthorized)
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return server.Principal{}, fmt.Errorf("%w: bad payload", server.ErrUnauthorized)
	}
	var c credential
	if err := json.Unmarshal(body, &c); err != nil {
		return server.Principal{}, fmt.Errorf("%w: bad payload", server.ErrUnauthorized)
	}
	var k protocol.NodeKey
	if err := k.UnmarshalText([]byte(c.NodeKey)); err != nil {
		return server.Principal{}, fmt.Errorf("%w: bad node key", server.ErrUnauthorized)
	}
	exp := time.UnixMilli(c.Expires)
	if !time.Now().Before(exp) {
		return server.Principal{}, fmt.Errorf("%w: expired", server.ErrUnauthorized)
	}
	return server.Principal{Ref: server.DeviceRef{Account: server.AccountID(c.Account), Device: server.DeviceID(c.Device)}, NodeKey: k, Expires: exp}, nil
}

// speedTestAuthorize is the authorize of the speed test handler: it names the
// device a test belongs to. A direct request is served on its connection's
// source-attributed peer key, which counts test slots and does not prove who
// called; the handler checks that its lease still holds. On the HTTPS listener a
// device names the key with its bearer credential and must hold a live
// enrollment (Coordination.Authorize reads the store, so the device needs no
// registration). Both routes return the node key, so one device has one slot
// across them. tests counts every call, a refused caller's included.
func speedTestAuthorize(a *auth, coord *host.Coordination, tests *atomic.Int64) func(*http.Request) (string, bool) {
	return func(r *http.Request) (string, bool) {
		tests.Add(1)
		if conn, ok := peerhttp3.ConnFromContext(r.Context()); ok {
			return conn.Peer().String(), true
		}
		p, err := a.authorize(r)
		if err != nil {
			return "", false
		}
		if _, err := coord.Authorize(r.Context(), p); err != nil {
			return "", false
		}
		return p.NodeKey.String(), true
	}
}

// requireDevToken runs next only for a request that carries the dev token. With
// no token configured it refuses every request. The token travels in a header a
// browser never adds on its own, so these routes need no CSRF guard.
func (a *auth) requireDevToken(next http.HandlerFunc) http.Handler {
	want := sha256.Sum256([]byte(a.devToken))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256([]byte(bearer(r)))
		if a.devToken == "" || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	})
}

// signals counts the signaling streams being served, per node key.
type signals struct {
	mu   sync.Mutex
	open map[protocol.NodeKey]int
}

func newSignals() *signals { return &signals{open: map[protocol.NodeKey]int{}} }

func (s *signals) add(k protocol.NodeKey, delta int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[k] += delta; s.open[k] == 0 {
		delete(s.open, k)
	}
}

func (s *signals) isOpen(k protocol.NodeKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open[k] > 0
}

// service is the example's HTTP surface over one Coordination and its Host.
type service struct {
	auth   *auth
	coord  *host.Coordination
	host   *host.Host
	site   *site
	sig    *signals
	origin string
	pin    string
	log    *slog.Logger
	// speed is the speed test handler, the one the direct path mounts too, so both
	// routes share its slots.
	speed http.Handler
	// stopping is set when the host starts to stop.
	stopping atomic.Bool
}

func (s *service) coordinationURL() string { return s.origin + "/direct" }

// handler returns the HTTPS listener's handler. app serves the application's own
// routes at the root.
func (s *service) handler(app http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /enroll", s.auth.requireDevToken(s.enroll))
	mux.Handle("POST /withdraw", s.auth.requireDevToken(s.withdraw))
	mux.Handle("GET /state", s.auth.requireDevToken(s.state))
	mux.Handle("/direct/", http.StripPrefix("/direct", s.trackSignals(s.coord.Handler(s.auth.authorize))))
	mux.Handle(speedTestPath+"/", http.StripPrefix(speedTestPath, unavailableWhen(&s.stopping, s.speed)))
	mux.Handle("/", app)
	return mux
}

// unavailableWhen answers 503 in place of next once stopping is set. The speed
// test handler cannot see an HTTPS server stop, and a test that started then
// would hold up the shutdown. next gets the server's own ResponseWriter, which
// takes the deadlines a test sets.
func unavailableWhen(stopping *atomic.Bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stopping.Load() {
			// The connection closes, so an upload's body is not read first.
			if r.ContentLength != 0 {
				w.Header().Set("Connection", "close")
			}
			w.Header().Set("Retry-After", "5")
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// trackSignals counts the /signal requests of verified credentials while they are
// served, which is as long as their streams last. A request that the store later
// refuses is counted for as long as the refusal takes.
func (s *service) trackSignals(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/signal" {
			if p, err := s.auth.authorize(r); err == nil {
				s.sig.add(p.NodeKey, 1)
				defer s.sig.add(p.NodeKey, -1)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// deviceRequest names a device in /enroll and /withdraw.
type deviceRequest struct {
	Account string `json:"account"`
	Device  string `json:"device"`
	NodeKey string `json:"node_key,omitempty"`
}

func (d deviceRequest) ref() (server.DeviceRef, error) {
	if d.Account == "" || d.Device == "" {
		return server.DeviceRef{}, errors.New("account and device are required")
	}
	return server.DeviceRef{Account: server.AccountID(d.Account), Device: server.DeviceID(d.Device)}, nil
}

func decodeDevice(w http.ResponseWriter, r *http.Request) (deviceRequest, bool) {
	var d deviceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&d); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return d, false
	}
	return d, true
}

// enrollResponse is the JSON body of a successful /enroll. CredentialHeader is the
// value the device sends in its Authorization header on every coordination
// request.
type enrollResponse struct {
	HostNodeKey      string `json:"host_node_key"`
	HostOrigin       string `json:"host_origin"`
	CoordinationURL  string `json:"coordination_url"`
	SpeedTestURL     string `json:"speed_test_url"`
	TLSPin           string `json:"tls_pin"`
	CredentialHeader string `json:"credential_header"`
	ExpiresUnixMS    int64  `json:"expires_unix_ms"`
}

// enroll writes the device's lease and answers with what it needs to reach this
// host. A second enrollment of the same device under another key replaces the
// first: the first key's connections close.
func (s *service) enroll(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeDevice(w, r)
	if !ok {
		return
	}
	ref, err := req.ref()
	var k protocol.NodeKey
	if err == nil {
		err = k.UnmarshalText([]byte(req.NodeKey))
	}
	if err != nil {
		http.Error(w, "invalid enrollment", http.StatusBadRequest)
		return
	}
	exp := time.Now().Add(s.auth.ttl)
	if _, err := s.coord.Enroll(r.Context(), ref, k, nil, nil, exp); err != nil {
		s.fail(w, "enroll", err)
		return
	}
	cred, err := s.auth.issue(ref, k, exp)
	if err != nil {
		s.fail(w, "issue credential", err)
		return
	}
	s.log.Info("enrolled", "account", ref.Account, "device", ref.Device, "node_key", k.String())
	writeJSON(w, enrollResponse{
		HostNodeKey:      s.host.Status().NodeKey.String(),
		HostOrigin:       s.origin,
		CoordinationURL:  s.coordinationURL(),
		SpeedTestURL:     s.origin + speedTestPath,
		TLSPin:           s.pin,
		CredentialHeader: credentialPrefix + cred,
		ExpiresUnixMS:    exp.UnixMilli(),
	})
}

// withdraw removes the device's lease, as a logout does, and closes its
// connections.
func (s *service) withdraw(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeDevice(w, r)
	if !ok {
		return
	}
	ref, err := req.ref()
	if err != nil {
		http.Error(w, "invalid withdrawal", http.StatusBadRequest)
		return
	}
	err = s.coord.Withdraw(r.Context(), ref)
	s.log.Info("withdrawn", "account", ref.Account, "device", ref.Device)
	if err != nil {
		s.fail(w, "withdraw", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// stateResponse is the JSON body of /state.
type stateResponse struct {
	// DirectRequests and RegularRequests count the requests that reached the
	// application's routes over each transport.
	DirectRequests  int64 `json:"direct_requests"`
	RegularRequests int64 `json:"regular_requests"`
	// TestRequests counts the requests the speed test handler asked its authorize
	// about, over either transport.
	TestRequests int64 `json:"test_requests"`
	// QUICConns is the number of QUIC connections the host holds with node_key.
	QUICConns int `json:"quic_conns"`
	// SignalOpen says a signaling stream of node_key is being served.
	SignalOpen bool `json:"signal_open"`
}

// state reports what the host holds for the device key in the query, so a test
// can see that a withdrawn or replaced key's connections closed.
func (s *service) state(w http.ResponseWriter, r *http.Request) {
	var k protocol.NodeKey
	if err := k.UnmarshalText([]byte(r.URL.Query().Get("node_key"))); err != nil {
		http.Error(w, "invalid node_key", http.StatusBadRequest)
		return
	}
	writeJSON(w, stateResponse{
		DirectRequests:  s.site.direct.Load(),
		RegularRequests: s.site.regular.Load(),
		TestRequests:    s.site.tests.Load(),
		QUICConns:       len(s.host.Link(k).Conns),
		SignalOpen:      s.sig.isOpen(k),
	})
}

// fail answers an enrollment error with the status that tells the caller what to
// do: its input was refused, the key or the account's device count conflicts with
// an existing enrollment, or the store was unavailable.
func (s *service) fail(w http.ResponseWriter, op string, err error) {
	s.log.Warn("example route failed", "op", op, "error", err)
	switch {
	case errors.Is(err, protocol.ErrInvalid):
		http.Error(w, "invalid", http.StatusBadRequest)
	case errors.Is(err, server.ErrNodeKeyConflict):
		http.Error(w, "node key already enrolled", http.StatusConflict)
	case errors.Is(err, server.ErrDeviceLimit):
		http.Error(w, "device limit reached", http.StatusForbidden)
	case errors.Is(err, server.ErrUnavailable):
		w.Header().Set("Retry-After", "5")
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
