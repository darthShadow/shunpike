package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device"
)

// maxResponse bounds a JSON response of the example host.
const maxResponse = 1 << 16

// enrollResponse is the JSON body of the host's /enroll. CredentialHeader is the
// value of the Authorization header on every coordination request.
type enrollResponse struct {
	HostNodeKey      string `json:"host_node_key"`
	HostOrigin       string `json:"host_origin"`
	CoordinationURL  string `json:"coordination_url"`
	SpeedTestURL     string `json:"speed_test_url"`
	TLSPin           string `json:"tls_pin"`
	CredentialHeader string `json:"credential_header"`
	ExpiresUnixMS    int64  `json:"expires_unix_ms"`
}

// statusError is an unexpected HTTP status of the example host.
type statusError struct {
	path string
	code int
}

func (e *statusError) Error() string { return fmt.Sprintf("%s answered %d", e.path, e.code) }

// post sends a JSON request to one of the host's example routes with the dev
// token, and decodes a JSON answer into out when out is not nil.
func (c *client) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.o.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return &statusError{path: path, code: resp.StatusCode}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(out)
}

// enroll asks the host to enroll this device under nodeKey, replacing any key the
// same account and device name held before.
func (c *client) enroll(ctx context.Context, nodeKey string) (enrollResponse, error) {
	var resp enrollResponse
	err := c.post(ctx, "/enroll", struct {
		Account string `json:"account"`
		Device  string `json:"device"`
		NodeKey string `json:"node_key"`
	}{c.o.account, c.o.device, nodeKey}, &resp)
	return resp, err
}

// enrollWithHost learns the host's identity from a first enrollment, hands it to
// the device package, and waits until the package holds a credential. The device
// package raises its own credential requests from then on, and
// answerCredentials answers them the same way.
func (c *client) enrollWithHost(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.o.timeout)
	defer cancel()
	resp, err := c.enroll(ctx, c.key.String())
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	var hostKey protocol.NodeKey
	if err := hostKey.UnmarshalText([]byte(resp.HostNodeKey)); err != nil {
		return fmt.Errorf("host node key: %w", err)
	}
	err = c.dev.SetHost(device.Host{
		Available:       true,
		Origin:          resp.HostOrigin,
		CoordinationURL: resp.CoordinationURL,
		NodeKey:         hostKey,
		TLSPin:          resp.TLSPin,
		SpeedTestURL:    resp.SpeedTestURL,
	})
	if err != nil {
		return fmt.Errorf("set host: %w", err)
	}
	c.dev.NoteIntent(device.IntentCommitted)
	go c.answerCredentials(context.WithoutCancel(ctx))
	for gen := int64(0); !c.dev.Status().Enrolled; {
		if gen, err = c.dev.WaitChange(ctx, gen); err != nil {
			return fmt.Errorf("wait for a credential: %w", err)
		}
	}
	return nil
}

// authorize adds the device's credential to a request of a speed test on the
// regular route. It is the Client's Config.RegularAuth.
func (c *client) authorize(r *http.Request) error {
	cred := c.credential.Load()
	if cred == nil {
		return errors.New("no credential yet")
	}
	r.Header.Set("Authorization", *cred)
	return nil
}

// answerCredentials answers each ActionCredential the device package raises until
// the Client closes.
func (c *client) answerCredentials(ctx context.Context) {
	for {
		st := c.dev.Status()
		for _, a := range st.Actions {
			if a.Kind == device.ActionCredential {
				c.answer(ctx, a)
			}
		}
		if _, err := c.dev.WaitChange(ctx, st.Generation); err != nil {
			return
		}
	}
}

// answer answers one credential request. A missing, expiring or rotated
// credential is enrolled again. A device that logged out, and a credential the
// host rejected or whose policy changed, are refused: enrolling again would undo
// a logout, or take the enrollment back from the device that replaced this one.
// The whole answer runs under the session lock that withdraw takes, so a renewal
// that began before a logout has finished its enrollment before the logout removes
// it, and one that begins after the logout is refused.
func (c *client) answer(ctx context.Context, a device.Action) {
	c.session.Lock()
	defer c.session.Unlock()
	var err error
	switch {
	case c.loggedOut:
		err = c.dev.RefuseCredential(a.RequestID, "logged_out")
	case a.Reason == "missing" || a.Reason == "renew" || a.Reason == "key_rotated":
		err = c.enrollFor(ctx, a)
	default:
		err = c.dev.RefuseCredential(a.RequestID, a.Reason)
	}
	if err != nil && !errors.Is(err, device.ErrStale) && !errors.Is(err, device.ErrClosed) {
		c.log.Warn("credential request failed", "reason", a.Reason, "error", err)
	}
}

// enrollFor enrolls the key the request names and installs the credential, or
// refuses or defers the request when the host does not enroll it.
func (c *client) enrollFor(ctx context.Context, a device.Action) error {
	ctx, cancel := context.WithTimeout(ctx, c.o.timeout)
	defer cancel()
	resp, err := c.enroll(ctx, a.NodeKey)
	var se *statusError
	switch {
	case errors.As(err, &se) && (se.code == http.StatusUnauthorized || se.code == http.StatusForbidden):
		return c.dev.RefuseCredential(a.RequestID, "refused")
	case err != nil:
		c.log.Warn("enrollment failed", "error", err)
		return c.dev.DeferCredential(a.RequestID)
	}
	// Stored first: once the Client holds a credential, a speed test may ask for it.
	c.credential.Store(&resp.CredentialHeader)
	h := http.Header{}
	h.Set("Authorization", resp.CredentialHeader)
	return c.dev.SetCredential(a.RequestID, h, time.UnixMilli(resp.ExpiresUnixMS))
}
