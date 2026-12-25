package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/coordination/server"
	"github.com/darthShadow/shunpike/host"
)

// TestSpeedTestServesEnrolledDevicesOverHTTPS covers the HTTPS speed test's
// authorization: an enrolled device is served before it ever registers, and is
// refused once it is withdrawn.
func TestSpeedTestServesEnrolledDevicesOverHTTPS(t *testing.T) {
	coord, err := host.NewCoordination(host.CoordinationConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = coord.Close() })
	a := newAuth([]byte("test secret"), "", time.Hour)
	ref := server.DeviceRef{Account: "acct", Device: "phone"}
	k := protocol.NodeKey{31: 1}
	exp := time.Now().Add(time.Hour)
	if _, err := coord.Enroll(t.Context(), ref, k, nil, nil, exp); err != nil {
		t.Fatal(err)
	}
	cred, err := a.issue(ref, k, exp)
	if err != nil {
		t.Fatal(err)
	}
	authorize := speedTestAuthorize(a, coord, new(atomic.Int64))
	r := httptest.NewRequest(http.MethodGet, speedTestPath+"/ping", nil)
	r.Header.Set("Authorization", credentialPrefix+cred)

	if name, ok := authorize(r); !ok || name != k.String() {
		t.Errorf("enrolled, unregistered device: authorize = %q, %v, want its node key and true", name, ok)
	}
	if err := coord.Withdraw(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	if name, ok := authorize(r); ok {
		t.Errorf("withdrawn device: authorize = %q, true, want a refusal", name)
	}
}

// TestFailMapsEnrollmentErrors pins the status a caller gets for each way an
// enrollment can fail: a refused input, a node key another device holds, a full
// account, an unavailable store, and anything else.
func TestFailMapsEnrollmentErrors(t *testing.T) {
	s := &service{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"invalid", protocol.ErrInvalid, http.StatusBadRequest},
		{"node_key_conflict", server.ErrNodeKeyConflict, http.StatusConflict},
		{"device_limit", server.ErrDeviceLimit, http.StatusForbidden},
		{"unavailable", server.ErrUnavailable, http.StatusServiceUnavailable},
		{"other", errors.New("boom"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.fail(rec, "enroll", fmt.Errorf("enroll device: %w", tc.err))
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
		})
	}
}
