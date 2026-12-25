// Package e2e runs the example host and the example device as two processes, as a
// user would, and checks what a device sees and what the host holds. It builds
// both commands, gives the host an ephemeral certificate authority and leaf, and
// trusts that authority in the device through SSL_CERT_FILE, so nothing in the
// device package skips certificate checks and nothing needs the network.
package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	devToken = "e2e-dev-token"
	// streamSize and streamSHA256 describe the host's /stream: 4 MiB in which byte
	// i is i mod 251. The digest comes from that rule, computed apart from the
	// host's code.
	streamSize   = 4 << 20
	streamSHA256 = "a117210941a0b00dcb2d8577e680d84b6fa0eaf760d2afc654c953b9859d54fa"
	// step bounds one wait for a line, a process or a condition.
	step = 90 * time.Second
	// neededBps is the rate the device's check commands ask about.
	neededBps = 25_000_000
)

// commands holds the paths of the two built programs.
var commands struct{ host, device string }

func TestMain(m *testing.M) { os.Exit(runMain(m)) }

func runMain(m *testing.M) int {
	dir, err := os.MkdirTemp("", "shunpike-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	commands.host = filepath.Join(dir, "host")
	commands.device = filepath.Join(dir, "device")
	for out, pkg := range map[string]string{
		commands.host:   "github.com/darthShadow/shunpike/examples/host",
		commands.device: "github.com/darthShadow/shunpike/examples/device",
	} {
		if b, err := exec.Command("go", "build", "-o", out, pkg).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: go build %s: %v\n%s", pkg, err, b)
			return 1
		}
	}
	return m.Run()
}

// authority is an ephemeral certificate authority and one leaf it signed for
// localhost.
type authority struct {
	caFile, certFile, keyFile string
	pool                      *x509.CertPool
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	now := time.Now()
	caKey := newKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shunpike e2e CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER := signCert(t, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, err := x509.ParseCertificate(caDER)
	requireNoError(t, err)

	leafKey := newKey(t)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER := signCert(t, leafTmpl, ca, &leafKey.PublicKey, caKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	requireNoError(t, err)

	dir := t.TempDir()
	a := &authority{
		caFile:   filepath.Join(dir, "ca.pem"),
		certFile: filepath.Join(dir, "cert.pem"),
		keyFile:  filepath.Join(dir, "key.pem"),
		pool:     x509.NewCertPool(),
	}
	a.pool.AddCert(ca)
	writePEM(t, a.caFile, "CERTIFICATE", caDER)
	writePEM(t, a.certFile, "CERTIFICATE", leafDER)
	writePEM(t, a.keyFile, "PRIVATE KEY", keyDER)
	return a
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireNoError(t, err)
	return k
}

func signCert(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	requireNoError(t, err)
	return der
}

func writePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	requireNoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
}

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// lineWriter turns what a process writes into lines on a channel.
type lineWriter struct {
	mu    sync.Mutex
	buf   []byte
	lines chan string
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		w.lines <- string(w.buf[:i])
		w.buf = w.buf[i+1:]
	}
}

// syncBuffer is a bytes.Buffer safe for a process's stderr copier and the test.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// process is one running example command.
type process struct {
	name   string
	cmd    *exec.Cmd
	lines  chan string
	stderr *syncBuffer
	stdin  io.WriteCloser
	done   chan struct{}
}

// start runs path with args. The process is stopped, and its stderr logged when
// the test failed, at the end of the test.
func start(t *testing.T, name, path string, env []string, args ...string) *process {
	t.Helper()
	p := &process{name: name, lines: make(chan string, 1024), stderr: &syncBuffer{}, done: make(chan struct{})}
	p.cmd = exec.Command(path, args...)
	p.cmd.Env = append(os.Environ(), env...)
	p.cmd.Stdout = &lineWriter{lines: p.lines}
	p.cmd.Stderr = p.stderr
	stdin, err := p.cmd.StdinPipe()
	requireNoError(t, err)
	p.stdin = stdin
	requireNoError(t, p.cmd.Start())
	go func() {
		_ = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.done:
		case <-time.After(15 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
		if t.Failed() {
			t.Logf("%s stderr:\n%s", p.name, p.stderr)
		}
	})
	return p
}

// next returns the process's next output line.
func (p *process) next(t *testing.T) string {
	t.Helper()
	select {
	case l := <-p.lines:
		return l
	case <-p.done:
		select {
		case l := <-p.lines:
			return l
		default:
			t.Fatalf("%s exited before it printed another line", p.name)
		}
	case <-time.After(step):
		t.Fatalf("%s printed no line within %s", p.name, step)
	}
	return ""
}

// requireExit requires that the process exits with status 0.
func (p *process) requireExit(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
		if code := p.cmd.ProcessState.ExitCode(); code != 0 {
			t.Fatalf("%s exited with status %d", p.name, code)
		}
	case <-time.After(step):
		t.Fatalf("%s did not exit within %s", p.name, step)
	}
}

// exampleHost is a running example host and a client for its example routes.
type exampleHost struct {
	*process
	origin string
	http   *http.Client
}

func startHost(t *testing.T, a *authority) *exampleHost {
	t.Helper()
	p := start(t, "host", commands.host, nil,
		"--listen", "127.0.0.1:0", "--hostname", "localhost",
		"--tls-cert", a.certFile, "--tls-key", a.keyFile,
		"--dev-token", devToken, "--advertise-ip", "127.0.0.1")
	h := &exampleHost{process: p, http: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: a.pool, MinVersion: tls.VersionTLS13}},
	}}
	var coordinationURL, pin string
	for line := p.next(t); line != "ready"; line = p.next(t) {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "origin":
			h.origin = value
		case "coordination_url":
			coordinationURL = value
		case "tls_pin":
			pin = value
		}
	}
	if h.origin == "" || coordinationURL != h.origin+"/direct" || pin == "" {
		t.Fatalf("host printed origin %q, coordination URL %q and pin %q", h.origin, coordinationURL, pin)
	}
	return h
}

// state is the host's /state answer.
type state struct {
	DirectRequests  int64 `json:"direct_requests"`
	RegularRequests int64 `json:"regular_requests"`
	TestRequests    int64 `json:"test_requests"`
	QUICConns       int   `json:"quic_conns"`
	SignalOpen      bool  `json:"signal_open"`
}

// state asks the host what it holds for the device key.
func (h *exampleHost) state(t *testing.T, nodeKey string) state {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.origin+"/state?node_key="+url.QueryEscape(nodeKey), nil)
	requireNoError(t, err)
	req.Header.Set("Authorization", "Bearer "+devToken)
	resp, err := h.http.Do(req)
	requireNoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /state answered %d", resp.StatusCode)
	}
	var s state
	requireNoError(t, json.NewDecoder(resp.Body).Decode(&s))
	return s
}

// waitFor polls cond until it holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(step)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("not within %s: %s", step, what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// result is one output line of the example device.
type result struct {
	Cmd         string `json:"cmd"`
	OK          bool   `json:"ok"`
	NodeKey     string `json:"node_key"`
	Direct      bool   `json:"direct"`
	Bytes       int64  `json:"bytes"`
	Verdict     string `json:"verdict"`
	Reason      string `json:"reason"`
	Kind        string `json:"kind"`
	Bps         int64  `json:"bps"`
	SHA256      string `json:"sha256"`
	DirectError string `json:"direct_error"`
	Error       string `json:"error"`
	State       string `json:"state"`
}

// exampleDevice is a running example device.
type exampleDevice struct{ *process }

// startDevice runs the example device as name under the test account, with the
// authority trusted through SSL_CERT_FILE.
func startDevice(t *testing.T, h *exampleHost, a *authority, name string, cmds ...string) *exampleDevice {
	t.Helper()
	args := append([]string{
		"--host-url", h.origin, "--token", devToken,
		"--account", "e2e-account", "--device", name, "--timeout", "60s",
	}, cmds...)
	return &exampleDevice{start(t, "device "+name, commands.device, []string{"SSL_CERT_FILE=" + a.caFile}, args...)}
}

// result reads the device's next line and requires that it answers cmd.
func (d *exampleDevice) result(t *testing.T, cmd string) result {
	t.Helper()
	line := d.next(t)
	var r result
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("%s printed %q: %v", d.name, line, err)
	}
	if r.Cmd != cmd {
		t.Fatalf("%s printed %q, want a %q line", d.name, line, cmd)
	}
	return r
}

// enrolled reads the startup line and returns the device's node key.
func (d *exampleDevice) enrolled(t *testing.T) string {
	t.Helper()
	r := d.result(t, "enroll")
	if !r.OK || r.NodeKey == "" {
		t.Fatalf("%s did not enroll: %q", d.name, r.Error)
	}
	return r.NodeKey
}

// directFetch reads the fetch line and requires the 4 MiB stream, intact, over
// the direct path.
func (d *exampleDevice) directFetch(t *testing.T) {
	t.Helper()
	r := d.result(t, "fetch")
	if !r.OK {
		t.Fatalf("%s: fetch failed: %s", d.name, r.Error)
	}
	if !r.Direct {
		t.Fatalf("%s: path is not direct; the bytes came over the regular stack (%s)", d.name, r.DirectError)
	}
	if r.Bytes != streamSize || r.SHA256 != streamSHA256 {
		t.Fatalf("%s: stream is %d bytes with SHA-256 %s, want %d bytes with %s", d.name, r.Bytes, r.SHA256, streamSize, streamSHA256)
	}
}

// release ends the device's wait command.
func (d *exampleDevice) release(t *testing.T) {
	t.Helper()
	_, err := io.WriteString(d.stdin, "\n")
	requireNoError(t, err)
}

// holdsConnections reports whether the host holds a QUIC connection and a
// signaling stream for the key.
func holdsConnections(t *testing.T, h *exampleHost, nodeKey string) func() bool {
	return func() bool {
		s := h.state(t, nodeKey)
		return s.QUICConns > 0 && s.SignalOpen
	}
}

// closedConnections reports whether the host holds neither for the key.
func closedConnections(t *testing.T, h *exampleHost, nodeKey string) func() bool {
	return func() bool {
		s := h.state(t, nodeKey)
		return s.QUICConns == 0 && !s.SignalOpen
	}
}

// TestEnrollAndFetch enrolls a device and reads the host's metadata and its 4 MiB
// stream over the direct path.
func TestEnrollAndFetch(t *testing.T) {
	a := newAuthority(t)
	h := startHost(t, a)
	d := startDevice(t, h, a, "phone", "fetch")

	key := d.enrolled(t)
	d.directFetch(t)
	if s := h.state(t, key); s.DirectRequests < 2 {
		t.Fatalf("the host's direct handler saw %d requests, want the metadata and the stream", s.DirectRequests)
	}
	d.requireExit(t)
}

// TestSpeedTests runs both checks and the full-speed test from a device on an
// unmetered network. The host's HTTPS listener also offers HTTP/2, which its
// speed test refuses, so check-regular passes only over HTTP/1.1.
func TestSpeedTests(t *testing.T) {
	a := newAuthority(t)
	h := startHost(t, a)
	d := startDevice(t, h, a, "phone", "check", "check-regular", "full")

	key := d.enrolled(t)
	for _, cmd := range []string{"check", "check-regular"} {
		r := d.result(t, cmd)
		if !r.OK || r.Verdict != "yes" {
			t.Fatalf("%s: ok %t, verdict %q, reason %q, error %q, want a yes", cmd, r.OK, r.Verdict, r.Reason, r.Error)
		}
		// A yes says the route carries the need, never the sender's faster pace.
		if r.Kind != "at_least" || r.Bps <= 0 || r.Bps > neededBps {
			t.Fatalf("%s: kind %q, %d bit/s, want at_least and at most %d bit/s", cmd, r.Kind, r.Bps, neededBps)
		}
	}
	if r := d.result(t, "full"); !r.OK || r.Bps <= 0 {
		t.Fatalf("full: ok %t, %d bit/s, error %q, want a speed", r.OK, r.Bps, r.Error)
	}
	if s := h.state(t, key); s.TestRequests == 0 {
		t.Fatal("the host's speed test authorized no request")
	}
	d.requireExit(t)
}

// TestMeteredNetworkRefusesTests requires that a device on a metered network
// reads over the direct path as usual, and that its speed tests are refused
// before any test request reaches the host.
func TestMeteredNetworkRefusesTests(t *testing.T) {
	a := newAuthority(t)
	h := startHost(t, a)
	// --metered is a flag, so it comes before the commands.
	d := startDevice(t, h, a, "phone", "--metered", "fetch", "check", "check-regular", "full")

	key := d.enrolled(t)
	d.directFetch(t)
	// The text of device.ErrMetered, which this module's test reads as a user
	// would, from the device's output.
	for _, cmd := range []string{"check", "check-regular", "full"} {
		if r := d.result(t, cmd); r.OK || r.Error != "metered" {
			t.Errorf("%s on a metered network: ok %t, error %q, want device.ErrMetered", cmd, r.OK, r.Error)
		}
	}
	if s := h.state(t, key); s.TestRequests != 0 {
		t.Errorf("the host's speed test saw %d requests from a metered device, want 0", s.TestRequests)
	}
}

// TestWithdraw logs a device out and checks that its next request never reaches
// the host's handler and that its QUIC connection and signaling stream close. The
// device waits for the test before it withdraws and again before it retries.
func TestWithdraw(t *testing.T) {
	a := newAuthority(t)
	h := startHost(t, a)
	d := startDevice(t, h, a, "phone", "fetch", "wait", "withdraw", "wait", "fetch")

	key := d.enrolled(t)
	d.directFetch(t)
	if r := d.result(t, "wait"); r.State != "waiting" {
		t.Fatalf("wait line has state %q", r.State)
	}
	waitFor(t, "the host holds a QUIC connection and a signaling stream for the device", holdsConnections(t, h, key))
	d.release(t)
	if r := d.result(t, "withdraw"); !r.OK {
		t.Fatalf("withdraw failed: %s", r.Error)
	}
	if r := d.result(t, "wait"); r.State != "waiting" {
		t.Fatalf("wait line has state %q", r.State)
	}

	before := h.state(t, key).DirectRequests
	d.release(t)
	retry := d.result(t, "fetch")
	if after := h.state(t, key).DirectRequests; after != before {
		t.Fatalf("the retry reached the host's direct handler after /withdraw (%d requests before, %d after)", before, after)
	}
	if retry.Direct {
		t.Fatal("the retry went over the direct path after /withdraw")
	}
	waitFor(t, "the host closes the withdrawn device's QUIC connection and signaling stream", closedConnections(t, h, key))
	d.requireExit(t)
}

// TestKeyReplacement enrolls a second device key under the same account and device
// name, and checks that the first key's QUIC connection and signaling stream close
// and that its next request never reaches the host's handler.
func TestKeyReplacement(t *testing.T) {
	a := newAuthority(t)
	h := startHost(t, a)
	first := startDevice(t, h, a, "phone", "fetch", "wait", "fetch")

	keyA := first.enrolled(t)
	first.directFetch(t)
	waitFor(t, "the host holds a QUIC connection and a signaling stream for the first key", holdsConnections(t, h, keyA))
	if r := first.result(t, "wait"); r.State != "waiting" {
		t.Fatalf("wait line has state %q", r.State)
	}

	second := startDevice(t, h, a, "phone", "fetch")
	keyB := second.enrolled(t)
	if keyA == keyB {
		t.Fatal("the second device enrolled with the first one's key")
	}
	second.directFetch(t)
	second.requireExit(t)

	waitFor(t, "the host closes the replaced key's QUIC connection and signaling stream", closedConnections(t, h, keyA))
	before := h.state(t, keyA).DirectRequests
	first.release(t)
	retry := first.result(t, "fetch")
	if after := h.state(t, keyA).DirectRequests; after != before {
		t.Fatalf("the replaced key's retry reached the host's direct handler (%d requests before, %d after)", before, after)
	}
	if retry.Direct {
		t.Fatal("the replaced key's retry went over the direct path")
	}
	first.requireExit(t)
}
