// Command device is an example client that embeds shunpike's device package.
//
// It enrolls with an example host, answers the device package's credential
// requests through the host's /enroll route, and reads the host's /meta and
// /stream resources over the direct HTTP/3 path. When the direct path is not
// available it reads them over its regular HTTPS stack instead, and says so. It
// can also test the download speed from the host, on the direct path and on the
// regular route, which the device package allows only on an unmetered network
// unless a test says otherwise.
//
// It runs the commands given after the flags, in order, and prints one JSON
// object per command on standard output:
//
//	fetch          read /meta and /stream and check the bytes against the metadata
//	check          ask whether the direct path carries 25 Mbit/s
//	check-regular  ask the same of the regular HTTPS route
//	full           measure the speed the direct path keeps
//	withdraw       log out: ask the host to remove this device's enrollment
//	wait           print a "waiting" line, then block until one line arrives on
//	               standard input, so a script can act between two commands
//
// A change of the direct path, such as a better address arriving, ends a speed
// test on it. The test then runs again, up to three times in all.
//
// With no command it runs fetch. The exit status is 1 when a command failed.
// Diagnostics and the live rate of a running speed test go to standard error.
//
// Usage:
//
//	device --host-url https://localhost:8443 --token TOKEN [flags] [command ...]
//
// The host's certificate must chain to a root this process trusts: the system
// roots, or the file SSL_CERT_FILE names.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/darthShadow/shunpike/coordination/protocol"
	"github.com/darthShadow/shunpike/device"
	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/speedtest"
)

const tokenEnv = "SHUNPIKE_EXAMPLE_TOKEN"

// neededBps is the rate the check commands ask about, in bits per second.
const neededBps = 25_000_000

// testAttempts bounds how often one speed test runs while the direct path keeps
// changing. Each attempt spends data again.
const testAttempts = 3

// options are the command-line settings.
type options struct {
	hostURL string
	token   string
	account string
	device  string
	metered bool
	timeout time.Duration
}

// parseOptions parses the command line and returns the commands to run. The dev
// token falls back to the environment after parsing, not as the flag's default,
// because the flag package prints a default on --help and on every usage error,
// and that would print the token.
func parseOptions(args []string, getenv func(string) string, usage io.Writer) (options, []string, error) {
	var o options
	fs := flag.NewFlagSet("device", flag.ContinueOnError)
	fs.SetOutput(usage)
	fs.StringVar(&o.hostURL, "host-url", "", "origin of the example host, as it prints it")
	fs.StringVar(&o.token, "token", "", "dev token of the example host (default $"+tokenEnv+")")
	fs.StringVar(&o.account, "account", "example-account", "account name to enroll under")
	fs.StringVar(&o.device, "device", "example-device", "device name to enroll under; enrolling a name again replaces the earlier key")
	fs.BoolVar(&o.metered, "metered", false, "report a metered network, on which the speed tests are refused")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "time limit of enrolling and of each command")
	if err := fs.Parse(args); err != nil {
		return options{}, nil, err
	}
	if o.token == "" {
		o.token = getenv(tokenEnv)
	}
	cmds := fs.Args()
	if len(cmds) == 0 {
		cmds = []string{"fetch"}
	}
	return o, cmds, nil
}

func main() {
	o, cmds, err := parseOptions(os.Args[1:], os.Getenv, os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case err != nil:
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	failed, err := run(ctx, o, cmds, logger)
	if err != nil {
		logger.Error("device failed", "error", err)
		os.Exit(1)
	}
	if failed {
		os.Exit(1)
	}
}

// client is the example device: one device.Client enrolled with one host.
type client struct {
	o     options
	base  *url.URL
	log   *slog.Logger
	dev   *device.Client
	http  *http.Client
	out   *json.Encoder
	stdin *bufio.Reader
	// key is the public key the device first enrolled with.
	key protocol.NodeKey
	// session serializes a credential answer with a logout, so a renewal that began
	// before the logout finishes before it, and one that begins after it sees the
	// logout. It guards loggedOut.
	session sync.Mutex
	// loggedOut is set by withdraw: a device that logged out answers no credential
	// request.
	loggedOut bool
	// credential is the Authorization value of the latest enrollment answer to a
	// credential request.
	credential atomic.Pointer[string]
}

// run enrolls, then runs cmds. It reports whether any command failed.
func run(ctx context.Context, o options, cmds []string, logger *slog.Logger) (failed bool, err error) {
	base, err := url.Parse(o.hostURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return false, errors.New("--host-url must be an https URL")
	}
	if o.token == "" {
		return false, errors.New("--token is required")
	}
	for _, c := range cmds {
		if !slices.Contains([]string{"fetch", "check", "check-regular", "full", "withdraw", "wait"}, c) {
			return false, fmt.Errorf("unknown command %q", c)
		}
	}

	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return false, fmt.Errorf("node key: %w", err)
	}
	// The device package tests only on a network reported as unmetered, and
	// treats one never reported as unknown. A phone app reports what its
	// platform observer sees; this program has none, so it states the cost.
	cost := device.NetworkCostUnmetered
	if o.metered {
		cost = device.NetworkCostMetered
	}
	device.SetPlatform(device.Platform{Foreground: true, NetworkCost: cost})
	c := &client{
		o: o, base: base, log: logger,
		http:  &http.Client{Timeout: o.timeout},
		out:   json.NewEncoder(os.Stdout),
		stdin: bufio.NewReader(os.Stdin),
		key:   engine.NodePrivateFromBytes(priv).Public(),
	}
	// The empty transport leaves trust to the system roots, or to SSL_CERT_FILE,
	// for the speed test on the regular route. The Client binds no socket of a
	// transport the app supplies.
	dev, err := device.New(device.Config{NodeKey: priv[:], Logger: logger, RegularTransport: &http.Transport{}, RegularAuth: c.authorize})
	if err != nil {
		return false, fmt.Errorf("device client: %w", err)
	}
	defer func() { _ = dev.Close() }()
	c.dev = dev

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := c.enrollWithHost(ctx); err != nil {
		_ = c.out.Encode(enrollLine{Cmd: "enroll", Error: err.Error()})
		return true, nil
	}
	_ = c.out.Encode(enrollLine{Cmd: "enroll", OK: true, NodeKey: c.key.String()})

	for _, cmd := range cmds {
		if ctx.Err() != nil {
			break
		}
		var ok bool
		switch cmd {
		case "fetch":
			ok = c.fetch(ctx)
		case "check", "check-regular", "full":
			ok = c.speedTest(ctx, cmd)
		case "withdraw":
			ok = c.withdraw(ctx)
		case "wait":
			ok = c.wait(ctx)
		}
		failed = failed || !ok
	}
	return failed, nil
}

// enrollLine is the output of the startup enrollment.
type enrollLine struct {
	Cmd     string `json:"cmd"`
	OK      bool   `json:"ok"`
	NodeKey string `json:"node_key,omitempty"`
	Error   string `json:"error,omitempty"`
}

// withdrawLine is the output of the withdraw command.
type withdrawLine struct {
	Cmd   string `json:"cmd"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// waitLine is the output of the wait command.
type waitLine struct {
	Cmd   string `json:"cmd"`
	OK    bool   `json:"ok"`
	State string `json:"state"`
}

// testLine is the output of the check, check-regular and full commands.
//
// A check sets Verdict, Reason when the verdict is unknown, and Kind, which says
// how to read the rate. With "at_least", Bps is the rate asked about and not the
// route's capacity. With "about" or "range", Bps lies between LowBps and HighBps.
// With "unknown" there is no rate.
//
// full sets Stop, Bps to the speed the route keeps, EarlyBps to the first speed
// that settled, and Slowed when the kept speed is under 80% of that one.
type testLine struct {
	Cmd       string `json:"cmd"`
	OK        bool   `json:"ok"`
	Verdict   string `json:"verdict,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Bps       int64  `json:"bps,omitempty"`
	LowBps    int64  `json:"low_bps,omitempty"`
	HighBps   int64  `json:"high_bps,omitempty"`
	EarlyBps  int64  `json:"early_bps,omitempty"`
	Slowed    bool   `json:"slowed,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	ElapsedMs int64  `json:"elapsed_ms,omitempty"`
	Stop      string `json:"stop,omitempty"`
	Error     string `json:"error,omitempty"`
}

// verdicts names a check's verdicts in the output.
var verdicts = map[speedtest.Verdict]string{
	speedtest.VerdictYes: "yes", speedtest.VerdictNo: "no", speedtest.VerdictUnknown: "unknown",
}

// kinds names in the output how a check's rate reads.
var kinds = map[speedtest.EstimateKind]string{
	speedtest.EstimateUnknown: "unknown", speedtest.EstimateAtLeast: "at_least",
	speedtest.EstimateAbout: "about", speedtest.EstimateRange: "range",
}

// speedTest downloads from the host's speed test and prints the result: check and
// full over the direct path, check-regular over the regular HTTPS route. None of
// them may use a metered network. While the test runs, its live rate goes to
// standard error, so standard output keeps one line per command.
//
// A test that a change of the direct path ended says nothing about the new path,
// so it runs again. The limit of --timeout covers all the attempts.
func (c *client) speedTest(ctx context.Context, cmd string) bool {
	ctx, cancel := context.WithTimeout(ctx, c.o.timeout)
	defer cancel()
	route := speedtest.RouteDirect
	if cmd == "check-regular" {
		route = speedtest.RouteRegular
	} else {
		// A test starts no engine: ask for the direct path.
		c.dev.NoteIntent(device.IntentCommitted)
	}
	ctx = speedtest.WithProgress(ctx, func(p speedtest.Progress) {
		fmt.Fprintf(os.Stderr, "%s: %d bit/s after %d ms\n", cmd, p.Bps, p.Duration.Milliseconds())
	})
	for attempt := 1; ; attempt++ {
		if route == speedtest.RouteDirect {
			c.waitDirect(ctx)
		}
		line, moved := c.runTest(ctx, cmd, route)
		if !moved || attempt == testAttempts {
			_ = c.out.Encode(line)
			return line.OK
		}
		fmt.Fprintf(os.Stderr, "%s: the direct path changed, testing again\n", cmd)
	}
}

// runTest runs one speed test. It returns the output line and reports whether a
// change of the direct path ended the test: a check says so in its reason, a
// full test in its error.
func (c *client) runTest(ctx context.Context, cmd string, route speedtest.Route) (line testLine, moved bool) {
	line.Cmd = cmd
	var err error
	if cmd == "full" {
		var res speedtest.FullResult
		res, err = c.dev.FullSpeed(ctx, route, speedtest.Download, false)
		moved = errors.Is(err, speedtest.ErrPathChanged)
		line.Bps, line.EarlyBps, line.Slowed = res.KeptBps, res.EarlyBps, res.Slowed
		line.Bytes, line.ElapsedMs, line.Stop = res.Bytes, res.Duration.Milliseconds(), string(res.StopReason)
	} else {
		var res speedtest.CheckResult
		res, err = c.dev.CheckSpeed(ctx, route, speedtest.Download, neededBps, false)
		if err == nil {
			line.Verdict, line.Reason, line.Kind = verdicts[res.Verdict], string(res.Reason), kinds[res.Kind]
		}
		moved = res.Reason == speedtest.ReasonPathChanged
		line.Bps, line.LowBps, line.HighBps = res.RateBps, res.RangeLowBps, res.RangeHighBps
		line.Bytes, line.ElapsedMs = res.Bytes, res.Duration.Milliseconds()
	}
	line.OK = err == nil
	if err != nil {
		line.Error = err.Error()
	}
	return line, moved
}

// withdraw logs the device out: the host removes its enrollment and closes its
// connections. The device answers no credential request afterwards.
func (c *client) withdraw(ctx context.Context) bool {
	// Take the lock first: a renewal in flight holds it, and the timeout must not
	// run out while the logout waits for it.
	c.session.Lock()
	defer c.session.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.o.timeout)
	defer cancel()
	c.loggedOut = true
	err := c.post(ctx, "/withdraw", struct {
		Account string `json:"account"`
		Device  string `json:"device"`
	}{c.o.account, c.o.device}, nil)
	if err != nil {
		c.loggedOut = false
		_ = c.out.Encode(withdrawLine{Cmd: "withdraw", Error: err.Error()})
		return false
	}
	_ = c.out.Encode(withdrawLine{Cmd: "withdraw", OK: true})
	return true
}

// wait blocks until a line arrives on standard input, or ctx ends.
func (c *client) wait(ctx context.Context) bool {
	_ = c.out.Encode(waitLine{Cmd: "wait", OK: true, State: "waiting"})
	got := make(chan struct{})
	go func() {
		_, _ = c.stdin.ReadString('\n')
		close(got)
	}()
	select {
	case <-got:
		return true
	case <-ctx.Done():
		return false
	}
}
