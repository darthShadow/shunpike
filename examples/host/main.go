// Command host is an example server that embeds shunpike's host package.
//
// It enrolls devices, serves their coordination and signaling over HTTPS under
// /direct, and serves two synthetic resources (/meta and /stream) over both the
// direct HTTP/3 path and its own HTTPS listener. It serves shunpike's speed test,
// which a device's checks use, under /speedtest on both. It prints its origin,
// its coordination URL and the SPKI pin of its certificate, which a device needs
// to reach it.
//
// The enrollment routes (/enroll, /withdraw and /state) are example-only. They
// are guarded by one shared dev token, and they refuse every request when none is
// set. A real server authenticates its own users and calls Coordination.Enroll
// and Coordination.Withdraw from its own login and logout code.
//
// Usage:
//
//	host --tls-cert cert.pem --tls-key key.pem --dev-token TOKEN [--listen ADDR]
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/darthShadow/shunpike/engine"
	"github.com/darthShadow/shunpike/engine/speedtest"
	"github.com/darthShadow/shunpike/host"
)

const (
	devTokenEnv     = "SHUNPIKE_EXAMPLE_TOKEN"
	shutdownTimeout = 10 * time.Second
)

// options are the command-line settings.
type options struct {
	listen    string
	hostname  string
	certFile  string
	keyFile   string
	devToken  string
	udpPort   uint
	advertise string
	ttl       time.Duration
}

// parseOptions parses the command line. The dev token falls back to the
// environment after parsing, not as the flag's default, because the flag package
// prints a default on --help and on every usage error, and that would print the
// token.
func parseOptions(args []string, getenv func(string) string, usage io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	fs.SetOutput(usage)
	fs.StringVar(&o.listen, "listen", "127.0.0.1:8443", "address of the HTTPS listener; port 0 picks a free one")
	fs.StringVar(&o.hostname, "hostname", "localhost", "name devices use for this server; the certificate must cover it")
	fs.StringVar(&o.certFile, "tls-cert", "", "PEM certificate for the HTTPS listener and the direct QUIC path")
	fs.StringVar(&o.keyFile, "tls-key", "", "PEM private key of --tls-cert")
	fs.StringVar(&o.devToken, "dev-token", "", "dev token the example enrollment routes require (default $"+devTokenEnv+")")
	fs.UintVar(&o.udpPort, "udp-port", 0, "requested UDP port for IPv4 and IPv6 (required on IPv4; IPv6 falls back to a free port); 0 picks a free port for each")
	fs.StringVar(&o.advertise, "advertise-ip", "", "comma-separated IP addresses to announce for the direct path besides those the engine finds")
	fs.DurationVar(&o.ttl, "credential-ttl", time.Hour, "lifetime of an issued credential")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if o.devToken == "" {
		o.devToken = getenv(devTokenEnv)
	}
	return o, nil
}

func main() {
	o, err := parseOptions(os.Args[1:], os.Getenv, os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case err != nil:
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(ctx, o, logger); err != nil {
		logger.Error("host failed", "error", err)
		os.Exit(1)
	}
}

// run serves until ctx ends.
func run(ctx context.Context, o options, logger *slog.Logger) error {
	if o.certFile == "" || o.keyFile == "" {
		return errors.New("--tls-cert and --tls-key are required")
	}
	if o.udpPort > 65535 {
		return fmt.Errorf("--udp-port %d is not a port", o.udpPort)
	}
	if o.ttl <= 0 {
		return errors.New("--credential-ttl must be positive")
	}
	advertise, err := parseIPs(o.advertise)
	if err != nil {
		return fmt.Errorf("--advertise-ip: %w", err)
	}
	cert, pin, err := loadCertificate(o.certFile, o.keyFile)
	if err != nil {
		return err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("credential secret: %w", err)
	}

	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = ln.Close() }()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return fmt.Errorf("listen address: %w", err)
	}
	origin := "https://" + net.JoinHostPort(o.hostname, port)

	coord, err := host.NewCoordination(host.CoordinationConfig{
		Signaling: &host.SignalingConfig{},
		Logger:    logger,
	})
	if err != nil {
		return fmt.Errorf("coordination: %w", err)
	}
	defer func() { _ = coord.Close() }()

	res := newSite()
	// The direct path serves the same routes as the HTTPS listener, so a device
	// that cannot go direct reads the same bytes over its regular stack.
	routes := res.routes()
	a := newAuth(secret, o.devToken, o.ttl)
	speed := speedtest.NewHandler(speedTestAuthorize(a, coord, &res.tests))
	direct := http.NewServeMux()
	direct.Handle(speedTestPath+"/", http.StripPrefix(speedTestPath, speed))
	direct.Handle("/", counted(&res.direct, routes))
	h, err := host.Start(ctx, coord, host.Config{
		Origin: origin,
		Engine: engine.Config{
			PrivateKey: engine.GenerateNodePrivate(),
			Port:       uint16(o.udpPort),
			Serve: &engine.ServeConfig{
				TLS:    &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
				Policy: engine.DefaultAcceptPolicy(),
			},
		},
		HTTP3:  direct,
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("start host: %w", err)
	}
	if len(advertise) > 0 {
		// Each address family has its own socket, so an address is announced
		// with the port of its family's socket.
		st := h.Status()
		eps := make([]netip.AddrPort, len(advertise))
		for i, ip := range advertise {
			// A peer sends to an IPv4-mapped address from its IPv6 socket, so
			// the address is announced as the IPv4 address it is.
			ip = ip.Unmap()
			udp := st.LocalPort
			if !ip.Is4() {
				if st.LocalPort6 == 0 {
					_ = h.Close()
					return fmt.Errorf("--advertise-ip %s: the host has no IPv6 UDP socket", ip)
				}
				udp = st.LocalPort6
			}
			eps[i] = netip.AddrPortFrom(ip, udp)
		}
		if err := h.SetAdvertisedEndpoints(eps); err != nil {
			_ = h.Close()
			return fmt.Errorf("advertised endpoints: %w", err)
		}
	}

	svc := &service{
		auth:   a,
		coord:  coord,
		host:   h,
		site:   res,
		sig:    newSignals(),
		origin: origin,
		pin:    pin,
		log:    logger,
		speed:  speed,
	}
	srv := &http.Server{
		Handler:           svc.handler(counted(&res.regular, routes)),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(ln, "", "") }()

	fmt.Printf("origin=%s\ncoordination_url=%s\ntls_pin=%s\nudp_port=%d\nready\n", origin, svc.coordinationURL(), pin, h.Status().LocalPort)

	select {
	case err := <-served:
		_ = h.Close()
		return fmt.Errorf("https server: %w", err)
	case <-ctx.Done():
	}
	// Before h.Shutdown, so no test starts on the HTTPS listener while the host drains.
	svc.stopping.Store(true)
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return errors.Join(h.Shutdown(sctx), srv.Shutdown(sctx))
}

// loadCertificate loads the key pair and returns the base64 SHA-256 of the leaf's
// SubjectPublicKeyInfo, the pin a device checks on the direct QUIC path.
func loadCertificate(certFile, keyFile string) (tls.Certificate, string, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("load key pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse certificate: %w", err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return cert, base64.StdEncoding.EncodeToString(sum[:]), nil
}

// parseIPs parses a comma-separated list of IP addresses.
func parseIPs(list string) ([]netip.Addr, error) {
	var ips []netip.Addr
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, nil
}
