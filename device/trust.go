package device

import (
	"crypto/tls"
	"errors"
	"runtime"
	"sync"
)

var trust struct {
	mu sync.RWMutex
	// +checklocks:mu
	verify func(host string, chainDER []byte) error
}

// SetTrustVerifier installs the process-wide trust verifier. On Android it
// decides every handshake of coordination, signaling and a regular speed test
// on the Client's own transport: the platform's trust manager checks the chain
// for host, the hostname of the URL being dialed, and with no verifier installed
// the handshake fails. It is not used on other platforms, and never on the
// direct path, which is pinned with Host.TLSPin.
func SetTrustVerifier(verify func(host string, chainDER []byte) error) {
	trust.mu.Lock()
	trust.verify = verify
	trust.mu.Unlock()
}

// usesVerifier reports whether the Client's own HTTPS connections are verified
// by the installed verifier. It is true on Android only; tests replace it to run
// the Android path on any platform.
var usesVerifier = func() bool { return runtime.GOOS == "android" }

// verifiedTLS returns a TLS configuration whose every handshake, a resumed one
// included, is verified for host by the installed verifier and then by the
// leaf's own hostname check. Go's own roots are never consulted. host is the
// hostname of the URL being dialed, literal IP addresses included; an empty
// host fails every handshake.
func verifiedTLS(host string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if host == "" {
				return errors.New("trust: no host to verify the certificate for")
			}
			trust.mu.RLock()
			verify := trust.verify
			trust.mu.RUnlock()
			if verify == nil {
				return errors.New("trust: no verifier installed")
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("trust: the server sent no certificate")
			}
			var chain []byte
			for _, c := range cs.PeerCertificates {
				chain = append(chain, c.Raw...)
			}
			if err := verify(host, chain); err != nil {
				return err
			}
			return cs.PeerCertificates[0].VerifyHostname(host)
		},
	}
}

// tlsFor returns the TLS configuration for a coordination, signaling or regular
// speed test connection to host: the verifier's on Android, else the base
// configuration a test installed, else nil for the platform's defaults.
func (c *Client) tlsFor(host string) *tls.Config {
	if usesVerifier() {
		return verifiedTLS(host)
	}
	if c.tlsBase != nil {
		return c.tlsBase.Clone()
	}
	return nil
}
