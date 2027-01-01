package device

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"testing"
)

// Each class of TLSPin is accepted or refused by SetHost: only a base64 SHA-256
// digest, padded and in the standard alphabet, names a key.
func TestPinPartition(t *testing.T) {
	r := newRig(t, nil)
	digest := sha256.Sum256([]byte("a public key"))
	long := sha512.Sum512([]byte("a public key"))
	// Its encodings use both characters in which the two base64 alphabets differ.
	symbols := make([]byte, sha256.Size)
	for i := range symbols {
		symbols[i] = 0xfb
	}
	std := base64.StdEncoding.EncodeToString
	good := std(digest[:])
	for _, row := range []struct {
		name, pin string
		ok        bool
	}{
		{"digest", good, true},
		{"zero digest", std(make([]byte, sha256.Size)), true},
		{"digest with + and /", std(symbols), true},
		{"empty", "", false},
		{"31 bytes", std(digest[:31]), false},
		{"33 bytes", std(append(digest[:], 0)), false},
		{"SHA-512 digest", std(long[:]), false},
		{"hex digest", hex.EncodeToString(digest[:]), false},
		{"URL alphabet", base64.URLEncoding.EncodeToString(symbols), false},
		{"no padding", base64.RawStdEncoding.EncodeToString(digest[:]), false},
		{"extra padding", good + "=", false},
		{"trailing bytes", good + "!!!!", false},
		{"two pins", good + good, false},
		{"leading space", " " + good, false},
		{"trailing space", good + " ", false},
		{"sha256/ prefix", "sha256/" + good, false},
		{"sha256: prefix", "sha256:" + good, false},
	} {
		h := testHost()
		h.TLSPin = row.pin
		err := r.c.SetHost(h)
		if (err == nil) != row.ok || errors.Is(err, ErrInvalid) == row.ok {
			t.Errorf("%s: SetHost with pin %q = %v, want accepted: %t", row.name, row.pin, err, row.ok)
		}
	}
	// A host that is not available carries nothing the Client reads.
	if err := r.c.SetHost(Host{TLSPin: "!"}); err != nil {
		t.Errorf("SetHost of an unavailable host = %v", err)
	}
}

// Each class of certificate chain passes or fails the Android handshake check:
// the installed verifier sees the dialed host and the whole chain, and the leaf,
// not another certificate of the chain, has to name that host.
func TestCertificatePartition(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf;"), DNSNames: []string{"host.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}
	issuer := &x509.Certificate{Raw: []byte("issuer;"), DNSNames: []string{"issuer.test"}}
	untrusted := errors.New("untrusted")
	for _, row := range []struct {
		name, host string
		chain      []*x509.Certificate
		verifier   error // what the installed verifier answers
		installed  bool
		asked      string // the chain the verifier receives, "" when it is not called
		ok         bool
	}{
		{name: "leaf alone", host: "host.test", chain: []*x509.Certificate{leaf}, installed: true, asked: "leaf;", ok: true},
		{name: "leaf and issuer", host: "host.test", chain: []*x509.Certificate{leaf, issuer}, installed: true, asked: "leaf;issuer;", ok: true},
		{name: "IP address of the leaf", host: "192.0.2.1", chain: []*x509.Certificate{leaf}, installed: true, asked: "leaf;", ok: true},
		{name: "no host", chain: []*x509.Certificate{leaf}, installed: true},
		{name: "no verifier", host: "host.test", chain: []*x509.Certificate{leaf}},
		{name: "no certificate", host: "host.test", installed: true},
		{name: "refused by the verifier", host: "host.test", chain: []*x509.Certificate{leaf}, installed: true, verifier: untrusted, asked: "leaf;"},
		{name: "leaf of another host", host: "other.test", chain: []*x509.Certificate{leaf}, installed: true, asked: "leaf;"},
		{name: "only the issuer names the host", host: "issuer.test", chain: []*x509.Certificate{leaf, issuer}, installed: true, asked: "leaf;issuer;"},
		{name: "another IP address", host: "192.0.2.2", chain: []*x509.Certificate{leaf}, installed: true, asked: "leaf;"},
	} {
		t.Run(row.name, func(t *testing.T) {
			asked := ""
			var verify func(string, []byte) error
			if row.installed {
				verify = func(host string, chain []byte) error {
					if host != row.host {
						t.Errorf("the verifier got host %q, want %q", host, row.host)
					}
					asked = string(chain)
					return row.verifier
				}
			}
			useVerifier(t, verify)
			err := verifiedTLS(row.host).VerifyConnection(tls.ConnectionState{PeerCertificates: row.chain})
			if (err == nil) != row.ok {
				t.Errorf("verification = %v, want accepted: %t", err, row.ok)
			}
			if row.verifier != nil && !errors.Is(err, row.verifier) {
				t.Errorf("verification = %v, want the verifier's error", err)
			}
			if asked != row.asked {
				t.Errorf("the verifier got chain %q, want %q", asked, row.asked)
			}
		})
	}
}
