// Package mtls builds the TLS configuration that makes every call in the
// mesh mutually authenticated, and extracts the caller's SPIFFE identity
// from the handshake.
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"

	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

// IDFromCertificate reads the workload identity out of a certificate.
//
// Exactly one URI SAN is required. Zero means the peer is not a mesh
// workload at all. More than one means the certificate asserts several
// identities, and any code that picks "the first one" is making an
// authorization decision by array index, which is a great way for two
// components to disagree about who is calling.
func IDFromCertificate(cert *x509.Certificate) (spiffe.ID, error) {
	switch len(cert.URIs) {
	case 0:
		return spiffe.ID{}, errors.New("peer certificate carries no SPIFFE ID")
	case 1:
		return spiffe.Parse(cert.URIs[0].String())
	default:
		return spiffe.ID{}, fmt.Errorf("peer certificate asserts %d identities, want exactly 1", len(cert.URIs))
	}
}

// PeerID returns the verified identity of the caller behind a request.
func PeerID(r *http.Request) (spiffe.ID, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		// Unreachable when the server is built with ServerConfig, since
		// RequireAndVerifyClientCert fails the handshake first. Kept as a
		// guard so this function is never the weak link if a handler is
		// mounted on a differently configured server.
		return spiffe.ID{}, errors.New("no verified client certificate")
	}
	return IDFromCertificate(r.TLS.PeerCertificates[0])
}

// ServerConfig requires and verifies a client certificate on every
// connection.
//
// RequireAndVerifyClientCert is the line that makes this zero-trust. The
// default for a TLS server is to request no client certificate at all,
// which means any process that can reach the port is served, and network
// reachability becomes the authorization decision.
func ServerConfig(cert tls.Certificate, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
}

// ClientConfig authenticates the caller and pins the expected identity of
// the service being called.
//
// InsecureSkipVerify is set here, and it is load-bearing rather than
// sloppy. SPIFFE certificates identify a workload, not a host, so they
// carry no DNS SAN and Go's built-in hostname verification would reject
// every peer in the mesh. The flag disables *that specific check* only,
// and VerifyPeerCertificate below replaces it with something stricter:
// full chain verification against the trust bundle, followed by an exact
// match on the expected SPIFFE ID. Setting the flag without supplying
// that replacement is the actual vulnerability, and it is the reason this
// lives in one reviewed helper instead of being written at each call site.
func ClientConfig(cert tls.Certificate, roots *x509.CertPool, expect spiffe.ID) *tls.Config {
	return &tls.Config{
		Certificates:          []tls.Certificate{cert},
		RootCAs:               roots,
		MinVersion:            tls.VersionTLS13,
		InsecureSkipVerify:    true, //nolint:gosec // replaced by VerifyPeerCertificate below
		VerifyPeerCertificate: verifyPeer(roots, expect),
	}
}

func verifyPeer(roots *x509.CertPool, expect spiffe.ID) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("server presented no certificate")
		}

		certs := make([]*x509.Certificate, 0, len(rawCerts))
		for _, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("parse server certificate: %w", err)
			}
			certs = append(certs, cert)
		}

		intermediates := x509.NewCertPool()
		for _, cert := range certs[1:] {
			intermediates.AddCert(cert)
		}

		// Because InsecureSkipVerify short-circuited the built-in chain
		// check, this has to do it explicitly. Omitting it would mean any
		// self-signed certificate asserting the right SPIFFE ID passes.
		if _, err := certs[0].Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return fmt.Errorf("server certificate is not trusted: %w", err)
		}

		id, err := IDFromCertificate(certs[0])
		if err != nil {
			return err
		}
		if id.String() != expect.String() {
			return fmt.Errorf("server identity is %s, want %s", id, expect)
		}
		return nil
	}
}
