// Package ca issues short-lived X.509 SVIDs (SPIFFE Verifiable Identity
// Documents) for workloads in one trust domain.
//
// This is the role SPIRE's server plays, reduced to the part that
// matters here: mint a certificate whose URI SAN is the workload's
// SPIFFE ID, signed by a root every workload in the domain trusts.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

// DefaultSVIDTTL is deliberately short.
//
// Short-lived credentials are the substitute for revocation. CRLs and
// OCSP are notoriously unreliable in practice (soft-fail is the norm, so
// a blocked OCSP responder means the check silently passes), whereas a
// certificate that expires in an hour bounds the damage of a leak without
// any distributed state at all. The cost is that workloads must renew
// continuously, which is why identity is a service rather than a file
// somebody copies onto a host.
const DefaultSVIDTTL = time.Hour

// CA is a self-signed root for one trust domain.
type CA struct {
	trustDomain string
	key         *ecdsa.PrivateKey
	cert        *x509.Certificate
	certPEM     []byte
}

// SVID is an issued workload identity document.
type SVID struct {
	ID       spiffe.ID `json:"id"`
	CertPEM  string    `json:"certPem"`
	KeyPEM   string    `json:"keyPem"`
	NotAfter time.Time `json:"notAfter"`
}

// New creates a root CA for a trust domain.
func New(trustDomain string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: trustDomain + " root"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		// The root carries the trust domain as a URI SAN too, so a bundle
		// can be attributed to a domain rather than to a display name.
		URIs: []*url.URL{{Scheme: spiffe.Scheme, Host: trustDomain}},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("self-sign CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	return &CA{
		trustDomain: trustDomain,
		key:         key,
		cert:        cert,
		certPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}

// TrustDomain returns the domain this CA is authoritative for.
func (c *CA) TrustDomain() string { return c.trustDomain }

// BundlePEM returns the root certificate every workload must trust.
func (c *CA) BundlePEM() []byte { return c.certPEM }

// CertPool returns the bundle as a verification pool.
func (c *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.certPEM)
	return pool
}

// Issue mints an SVID for a workload.
func (c *CA) Issue(id spiffe.ID, ttl time.Duration) (SVID, error) {
	// A CA must never vouch for an identity outside its own trust
	// domain. Without this check, compromising any one domain's CA would
	// let it mint credentials for every federated domain, which collapses
	// the whole trust model into "one CA to breach".
	if !id.MemberOf(c.trustDomain) {
		return SVID{}, fmt.Errorf("refusing to issue %s: not in trust domain %s", id, c.trustDomain)
	}
	if ttl <= 0 {
		ttl = DefaultSVIDTTL
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SVID{}, fmt.Errorf("generate workload key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return SVID{}, err
	}

	notAfter := time.Now().Add(ttl)
	template := &x509.Certificate{
		SerialNumber: serial,
		// Intentionally no CommonName. Authorization must read the URI
		// SAN, and leaving the CN empty means nothing can quietly fall
		// back to matching on a free-text field.
		Subject:   pkix.Name{},
		NotBefore: time.Now().Add(-time.Minute),
		NotAfter:  notAfter,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		// Both usages: every workload is a server for its callers and a
		// client when it calls others, which is what makes the mesh
		// mutually authenticated rather than one-directionally.
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{id.URI()},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return SVID{}, fmt.Errorf("sign workload certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return SVID{}, fmt.Errorf("marshal workload key: %w", err)
	}

	return SVID{
		ID:       id,
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		NotAfter: notAfter,
	}, nil
}

// TLSCertificate converts an SVID into a usable TLS certificate.
func (s SVID) TLSCertificate() (tls.Certificate, error) {
	cert, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load SVID key pair: %w", err)
	}
	return cert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return serial, nil
}
