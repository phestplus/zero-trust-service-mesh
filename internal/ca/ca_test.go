package ca

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

func TestIssuedSVIDCarriesTheIdentityInAURISAN(t *testing.T) {
	authority, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}
	id := spiffe.ForService("example.org", "default", "payments")

	svid, err := authority.Issue(id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	cert := parseLeaf(t, svid)
	if len(cert.URIs) != 1 {
		t.Fatalf("certificate has %d URI SANs, want exactly 1", len(cert.URIs))
	}
	if cert.URIs[0].String() != id.String() {
		t.Fatalf("URI SAN = %q, want %q", cert.URIs[0], id)
	}
	// Identity must not be readable from the Common Name, so nothing can
	// quietly authorize on a free-text field.
	if cert.Subject.CommonName != "" {
		t.Fatalf("CommonName = %q, want empty", cert.Subject.CommonName)
	}
}

func TestIssuedSVIDChainsToTheBundle(t *testing.T) {
	authority, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}
	svid, err := authority.Issue(spiffe.ForService("example.org", "default", "payments"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := parseLeaf(t, svid).Verify(x509.VerifyOptions{
		Roots:     authority.CertPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("issued SVID should verify against its own bundle: %v", err)
	}
}

func TestSVIDDoesNotVerifyAgainstADifferentTrustBundle(t *testing.T) {
	mine, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}

	svid, err := mine.Issue(spiffe.ForService("example.org", "default", "payments"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := parseLeaf(t, svid).Verify(x509.VerifyOptions{
		Roots:     theirs.CertPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err == nil {
		t.Fatal("an SVID must not verify against an unrelated CA's bundle")
	}
}

func TestCARefusesToIssueOutsideItsTrustDomain(t *testing.T) {
	// Without this, compromising any single CA would let it mint
	// credentials for every federated domain, collapsing the trust model
	// into "one CA to breach".
	authority, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}
	foreign := spiffe.ForService("evil.example", "default", "payments")

	if _, err := authority.Issue(foreign, time.Hour); err == nil {
		t.Fatal("CA must refuse to issue for another trust domain")
	}
}

func TestSVIDIsUsableAsBothClientAndServer(t *testing.T) {
	// Every workload is a server to its callers and a client when it
	// calls out, which is what makes the mesh mutually authenticated.
	authority, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}
	svid, err := authority.Issue(spiffe.ForService("example.org", "default", "payments"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	cert := parseLeaf(t, svid)
	var server, client bool
	for _, usage := range cert.ExtKeyUsage {
		switch usage {
		case x509.ExtKeyUsageServerAuth:
			server = true
		case x509.ExtKeyUsageClientAuth:
			client = true
		}
	}
	if !server || !client {
		t.Fatalf("ext key usage server=%t client=%t, want both", server, client)
	}
}

func TestSVIDsAreShortLivedByDefault(t *testing.T) {
	authority, err := New("example.org")
	if err != nil {
		t.Fatal(err)
	}
	svid, err := authority.Issue(spiffe.ForService("example.org", "default", "payments"), 0)
	if err != nil {
		t.Fatal(err)
	}

	if lifetime := time.Until(svid.NotAfter); lifetime > 2*time.Hour {
		t.Fatalf("default SVID lifetime is %v, want short-lived", lifetime)
	}
}

func parseLeaf(t *testing.T, svid SVID) *x509.Certificate {
	t.Helper()
	tlsCert, err := svid.TLSCertificate()
	if err != nil {
		t.Fatalf("load SVID: %v", err)
	}
	cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return cert
}
