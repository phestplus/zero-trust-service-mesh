package mtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/ca"
	"github.com/phestplus/zero-trust-service-mesh/internal/mtls"
	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

// These tests run a real TLS handshake between a real server and a real
// client over a loopback socket. Nothing about the identity check is
// mocked, because the thing worth proving is precisely that the handshake
// rejects the impostors.

const trustDomain = "example.org"

func issue(t *testing.T, authority *ca.CA, id spiffe.ID, ttl time.Duration) tls.Certificate {
	t.Helper()
	svid, err := authority.Issue(id, ttl)
	if err != nil {
		t.Fatalf("issue SVID for %s: %v", id, err)
	}
	cert, err := svid.TLSCertificate()
	if err != nil {
		t.Fatalf("load SVID for %s: %v", id, err)
	}
	return cert
}

// startEchoServer serves a handler that reports the caller's verified
// identity, so a test can assert who the server thinks it is talking to.
func startEchoServer(t *testing.T, cert tls.Certificate, roots *x509.CertPool) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := mtls.PeerID(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, id.String())
	}))
	srv.TLS = mtls.ServerConfig(cert, roots)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func clientFor(cert tls.Certificate, roots *x509.CertPool, expect spiffe.ID) *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: mtls.ClientConfig(cert, roots, expect)},
	}
}

func TestLegitimateCallSucceedsAndTheServerLearnsTheCallerIdentity(t *testing.T) {
	authority, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	serverID := spiffe.ForService(trustDomain, "default", "echo")
	clientID := spiffe.ForService(trustDomain, "default", "web")

	srv := startEchoServer(t, issue(t, authority, serverID, time.Hour), authority.CertPool())
	client := clientFor(issue(t, authority, clientID, time.Hour), authority.CertPool(), serverID)

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("legitimate call failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := make([]byte, 256)
	n, _ := resp.Body.Read(body)
	if got := string(body[:n]); got != clientID.String() {
		t.Fatalf("server saw caller %q, want %q", got, clientID.String())
	}
}

func TestCallerWithNoCertificateIsRejected(t *testing.T) {
	// The default for a TLS server is to request no client certificate,
	// which makes network reachability the authorization decision. This
	// asserts the server does not do that.
	authority, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	serverID := spiffe.ForService(trustDomain, "default", "echo")
	srv := startEchoServer(t, issue(t, authority, serverID, time.Hour), authority.CertPool())

	anonymous := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    authority.CertPool(),
			MinVersion: tls.VersionTLS13,
		}},
	}

	if _, err := anonymous.Get(srv.URL); err == nil {
		t.Fatal("a caller with no client certificate must be rejected")
	}
}

func TestSpoofedIdentityFromAnUntrustedCAIsRejected(t *testing.T) {
	// The attacker runs their own CA and mints a certificate claiming to
	// be a legitimate workload. The SPIFFE ID inside it is exactly right;
	// the signature is not.
	authority, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}

	serverID := spiffe.ForService(trustDomain, "default", "echo")
	victimID := spiffe.ForService(trustDomain, "default", "web")

	srv := startEchoServer(t, issue(t, authority, serverID, time.Hour), authority.CertPool())

	// Signed by the rogue CA, but the client still trusts the real bundle
	// so it can complete its half of the handshake.
	spoofed := clientFor(issue(t, rogue, victimID, time.Hour), authority.CertPool(), serverID)

	if _, err := spoofed.Get(srv.URL); err == nil {
		t.Fatal("a certificate from an untrusted CA must be rejected even with a valid SPIFFE ID")
	}
}

func TestClientRejectsAServerWithTheWrongIdentity(t *testing.T) {
	// Authentication is mutual. A caller that verifies only the chain
	// would happily talk to any workload in the mesh, so a compromised
	// low-value service could impersonate a high-value one.
	authority, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	actualServerID := spiffe.ForService(trustDomain, "default", "billing")
	expectedServerID := spiffe.ForService(trustDomain, "default", "echo")
	clientID := spiffe.ForService(trustDomain, "default", "web")

	srv := startEchoServer(t, issue(t, authority, actualServerID, time.Hour), authority.CertPool())
	client := clientFor(issue(t, authority, clientID, time.Hour), authority.CertPool(), expectedServerID)

	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("client must reject a server whose SPIFFE ID is not the expected one")
	}
}

func TestClientRejectsAServerFromAnUntrustedCA(t *testing.T) {
	// Guards the specific hazard in ClientConfig: InsecureSkipVerify is
	// set, so if the replacement callback ever stopped verifying the
	// chain, any self-signed certificate asserting the right ID would
	// pass. This test fails loudly if that happens.
	authority, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	rogue, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}

	serverID := spiffe.ForService(trustDomain, "default", "echo")
	clientID := spiffe.ForService(trustDomain, "default", "web")

	srv := startEchoServer(t, issue(t, rogue, serverID, time.Hour), rogue.CertPool())
	client := clientFor(issue(t, authority, clientID, time.Hour), authority.CertPool(), serverID)

	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("client must reject a server certificate signed by an untrusted CA")
	}
}

func TestExpiredCredentialIsRejected(t *testing.T) {
	// Short-lived certificates are this design's substitute for
	// revocation, which only works if expiry is actually enforced.
	authority, err := ca.New(trustDomain)
	if err != nil {
		t.Fatal(err)
	}
	serverID := spiffe.ForService(trustDomain, "default", "echo")
	clientID := spiffe.ForService(trustDomain, "default", "web")

	srv := startEchoServer(t, issue(t, authority, serverID, time.Hour), authority.CertPool())

	// Issue normalizes a non-positive TTL to the default, which is the
	// right production behaviour, so the only honest way to test expiry
	// is to mint a genuinely short-lived credential and outlive it.
	// X.509 timestamps have second granularity, hence the whole seconds.
	shortLived := clientFor(issue(t, authority, clientID, time.Second), authority.CertPool(), serverID)

	// Sanity check: it must work while it is still valid, otherwise this
	// test could pass for the wrong reason.
	if resp, err := shortLived.Get(srv.URL); err != nil {
		t.Fatalf("SVID should be accepted before it expires: %v", err)
	} else {
		_ = resp.Body.Close()
	}

	time.Sleep(2 * time.Second)

	if _, err := shortLived.Get(srv.URL); err == nil {
		t.Fatal("an expired SVID must be rejected")
	}
}
