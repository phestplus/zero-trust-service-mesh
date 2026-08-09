// Command probe exercises the mesh from the outside and asserts on every
// outcome, including the ones that must fail.
//
// A mesh demo that only shows a successful call proves almost nothing:
// plain HTTP would also have succeeded. The interesting assertions are
// the rejections, so this deliberately attempts to impersonate a
// workload with a certificate from a CA the mesh does not trust, connect
// with no credentials at all, and reach an endpoint the caller is
// authenticated for but not authorized for.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/agent"
	"github.com/phestplus/zero-trust-service-mesh/internal/ca"
	"github.com/phestplus/zero-trust-service-mesh/internal/mtls"
	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

var (
	trustDomain = env("TRUST_DOMAIN", "example.org")
	identityURL = env("IDENTITY_URL", "http://127.0.0.1:8090")
	echoURL     = env("ECHO_URL", "https://127.0.0.1:8443")
	token       = env("BOOTSTRAP_TOKEN", "dev-bootstrap-token")
)

var (
	passed int
	failed int
)

func main() {
	fmt.Println("zero-trust mesh probe")
	fmt.Printf("identity: %s   echo: %s\n", identityURL, echoURL)

	bundle, err := agent.FetchBundle(identityURL, 90*time.Second)
	if err != nil {
		fatal("could not fetch trust bundle: %v", err)
	}
	echoID := spiffe.ForService(trustDomain, "default", "echo")

	webCert := mustSVID("web")
	adminCert := mustSVID("admin")

	section("Legitimate traffic")
	check("web may GET /echo",
		expectStatus(client(webCert, bundle, echoID), "GET", "/echo", http.StatusOK))
	check("admin may GET /admin/secrets",
		expectStatus(client(adminCert, bundle, echoID), "GET", "/admin/secrets", http.StatusOK))

	section("Authenticated but not authorized")
	fmt.Println("    web holds a valid mesh identity. That is authentication, not")
	fmt.Println("    authorization, and the policy does not grant it /admin.")
	check("web is denied GET /admin/secrets (403)",
		expectStatus(client(webCert, bundle, echoID), "GET", "/admin/secrets", http.StatusForbidden))
	check("web is denied an unlisted method on /echo (403)",
		expectStatus(client(webCert, bundle, echoID), "DELETE", "/echo", http.StatusForbidden))

	section("Spoofed and missing identity")

	// The attacker runs their own CA and mints a certificate whose SPIFFE
	// ID is exactly the one a trusted workload uses. The identity string
	// is right; the signature chains to the wrong root.
	rogue, err := ca.New(trustDomain)
	if err != nil {
		fatal("could not create the rogue CA: %v", err)
	}
	rogueSVID, err := rogue.Issue(spiffe.ForService(trustDomain, "default", "web"), time.Hour)
	if err != nil {
		fatal("could not mint the spoofed SVID: %v", err)
	}
	rogueCert, err := rogueSVID.TLSCertificate()
	if err != nil {
		fatal("could not load the spoofed SVID: %v", err)
	}
	check("a certificate from an untrusted CA is rejected",
		expectFailure(client(rogueCert, bundle, echoID), "GET", "/echo"))

	anonymous := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    bundle,
			MinVersion: tls.VersionTLS13,
		}},
	}
	check("a caller presenting no certificate is rejected",
		expectFailure(anonymous, "GET", "/echo"))

	section("Server identity is verified too")
	fmt.Println("    Authentication is mutual: a caller that checked only the chain")
	fmt.Println("    would talk to any workload in the mesh.")
	wrongExpectation := spiffe.ForService(trustDomain, "default", "billing")
	check("client rejects a server whose SPIFFE ID is not the expected one",
		expectFailure(client(webCert, bundle, wrongExpectation), "GET", "/echo"))

	fmt.Printf("\npassed: %d   failed: %d\n", passed, failed)
	if failed > 0 {
		fmt.Printf("\n\033[31mFAIL: %d assertion(s) failed.\033[0m\n", failed)
		os.Exit(1)
	}
	fmt.Printf("\n\033[32mPASS: legitimate calls succeed, and spoofed, anonymous and unauthorized calls are all rejected.\033[0m\n")
}

func mustSVID(service string) tls.Certificate {
	svid, err := agent.FetchSVID(identityURL, token, "default", service, 60*time.Second)
	if err != nil {
		fatal("could not fetch an SVID for %s: %v", service, err)
	}
	cert, err := svid.TLSCertificate()
	if err != nil {
		fatal("could not load the SVID for %s: %v", service, err)
	}
	return cert
}

func client(cert tls.Certificate, bundle *x509.CertPool, expect spiffe.ID) *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: mtls.ClientConfig(cert, bundle, expect)},
	}
}

// expectStatus returns nil when the call completes with the wanted status.
func expectStatus(c *http.Client, method, path string, want int) error {
	resp, err := do(c, method, path)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != want {
		return fmt.Errorf("status %d, want %d", resp.StatusCode, want)
	}
	return nil
}

// expectFailure returns nil when the connection is refused at the TLS
// layer, which is the correct outcome for an untrusted caller: it must
// never reach the application at all.
func expectFailure(c *http.Client, method, path string) error {
	resp, err := do(c, method, path)
	if err != nil {
		return nil // rejected, as required
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return fmt.Errorf("call unexpectedly succeeded with status %d", resp.StatusCode)
}

func do(c *http.Client, method, path string) (*http.Response, error) {
	req, err := http.NewRequest(method, echoURL+path, nil) //nolint:noctx
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func section(title string) {
	fmt.Printf("\n\033[1m==> %s\033[0m\n", title)
}

func check(label string, err error) {
	if err != nil {
		failed++
		fmt.Printf("    \033[31mFAIL\033[0m %s: %v\n", label, err)
		return
	}
	passed++
	fmt.Printf("    \033[32mok\033[0m   %s\n", label)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
