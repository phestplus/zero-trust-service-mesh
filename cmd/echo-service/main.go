// Command echo-service is a workload that only accepts mutually
// authenticated calls and authorizes each one against a policy.
package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/agent"
	"github.com/phestplus/zero-trust-service-mesh/internal/mtls"
	"github.com/phestplus/zero-trust-service-mesh/internal/policy"
	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

func main() {
	trustDomain := env("TRUST_DOMAIN", "example.org")
	identityURL := env("IDENTITY_URL", "http://127.0.0.1:8090")
	token := env("BOOTSTRAP_TOKEN", "dev-bootstrap-token")
	namespace := env("NAMESPACE", "default")
	service := env("SERVICE", "echo")

	bundle, err := agent.FetchBundle(identityURL, 60*time.Second)
	if err != nil {
		log.Fatalf("echo-service: %v", err)
	}
	svid, err := agent.FetchSVID(identityURL, token, namespace, service, 60*time.Second)
	if err != nil {
		log.Fatalf("echo-service: %v", err)
	}
	cert, err := svid.TLSCertificate()
	if err != nil {
		log.Fatalf("echo-service: %v", err)
	}

	rules := &policy.Policy{
		TrustDomain: trustDomain,
		Rules: []policy.Rule{
			// web may read the echo endpoint and nothing else.
			{
				Caller:  spiffe.ForService(trustDomain, "default", "web").String(),
				Methods: []string{"GET"},
				Path:    "/echo",
			},
			// admin may additionally reach everything under /admin.
			{
				Caller:  spiffe.ForService(trustDomain, "default", "admin").String(),
				Methods: []string{"GET"},
				Path:    "/echo",
			},
			{
				Caller:  spiffe.ForService(trustDomain, "default", "admin").String(),
				Methods: []string{"GET", "POST"},
				Path:    "/admin/*",
			},
		},
	}

	mux := http.NewServeMux()
	mux.Handle("/", authorize(rules, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, _ := mtls.PeerID(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"path":%q,"caller":%q,"service":%q}`+"\n", r.URL.Path, caller.String(), service)
	})))

	addr := ":" + env("PORT", "8443")
	log.Printf("echo-service %s listening on %s (mTLS required)", svid.ID, addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		TLSConfig:         mtls.ServerConfig(cert, bundle),
		ReadHeaderTimeout: 5 * time.Second,
	}
	// Certificates come from the TLS config, so the file arguments are
	// intentionally empty.
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("echo-service: %v", err)
	}
}

// authorize is the second half of zero trust. The TLS handshake has
// already proved who the caller is; this decides whether they may do
// what they are asking. Skipping it would mean any workload holding a
// valid mesh certificate can reach every endpoint, which is the same
// flat-trust mistake as before, just with a smaller perimeter.
func authorize(rules *policy.Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, err := mtls.PeerID(r)
		if err != nil {
			log.Printf("rejected: %v", err)
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		if err := rules.Authorize(caller, r.Method, r.URL.Path); err != nil {
			log.Printf("denied %s %s for %s", r.Method, r.URL.Path, caller)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		log.Printf("allowed %s %s for %s", r.Method, r.URL.Path, caller)
		next.ServeHTTP(w, r)
	})
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
