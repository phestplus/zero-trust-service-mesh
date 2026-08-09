// Command identity-service is the mesh's certificate authority: it hands
// each workload a short-lived SVID and publishes the trust bundle.
//
// This is the role SPIRE's server plays. The gap between this and SPIRE
// is attestation, and it is the honest weak point of the demo: SPIRE
// proves a workload is what it claims by inspecting the platform (the
// Kubernetes pod it runs in, the unix UID of the calling process), while
// this accepts a shared bootstrap token. A stolen token here mints any
// identity in the domain. See the README.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/agent"
	"github.com/phestplus/zero-trust-service-mesh/internal/ca"
	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

func main() {
	trustDomain := env("TRUST_DOMAIN", "example.org")
	token := env("BOOTSTRAP_TOKEN", "dev-bootstrap-token")
	ttl, err := time.ParseDuration(env("SVID_TTL", "1h"))
	if err != nil {
		log.Fatalf("invalid SVID_TTL: %v", err)
	}

	authority, err := ca.New(trustDomain)
	if err != nil {
		log.Fatalf("create CA: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	// The bundle is public by design. It contains only the root
	// certificate, which is what every workload needs to verify its
	// peers, and knowing it grants no ability to impersonate anyone.
	mux.HandleFunc("GET /bundle", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(authority.BundlePEM())
	})

	mux.HandleFunc("POST /issue", func(w http.ResponseWriter, r *http.Request) {
		var req agent.IssueRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if req.Token != token {
			log.Printf("refused issuance for %s/%s: bad bootstrap token", req.Namespace, req.Service)
			http.Error(w, "invalid bootstrap token", http.StatusForbidden)
			return
		}
		if req.Namespace == "" || req.Service == "" {
			http.Error(w, "namespace and service are required", http.StatusBadRequest)
			return
		}

		id := spiffe.ForService(trustDomain, req.Namespace, req.Service)
		svid, err := authority.Issue(id, ttl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		log.Printf("issued SVID for %s (expires %s)", id, svid.NotAfter.Format(time.RFC3339))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(svid)
	})

	addr := ":" + env("PORT", "8090")
	log.Printf("identity-service for trust domain %q listening on %s", trustDomain, addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("identity-service: %v", err)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
