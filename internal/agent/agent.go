// Package agent is the workload side of identity: it fetches the trust
// bundle and this workload's SVID from the identity service at startup.
//
// This is the piece that replaces "a certificate file somebody copied
// onto the host". Credentials are obtained at runtime and are short
// lived, so there is no long-lived secret sitting on disk to steal.
package agent

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/phestplus/zero-trust-service-mesh/internal/ca"
	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

// IssueRequest asks the identity service for an SVID.
type IssueRequest struct {
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
	Token     string `json:"token"`
}

// FetchBundle retrieves the trust bundle, retrying until the deadline
// because compose starts everything at once.
func FetchBundle(baseURL string, wait time.Duration) (*x509.CertPool, error) {
	var lastErr error
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		body, err := get(baseURL + "/bundle")
		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)
			continue
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(body) {
			return nil, errors.New("trust bundle is not valid PEM")
		}
		return pool, nil
	}
	return nil, fmt.Errorf("fetch trust bundle: %w", lastErr)
}

// FetchSVID requests this workload's identity document.
func FetchSVID(baseURL, token, namespace, service string, wait time.Duration) (ca.SVID, error) {
	payload, err := json.Marshal(IssueRequest{Namespace: namespace, Service: service, Token: token})
	if err != nil {
		return ca.SVID{}, err
	}

	var lastErr error
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		resp, err := http.Post(baseURL+"/issue", "application/json", bytes.NewReader(payload)) //nolint:gosec,noctx
		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)
			continue
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			// A refusal is final: a bad token will not become good by
			// retrying, and retrying would just look like brute force.
			return ca.SVID{}, fmt.Errorf("identity service refused (%d): %s", resp.StatusCode, bytes.TrimSpace(body))
		}
		var svid ca.SVID
		if err := json.Unmarshal(body, &svid); err != nil {
			return ca.SVID{}, fmt.Errorf("decode SVID: %w", err)
		}
		return svid, nil
	}
	return ca.SVID{}, fmt.Errorf("fetch SVID: %w", lastErr)
}

// ID is the identity a workload was issued.
func ID(trustDomain, namespace, service string) spiffe.ID {
	return spiffe.ForService(trustDomain, namespace, service)
}

func get(url string) ([]byte, error) {
	resp, err := http.Get(url) //nolint:gosec,noctx
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}
