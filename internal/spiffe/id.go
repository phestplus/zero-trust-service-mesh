// Package spiffe implements the subset of SPIFFE identity this mesh
// needs: a workload identity expressed as a URI, carried in a
// certificate's URI SAN.
//
// The reason identity lives in a URI SAN rather than the Common Name is
// the whole point of the design. A CN is a free-text string that different
// libraries parse differently and that nothing stops you from putting a
// hostname in, so authorizing on it slides straight back into trusting
// network location. A URI SAN is structured, unambiguous, and says what
// the workload *is* rather than where it happens to be running.
package spiffe

import (
	"fmt"
	"net/url"
	"strings"
)

// Scheme is the only URI scheme a workload identity may use.
const Scheme = "spiffe"

// ID is a workload identity such as
// spiffe://example.org/ns/default/sa/payments.
type ID struct {
	TrustDomain string
	Path        string // always begins with "/"
}

// Parse validates and parses a SPIFFE ID.
//
// The validation is deliberately strict. Every relaxation here is a way
// for an attacker to present something that one component reads as
// identity A and another reads as identity B, and authorization decisions
// made on a string two components disagree about are worthless.
func Parse(raw string) (ID, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return ID{}, fmt.Errorf("invalid SPIFFE ID %q: %w", raw, err)
	}
	if u.Scheme != Scheme {
		return ID{}, fmt.Errorf("invalid SPIFFE ID %q: scheme must be %q", raw, Scheme)
	}
	if u.Host == "" {
		return ID{}, fmt.Errorf("invalid SPIFFE ID %q: missing trust domain", raw)
	}
	if u.User != nil {
		return ID{}, fmt.Errorf("invalid SPIFFE ID %q: userinfo is not allowed", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return ID{}, fmt.Errorf("invalid SPIFFE ID %q: query and fragment are not allowed", raw)
	}
	if u.Path == "" || u.Path == "/" {
		return ID{}, fmt.Errorf("invalid SPIFFE ID %q: missing workload path", raw)
	}
	// A path segment of "." or ".." would let two different strings
	// resolve to the same workload, so a policy written against one form
	// could be bypassed with the other.
	for segment := range strings.SplitSeq(strings.TrimPrefix(u.Path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return ID{}, fmt.Errorf("invalid SPIFFE ID %q: malformed path segment", raw)
		}
	}
	return ID{TrustDomain: strings.ToLower(u.Host), Path: u.Path}, nil
}

// String renders the ID back to its URI form.
func (id ID) String() string {
	return Scheme + "://" + id.TrustDomain + id.Path
}

// URI returns the ID as a *url.URL for embedding in a certificate SAN.
func (id ID) URI() *url.URL {
	return &url.URL{Scheme: Scheme, Host: id.TrustDomain, Path: id.Path}
}

// MemberOf reports whether the ID belongs to a trust domain.
//
// Checked separately from signature validity because they answer
// different questions: the signature proves a CA vouched for the
// identity, this proves it is the CA you meant. Two federated trust
// domains can both have a "/ns/default/sa/payments", and treating those
// as the same workload is a real cross-domain confusion bug.
func (id ID) MemberOf(trustDomain string) bool {
	return id.TrustDomain == strings.ToLower(trustDomain)
}

// ServiceName returns the trailing segment, which this mesh uses as the
// workload's short name.
func (id ID) ServiceName() string {
	idx := strings.LastIndex(id.Path, "/")
	if idx < 0 {
		return ""
	}
	return id.Path[idx+1:]
}

// ForService builds the conventional ID for a service in a namespace.
func ForService(trustDomain, namespace, service string) ID {
	return ID{
		TrustDomain: strings.ToLower(trustDomain),
		Path:        fmt.Sprintf("/ns/%s/sa/%s", namespace, service),
	}
}
