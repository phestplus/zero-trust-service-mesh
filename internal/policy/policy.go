// Package policy decides what an authenticated workload is allowed to do.
//
// Authentication and authorization are separate steps here on purpose.
// mTLS proves *who* the caller is; it says nothing about what they may
// do. A mesh that stops at "the certificate is valid" has replaced
// "anyone inside the network is trusted" with "anyone with a certificate
// is trusted", which is a smaller blast radius but the same mistake.
package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

// Rule grants one caller identity access to a set of methods on a path.
type Rule struct {
	// Caller is an exact SPIFFE ID. No wildcards: a wildcard in an
	// identity match is how "just this one service" quietly becomes
	// "every service in the namespace".
	Caller string `json:"caller"`

	Methods []string `json:"methods"`

	// Path matches exactly, unless it ends in "/*", which matches that
	// prefix.
	Path string `json:"path"`
}

// Policy is a default-deny allow-list.
type Policy struct {
	TrustDomain string `json:"trustDomain"`
	Rules       []Rule `json:"rules"`
}

// ErrDenied is returned for every rejection.
//
// The message deliberately does not distinguish "no rule exists for you"
// from "a rule exists but not for this path". Telling an unauthorized
// caller which of those it was lets them map the policy by probing.
type ErrDenied struct {
	Caller string
	Method string
	Path   string
}

func (e *ErrDenied) Error() string {
	return fmt.Sprintf("denied: %s may not %s %s", e.Caller, e.Method, e.Path)
}

// Authorize returns nil if the caller is permitted, and an *ErrDenied
// otherwise.
func (p *Policy) Authorize(caller spiffe.ID, method, path string) error {
	denied := &ErrDenied{Caller: caller.String(), Method: method, Path: path}

	// A valid certificate from *another* trust domain is still a
	// stranger. Checking membership separately from signature validity
	// matters because two federated domains can both contain
	// "/ns/default/sa/payments", and treating those as the same workload
	// is a real cross-domain confusion bug.
	if !caller.MemberOf(p.TrustDomain) {
		return denied
	}

	for _, rule := range p.Rules {
		if rule.Caller != caller.String() {
			continue
		}
		if !slices.Contains(rule.Methods, method) {
			continue
		}
		if matchPath(rule.Path, path) {
			return nil
		}
	}

	// Default deny. Nothing is permitted unless a rule says so, which is
	// the difference between an allow-list and a firewall people forgot
	// to finish configuring.
	return denied
}

func matchPath(pattern, path string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "/*"); ok {
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	}
	return pattern == path
}
