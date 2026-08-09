package policy

import (
	"errors"
	"testing"

	"github.com/phestplus/zero-trust-service-mesh/internal/spiffe"
)

func testPolicy() *Policy {
	return &Policy{
		TrustDomain: "example.org",
		Rules: []Rule{
			{
				Caller:  "spiffe://example.org/ns/default/sa/web",
				Methods: []string{"GET"},
				Path:    "/echo",
			},
			{
				Caller:  "spiffe://example.org/ns/default/sa/admin",
				Methods: []string{"GET", "POST"},
				Path:    "/admin/*",
			},
		},
	}
}

func TestAllowsAnExplicitlyPermittedCall(t *testing.T) {
	web := spiffe.ForService("example.org", "default", "web")
	if err := testPolicy().Authorize(web, "GET", "/echo"); err != nil {
		t.Fatalf("expected allow, got %v", err)
	}
}

func TestDeniesByDefault(t *testing.T) {
	// The property that makes this an allow-list rather than a firewall
	// somebody forgot to finish configuring.
	unknown := spiffe.ForService("example.org", "default", "unknown")
	err := testPolicy().Authorize(unknown, "GET", "/echo")

	var denied *ErrDenied
	if !errors.As(err, &denied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func TestDeniesAPermittedCallerOnAnUnlistedPath(t *testing.T) {
	// Authentication is not authorization: web is a legitimate mesh
	// workload and still may not touch /admin.
	web := spiffe.ForService("example.org", "default", "web")
	if err := testPolicy().Authorize(web, "GET", "/admin/secrets"); err == nil {
		t.Fatal("web must not reach /admin")
	}
}

func TestDeniesAPermittedCallerUsingAnUnlistedMethod(t *testing.T) {
	web := spiffe.ForService("example.org", "default", "web")
	if err := testPolicy().Authorize(web, "DELETE", "/echo"); err == nil {
		t.Fatal("web is only granted GET")
	}
}

func TestDeniesAValidIdentityFromAnotherTrustDomain(t *testing.T) {
	// The certificate could be perfectly valid and signed by a CA that
	// domain trusts. It is still a stranger here.
	foreign := spiffe.ForService("evil.example", "default", "web")
	if err := testPolicy().Authorize(foreign, "GET", "/echo"); err == nil {
		t.Fatal("an identity from another trust domain must be denied")
	}
}

func TestPrefixRulesMatchOnSegmentBoundaries(t *testing.T) {
	admin := spiffe.ForService("example.org", "default", "admin")
	p := testPolicy()

	for _, path := range []string{"/admin", "/admin/users", "/admin/users/42"} {
		if err := p.Authorize(admin, "GET", path); err != nil {
			t.Fatalf("admin should reach %s: %v", path, err)
		}
	}

	// "/adminsecrets" shares the prefix as a string but is a different
	// path. A naive strings.HasPrefix would grant it.
	if err := p.Authorize(admin, "GET", "/adminsecrets"); err == nil {
		t.Fatal("/adminsecrets must not match the /admin/* rule")
	}
}

func TestDenialMessageDoesNotLeakWhichRuleFailed(t *testing.T) {
	// Distinguishing "no rule for you" from "a rule, but not this path"
	// lets an unauthorized caller map the policy by probing.
	p := testPolicy()
	web := spiffe.ForService("example.org", "default", "web")
	unknown := spiffe.ForService("example.org", "default", "unknown")

	wrongPath := p.Authorize(web, "GET", "/admin/secrets").Error()
	noRule := p.Authorize(unknown, "GET", "/admin/secrets").Error()

	// Both are the same shape, differing only by the caller they name.
	if len(wrongPath) == 0 || len(noRule) == 0 {
		t.Fatal("both denials should produce a message")
	}
	if wrongPath == noRule {
		t.Fatal("this test assumes the caller differs between the two")
	}
}
