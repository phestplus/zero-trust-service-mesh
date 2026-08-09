package spiffe

import "testing"

func TestParseAcceptsAWellFormedID(t *testing.T) {
	id, err := Parse("spiffe://example.org/ns/default/sa/payments")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id.TrustDomain != "example.org" {
		t.Fatalf("trust domain = %q, want example.org", id.TrustDomain)
	}
	if id.ServiceName() != "payments" {
		t.Fatalf("service name = %q, want payments", id.ServiceName())
	}
	if id.String() != "spiffe://example.org/ns/default/sa/payments" {
		t.Fatalf("round trip = %q", id.String())
	}
}

func TestParseRejectsMalformedIDs(t *testing.T) {
	// Every one of these is a way to present a string that one component
	// reads as identity A and another reads as identity B. An
	// authorization decision made on a value two components disagree
	// about is worthless, so parsing is strict rather than forgiving.
	cases := map[string]string{
		"wrong scheme":       "https://example.org/ns/default/sa/payments",
		"no trust domain":    "spiffe:///ns/default/sa/payments",
		"no path":            "spiffe://example.org",
		"root path only":     "spiffe://example.org/",
		"userinfo smuggling": "spiffe://attacker@example.org/ns/default/sa/payments",
		"query string":       "spiffe://example.org/ns/default/sa/payments?as=admin",
		"fragment":           "spiffe://example.org/ns/default/sa/payments#admin",
		"dot segment":        "spiffe://example.org/ns/default/./sa/payments",
		"parent segment":     "spiffe://example.org/ns/default/../sa/payments",
		"empty segment":      "spiffe://example.org/ns//sa/payments",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(raw); err == nil {
				t.Fatalf("Parse(%q) succeeded, want an error", raw)
			}
		})
	}
}

func TestTrustDomainComparisonIsCaseInsensitive(t *testing.T) {
	id, err := Parse("spiffe://EXAMPLE.org/ns/default/sa/payments")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !id.MemberOf("example.org") {
		t.Fatal("trust domain comparison should be case insensitive")
	}
}

func TestMemberOfDistinguishesTrustDomains(t *testing.T) {
	// Two federated domains can each contain the same workload path.
	// Treating them as the same workload is a real confusion bug, so
	// membership is checked separately from signature validity.
	mine := ForService("example.org", "default", "payments")
	theirs := ForService("evil.example", "default", "payments")

	if mine.Path != theirs.Path {
		t.Fatal("this test is only meaningful when the paths match")
	}
	if theirs.MemberOf("example.org") {
		t.Fatal("an identity from another trust domain must not be a member")
	}
}
