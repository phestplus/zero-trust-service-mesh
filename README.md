# Zero-Trust Service Identity Mesh

Services that prove who they are on every call, using short-lived SPIFFE-style X.509 identities and mutual TLS, with authorization decided per identity. Built with the standard library only, so the mechanics are visible rather than hidden behind a mesh SDK.

## The problem

Most internal networks are flat inside the perimeter. A service accepts a call because it arrived on the right port from the right subnet, which means the caller's identity is really just "something that could reach me". That works until one thing inside the perimeter is compromised, and then it works very well for the attacker: from inside, every other service looks like a legitimate caller.

Zero trust replaces network position with cryptographic identity. Every service holds a credential that proves what it is, every call is mutually authenticated, and every call is authorized against the caller's identity rather than its IP address.

The part that is easy to get wrong is that mutual TLS alone is not zero trust. If a service accepts any caller holding a valid mesh certificate, it has replaced "anyone inside the network is trusted" with "anyone with a certificate is trusted". That is a smaller blast radius and the same mistake. Authentication answers *who is calling*; authorization is a separate decision, and this project keeps them separate.

## What I built

| Component | Role |
|---|---|
| `internal/spiffe` | Workload identity as a URI, with strict parsing |
| `internal/ca` | Issues short-lived SVIDs; the SPIRE-server role |
| `internal/mtls` | TLS configs that require, verify and extract identity |
| `internal/policy` | Default-deny authorization on caller identity |
| `cmd/identity-service` | The CA as a service: `/issue` and `/bundle` |
| `cmd/echo-service` | A workload accepting only mTLS, authorizing every call |
| `cmd/probe` | Runs the attacks and asserts they fail |

**Standard library only.** X.509 issuance, URI SANs, mTLS and policy are all `crypto/x509` and `crypto/tls`. Pulling in a mesh SDK would hide exactly the mechanics this project exists to demonstrate.

## Four decisions that carry the design

**Identity lives in a URI SAN, never the Common Name.** A CN is free text that different libraries parse differently and that nothing stops you putting a hostname into, so authorizing on it slides straight back to trusting network location. A URI SAN (`spiffe://example.org/ns/default/sa/web`) is structured and says what the workload *is*. The issued certificates leave the CN empty on purpose, so nothing can quietly fall back to matching on it.

**SVIDs are short-lived, which is the substitute for revocation.** CRLs and OCSP are unreliable in practice: soft-fail is the norm, so a blocked OCSP responder means the check silently passes. A credential that expires in ten minutes bounds the damage of a leak with no distributed state at all. The cost is that workloads must renew continuously, which is why identity is a service rather than a file someone copies onto a host.

**`InsecureSkipVerify: true` on the client, replaced by something stricter.** This one deserves stating plainly because it looks like a bug. SPIFFE certificates identify a workload, not a host, so they carry no DNS SAN and Go's hostname verification would reject every peer in the mesh. The flag disables *that check specifically*, and `VerifyPeerCertificate` replaces it with full chain verification against the trust bundle followed by an exact match on the expected SPIFFE ID. Setting the flag without supplying the replacement is the actual vulnerability, which is why it lives in one reviewed helper rather than at each call site, and why `TestClientRejectsAServerFromAnUntrustedCA` exists specifically to fail if that replacement ever stops verifying the chain.

**A CA refuses to issue outside its own trust domain.** Without that check, compromising any one domain's CA would let it mint credentials for every federated domain, collapsing the whole model into "one CA to breach".

## Architecture

```mermaid
flowchart TB
    subgraph Identity["identity-service (CA)"]
        Issue["POST /issue<br/>short-lived SVID"]
        Bundle["GET /bundle<br/>trust anchor"]
    end

    Web["web workload"] -->|"1 fetch SVID + bundle"| Identity
    Echo["echo-service"] -->|"1 fetch SVID + bundle"| Identity

    Web -->|"2 mTLS: both sides present<br/>and verify a SPIFFE ID"| Echo
    Echo --> Policy{"policy<br/>default deny"}
    Policy -->|"rule matches"| Allow["200"]
    Policy -->|"no rule"| Deny["403"]

    Rogue["attacker<br/>own CA, correct SPIFFE ID"] -.->|"rejected at handshake"| Echo
    Anon["caller with no certificate"] -.->|"rejected at handshake"| Echo
```

## What the simulation proves

`make simulate` brings up the mesh and runs `cmd/probe` against it. Seven assertions, and the rejections are the interesting ones. A demo that only shows a successful call proves nothing that plain HTTP would not also show.

```
==> Legitimate traffic
    ok   web may GET /echo
    ok   admin may GET /admin/secrets

==> Authenticated but not authorized
    ok   web is denied GET /admin/secrets (403)
    ok   web is denied an unlisted method on /echo (403)

==> Spoofed and missing identity
    ok   a certificate from an untrusted CA is rejected
    ok   a caller presenting no certificate is rejected

==> Server identity is verified too
    ok   client rejects a server whose SPIFFE ID is not the expected one

passed: 7   failed: 0
```

The spoofing attempt is a genuine one: the probe stands up its own CA and mints a certificate whose SPIFFE ID is byte-for-byte the one a trusted workload uses. The identity string is correct and the signature chains to the wrong root, so it never reaches the application.

The 403 cases matter just as much. `web` holds a real, valid, correctly-signed mesh identity. It is authenticated. It still cannot touch `/admin`, because that is a separate decision.

## Running it

```bash
make simulate   # brings up the mesh and runs the probe
make test       # unit tests, no Docker required
make down
```

The whole mesh also runs without Docker, which is how I developed it:

```bash
go run ./cmd/identity-service &
IDENTITY_URL=http://127.0.0.1:8090 go run ./cmd/echo-service &
go run ./cmd/probe
```

## Testing

`go test ./...` runs 23 tests with no Docker and no network:

- **`internal/spiffe`** (4): strict parsing, with a table of ten malformed IDs covering scheme confusion, userinfo smuggling (`spiffe://attacker@example.org/...`), query and fragment injection, and `.`/`..`/empty path segments. Each is a way to present a string that two components read as two different identities, which makes any authorization decision on it worthless.
- **`internal/ca`** (6): the URI SAN carries the identity, the CN is empty, SVIDs chain to their own bundle and not to a stranger's, issuance outside the trust domain is refused, certificates work as both client and server, and the default lifetime is short.
- **`internal/policy`** (7): default deny, a permitted caller denied on an unlisted path and an unlisted method, a valid identity from another trust domain denied, and prefix rules matching on segment boundaries so `/adminsecrets` does not match `/admin/*`.
- **`internal/mtls`** (6): real TLS handshakes over loopback. A legitimate call succeeds and the server learns the caller's identity; a caller with no certificate is rejected; a certificate from an untrusted CA bearing a correct SPIFFE ID is rejected; the client rejects a server with the wrong identity; the client rejects a server from an untrusted CA; and an expired SVID is rejected.

Nothing about the identity check is mocked in those last six. The thing worth proving is that a real handshake rejects the impostors.

## CI

`build-test` (`go build`, `go vet`, `go test -race`), then `docker-build`, then `e2e` which brings up the real compose stack and runs the probe against it.

## Known limitations (things I'd change for a real production system)

- **Workload attestation is a shared bootstrap token, and this is the real gap.** SPIRE proves a workload is what it claims by inspecting the platform: the Kubernetes pod it runs in, the unix UID of the calling process, the cloud instance identity document. This accepts a shared secret, so anyone holding that token can mint any identity in the domain. Everything downstream of issuance is sound; issuance itself is the weak link, and closing it properly means node and workload attestation.
- **No automatic renewal.** Workloads fetch an SVID at startup and never refresh it, so a 10 minute TTL would break a long-running service. Real SPIRE agents rotate continuously, and adding a renewal loop is the obvious next step. The TTL is short in compose to make expiry visible, not because renewal is handled.
- **No CA key persistence or rotation.** The CA generates a fresh root in memory at startup, so restarting the identity service invalidates every issued credential. Production needs a persisted, ideally HSM-backed key and a rotation scheme where two roots are trusted during overlap.
- **Policy is compiled into the service.** Rules should come from a control plane and be updatable without a redeploy, with an audit trail of who changed what.
- **No revocation at all**, by design, since short TTLs are the substitute. That is a real trade: a compromised credential stays valid until it expires, and there is no way to kill it sooner.
- **Authorization is method plus path only.** No request-body-aware rules, no rate limiting per identity, and no propagation of the original end-user identity across hops, which is what you need to distinguish "service A is calling" from "service A is calling on behalf of user X".
- **The mesh is application-level, not transparent.** Every workload builds its TLS config through `internal/mtls`. A real mesh does this in a sidecar so unmodified applications get it for free; the tradeoff is that a sidecar adds a proxy hop and its own failure modes.
