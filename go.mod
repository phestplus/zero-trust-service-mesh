module github.com/phestplus/zero-trust-service-mesh

// Standard library only. Everything here (X.509 issuance, SPIFFE-style
// URI SANs, mTLS, policy) is crypto/x509 and crypto/tls, and pulling in
// a mesh SDK would hide the exact mechanics this project exists to show.
go 1.25.0
