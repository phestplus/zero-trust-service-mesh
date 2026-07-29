# Zero-Trust Service Identity Mesh

**Status:** Planned (build order #9)
**Stack:** Go

## Problem
Services trusting each other based on network location alone (flat trust inside a VPC/cluster) is a common breach amplifier; each service should prove its identity on every call.

## Planned deliverables
- mTLS between services with SPIFFE/SPIRE-style workload identity
- No shared long-lived secrets between services
- Policy-based authorization per service identity
- `scripts/simulate.sh` — end-to-end script proving legitimate calls succeed and spoofed/untrusted identity calls are rejected
- Architecture diagram + tradeoffs section in README
