# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities to **dev@vidichain.com** (or open a GitHub
security advisory on this repository). Include the affected crate, a
minimal reproduction, and the commit you tested against. Please do not
open a public issue for an unpatched vulnerability.

## Scope

- Canonical serialization: a serializer that produces different bytes for
  the same logical receipt is a defect — two parties must never disagree
  about what was signed. The golden faces pin the exact acta.v1/v2 bytes.
- Signature preimage binding: the ML-DSA-87 signature covers the canonical
  receipt with its scheme-binding bytes; a builder that drops a field from
  the preimage or signs the wrong scheme is a defect that can forge
  agency.
- Tamper evidence: `lines_hash` binds the receipt's lines; a verifier that
  accepts a mutated receipt, or a hasher that is order-sensitive where the
  format says order-insensitive (or the reverse), is out of policy.
- Out of scope: the node (`vidi-node`), the wallet (`vidi-wallet`),
  denial of service of public endpoints.

## What this crate will never do

The library signs and verifies receipts the caller constructs. It never
phones home; a build that does is a vulnerability by definition. Key
material never leaves the process except as signature values over
receipts the caller directs.
