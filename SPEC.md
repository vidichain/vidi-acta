# acta.v1 — the machine receipt standard

Agents act. Receipts prove it. `acta.v1` is a minimal, dependency-free
receipt format: a canonical text record of an action, signed by the
actor's post-quantum key (ML-DSA-87, FIPS 204). Anyone can verify the
signature; the receipt id pins the exact bytes signed.

> Agency must be paid for with traceability. An `acta` is that trace.

## Format

Canonical preimage (KV-LF — one `field value` pair per line, byte-exact,
UTF-8, no trailing spaces, fields must not contain newlines):

```
vidi/acta/v1
domain <string>     machine-readable domain, e.g. "inference.example"
action <string>     verb, e.g. "model.forward"
actor <string>      identity label, e.g. "agent://a1"
object <string>     target, content-addressed, e.g. "prompt:sha256:…"
result <string>     outcome, e.g. "ok:sha256:…" or "err:timeout"
ts <u64>            unix seconds
from <pk_hex>       signer ML-DSA-87 public key, 2592 bytes hex
```

- **Signature**: ML-DSA-87 over the exact preimage bytes.
- **Envelope** (JSON, transport form): `{"v":"acta.v1", …fields, "from","sig"}`.
  Decode is fail-closed, like v2: unknown fields, missing fields,
  non-string values and a `ts` that is not u64 unix seconds all reject.
  A decoder that defaulted a field or coerced a value would silently
  rewrite what the signer signed.
- **receipt_id** = `sha256(preimage || sig)` — pins both the content and the
  signature; any tampering changes the id.

## Verification

1. Rebuild the preimage from the envelope's fields (field order is fixed).
2. Verify the ML-DSA-87 signature against `from`.
3. `receipt_id` = `sha256(preimage || sig)` — compare with the claimant's id.

## Reference implementation

This repository ships the reference CLI (`vidi-acta`) and its test suite:

```sh
vidi-acta keygen agent.key
vidi-acta sign agent.key --domain inference.example \
  --action model.forward --actor agent://a1 \
  --object prompt:sha256:deadbeef --result ok:sha256:feedface
vidi-acta verify receipt.json    # exit 1 on any tampering
```

`vidi-acta history a.json b.json …` walks a set of receipts offline — verifying
every signature and the parent/deleg/repro edges — and prints a structured
verdict as JSON. See "Delegation" and "Reproducibility" for the edge rules; the
re-executor's truth is an explicit trust point, not proven by the walk.

Keys are the same 4896-byte ML-DSA-87 keys used across VIDI (wallet, miner,
node) — one key type everywhere.

## Design rules

- **Canonical, not freeform**: the preimage is the receipt; JSON is only an
  envelope. Two implementations that agree on the KV-LF form agree on
  signatures.
- **Content addressing**: `object`/`result` reference payloads by hash, so a
  receipt stays small and verifiable without the payload.
- **No timestamps in the id, timestamps in the record**: `ts` is part of the
  signed record, not metadata — claimants cannot reorder history silently.
- **Post-quantum only**: ML-DSA-87, no ECDSA anywhere (project red line).

Testnet-era records carry no value; the format is what's being rehearsed.

## acta.v2

`acta.v2` extends the receipt with four things v1 left open: an honest
outcome vocabulary, a references list, delegation edges, and a
reproducibility declaration. v1 records stay v1: a verifier dispatches on
the envelope version, and nothing migrates.

### Canonical preimage

KV-LF, byte-exact, UTF-8, no trailing spaces, no newlines in fields.
Fixed slots — every field has exactly one line position:

```
vidi/acta/v2
domain <string>
action <string>
actor <string>
object <string>
status <succeeded|failed|not_attempted|not_evaluated>
detail <string>                      ("-" = empty)
refs <n>                             (present only when n ≥ 1)
ref <rel> <id> <resolver> <digest>   × n   ("-" = absent)
parent <receipt_id>                  (optional, at most one)
deleg <credential_id>                (optional, at most one)
repro_function <id>                  ┐ four lines, all or none
repro_code <hex64>                   │
repro_inputs <hex64>                 │
repro_transcript <hex64>             ┘
anchor <uri>                         (optional, at most one)
ts <u64>
from <pk_hex>
```

Field order is part of the canonical bytes. A receipt whose lines are
presented in any other order is a different preimage; its signature does
not verify — reordering is tampering. Verifiers rebuild the preimage in
fixed slots from the envelope's fields, never from a presented layout.

`status` is a closed enumeration. Absence is not an outcome: a receipt
that cannot state an outcome must say so — `not_attempted` (the actor did
not perform the action) or `not_evaluated` (performed, outcome not yet
determined). A `failed`, `not_attempted` or `not_evaluated` receipt MUST
carry a non-empty `detail` stating why.

### References — a pointer is not evidence

A reference is a pointer, not evidence. A signature proves only that the
signer asserted the reference — not that the referenced thing exists,
resolves, or is true. A verifier MUST NOT reject a receipt because a
reference fails to resolve, and MUST NOT treat a resolved reference as
evidence the signer vouched for. The four segments (`rel`, `id`,
`resolver`, `digest`) share one line: none may contain spaces or
newlines. `resolver` and `digest` may be `-` (absent); `digest`, when
present, is 64 lowercase hex.

### Delegation

`deleg` names the receipt id of a credential: an acta.v2 receipt with
`action = delegate`, whose `object` is the grantee's address and whose
`status` is `succeeded`. A delegation chain is verified offline — walk
the `parent`/`deleg` edges, verify every signature, check each
credential's object matches the child's actor and its timestamp window.
Depth limits and expiry policy belong to the consumer, not the format.

### Reproducibility

The `repro` block is the signer's declaration that a deterministic
function, at a pinned code identity, over a committed input closure,
produced the recorded output transcript. It is a claim, not a proof.

Re-execution is attested by the re-executor, never by the original
signer: a third party that re-runs the declared computation signs its own
child receipt (`parent` = the original receipt id, `action = reexecute`,
same `repro_function`), and the child's `status` is the verdict —
`succeeded` means reproduced, `failed` means diverged, `not_attempted`
means the re-run was not attempted (the reason goes in `detail`).

### Transparency anchor

`anchor` reserves a place for a transparency proof (for example
`vidi://chain/<height>/<txid>`). Its presence is informational: the chain
is the evidence; the field is the pointer.

### Envelope, id, and version dispatch

Envelope: `{"v":"acta.v2", …}` — transport form only; unknown envelope
fields are rejected. `receipt_id = sha256(preimage || sig)`, exactly as
v1 — this is what `parent` and `deleg` point at. Signatures are
ML-DSA-87 over the exact preimage bytes, bound to the network like every
VIDI signature. Verification dispatches on the envelope version: an
`acta.v1` record verifies as v1, an `acta.v2` record as v2, and each
version's decoder rejects the other. Decode is fail-closed: unknown
fields, off-vocabulary status, missing reasons, malformed or miscounted
reference segments, partial repro blocks and malformed ids all reject.
