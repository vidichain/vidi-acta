# Content Credentials — binding a served inference to a signed acta receipt

This note is a **profile over `acta.v2`**: a way for a paid inference service to
attach, to each response it serves, a signed receipt that binds the output. It
adds no wire format and changes nothing in `acta.v1`/`acta.v2`; it is a mapping
of existing receipt fields to a content-credential role. The standard lives in
[SPEC.md](SPEC.md); this file only pins how a service uses it.

> Testnet. Records here carry no value; the format is what is being rehearsed.

## A receipt, not merely a signature

`C2PA`-style content credentials answer "who signed this". An `acta` receipt can
answer one thing more: for a model that runs on this chain, the same work can be
re-executed bit-for-bit and the output re-derived, so the receipt's `repro` block
lets a third party **re-run** the computation rather than take anyone's word for
the output. This profile binds the output digest today; re-execution is the
`repro`/`history` layer on top of it. For a model that is not deterministically
re-runnable, the receipt is an honest **signed claim**, and it says so.

## Field mapping

A served-inference content credential is an ordinary `acta.v2` record:

| acta.v2 field | value | binds |
|---|---|---|
| `action` | `serve.inference` | the event is a paid service response (see the two-context note) |
| `actor` | the service identity (`agent://…` or address) | who signs |
| `object` | `prompt:sha256:<prompt-digest>` | the input (see the commitment note) |
| `status` / `detail` | `succeeded` / `-` (on failure: a closed-vocabulary status + a reason) | honest outcome |
| `refs` | one `ref output output - <sha256(output) 64hex>` | **the output digest (core binding)** |
| `repro` (optional) | the four `repro_*` fields | a re-runnable computation, for chain-native models |
| `anchor` (optional) | a chain pointer | a transparency anchor, when one exists |
| `from` / `sig` | the signer's ML-DSA-87 public key / signature | post-quantum signature |

Verify with `vidi-acta verify-v2 <receipt.json>` (signature), optionally
`vidi-acta history` (delegation / re-execution edges), and on the consumer side
with the `receipt_check` verdict used by `vidi-agent`.

### Two contexts for `action`

| `action` | context |
|---|---|
| `serve.inference` | a paid service answered a request (this profile) |
| `model.forward` | a computation / mining-context receipt (the work itself) |

They are not interchangeable: the first is a service event, the second is a
computation event. A service may emit both.

### What the signature does, and does not, prove

- **refs are inside the signed preimage.** `preimage_v2` emits the `refs` block
  (`crates/vidi-acta/src/lib.rs`), so the output digest is covered by the
  signature exactly like every other field. **The binding strength is the
  signature itself**: the signer cannot repudiate a digest it signed.
- **But refs are still, by meaning, a pointer and not evidence** (SPEC.md,
  "References — a pointer is not evidence"). This credential therefore proves
  **"the service signed this output digest for this prompt"** — it does **not**
  prove the output is *correct*. Correctness belongs to `repro` and to
  re-execution (re-run and compare); a signed wrong answer is still a signed
  wrong answer.

### The input digest is a commitment, not confidentiality

`object = prompt:sha256:<digest>` binds the input by hash. It does **not** hide
the prompt: anyone holding the original prompt can confirm the digest matches.
It is a commitment so the same output cannot be re-attributed to a different
input — not an encryption scheme.

## How this differs from C2PA

| dimension | C2PA Content Credentials | this profile |
|---|---|---|
| signature | classical (ECDSA et al.) | **ML-DSA-87 (FIPS 204), post-quantum, single parameter set** |
| trust root | issuer certificate chain | the signer's public key (+ optional on-chain anchor) |
| what it proves | "who signed" (a signed metadata manifest) | "who signed" **+ (for chain-native models) "re-run it and check the output"** |
| format compatibility | C2PA manifest | **not C2PA-format-compatible by design, for now** (a separate decision if ever needed) |

**Honest boundary.** For a deterministically re-runnable model, the receipt can
be escalated to a re-execution verdict at a **trusted re-executor** — that phrase
is the ceiling of the claim; the re-executor itself is a trust point, so this is
not a trustless construction. For any other model, the receipt is a signed claim and
nothing stronger, and it is labelled as such.

The only claim this profile allows itself: **a served output, signed, with its
digest bound — and, where the work is deterministic, a pointer to re-run it.**
