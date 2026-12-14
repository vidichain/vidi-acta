# Evaluation credentials — anchoring an eval run as a signed acta receipt

This note is a **profile over `acta.v2`**: how an evaluation run is emitted as a
signed receipt that binds the dataset, the model, the configuration and the
result digest, so that — for a model that runs on this chain — a third party can
**re-run the work and check the result** rather than take a score on faith. It
adds no wire format and changes nothing in `acta.v1`/`acta.v2`; it maps existing
receipt fields to an evaluation role, exactly as the served-inference content
credential does (see [CONTENT-CREDENTIALS.md](CONTENT-CREDENTIALS.md)).

> Testnet. Records here carry no value.

## The claim

An evaluation receipt binds **who** ran the eval, **which dataset**, **which
model**, **which configuration**, and **which result digest**. It does **not**
by itself assert that the score is correct. Correctness is recovered only by
**re-running**: for a model that is deterministically re-runnable on this chain,
anyone can reproduce the result digest bit-for-bit at a trusted re-executor and
compare. For a model that is not re-runnable here, the receipt is a **signed
claim** by its runner, and it says so.

## Field mapping

| acta.v2 field | value | binds |
|---|---|---|
| `action` | `eval.run` | the event is an evaluation run |
| `actor` | the runner identity (`agent://…` or address) | who |
| `object` | `dataset:sha256:<dataset-digest>` | the dataset (a commitment, not confidentiality) |
| `refs` | `model  model  -  <model-manifest anchor digest>` / `config  config  -  <config-json sha256>` / `result  result  -  <result-digest>` | model + configuration + result |
| `repro` (optional) | the four `repro_*` fields | a re-runnable computation, for chain-native models |
| `anchor` (optional) | a chain pointer (`vidi://chain/<h>/<txid>`) | a transparency anchor, when one exists |
| `from` / `sig` | the runner's ML-DSA-87 public key / signature | post-quantum signature |

The `refs` segments sit **inside the signed preimage**, so the model, config and
result digests carry the signature's strength — but `refs` remain, by meaning, a
pointer and not evidence (SPEC.md, "References — a pointer is not evidence"). The
receipt proves *which digests the runner committed to*, not that the run was
correct.

## Result digest

- **Chain-native model**: the result digest is the collective digest over the
  per-example output digests (each a `logits`/`pow` digest computed by the same
  scheme the chain commits), so it is **bit-exactly reproducible** by re-running
  the model on the same dataset and configuration. Compare-and-judge.
  *The precise construction — per-example ordering and concatenation — is
  fixed by the chain's runner implementation; this note fixes the binding
  shape, not the byte layout.*
- **Third-party model**: the result digest is the SHA-256 of the result JSON
  (per-example outputs + scores). It cannot be independently re-computed here, so
  the receipt is a **signed claim** — labelled as such, never presented as
  verified.

## The config pins everything a re-runner needs

The `config` artifact (whose SHA-256 is bound in `refs`) MUST pin the whole
re-run closure: the model manifest anchor digest, the dataset digest, the seed
(or sample enumeration), and the sample list. A re-runner takes the config plus
the model pack and reproduces the run — **no step of the re-run requires asking
the runner**.

## Anchoring: with and without an on-chain anchor

- **With an anchor transaction**: the receipt's `anchor` names the chain record
  (`vidi://chain/<h>/<txid>`); the result digest is anchored on-chain.
- **Without one (deploy-time default today)**: the receipt is published with its
  `receipt_id` and the model's published anchor value (`sha256(SHA256SUMS)`, from
  the models tooling) as the stable external digest. Anyone can still re-run and
  compare; the on-chain anchor is deferred. The receipt discloses that it is not
  yet on-chain — content addressing plus re-runnable verification, not a chain
  anchor.

## Honest ceiling

For a chain-native model the receipt escalates to a **re-execution verdict at a
trusted re-executor**: re-run the run, compare the result digest, and a
divergence is an attributable finding. That is the ceiling of the claim —
**reproducible at a trusted re-executor, not trustless**. For any other model the
receipt is a signed claim and nothing stronger.

The only claim this profile allows itself: **who ran which eval on which model
and configuration, over which dataset, producing which result digest — and, where
the work is deterministic, a pointer to re-run it.**
