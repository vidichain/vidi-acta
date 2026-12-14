# vidi-acta — signed machine receipts (acta.v1 + acta.v2)

Machine actions leave signed traces. `vidi-acta` is the reference
implementation of **acta.v1** and **acta.v2**: a canonical action record
signed with ML-DSA-87 (FIPS 204), verifiable by anyone with the actor's
public key — see [SPEC.md](SPEC.md) for the standard. v1 is the minimal
receipt; v2 adds an honest outcome vocabulary, references, delegation
edges and a reproducibility declaration. v1 records verify as v1, v2 as
v2, and nothing migrates.

This is the traceability layer of the VIDI project: agency must be paid
for with traceability, and an `acta` is that trace — one file, one key
type, no ECDSA anywhere.

## Quick start

```sh
cargo build --release
vidi-acta keygen agent.key
vidi-acta sign agent.key --domain inference.example \
  --action model.forward --actor agent://a1 \
  --object prompt:sha256:deadbeef --result ok:sha256:feedface > receipt.json
vidi-acta verify receipt.json
# -> {"ok":true,"receipt_id":"…","actor_addr":"vidi1…","action":"model.forward","ts":…}
```

## Commands

| command | what it does |
|---|---|
| `keygen <key-file>` | generate an actor key (refuses to overwrite) |
| `sign <key-file> --domain --action --actor --object --result [--ts]` | emit a signed acta.v1 envelope |
| `verify <receipt.json>` | rebuild the preimage, verify the signature, print the receipt id (exit 1 on tampering) |
| `sign-v2 <key-file> --domain --action --actor --object --status [--detail --ref --parent --deleg --repro-* --anchor --ts]` | emit a signed acta.v2 envelope |
| `verify-v2 <receipt.json>` | verify an acta.v2 envelope under the v2 rules (exit 1 on tampering) |
| `history <receipt.json> [<receipt.json> …]` | walk a set of receipts offline: verify every signature and the parent/deleg/repro edges; print a structured verdict as JSON |

## Exit codes

| code | trigger |
|---|---|
| 0 | success — receipt verified, history complete (a failed repro attempt that is honestly reported is still 0) |
| 1 | the `die` family — missing/illegal fields, unparsable JSON or envelopes, unreadable files, key-face failures, a failed signature, and an explicit failed verification |
| 2 | usage — unknown command, unknown `--flag` (rejected loudly, nothing is silently dropped), or missing positional arguments |

## Offline history walk

`history` takes a set of receipts (already available locally — no chain, no RPC) and walks
the edges acta.v2 defines:

- **signatures** — every receipt is verified under its own version's rules;
- **`parent`** — a parent missing from the set is reported as dangling
  (unresolved; it may live outside this slice), never silently dropped;
- **`deleg`** — the credential must be present, have `action = delegate`,
  `object` = the child's `actor`, `status = succeeded`, and be issued no later
  than the child (see SPEC.md, "Delegation");
- **re-execution** — a child with `action = reexecute` carries the verifier's
  verdict: its `status` is the reproducibility result. A `failed` verdict is a
  finding, not an integrity failure.

It prints a `ChainReport` as JSON and exits 1 only on integrity failure (a bad
signature or a structurally invalid delegation edge).

**Honest boundary.** The walk proves who signed each step and that the
delegation structure is consistent. It does **not** establish that a
re-executor told the truth — a re-execution child is signed by the re-executor,
which is an explicit trust point. The public claim this supports is
"recomputable at a trusted re-executor", never "trustless".

## Layout

| path | contents |
|---|---|
| `crates/vidi-acta/` | the `vidi-acta` CLI + tests |
| `SPEC.md` | the acta.v1 / acta.v2 standard (format, signing, verification) |

Cross-workspace note: depends on `tnet-core` from the sibling `vidi-node`
workspace via a relative path (valid within this monorepo) — receipts use
the same ML-DSA-87 keys as the wallet, miner, and node.

Testnet-era records carry no value.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

**If you use this code**, Apache-2.0 lets you use, modify and redistribute it
— including in closed-source and commercial products — without publishing your
own changes. In return, keep the attribution visible: ship the
[`LICENSE`](LICENSE) alongside the code, keep the copyright/SPDX notices in the
source files, and mark files you changed. You do
not have to credit VIDI in your product UI or marketing; the obligation
attaches to the distributed code. You may not use the VIDI name or logo as if
your product were official.
