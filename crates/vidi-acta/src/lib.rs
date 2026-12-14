//! acta.v1 — signed machine receipts (library).
//!
//! A receipt is a canonical KV-LF record signed with ML-DSA-87:
//!   vidi/acta/v1
//!   domain / action / actor / object / result / ts / from   (one per line)
//! receipt_id = sha256(preimage || sig). See SPEC.md in the repo root.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub domain: String,
    pub action: String,
    pub actor: String,
    pub object: String,
    pub result: String,
    pub ts: u64,
    pub from: String,
    pub sig: String,
}

/// Field hygiene: KV-LF fields must not contain newlines.
pub fn no_newline(field: &str, name: &str) -> Result<String, String> {
    if field.contains('\n') || field.contains('\r') {
        return Err(format!("field {name} must not contain newlines"));
    }
    Ok(field.to_string())
}

pub fn preimage(r: &Receipt) -> String {
    format!(
        "vidi/acta/v1\ndomain {}\naction {}\nactor {}\nobject {}\nresult {}\nts {}\nfrom {}\n",
        r.domain, r.action, r.actor, r.object, r.result, r.ts, r.from
    )
}

pub fn receipt_id(r: &Receipt) -> String {
    let mut h = Sha256::new();
    h.update(preimage(r).as_bytes());
    h.update(tnet_core::tx::hex_to_bytes(&r.sig).unwrap_or_default());
    tnet_core::tx::hex(&h.finalize())
}

/// Fill `from` from the secret key and sign. (Convenience wrapper over
/// `tnet_core::keys`.)
///
/// Network identity: receipts sign under the build's
/// NETWORK-derived context — a receipt signed before a network flip stops
/// verifying after it. That is intended network isolation: acta receipts
/// belong to a network. Cross-network receipt archival would need the
/// counterparty's context recorded alongside the receipt.
pub fn sign_with(sk: &[u8], mut r: Receipt) -> Result<Receipt, String> {
    let (_addr, pk) = tnet_core::keys::addr_of_sk(sk)?;
    r.from = tnet_core::tx::hex(&pk);
    let sig = tnet_core::keys::sign(sk, preimage(&r).as_bytes())?;
    r.sig = tnet_core::tx::hex(&sig);
    Ok(r)
}

/// Rebuild the preimage and verify the ML-DSA-87 signature.
pub fn verify(r: &Receipt) -> bool {
    let Ok(pk) = tnet_core::tx::hex_to_bytes(&r.from) else {
        return false;
    };
    let Ok(sig) = tnet_core::tx::hex_to_bytes(&r.sig) else {
        return false;
    };
    tnet_core::keys::verify(&pk, preimage(r).as_bytes(), &sig)
}

pub fn envelope(r: &Receipt) -> Value {
    json!({
        "v": "acta.v1",
        "domain": r.domain, "action": r.action, "actor": r.actor,
        "object": r.object, "result": r.result, "ts": r.ts,
        "from": r.from, "sig": r.sig,
    })
}

/// The v1 envelope key vocabulary (closed: unknown keys reject — v2
/// parity).
const V1_ENVELOPE_KEYS: [&str; 9] = [
    "v", "domain", "action", "actor", "object", "result", "ts", "from", "sig",
];

/// Decode an acta.v1 envelope, fail-closed. Unknown fields, missing
/// fields, non-string values and a `ts`
/// that is not a u64 unix-seconds value all reject, with the same wording
/// as the v2 decoder. Only the lenient defaults are gone — they silently
/// rewrote what the signer had signed (a defaulted field changes the
/// preimage, and a coerced `ts` of 0 was never the signer's claim); the
/// preimage format and every signed face are unchanged, so well-formed
/// envelopes decode byte-identically.
pub fn from_envelope(v: &Value) -> Result<Receipt, String> {
    if v["v"].as_str() != Some("acta.v1") {
        return Err("not an acta.v1 envelope".into());
    }
    let obj = v
        .as_object()
        .ok_or_else(|| "not an acta.v1 envelope".to_string())?;
    for k in obj.keys() {
        if !V1_ENVELOPE_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown field {k}"));
        }
    }
    let strf = |k: &str| -> Result<String, String> {
        match v.get(k) {
            None => Err(format!("missing field {k}")),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(format!("field {k} must be a string")),
        }
    };
    Ok(Receipt {
        domain: strf("domain")?,
        action: strf("action")?,
        actor: strf("actor")?,
        object: strf("object")?,
        result: strf("result")?,
        ts: v.get("ts")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "field ts must be unix seconds".to_string())?,
        from: strf("from")?,
        sig: strf("sig")?,
    })
}

// ---------------------------------------------------------------------------
// acta.v2 — the extended receipt (see SPEC.md, "acta.v2").
//
// Four additions over v1, each one a design decision of this format:
//   1. `status` — a closed outcome vocabulary. Absence is not an outcome:
//      a receipt that cannot state an outcome must say so explicitly.
//   2. `refs` — a list of pointers. A pointer is not evidence.
//   3. `parent` / `deleg` — offline-verifiable delegation edges.
//   4. `repro` — a reproducibility declaration (a claim; re-execution is
//      attested by the re-executor in a child receipt, never by the
//      original signer).
//
// v1 keeps its types, functions and signed bytes; its DECODER was hardened
// to v2-parity strictness (no more "" defaults / ts→0 coercion). Version
// dispatch is explicit (`from_envelope_any` / `verify_any`); each
// version's decoder rejects the other.
// ---------------------------------------------------------------------------

/// The closed `status` vocabulary. Required in every v2 preimage.
pub const STATUS_V2: [&str; 4] = ["succeeded", "failed", "not_attempted", "not_evaluated"];

/// A v2 reference. A pointer, not evidence (SPEC.md). Segments must not
/// contain spaces or newlines (they share one KV-LF line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefV2 {
    pub rel: String,
    pub id: String,
    /// "-" = none.
    pub resolver: String,
    /// "-" = none; otherwise 64 lowercase hex.
    pub digest: String,
}

/// The reproducibility declaration. Atomic: all four fields or none.
/// `code`/`inputs`/`transcript` are 64 lowercase hex digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproV2 {
    pub function: String,
    pub code: String,
    pub inputs: String,
    pub transcript: String,
}

/// An acta.v2 receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptV2 {
    pub domain: String,
    pub action: String,
    pub actor: String,
    pub object: String,
    pub status: String,
    /// "-" = empty; required non-empty when `status` != "succeeded".
    pub detail: String,
    pub refs: Vec<RefV2>,
    /// Parent receipt id (64 lowercase hex), at most one.
    pub parent: Option<String>,
    /// Credential receipt id (64 lowercase hex), at most one.
    pub deleg: Option<String>,
    pub repro: Option<ReproV2>,
    /// Transparency pointer; informational.
    pub anchor: Option<String>,
    pub ts: u64,
    pub from: String,
    pub sig: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decode rules (fail-closed, SPEC.md). Run at sign time and at decode
/// time: a receipt that would not decode must never be signed.
fn validate_v2(r: &ReceiptV2) -> Result<(), String> {
    for (f, name) in [
        (&r.domain, "domain"),
        (&r.action, "action"),
        (&r.actor, "actor"),
        (&r.object, "object"),
    ] {
        if f.is_empty() {
            return Err(format!("field {name} must not be empty"));
        }
        no_newline(f, name)?;
    }
    if !STATUS_V2.contains(&r.status.as_str()) {
        return Err(format!(
            "status must be one of {}",
            STATUS_V2.join("|")
        ));
    }
    if r.detail.is_empty() {
        return Err("detail must be \"-\" when empty".into());
    }
    no_newline(&r.detail, "detail")?;
    if r.status != "succeeded" && r.detail == "-" {
        return Err(format!(
            "status {} requires a non-empty detail (the reason)",
            r.status
        ));
    }
    for (i, rf) in r.refs.iter().enumerate() {
        for (seg, name) in [
            (&rf.rel, "rel"),
            (&rf.id, "id"),
            (&rf.resolver, "resolver"),
            (&rf.digest, "digest"),
        ] {
            if seg.contains(' ') || seg.contains('\n') || seg.contains('\r') {
                return Err(format!(
                    "ref {i} {name} must not contain spaces or newlines"
                ));
            }
            if seg.is_empty() {
                return Err(format!("ref {i} {name} must not be empty"));
            }
        }
        if rf.id == "-" {
            return Err(format!("ref {i} id must not be \"-\""));
        }
        if rf.digest != "-" && !is_hex64(&rf.digest) {
            return Err(format!(
                "ref {i} digest must be 64 lowercase hex or \"-\""
            ));
        }
    }
    if let Some(p) = &r.parent {
        if !is_hex64(p) {
            return Err("parent must be 64 lowercase hex".into());
        }
    }
    if let Some(d) = &r.deleg {
        if !is_hex64(d) {
            return Err("deleg must be 64 lowercase hex".into());
        }
    }
    if let Some(rp) = &r.repro {
        if rp.function.is_empty() {
            return Err("repro_function must not be empty".into());
        }
        no_newline(&rp.function, "repro_function")?;
        for (v, name) in [
            (&rp.code, "repro_code"),
            (&rp.inputs, "repro_inputs"),
            (&rp.transcript, "repro_transcript"),
        ] {
            if !is_hex64(v) {
                return Err(format!("{name} must be 64 lowercase hex"));
            }
        }
    }
    if let Some(a) = &r.anchor {
        if a.is_empty() {
            return Err("anchor must not be empty".into());
        }
        no_newline(a, "anchor")?;
    }
    Ok(())
}

/// The canonical v2 preimage: fixed slots, one line per field, optional
/// segments absent when unused and order-fixed when present. Field order
/// is part of the signed bytes — a reordered receipt is a different
/// preimage and its signature fails.
pub fn preimage_v2(r: &ReceiptV2) -> String {
    let mut p = String::with_capacity(256);
    p.push_str("vidi/acta/v2\n");
    p.push_str(&format!("domain {}\n", r.domain));
    p.push_str(&format!("action {}\n", r.action));
    p.push_str(&format!("actor {}\n", r.actor));
    p.push_str(&format!("object {}\n", r.object));
    p.push_str(&format!("status {}\n", r.status));
    p.push_str(&format!("detail {}\n", r.detail));
    if !r.refs.is_empty() {
        p.push_str(&format!("refs {}\n", r.refs.len()));
        for rf in &r.refs {
            p.push_str(&format!(
                "ref {} {} {} {}\n",
                rf.rel, rf.id, rf.resolver, rf.digest
            ));
        }
    }
    if let Some(parent) = &r.parent {
        p.push_str(&format!("parent {parent}\n"));
    }
    if let Some(deleg) = &r.deleg {
        p.push_str(&format!("deleg {deleg}\n"));
    }
    if let Some(rp) = &r.repro {
        p.push_str(&format!("repro_function {}\n", rp.function));
        p.push_str(&format!("repro_code {}\n", rp.code));
        p.push_str(&format!("repro_inputs {}\n", rp.inputs));
        p.push_str(&format!("repro_transcript {}\n", rp.transcript));
    }
    if let Some(anchor) = &r.anchor {
        p.push_str(&format!("anchor {anchor}\n"));
    }
    p.push_str(&format!("ts {}\n", r.ts));
    p.push_str(&format!("from {}\n", r.from));
    p
}

/// Same formula as v1: sha256(preimage || sig). This is what `parent` and
/// `deleg` point at, so delegation chains verify offline.
pub fn receipt_id_v2(r: &ReceiptV2) -> String {
    let mut h = Sha256::new();
    h.update(preimage_v2(r).as_bytes());
    h.update(tnet_core::tx::hex_to_bytes(&r.sig).unwrap_or_default());
    tnet_core::tx::hex(&h.finalize())
}

/// Fill `from` from the secret key and sign. Validates first (fail-closed:
/// a receipt that would not decode must never be signed). The signature is
/// a plain ML-DSA-87 signature over the preimage bytes via
/// `tnet_core::keys::sign`, so receipts are bound to the network exactly
/// like v1 receipts and every other VIDI signature.
pub fn sign_v2(sk: &[u8], mut r: ReceiptV2) -> Result<ReceiptV2, String> {
    validate_v2(&r)?;
    let (_addr, pk) = tnet_core::keys::addr_of_sk(sk)?;
    r.from = tnet_core::tx::hex(&pk);
    let sig = tnet_core::keys::sign(sk, preimage_v2(&r).as_bytes())?;
    r.sig = tnet_core::tx::hex(&sig);
    Ok(r)
}

/// Rebuild the preimage in fixed slots and verify the ML-DSA-87 signature.
pub fn verify_v2(r: &ReceiptV2) -> bool {
    let Ok(pk) = tnet_core::tx::hex_to_bytes(&r.from) else {
        return false;
    };
    let Ok(sig) = tnet_core::tx::hex_to_bytes(&r.sig) else {
        return false;
    };
    tnet_core::keys::verify(&pk, preimage_v2(r).as_bytes(), &sig)
}

/// Envelope (transport form). `refs`/`repro` nest as JSON; the preimage is
/// the flattened KV-LF bytes and stays the only signed face. Optional
/// singles are omitted when absent.
pub fn envelope_v2(r: &ReceiptV2) -> Value {
    let mut v = json!({
        "v": "acta.v2",
        "domain": r.domain, "action": r.action, "actor": r.actor,
        "object": r.object, "status": r.status, "detail": r.detail,
        "refs": r.refs
            .iter()
            .map(|rf| json!({"rel": rf.rel, "id": rf.id,
                             "resolver": rf.resolver, "digest": rf.digest}))
            .collect::<Vec<_>>(),
        "ts": r.ts, "from": r.from, "sig": r.sig,
    });
    if let Some(parent) = &r.parent {
        v["parent"] = json!(parent);
    }
    if let Some(deleg) = &r.deleg {
        v["deleg"] = json!(deleg);
    }
    if let Some(rp) = &r.repro {
        v["repro"] = json!({
            "function": rp.function, "code": rp.code,
            "inputs": rp.inputs, "transcript": rp.transcript,
        });
    }
    if let Some(anchor) = &r.anchor {
        v["anchor"] = json!(anchor);
    }
    v
}

/// Envelope key vocabulary (closed: unknown keys reject).
const V2_ENVELOPE_KEYS: [&str; 15] = [
    "v", "domain", "action", "actor", "object", "status", "detail", "refs",
    "parent", "deleg", "repro", "anchor", "ts", "from", "sig",
];

/// Decode an acta.v2 envelope, fail-closed. Both decoders are strict (v1
/// gained v2-parity strictness): unknown envelope fields,
/// off-vocabulary status, missing reasons, malformed reference segments,
/// partial repro blocks and malformed ids all reject.
pub fn from_envelope_v2(v: &Value) -> Result<ReceiptV2, String> {
    if v["v"].as_str() != Some("acta.v2") {
        return Err("not an acta.v2 envelope".into());
    }
    let obj = v
        .as_object()
        .ok_or_else(|| "not an acta.v2 envelope".to_string())?;
    for k in obj.keys() {
        if !V2_ENVELOPE_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown field {k}"));
        }
    }
    let strf = |k: &str| -> Result<String, String> {
        match v.get(k) {
            None => Err(format!("missing field {k}")),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(format!("field {k} must be a string")),
        }
    };
    let opt_str = |k: &str| -> Result<Option<String>, String> {
        match v.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("field {k} must be a string")),
        }
    };
    let refs = match v.get("refs") {
        None => Vec::new(),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for (i, item) in a.iter().enumerate() {
                let seg = |k: &str| -> Result<String, String> {
                    item.get(k)
                        .and_then(|x| x.as_str())
                        .map(String::from)
                        .ok_or_else(|| format!("ref {i} missing {k}"))
                };
                out.push(RefV2 {
                    rel: seg("rel")?,
                    id: seg("id")?,
                    resolver: seg("resolver")?,
                    digest: seg("digest")?,
                });
            }
            out
        }
        Some(_) => return Err("refs must be an array".into()),
    };
    let repro = match v.get("repro") {
        None => None,
        Some(rp) => {
            let g = |k: &str| -> Result<String, String> {
                rp.get(k)
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .ok_or_else(|| format!("repro {k} missing or not a string"))
            };
            // Atomic: a repro object missing any field rejects here.
            Some(ReproV2 {
                function: g("function")?,
                code: g("code")?,
                inputs: g("inputs")?,
                transcript: g("transcript")?,
            })
        }
    };
    let r = ReceiptV2 {
        domain: strf("domain")?,
        action: strf("action")?,
        actor: strf("actor")?,
        object: strf("object")?,
        status: strf("status")?,
        detail: strf("detail")?,
        refs,
        parent: opt_str("parent")?,
        deleg: opt_str("deleg")?,
        repro,
        anchor: opt_str("anchor")?,
        ts: v.get("ts")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "field ts must be unix seconds".to_string())?,
        from: strf("from")?,
        sig: strf("sig")?,
    };
    validate_v2(&r)?;
    Ok(r)
}

/// Either receipt version, for verifiers that accept both. Dispatch is by
/// the envelope's `v` field; each version verifies under its own rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptAny {
    V1(Receipt),
    /// Boxed: V2 is by far the larger payload (refs/repro/anchor faces);
    /// boxing keeps the enum small for the tally/verify loops that move
    /// `ReceiptAny` values around (avoids the clippy `large_enum_variant`
    /// lint).
    V2(Box<ReceiptV2>),
}

pub fn from_envelope_any(v: &Value) -> Result<ReceiptAny, String> {
    match v.get("v").and_then(|x| x.as_str()) {
        Some("acta.v1") => Ok(ReceiptAny::V1(from_envelope(v)?)),
        Some("acta.v2") => Ok(ReceiptAny::V2(Box::new(from_envelope_v2(v)?))),
        _ => Err("not an acta envelope".into()),
    }
}

pub fn verify_any(r: &ReceiptAny) -> bool {
    match r {
        ReceiptAny::V1(x) => verify(x),
        ReceiptAny::V2(x) => verify_v2(x),
    }
}

pub fn receipt_id_any(r: &ReceiptAny) -> String {
    match r {
        ReceiptAny::V1(x) => receipt_id(x),
        ReceiptAny::V2(x) => receipt_id_v2(x),
    }
}

// ---------------------------------------------------------------------------
// Offline history walk.
//
// `verify_chain` takes a SET of receipts (already in hand — no I/O, no chain
// RPC) and walks the edges acta.v2 already defines, producing a structured
// verdict:
//   - every signature is checked (`verify_any`, per-version rules);
//   - `parent` edges: a referenced parent absent from the set is reported as
//     dangling (unresolved — it may live outside this slice), never silently
//     dropped;
//   - `deleg` edges: the credential must be present, have `action = delegate`,
//     `object` = the child's `actor`, `status = succeeded`, and be issued no
//     later than the child (SPEC.md §Delegation); BOTH signatures must
//     verify, and the child's signing key must derive to the address the
//     credential names (`from`→`object`, so a free-string `actor`
//     cannot impersonate the grantee);
//   - a re-execution child (`action = reexecute`, `parent = <original>`)
//     carries the verifier's verdict: the child's `status` is the reproducibility
//     result (`succeeded` = reproduced, `failed` = diverged,
//     `not_attempted` = not run). A `failed` verdict is a LEGITIMATE finding,
//     not an integrity failure.
//
// HONEST BOUNDARY (must not be overclaimed): this walk verifies SIGNATURES and
// DELEGATION STRUCTURE. It proves *who signed each step and that the delegation
// chain is internally consistent*. It does NOT establish that a re-executor told
// the truth — a re-execution child is signed by the re-executor, which is an
// explicit trust point. The public claim this supports is "recomputable at a
// trusted re-executor", never "trustless recompute".
// ---------------------------------------------------------------------------

/// One delegation edge check (a v2 `deleg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegCheck {
    pub child_id: String,
    pub credential_id: String,
    pub found: bool,
    pub valid: bool,
    pub reason: String,
}

/// A re-execution verdict lifted from a child receipt (`action = reexecute`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReproResult {
    pub original_id: String,
    pub child_id: String,
    pub function: String,
    pub verdict: String,
    pub function_matches: bool,
}

/// One receipt as seen by the history walk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainNode {
    pub id: String,
    pub action: String,
    pub status: String,
    pub sig_ok: bool,
    pub parent: Option<String>,
    pub deleg: Option<String>,
}

/// Structured verdict over a set of receipts. Pure data; render with
/// [`ChainReport::to_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainReport {
    pub total: usize,
    pub sig_ok: usize,
    pub sig_bad: usize,
    /// Receipt ids with no `parent` (chain roots within this slice).
    pub roots: Vec<String>,
    /// `parent` ids referenced but absent from the slice (unresolved).
    pub dangling_parent: Vec<String>,
    pub deleg_checks: Vec<DelegCheck>,
    pub repro_results: Vec<ReproResult>,
    pub nodes: Vec<ChainNode>,
}

impl ChainReport {
    /// Delegation edges that failed their structural check.
    pub fn deleg_invalid(&self) -> usize {
        self.deleg_checks.iter().filter(|d| !d.valid).count()
    }

    /// Integrity = signatures valid AND delegation structure valid. A `failed`
    /// repro verdict does NOT count against integrity (it is a finding).
    pub fn is_integrity_ok(&self) -> bool {
        self.sig_bad == 0 && self.deleg_invalid() == 0
    }

    pub fn to_json(&self) -> Value {
        json!({
            "total": self.total,
            "sig_ok": self.sig_ok,
            "sig_bad": self.sig_bad,
            "roots": self.roots,
            "dangling_parent": self.dangling_parent,
            "deleg_checks": self.deleg_checks.iter().map(|d| json!({
                "child_id": d.child_id,
                "credential_id": d.credential_id,
                "found": d.found,
                "valid": d.valid,
                "reason": d.reason,
            })).collect::<Vec<_>>(),
            "repro_results": self.repro_results.iter().map(|r| json!({
                "original_id": r.original_id,
                "child_id": r.child_id,
                "function": r.function,
                "verdict": r.verdict,
                "function_matches": r.function_matches,
            })).collect::<Vec<_>>(),
            "nodes": self.nodes.iter().map(|n| json!({
                "id": n.id,
                "action": n.action,
                "status": n.status,
                "sig_ok": n.sig_ok,
                "parent": n.parent,
                "deleg": n.deleg,
            })).collect::<Vec<_>>(),
            "integrity_ok": self.is_integrity_ok(),
        })
    }
}

/// The fields the walk needs from either receipt version.
struct RawView {
    id: String,
    sig_ok: bool,
    action: String,
    status: String,
    actor: String,
    object: String,
    /// The signer's public key hex (`from`). Identity for delegation edges
    /// comes from this key, never from the free-string `actor`.
    from: String,
    ts: u64,
    parent: Option<String>,
    deleg: Option<String>,
    repro_fn: Option<String>,
    // The version axis, carried separately: delegation is a v2 feature, so a
    // credential is only ever judged against the v2 vocabulary when it IS a
    // v2 receipt (previously the four-axis check could be passed
    // by a v1 receipt whose free-string `result` happened to equal
    // "succeeded").
    is_v2: bool,
}

fn raw_view(r: &ReceiptAny) -> RawView {
    let id = receipt_id_any(r);
    let sig_ok = verify_any(r);
    match r {
        ReceiptAny::V1(x) => RawView {
            id,
            sig_ok,
            action: x.action.clone(),
            // v1's `result` is a free string (e.g. "ok:sha256:…"), not the
            // v2 closed status vocabulary — it is copied here only so the
            // walk has a status face; the version gate below (`is_v2`)
            // is what actually keeps a v1 receipt from ever validating a
            // delegation edge.
            status: x.result.clone(),
            actor: x.actor.clone(),
            object: x.object.clone(),
            from: x.from.clone(),
            ts: x.ts,
            parent: None,
            deleg: None,
            repro_fn: None,
            is_v2: false,
        },
        ReceiptAny::V2(x) => RawView {
            id,
            sig_ok,
            action: x.action.clone(),
            status: x.status.clone(),
            actor: x.actor.clone(),
            object: x.object.clone(),
            from: x.from.clone(),
            ts: x.ts,
            parent: x.parent.clone(),
            deleg: x.deleg.clone(),
            repro_fn: x.repro.as_ref().map(|rp| rp.function.clone()),
            is_v2: true,
        },
    }
}

/// Walk a set of receipts offline and return a structured verdict. Pure: no
/// I/O, no locks, no clocks, no RPC. See the section comment for the honest
/// boundary on what the verdict does and does not prove.
pub fn verify_chain(receipts: &[ReceiptAny]) -> ChainReport {
    let raws: Vec<RawView> = receipts.iter().map(raw_view).collect();
    let by_id: std::collections::HashMap<&str, usize> =
        raws.iter().enumerate().map(|(i, r)| (r.id.as_str(), i)).collect();

    let total = raws.len();
    let sig_ok = raws.iter().filter(|r| r.sig_ok).count();
    let sig_bad = total - sig_ok;

    let mut roots = Vec::new();
    let mut dangling_parent = Vec::new();
    let mut deleg_checks = Vec::new();
    let mut repro_results = Vec::new();

    for r in &raws {
        match &r.parent {
            None => roots.push(r.id.clone()),
            Some(p) => {
                if !by_id.contains_key(p.as_str()) {
                    dangling_parent.push(p.clone());
                }
            }
        }

        if let Some(d) = &r.deleg {
            match by_id.get(d.as_str()) {
                None => deleg_checks.push(DelegCheck {
                    child_id: r.id.clone(),
                    credential_id: d.clone(),
                    found: false,
                    valid: false,
                    reason: "credential not in the provided set (unresolved; it may be external)"
                        .into(),
                }),
                Some(&ci) => {
                    let c = &raws[ci];
                    let mut reasons: Vec<&str> = Vec::new();
                    if !c.is_v2 {
                        reasons.push("delegation credential is not an acta.v2 receipt");
                    }
                    // A credential whose signature does not
                    // verify cannot delegate anything, whatever its fields
                    // say. (The walk counted it before this fix.)
                    if !c.sig_ok {
                        reasons.push("credential signature does not verify");
                    }
                    if c.action != "delegate" {
                        reasons.push("credential action is not `delegate`");
                    }
                    if c.object != r.actor {
                        reasons.push("credential object != child actor");
                    }
                    // Bind the child to the key it is signed by.
                    // The credential names the grantee in `object`; the
                    // child's `actor` is a free string, so without this
                    // check any key can act as the grantee by copying the
                    // address into `actor`. `from`→`object` closes that.
                    match tnet_core::tx::hex_to_bytes(&r.from) {
                        Ok(pk) if tnet_core::keys::addr_of_pk(&pk) == c.object => {}
                        _ => reasons.push(
                            "child signing key does not derive to the credential object \
                             (from→object binding)",
                        ),
                    }
                    if c.status != "succeeded" {
                        reasons.push("credential status is not `succeeded`");
                    }
                    if c.ts > r.ts {
                        reasons.push("credential issued after the child (ts window)");
                    }
                    deleg_checks.push(DelegCheck {
                        child_id: r.id.clone(),
                        credential_id: d.clone(),
                        found: true,
                        valid: reasons.is_empty(),
                        reason: reasons.join("; "),
                    });
                }
            }
        }

        // A re-execution child (`action = reexecute`) states the verdict on its
        // parent original. `function_matches` compares the declared repro
        // function of the child and the original (must agree for a meaningful
        // reproduction).
        if r.action == "reexecute" {
            if let Some(p) = &r.parent {
                let child_fn = r.repro_fn.clone().unwrap_or_default();
                let function_matches = match by_id.get(p.as_str()) {
                    Some(&oi) => match (&raws[oi].repro_fn, &r.repro_fn) {
                        (Some(a), Some(b)) => a == b,
                        _ => false,
                    },
                    None => false,
                };
                repro_results.push(ReproResult {
                    original_id: p.clone(),
                    child_id: r.id.clone(),
                    function: child_fn,
                    verdict: r.status.clone(),
                    function_matches,
                });
            }
        }
    }

    let nodes = raws
        .iter()
        .map(|r| ChainNode {
            id: r.id.clone(),
            action: r.action.clone(),
            status: r.status.clone(),
            sig_ok: r.sig_ok,
            parent: r.parent.clone(),
            deleg: r.deleg.clone(),
        })
        .collect();

    ChainReport {
        total,
        sig_ok,
        sig_bad,
        roots,
        dangling_parent,
        deleg_checks,
        repro_results,
        nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(seed: &[u8; 32]) -> (Vec<u8>, Receipt) {
        let (sk, pk) = tnet_core::keys::keypair_from_seed(seed);
        let r = Receipt {
            domain: "inference.test".into(),
            action: "model.forward".into(),
            actor: "agent://a1".into(),
            object: "prompt:sha256:deadbeef".into(),
            result: "ok:sha256:feedface".into(),
            ts: 1_700_000_000,
            from: tnet_core::tx::hex(&pk),
            sig: String::new(),
        };
        (sk, r)
    }

    #[test]
    fn sign_verify_roundtrip() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, r) = receipt(&seed);
        let r = sign_with(&sk, r).unwrap();
        assert!(verify(&r));
        assert_eq!(receipt_id(&r), receipt_id(&r));
    }

    #[test]
    fn tamper_breaks_verify_and_id() {
        let seed: [u8; 32] = std::array::from_fn(|i| (i * 3) as u8);
        let (sk, r) = receipt(&seed);
        let r = sign_with(&sk, r).unwrap();
        let id_before = receipt_id(&r);
        let mut bad = r.clone();
        bad.result = "ok:sha256:DIFFERENT".into();
        assert!(!verify(&bad));
        assert_ne!(id_before, receipt_id(&bad));
    }

    #[test]
    fn envelope_roundtrip() {
        let seed: [u8; 32] = [9u8; 32];
        let (sk, r) = receipt(&seed);
        let r = sign_with(&sk, r).unwrap();
        let back = from_envelope(&envelope(&r)).unwrap();
        assert_eq!(r, back);
        assert!(verify(&back));
    }

    #[test]
    fn preimage_is_canonical_shape() {
        let (_, r) = receipt(&[9u8; 32]);
        let p = preimage(&r);
        assert!(p.starts_with("vidi/acta/v1\ndomain inference.test\n"));
        assert_eq!(p.lines().count(), 8);
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    fn hex64() -> String {
        "a".repeat(64)
    }

    fn v2_fixture(seed: u8) -> (Vec<u8>, ReceiptV2) {
        let s: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_add(seed));
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&s);
        (
            sk,
            ReceiptV2 {
                domain: "inference.test".into(),
                action: "model.forward".into(),
                actor: "agent://a2".into(),
                object: "prompt:sha256:deadbeef".into(),
                status: "succeeded".into(),
                detail: "-".into(),
                refs: vec![RefV2 {
                    rel: "output".into(),
                    id: "out:sha256:feedface".into(),
                    resolver: "-".into(),
                    digest: "-".into(),
                }],
                parent: None,
                deleg: None,
                repro: None,
                anchor: None,
                ts: 1_700_000_000,
                from: tnet_core::tx::hex(&pk),
                sig: String::new(),
            },
        )
    }

    fn signed_full(seed: u8) -> ReceiptV2 {
        let (sk, mut r) = v2_fixture(seed);
        r.parent = Some(hex64());
        r.deleg = Some("bb".repeat(32));
        r.repro = Some(ReproV2 {
            function: "v03.eval.int8".into(),
            code: hex64(),
            inputs: "cc".repeat(32),
            transcript: "dd".repeat(32),
        });
        r.anchor = Some("vidi://chain/42/00000".into());
        sign_v2(&sk, r).unwrap()
    }

    /// Fixed slots: the preimage for a fixed receipt is byte-pinned.
    #[test]
    fn v2_preimage_is_byte_pinned_in_fixed_slots() {
        let (sk, r) = v2_fixture(1);
        let r = sign_v2(&sk, r).unwrap();
        let p = preimage_v2(&r);
        assert!(p.starts_with("vidi/acta/v2\ndomain inference.test\naction model.forward\nactor agent://a2\nobject prompt:sha256:deadbeef\nstatus succeeded\ndetail -\nrefs 1\nref output out:sha256:feedface - -\nts 1700000000\n"));
        assert_eq!(p.lines().count(), 11);
        assert!(verify_v2(&r));
        // decode roundtrip rebuilds identical bytes
        let back = from_envelope_v2(&envelope_v2(&r)).unwrap();
        assert_eq!(preimage_v2(&back), p);
        assert_eq!(receipt_id_v2(&r), receipt_id_v2(&back));
        // the full-featured receipt (every optional segment) verifies too
        let full = signed_full(2);
        assert!(verify_v2(&full));
        let full_back = from_envelope_v2(&envelope_v2(&full)).unwrap();
        assert_eq!(preimage_v2(&full_back), preimage_v2(&full));
    }

    /// Reordering is tampering: swap two preimage lines and the signature
    /// no longer verifies. The envelope's JSON key order is irrelevant —
    /// the preimage is always rebuilt in fixed slots.
    #[test]
    fn v2_reordered_preimage_fails_verification() {
        let (sk, r) = v2_fixture(3);
        let r = sign_v2(&sk, r).unwrap();
        assert!(verify_v2(&r));
        let p = preimage_v2(&r);
        let mut lines: Vec<String> = p.lines().map(String::from).collect();
        lines.swap(5, 6); // status <-> detail
        let swapped = lines.join("\n") + "\n";
        let (pk, sig) = (
            tnet_core::tx::hex_to_bytes(&r.from).unwrap(),
            tnet_core::tx::hex_to_bytes(&r.sig).unwrap(),
        );
        assert!(tnet_core::keys::verify(&pk, p.as_bytes(), &sig));
        assert!(!tnet_core::keys::verify(&pk, swapped.as_bytes(), &sig));
        // envelope with keys inserted in a different order decodes to the
        // same canonical preimage
        let mut shuffled = serde_json::Map::new();
        let env = envelope_v2(&r);
        for k in ["sig", "ts", "detail", "status", "object", "actor", "action", "domain", "v", "refs", "from"] {
            shuffled.insert(k.into(), env[k].clone());
        }
        let back = from_envelope_v2(&Value::Object(shuffled)).unwrap();
        assert_eq!(preimage_v2(&back), p);
    }

    /// Closed outcome vocabulary + the reason rule.
    #[test]
    fn v2_status_enum_and_reason_rule() {
        let (sk, r) = v2_fixture(4);
        for s in STATUS_V2 {
            let mut ok = r.clone();
            ok.status = s.into();
            if s != "succeeded" {
                ok.detail = "did not run: upstream unreachable".into();
            }
            let ok = sign_v2(&sk, ok).unwrap();
            assert!(verify_v2(&ok), "status {s} must sign and verify");
        }
        for bad in ["ok", "Succeeded", "", "reproduced"] {
            let mut b = r.clone();
            b.status = bad.into();
            let e = sign_v2(&sk, b).unwrap_err();
            assert_eq!(
                e,
                "status must be one of succeeded|failed|not_attempted|not_evaluated",
                "status {bad:?}"
            );
        }
        for s in ["failed", "not_attempted", "not_evaluated"] {
            let mut b = r.clone();
            b.status = s.into();
            b.detail = "-".into();
            let e = sign_v2(&sk, b).unwrap_err();
            assert_eq!(
                e,
                format!("status {s} requires a non-empty detail (the reason)")
            );
        }
        let mut empty = r.clone();
        empty.detail = String::new();
        assert_eq!(
            sign_v2(&sk, empty).unwrap_err(),
            "detail must be \"-\" when empty"
        );
    }

    /// Reference segments share one line: no spaces, no newlines; "-" marks
    /// absent resolver/digest; a present digest is 64 lowercase hex.
    #[test]
    fn v2_ref_segment_hygiene() {
        let (sk, r) = v2_fixture(5);
        let mut b = r.clone();
        b.refs[0].rel = "has space".into();
        assert_eq!(
            sign_v2(&sk, b).unwrap_err(),
            "ref 0 rel must not contain spaces or newlines"
        );
        let mut b = r.clone();
        b.refs[0].id = "multi\nline".into();
        assert_eq!(
            sign_v2(&sk, b).unwrap_err(),
            "ref 0 id must not contain spaces or newlines"
        );
        let mut b = r.clone();
        b.refs[0].id = "-".into();
        assert_eq!(sign_v2(&sk, b).unwrap_err(), "ref 0 id must not be \"-\"");
        let mut b = r.clone();
        b.refs[0].digest = "xyz".into();
        assert_eq!(
            sign_v2(&sk, b).unwrap_err(),
            "ref 0 digest must be 64 lowercase hex or \"-\""
        );
        // a pinned digest verifies
        let mut ok = r.clone();
        ok.refs[0].digest = hex64();
        assert!(verify_v2(&sign_v2(&sk, ok).unwrap()));
        // empty segments reject
        let mut b = r.clone();
        b.refs[0].rel = String::new();
        assert_eq!(
            sign_v2(&sk, b).unwrap_err(),
            "ref 0 rel must not be empty"
        );
    }

    /// Delegation: the credential is itself a receipt (action = delegate,
    /// object = grantee address); the child names it by receipt id, so the
    /// chain verifies offline with nothing but the receipts themselves.
    #[test]
    fn v2_delegation_dag_self_bootstrapped_credential() {
        let delegator: [u8; 32] = std::array::from_fn(|i| i.wrapping_add(60) as u8);
        let grantee: [u8; 32] = std::array::from_fn(|i| i.wrapping_add(61) as u8);
        let (sk_d, _pk_d) = tnet_core::keys::keypair_from_seed(&delegator);
        let (sk_g, pk_g) = tnet_core::keys::keypair_from_seed(&grantee);
        let grantee_addr = tnet_core::keys::addr_of_pk(&pk_g);
        // the credential
        let cred = sign_v2(
            &sk_d,
            ReceiptV2 {
                domain: "inference.test".into(),
                action: "delegate".into(),
                actor: "agent://delegator".into(),
                object: grantee_addr.clone(),
                status: "succeeded".into(),
                detail: "-".into(),
                refs: Vec::new(),
                parent: None,
                deleg: None,
                repro: None,
                anchor: None,
                ts: 1_700_000_000,
                from: String::new(),
                sig: String::new(),
            },
        )
        .unwrap();
        let cred_id = receipt_id_v2(&cred);
        // the child action, performed by the grantee under that credential
        let (sk, mut child) = v2_fixture(6);
        let _ = sk;
        child.actor = format!("agent://{grantee_addr}");
        child.deleg = Some(cred_id.clone());
        let child = sign_v2(&sk_g, child).unwrap();
        // offline chain checks — no resolver, no registry
        assert!(verify_v2(&child));
        assert!(verify_v2(&cred));
        assert_eq!(child.deleg.as_deref(), Some(cred_id.as_str()));
        assert_eq!(child.deleg.as_deref(), Some(receipt_id_v2(&cred).as_str()));
        assert_eq!(cred.object, grantee_addr, "credential names the grantee");
        assert_eq!(cred.status, "succeeded", "credential must be granted");
        // parent edge composes the DAG
        let (sk_r, root) = v2_fixture(7);
        let root = sign_v2(&sk_r, root).unwrap();
        let mut grand = child.clone();
        grand.deleg = None;
        grand.parent = Some(receipt_id_v2(&root));
        let grand = sign_v2(&sk_g, grand).unwrap();
        assert_eq!(
            grand.parent.as_deref(),
            Some(receipt_id_v2(&root).as_str())
        );
        assert!(verify_v2(&grand));
    }

    /// The repro block is atomic and its digests are shaped; a child
    /// reexecute receipt carries the verdict (succeeded = reproduced,
    /// failed = diverged, not_attempted = not attempted — SPEC.md).
    #[test]
    fn v2_repro_atomic_and_reexecute_child_semantics() {
        let (sk, orig) = v2_fixture(8);
        let mut orig = orig;
        orig.repro = Some(ReproV2 {
            function: "v03.eval.int8".into(),
            code: hex64(),
            inputs: hex64(),
            transcript: "dd".repeat(32),
        });
        // decode-side atomicity: the envelope's repro object missing one
        // field rejects
        let mut env = envelope_v2(&orig);
        env["repro"]
            .as_object_mut()
            .unwrap()
            .remove("transcript");
        assert_eq!(
            from_envelope_v2(&env).unwrap_err(),
            "repro transcript missing or not a string"
        );
        let orig = sign_v2(&sk, orig).unwrap();
        let orig_id = receipt_id_v2(&orig);
        assert!(verify_v2(&orig));
        // sign-side digest shape
        let (sk2, mut bad) = v2_fixture(9);
        bad.repro = Some(ReproV2 {
            function: "f".into(),
            code: "ZZ".into(),
            inputs: hex64(),
            transcript: hex64(),
        });
        assert_eq!(
            sign_v2(&sk2, bad).unwrap_err(),
            "repro_code must be 64 lowercase hex"
        );
        // the re-executor signs their own child receipt; three honest
        // verdicts, one vocabulary
        let reexecutor: [u8; 32] = std::array::from_fn(|i| i.wrapping_add(62) as u8);
        let (sk_r, _) = tnet_core::keys::keypair_from_seed(&reexecutor);
        for (status, detail) in [
            ("succeeded", "-"),
            ("failed", "digest diverged at token 128"),
            ("not_attempted", "no weights available to the auditor"),
        ] {
            let (sk_c, mut child) = v2_fixture(10);
            let _ = sk_c;
            child.parent = Some(orig_id.clone());
            child.action = "reexecute".into();
            child.status = status.into();
            child.detail = detail.into();
            child.repro = orig.repro.clone();
            let child = sign_v2(&sk_r, child).unwrap();
            assert!(verify_v2(&child), "verdict {status}");
            assert_eq!(child.parent.as_deref(), Some(orig_id.as_str()));
        }
    }

    /// The decode face: every fail-closed rule pins its verbatim error.
    #[test]
    fn v2_decode_reject_faces_are_verbatim() {
        let (_, r) = v2_fixture(11);
        let env_of = |r: &ReceiptV2| envelope_v2(r);
        // unknown envelope field
        let mut e = env_of(&r);
        e["extra"] = json!(1);
        assert_eq!(from_envelope_v2(&e).unwrap_err(), "unknown field extra");
        // missing required fields
        let mut e = env_of(&r);
        e.as_object_mut().unwrap().remove("status");
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "missing field status"
        );
        let mut e = env_of(&r);
        e.as_object_mut().unwrap().remove("detail");
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "missing field detail"
        );
        // wrong version
        let mut e = env_of(&r);
        e["v"] = json!("acta.v3");
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "not an acta.v2 envelope"
        );
        // refs must be an array
        let mut e = env_of(&r);
        e["refs"] = json!("nope");
        assert_eq!(from_envelope_v2(&e).unwrap_err(), "refs must be an array");
        // ref item missing a segment
        let mut e = env_of(&r);
        e["refs"] = json!([{"rel": "output"}]);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "ref 0 missing id"
        );
        // parent / deleg shape
        let mut b = r.clone();
        b.parent = Some("XYZ".into());
        let e = env_of(&b);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "parent must be 64 lowercase hex"
        );
        let mut b = r.clone();
        b.deleg = Some("AB".repeat(32).to_uppercase());
        let e = env_of(&b);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "deleg must be 64 lowercase hex"
        );
        // newlines in a free field
        let mut b = r.clone();
        b.domain = "multi\nline".into();
        let e = env_of(&b);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "field domain must not contain newlines"
        );
        // empty free field
        let mut b = r.clone();
        b.actor = String::new();
        let e = env_of(&b);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "field actor must not be empty"
        );
        // ts must be unix seconds
        let mut e = env_of(&r);
        e["ts"] = json!(1.5);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "field ts must be unix seconds"
        );
        // from must be a string
        let mut e = env_of(&r);
        e["from"] = json!(1);
        assert_eq!(
            from_envelope_v2(&e).unwrap_err(),
            "field from must be a string"
        );
        // verify fails closed on hostile from/sig
        let mut b = r.clone();
        b.from = "中中".into();
        b.sig = "中中".into();
        assert!(!verify_v2(&b));
    }

    /// Version dispatch: each decoder rejects the other version; `*_any`
    /// accepts both under their own rules.
    #[test]
    fn v2_cross_version_isolation() {
        // v1 entry rejects a v2 envelope (v1 face untouched)
        let v2 = envelope_v2(&signed_full(12));
        assert_eq!(
            from_envelope(&v2).unwrap_err(),
            "not an acta.v1 envelope"
        );
        // v2 entry rejects a v1 envelope
        let seed: [u8; 32] = [7u8; 32];
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&seed);
        let v1r = sign_with(
            &sk,
            Receipt {
                domain: "d.test".into(),
                action: "a".into(),
                actor: "agent://a1".into(),
                object: "o".into(),
                result: "ok".into(),
                ts: 1,
                from: tnet_core::tx::hex(&pk),
                sig: String::new(),
            },
        )
        .unwrap();
        let v1 = envelope(&v1r);
        assert_eq!(
            from_envelope_v2(&v1).unwrap_err(),
            "not an acta.v2 envelope"
        );
        // any-dispatch
        let a1 = from_envelope_any(&v1).unwrap();
        assert!(matches!(a1, ReceiptAny::V1(_)));
        assert!(verify_any(&a1));
        assert_eq!(receipt_id_any(&a1), receipt_id(&v1r));
        let a2 = from_envelope_any(&v2).unwrap();
        assert!(matches!(a2, ReceiptAny::V2(_)));
        assert!(verify_any(&a2));
        // unknown version
        assert_eq!(
            from_envelope_any(&json!({"v": "acta.v3"})).unwrap_err(),
            "not an acta envelope"
        );
        assert_eq!(
            from_envelope_any(&json!({"domain": "d"})).unwrap_err(),
            "not an acta envelope"
        );
    }

    /// The v1 face is byte-stable after the v2 addition: same fixture as
    /// the v1 tests, same preimage bytes, same verify path.
    #[test]
    fn v1_face_untouched_golden() {
        let seed: [u8; 32] = [9u8; 32];
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&seed);
        let r = Receipt {
            domain: "inference.test".into(),
            action: "model.forward".into(),
            actor: "agent://a1".into(),
            object: "prompt:sha256:deadbeef".into(),
            result: "ok:sha256:feedface".into(),
            ts: 1_700_000_000,
            from: tnet_core::tx::hex(&pk),
            sig: String::new(),
        };
        let r = sign_with(&sk, r).unwrap();
        let p = preimage(&r);
        let head = "vidi/acta/v1\ndomain inference.test\naction model.forward\nactor agent://a1\nobject prompt:sha256:deadbeef\nresult ok:sha256:feedface\nts 1700000000\n";
        assert!(p.starts_with(head), "v1 preimage head moved");
        assert!(
            p.ends_with(&format!("from {}\n", tnet_core::tx::hex(&pk))),
            "v1 preimage tail moved"
        );
        assert_eq!(p.lines().count(), 8);
        assert!(verify(&r));
        let back = from_envelope(&envelope(&r)).unwrap();
        assert_eq!(preimage(&back), p);
        assert!(verify(&back));
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;

    fn kp(seed: u8) -> (Vec<u8>, Vec<u8>) {
        let s: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_add(seed));
        tnet_core::keys::keypair_from_seed(&s)
    }

    /// Build an unsigned v2 receipt with the given shape. `detail` is "-" for
    /// succeeded and a reason otherwise (validate_v2 requires it).
    fn base(seed: u8, action: &str, actor: &str, object: &str, status: &str, ts: u64) -> (Vec<u8>, ReceiptV2) {
        let (sk, pk) = kp(seed);
        let r = ReceiptV2 {
            domain: "inference.test".into(),
            action: action.into(),
            actor: actor.into(),
            object: object.into(),
            status: status.into(),
            detail: if status == "succeeded" { "-".into() } else { "reason".into() },
            refs: vec![],
            parent: None,
            deleg: None,
            repro: None,
            anchor: None,
            ts,
            from: tnet_core::tx::hex(&pk),
            sig: String::new(),
        };
        (sk, r)
    }

    fn hex64(byte: u8) -> String {
        format!("{:02x}", byte).repeat(32)
    }

    fn repro(f: &str, code: char, inputs: char, transcript: char) -> ReproV2 {
        ReproV2 {
            function: f.into(),
            code: String::from(code).repeat(64),
            inputs: String::from(inputs).repeat(64),
            transcript: String::from(transcript).repeat(64),
        }
    }

    /// parent edges: a child carries its parent's id; the parent is the root.
    #[test]
    fn chain_walks_parent_edges_and_reports_roots() {
        let (sk0, a) = base(1, "model.forward", "agent://a", "o1", "succeeded", 100);
        let a = sign_v2(&sk0, a).unwrap();
        let a_id = receipt_id_v2(&a);
        let (sk1, mut b) = base(2, "model.forward", "agent://b", "o2", "succeeded", 200);
        b.parent = Some(a_id.clone());
        let b = sign_v2(&sk1, b).unwrap();

        let rep = verify_chain(&[ReceiptAny::V2(Box::new(a)), ReceiptAny::V2(Box::new(b))]);
        assert_eq!(rep.total, 2);
        assert_eq!(rep.sig_bad, 0);
        assert_eq!(rep.roots, vec![a_id]);
        assert!(rep.dangling_parent.is_empty());
        assert!(rep.is_integrity_ok());
    }

    /// an absent parent is reported as dangling, never silently dropped.
    #[test]
    fn dangling_parent_is_reported_not_dropped() {
        let (sk, mut a) = base(1, "model.forward", "agent://a", "o", "succeeded", 100);
        a.parent = Some(hex64(0xab));
        let a = sign_v2(&sk, a).unwrap();
        let rep = verify_chain(&[ReceiptAny::V2(Box::new(a))]);
        assert_eq!(rep.dangling_parent, vec![hex64(0xab)]);
        assert!(rep.roots.is_empty());
        // a dangling parent is unresolved, not necessarily a signature problem
        assert_eq!(rep.sig_bad, 0);
    }

    /// a well-formed delegation credential validates (offline, no RPC).
    /// The grantee identity is an address and the child must be
    /// signed by that grantee key (from→object binding).
    #[test]
    fn valid_delegation_credential_passes() {
        let (sk1, pk1) = kp(4);
        let grantee = tnet_core::keys::addr_of_pk(&pk1);
        let (sk0, cred) = base(3, "delegate", "issuer://svc", &grantee, "succeeded", 100);
        let cred = sign_v2(&sk0, cred).unwrap();
        let cred_id = receipt_id_v2(&cred);
        let (_sk_from_base, mut child) =
            base(4, "model.forward", &grantee, "o", "succeeded", 200);
        child.deleg = Some(cred_id.clone());
        let child = sign_v2(&sk1, child).unwrap();

        let rep = verify_chain(&[ReceiptAny::V2(Box::new(cred)), ReceiptAny::V2(Box::new(child))]);
        assert_eq!(rep.deleg_checks.len(), 1);
        assert!(rep.deleg_checks[0].found);
        assert!(rep.deleg_checks[0].valid, "reason={}", rep.deleg_checks[0].reason);
        assert!(rep.is_integrity_ok());
    }

    /// delegation checks the credential's object against the child's actor.
    #[test]
    fn delegation_object_mismatch_is_flagged() {
        let (sk0, cred) = base(3, "delegate", "issuer://svc", "agent://svc", "succeeded", 100);
        let cred = sign_v2(&sk0, cred).unwrap();
        let cred_id = receipt_id_v2(&cred);
        let (sk1, mut child) = base(4, "model.forward", "agent://other", "o", "succeeded", 200);
        child.deleg = Some(cred_id);
        let child = sign_v2(&sk1, child).unwrap();

        let rep = verify_chain(&[ReceiptAny::V2(Box::new(cred)), ReceiptAny::V2(Box::new(child))]);
        assert!(!rep.deleg_checks[0].valid);
        assert!(rep.deleg_checks[0].reason.contains("object"));
        assert_eq!(rep.deleg_invalid(), 1);
        assert!(!rep.is_integrity_ok());
    }

    /// a re-execution child carries the verdict; a `failed` verdict is a
    /// finding, not an integrity failure.
    #[test]
    fn reexecute_child_carries_the_verdict() {
        let (sk0, mut orig) = base(5, "model.forward", "agent://a", "o", "succeeded", 100);
        orig.repro = Some(repro("v03.eval.int8", 'a', 'b', 'c'));
        let orig = sign_v2(&sk0, orig).unwrap();
        let oid = receipt_id_v2(&orig);

        let (sk1, mut child) = base(6, "reexecute", "agent://re-exec", "o", "failed", 200);
        child.parent = Some(oid.clone());
        child.repro = Some(repro("v03.eval.int8", 'a', 'b', 'd'));
        let child = sign_v2(&sk1, child).unwrap();

        let rep = verify_chain(&[ReceiptAny::V2(Box::new(orig)), ReceiptAny::V2(Box::new(child))]);
        assert_eq!(rep.repro_results.len(), 1);
        assert_eq!(rep.repro_results[0].original_id, oid);
        assert_eq!(rep.repro_results[0].verdict, "failed");
        assert!(rep.repro_results[0].function_matches);
        // a diverged repro is a legitimate finding — integrity still holds.
        assert!(rep.is_integrity_ok());
    }

    /// mutating a signed receipt after signing breaks its signature.
    #[test]
    fn tampered_signature_is_counted_bad() {
        let (sk, a) = base(7, "model.forward", "agent://a", "o", "succeeded", 100);
        let mut a = sign_v2(&sk, a).unwrap();
        a.object = "o-tampered".into(); // preimage changes, signature does not
        let rep = verify_chain(&[ReceiptAny::V2(Box::new(a))]);
        assert_eq!(rep.sig_bad, 1);
        assert!(!rep.is_integrity_ok());
    }
}
