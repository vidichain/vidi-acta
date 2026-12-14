// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Library-level pin tests: spec-required (or API-declared) faces that
//! deserve explicit pins, one test per face. Each entry states whether it
//! pins spec-REQUIRED behavior or CURRENT behavior the spec is silent on —
//! the latter exists for drift detection, never as endorsement.
//!
//! | face                                                 | pinned as |
//! |------------------------------------------------------|-----------|
//! | from = 2592-byte pk hex                              | spec-required; `keys::verify` fail-closes on size — both layers pinned honestly (decode is shape-only, verify fails closed) |
//! | refs reorder                                         | spec-required: field order is the signed bytes, ref lines included — a two-ref swap alone must flip verification |
//! | deleg ts equality boundary                           | spec-required: the walk rejects only strictly-greater; "no later than" makes c.ts == r.ts legal — pin the edge |
//! | ChainReport::to_json shape                           | current behavior (spec-silent on JSON shape): it is the walk's only renderer, the CLI `history` command its only consumer — pin key sets/nesting/null face for drift |
//! | receipt_id hostile-sig-hex downgrade                 | current behavior (spec silent on malformed-sig id semantics) — pinned for drift, never as approved; revisit if the spec ever rules on it (any fix would rewrite every receipt id) |
//! | v1 ts coercion to 0                                  | fixed in src: the v1 decoder rejects a non-u64 ts fail-closed with the v2 wording — the pin below is a behavior pin |
//! | v1 lenient decode defaults                           | fixed in src: v1 decode is fail-closed like v2 (unknown/missing/non-string fields reject) — the pin below is a behavior pin |
//! | reexecute function mismatch reporting                | spec-required: "same repro_function" binds the re-executor, not the verifier — the walk reports without flipping integrity |
//! | anchor informational face                            | current behavior (convention): no format validation; pin the convention |
//! | envelope_v2 optional singles omitted                 | spec-required (declared transport contract): absent optional = NO key, not null |
//! | version axis (a v1 receipt can never validate a delegation edge) | pinned by the fuzz targets — not rebuilt here |
//!
//! The CLI face is out of scope for a library-level unit; it has its own
//! CLI pin tests.
//!
//! All keys are generated in-test from fixed seeds; no real key material
//! exists in this file.

use serde_json::{json, Value};
use vidi_acta::{from_envelope, from_envelope_v2, Receipt, ReceiptAny, ReceiptV2, RefV2, ReproV2};

// ---------------- fixtures ----------------

/// Deterministic test keypair from a seed byte.
fn kp(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut s = [0u8; 32];
    s[0] = seed;
    for (i, b) in s.iter_mut().enumerate().skip(1) {
        *b = (i as u8).wrapping_mul(7).wrapping_add(seed);
    }
    tnet_core::keys::keypair_from_seed(&s)
}

fn hex64(byte: u8) -> String {
    format!("{:02x}", byte).repeat(32)
}

/// Minimal unsigned v2 receipt (no refs, no optional singles) with the
/// keypair derived from `seed`.
fn v2_build(seed: u8, action: &str, actor: &str, object: &str, status: &str, ts: u64) -> ReceiptV2 {
    let (_sk, pk) = kp(seed);
    ReceiptV2 {
        domain: "demo/domain".into(),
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
    }
}

fn signed_v2(sk: &[u8], r: ReceiptV2) -> ReceiptV2 {
    vidi_acta::sign_v2(sk, r).unwrap_or_else(|e| panic!("fixture sign: {e}"))
}

fn v1_build(seed: u8) -> Receipt {
    let (_sk, pk) = kp(seed);
    Receipt {
        domain: "demo/domain".into(),
        action: "did-thing".into(),
        actor: "agent-1".into(),
        object: "deadbeef".into(),
        result: "ok".into(),
        ts: 1_700_000_000,
        from: tnet_core::tx::hex(&pk),
        sig: String::new(),
    }
}

/// Sorted key names of a JSON object — key ORDER is not semantic in JSON,
/// so every shape pin below compares key SETS sorted.
fn sorted_keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v
        .as_object()
        .expect("json object")
        .keys()
        .map(|s| s.as_str())
        .collect();
    k.sort_unstable();
    k
}

// ---------------- the from size clause ----------------

/// SPEC.md:23 — `from` is the signer's ML-DSA-87 public key, 2592 bytes hex.
/// acta's decode layer is shape-only; the size clause is enforced fail-closed
/// at the verify layer (`tnet_core::keys::verify_with_ctx` rejects a pk whose
/// length is not PK_LEN). These receipts are signed over preimages that
/// CONTAIN the wrong-size `from`, so the size axis is the only defect: the
/// signature is genuinely valid over those bytes and the key shape alone
/// kills verification.
#[test]
fn from_size_clause_fails_closed_at_the_verify_layer() {
    let (sk, pk) = kp(0xA1);
    let full_hex = tnet_core::tx::hex(&pk);
    assert_eq!(
        full_hex.len(),
        tnet_core::keys::PK_LEN * 2,
        "fixture sanity: pk hex is 5184 chars"
    );
    // positive control: the correctly-shaped from verifies
    let good = vidi_acta::sign_with(&sk, v1_build(0xA1)).unwrap();
    assert!(vidi_acta::verify(&good), "positive control must verify");

    let size_face = |from: String, label: &str| {
        let mut r = v1_build(0xA1);
        r.from = from;
        let sig = tnet_core::keys::sign(&sk, vidi_acta::preimage(&r).as_bytes()).unwrap();
        r.sig = tnet_core::tx::hex(&sig);
        assert!(
            !vidi_acta::verify(&r),
            "v1 from {label} must fail closed (signature valid, key shape off-spec)"
        );
    };
    size_face(full_hex[..full_hex.len() - 2].to_string(), "truncated to 2591 bytes");
    size_face(format!("{full_hex}ab"), "extended to 2593 bytes");
    let mut nonhex = full_hex.clone().into_bytes();
    nonhex[100] = b'z';
    size_face(String::from_utf8(nonhex).unwrap(), "of the right length but not hex");

    // v2 mirror (SPEC.md:100 `from <pk_hex>`): same clause, same fail-closed.
    let (sk2, pk2) = kp(0xA2);
    let full2 = tnet_core::tx::hex(&pk2);
    let size_face_v2 = |from: String, label: &str| {
        let mut r = v2_build(0xA2, "model.forward", "agent-2", "work-1", "succeeded", 100);
        r.from = from;
        let sig = tnet_core::keys::sign(&sk2, vidi_acta::preimage_v2(&r).as_bytes()).unwrap();
        r.sig = tnet_core::tx::hex(&sig);
        assert!(!vidi_acta::verify_v2(&r), "v2 from {label} must fail closed");
    };
    size_face_v2(full2[..full2.len() - 2].to_string(), "truncated");
    size_face_v2(format!("{full2}ab"), "extended");

    // The decode layer is shape-only BY DESIGN: a wrong-size `from` still
    // decodes (the envelope carries strings), and the size clause is the
    // verify layer's job. Pinned so any future decode-side strictness is a
    // conscious decision, not a silent one.
    let mut r = v2_build(0xA2, "model.forward", "agent-2", "work-1", "succeeded", 100);
    r.from = full2[..full2.len() - 2].to_string();
    let env = vidi_acta::envelope_v2(&r);
    assert!(
        from_envelope_v2(&env).is_ok(),
        "decode is shape-only: the from size clause belongs to the verify layer"
    );
}

// ---------------- refs reorder is tampering ----------------

/// "Field order is part of the signed bytes" (SPEC.md:103-106) includes the
/// order of the ref lines inside the refs block. The fuzz sweep pinned
/// push/pop/clear/digest mutations but never a two-ref swap; here the swap
/// alone flips verification — through the struct AND through the envelope,
/// whose refs array order decode preserves verbatim.
#[test]
fn refs_reorder_is_tampering() {
    let (sk, _pk) = kp(0xB1);
    let mut r = v2_build(0xB1, "model.forward", "agent-1", "work-1", "succeeded", 100);
    r.refs = vec![
        RefV2 {
            rel: "evidence".into(),
            id: "doc-1".into(),
            resolver: "-".into(),
            digest: hex64(0xaa),
        },
        RefV2 {
            rel: "output".into(),
            id: "doc-2".into(),
            resolver: "resolver-1".into(),
            digest: "-".into(),
        },
    ];
    let signed = signed_v2(&sk, r);
    assert!(vidi_acta::verify_v2(&signed), "positive control: two refs in order verify");

    let ref_line = |r: &ReceiptV2, needle: &str| {
        vidi_acta::preimage_v2(r)
            .lines()
            .position(|l| l.starts_with(needle))
            .unwrap_or_else(|| panic!("preimage must carry the {needle} line"))
    };
    let pos_evidence = ref_line(&signed, "ref evidence doc-1");
    let pos_output = ref_line(&signed, "ref output doc-2");
    assert!(pos_evidence < pos_output, "refs emit in list order");

    // struct-level swap
    let mut swapped = signed.clone();
    swapped.refs.swap(0, 1);
    assert!(
        ref_line(&swapped, "ref evidence doc-1") > ref_line(&swapped, "ref output doc-2"),
        "the swap reached the preimage bytes"
    );
    assert!(
        !vidi_acta::verify_v2(&swapped),
        "a ref swap alone must flip verification — refs order is the signed bytes"
    );
    assert_ne!(
        vidi_acta::receipt_id_v2(&signed),
        vidi_acta::receipt_id_v2(&swapped),
        "the reorder changes the receipt id"
    );

    // transport face: the envelope's refs array order survives decode, so the
    // swapped receipt fails verification after a round trip too
    let env = vidi_acta::envelope_v2(&swapped);
    let back = from_envelope_v2(&env).expect("the swapped envelope still decodes (shape-only)");
    assert_eq!(back.refs[0].id, "doc-2", "decode preserves array order verbatim");
    assert!(
        !vidi_acta::verify_v2(&back),
        "the reorder must fail verification through transport as well"
    );
}

// ---------------- deleg ts equality boundary ----------------

/// SPEC.md:129-131 — the credential's "timestamp window": the walk rejects
/// only `credential.ts > child.ts` (issued AFTER the child), so a credential
/// issued in the same second as the child is legal. Existing pins cover
/// ts< (valid) and ts> (invalid); the equality edge was unpinned.
#[test]
fn deleg_ts_equality_boundary() {
    let (sk_c, pk_c) = kp(0xC1);
    let grantee_addr = tnet_core::keys::addr_of_pk(&pk_c);

    let cred_at = |ts: u64| {
        signed_v2(
            &sk_c,
            ReceiptV2 {
                domain: "demo/domain".into(),
                action: "delegate".into(),
                actor: "issuer://svc".into(),
                object: grantee_addr.clone(),
                status: "succeeded".into(),
                detail: "-".into(),
                refs: vec![],
                parent: None,
                deleg: None,
                repro: None,
                anchor: None,
                ts,
                from: String::new(),
                sig: String::new(),
            },
        )
    };
    let child_at = |cred_id: String, ts: u64| {
        // The child must be signed by the grantee key named in
        // the credential's object (from→object binding); the earlier
        // fixture signed with an unrelated key while claiming the grantee's
        // address in `actor` — exactly the impersonation the walk now
        // refuses.
        signed_v2(
            &sk_c,
            ReceiptV2 {
                domain: "demo/domain".into(),
                action: "model.forward".into(),
                actor: grantee_addr.clone(),
                object: "work-1".into(),
                status: "succeeded".into(),
                detail: "-".into(),
                refs: vec![],
                parent: None,
                deleg: Some(cred_id),
                repro: None,
                anchor: None,
                ts,
                from: String::new(),
                sig: String::new(),
            },
        )
    };

    // equality: legal — the credential is "no later than" the child
    let cred = cred_at(500);
    let child = child_at(vidi_acta::receipt_id_v2(&cred), 500);
    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(cred)),
        ReceiptAny::V2(Box::new(child)),
    ]);
    assert_eq!(rep.deleg_checks.len(), 1);
    assert!(rep.deleg_checks[0].found);
    assert!(
        rep.deleg_checks[0].valid,
        "c.ts == r.ts must be legal (the reject is strictly-greater): reason={}",
        rep.deleg_checks[0].reason
    );
    assert_eq!(
        rep.deleg_checks[0].reason,
        "",
        "no axis may fire on the equality edge"
    );
    assert!(rep.is_integrity_ok());

    // strictly greater: the only rejected ts relation
    let cred = cred_at(501);
    let child = child_at(vidi_acta::receipt_id_v2(&cred), 500);
    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(cred)),
        ReceiptAny::V2(Box::new(child)),
    ]);
    assert_eq!(rep.deleg_checks.len(), 1);
    assert!(!rep.deleg_checks[0].valid);
    assert!(
        rep.deleg_checks[0].reason.contains("after the child"),
        "the reason must name the ts-window axis: {}",
        rep.deleg_checks[0].reason
    );
    assert!(!rep.is_integrity_ok());
}

// ---------------- ChainReport::to_json shape ----------------

/// The walk's only renderer; its sole consumer is the CLI `history` command,
/// which is pinned end to end by the CLI pin tests. Key sets, nesting and
/// the Option→null face are pinned here so a key rename cannot slip past
/// every gate. JSON object key ORDER is not semantic — key SETS are
/// what's pinned, compared sorted.
#[test]
fn chain_report_to_json_shape_is_pinned() {
    // root (repro declared) <- reexecute child (different function);
    // credential <- delegating child; one orphan with a dangling parent.
    let (sk_root, _pk_root) = kp(0xD1);
    let mut root = v2_build(0xD1, "compute", "agent://root", "job-1", "succeeded", 100);
    root.repro = Some(ReproV2 {
        function: "fn-a".into(),
        code: hex64(0xaa),
        inputs: hex64(0xbb),
        transcript: hex64(0xcc),
    });
    let root = signed_v2(&sk_root, root);
    let root_id = vidi_acta::receipt_id_v2(&root);

    let (sk_c, _pk_c) = kp(0xD2);
    let (sk_w, pk_w) = kp(0xD3);
    let worker_addr = tnet_core::keys::addr_of_pk(&pk_w);
    let cred = signed_v2(
        &sk_c,
        v2_build(0xD2, "delegate", "issuer://svc", &worker_addr, "succeeded", 100),
    );
    let cred_id = vidi_acta::receipt_id_v2(&cred);

    let mut child = v2_build(0xD3, "model.forward", &worker_addr, "job-2", "succeeded", 200);
    child.deleg = Some(cred_id.clone());
    let child = signed_v2(&sk_w, child);
    let child_id = vidi_acta::receipt_id_v2(&child);

    let (sk_x, _pk_x) = kp(0xD4);
    let mut reexec = v2_build(0xD4, "reexecute", "agent://re-exec", "job-1", "failed", 300);
    reexec.parent = Some(root_id.clone());
    reexec.repro = Some(ReproV2 {
        function: "fn-b".into(),
        code: hex64(0xaa),
        inputs: hex64(0xbb),
        transcript: hex64(0xdd),
    });
    let reexec = signed_v2(&sk_x, reexec);
    let reexec_id = vidi_acta::receipt_id_v2(&reexec);

    let (sk_o, _pk_o) = kp(0xD5);
    let mut orphan = v2_build(0xD5, "model.forward", "agent://orphan", "job-3", "succeeded", 400);
    orphan.parent = Some(hex64(0xcd));
    let orphan = signed_v2(&sk_o, orphan);

    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(root)),
        ReceiptAny::V2(Box::new(cred)),
        ReceiptAny::V2(Box::new(child)),
        ReceiptAny::V2(Box::new(reexec)),
        ReceiptAny::V2(Box::new(orphan)),
    ]);
    assert_eq!(rep.total, 5);
    assert_eq!(rep.sig_bad, 0);

    let j = rep.to_json();
    assert_eq!(
        sorted_keys(&j),
        vec![
            "dangling_parent",
            "deleg_checks",
            "integrity_ok",
            "nodes",
            "repro_results",
            "roots",
            "sig_bad",
            "sig_ok",
            "total",
        ],
        "top-level key set drifted"
    );
    assert_eq!(j["total"].as_u64(), Some(5));
    assert_eq!(j["sig_ok"].as_u64(), Some(5));
    assert_eq!(j["sig_bad"].as_u64(), Some(0));
    assert_eq!(
        j["integrity_ok"],
        json!(true),
        "a failed repro verdict must not flip integrity_ok"
    );
    assert_eq!(
        j["roots"],
        json!([root_id, cred_id, child_id]),
        "roots = parentless ids in walk order"
    );
    assert_eq!(j["dangling_parent"], json!([hex64(0xcd)]));

    let dc = &j["deleg_checks"];
    assert_eq!(dc.as_array().map(Vec::len), Some(1));
    assert_eq!(
        sorted_keys(&dc[0]),
        vec!["child_id", "credential_id", "found", "reason", "valid"],
        "deleg_checks item key set drifted"
    );
    assert_eq!(dc[0]["child_id"], json!(child_id));
    assert_eq!(dc[0]["credential_id"], json!(cred_id));
    assert_eq!(dc[0]["found"], json!(true));
    assert_eq!(dc[0]["valid"], json!(true));
    assert_eq!(dc[0]["reason"], json!(""));

    let rr = &j["repro_results"];
    assert_eq!(rr.as_array().map(Vec::len), Some(1));
    assert_eq!(
        sorted_keys(&rr[0]),
        vec!["child_id", "function", "function_matches", "original_id", "verdict"],
        "repro_results item key set drifted"
    );
    assert_eq!(rr[0]["original_id"], json!(root_id));
    assert_eq!(rr[0]["child_id"], json!(reexec_id));
    assert_eq!(rr[0]["function"], json!("fn-b"));
    assert_eq!(rr[0]["verdict"], json!("failed"));
    assert_eq!(rr[0]["function_matches"], json!(false));

    let nodes = j["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 5);
    for n in nodes {
        assert_eq!(
            sorted_keys(n),
            vec!["action", "deleg", "id", "parent", "sig_ok", "status"],
            "nodes item key set drifted"
        );
    }
    // Option→null face: an absent parent/deleg renders as JSON null
    assert!(nodes[0]["parent"].is_null(), "absent parent = null, not a missing key");
    assert!(nodes[0]["deleg"].is_null());
    assert_eq!(nodes[1]["action"], json!("delegate"));
    assert_eq!(nodes[2]["deleg"], json!(cred_id));
    assert!(nodes[2]["parent"].is_null());
    assert_eq!(nodes[3]["parent"], json!(root_id));
}

// ---------------- receipt_id hostile sig hex (current behavior; spec silent) ----------------

/// SPEC.md is silent on what id a receipt with an UNPARSEABLE sig hex gets;
/// the implementation downgrades it to empty bytes (`unwrap_or_default` in
/// `receipt_id` / `receipt_id_v2`). The downgrade is pinned AS CURRENT
/// BEHAVIOR for drift detection — NOT endorsed as spec-required. There is no
/// forgery path: a hostile sig never verifies (pinned in the fuzz targets)
/// and the
/// id stays a pure function. Revisit this pin if the spec ever rules on
/// malformed-sig id semantics.
#[test]
fn receipt_id_hostile_sig_hex_downgrade_is_current_behavior() {
    let (sk, _pk) = kp(0xE1);
    let signed = vidi_acta::sign_with(&sk, v1_build(0xE1)).unwrap();
    let empty_sig_id = {
        let mut r = signed.clone();
        r.sig = String::new();
        vidi_acta::receipt_id(&r)
    };
    let mut m1 = signed.clone();
    m1.sig = "not hex at all".into();
    assert_eq!(
        vidi_acta::receipt_id(&m1),
        empty_sig_id,
        "v1 current behavior: unparseable sig hex computes the id over empty sig bytes"
    );
    let mut m2 = signed.clone();
    m2.sig = "zz88".into(); // even length, still not hex
    assert_eq!(
        vidi_acta::receipt_id(&m2),
        empty_sig_id,
        "every unparseable sig lands on the same id — two malformed sigs share one id"
    );
    assert_ne!(
        vidi_acta::receipt_id(&signed),
        empty_sig_id,
        "a parseable sig id differs from the downgrade id"
    );

    // v2 mirror
    let (sk2, _pk2) = kp(0xE2);
    let signed2 = signed_v2(&sk2, v2_build(0xE2, "model.forward", "agent-2", "work-1", "succeeded", 100));
    let empty2 = {
        let mut r = signed2.clone();
        r.sig = String::new();
        vidi_acta::receipt_id_v2(&r)
    };
    let mut b = signed2.clone();
    b.sig = "%%".into();
    assert_eq!(
        vidi_acta::receipt_id_v2(&b),
        empty2,
        "v2 mirrors the same downgrade"
    );
}

// ---------------- v1 ts is strict (closed in src) ----------------

/// SPEC.md:22 `ts <u64> unix seconds`. The v1 decoder once silently
/// coerced every non-u64 ts (float, string, null, negative) to 0; that
/// gap is closed in src: the v1 decoder now rejects a non-u64 ts with the
/// same verbatim face as v2. BEHAVIOR pin: the strict faces, plus the honest
/// envelope round-tripping byte-identically and verifying.
#[test]
fn v1_ts_rejects_non_u64_fail_closed() {
    let (sk, _pk) = kp(0xF1);
    let signed = vidi_acta::sign_with(&sk, v1_build(0xF1)).unwrap();
    let env = vidi_acta::envelope(&signed);
    for (bad, label) in [
        (json!(1.5), "float"),
        (json!("123"), "string"),
        (json!(null), "null"),
        (json!(-5), "negative"),
    ] {
        let mut e = env.clone();
        e["ts"] = bad;
        assert_eq!(
            from_envelope(&e).unwrap_err(),
            "field ts must be unix seconds",
            "a {label} ts must reject with the v2-parity face"
        );
    }
    let back = from_envelope(&env).expect("honest v1 envelope decodes");
    assert_eq!(back, signed, "well-formed envelopes are byte-unchanged");
    assert!(vidi_acta::verify(&back));
}

// ---------------- v1 decode is fail-closed (closed in src) ----------------

/// SPEC.md was silent on v1 decode strictness (v2's fail-closed list is
/// explicit, SPEC.md:161-163), and the v1 decoder defaulted missing fields
/// to "" and ignored unknown keys — both silently rewrote what the signer
/// had signed. That asymmetry is closed in src: v1 decode mirrors v2 with
/// the same verbatim wording. BEHAVIOR pin: the three reject faces, plus
/// the honest envelope round-trip.
#[test]
fn v1_decode_is_fail_closed_like_v2() {
    let (sk, _pk) = kp(0x11);
    let signed = vidi_acta::sign_with(&sk, v1_build(0x11)).unwrap();
    let env = vidi_acta::envelope(&signed);

    // a missing field rejects with the v2 wording
    let mut e = env.clone();
    e.as_object_mut()
        .expect("envelope object")
        .remove("domain");
    assert_eq!(
        from_envelope(&e).unwrap_err(),
        "missing field domain",
        "v1 decode is fail-closed: no more \"\" defaults"
    );

    // a non-string value rejects with the v2 wording
    let mut e = env.clone();
    e["actor"] = json!(7);
    assert_eq!(
        from_envelope(&e).unwrap_err(),
        "field actor must be a string",
        "v1 decode is fail-closed: no more silent type coercion"
    );

    // an unknown key rejects with the v2 wording (the v1/v2 asymmetry is gone)
    let mut e = env.clone();
    e["extra"] = json!(1);
    assert_eq!(
        from_envelope(&e).unwrap_err(),
        "unknown field extra",
        "v1 decode is fail-closed: the key vocabulary is closed on both versions"
    );

    // the honest envelope still round-trips byte-identically and verifies
    let back = from_envelope(&env).expect("honest v1 envelope decodes");
    assert_eq!(back, signed);
    assert!(vidi_acta::verify(&back));
}

// ---------------- reexecute function mismatch is reported, not enforced ----------------

/// SPEC.md:143 "same repro_function" is a convention binding the
/// RE-EXECUTOR, not a verifier MUST: the walk
/// reports `function_matches` and never flips integrity over it. Pinned so
/// consumers know integrity does not attest function agreement, and so a
/// future enforcement change is a conscious decision.
#[test]
fn reexecute_function_mismatch_is_reported_not_enforced() {
    // (a) parent in the set, functions differ
    let (sk_a, _pk_a) = kp(0x21);
    let mut orig = v2_build(0x21, "compute", "agent://a", "job-1", "succeeded", 100);
    orig.repro = Some(ReproV2 {
        function: "fn-a".into(),
        code: hex64(0xaa),
        inputs: hex64(0xbb),
        transcript: hex64(0xcc),
    });
    let orig = signed_v2(&sk_a, orig);
    let orig_id = vidi_acta::receipt_id_v2(&orig);

    let (sk_b, _pk_b) = kp(0x22);
    let mut child = v2_build(0x22, "reexecute", "agent://b", "job-1", "failed", 200);
    child.parent = Some(orig_id.clone());
    child.repro = Some(ReproV2 {
        function: "fn-different".into(),
        code: hex64(0xaa),
        inputs: hex64(0xbb),
        transcript: hex64(0xee),
    });
    let child = signed_v2(&sk_b, child);

    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(orig)),
        ReceiptAny::V2(Box::new(child)),
    ]);
    assert_eq!(rep.repro_results.len(), 1, "the verdict is still reported");
    assert_eq!(rep.repro_results[0].verdict, "failed");
    assert!(
        !rep.repro_results[0].function_matches,
        "the mismatch is reported on the function_matches face"
    );
    assert!(
        rep.is_integrity_ok(),
        "a function mismatch is NOT an integrity failure (a finding, not a forgery)"
    );

    // (b) parent absent from the set: still reported, function_matches=false
    let (sk_c, _pk_c) = kp(0x23);
    let mut child2 = v2_build(0x23, "reexecute", "agent://c", "job-2", "not_attempted", 300);
    child2.parent = Some(hex64(0xef)); // not in the provided set
    child2.repro = Some(ReproV2 {
        function: "fn-x".into(),
        code: hex64(0xaa),
        inputs: hex64(0xbb),
        transcript: hex64(0xdd),
    });
    let child2 = signed_v2(&sk_c, child2);
    let rep = vidi_acta::verify_chain(&[ReceiptAny::V2(Box::new(child2))]);
    assert_eq!(
        rep.repro_results.len(),
        1,
        "the verdict is still reported without the parent in the set"
    );
    assert!(!rep.repro_results[0].function_matches);
    assert_eq!(rep.dangling_parent, vec![hex64(0xef)]);
}

// ---------------- anchor is informational ----------------

/// SPEC.md:147-151 — the anchor's presence is informational; the impl
/// validates only "non-empty, no newline" (validate_v2) and applies NO
/// format/URI check. Pinned so the no-format-validation convention is
/// explicit (a future format gate must be a conscious spec-backed decision).
#[test]
fn anchor_is_informational_no_format_validation() {
    let (sk, _pk) = kp(0x31);
    let mut r = v2_build(0x31, "model.forward", "agent-1", "work-1", "succeeded", 100);
    r.anchor = Some("arbitrary transparency pointer 42 !! not a URI".into());
    let signed = signed_v2(&sk, r);
    assert!(
        vidi_acta::verify_v2(&signed),
        "an arbitrary-string anchor signs and verifies"
    );
    let back = from_envelope_v2(&vidi_acta::envelope_v2(&signed)).expect("round trip");
    assert_eq!(
        back.anchor.as_deref(),
        Some("arbitrary transparency pointer 42 !! not a URI"),
        "the anchor survives transport untouched"
    );
}

// ---------------- envelope_v2 optional singles omitted when absent ----------------

/// The envelope is the transport face files and CLIs consume: an absent
/// parent/deleg/repro/anchor must produce NO key, not a null (the impl
/// declares this in `envelope_v2`). Minimal envelope = exactly 11 keys;
/// full envelope = exactly 15. Key ORDER is not semantic — the key SET is.
#[test]
fn envelope_v2_optional_singles_omitted_when_absent() {
    let (sk, _pk) = kp(0x41);
    let minimal = signed_v2(
        &sk,
        v2_build(0x41, "model.forward", "agent-1", "work-1", "succeeded", 100),
    );
    let env = vidi_acta::envelope_v2(&minimal);
    assert_eq!(
        sorted_keys(&env),
        vec![
            "action", "actor", "detail", "domain", "from", "object", "refs", "sig", "status",
            "ts", "v",
        ],
        "minimal envelope must carry exactly the 11 fixed keys"
    );

    let mut full = v2_build(0x41, "model.forward", "agent-1", "work-1", "succeeded", 100);
    full.parent = Some(hex64(0xab));
    full.deleg = Some(hex64(0xbc));
    full.repro = Some(ReproV2 {
        function: "fn".into(),
        code: hex64(0xaa),
        inputs: hex64(0xbb),
        transcript: hex64(0xcc),
    });
    full.anchor = Some("vidi://chain/42/00000".into());
    let full = signed_v2(&sk, full);
    let env = vidi_acta::envelope_v2(&full);
    assert_eq!(
        sorted_keys(&env),
        vec![
            "action", "actor", "anchor", "deleg", "detail", "domain", "from", "object", "parent",
            "refs", "repro", "sig", "status", "ts", "v",
        ],
        "full envelope must carry exactly the 15 keys"
    );
}

// ---------------- delegation edges bind the signing key ----------------

/// The delegation edge must refuse (a) a credential whose
/// signature does not verify and (b) a child that impersonates the grantee
/// by copying the granted address into the free-string `actor` while
/// signing with another key. The honest edge stays valid.
#[test]
fn deleg_edge_requires_credential_sig_and_child_key_binding() {
    let (sk_a, pk_a) = kp(0xE1); // grantor
    let (sk_b, pk_b) = kp(0xE2); // grantee
    let (sk_m, pk_m) = kp(0xE3); // attacker
    let grantee = tnet_core::keys::addr_of_pk(&pk_b);

    // honest fixture: A delegates to B, B acts under the credential
    let cred = signed_v2(
        &sk_a,
        v2_build(0xE1, "delegate", "issuer://svc", &grantee, "succeeded", 100),
    );
    let cred_id = vidi_acta::receipt_id_v2(&cred);
    let mut child_r = v2_build(0xE2, "did-thing", &grantee, "work-1", "succeeded", 200);
    child_r.deleg = Some(cred_id.clone());
    let child = signed_v2(&sk_b, child_r);
    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(cred.clone())),
        ReceiptAny::V2(Box::new(child)),
    ]);
    assert_eq!(rep.deleg_checks.len(), 1);
    assert!(
        rep.deleg_checks[0].valid,
        "honest edge must stay valid: {}",
        rep.deleg_checks[0].reason
    );
    assert_eq!(rep.deleg_checks[0].reason, "");
    assert!(rep.is_integrity_ok());

    // (a) forged credential signature. The id is sha256(preimage||sig), so
    // corrupt the signature FIRST, then point the child at that id — the
    // credential is found, and the sig axis is what must fire.
    let mut forged = cred.clone();
    let mut s = forged.sig.clone().into_bytes();
    s[20] ^= 0x04;
    forged.sig = String::from_utf8(s).unwrap();
    assert!(!vidi_acta::verify_v2(&forged), "fixture: forged cred must not verify");
    let forged_id = vidi_acta::receipt_id_v2(&forged);
    let mut child_forged_r = v2_build(0xE2, "did-thing", &grantee, "work-1", "succeeded", 200);
    child_forged_r.deleg = Some(forged_id);
    let child_forged = signed_v2(&sk_b, child_forged_r);
    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(forged)),
        ReceiptAny::V2(Box::new(child_forged)),
    ]);
    assert_eq!(rep.deleg_checks.len(), 1);
    assert!(rep.deleg_checks[0].found, "the forged credential is in the set");
    assert!(!rep.deleg_checks[0].valid, "a forged credential must not delegate");
    assert!(
        rep.deleg_checks[0]
            .reason
            .contains("credential signature does not verify"),
        "reason names the signature axis: {}",
        rep.deleg_checks[0].reason
    );
    assert!(!rep.is_integrity_ok());

    // (b) impersonated child: attacker key M signs a child whose `actor`
    // copies the grantee address (and points at the honest credential).
    // The fields line up; only `from`→`object` can catch it.
    let mut spoof_r = v2_build(0xE3, "did-thing", &grantee, "work-1", "succeeded", 200);
    spoof_r.deleg = Some(cred_id);
    assert!(
        tnet_core::keys::addr_of_pk(&pk_m) != grantee,
        "fixture: the attacker key must not be the grantee"
    );
    let spoof = signed_v2(&sk_m, spoof_r);
    let rep = vidi_acta::verify_chain(&[
        ReceiptAny::V2(Box::new(cred)),
        ReceiptAny::V2(Box::new(spoof)),
    ]);
    assert_eq!(rep.deleg_checks.len(), 1);
    assert!(!rep.deleg_checks[0].valid, "an impersonated child must not delegate");
    assert!(
        rep.deleg_checks[0].reason.contains("from→object binding"),
        "reason names the key-binding axis: {}",
        rep.deleg_checks[0].reason
    );
    // the attacker's own signature is valid; integrity must fail on the
    // edge, not on a sig count
    assert_eq!(rep.sig_bad, 0);
    assert!(!rep.is_integrity_ok());
    let _ = (sk_a, pk_a);
}
