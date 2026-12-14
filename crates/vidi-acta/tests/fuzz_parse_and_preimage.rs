// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! acta's parsing and preimage faces under hostile input, the
//! property/fuzz targets the crate never had (the vault and invoice crates
//! fuzz acta from the consumer side; this file fuzzes the source faces
//! directly):
//!
//!   1. ENVELOPE DECODE — arbitrary byte-derived JSON values (type flips,
//!      control characters, unknown keys, mutated version tags) into
//!      `from_envelope_v2` / `from_envelope` / `from_envelope_any`: always a
//!      typed Ok/Err, never a panic; anything that DOES decode must survive
//!      an immediate re-envelope round trip.
//!   2. PREIMAGE TAMPER — a fully-featured signed v2 receipt (refs, parent,
//!      deleg, repro, anchor all populated) mutated ONE FIELD AT A TIME:
//!      every single-field mutation flips `verify_v2` to false — field order
//!      is the signed bytes, so nothing outside the signed face exists. The
//!      v1 receipt gets the same one-field-at-a-time sweep.
//!   3. CHAIN WALK — hostile receipt sets (tampered signature, dangling
//!      parent, absent/wrong delegation credential, reexecution verdicts)
//!      produce a structured verdict with the right counters, never a panic.
//!
//! All randomness is a seeded LCG — fully deterministic, CI-safe.

use serde_json::{json, Value};
use vidi_acta::{from_envelope, from_envelope_any, from_envelope_v2, Receipt, ReceiptV2};

// Mutation-closure aliases (type_complexity): the boxed fixtures below.
type TypeFlip = Box<dyn Fn(&str) -> Value>;
type ReceiptV2Mutation = Box<dyn Fn(&mut ReceiptV2)>;
type ReceiptMutation = Box<dyn Fn(&mut Receipt)>;

// ---------------- deterministic PRNG ----------------

struct Lcg {
    s: u64,
}

impl Lcg {
    fn new(seed: u64) -> Self {
        Lcg { s: seed }
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.s ^= self.s >> 12;
        self.s ^= self.s << 25;
        self.s ^= self.s >> 27;
        self.s.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn kp(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut s = [0u8; 32];
    s[0] = seed;
    for (i, b) in s.iter_mut().enumerate().skip(1) {
        *b = (i as u8).wrapping_mul(7).wrapping_add(seed);
    }
    tnet_core::keys::keypair_from_seed(&s)
}

fn hex64(lcg: &mut Lcg) -> String {
    (0..64).map(|_| format!("{:x}", lcg.below(16))).collect()
}

/// Byte soup for string slots: printable ASCII, control characters (the
/// KV-LF preimage hazards), quotes/backslashes (the JSON hazards), and
/// multi-byte UTF-8. Length is drawn from the same stream, one borrow at a
/// time.
fn hostile_string(lcg: &mut Lcg, len: usize) -> String {
    const MENU: [&str; 12] = [
        "a", "Z", "9", "-", "_", "\n", "\r", "\t", "\"", "\\", "é", "日",
    ];
    (0..len).map(|_| MENU[lcg.below(MENU.len() as u64) as usize]).collect()
}

fn soup(lcg: &mut Lcg, max: u64) -> String {
    let len = 1 + lcg.below(max) as usize;
    hostile_string(lcg, len)
}

fn v1_minimal() -> Receipt {
    Receipt {
        domain: "demo/domain".into(),
        action: "did-thing".into(),
        actor: "agent-1".into(),
        object: "deadbeef".into(),
        result: "ok".into(),
        ts: 1_700_000_000,
        from: String::new(),
        sig: String::new(),
    }
}

fn v2_full() -> ReceiptV2 {
    ReceiptV2 {
        domain: "demo/domain".into(),
        action: "delegate".into(),
        actor: "agent-1".into(),
        object: "deadbeef".into(),
        status: "succeeded".into(),
        detail: "-".into(),
        refs: vec![vidi_acta::RefV2 {
            rel: "evidence".into(),
            id: "doc-1".into(),
            resolver: "-".into(),
            digest: "aa".repeat(32),
        }],
        parent: Some("bb".repeat(32)),
        deleg: None,
        repro: Some(vidi_acta::ReproV2 {
            function: "mine_8b_net".into(),
            code: "cc".repeat(32),
            inputs: "dd".repeat(32),
            transcript: "ee".repeat(32),
        }),
        anchor: Some("bafy-demo-anchor".into()),
        ts: 1_700_000_100,
        from: String::new(),
        sig: String::new(),
    }
}

// ---------------- 1. envelope decode under arbitrary values ----------------

/// Hostile envelope values: every string slot fed byte soup, every field
/// type-flipped, unknown keys injected, version tags mutated. Decoders must
/// answer typed Ok/Err — never panic — and an Ok decode must re-envelope.
#[test]
fn fuzz_envelope_decoders_arbitrary_values() {
    let mut lcg = Lcg::new(0xC7E_0001);
    let slots = [
        "domain", "action", "actor", "object", "status", "detail", "from", "sig", "ts", "refs",
        "parent", "deleg", "repro", "anchor", "v",
    ];
    let type_flips: Vec<TypeFlip> = vec![
        Box::new(|s: &str| json!(s)),                                   // string
        Box::new(|_: &str| json!(17_000_000_000u64)),                   // number
        Box::new(|_: &str| json!(null)),                                // null
        Box::new(|_: &str| json!([1, 2, 3])),                           // array
        Box::new(|_: &str| json!({"deep": {"x": 1}})),                  // object
        Box::new(|s: &str| json!([s])),                                 // string in array
    ];
    let versions = ["acta.v1", "acta.v2", "acta.v3", "ACTA.V2", "", "acta"];
    let mut cases = 0usize;
    let mut decoded_ok = 0usize;
    for _ in 0..240u64 {
        let mut v = json!({
            "v": versions[lcg.below(versions.len() as u64) as usize],
            "domain": soup(&mut lcg, 12),
            "action": soup(&mut lcg, 12),
            "actor": soup(&mut lcg, 12),
            "object": soup(&mut lcg, 12),
            "status": soup(&mut lcg, 14),
            "detail": soup(&mut lcg, 14),
            "ts": lcg.next(),
            "from": soup(&mut lcg, 70),
            "sig": soup(&mut lcg, 70),
        });
        // random slots type-flipped
        for slot in slots {
            if lcg.below(3) == 0 {
                let f = &type_flips[lcg.below(type_flips.len() as u64) as usize];
                v[slot] = f(slot);
            }
        }
        // occasionally optional faces in hostile shapes
        if lcg.below(2) == 0 {
            match lcg.below(5) {
                0 => v["parent"] = json!(hex64(&mut lcg)),
                1 => v["parent"] = json!(soup(&mut lcg, 63)),
                2 => v["refs"] = json!([{"rel": "r", "id": "i", "resolver": "-", "digest": "zz"}]),
                3 => v["repro"] = json!({"function": "f", "code": "cc"}), // partial
                _ => v["anchor"] = json!(soup(&mut lcg, 8)),
            }
        }
        // occasionally an unknown key (the v2 closed-vocabulary face)
        if lcg.below(4) == 0 {
            v[format!("sneaky{}", lcg.below(1000))] = json!(1);
        }
        // the decoders must answer, not panic
        let r2 = from_envelope_v2(&v);
        let r1 = from_envelope(&v);
        let ra = from_envelope_any(&v);
        cases += 3;
        if let Ok(r) = &r2 {
            decoded_ok += 1;
            // an Ok decode must survive an immediate re-envelope round trip
            let re = vidi_acta::envelope_v2(r);
            let back = from_envelope_v2(&re).unwrap_or_else(|e| {
                panic!("round trip broke on a decoded receipt: {e}\n{re}")
            });
            assert_eq!(back, *r, "round trip must preserve the receipt");
        }
        if r1.is_ok() {
            decoded_ok += 1;
        }
        // any-dispatch consistency: it succeeds exactly when one version decodes
        assert_eq!(
            ra.is_ok(),
            r1.is_ok() || r2.is_ok(),
            "any-dispatch must agree with the version decoders on: {v}"
        );
        if let (Some(vv), Ok(any)) = (v["v"].as_str(), &ra) {
            match vv {
                "acta.v1" => assert!(matches!(any, vidi_acta::ReceiptAny::V1(_))),
                "acta.v2" => assert!(matches!(any, vidi_acta::ReceiptAny::V2(_))),
                _ => {}
            }
        }
    }
    println!("fuzz envelope decode: {cases} decoder calls, {decoded_ok} hostile values accepted");
    // the soup must have produced at least some rejections — a decoder that
    // accepts everything would also pass this test otherwise
    assert!(decoded_ok < cases, "an accepting-everything decoder is not a fuzz");
}

/// Hostile receipt structs through the verify/id faces: nothing built from
/// byte soup ever verifies, and `receipt_id_*` stays a pure function over
/// any field bytes (a hostile sig hex degrades to empty, never a panic).
#[test]
fn fuzz_decoded_garbage_never_verifies_and_ids_stay_pure() {
    let mut lcg = Lcg::new(0xC7E_0002);
    let (sk, _pk) = kp(0x11);
    for _ in 0..120u64 {
        let r1 = Receipt {
            domain: soup(&mut lcg, 16),
            action: soup(&mut lcg, 16),
            actor: soup(&mut lcg, 16),
            object: soup(&mut lcg, 16),
            result: soup(&mut lcg, 16),
            ts: lcg.next(),
            from: soup(&mut lcg, 70),
            sig: soup(&mut lcg, 70),
        };
        assert!(!vidi_acta::verify(&r1), "byte soup must never verify (v1)");
        let _ = vidi_acta::receipt_id(&r1);
        let mut r2 = v2_full();
        r2.from = soup(&mut lcg, 70);
        r2.sig = soup(&mut lcg, 70);
        assert!(!vidi_acta::verify_v2(&r2), "byte soup must never verify (v2)");
        let _ = vidi_acta::receipt_id_v2(&r2);
    }
    // sign still works after all the hostility (no state corruption)
    let signed = vidi_acta::sign_with(&sk, v1_minimal()).expect("sign after hostility");
    assert!(vidi_acta::verify(&signed));
}

// ---------------- 2. preimage tamper, one field at a time ----------------

/// The signed face is the canonical KV-LF preimage: EVERY single-field
/// mutation must flip verification off. This is the "field order is the
/// signed bytes" contract, swept exhaustively.
#[test]
fn fuzz_preimage_tamper_single_fields_v2() {
    let (sk, _pk) = kp(0x22);
    let signed = vidi_acta::sign_v2(&sk, v2_full()).expect("sign v2");
    assert!(vidi_acta::verify_v2(&signed));

    let mut mutations: Vec<(String, ReceiptV2Mutation)> = Vec::new();
    mutations.push(("domain".into(), Box::new(|r: &mut ReceiptV2| r.domain.push('x'))));
    mutations.push(("action".into(), Box::new(|r: &mut ReceiptV2| r.action.push('x'))));
    mutations.push(("actor".into(), Box::new(|r: &mut ReceiptV2| r.actor.push('x'))));
    mutations.push(("object".into(), Box::new(|r: &mut ReceiptV2| r.object.push('x'))));
    mutations.push(("status".into(), Box::new(|r: &mut ReceiptV2| r.status = "failed".into())));
    mutations.push(("detail".into(), Box::new(|r: &mut ReceiptV2| r.detail.push('x'))));
    mutations.push(("ts".into(), Box::new(|r: &mut ReceiptV2| r.ts += 1)));
    mutations.push(("from".into(), Box::new(|r: &mut ReceiptV2| {
        let (_, pk2) = kp(0x23);
        r.from = tnet_core::tx::hex(&pk2);
    })));
    mutations.push(("sig flip".into(), Box::new(|r: &mut ReceiptV2| {
        let mut s = r.sig.clone().into_bytes();
        s[10] ^= 0x01;
        r.sig = String::from_utf8(s).unwrap();
    })));
    mutations.push(("sig empty".into(), Box::new(|r: &mut ReceiptV2| r.sig.clear())));
    mutations.push(("refs push".into(), Box::new(|r: &mut ReceiptV2| r.refs.push(vidi_acta::RefV2 {
        rel: "extra".into(), id: "doc-2".into(), resolver: "-".into(), digest: "-".into(),
    }))));
    mutations.push(("refs digest".into(), Box::new(|r: &mut ReceiptV2| r.refs[0].digest = "zz".repeat(32))));
    mutations.push(("refs pop".into(), Box::new(|r: &mut ReceiptV2| { r.refs.clear(); })));
    mutations.push(("parent hex".into(), Box::new(|r: &mut ReceiptV2| r.parent = Some("zz".repeat(32)))));
    mutations.push(("parent none".into(), Box::new(|r: &mut ReceiptV2| r.parent = None)));
    mutations.push(("parent other".into(), Box::new(|r: &mut ReceiptV2| r.parent = Some("11".repeat(32)))));
    mutations.push(("deleg added".into(), Box::new(|r: &mut ReceiptV2| r.deleg = Some("22".repeat(32)))));
    mutations.push(("repro code".into(), Box::new(|r: &mut ReceiptV2| {
        r.repro.as_mut().unwrap().code = "00".repeat(32);
    })));
    mutations.push(("repro none".into(), Box::new(|r: &mut ReceiptV2| r.repro = None)));
    mutations.push(("anchor".into(), Box::new(|r: &mut ReceiptV2| r.anchor = Some("other-anchor".into()))));
    mutations.push(("anchor none".into(), Box::new(|r: &mut ReceiptV2| r.anchor = None)));

    for (name, m) in &mutations {
        let mut r = signed.clone();
        m(&mut r);
        assert!(
            !vidi_acta::verify_v2(&r),
            "field {name} mutation must flip verify_v2 off — the preimage missed a field"
        );
    }

    // envelope transport must be equally binding: tamper the ENVELOPE json,
    // decode it back — a slot edit either rejects at decode (typed, e.g. an
    // off-vocabulary status) or decodes and MUST fail verification
    let env = vidi_acta::envelope_v2(&signed);
    for slot in ["domain", "action", "actor", "object", "status", "detail", "ts", "from"] {
        let mut e = env.clone();
        match slot {
            "ts" => e["ts"] = json!(e["ts"].as_u64().unwrap() + 1),
            _ => {
                let s = e[slot].as_str().unwrap().to_string();
                e[slot] = json!(format!("{s}x"));
            }
        }
        match from_envelope_v2(&e) {
            // an off-vocabulary status rejects at decode (typed) — also a refusal
            Err(_) => {}
            Ok(r) => assert!(
                !vidi_acta::verify_v2(&r),
                "envelope slot {slot} mutation must kill verification"
            ),
        }
    }
    // a flipped sig hex char in the envelope
    let mut e = env.clone();
    let sig = e["sig"].as_str().unwrap().to_string();
    let c = if sig.starts_with('f') { '0' } else { 'f' };
    e["sig"] = json!(format!("{c}{}", &sig[1..]));
    let r = from_envelope_v2(&e).expect("sig edit keeps the envelope decodable");
    assert!(!vidi_acta::verify_v2(&r), "envelope sig flip must kill verification");
}

/// The v1 sweep — same contract on the legacy face (old paper must bind
/// exactly as tightly).
#[test]
fn fuzz_preimage_tamper_single_fields_v1() {
    let (sk, _pk) = kp(0x33);
    let signed = vidi_acta::sign_with(&sk, v1_minimal()).expect("sign v1");
    assert!(vidi_acta::verify(&signed));

    let mut mutations: Vec<(String, ReceiptMutation)> = Vec::new();
    mutations.push(("domain".into(), Box::new(|r: &mut Receipt| r.domain.push('x'))));
    mutations.push(("action".into(), Box::new(|r: &mut Receipt| r.action.push('x'))));
    mutations.push(("actor".into(), Box::new(|r: &mut Receipt| r.actor.push('x'))));
    mutations.push(("object".into(), Box::new(|r: &mut Receipt| r.object.push('x'))));
    mutations.push(("result".into(), Box::new(|r: &mut Receipt| r.result.push('x'))));
    mutations.push(("ts".into(), Box::new(|r: &mut Receipt| r.ts += 1)));
    mutations.push(("from".into(), Box::new(|r: &mut Receipt| {
        let (_, pk2) = kp(0x34);
        r.from = tnet_core::tx::hex(&pk2);
    })));
    mutations.push(("sig flip".into(), Box::new(|r: &mut Receipt| {
        let mut s = r.sig.clone().into_bytes();
        s[5] ^= 0x02;
        r.sig = String::from_utf8(s).unwrap();
    })));
    mutations.push(("sig empty".into(), Box::new(|r: &mut Receipt| r.sig.clear())));

    for (name, m) in &mutations {
        let mut r = signed.clone();
        m(&mut r);
        assert!(
            !vidi_acta::verify(&r),
            "v1 field {name} mutation must flip verify off"
        );
    }
}

// ---------------- 3. chain walk over hostile sets ----------------

fn signed_v2(sk: &[u8], r: ReceiptV2) -> ReceiptV2 {
    vidi_acta::sign_v2(sk, r).unwrap_or_else(|e| panic!("fixture sign: {e}"))
}

/// Hostile structures: tampered signature, dangling parent, missing/wrong
/// delegation credential, ts-window violation, and a reexecution verdict —
/// the walk must answer with exact counters, never panic, and keep the
/// honest boundary (a failed repro verdict is a finding, not an integrity
/// failure).
#[test]
fn fuzz_verify_chain_hostile_structures() {
    let (sk_a, _pk_a) = kp(0x41);
    let (sk_b, pk_b) = kp(0x42);
    let pk_b_addr = tnet_core::keys::addr_of_pk(&pk_b);

    // credential: A delegates to B
    let cred = signed_v2(
        &sk_a,
        ReceiptV2 {
            domain: "demo/domain".into(),
            action: "delegate".into(),
            actor: "A".into(),
            object: pk_b_addr.clone(),
            status: "succeeded".into(),
            detail: "-".into(),
            refs: vec![],
            parent: None,
            deleg: None,
            repro: None,
            anchor: None,
            ts: 100,
            from: String::new(),
            sig: String::new(),
        },
    );
    // child: B acts under the credential
    let mut child_r = ReceiptV2 {
        domain: "demo/domain".into(),
        action: "did-thing".into(),
        actor: pk_b_addr.clone(),
        object: "work-1".into(),
        status: "succeeded".into(),
        detail: "-".into(),
        refs: vec![],
        parent: None,
        deleg: Some(vidi_acta::receipt_id_v2(&cred)),
        repro: None,
        anchor: None,
        ts: 200,
        from: String::new(),
        sig: String::new(),
    };
    let child = signed_v2(&sk_b, child_r.clone());

    // clean set: integrity ok, delegation edge valid
    let rep = vidi_acta::verify_chain(&[
        vidi_acta::ReceiptAny::V2(Box::new(cred.clone())),
        vidi_acta::ReceiptAny::V2(Box::new(child.clone())),
    ]);
    assert_eq!(rep.total, 2);
    assert_eq!(rep.sig_bad, 0);
    assert_eq!(rep.deleg_checks.len(), 1);
    assert!(rep.deleg_checks[0].valid, "clean credential must validate");
    assert!(rep.is_integrity_ok());

    // tampered child signature: sig_bad counts, integrity flips
    let mut bad = child.clone();
    let mut s = bad.sig.clone().into_bytes();
    s[20] ^= 0x04;
    bad.sig = String::from_utf8(s).unwrap();
    let rep = vidi_acta::verify_chain(&[
        vidi_acta::ReceiptAny::V2(Box::new(cred.clone())),
        vidi_acta::ReceiptAny::V2(Box::new(bad)),
    ]);
    assert_eq!(rep.sig_bad, 1);
    assert!(!rep.is_integrity_ok());

    // dangling parent: unresolved, reported, integrity untouched by it
    child_r.parent = Some("ff".repeat(32));
    child_r.deleg = None; // the dangling-parent face in isolation
    let orphan = signed_v2(&sk_b, child_r.clone());
    let rep = vidi_acta::verify_chain(&[vidi_acta::ReceiptAny::V2(Box::new(orphan))]);
    assert_eq!(rep.dangling_parent, vec!["ff".repeat(32)]);
    assert!(rep.is_integrity_ok(), "a dangling parent is unresolved, not a forgery");

    // absent credential: found=false, invalid edge, integrity broken
    let mut no_cred = child.clone();
    no_cred.deleg = Some("ee".repeat(32));
    let no_cred = signed_v2(&sk_b, no_cred);
    let rep = vidi_acta::verify_chain(&[vidi_acta::ReceiptAny::V2(Box::new(no_cred))]);
    assert_eq!(rep.deleg_invalid(), 1);
    assert!(!rep.deleg_checks[0].found);
    assert!(!rep.is_integrity_ok());

    // credential present but wrong on every axis: action, object, status, ts window
    let wrong_cred = signed_v2(
        &sk_a,
        ReceiptV2 {
            domain: "demo/domain".into(),
            action: "did-thing".into(), // not delegate
            actor: "A".into(),
            object: "someone-else".into(), // != child actor
            status: "failed".into(),
            detail: "because".into(),
            refs: vec![],
            parent: None,
            deleg: None,
            repro: None,
            anchor: None,
            ts: 300, // after the child
            from: String::new(),
            sig: String::new(),
        },
    );
    // the child delegates under THAT credential (its id names the wrong one)
    let mut under_wrong = child_r.clone();
    under_wrong.parent = None;
    under_wrong.deleg = Some(vidi_acta::receipt_id_v2(&wrong_cred));
    let under_wrong = signed_v2(&sk_b, under_wrong);
    let rep = vidi_acta::verify_chain(&[
        vidi_acta::ReceiptAny::V2(Box::new(wrong_cred)),
        vidi_acta::ReceiptAny::V2(Box::new(under_wrong)),
    ]);
    assert_eq!(rep.deleg_invalid(), 1);
    let reason = &rep.deleg_checks[0].reason;
    assert!(reason.contains("not `delegate`"), "reason carries the axis: {reason}");
    assert!(reason.contains("!= child actor"), "reason carries the axis: {reason}");
    assert!(reason.contains("not `succeeded`"), "reason carries the axis: {reason}");
    assert!(reason.contains("after the child"), "reason carries the axis: {reason}");

    // reexecution: child states a verdict on its parent; a failed verdict is
    // a finding, not an integrity failure
    let original = signed_v2(
        &sk_a,
        ReceiptV2 {
            domain: "demo/domain".into(),
            action: "compute".into(),
            actor: "A".into(),
            object: "job-1".into(),
            status: "succeeded".into(),
            detail: "-".into(),
            refs: vec![],
            parent: None,
            deleg: None,
            repro: Some(vidi_acta::ReproV2 {
                function: "mine_8b_net".into(),
                code: "cc".repeat(32),
                inputs: "dd".repeat(32),
                transcript: "ee".repeat(32),
            }),
            anchor: None,
            ts: 10,
            from: String::new(),
            sig: String::new(),
        },
    );
    let reexec = signed_v2(
        &sk_b,
        ReceiptV2 {
            domain: "demo/domain".into(),
            action: "reexecute".into(),
            actor: "B".into(),
            object: "job-1".into(),
            status: "failed".into(),
            detail: "diverged at layer 38".into(),
            refs: vec![],
            parent: Some(vidi_acta::receipt_id_v2(&original)),
            deleg: None,
            repro: Some(vidi_acta::ReproV2 {
                function: "mine_8b_net".into(),
                code: "cc".repeat(32),
                inputs: "dd".repeat(32),
                transcript: "ff".repeat(32),
            }),
            anchor: None,
            ts: 20,
            from: String::new(),
            sig: String::new(),
        },
    );
    let rep = vidi_acta::verify_chain(&[
        vidi_acta::ReceiptAny::V2(Box::new(original)),
        vidi_acta::ReceiptAny::V2(Box::new(reexec)),
    ]);
    assert_eq!(rep.repro_results.len(), 1);
    assert_eq!(rep.repro_results[0].verdict, "failed");
    assert!(rep.repro_results[0].function_matches);
    assert!(rep.is_integrity_ok(), "a failed repro verdict is a finding, not a forgery");

    // v1 receipts can never be delegation credentials (delegation is a v2
    // feature). The masquerade shape: a v1 receipt whose FREE-STRING result
    // equals "succeeded" with action/object/ts aligned to the edge — every
    // axis the walk checks passes, so the VERSION gate is the only thing
    // standing. (The old sample used result "ok", which the status
    // axis rejected on its own and thus never pinned the version axis. The
    // v2 positive face is carried by the clean-set assertion above — this
    // pin must not disturb it.)
    let v1_cred = vidi_acta::sign_with(
        &sk_a,
        Receipt {
            domain: "demo/domain".into(),
            action: "delegate".into(),
            actor: "A".into(),
            object: pk_b_addr,
            result: "succeeded".into(),
            ts: 100,
            from: String::new(),
            sig: String::new(),
        },
    )
    .unwrap();
    // the edge must NAME the v1 credential (its own id), so the walk actually
    // reaches the axis checks — pointing at the v2 cred above would die
    // unresolved ("not in the provided set") and pin nothing about versions
    let mut under_v1 = child_r.clone();
    under_v1.parent = None;
    under_v1.deleg = Some(vidi_acta::receipt_id(&v1_cred));
    let under_v1 = signed_v2(&sk_b, under_v1);
    let rep = vidi_acta::verify_chain(&[
        vidi_acta::ReceiptAny::V1(v1_cred),
        vidi_acta::ReceiptAny::V2(Box::new(under_v1)),
    ]);
    assert_eq!(rep.deleg_invalid(), 1, "a v1 credential must not validate a v2 edge");
    let reason = &rep.deleg_checks[0].reason;
    assert!(
        reason.contains("not an acta.v2 receipt"),
        "the refusal must name the version axis: {reason}"
    );
}
