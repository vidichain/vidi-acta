// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The CLI face of vidi-acta, pinned end to end. The library and the fuzz
//! targets had coverage; the binary's argv/output face had none. Every
//! test here drives the REAL binary via `CARGO_BIN_EXE_vidi-acta` and pins
//! what a caller actually sees:
//!
//!   1. USAGE FACE — the verbatim usage block, exit 2, stderr-only, across
//!      all eight arg-less / unknown-command routes.
//!   2. EXIT-CODE CONTRACT — README's "Exit codes" table (0/1/2) enforced
//!      behaviorally: die family and tamper/integrity failure = 1, usage = 2,
//!      success = 0.
//!   3. KEYGEN REFUSE-TO-OVERWRITE — a second keygen at the same path must
//!      refuse with exit 1 and leave the existing key byte-identical.
//!   4. FILE DIE FACES — unreadable files, unparsable JSON, wrong-version
//!      doors and hostile keys answer as typed `error: …` lines on stderr,
//!      never a panic. Messages whose tail is OS-locale text or a foreign
//!      crate's text are pinned by PREFIX only (noted at the assert); faces
//!      owned by this repo are pinned VERBATIM.
//!   5. HISTORY REPORT SHAPE — the `ChainReport` JSON as printed by the CLI:
//!      top-level key vocabulary, the deleg edge face (child_id /
//!      credential_id / found / valid / reason), the unresolved-credential
//!      exit 1, the dangling-parent exit 0 (reported, not dropped), and the
//!      mixed v1+v2 walk.
//!
//! Zero-fabrication rule: every pinned string below was captured by running
//! the binary. Fixtures build real receipts with the library (the
//! deterministic `kp`/`signed_v2` form) inside self-cleaning temp dirs.
//! Deliberate non-overlap: the version axis and the v1-masquerade
//! credential face are pinned by the library fuzz targets — this file pins
//! the CLI's argv/output faces only.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use vidi_acta::{
    envelope, envelope_v2, receipt_id, receipt_id_v2, sign_v2, sign_with, Receipt, ReceiptV2,
};

// ---------------- pinned faces (captured verbatim from live runs) ----------------

/// `usage()` — the complete stderr block, one trailing newline (eprintln).
const USAGE: &str = concat!(
    "usage:\n",
    "  vidi-acta keygen <key-file>\n",
    "  vidi-acta sign <key-file> --domain D --action A --actor X --object O --result R [--ts N]\n",
    "  vidi-acta verify <receipt.json>\n",
    "  vidi-acta sign-v2 <key-file> --domain D --action A --actor X --object O --status S [--detail D]\n",
    "      [--ref rel|id|resolver|digest …] [--parent HEX64] [--deleg HEX64]\n",
    "      [--repro-function F --repro-code H --repro-inputs H --repro-transcript H] [--anchor URI] [--ts N]\n",
    "  vidi-acta verify-v2 <receipt.json>\n",
    "  vidi-acta history <receipt.json> [<receipt.json> …]\n",
    "fields must not contain newlines (KV-LF canonical format); v2 ref segments also take no spaces\n",
);

/// `cmd_history`'s honest-boundary line — printed on EVERY path, including
/// the exit-1 integrity-failure path (the report goes out before the exit).
const HISTORY_BOUNDARY: &str = "history: signatures and delegation structure verified; a re-executor's truth is a trust point, not proven here.\n";

/// The absent-credential reason (`verify_chain`), verbatim.
const UNRESOLVED_CREDENTIAL: &str =
    "credential not in the provided set (unresolved; it may be external)";

// ---------------- harness ----------------

/// Run the real binary and return (exit code, stdout, stderr).
fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_vidi-acta"))
        .args(args)
        .output()
        .expect("spawn vidi-acta binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Self-cleaning scratch dir (unique per test; dropped even on panic).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cli_face_pins_{}_{}",
            std::process::id(),
            tag
        ));
        std::fs::create_dir_all(&p).expect("create temp dir");
        TempDir(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path_str(t: &TempDir, name: &str) -> String {
    t.path().join(name).to_string_lossy().into_owned()
}

// ---------------- receipt fixtures (deterministic) ----------------

/// Deterministic test keypair from a seed byte — no CSPRNG in fixtures.
fn kp(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut s = [0u8; 32];
    s[0] = seed;
    for (i, b) in s.iter_mut().enumerate().skip(1) {
        *b = (i as u8).wrapping_mul(7).wrapping_add(seed);
    }
    tnet_core::keys::keypair_from_seed(&s)
}

fn signed_v2(sk: &[u8], r: ReceiptV2) -> ReceiptV2 {
    sign_v2(sk, r).unwrap_or_else(|e| panic!("fixture sign v2: {e}"))
}

/// An unsigned v2 receipt with the given shape (detail auto-filled: "-" for
/// succeeded, a reason otherwise — validate_v2 requires it).
fn v2_base(
    seed: u8,
    action: &str,
    actor: &str,
    object: &str,
    status: &str,
    ts: u64,
) -> (Vec<u8>, ReceiptV2) {
    let (sk, pk) = kp(seed);
    let r = ReceiptV2 {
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
    };
    (sk, r)
}

fn v1_signed(sk: &[u8]) -> Receipt {
    sign_with(
        sk,
        Receipt {
            domain: "demo/domain".into(),
            action: "did-thing".into(),
            actor: "agent://a1".into(),
            object: "work-1".into(),
            result: "ok".into(),
            ts: 1_700_000_000,
            from: String::new(),
            sig: String::new(),
        },
    )
    .expect("fixture sign v1")
}

fn write_envelope(dir: &Path, name: &str, v: &Value) -> String {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_string_pretty(v).expect("fixture json")).expect("write fixture");
    p.to_string_lossy().into_owned()
}

fn write_key(dir: &Path, name: &str, sk: &[u8]) -> String {
    let p = dir.join(name);
    tnet_core::keys::bytes_save(&p, sk).expect("write key fixture");
    p.to_string_lossy().into_owned()
}

fn sorted_keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v.as_object().expect("json object").keys().map(String::as_str).collect();
    k.sort_unstable();
    k
}

// ---------------- 1. the usage face ----------------

/// Every arg-less / unknown-command route lands on the SAME verbatim usage
/// block, stderr-only, exit 2 — the `usage()` face of main.rs.
#[test]
fn usage_face_is_verbatim_stderr_only_and_exits_two() {
    let routes: [&[&str]; 8] = [
        &[],
        &["frobnicate"],
        &["keygen"],
        &["sign"],
        &["verify"],
        &["verify-v2"],
        &["sign-v2"],
        &["history"],
    ];
    for args in routes {
        let (code, out, err) = run(args);
        assert_eq!(code, Some(2), "exit 2 on args {args:?}");
        assert!(out.is_empty(), "usage goes to stderr, not stdout: {out:?}");
        assert_eq!(err, USAGE, "usage text drifted on args {args:?}");
    }
}

// ---------------- 2. the die family (exit 1) ----------------

/// Missing required fields die with the exact `--field` named, exit 1,
/// stdout empty. The die happens BEFORE the key file is ever read, so the
/// key positional need not exist — the current contract is that field
/// errors outrank key reading.
#[test]
fn missing_required_fields_die_exit_one_verbatim() {
    let key = "unused.key"; // deliberately nonexistent: must never be read
    let (code, out, err) = run(&["sign", key]);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert_eq!(err, "error: missing required field --domain\n");

    let (code, _, err) = run(&["sign", key, "--domain", "d.test"]);
    assert_eq!(code, Some(1));
    assert_eq!(err, "error: missing required field --action\n");

    let (code, _, err) = run(&["sign-v2", key]);
    assert_eq!(code, Some(1));
    assert_eq!(err, "error: missing required field --domain\n");

    // the repro block is atomic on the CLI too: one leg names the next
    // required field
    let (code, _, err) = run(&[
        "sign-v2",
        key,
        "--domain", "d",
        "--action", "a",
        "--actor", "x",
        "--object", "o",
        "--status", "succeeded",
        "--repro-function", "f",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(err, "error: missing required field --repro-code\n");
}

/// Bad argument VALUES die exit 1 with the exact faces: a non-numeric
/// `--ts`, a malformed `--ref` segment shape, and an off-vocabulary
/// `--status` (which validates inside the library, so that face needs a
/// REAL key file — vocabulary errors fire after the key is read).
#[test]
fn bad_argument_values_die_exit_one_verbatim() {
    let t = TempDir::new("bad_values");
    let key = "unused.key";
    let (code, _, err) = run(&[
        "sign", key,
        "--domain", "d", "--action", "a", "--actor", "x",
        "--object", "o", "--result", "r", "--ts", "nope",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(err, "error: --ts must be unix seconds\n");

    let (code, _, err) = run(&[
        "sign-v2", key,
        "--domain", "d", "--action", "a", "--actor", "x",
        "--object", "o", "--status", "succeeded", "--ref", "only-one-seg",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "error: --ref must be rel|id|resolver|digest (use \"-\" for an absent resolver/digest)\n"
    );

    // off-vocabulary status: validate_v2 runs at sign time — real key needed
    let (sk, _pk) = kp(0x71);
    let key_path = write_key(t.path(), "real.key", &sk);
    let (code, _, err) = run(&[
        "sign-v2", &key_path,
        "--domain", "d", "--action", "a", "--actor", "x",
        "--object", "o", "--status", "ok",
    ]);
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "error: sign: status must be one of succeeded|failed|not_attempted|not_evaluated\n"
    );
}

// ---------------- 3. keygen: the refuse-to-overwrite guarantee ----------------

/// A fresh keygen succeeds (exit 0, address + "never commit it" face); a
/// second keygen at the SAME path must refuse with exit 1 and leave the
/// existing key byte-identical — never a silent overwrite.
#[test]
fn keygen_succeeds_fresh_then_refuses_overwrite_byte_identically() {
    let t = TempDir::new("keygen");
    let p = path_str(&t, "agent.key");
    let (code, out, err) = run(&["keygen", &p]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert!(err.is_empty());
    let mut lines = out.lines();
    let addr_line = lines.next().expect("address line");
    assert!(addr_line.starts_with("actor address: vidi1"), "got: {addr_line}");
    let written_line = lines.next().expect("key written line");
    let bytes = std::fs::read(&p).expect("key file exists after keygen");
    // the file rides the shared key-file envelope (tnet-core bytes_save):
    // VIDIKEY1\n magic, then a 32-byte sha256 integrity digest over the key
    // bytes, then the bare 4896-byte ML-DSA-87 secret key - corruption now
    // loads as a typed failure instead of silent bit rot into a new identity.
    // the printed byte count stays the bare key size (the wallet prints the
    // same face), while the file on disk is the envelope
    assert_eq!(bytes.len(), 9 + 32 + 4896, "key file rides the envelope face");
    assert_eq!(&bytes[..9], b"VIDIKEY1\n", "envelope magic");
    assert_eq!(bytes[41..].len(), 4896, "bare ML-DSA-87 secret key length");
    assert_eq!(
        written_line,
        format!("key written: {p} ({} bytes; never commit it)", bytes[41..].len())
    );
    assert!(lines.next().is_none(), "keygen prints exactly two lines: {out:?}");

    // the safety face: refuse, exit 1, and do not touch the existing bytes
    let (code, out, err) = run(&["keygen", &p]);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert_eq!(
        err,
        format!("error: refusing to overwrite existing key file: {p}\n")
    );
    let bytes2 = std::fs::read(&p).expect("key file still there after refusal");
    assert_eq!(bytes, bytes2, "the refusal must leave the key byte-identical");
}

// ---------------- 4. the file die faces ----------------

/// The verify doors answer bad input as typed `error: …` lines, exit 1,
/// stdout empty: unreadable file, unparsable JSON, a non-envelope JSON
/// value, and a v1 envelope through the v2 door. OS-text and serde-text
/// tails are locale/version-dependent, so those two are pinned by PREFIX;
/// the acta-owned messages are pinned VERBATIM.
#[test]
fn verify_door_die_faces_are_typed_exit_one() {
    let t = TempDir::new("verify_die");
    let p = path_str(&t, "absent.json");
    let (code, out, err) = run(&["verify", &p]);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert!(err.starts_with("error: read: "), "prefix pin, OS tail varies: {err:?}");

    let p = path_str(&t, "bad.json");
    std::fs::write(&p, "not json {").expect("write fixture");
    let (code, out, err) = run(&["verify", &p]);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert!(err.starts_with("error: json: "), "prefix pin, serde tail varies: {err:?}");

    let p = path_str(&t, "nonenv.json");
    std::fs::write(&p, r#"{"hello":"world"}"#).expect("write fixture");
    let (code, out, err) = run(&["verify", &p]);
    assert_eq!(code, Some(1));
    assert_eq!(err, "error: not an acta.v1 envelope\n");
    assert!(out.is_empty());

    // cross-version door: the v1 envelope must die on the v2 threshold
    let (sk, _pk) = kp(0xE1);
    let v1 = v1_signed(&sk);
    let p = write_envelope(t.path(), "v1.json", &envelope(&v1));
    let (code, out, err) = run(&["verify-v2", &p]);
    assert_eq!(code, Some(1));
    assert_eq!(err, "error: not an acta.v2 envelope\n");
    assert!(out.is_empty());
}

/// The sign and history doors: a MISSING key file dies on the read face, a
/// PRESENT-but-garbage key dies on the sign face (two distinct typed
/// errors — the read gate cannot mask a bad key body); history prefixes
/// every die with the offending path.
#[test]
fn sign_and_history_die_faces_carry_the_path_or_the_face() {
    let t = TempDir::new("sign_history_die");
    let fields = [
        "--domain", "d", "--action", "a", "--actor", "x",
        "--object", "o", "--result", "r", "--ts", "1",
    ];
    let sign_with = |key: &str| -> (Option<i32>, String, String) {
        let mut argv: Vec<&str> = vec!["sign", key];
        argv.extend_from_slice(&fields);
        run(&argv)
    };

    // missing key file: the read face
    let p = path_str(&t, "absent.key");
    let (code, out, err) = sign_with(&p);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert!(err.starts_with("error: read key: "), "prefix pin, OS tail varies: {err:?}");

    // present but garbage: the sign face (sk bytes are not SK_LEN)
    let p = path_str(&t, "garbage.key");
    std::fs::write(&p, "not a key at all").expect("write fixture");
    let (code, out, err) = sign_with(&p);
    assert_eq!(code, Some(1));
    assert!(out.is_empty());
    assert!(err.starts_with("error: sign: "), "prefix pin, tnet-core tail: {err:?}");

    // history die faces all carry the offending path
    let p = path_str(&t, "absent.json");
    let (code, _, err) = run(&["history", &p]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(&format!("error: read {p}: ")),
        "path-prefixed read face: {err:?}"
    );

    let p = path_str(&t, "bad.json");
    std::fs::write(&p, "not json {").expect("write fixture");
    let (code, _, err) = run(&["history", &p]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(&format!("error: json {p}: ")),
        "path-prefixed json face: {err:?}"
    );

    let p = path_str(&t, "nonenv.json");
    std::fs::write(&p, r#"{"hello":"world"}"#).expect("write fixture");
    let (code, _, err) = run(&["history", &p]);
    assert_eq!(code, Some(1));
    assert_eq!(err, format!("error: {p}: not an acta envelope\n"));
}

// ---------------- 5. the verify doors, happy and tampered ----------------

/// A real signed v1 receipt round-trips through `verify`: exit 0, the exact
/// stdout key vocabulary, and agreement with the library on the receipt id
/// and actor address. A tampered copy prints ok:false and exits 1 (README:
/// "exit 1 on tampering"); the verdict goes to STDOUT, stderr stays empty.
#[test]
fn verify_v1_roundtrip_ok_true_then_tamper_ok_false_exit_one() {
    let t = TempDir::new("verify_v1");
    let (sk, pk) = kp(0xA1);
    let r = v1_signed(&sk);
    let p = write_envelope(t.path(), "v1.json", &envelope(&r));

    let (code, out, err) = run(&["verify", &p]);
    assert_eq!(code, Some(0), "stderr: {err}");
    let v: Value = serde_json::from_str(out.trim()).expect("verify prints one JSON object");
    assert_eq!(sorted_keys(&v), ["action", "actor_addr", "ok", "receipt_id", "ts"]);
    assert_eq!(v["ok"].as_bool(), Some(true));
    assert_eq!(v["receipt_id"].as_str(), Some(receipt_id(&r).as_str()));
    assert_eq!(
        v["actor_addr"].as_str(),
        Some(tnet_core::keys::addr_of_pk(&pk).as_str())
    );
    assert_eq!(v["action"].as_str(), Some("did-thing"));
    assert_eq!(v["ts"].as_u64(), Some(1_700_000_000));

    // tamper: decode still succeeds, verification flips, exit 1
    let mut bad = envelope(&r);
    bad["result"] = json!("ok:TAMPERED");
    let p = write_envelope(t.path(), "v1_bad.json", &bad);
    let (code, out, err) = run(&["verify", &p]);
    assert_eq!(code, Some(1));
    assert!(err.is_empty(), "the tamper verdict is stdout-only: {err:?}");
    let v: Value = serde_json::from_str(out.trim()).expect("tamper verdict is still JSON");
    assert_eq!(v["ok"].as_bool(), Some(false));
}

/// Same contract on the v2 door, with the `status` slot in the stdout
/// vocabulary and agreement with the library's v2 receipt id.
#[test]
fn verify_v2_roundtrip_ok_true_then_tamper_ok_false_exit_one() {
    let t = TempDir::new("verify_v2");
    let (sk, r0) = v2_base(0xB2, "model.forward", "agent://a2", "work-2", "succeeded", 1_700_000_100);
    let r = signed_v2(&sk, r0);
    let p = write_envelope(t.path(), "v2.json", &envelope_v2(&r));

    let (code, out, err) = run(&["verify-v2", &p]);
    assert_eq!(code, Some(0), "stderr: {err}");
    let v: Value = serde_json::from_str(out.trim()).expect("verify-v2 prints one JSON object");
    assert_eq!(
        sorted_keys(&v),
        ["action", "actor_addr", "ok", "receipt_id", "status", "ts"]
    );
    assert_eq!(v["ok"].as_bool(), Some(true));
    assert_eq!(v["status"].as_str(), Some("succeeded"));
    assert_eq!(v["receipt_id"].as_str(), Some(receipt_id_v2(&r).as_str()));
    let from = tnet_core::tx::hex_to_bytes(&r.from).expect("fixture from is hex");
    assert_eq!(
        v["actor_addr"].as_str(),
        Some(tnet_core::keys::addr_of_pk(&from).as_str())
    );

    let mut bad = envelope_v2(&r);
    bad["object"] = json!("work-2-TAMPERED");
    let p = write_envelope(t.path(), "v2_bad.json", &bad);
    let (code, out, err) = run(&["verify-v2", &p]);
    assert_eq!(code, Some(1));
    assert!(err.is_empty());
    let v: Value = serde_json::from_str(out.trim()).expect("tamper verdict is still JSON");
    assert_eq!(v["ok"].as_bool(), Some(false));
}

// ---------------- 6. the history report face ----------------

/// A valid delegation set: exit 0, the full ChainReport key vocabulary, the
/// deleg edge face with found/valid true and an empty reason, roots in file
/// order, and the boundary line on stderr — exactly one line of it.
#[test]
fn history_valid_delegation_edge_reports_shape_and_exits_zero() {
    let t = TempDir::new("history_valid_deleg");
    let (_, pk_b) = kp(0xC2);
    let grantee = tnet_core::keys::addr_of_pk(&pk_b);
    let (sk_a, cred_r) = v2_base(0xC1, "delegate", "issuer://svc", &grantee, "succeeded", 100);
    let cred = signed_v2(&sk_a, cred_r);
    let cred_id = receipt_id_v2(&cred);
    let (sk_b, mut child_r) = v2_base(0xC2, "did-thing", &grantee, "work-1", "succeeded", 200);
    child_r.deleg = Some(cred_id.clone());
    let child = signed_v2(&sk_b, child_r);
    let child_id = receipt_id_v2(&child);

    let pc = write_envelope(t.path(), "cred.json", &envelope_v2(&cred));
    let pj = write_envelope(t.path(), "child.json", &envelope_v2(&child));
    let (code, out, err) = run(&["history", &pc, &pj]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert_eq!(err, HISTORY_BOUNDARY);
    let rep: Value = serde_json::from_str(out.trim()).expect("history prints one JSON object");

    assert_eq!(
        sorted_keys(&rep),
        [
            "dangling_parent", "deleg_checks", "integrity_ok", "nodes",
            "repro_results", "roots", "sig_bad", "sig_ok", "total",
        ]
    );
    assert_eq!(rep["total"].as_u64(), Some(2));
    assert_eq!(rep["sig_ok"].as_u64(), Some(2));
    assert_eq!(rep["sig_bad"].as_u64(), Some(0));
    assert_eq!(rep["integrity_ok"].as_bool(), Some(true));
    assert_eq!(rep["roots"], json!([cred_id, child_id]));
    assert_eq!(rep["dangling_parent"], json!([]));
    assert_eq!(rep["repro_results"], json!([]));

    let checks = rep["deleg_checks"].as_array().expect("deleg_checks array");
    assert_eq!(checks.len(), 1);
    let c = &checks[0];
    assert_eq!(
        sorted_keys(c),
        ["child_id", "credential_id", "found", "reason", "valid"]
    );
    assert_eq!(c["child_id"].as_str(), Some(child_id.as_str()));
    assert_eq!(c["credential_id"].as_str(), Some(cred_id.as_str()));
    assert_eq!(c["found"].as_bool(), Some(true));
    assert_eq!(c["valid"].as_bool(), Some(true));
    assert_eq!(c["reason"].as_str(), Some(""));

    let nodes = rep["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 2);
    assert_eq!(
        sorted_keys(&nodes[0]),
        ["action", "deleg", "id", "parent", "sig_ok", "status"]
    );
    assert_eq!(nodes[1]["deleg"].as_str(), Some(cred_id.as_str()));
    assert!(nodes[0]["sig_ok"].as_bool().unwrap());
    assert!(nodes[1]["sig_ok"].as_bool().unwrap());
}

/// An absent credential: found=false, valid=false, the verbatim unresolved
/// reason, integrity_ok=false — and EXIT 1, with the boundary line still
/// printed first (the report goes out before the exit check).
#[test]
fn history_absent_credential_exits_one_with_verbatim_reason() {
    let t = TempDir::new("history_absent_cred");
    let (_, pk_b) = kp(0xD2);
    let grantee = tnet_core::keys::addr_of_pk(&pk_b);
    let (sk, mut r) = v2_base(0xD2, "did-thing", &grantee, "work-2", "succeeded", 200);
    r.deleg = Some("ee".repeat(32));
    let r = signed_v2(&sk, r);
    let p = write_envelope(t.path(), "child.json", &envelope_v2(&r));

    let (code, out, err) = run(&["history", &p]);
    assert_eq!(code, Some(1));
    assert_eq!(err, HISTORY_BOUNDARY, "boundary line must precede the exit");
    let rep: Value = serde_json::from_str(out.trim()).expect("report is still printed on failure");
    assert_eq!(rep["integrity_ok"].as_bool(), Some(false));
    assert_eq!(rep["sig_bad"].as_u64(), Some(0), "an absent credential is unresolved, not a forgery");
    let checks = rep["deleg_checks"].as_array().expect("deleg_checks array");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0]["found"].as_bool(), Some(false));
    assert_eq!(checks[0]["valid"].as_bool(), Some(false));
    assert_eq!(checks[0]["reason"].as_str(), Some(UNRESOLVED_CREDENTIAL));
}

/// A dangling parent: reported in `dangling_parent` (never silently
/// dropped), `roots` empty, integrity UNTOUCHED — exit 0.
#[test]
fn history_dangling_parent_is_reported_and_exits_zero() {
    let t = TempDir::new("history_dangling");
    let (_, pk_b) = kp(0xE2);
    let grantee = tnet_core::keys::addr_of_pk(&pk_b);
    let (sk, mut r) = v2_base(0xE2, "did-thing", &grantee, "work-3", "succeeded", 200);
    let dangling = "ab".repeat(32);
    r.parent = Some(dangling.clone());
    let r = signed_v2(&sk, r);
    let p = write_envelope(t.path(), "orphan.json", &envelope_v2(&r));

    let (code, out, err) = run(&["history", &p]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert_eq!(err, HISTORY_BOUNDARY);
    let rep: Value = serde_json::from_str(out.trim()).expect("history prints one JSON object");
    assert_eq!(rep["dangling_parent"], json!([dangling]));
    assert_eq!(rep["roots"], json!([]));
    assert_eq!(rep["deleg_checks"], json!([]));
    assert_eq!(rep["integrity_ok"].as_bool(), Some(true));
}

/// A mixed v1+v2 set walks under each version's own rules: exit 0, both
/// signatures good, the v1 receipt's free-string `result` riding the node
/// status face, roots in file order. (The version-axis credential face is
/// pinned by the library fuzz targets — deliberately not re-pinned
/// here.)
#[test]
fn history_mixed_v1_v2_set_walks_both_versions() {
    let t = TempDir::new("history_mixed");
    let v1 = v1_signed(&kp(0xF1).0);
    let v1_id = receipt_id(&v1);
    let (sk2, r2) = v2_base(0xF2, "did-thing", "agent://a2", "work-2", "succeeded", 200);
    let v2 = signed_v2(&sk2, r2);
    let v2_id = receipt_id_v2(&v2);

    let p1 = write_envelope(t.path(), "a_v1.json", &envelope(&v1));
    let p2 = write_envelope(t.path(), "b_v2.json", &envelope_v2(&v2));
    let (code, out, err) = run(&["history", &p1, &p2]);
    assert_eq!(code, Some(0), "stderr: {err}");
    assert_eq!(err, HISTORY_BOUNDARY);
    let rep: Value = serde_json::from_str(out.trim()).expect("history prints one JSON object");
    assert_eq!(rep["total"].as_u64(), Some(2));
    assert_eq!(rep["sig_ok"].as_u64(), Some(2));
    assert_eq!(rep["sig_bad"].as_u64(), Some(0));
    assert_eq!(rep["integrity_ok"].as_bool(), Some(true));
    assert_eq!(rep["roots"], json!([v1_id, v2_id]));
    let nodes = rep["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes[0]["id"].as_str(), Some(v1_id.as_str()));
    assert_eq!(nodes[0]["status"].as_str(), Some("ok"), "v1 result rides the status face");
    assert_eq!(nodes[1]["id"].as_str(), Some(v2_id.as_str()));
    assert_eq!(nodes[1]["status"].as_str(), Some("succeeded"));
}

// ---------------- unknown flags are rejected loudly ----------------

/// A typo like `--deleg2` next to `--deleg` is delegation-adjacent: an
/// unknown flag is never silently dropped and the default never quietly
/// takes effect. Every command rejects unknown flags up front with the
/// usage face (exit 2, an error line naming the flag, stdout empty).
#[test]
fn unknown_flags_die_usage_exit_two_across_commands() {
    for (cmd, flag) in [
        (&["sign", "k.key", "--domain", "d", "--deleg2", "aa"][..], "--deleg2"),
        (
            &["sign-v2", "k.key", "--domain", "d", "--deleg2", "aa"][..],
            "--deleg2",
        ),
        (&["history", "--json"][..], "--json"),
    ] {
        let (code, out, err) = run(cmd);
        assert_eq!(code, Some(2), "{cmd:?}: unknown flag must exit 2 (stderr: {err})");
        assert!(
            err.contains(&format!("error: unknown flag {flag}")),
            "{cmd:?}: the error line names the flag (stderr: {err})"
        );
        assert!(err.contains("usage:"), "{cmd:?}: the usage face follows (stderr: {err})");
        assert!(out.is_empty(), "{cmd:?}: stdout stays empty (got {out:?})");
    }
}

/// A flag's VALUE keeps reaching the field's own validation even when it
/// looks like a flag (`--object --x`): the scanner skips a known flag's
/// value untouched, so this dies as a missing required field — not as an
/// unknown-flag usage error — exactly as it did before the gate existed.
#[test]
fn flag_looking_values_stay_values() {
    let (code, _out, err) = run(&["sign", "k.key", "--object", "--weird"]);
    assert_eq!(code, Some(1), "field validation comes first (stderr: {err})");
    assert!(
        err.contains("missing required field --domain"),
        "dies on the missing field, not the flag-looking value (stderr: {err})"
    );
    assert!(
        !err.contains("unknown flag"),
        "the flag-looking value must not trip the unknown-flag gate (stderr: {err})"
    );
}
