//! vidi-acta — acta.v1 / acta.v2 signed machine receipts (reference CLI).
//!
//! Commands:
//!   vidi-acta keygen <key-file>
//!   vidi-acta sign <key-file> --domain D --action A --actor X --object O --result R [--ts N]
//!   vidi-acta verify <receipt.json>
//!   vidi-acta sign-v2 <key-file> --domain D --action A --actor X --object O
//!       --status S [--detail D] [--ref rel|id|resolver|digest …]
//!       [--parent HEX64] [--deleg HEX64]
//!       [--repro-function F --repro-code H --repro-inputs H --repro-transcript H]
//!       [--anchor URI] [--ts N]
//!   vidi-acta verify-v2 <receipt.json>
//!   vidi-acta history <receipt.json> [<receipt.json> …]   (offline chain walk)
//!
//! The format lives in the library (`vidi_acta`) and the standard in
//! SPEC.md. Testnet-era fields are free strings; keep them stable and
//! content-addressed (hashes) where they reference large payloads. v1 and
//! v2 verify under their own rules; each version's decoder rejects the
//! other.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};
use vidi_acta::{
    envelope, envelope_v2, from_envelope, from_envelope_any, from_envelope_v2, no_newline,
    receipt_id, receipt_id_v2, sign_v2, sign_with, verify, verify_chain, verify_v2, Receipt,
    ReceiptV2, RefV2, ReproV2,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => cmd_keygen(args.get(1).map(String::as_str)),
        Some("sign") => cmd_sign(&args[1..]),
        Some("verify") => cmd_verify(args.get(1).map(String::as_str)),
        Some("sign-v2") => cmd_sign_v2(&args[1..]),
        Some("verify-v2") => cmd_verify_v2(args.get(1).map(String::as_str)),
        Some("history") => cmd_history(&args[1..]),
        _ => usage(),
    }
}

fn usage() -> ! {
    eprintln!(
        "usage:\n\
         \x20 vidi-acta keygen <key-file>\n\
         \x20 vidi-acta sign <key-file> --domain D --action A --actor X --object O --result R [--ts N]\n\
         \x20 vidi-acta verify <receipt.json>\n\
         \x20 vidi-acta sign-v2 <key-file> --domain D --action A --actor X --object O --status S [--detail D]\n\
         \x20     [--ref rel|id|resolver|digest …] [--parent HEX64] [--deleg HEX64]\n\
         \x20     [--repro-function F --repro-code H --repro-inputs H --repro-transcript H] [--anchor URI] [--ts N]\n\
         \x20 vidi-acta verify-v2 <receipt.json>\n\
         \x20 vidi-acta history <receipt.json> [<receipt.json> …]\n\
         fields must not contain newlines (KV-LF canonical format); v2 ref segments also take no spaces"
    );
    std::process::exit(2);
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

fn cmd_keygen(key: Option<&str>) {
    let Some(key) = key else { usage() };
    let p = Path::new(key);
    if p.exists() {
        die(&format!("refusing to overwrite existing key file: {key}"));
    }
    // The seed comes from the OS CSPRNG (getrandom) — the old
    // tnet_core::keys::seed_random() hashed clock/pid inputs, predictable
    // material, not secret. Seed zeroized after expansion; the key rides a
    // Zeroizing buffer until it lands in its file.
    let mut seed32 = [0u8; 32];
    getrandom::fill(&mut seed32).expect("OS CSPRNG unavailable");
    let (sk, pk) = tnet_core::keys::keypair_from_seed(&seed32);
    seed32.zeroize();
    let sk = Zeroizing::new(sk);
    if let Err(e) = tnet_core::keys::bytes_save(p, &sk) {
        die(&format!("write key: {e}"));
    }
    println!("actor address: {}", tnet_core::keys::addr_of_pk(&pk));
    println!("key written: {key} ({} bytes; never commit it)", sk.len());
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == &format!("--{name}") {
            return it.next().cloned();
        }
    }
    None
}

fn arg_req(args: &[String], name: &str) -> String {
    arg_value(args, name).unwrap_or_else(|| die(&format!("missing required field --{name}")))
}

/// Reject unknown `--flags` loudly (usage + exit 2): a typo like `--deleg2`
/// next to `--deleg` is delegation-adjacent and would otherwise be silently
/// dropped with the default quietly in effect. The token after a
/// known flag is its value and is skipped untouched, matching arg_value's
/// scan exactly — a value that merely looks like a flag (`--object --x`)
/// stays a value and keeps reaching the field's own validation.
fn ensure_known_flags(args: &[String], known: &[&str]) {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some(name) = a.strip_prefix("--") {
            if !known.contains(&name) {
                eprintln!("error: unknown flag --{name}");
                usage();
            }
            it.next(); // the flag's value
        }
    }
}

fn arg_many(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == &format!("--{name}") {
            if let Some(v) = it.next() {
                out.push(v.clone());
            }
        }
    }
    out
}

fn cmd_sign(args: &[String]) {
    ensure_known_flags(args, &["domain", "action", "actor", "object", "result", "ts"]);
    let Some(key_path) = args.first() else {
        usage()
    };
    let r = Receipt {
        domain: no_newline(&arg_req(args, "domain"), "domain").unwrap_or_else(|e| die(&e)),
        action: no_newline(&arg_req(args, "action"), "action").unwrap_or_else(|e| die(&e)),
        actor: no_newline(&arg_req(args, "actor"), "actor").unwrap_or_else(|e| die(&e)),
        object: no_newline(&arg_req(args, "object"), "object").unwrap_or_else(|e| die(&e)),
        result: no_newline(&arg_req(args, "result"), "result").unwrap_or_else(|e| die(&e)),
        ts: arg_value(args, "ts")
            .map(|v| {
                v.parse()
                    .unwrap_or_else(|_| die("--ts must be unix seconds"))
            })
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            }),
        from: String::new(),
        sig: String::new(),
    };
    let sk = tnet_core::keys::sk_load(Path::new(key_path)).unwrap_or_else(|e| die(&format!("read key: {e}")));
    let r = sign_with(&sk, r).unwrap_or_else(|e| die(&format!("sign: {e}")));
    println!("{}", serde_json::to_string_pretty(&envelope(&r)).unwrap());
    eprintln!("receipt_id: {}", receipt_id(&r));
}

fn cmd_verify(path: Option<&str>) {
    let Some(path) = path else { usage() };
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("read: {e}")));
    let v: serde_json::Value =
        serde_json::from_str(text.trim()).unwrap_or_else(|e| die(&format!("json: {e}")));
    let r = from_envelope(&v).unwrap_or_else(|e| die(&e));
    let ok = verify(&r);
    println!(
        "{}",
        serde_json::json!({
            "ok": ok,
            "receipt_id": receipt_id(&r),
            "actor_addr": tnet_core::keys::addr_of_pk(
                &tnet_core::tx::hex_to_bytes(&r.from).unwrap_or_default()
            ),
            "action": r.action,
            "ts": r.ts,
        })
    );
    if !ok {
        std::process::exit(1);
    }
}

fn parse_ref(spec: &str) -> RefV2 {
    let segs: Vec<&str> = spec.split('|').collect();
    if segs.len() != 4 {
        die("--ref must be rel|id|resolver|digest (use \"-\" for an absent resolver/digest)");
    }
    RefV2 {
        rel: segs[0].to_string(),
        id: segs[1].to_string(),
        resolver: segs[2].to_string(),
        digest: segs[3].to_string(),
    }
}

fn cmd_sign_v2(args: &[String]) {
    ensure_known_flags(
        args,
        &[
            "domain", "action", "actor", "object", "status", "detail", "ref", "parent", "deleg",
            "repro-function", "repro-code", "repro-inputs", "repro-transcript", "anchor", "ts",
        ],
    );
    let Some(key_path) = args.first() else {
        usage()
    };
    let repro = if arg_value(args, "repro-function").is_some()
        || arg_value(args, "repro-code").is_some()
        || arg_value(args, "repro-inputs").is_some()
        || arg_value(args, "repro-transcript").is_some()
    {
        // atomic on the CLI too: all four or none
        Some(ReproV2 {
            function: arg_req(args, "repro-function"),
            code: arg_req(args, "repro-code"),
            inputs: arg_req(args, "repro-inputs"),
            transcript: arg_req(args, "repro-transcript"),
        })
    } else {
        None
    };
    let r = ReceiptV2 {
        domain: no_newline(&arg_req(args, "domain"), "domain").unwrap_or_else(|e| die(&e)),
        action: no_newline(&arg_req(args, "action"), "action").unwrap_or_else(|e| die(&e)),
        actor: no_newline(&arg_req(args, "actor"), "actor").unwrap_or_else(|e| die(&e)),
        object: no_newline(&arg_req(args, "object"), "object").unwrap_or_else(|e| die(&e)),
        status: arg_req(args, "status"),
        detail: arg_value(args, "detail").unwrap_or_else(|| "-".into()),
        refs: arg_many(args, "ref")
            .iter()
            .map(|s| parse_ref(s))
            .collect(),
        parent: arg_value(args, "parent"),
        deleg: arg_value(args, "deleg"),
        repro,
        anchor: arg_value(args, "anchor"),
        ts: arg_value(args, "ts")
            .map(|v| {
                v.parse()
                    .unwrap_or_else(|_| die("--ts must be unix seconds"))
            })
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            }),
        from: String::new(),
        sig: String::new(),
    };
    let sk = tnet_core::keys::sk_load(Path::new(key_path)).unwrap_or_else(|e| die(&format!("read key: {e}")));
    let r = sign_v2(&sk, r).unwrap_or_else(|e| die(&format!("sign: {e}")));
    println!("{}", serde_json::to_string_pretty(&envelope_v2(&r)).unwrap());
    eprintln!("receipt_id: {}", receipt_id_v2(&r));
}

fn cmd_verify_v2(path: Option<&str>) {
    let Some(path) = path else { usage() };
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("read: {e}")));
    let v: serde_json::Value =
        serde_json::from_str(text.trim()).unwrap_or_else(|e| die(&format!("json: {e}")));
    let r = from_envelope_v2(&v).unwrap_or_else(|e| die(&e));
    let ok = verify_v2(&r);
    println!(
        "{}",
        serde_json::json!({
            "ok": ok,
            "receipt_id": receipt_id_v2(&r),
            "actor_addr": tnet_core::keys::addr_of_pk(
                &tnet_core::tx::hex_to_bytes(&r.from).unwrap_or_default()
            ),
            "action": r.action,
            "status": r.status,
            "ts": r.ts,
        })
    );
    if !ok {
        std::process::exit(1);
    }
}

/// `history` — offline walk of a SET of receipts (one JSON envelope per file).
/// Verifies every signature and the parent/deleg/repro edges, prints a
/// structured verdict as JSON. Exit 1 when integrity fails (a bad signature or
/// a structurally invalid delegation edge); a `failed` repro verdict is a
/// finding, not an integrity failure, so it exits 0.
fn cmd_history(paths: &[String]) {
    // history has no flag face at all: every `--x` token is rejected up
    // front rather than being mistaken for a receipt path.
    ensure_known_flags(paths, &[]);
    if paths.is_empty() {
        usage();
    }
    let mut receipts = Vec::new();
    for p in paths {
        let text = std::fs::read_to_string(p).unwrap_or_else(|e| die(&format!("read {p}: {e}")));
        let v: serde_json::Value =
            serde_json::from_str(text.trim()).unwrap_or_else(|e| die(&format!("json {p}: {e}")));
        let r = from_envelope_any(&v).unwrap_or_else(|e| die(&format!("{p}: {e}")));
        receipts.push(r);
    }
    let report = verify_chain(&receipts);
    println!(
        "{}",
        serde_json::to_string_pretty(&report.to_json()).unwrap()
    );
    // Honest boundary, on the output face as well as in the docs: the walk
    // proves signatures and delegation structure, not that a re-executor told
    // the truth.
    eprintln!(
        "history: signatures and delegation structure verified; a re-executor's truth is a trust point, not proven here."
    );
    if !report.is_integrity_ok() {
        std::process::exit(1);
    }
}
