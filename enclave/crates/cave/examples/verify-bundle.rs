//! Verifies a Shipside bundle exactly as this image's enclave would: the compiled-in root, product `cave`, the
//! channel of the build (`staging` with `--features staging`, else `production`), state {0, 0, floor 0}, and the
//! `nitro` profile. Used by the deploy so CI and the enclave run the same verifier.
//!
//!   cargo run -q -p cave --example verify-bundle [--features staging] -- <bundle.json> [--now SECS]
//!
//! Prints one JSON line. Success (exit 0):
//!   {"ok":true,"releaseId":"<hex>","sequence":N,"channel":"...","pcr0":"...","pcr1":"...","pcr2":"...",
//!    "predecessors":[...],"commit":"<source.commit>"}
//! Failure (exit 1): {"ok":false,"error":"E_..."}, the Shipside error code, or `E_TRUSTED_ROOT` when this build
//! refuses its own compiled-in root (the production placeholder, or a dev root in a production build).
//! Bad usage exits 2.

use std::process::ExitCode;

use serde_json::json;
use shipside_verify::primitives::hex_encode;

fn fail(error: &str) -> ExitCode {
    println!("{}", json!({"ok": false, "error": error}));
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = || {
        eprintln!("usage: verify-bundle <bundle.json> [--now SECS]");
        ExitCode::from(2)
    };
    let (path, now) = match args.as_slice() {
        [p] => (p, None),
        [p, flag, n] if flag == "--now" => match n.parse::<u64>() {
            Ok(n) => (p, Some(n)),
            Err(_) => return usage(),
        },
        _ => return usage(),
    };
    let bundle = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("verify-bundle: {path}: {e}");
            return usage();
        }
    };
    let now = now.unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    });
    let trust = match cave::nitro::release_trust() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("verify-bundle: {}", e.message);
            return fail("E_TRUSTED_ROOT");
        }
    };
    let inputs = shipside_verify::Inputs {
        trusted_root: trust.root(),
        state: shipside_verify::State::default(),
        now,
        product: cave_core::release::PRODUCT,
        channel: trust.channel(),
    };
    let verified = match shipside_verify::verify_bundle(&bundle, &inputs) {
        Ok(v) => v,
        Err(e) => return fail(e.code()),
    };
    let pcrs = match shipside_verify::nitro(&verified.statement) {
        Ok(m) => m,
        Err(e) => return fail(e.code()),
    };
    let st = &verified.statement;
    println!(
        "{}",
        json!({
            "ok": true,
            "releaseId": hex_encode(&verified.release_id),
            "sequence": st.sequence,
            "channel": st.channel,
            "pcr0": hex_encode(&pcrs.pcr0),
            "pcr1": hex_encode(&pcrs.pcr1),
            "pcr2": hex_encode(&pcrs.pcr2),
            "predecessors": st.predecessors.iter().map(|p| hex_encode(p)).collect::<Vec<_>>(),
            "commit": hex_encode(&st.source.commit),
        })
    );
    ExitCode::SUCCESS
}
