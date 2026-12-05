//! Size limits and robustness on arbitrary input.

use std::path::PathBuf;

use shipside_verify::primitives::base64_decode;
use shipside_verify::primitives::json::{parse, Value};
use shipside_verify::{verify_bundle, Error, Inputs, State, MAX_BUNDLE_SIZE, MAX_PAYLOAD_SIZE};

fn basic() -> (Vec<u8>, Vec<u8>, u64) {
    load("valid-basic")
}

fn load(name: &str) -> (Vec<u8>, Vec<u8>, u64) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../vectors/v1/bundles/{name}.json"));
    let v = parse(&std::fs::read(path).unwrap()).unwrap();
    let input = v.get("input").unwrap();
    let get = |k: &str| base64_decode(input.get(k).and_then(Value::as_str).unwrap()).unwrap();
    (get("bundle"), get("trustedRoot"), input.get("now").and_then(Value::as_u64).unwrap())
}

fn inputs<'a>(root: &'a [u8], now: u64) -> Inputs<'a> {
    Inputs { trusted_root: root, state: State::default(), now, product: "cave", channel: "production" }
}

#[test]
fn bundle_over_8_mib_is_parse_error() {
    let (bundle, root, now) = basic();
    assert!(verify_bundle(&bundle, &inputs(&root, now)).is_ok());
    // Pad with whitespace (still Shipside JSON) to exactly the limit, then one more byte.
    let mut padded = bundle.clone();
    padded.resize(MAX_BUNDLE_SIZE, b' ');
    assert!(verify_bundle(&padded, &inputs(&root, now)).is_ok());
    padded.push(b' ');
    assert_eq!(verify_bundle(&padded, &inputs(&root, now)), Err(Error::Parse));
}

#[test]
fn trusted_root_over_1_mib_is_parse_error() {
    let (bundle, root, now) = basic();
    let mut big = root.clone();
    big.resize(MAX_PAYLOAD_SIZE + 1, b' ');
    assert_eq!(verify_bundle(&bundle, &inputs(&big, now)), Err(Error::Parse));
    // At exactly the limit the size check passes and the trailing whitespace is non-canonical.
    big.truncate(MAX_PAYLOAD_SIZE);
    assert_eq!(verify_bundle(&bundle, &inputs(&big, now)), Err(Error::NonCanonical));
}

/// Mutate the valid bundle byte by byte with a deterministic generator; the
/// verifier must return (never panic) and must never accept a changed bundle
/// with a different release id.
#[test]
fn mutations_never_panic() {
    for name in ["valid-basic", "holders-valid-add-second-key", "valid-root-rotation-two-step"] {
        mutate(name);
    }
}

fn mutate(name: &str) {
    let (bundle, root, now) = load(name);
    let good = verify_bundle(&bundle, &inputs(&root, now)).unwrap();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..3000 {
        let mut m = bundle.clone();
        let edits = 1 + next() % 4;
        for _ in 0..edits {
            let i = (next() % m.len() as u64) as usize;
            match next() % 3 {
                0 => m[i] = (next() & 0xff) as u8,
                1 => {
                    m.remove(i);
                }
                _ => m.insert(i, (next() & 0xff) as u8),
            }
        }
        if let Ok(v) = verify_bundle(&m, &inputs(&root, now)) {
            assert_eq!(v.release_id, good.release_id);
        }
    }
    // Truncations at every length.
    for len in (0..bundle.len()).step_by(97) {
        let _ = verify_bundle(&bundle[..len], &inputs(&root, now));
    }
}

#[test]
fn deep_nesting_is_rejected_without_stack_overflow() {
    let mut deep = b"{\"a\":".to_vec();
    deep.extend(std::iter::repeat_n(b'[', 1_000_000));
    assert!(parse(&deep).is_err());
    let (_, root, now) = basic();
    assert_eq!(verify_bundle(&deep, &inputs(&root, now)), Err(Error::Parse));
}

#[test]
fn error_codes_round_trip() {
    assert_eq!(Error::all().len(), 24);
    for e in Error::all() {
        assert_eq!(Error::from_code(e.code()), Some(*e));
        assert!(e.code().starts_with("E_"));
    }
}
