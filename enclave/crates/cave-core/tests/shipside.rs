//! The vendored `shipside-verify` behaves like upstream: a subset of the shared Shipside vectors (`vectors/v1` at
//! at-inc/shipside 4ea69d8, copied to `fixtures/shipside-v1`), driven as upstream's `tests/vectors.rs` drives them.

use std::path::PathBuf;

use shipside_verify::primitives::json::{parse, Value};
use shipside_verify::primitives::{base64_decode, hex_encode};
use shipside_verify::{nitro, parse_statement_payload, verify_bundle, Error, Inputs, State};

const BUNDLES: [&str; 13] = [
    "valid-basic",
    "valid-nitro-staging",
    "channel-mismatch",
    "staging-bundle-production-root",
    "staging-statement-production-root",
    "delegation-duplicate-role-name",
    "delegation-product-in-two-roles",
    "release-artifact-name-dot-dot",
    "holders-first-registry-attacker-takes-over",
    "holders-duplicate-keyid-in-holder",
    "holders-release-same-holder-two-keys",
    "holders-id-reused",
    "holders-valid-id-fresh",
];

fn load(rel: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shipside-v1").join(rel);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    parse(&bytes).unwrap_or_else(|_| panic!("{rel} is not Shipside JSON"))
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("missing string {k}"))
}

fn u64_of(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or_else(|| panic!("missing integer {k}"))
}

fn b64(v: &Value, k: &str) -> Vec<u8> {
    base64_decode(str_of(v, k)).unwrap_or_else(|| panic!("bad base64 in {k}"))
}

fn state_of(v: &Value) -> State {
    State { root_version: u64_of(v, "rootVersion"), targets_version: u64_of(v, "targetsVersion"), floor: u64_of(v, "floor") }
}

#[test]
fn vendored_verifier_matches_upstream_bundle_vectors() {
    for name in BUNDLES {
        let v = load(&format!("bundles/{name}.json"));
        let input = v.get("input").unwrap();
        let expect = v.get("expect").unwrap();
        let (bundle, root) = (b64(input, "bundle"), b64(input, "trustedRoot"));
        let inputs = Inputs {
            trusted_root: &root,
            state: state_of(input.get("state").unwrap()),
            now: u64_of(input, "now"),
            product: str_of(input, "product"),
            channel: str_of(input, "channel"),
        };
        let result = verify_bundle(&bundle, &inputs);
        if expect.get("ok").and_then(Value::as_bool) == Some(true) {
            let verified = result.unwrap_or_else(|e| panic!("{name}: rejected with {}", e.code()));
            assert_eq!(hex_encode(&verified.release_id), str_of(expect, "releaseId"), "{name}");
            assert_eq!(verified.statement.sequence, u64_of(expect, "sequence"), "{name}");
            assert_eq!(verified.new_state, state_of(expect.get("newState").unwrap()), "{name}");
        } else {
            assert_eq!(result.map(|r| hex_encode(&r.release_id)).unwrap_err().code(), str_of(expect, "error"), "{name}");
        }
    }
}

#[test]
fn vendored_verifier_matches_upstream_nitro_vectors() {
    let template = parse_statement_payload(&b64(&load("artifacts.json"), "statement")).unwrap();
    let group = load("nitro.json");
    let vectors = group.get("vectors").and_then(Value::as_array).unwrap();
    assert!(vectors.len() >= 10);
    for v in vectors {
        let mut statement = template.clone();
        statement.custom = b64(v, "custom");
        let expect = v.get("expect").unwrap();
        let name = str_of(v, "name");
        match nitro(&statement) {
            Ok(m) => {
                assert_eq!(expect.get("ok").and_then(Value::as_bool), Some(true), "nitro {name}: accepted");
                assert_eq!(hex_encode(&m.pcr0), str_of(expect, "pcr0"), "{name}");
                assert_eq!(hex_encode(&m.pcr1), str_of(expect, "pcr1"), "{name}");
                assert_eq!(hex_encode(&m.pcr2), str_of(expect, "pcr2"), "{name}");
            }
            Err(e) => {
                assert_eq!(expect.get("ok").and_then(Value::as_bool), Some(false), "nitro {name}: rejected");
                assert_eq!(e.code(), str_of(expect, "error"), "{name}");
            }
        }
    }
    // The staging vector is in the nitro profile; the basic (production) one is not.
    let staging = load("bundles/valid-nitro-staging.json");
    let input = staging.get("input").unwrap();
    let (bundle, root) = (b64(input, "bundle"), b64(input, "trustedRoot"));
    let inputs = Inputs {
        trusted_root: &root,
        state: state_of(input.get("state").unwrap()),
        now: u64_of(input, "now"),
        product: "cave",
        channel: "staging",
    };
    assert!(nitro(&verify_bundle(&bundle, &inputs).unwrap().statement).is_ok());
    let basic = load("bundles/valid-basic.json");
    let input = basic.get("input").unwrap();
    let (bundle, root) = (b64(input, "bundle"), b64(input, "trustedRoot"));
    let inputs = Inputs { trusted_root: &root, channel: "production", ..inputs };
    assert_eq!(nitro(&verify_bundle(&bundle, &inputs).unwrap().statement), Err(Error::Schema));
}
