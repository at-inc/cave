//! Runs every shared vector in `vectors/v1` through the verifier.

use std::path::PathBuf;

use shipside_verify::primitives::json::{canonicalize, parse, Value};
use shipside_verify::primitives::{
    base64_decode, hex_decode, hex_encode, leaf_hash, parse_der_signature_bytes, parse_timestamp, verify_inclusion,
};
use shipside_verify::{nitro, parse_statement_payload, verify_artifact, verify_bundle, Error, Inputs, State};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/v1")
}

fn load(rel: &str) -> Value {
    let bytes = std::fs::read(dir().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    parse(&bytes).unwrap_or_else(|_| panic!("{rel} is not Shipside JSON"))
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("missing string {k}"))
}

fn u64_of(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or_else(|| panic!("missing integer {k}"))
}

fn bool_of(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or_else(|| panic!("missing boolean {k}"))
}

fn b64(v: &Value, k: &str) -> Vec<u8> {
    base64_decode(str_of(v, k)).unwrap_or_else(|| panic!("bad base64 in {k}"))
}

fn state_of(v: &Value) -> State {
    State {
        root_version: u64_of(v, "rootVersion"),
        targets_version: u64_of(v, "targetsVersion"),
        floor: u64_of(v, "floor"),
    }
}

fn vectors(group: &Value, key: &str) -> Vec<Value> {
    group.get(key).and_then(Value::as_array).expect("vector array").to_vec()
}

#[test]
fn bundle_vectors() {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir().join("bundles"))
        .expect("bundles directory")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    names.sort();
    assert!(names.len() >= 100, "expected the full vector set, found {}", names.len());
    let mut failures = Vec::new();
    for path in &names {
        let rel = format!("bundles/{}", path.file_name().unwrap().to_string_lossy());
        let v = load(&rel);
        let input = v.get("input").expect("input");
        let expect = v.get("expect").expect("expect");
        let bundle = b64(input, "bundle");
        let trusted_root = b64(input, "trustedRoot");
        let inputs = Inputs {
            trusted_root: &trusted_root,
            state: state_of(input.get("state").expect("state")),
            now: u64_of(input, "now"),
            product: str_of(input, "product"),
            channel: str_of(input, "channel"),
        };
        let result = verify_bundle(&bundle, &inputs);
        let ok = match (bool_of(expect, "ok"), &result) {
            (true, Ok(verified)) => {
                hex_encode(&verified.release_id) == str_of(expect, "releaseId")
                    && verified.statement.sequence == u64_of(expect, "sequence")
                    && verified.new_state == state_of(expect.get("newState").expect("newState"))
                    && parse(&verified.root_payload).is_ok()
            }
            (false, Err(e)) => e.code() == str_of(expect, "error"),
            _ => false,
        };
        if !ok {
            failures.push(format!(
                "{}: got {:?}",
                str_of(&v, "name"),
                result.map(|r| (hex_encode(&r.release_id), r.new_state))
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} bundle vectors failed:\n{}",
        failures.len(),
        names.len(),
        failures.join("\n")
    );
}

#[test]
fn json_vectors() {
    for v in vectors(&load("json.json"), "vectors") {
        let input = b64(&v, "input");
        let name = str_of(&v, "name");
        match parse(&input) {
            Ok(parsed) => {
                assert!(bool_of(&v, "valid"), "{name}: parsed but expected invalid");
                let canon = canonicalize(&parsed);
                assert_eq!(canon == input, bool_of(&v, "canonical"), "{name}: canonical flag");
                assert_eq!(canon, b64(&v, "canonicalForm"), "{name}: canonical form");
            }
            Err(_) => assert!(!bool_of(&v, "valid"), "{name}: rejected but expected valid"),
        }
    }
}

#[test]
fn encoding_vectors() {
    let g = load("encodings.json");
    for v in vectors(&g, "base64") {
        let input = String::from_utf8(b64(&v, "input")).unwrap_or_default();
        let got = base64_decode(&input).map(|d| hex_encode(&d));
        let want = bool_of(&v, "valid").then(|| str_of(&v, "decoded").to_string());
        assert_eq!(got, want, "base64 {}", str_of(&v, "name"));
    }
    for v in vectors(&g, "hex") {
        let input = String::from_utf8(b64(&v, "input")).unwrap_or_default();
        let got = hex_decode(&input).map(|d| hex_encode(&d));
        let want = bool_of(&v, "valid").then(|| str_of(&v, "decoded").to_string());
        assert_eq!(got, want, "hex {}", str_of(&v, "name"));
    }
    for v in vectors(&g, "timestamp") {
        let input = String::from_utf8(b64(&v, "input")).unwrap_or_default();
        let want = bool_of(&v, "valid").then(|| u64_of(&v, "unix"));
        assert_eq!(parse_timestamp(&input), want, "timestamp {}", str_of(&v, "name"));
    }
    for v in vectors(&g, "der") {
        let got = parse_der_signature_bytes(&b64(&v, "input")).map(|rs| hex_encode(&rs));
        let want = bool_of(&v, "valid").then(|| format!("{}{}", str_of(&v, "r"), str_of(&v, "s")));
        assert_eq!(got, want, "der {}", str_of(&v, "name"));
    }
}

#[test]
fn merkle_vectors() {
    for v in vectors(&load("merkle.json"), "vectors") {
        let hashes: Vec<[u8; 32]> = v
            .get("hashes")
            .and_then(Value::as_array)
            .expect("hashes")
            .iter()
            .map(|h| hex_decode(h.as_str().unwrap()).unwrap().try_into().unwrap())
            .collect();
        let root: [u8; 32] = hex_decode(str_of(&v, "rootHash")).unwrap().try_into().unwrap();
        let got = verify_inclusion(
            &leaf_hash(&b64(&v, "leaf")),
            u64_of(&v, "leafIndex"),
            u64_of(&v, "treeSize"),
            &hashes,
            &root,
        );
        assert_eq!(got, bool_of(&v, "valid"), "merkle {}", str_of(&v, "name"));
    }
}

#[test]
fn artifact_vectors() {
    let g = load("artifacts.json");
    let statement = parse_statement_payload(&b64(&g, "statement")).expect("statement");
    for v in vectors(&g, "vectors") {
        let expect = v.get("expect").unwrap();
        let got = verify_artifact(&statement, str_of(&v, "artifact"), &b64(&v, "bytes"));
        let want = if bool_of(expect, "ok") { Ok(()) } else { Err(Error::from_code(str_of(expect, "error")).unwrap()) };
        assert_eq!(got, want, "artifact {}", str_of(&v, "name"));
    }
}

#[test]
fn nitro_vectors() {
    let g = load("artifacts.json");
    let template = parse_statement_payload(&b64(&g, "statement")).expect("statement");
    for v in vectors(&load("nitro.json"), "vectors") {
        let mut statement = template.clone();
        statement.custom = b64(&v, "custom");
        let expect = v.get("expect").unwrap();
        let name = str_of(&v, "name");
        match nitro(&statement) {
            Ok(m) => {
                assert!(bool_of(expect, "ok"), "nitro {name}: accepted");
                assert_eq!(hex_encode(&m.pcr0), str_of(expect, "pcr0"));
                assert_eq!(hex_encode(&m.pcr1), str_of(expect, "pcr1"));
                assert_eq!(hex_encode(&m.pcr2), str_of(expect, "pcr2"));
            }
            Err(e) => {
                assert!(!bool_of(expect, "ok"), "nitro {name}: rejected");
                assert_eq!(e.code(), str_of(expect, "error"));
            }
        }
    }
}

/// The staging vector is in the nitro profile; check the accessor on it.
#[test]
fn nitro_on_verified_bundle() {
    let v = load("bundles/valid-nitro-staging.json");
    let input = v.get("input").unwrap();
    let (bundle, root) = (b64(input, "bundle"), b64(input, "trustedRoot"));
    let inputs = Inputs {
        trusted_root: &root,
        state: state_of(input.get("state").unwrap()),
        now: u64_of(input, "now"),
        product: "cave",
        channel: "staging",
    };
    let verified = verify_bundle(&bundle, &inputs).expect("valid");
    assert!(nitro(&verified.statement).is_ok());
    let basic = load("bundles/valid-basic.json");
    let input = basic.get("input").unwrap();
    let (bundle, root) = (b64(input, "bundle"), b64(input, "trustedRoot"));
    let inputs = Inputs { trusted_root: &root, channel: "production", ..inputs };
    let verified = verify_bundle(&bundle, &inputs).expect("valid");
    assert_eq!(nitro(&verified.statement), Err(Error::Schema));
}
