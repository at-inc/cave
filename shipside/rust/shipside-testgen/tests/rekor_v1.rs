//! Exercise Rekor v1 policy with fully signed synthetic bundles.
use std::rc::Rc;

use shipside_testgen::bundles::{ok, root_env, root_v, set_logs, Scenario};
use shipside_testgen::{arr, at, n, obj, s, set, tkey};
use shipside_verify::primitives::json::{canonicalize, Value};
use shipside_verify::primitives::{base64_decode, base64_encode};
use shipside_verify::{verify_bundle, Error, Inputs, Verified};

const SERVICE: &str = "rekor.sigstore.dev";
const FIRST: &str = "rekor.sigstore.dev - 1";
const LAST: &str = "rekor.sigstore.dev - 9223372036854775807";

fn service_log() -> Value {
    obj(vec![("rekorV1", s(SERVICE)), ("public", s(&tkey("log").public_hex()))])
}

fn scenario() -> Scenario {
    let mut sc = Scenario::base("rekor-v1", "Different shards for targets and release", ok(1, 4, 15));
    let mut root = root_v(1);
    set(&mut root, &["x-shipside"], "logs", arr(vec![service_log()]));
    sc.trusted_root = canonicalize(&root);
    sc.targets.rekor.ckpt.origin = FIRST.into();
    sc.release.rekor.ckpt.origin = LAST.into();
    sc
}

fn verify(sc: &Scenario) -> Result<Verified, Error> {
    verify_bundle(
        &sc.bundle(),
        &Inputs {
            trusted_root: &sc.trusted_root,
            state: sc.state,
            now: sc.now,
            product: &sc.product,
            channel: &sc.channel,
        },
    )
}

#[test]
fn new_shards_require_approval_by_the_previous_root() {
    let mut sc = scenario();
    assert!(verify(&sc).is_ok());

    let mut old = root_v(1);
    set_logs(&mut old, &[(FIRST, "log")]);
    sc.trusted_root = canonicalize(&old);
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));

    let mut next = root_env(2);
    set(&mut next.doc, &["x-shipside"], "logs", arr(vec![service_log()]));
    next.rekor.ckpt.origin = LAST.into();
    sc.roots.push(next);
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));

    sc.roots[0].rekor.ckpt.origin = FIRST.into();
    assert_eq!(verify(&sc).unwrap().new_state.root_version, 2);
}

#[test]
fn malformed_or_ambiguous_log_entries_fail_schema() {
    let mut sc = scenario();
    let mut root = root_v(1);
    for (field, value) in [("origin", s(FIRST)), ("rekorV1", s("other.example")), ("rekorV1", n(1))] {
        let mut log = service_log();
        set(&mut log, &[], field, value);
        set(&mut root, &["x-shipside"], "logs", arr(vec![log]));
        sc.trusted_root = canonicalize(&root);
        assert_eq!(verify(&sc), Err(Error::Schema));
    }
}

#[test]
fn even_a_trusted_signature_requires_a_canonical_origin_and_name() {
    let mut sc = scenario();
    sc.release.rekor.ckpt.name = Some("other.example".into());
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));
    sc.release.rekor.ckpt.name = Some(SERVICE.into());
    for id in ["", "0", "01", "+1", "-1", "1 ", "1\r", "１", "1a", "9223372036854775808", "10000000000000000000"] {
        sc.release.rekor.ckpt.origin = format!("{SERVICE} - {id}");
        assert_eq!(verify(&sc), Err(Error::RekorCheckpoint), "{id:?}");
    }
    sc.release.rekor.ckpt.origin = "rekor.sigstore.dev.example - 1".into();
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));
}

#[test]
fn shard_trust_still_requires_the_correct_key_hint_and_signature_over_the_entire_note() {
    let mut sc = scenario();
    sc.release.rekor.ckpt.hint_of = Some("other-log".into());
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));
    sc.release.rekor.ckpt.hint_of = Some("log".into());
    sc.release.rekor.ckpt.signer = "other-log".into();
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));

    sc.release.rekor.ckpt.signer = "log".into();
    sc.release.edit = Some(Rc::new(|env| {
        let checkpoint = at(env, &["rekor", "checkpoint"]);
        let note = String::from_utf8(base64_decode(checkpoint.as_str().unwrap()).unwrap()).unwrap();
        *checkpoint = s(&base64_encode(note.replace(LAST, FIRST).as_bytes()));
    }));
    assert_eq!(verify(&sc), Err(Error::RekorCheckpoint));
}
