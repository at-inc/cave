//! Byte compatibility with Aside's TypeScript crypto library (`@aside/crypto`) and the iOS vault core. The vectors
//! in `tests/fixtures/aside-vault-v1.json` are a verbatim copy of the ones those clients test against. Set
//! `ASIDE_VAULT_VECTORS` to check another copy.

use serde_json::Value;
use cave_core::traits::{hex, unhex};
use cave_core::{attest, b64, item, jcs, keys, log, once, release};

fn vectors() -> Value {
    let path = std::env::var("ASIDE_VAULT_VECTORS")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/aside-vault-v1.json").into());
    let b = std::fs::read(&path).unwrap_or_else(|e| panic!("vectors at {path}: {e}"));
    serde_json::from_slice(&b).expect("vectors JSON")
}

fn h(v: &Value) -> Vec<u8> {
    unhex(v.as_str().expect("hex string")).expect("hex")
}

fn h32(v: &Value) -> [u8; 32] {
    h(v).try_into().expect("32 bytes")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

fn vk(pub_hex: &Value) -> ed25519_dalek::VerifyingKey {
    keys::verifying_key(&h32(pub_hex)).unwrap()
}

macro_rules! need {
    () => {
        vectors()
    };
}

#[test]
fn root_derivations() {
    let v = need!();
    let r = h(&v["root"]["R"]);
    for case in v["root"]["hkdf"].as_array().unwrap() {
        assert_eq!(hex(&*keys::hkdf32(&r, s(&case["info"]))), s(&case["okm"]), "{}", case["info"]);
    }
    assert_eq!(hex(&keys::account_signing_key(&r).verifying_key().to_bytes()), s(&v["root"]["signPub"]));
    let log = keys::log_secret(&r);
    assert_eq!(hex(&log.to_bytes()), s(&v["root"]["logPriv"]));
    assert_eq!(hex(x25519_dalek::PublicKey::from(&log).as_bytes()), s(&v["root"]["logPub"]));
    assert_eq!(hex(&*keys::hkdf32(&r, keys::INFO_COOKIE_JAR)), s(&v["root"]["cookieJarKey"]));
    assert_eq!(hex(&*keys::hkdf32(&r, keys::INFO_CONNECTORS)), s(&v["root"]["connectorKey"]));
}

#[test]
fn jcs_cases_and_rejections() {
    let v = need!();
    for case in v["jcs"].as_array().unwrap() {
        let parsed: Value = serde_json::from_str(s(&case["input"])).unwrap();
        assert_eq!(hex(&jcs::to_vec(&parsed).unwrap()), s(&case["canonicalHex"]), "{}", case["name"]);
    }
    for case in v["jcsInvalid"].as_array().unwrap() {
        assert!(serde_json::from_str::<Value>(s(&case["input"])).is_err(), "{} must be rejected", case["name"]);
    }
}

#[test]
fn item_envelopes_and_sealed_boxes() {
    let v = need!();
    for case in v["itemEncryption"].as_array().unwrap() {
        let env: item::Envelope = serde_json::from_value(case["envelope"].clone()).unwrap();
        assert_eq!(hex(&item::decrypt_data(&env, &h32(&case["key"])).unwrap()), s(&case["plaintext"]), "{}", case["name"]);
    }
    for case in v["sealedBox"].as_array().unwrap() {
        let env: item::SealedEnvelope = serde_json::from_value(case["envelope"].clone()).unwrap();
        assert_eq!(hex(&item::open_sealed(&env, &h32(&case["recipientPriv"])).unwrap()), s(&case["plaintext"]), "{}", case["name"]);
    }
    // A re-keyed vault_access envelope holds the key chain.
    let vkv = &v["vaultKeys"];
    let env: item::SealedEnvelope = serde_json::from_value(vkv["envelope"].clone()).unwrap();
    let plain = item::open_sealed(&env, &h32(&vkv["recipientPriv"])).unwrap();
    assert_eq!(std::str::from_utf8(&plain).unwrap(), s(&vkv["plaintext"]));
    let chain: Value = serde_json::from_slice(&plain).unwrap();
    assert!(chain["current"]["kv"].is_number());
}

#[test]
fn ed25519_over_jcs() {
    use ed25519_dalek::Signer;
    let v = need!();
    for case in v["ed25519"].as_array().unwrap() {
        let key = ed25519_dalek::SigningKey::from_bytes(&h32(&case["seed"]));
        assert_eq!(hex(&key.verifying_key().to_bytes()), s(&case["pub"]));
        let msg = jcs::to_vec(&case["value"]).unwrap();
        assert_eq!(hex(&msg), s(&case["message"]));
        assert_eq!(b64::encode(key.sign(&msg).to_bytes()), s(&case["sig"]));
    }
}

#[test]
fn hpke_open() {
    let v = need!();
    for case in v["hpke"].as_array().unwrap() {
        let info = case["info"].as_str().unwrap().as_bytes();
        let plain = keys::hpke_open(&h32(&case["recipientPriv"]), info, &h(&case["aad"]), &b64::decode(s(&case["sealed"])).unwrap()).unwrap();
        assert_eq!(hex(&plain), s(&case["plaintext"]), "{}", case["name"]);
        assert_eq!(hex(&keys::x25519_public(&h32(&case["recipientPriv"]))), s(&case["recipientPub"]));
    }
}

#[test]
fn challenge_user_data() {
    let v = need!();
    let c = &v["challenge"];
    let input = jcs::without(&c["challenge"], &["attestation"]).unwrap();
    assert_eq!(std::str::from_utf8(&input).unwrap(), s(&c["userDataInput"]));
    assert_eq!(hex(&keys::sha256(&input)), s(&c["userData"]));
}

#[test]
fn lease_signature_aad_and_secrets() {
    let v = need!();
    let l = &v["lease"];
    let lease = &l["lease"];
    assert_eq!(std::str::from_utf8(&jcs::without(lease, &["sig"]).unwrap()).unwrap(), s(&l["signingInput"]));
    keys::verify_json(lease, "sig", &["sig"], &vk(&v["root"]["signPub"])).unwrap();
    let aad_input = jcs::without(lease, &["sealed", "sig"]).unwrap();
    assert_eq!(std::str::from_utf8(&aad_input).unwrap(), s(&l["aadInput"]));
    assert_eq!(hex(&keys::sha256(&aad_input)), s(&l["aad"]));
    let plain = keys::hpke_open(&h32(&l["epochPriv"]), keys::HPKE_INFO_LEASE, &keys::sha256(&aad_input), &b64::decode(s(&lease["sealed"])).unwrap()).unwrap();
    assert_eq!(std::str::from_utf8(&plain).unwrap(), s(&l["secretsPlaintext"]));
    assert_eq!(cave_core::epoch::epoch_of(lease["notAfter"].as_u64().unwrap()), s(&lease["epoch"]));
}

#[test]
fn revoke_approval_pin_reset_signatures() {
    let v = need!();
    let sign_pub = vk(&v["root"]["signPub"]);
    for (k, obj) in [("revoke", "revoke"), ("approval", "approval")] {
        let o = &v[k][obj];
        assert_eq!(std::str::from_utf8(&jcs::without(o, &["sig"]).unwrap()).unwrap(), s(&v[k]["signingInput"]));
        keys::verify_json(o, "sig", &["sig"], &sign_pub).unwrap();
    }
    let first = &v["pin"]["first"];
    keys::verify_json(first, "sig", &["sig", "prevSig"], &keys::verifying_key(&b64::decode_n::<32>(s(&first["accountPub"])).unwrap()).unwrap()).unwrap();
    let rot = &v["pin"]["rotation"];
    assert_eq!(std::str::from_utf8(&jcs::without(rot, &["sig", "prevSig"]).unwrap()).unwrap(), s(&v["pin"]["signingInput"]));
    keys::verify_json(rot, "sig", &["sig", "prevSig"], &vk(&v["pin"]["rotatedSignPub"])).unwrap();
    keys::verify_json(rot, "prevSig", &["sig", "prevSig"], &sign_pub).unwrap();
    let req = &v["reset"]["request"];
    keys::verify_json(req, "sig", &["sig"], &keys::verifying_key(&b64::decode_n::<32>(s(&req["accountPub"])).unwrap()).unwrap()).unwrap();
    keys::verify_json(&v["reset"]["cancel"], "sig", &["sig"], &sign_pub).unwrap();
}

#[test]
fn log_chain_bodies_state_and_receipt() {
    let v = need!();
    let lg = &v["log"];
    let enclave = vk(&lg["enclaveSignPub"]);
    let mut prev = b64::encode([0u8; 32]);
    for e in lg["entries"].as_array().unwrap() {
        let entry = &e["entry"];
        let bytes = jcs::to_vec(entry).unwrap();
        assert_eq!(hex(&bytes), s(&e["storedBytes"]));
        assert_eq!(b64::encode(keys::sha256(&bytes)), s(&e["hash"]));
        assert_eq!(std::str::from_utf8(&jcs::without(entry, &["sig"]).unwrap()).unwrap(), s(&e["signingInput"]));
        keys::verify_json(entry, "sig", &["sig"], &enclave).unwrap();
        assert_eq!(s(&entry["prev"]), prev);
        prev = s(&e["hash"]).to_string();
        // After a rotation (entry 6) bodies are sealed to the rotated log key.
        let sealed = b64::decode(s(&entry["body"])).unwrap();
        let body = keys::hpke_open(&h32(&lg["logPriv"]), keys::HPKE_INFO_LOG, &[], &sealed)
            .or_else(|_| keys::hpke_open(&h32(&lg["rotatedLogPriv"]), keys::HPKE_INFO_LOG, &[], &sealed))
            .unwrap();
        assert_eq!(entry["type"] == "pin", entry.get("pin").is_some(), "pin header iff type pin");
        assert_eq!(std::str::from_utf8(&body).unwrap(), s(&e["bodyPlaintext"]));
        if entry.get("state").is_some() {
            let st = log::open_state(entry, &h32(&lg["enclaveStatePriv"])).unwrap();
            let expected: Value = serde_json::from_str(s(&lg["statePlaintext"])).unwrap();
            assert_eq!(st, expected);
        }
    }
    // Our receipt for the same entry is byte-identical (Ed25519 is deterministic).
    let r = &lg["receipt"];
    let subject: Value = serde_json::from_str(s(&r["subjectInput"])).unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&h32(&lg["enclaveSignSeed"]));
    let ours = log::receipt(
        s(&r["userId"]),
        r["receipt"]["seq"].as_u64().unwrap(),
        s(&r["receipt"]["entryHash"]),
        s(&r["receipt"]["type"]),
        &subject,
        &signing,
    )
    .unwrap();
    assert_eq!(ours, r["receipt"]);
}

#[test]
fn opaque_registration_response_signature() {
    use ed25519_dalek::Signer;
    let v = need!();
    let rs = &v["recovery"]["registrationResponseSig"];
    let msg = jcs::to_vec(&serde_json::json!({
        "v": 1, "kind": "opaque-registration-response", "userId": rs["userId"],
        "requestHash": b64::encode(keys::sha256(s(&rs["registrationRequest"]).as_bytes())),
        "registrationResponse": rs["registrationResponse"],
    }))
    .unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&h32(&v["log"]["enclaveSignSeed"]));
    assert_eq!(hex(&key.verifying_key().to_bytes()), s(&rs["enclaveSignPub"]));
    assert_eq!(b64::encode(key.sign(&msg).to_bytes()), s(&rs["sig"]));
    // The recovery authorization hashes bind the record and the envelope as strings.
    let a = &v["recovery"]["authorization"];
    assert_eq!(s(&a["recordHash"]), b64::encode(keys::sha256(&b64::decode(s(&v["recovery"]["registrationRecord"])).unwrap())));
    assert_eq!(s(&a["envelopeHash"]), b64::encode(keys::sha256(s(&v["recovery"]["envelope"]).as_bytes())));
    keys::verify_json(a, "sig", &["sig"], &vk(&v["root"]["signPub"])).unwrap();
}

#[test]
fn dev_attestation_verifies_under_the_shared_dev_root() {
    let v = need!();
    let a = &v["attestation"];
    let cose = b64::decode(s(&a["challenge"]["attestation"])).unwrap();
    let doc = attest::decode_doc(&{
        // the payload is element 2 of the (tagged) COSE_Sign1 array; verify() re-parses it
        let root = {
            let cbor: ciborium::value::Value = ciborium::from_reader(cose.as_slice()).unwrap();
            let arr = match cbor {
                ciborium::value::Value::Tag(18, inner) => *inner,
                other => other,
            };
            match arr {
                ciborium::value::Value::Array(p) => match &p[2] {
                    ciborium::value::Value::Bytes(b) => b.clone(),
                    _ => panic!(),
                },
                _ => panic!(),
            }
        };
        root
    })
    .unwrap();
    // Their root certificate carries the same dev root key as enclave/dev/dev-root.crt.
    let theirs = x509_root_pub(&doc.cabundle[0]);
    assert_eq!(hex(&theirs), s(&a["devRootPublicKey"]));
    let ours = x509_root_pub(&attest::pem_to_der(cave_core::testing::DEV_ROOT_CRT).unwrap());
    assert_eq!(ours, theirs);
    let verified = attest::verify(&cose, &doc.cabundle[0]).unwrap();
    let ud = keys::sha256(&jcs::without(&a["challenge"], &["attestation"]).unwrap());
    assert_eq!(verified.user_data.as_deref(), Some(&ud[..]));
}

fn x509_root_pub(der: &[u8]) -> Vec<u8> {
    use der::Decode;
    let cert = x509_cert::Certificate::from_der(der).unwrap();
    cert.tbs_certificate.subject_public_key_info.subject_public_key.raw_bytes().to_vec()
}

/// The release section is a Shipside bundle case: `release.bundle` (the bundle bytes in base64, url-safe or standard,
/// or the bundle as a JSON object) verifies under the staging root for product `cave`, channel `staging`, at
/// `release.now` (Unix seconds; default 2026-11-25 12:00 UTC), with the expected release id and PCR0-2
/// (`releaseId` and `pcr0..2`, at the top of the section, under `expect`, or PCRs under `nitro`/`pcrs`); when
/// present, `trustedRoot` must be CAVE's staging root, `sequence` must match and `negative.bundle` must be refused.
/// A fixture still in the old `{trust, signed}` shape is skipped until bro regenerates it.
#[test]
fn shipside_release_bundle() {
    let v = need!();
    let r = &v["release"];
    let bundle = match &r["bundle"] {
        Value::String(t) => b64::decode_any(t).expect("release.bundle base64"),
        o @ Value::Object(_) => serde_json::to_vec(o).unwrap(),
        _ => {
            eprintln!("release section has no `bundle` (old signed-statement shape); skipped until bro regenerates it");
            return;
        }
    };
    let find = |k: &str| -> Option<String> {
        [&r[k], &r["expect"][k], &r["nitro"][k], &r["pcrs"][k], &r["expect"]["nitro"][k], &r["expect"]["pcrs"][k]]
            .iter()
            .find_map(|x| x.as_str().map(str::to_ascii_lowercase))
    };
    let now_ms = r["now"].as_u64().or(r["expect"]["now"].as_u64()).map(|n| n * 1000).unwrap_or(1_795_608_000_000);
    let got = release::verify(&bundle, &release::dev::staging_trust(), now_ms).unwrap();
    assert_eq!(got.id_hex(), find("releaseId").expect("release.releaseId"));
    for (i, k) in ["pcr0", "pcr1", "pcr2"].iter().enumerate() {
        assert_eq!(hex(&got.pcrs[i]), find(k).unwrap_or_else(|| panic!("release.{k}")), "{k}");
    }
    if let Some(root) = r["trustedRoot"].as_str() {
        assert_eq!(root.as_bytes(), release::dev::STAGING_ROOT, "the fixture's trusted root is CAVE's staging root");
    }
    if let Some(seq) = r["sequence"].as_u64() {
        assert_eq!(got.sequence, seq);
    }
    if let Some(neg) = r["negative"]["bundle"].as_object() {
        let neg = serde_json::to_vec(neg).unwrap();
        assert!(release::verify(&neg, &release::dev::staging_trust(), now_ms).is_err(), "negative bundle accepted");
    }
    // Tampering with the bundle breaks it.
    let mut bad = bundle.clone();
    let at = bad.len() / 2;
    bad[at] ^= 1;
    assert!(release::verify(&bad, &release::dev::staging_trust(), now_ms).is_err());
}

#[test]
fn cookie_jar_upload_is_byte_identical() {
    let v = need!();
    let c = &v["cookieJar"];
    let up = cave_core::stage4::seal_jar_site(&h32(&c["cookieJarKey"]), s(&c["registrableDomain"]), c["cookies"].as_array().unwrap().clone()).unwrap();
    assert_eq!(up, c["upload"]);
    let opened = cave_core::stage4::open_jar_site(&h32(&c["cookieJarKey"]), s(&c["upload"]["site"]), s(&c["upload"]["sealed"])).unwrap();
    assert_eq!(opened["site"], c["registrableDomain"]);
}

#[test]
fn bound_items_and_approval_item_hash() {
    let v = need!();
    let b = &v["boundItems"];
    let it = &b["item"];
    let aad = item::item_aad(s(&it["binding"]["vaultId"]), s(&it["binding"]["itemId"]), it["binding"]["kv"].as_i64().unwrap()).unwrap();
    assert_eq!(std::str::from_utf8(&aad).unwrap(), s(&it["aadInput"]));
    let env: item::Envelope = serde_json::from_value(it["envelope"].clone()).unwrap();
    assert_eq!(env.bind, Some(1));
    assert_eq!(hex(&item::decrypt_with_aad(&env, &h32(&b["key"]), &aad).unwrap()), s(&it["plaintext"]));
    // Relabelled: another item id does not open.
    let other = item::item_aad(s(&it["binding"]["vaultId"]), "item-2", 1).unwrap();
    assert!(item::decrypt_with_aad(&env, &h32(&b["key"]), &other).is_err());
    let a = &v["approval"]["approval"];
    assert_eq!(s(&a["itemHash"]), item::approval_item_hash(&env).unwrap());
}

#[test]
fn once_envelope_opens_with_the_cloud_keyset() {
    let v = need!();
    let o = &v["once"];
    let sealed = once::parse_sealed(s(&o["sealed"])).unwrap();
    assert_eq!(s(&o["info"]).as_bytes(), once::HPKE_INFO_ONCE);
    assert_eq!(String::from_utf8(jcs::to_vec(&o["header"]).unwrap()).unwrap(), s(&o["aadInput"]));
    assert_eq!(once::cloud_keyset_id(&h32(&o["cloudKeysetPub"])), sealed.header.keyset_id);
    assert_eq!(hex(&keys::x25519_public(&h32(&o["cloudKeysetPriv"]))), s(&o["cloudKeysetPub"]));
    assert_eq!(sealed.hash, s(&o["itemHash"]));
    let fields = sealed.open(&h32(&o["cloudKeysetPriv"])).unwrap();
    let plain: Value = serde_json::from_str(s(&o["fieldsPlaintext"])).unwrap();
    for (k, val) in plain["fields"].as_object().unwrap() {
        assert_eq!(fields[k].as_str(), s(val));
    }
    assert_eq!(fields.len(), plain["fields"].as_object().unwrap().len());
    let at = sealed.header.issued_at;
    sealed.check(s(&o["header"]["userId"]), at).unwrap();
    assert!(sealed.check(s(&o["header"]["userId"]), sealed.header.expires_at).is_err());
}
