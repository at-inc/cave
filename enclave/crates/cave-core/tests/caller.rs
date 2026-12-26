//! Caller authentication and user binding (cave-caller-auth design): the signed-call headers, the nonce cache, the
//! EdDSA capability of release methods, the compiled-in key rules and per-service allowlists, and the shared
//! fixtures bro checks against (`tests/fixtures/caller-v1.json`, `tests/fixtures/capability-v1.json`).
//!
//! Regenerate the fixtures (only when the format changes on purpose):
//!   CAVE_WRITE_FIXTURES=1 cargo test -p cave-core --test caller -- --ignored write_fixtures

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

use cave_core::auth::{self, dev as devkeys, AuthKeys, CallHeaders, KeySet};
use cave_core::error::{Code, VaultError};
use cave_core::node::{Boot, Config, Env, Node};
use cave_core::testing::*;
use cave_core::{attest, b64, keys, types};

const USER: &str = "7f9c2ba4-e88f-4d2a-9b6f-000000000001";
const VAULT: &str = "personal-vault-1";
/// 2026-11-25 12:00 UTC.
const T0: u64 = 1_795_608_000_000;
const UNAUTH: &str = "caller not authenticated";

const CALLER_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/caller-v1.json");
const CAPABILITY_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/capability-v1.json");

struct World {
    store: Arc<MemStore>,
    clock: Arc<TestClock>,
}

impl World {
    fn new() -> Self {
        Self { store: Arc::new(MemStore::default()), clock: TestClock::new(T0) }
    }

    async fn node(&self) -> Arc<Node> {
        let pcrs = dev_pcrs(1);
        let env = Env {
            store: self.store.clone(),
            clock: self.clock.clone(),
            attestor: Arc::new(TestAttestor::new(1, self.clock.clone())),
            kms: Arc::new(TestKms { master: [42; 32], image: cave_core::traits::hex(&pcrs[0]) }),
            egress: Arc::new(TestEgress::default()),
        };
        let cfg = Config {
            log_bucket: "log".into(),
            sealed_bucket: "sealed".into(),
            kms_key_id: "k".into(),
            trust: cave_core::release::dev::staging_trust(),
            release: dev_release(1, &[], T0),
            attestation_root: attest::pem_to_der(DEV_ROOT_CRT).unwrap(),
            auth: AuthKeys::dev(),
            dev: true,
        };
        Node::boot(env, cfg, Boot::Genesis).await.unwrap()
    }

    fn now(&self) -> u64 {
        self.clock.now.load(std::sync::atomic::Ordering::SeqCst)
    }
}

fn challenge_body() -> Vec<u8> {
    serde_json::to_vec(&json!({"userId": USER, "deviceNonce": b64::encode([7u8; 16])})).unwrap()
}

fn sign(method: &str, body: &[u8], ts: u64) -> CallHeaders {
    auth::sign_call(&devkeys::caller_for(method), method, body, ts, &keys::random::<16>())
}

fn refused_unauthenticated(r: Result<Value, VaultError>) {
    let e = r.expect_err("expected a refusal");
    assert_eq!((e.code, e.message.as_str()), (Code::Forbidden, UNAUTH));
}

fn capability_refusal(r: Result<Value, VaultError>) -> String {
    let e = r.expect_err("expected a capability refusal");
    assert_eq!(e.code, Code::Forbidden, "{}", e.message);
    assert!(e.message.starts_with("capability refused: "), "{}", e.message);
    e.message
}

// ── Caller signature ─────────────────────────────────────────────────────────

#[tokio::test]
async fn signed_call_is_accepted() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    let r = node.call("challenge", &sign("challenge", &body, w.now()), &body).await.unwrap();
    assert_eq!(r["challenge"]["userId"], USER);
    // The edges of the window: 1 ms short of 60 s old, and 60 s ahead, are inside it.
    node.call("challenge", &sign("challenge", &body, w.now() - 59_999), &body).await.unwrap();
    node.call("challenge", &sign("challenge", &body, w.now() + 60_000), &body).await.unwrap();
    let caller = node.authenticate("challenge", &sign("challenge", &body, w.now()), &body).unwrap();
    assert_eq!(caller.key_id(), Some(auth::key_id(&devkeys::caller_public("api")).as_str()));
    assert_eq!(caller.service(), Some("api"));
}

#[tokio::test]
async fn wrong_key_bad_signature_and_wrong_key_set_are_refused() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    // A key the enclave does not hold.
    let stranger = SigningKey::from_bytes(&[9u8; 32]);
    let h = auth::sign_call(&stranger, "challenge", &body, w.now(), &[1; 16]);
    refused_unauthenticated(node.call("challenge", &h, &body).await);
    // The capability key is not a caller key.
    let h = auth::sign_call(&devkeys::capability_key(), "challenge", &body, w.now(), &[2; 16]);
    refused_unauthenticated(node.call("challenge", &h, &body).await);
    // A stranger's signature under the dev caller key id.
    let mut h = auth::sign_call(&stranger, "challenge", &body, w.now(), &[3; 16]);
    h.key = sign("challenge", &body, w.now()).key;
    refused_unauthenticated(node.call("challenge", &h, &body).await);
    // One flipped signature bit.
    let mut h = sign("challenge", &body, w.now());
    let mut sig = b64::decode(h.sig.as_deref().unwrap()).unwrap();
    sig[10] ^= 1;
    h.sig = Some(b64::encode(sig));
    refused_unauthenticated(node.call("challenge", &h, &body).await);
}

#[tokio::test]
async fn stale_and_future_timestamps_are_refused() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    // The stale check is `<=`: exactly 60 s old is stale.
    refused_unauthenticated(node.call("challenge", &sign("challenge", &body, w.now() - 60_000), &body).await);
    refused_unauthenticated(node.call("challenge", &sign("challenge", &body, w.now() + 60_001), &body).await);
    // The window follows the enclave clock, not the caller's.
    let h = sign("challenge", &body, w.now());
    w.clock.advance(61_000);
    refused_unauthenticated(node.call("challenge", &h, &body).await);
}

#[tokio::test]
async fn replayed_nonce_is_refused() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    let h = sign("challenge", &body, w.now());
    node.call("challenge", &h, &body).await.unwrap();
    refused_unauthenticated(node.call("challenge", &h, &body).await);
    // The same nonce with a fresh timestamp and signature is still a replay within 120 s.
    let nonce = b64::decode_n::<16>(h.nonce.as_deref().unwrap()).unwrap();
    w.clock.advance(30_000);
    let again = auth::sign_call(&devkeys::caller_key("api"), "challenge", &body, w.now(), &nonce);
    refused_unauthenticated(node.call("challenge", &again, &body).await);
}

#[tokio::test]
async fn future_ts_replayed_at_the_120_s_boundary_is_refused() {
    // The reviewer's case: signed with ts = now + 60 s, accepted, then replayed at exactly now + 120 s.
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    let h = sign("challenge", &body, w.now() + 60_000);
    node.call("challenge", &h, &body).await.unwrap();
    w.clock.advance(120_000);
    refused_unauthenticated(node.call("challenge", &h, &body).await);
    // The same nonce under a fresh signature and ts is still remembered there: expiry is max(ts, now) + 120 s + 1 ms.
    let nonce = b64::decode_n::<16>(h.nonce.as_deref().unwrap()).unwrap();
    let fresh = auth::sign_call(&devkeys::caller_key("api"), "challenge", &body, w.now(), &nonce);
    refused_unauthenticated(node.call("challenge", &fresh, &body).await);
    w.clock.advance(60_000);
    refused_unauthenticated(node.call("challenge", &auth::sign_call(&devkeys::caller_key("api"), "challenge", &body, w.now(), &nonce), &body).await);
    w.clock.advance(1);
    node.call("challenge", &auth::sign_call(&devkeys::caller_key("api"), "challenge", &body, w.now(), &nonce), &body).await.unwrap();
}

#[tokio::test]
async fn precheck_refuses_without_the_body() {
    // What the server checks before reading the body: headers, key id and ts, with no body bytes at all.
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    assert_eq!(node.precheck("challenge", &CallHeaders::default()).unwrap_err().reason, "missing caller header");
    let stranger = auth::sign_call(&SigningKey::from_bytes(&[9u8; 32]), "challenge", &body, w.now(), &[1; 16]);
    assert_eq!(node.precheck("challenge", &stranger).unwrap_err().reason, "unknown caller key");
    assert_eq!(node.precheck("challenge", &sign("challenge", &body, w.now() - 60_000)).unwrap_err().reason, "stale x-cave-ts");
    assert_eq!(node.precheck("challenge", &sign("challenge", &body, w.now() + 60_001)).unwrap_err().reason, "x-cave-ts in the future");
    let mut h = sign("challenge", &body, w.now());
    h.nonce = Some("not base64url!".into());
    assert_eq!(node.precheck("challenge", &h).unwrap_err().reason, "malformed x-cave-nonce");
    assert_eq!(node.precheck("challenge", &h).unwrap_err().error.message, UNAUTH);
    // forwardKeys needs no headers; a good header set passes and records nothing, so the call itself still goes through.
    node.precheck("forwardKeys", &CallHeaders::default()).unwrap();
    let h = sign("challenge", &body, w.now());
    node.precheck("challenge", &h).unwrap();
    node.call("challenge", &h, &body).await.unwrap();
    // A precheck says nothing about the body: a good header set over other bytes is still refused after reading.
    let h = sign("challenge", &body, w.now());
    node.precheck("challenge", &h).unwrap();
    refused_unauthenticated(node.call("challenge", &h, b"{}").await);
}

#[tokio::test]
async fn missing_or_malformed_headers_are_refused_before_parsing() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    refused_unauthenticated(node.call("challenge", &CallHeaders::default(), &body).await);
    for drop in 0..4 {
        let mut h = sign("challenge", &body, w.now());
        match drop {
            0 => h.key = None,
            1 => h.ts = None,
            2 => h.nonce = None,
            _ => h.sig = None,
        }
        refused_unauthenticated(node.call("challenge", &h, &body).await);
    }
    // Not JSON at all, unsigned: still the caller refusal, not a parse error.
    refused_unauthenticated(node.call("challenge", &CallHeaders::default(), b"not json").await);
    // Malformed values.
    let base = sign("challenge", &body, w.now());
    let bad: Vec<CallHeaders> = vec![
        CallHeaders { key: base.key.as_ref().map(|k| k.to_uppercase()), ..base.clone() },
        CallHeaders { ts: base.ts.as_ref().map(|t| format!("+{t}")), ..base.clone() },
        CallHeaders { ts: Some(format!("{}.0", w.now())), ..base.clone() },
        CallHeaders { nonce: base.nonce.as_ref().map(|n| format!("{n}=")), ..base.clone() },
        CallHeaders { nonce: Some(b64::encode([1u8; 15])), ..base.clone() },
        CallHeaders { sig: base.sig.as_ref().map(|s| s.replace('-', "+").replace('_', "/") + "=="), ..base.clone() },
    ];
    for h in bad {
        refused_unauthenticated(node.call("challenge", &h, &body).await);
    }
    // Unknown methods are refused as unauthenticated too: nothing about the method leaks first.
    refused_unauthenticated(node.call("nope", &CallHeaders::default(), &body).await);
}

#[tokio::test]
async fn body_or_method_changed_after_signing_is_refused() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    let h = sign("challenge", &body, w.now());
    let other = serde_json::to_vec(&json!({"userId": "someone-else-0001", "deviceNonce": b64::encode([7u8; 16])})).unwrap();
    refused_unauthenticated(node.call("challenge", &h, &other).await);
    // Same JSON value, different bytes (whitespace): the hash is over the exact bytes.
    let spaced = String::from_utf8(body.clone()).unwrap().replace(':', ": ").into_bytes();
    refused_unauthenticated(node.call("challenge", &h, &spaced).await);
    // A signature for one method is not one for another.
    refused_unauthenticated(node.call("readLog", &h, &body).await);
    // The authenticated call is bound to its body.
    let caller = node.authenticate("challenge", &sign("challenge", &body, w.now()), &body).unwrap();
    assert_eq!(node.call_as(caller, &other).await.unwrap_err().code, Code::Internal);
}

#[tokio::test]
async fn read_log_needs_the_signature_and_forward_keys_does_not() {
    let w = World::new();
    let node = w.node().await;
    let body = serde_json::to_vec(&json!({"userId": USER})).unwrap();
    refused_unauthenticated(node.call("readLog", &CallHeaders::default(), &body).await);
    assert_eq!(node.call("readLog", &sign("readLog", &body, w.now()), &body).await.unwrap()["head"], 0);
    // forwardKeys is authenticated by attestation: no caller headers, and it fails on its own terms.
    let e = node.call("forwardKeys", &CallHeaders::default(), b"{}").await.unwrap_err();
    assert_ne!(e.message, UNAUTH);
}

// ── Capability ───────────────────────────────────────────────────────────────

fn enc(v: &Value) -> String {
    b64::encode(serde_json::to_vec(v).unwrap())
}

/// A token from raw header and payload JSON, signed by `key` (to forge every kind of bad token).
fn forge(header: &Value, payload: &Value, key: &SigningKey) -> String {
    let input = format!("{}.{}", enc(header), enc(payload));
    format!("{input}.{}", b64::encode(key.sign(input.as_bytes()).to_bytes()))
}

fn cap_kid() -> String {
    auth::key_id(&devkeys::public(devkeys::CAPABILITY_LABEL))
}

fn good_header() -> Value {
    json!({"alg": "EdDSA", "typ": "JWT", "kid": cap_kid()})
}

fn claims(now_s: u64) -> Value {
    json!({"iss": "aside.app", "aud": "aside-cloud-vault", "sub": USER, "iat": now_s, "exp": now_s + 3600,
           "jti": b64::encode([4u8; 16]), "scope": "cloud-vault"})
}

fn verify(token: &str, now_ms: u64) -> Result<auth::Capability, VaultError> {
    verify_for("reveal", token, now_ms)
}

fn verify_for(method: &str, token: &str, now_ms: u64) -> Result<auth::Capability, VaultError> {
    auth::verify_capability(&AuthKeys::dev().capability, Some(&Value::String(token.into())), USER, method, now_ms)
}

fn reason(token: &str, now_ms: u64) -> String {
    verify(token, now_ms).unwrap_err().message
}

#[test]
fn capability_claims_are_checked() {
    let now_s = T0 / 1000;
    let k = devkeys::capability_key();
    let ok = forge(&good_header(), &claims(now_s), &k);
    let c = verify(&ok, T0).unwrap();
    assert_eq!((c.sub.as_str(), c.scope.as_str(), c.exp - c.iat), (USER, "cloud-vault", 3600));
    let with = |f: &dyn Fn(&mut Value)| {
        let mut p = claims(now_s);
        f(&mut p);
        forge(&good_header(), &p, &k)
    };
    // Wrong sub.
    assert_eq!(reason(&with(&|p| p["sub"] = json!("operator-made-user-0002")), T0), "capability refused: for another user");
    // Expired: exp == now, and later.
    assert_eq!(reason(&ok, (now_s + 3600) * 1000), "capability refused: expired");
    assert!(verify(&ok, (now_s + 3600) * 1000 - 1).is_ok());
    // iat in the future (past the 60 s skew).
    let future = with(&|p| {
        p["iat"] = json!(now_s + 61);
        p["exp"] = json!(now_s + 61 + 3600);
    });
    assert_eq!(reason(&future, T0), "capability refused: issued in the future");
    assert!(verify(&with(&|p| p["iat"] = json!(now_s + 60)), T0).is_ok(), "60 s of skew is fine");
    // Lifetime over 3600 s, and none at all.
    assert_eq!(reason(&with(&|p| p["exp"] = json!(now_s + 3601)), T0), "capability refused: lifetime over 1 hour");
    let backwards = with(&|p| {
        p["iat"] = json!(now_s + 30);
        p["exp"] = json!(now_s + 10);
    });
    assert_eq!(reason(&backwards, T0), "capability refused: lifetime over 1 hour");
    // Issuer and audience, and aud as an array.
    assert_eq!(reason(&with(&|p| p["iss"] = json!("aside.dev")), T0), "capability refused: issuer");
    assert_eq!(reason(&with(&|p| p["aud"] = json!("aside-api")), T0), "capability refused: audience");
    assert_eq!(reason(&with(&|p| p["aud"] = json!(["aside-cloud-vault"])), T0), "capability refused: audience");
    // Claim types and values.
    assert!(reason(&with(&|p| p["iat"] = json!(now_s as f64 + 0.5)), T0).contains("iat"));
    assert!(reason(&with(&|p| p["exp"] = json!((now_s + 100).to_string())), T0).contains("exp"));
    assert!(reason(&with(&|p| p["jti"] = json!("short")), T0).contains("jti"));
    // Scope is required and known.
    for bad in [json!("admin"), json!(7), json!(["cloud-vault"]), Value::Null, json!("Cloud-Vault")] {
        assert_eq!(reason(&with(&|p| p["scope"] = bad.clone()), T0), "capability refused: scope", "{bad}");
    }
    let scopeless = with(&|p| {
        p.as_object_mut().unwrap().remove("scope");
    });
    assert_eq!(reason(&scopeless, T0), "capability refused: scope");
    // Missing or not a string.
    let dev = AuthKeys::dev().capability;
    assert_eq!(auth::verify_capability(&dev, None, USER, "reveal", T0).unwrap_err().message, "capability refused: missing");
    assert_eq!(auth::verify_capability(&dev, Some(&json!(7)), USER, "reveal", T0).unwrap_err().message, "capability refused: not a string");
}

#[test]
fn capability_scope_binds_methods() {
    let now_s = T0 / 1000;
    let table: [(&str, &[&str]); 4] = [
        ("cloud-vault", &["overview", "reveal", "totp", "passkeySign", "onceReveal"]),
        ("account", &["overview", "secretFetch", "sealCookies", "itemWrite", "onceSecretFetch", "closeOnce"]),
        ("cloud-agent", &["cookies", "sealCookies", "profileKey"]),
        ("connect", &["connectorConnect", "connectorForward"]),
    ];
    assert_eq!(auth::SCOPE_METHODS, table, "the design's §5 table");
    for (scope, allowed) in table {
        let token = auth::mint_capability(&devkeys::capability_key(), USER, now_s, now_s + 300, &[6; 16], scope);
        for m in auth::CAPABILITY_METHODS {
            let r = verify_for(m, &token, T0);
            if allowed.contains(&m) {
                assert_eq!(r.unwrap().scope, scope);
            } else {
                assert_eq!(r.unwrap_err().message, "capability refused: scope", "{scope} must not allow {m}");
            }
        }
    }
}

#[test]
fn capability_header_must_be_exact() {
    let now_s = T0 / 1000;
    let k = devkeys::capability_key();
    let p = claims(now_s);
    let header_refused = "capability refused: header must be exactly alg EdDSA, typ JWT, kid";
    for h in [
        json!({"alg": "HS256", "typ": "JWT", "kid": cap_kid()}),
        json!({"alg": "none", "typ": "JWT", "kid": cap_kid()}),
        json!({"alg": "ES256", "typ": "JWT", "kid": cap_kid()}),
        json!({"alg": "EdDSA", "typ": "jwt", "kid": cap_kid()}),
        json!({"alg": "EdDSA", "kid": cap_kid()}),
        json!({"alg": "EdDSA", "typ": "JWT"}),
        json!({"alg": "EdDSA", "typ": "JWT", "kid": cap_kid(), "crit": ["exp"]}),
        json!({"alg": "EdDSA", "typ": "JWT", "kid": cap_kid(), "jku": "https://evil.example/jwks"}),
        json!({"alg": "EdDSA", "typ": "JWT", "kid": cap_kid(), "jwk": {"kty": "OKP"}}),
        json!({"alg": "EdDSA", "typ": "JWT", "kid": cap_kid(), "x5u": "https://evil.example/x"}),
        json!({"alg": "EdDSA", "typ": "JWT", "kid": 1}),
    ] {
        assert_eq!(reason(&forge(&h, &p, &k), T0), header_refused, "{h}");
    }
    // A duplicate member (serde_json alone would keep the last one).
    let dup = format!(r#"{{"alg":"HS256","alg":"EdDSA","typ":"JWT","kid":"{}"}}"#, cap_kid());
    let input = format!("{}.{}", b64::encode(dup.as_bytes()), enc(&p));
    let token = format!("{input}.{}", b64::encode(k.sign(input.as_bytes()).to_bytes()));
    assert_eq!(reason(&token, T0), "capability refused: malformed header");
    // Unknown kid; a kid of a key we hold but in the wrong set (the caller key).
    let stranger = SigningKey::from_bytes(&[9u8; 32]);
    let h = json!({"alg": "EdDSA", "typ": "JWT", "kid": auth::key_id(&stranger.verifying_key().to_bytes())});
    assert_eq!(reason(&forge(&h, &p, &stranger), T0), "capability refused: unknown key");
    let caller = devkeys::caller_key("api");
    let h = json!({"alg": "EdDSA", "typ": "JWT", "kid": auth::key_id(&caller.verifying_key().to_bytes())});
    assert_eq!(reason(&forge(&h, &p, &caller), T0), "capability refused: unknown key");
    // The right kid with someone else's signature.
    assert_eq!(reason(&forge(&good_header(), &p, &stranger), T0), "capability refused: bad signature");
    // Structure: segment count, padding, standard base64, oversized segments.
    let ok = forge(&good_header(), &p, &k);
    let parts: Vec<&str> = ok.split('.').collect();
    for t in [
        format!("{}.{}", parts[0], parts[1]),
        format!("{ok}.x"),
        format!("{}.{}.{}=", parts[0], parts[1], parts[2]),
        format!("{}..{}", parts[0], parts[2]),
        format!("{}.{}.{}", parts[0], "A".repeat(4097), parts[2]),
    ] {
        assert_eq!(reason(&t, T0), "capability refused: malformed", "{t}");
    }
    // Payload changed after signing.
    let mut tampered = claims(now_s);
    tampered["sub"] = json!("operator-made-user-0002");
    let t = format!("{}.{}.{}", parts[0], enc(&tampered), parts[2]);
    assert_eq!(reason(&t, T0), "capability refused: bad signature");
}

#[tokio::test]
async fn release_methods_need_a_capability_for_the_body_user_and_log_it() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let ch = signed_call(&node, "challenge", json!({"userId": USER, "deviceNonce": b64::encode([7u8; 16])})).await.unwrap()["challenge"].clone();
    signed_call(&node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = signed_call(&node, "challenge", json!({"userId": USER, "deviceNonce": b64::encode([7u8; 16])})).await.unwrap()["challenge"].clone();
    let lease = dev.lease(&ch, "lease-1", "chain-1", T0 + 7 * types::DAY_MS, default_policy(VAULT));
    signed_call(&node, "grant", json!({"userId": USER, "lease": lease})).await.unwrap();
    let (row, access) = dev.item("item-1", VAULT, "001", json!({"title": "Example", "urls": [{"url": "https://example.com"}],
        "loginFields": [{"id": "p", "designation": "password", "fieldType": "password", "value": "hunter2"}], "sections": [], "passkeys": []}));
    let reveal = |cap: Value| json!({"session": "cap-1", "capability": cap, "userId": USER, "itemRow": row, "accessRow": access,
        "field": "password", "origin": "https://example.com"});

    // No capability, and one for another user (the DB-dump attacker with the caller key still gets nothing).
    capability_refusal(signed_call(&node, "reveal", reveal(Value::Null)).await);
    let theirs = dev_capability("operator-made-user-0002", w.now());
    assert_eq!(capability_refusal(signed_call(&node, "reveal", reveal(json!(theirs))).await), "capability refused: for another user");
    for m in auth::CAPABILITY_METHODS {
        capability_refusal(signed_call(&node, m, json!({"userId": USER, "capability": theirs})).await);
    }

    // The user's own: released, and the log entry records the capability's jti and scope next to the session.
    let jti = [5u8; 16];
    let now_s = w.now() / 1000;
    let mine = auth::mint_capability(&devkeys::capability_key(), USER, now_s, now_s + 3600, &jti, "cloud-vault");
    assert_eq!(signed_call(&node, "reveal", reveal(json!(mine))).await.unwrap()["value"], "hunter2");
    let keys_ = w.store.keys("log", &types::log_prefix(USER));
    let entry: Value = serde_json::from_slice(&w.store.first("log", keys_.last().unwrap()).unwrap()).unwrap();
    assert_eq!(entry["type"], "use");
    let sealed = b64::decode(entry["body"].as_str().unwrap()).unwrap();
    let body: Value =
        serde_json::from_slice(&keys::hpke_open(&keys::log_secret(&dev.root).to_bytes(), keys::HPKE_INFO_LOG, &[], &sealed).unwrap()).unwrap();
    assert_eq!(body["session"], "cap-1");
    assert_eq!(body["capability"], json!({"jti": b64::encode(jti), "scope": "cloud-vault"}));
    assert!(!body.to_string().contains(&mine), "the token itself is not logged");

    // profileKey needs both the signature and the capability; readLog only the signature.
    let pk = serde_json::to_vec(&json!({"userId": USER})).unwrap();
    refused_unauthenticated(node.call("profileKey", &CallHeaders::default(), &pk).await);
    capability_refusal(node.call("profileKey", &sign("profileKey", &pk, w.now()), &pk).await);
    assert!(signed_call(&node, "profileKey", json!({"userId": USER})).await.is_ok());
    assert!(signed_call(&node, "readLog", json!({"userId": USER})).await.is_ok());

    // The user's own capability with a scope that does not allow the method: the extension's 1 h cloud-vault
    // capability cannot fetch the profile key, nor the cloud agent's reveal a password.
    let cv = dev_capability_scoped(USER, w.now(), "cloud-vault");
    let r = signed_call(&node, "profileKey", json!({"userId": USER, "capability": cv})).await;
    assert_eq!(capability_refusal(r), "capability refused: scope");
    let agent = dev_capability_scoped(USER, w.now(), "cloud-agent");
    assert_eq!(capability_refusal(signed_call(&node, "reveal", reveal(json!(agent))).await), "capability refused: scope");
    assert!(signed_call(&node, "profileKey", json!({"userId": USER, "capability": agent})).await.is_ok());
}

// ── Compiled-in keys ─────────────────────────────────────────────────────────

fn hexs(keys: &[[u8; 32]]) -> Vec<String> {
    keys.iter().map(|k| cave_core::traits::hex(k)).collect()
}

#[test]
fn production_keys_refuse_missing_services_and_dev_keys() {
    let pk = |b: u8| SigningKey::from_bytes(&[b; 32]).verifying_key().to_bytes();
    let (api, vault, agent, cap) = (pk(21), pk(23), pk(24), pk(22));
    let callers = |c: &[(&str, [u8; 32])]| -> Value {
        c.iter().map(|(s, p)| json!({"service": s, "public": cave_core::traits::hex(p)})).collect()
    };
    let file = |c: &[(&str, [u8; 32])], k: &[[u8; 32]]| json!({"callers": callers(c), "capabilityKeys": hexs(k)}).to_string();
    let all = [("api", api), ("cloud-vault", vault), ("cloud-agent", agent)];
    let ok = AuthKeys::production(file(&all, &[cap]).as_bytes()).unwrap();
    assert_eq!((ok.caller.len(), ok.capability.len(), ok.has_dev_key()), (3, 1, false));
    // Each key carries its service's allowlist, and print-keys shows it.
    let d = ok.describe();
    assert_eq!(d["callers"][1]["service"], "cloud-vault");
    assert_eq!(d["callers"][1]["methods"], json!(auth::service_methods("cloud-vault").unwrap()));
    assert_eq!(d["callers"][1]["kid"], auth::key_id(&vault));
    // Rotation: a second key for one service.
    let rotated = [all[0], all[1], all[2], ("cloud-vault", pk(25))];
    assert_eq!(AuthKeys::production(file(&rotated, &[cap]).as_bytes()).unwrap().caller.len(), 4);
    // Exercise the empty bootstrap file independently of the populated release configuration.
    let empty = file(&[], &[]);
    let parsed = AuthKeys::parse(empty.as_bytes()).unwrap();
    assert!(parsed.caller.is_empty() && parsed.capability.is_empty());
    assert!(AuthKeys::production(empty.as_bytes()).unwrap_err().message.contains("refusing to boot"));
    let shipped = AuthKeys::production(include_bytes!("../../../deploy/cave-keys.json")).unwrap();
    assert!(!shipped.has_dev_key() && !shipped.capability.is_empty());
    for (service, methods) in auth::SERVICE_METHODS {
        assert!(shipped.caller.services().contains(&service));
        for key in shipped.caller.keys().iter().filter(|key| key.service == service) {
            assert_eq!(key.methods, methods);
        }
    }
    assert!(AuthKeys::production(file(&all, &[]).as_bytes()).is_err());
    // Every service needs a key.
    for missing in 0..3 {
        let some: Vec<_> = all.iter().enumerate().filter(|(i, _)| *i != missing).map(|(_, c)| *c).collect();
        let e = AuthKeys::production(file(&some, &[cap]).as_bytes()).unwrap_err();
        assert!(e.message.contains(all[missing].0) && e.message.contains("refusing to boot"), "{}", e.message);
    }
    // A dev key in either list, even next to real ones; the retired single dev caller key too.
    let dev_cap = devkeys::public(devkeys::CAPABILITY_LABEL);
    let retired = devkeys::public(devkeys::RETIRED_CALLER_LABEL);
    for (c, k) in [
        (vec![all[0], all[1], all[2], ("cloud-agent", devkeys::caller_public("cloud-agent"))], vec![cap]),
        (vec![all[0], all[1], all[2], ("api", retired)], vec![cap]),
        (all.to_vec(), vec![dev_cap]),
        (vec![all[0], all[1], ("cloud-agent", dev_cap)], vec![cap]),
    ] {
        let e = AuthKeys::production(file(&c, &k).as_bytes()).unwrap_err();
        assert_eq!(e.code, Code::Forbidden);
        assert!(e.message.contains("dev"), "{}", e.message);
    }
    // One key may not be both a caller key and a capability key.
    assert!(AuthKeys::parse(file(&all, &[vault]).as_bytes()).unwrap_err().message.contains("both"));
    // Strict file shape, duplicate members at any depth included.
    let h = |p: &[u8; 32]| cave_core::traits::hex(p);
    let entry = |service: &str, public: &str| format!(r#"{{"service": "{service}", "public": "{public}"}}"#);
    let with = |callers: String| format!(r#"{{"callers": [{callers}], "capabilityKeys": ["{}"]}}"#, h(&cap));
    for bad in [
        r#"{"callers": [], "capabilityKeys": [], "note": "x"}"#.to_string(),
        r#"{"callers": []}"#.to_string(),
        r#"{"callerKeys": [], "capabilityKeys": []}"#.to_string(),
        r#"{"callers": [], "callers": [], "capabilityKeys": []}"#.to_string(),
        with(entry("api", &h(&api).to_uppercase())),
        with(entry("admin", &h(&api))),
        with(format!("{}, {}", entry("api", &h(&api)), entry("cloud-vault", &h(&api)))),
        with(format!(r#"{{"service": "api", "public": "{}", "methods": ["reveal"]}}"#, h(&api))),
        with(format!(r#"{{"service": "api", "service": "cloud-vault", "public": "{}"}}"#, h(&api))),
        with(format!(r#""{}""#, h(&api))),
        with(entry("api", &"00".repeat(32))),
    ] {
        assert!(AuthKeys::parse(bad.as_bytes()).is_err(), "{bad}");
    }
    // KeySet and CallerSet refuse small-order points outright.
    assert!(KeySet::new(&[[0u8; 32]]).is_err());
    assert!(auth::CallerSet::new(&[("api", [0u8; 32])]).is_err());
}

#[test]
fn staging_keys_are_the_dev_keys_plus_a_complete_staging_file() {
    let pk = |b: u8| SigningKey::from_bytes(&[b; 32]).verifying_key().to_bytes();
    let h = |p: &[u8; 32]| cave_core::traits::hex(p);
    let file = |c: &[(&str, [u8; 32])], k: &[[u8; 32]]| {
        let callers: Vec<Value> = c.iter().map(|(s, p)| json!({"service": s, "public": h(p)})).collect();
        json!({"callers": callers, "capabilityKeys": hexs(k)}).to_string()
    };
    let all = [("api", pk(31)), ("cloud-vault", pk(32)), ("cloud-agent", pk(33))];
    let keys = AuthKeys::staging(file(&all, &[pk(34)]).as_bytes()).unwrap();
    assert_eq!((keys.caller.len(), keys.capability.len()), (6, 2));
    assert!(keys.has_dev_key());
    // Each staging key keeps its service's allowlist; the dev keys stay.
    assert_eq!(keys.caller.get(&auth::key_id(&pk(32))).unwrap().service, "cloud-vault");
    assert!(keys.caller.get(&auth::key_id(&devkeys::caller_public("api"))).is_some());
    // Incomplete, or listing a dev key: refused.
    assert!(AuthKeys::staging(file(&all[..2], &[pk(34)]).as_bytes()).is_err());
    assert!(AuthKeys::staging(file(&all, &[]).as_bytes()).is_err());
    let with_dev = [all[0], all[1], ("cloud-agent", devkeys::caller_public("cloud-agent"))];
    assert!(AuthKeys::staging(file(&with_dev, &[pk(34)]).as_bytes()).unwrap_err().message.contains("dev"));
    // The committed staging file is complete and not dev.
    let shipped = include_bytes!("../../../deploy/cave-keys-staging.json");
    let parsed = AuthKeys::parse(shipped).unwrap();
    assert!(parsed.caller.len() >= 3 && !parsed.capability.is_empty() && !parsed.has_dev_key());
    assert!(AuthKeys::staging(shipped).is_ok());
    assert!(parsed.shares_key_with(&AuthKeys::staging(shipped).unwrap()));
    assert!(!parsed.shares_key_with(&AuthKeys::dev()));
}

#[tokio::test]
async fn a_caller_key_is_refused_outside_its_services_methods() {
    let w = World::new();
    let node = w.node().await;
    let body = challenge_body();
    // cloud-vault's key signs a device method: refused before the body is read, and by the full check.
    let h = auth::sign_call(&devkeys::caller_key("cloud-vault"), "challenge", &body, w.now(), &keys::random::<16>());
    let r = node.precheck("challenge", &h).unwrap_err();
    assert_eq!((r.reason, r.error.message.as_str()), ("method not allowed for this caller key", auth::NOT_ALLOWED));
    let e = node.call("challenge", &h, &body).await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), (Code::Forbidden, auth::NOT_ALLOWED));
    // The api's key, same body: accepted.
    let ok = auth::sign_call(&devkeys::caller_key("api"), "challenge", &body, w.now(), &keys::random::<16>());
    node.call("challenge", &ok, &body).await.unwrap();
    // A release method from the api's key with a valid capability: refused by the allowlist, not the capability.
    let reveal = with_capability("reveal", json!({"userId": USER, "session": "s"}), w.now());
    let reveal = serde_json::to_vec(&reveal).unwrap();
    let h = auth::sign_call(&devkeys::caller_key("api"), "reveal", &reveal, w.now(), &keys::random::<16>());
    assert_eq!(node.call("reveal", &h, &reveal).await.unwrap_err().message, auth::NOT_ALLOWED);
}

// ── Shared fixtures ──────────────────────────────────────────────────────────

/// The fixed inputs of `caller-v1.json`.
fn caller_vector() -> Value {
    let key = devkeys::caller_key("api");
    let body = r#"{"userId":"7f9c2ba4-e88f-4d2a-9b6f-000000000001","deviceNonce":"BwcHBwcHBwcHBwcHBwcHBw"}"#;
    let nonce: [u8; 16] = std::array::from_fn(|i| i as u8);
    let ts = T0;
    let h = auth::sign_call(&key, "challenge", body.as_bytes(), ts, &nonce);
    let kid = h.key.clone().unwrap();
    json!({
        "description": "One signed CAVE call (aside.cave.call.v1) with the public dev caller key of the api service, and every service's dev caller key with the methods it may sign (auth::SERVICE_METHODS). Ed25519 is deterministic: signing `message` with the seed gives exactly `headers.x-cave-sig`.",
        "service": "api",
        "keyLabel": devkeys::caller_label("api"),
        "seed": b64::encode(devkeys::seed(&devkeys::caller_label("api"))),
        "public": cave_core::traits::hex(&key.verifying_key().to_bytes()),
        "method": "challenge",
        "body": body,
        "bodySha256": cave_core::traits::hex(&keys::sha256(body.as_bytes())),
        "nonceBytes": cave_core::traits::hex(&nonce),
        "message": auth::call_message("challenge", body.as_bytes(), &ts.to_string(), h.nonce.as_deref().unwrap(), &kid),
        "headers": {
            "x-cave-key": kid,
            "x-cave-ts": h.ts,
            "x-cave-nonce": h.nonce,
            "x-cave-sig": h.sig,
        },
        "enclaveNowMs": ts + 30_000,
        "devCallers": auth::SERVICE_METHODS.iter().map(|(service, methods)| json!({
            "service": service,
            "keyLabel": devkeys::caller_label(service),
            "public": cave_core::traits::hex(&devkeys::caller_public(service)),
            "kid": auth::key_id(&devkeys::caller_public(service)),
            "methods": methods,
        })).collect::<Vec<_>>(),
    })
}

/// The fixed inputs of `capability-v1.json`.
fn capability_vector() -> Value {
    let key = devkeys::capability_key();
    let iat = T0 / 1000;
    let exp = iat + 3600;
    let jti: [u8; 16] = std::array::from_fn(|i| 0xa0 + i as u8);
    let token = auth::mint_capability(&key, USER, iat, exp, &jti, "cloud-vault");
    let parts: Vec<&str> = token.split('.').collect();
    let text = |p: &str| String::from_utf8(b64::decode(p).unwrap()).unwrap();
    json!({
        "description": "One user capability (compact EdDSA JWT) minted with the public dev capability key. Header and payload are compact JSON in exactly this member order; Ed25519 is deterministic, so the same inputs give exactly `token`.",
        "keyLabel": devkeys::CAPABILITY_LABEL,
        "seed": b64::encode(devkeys::seed(devkeys::CAPABILITY_LABEL)),
        "public": cave_core::traits::hex(&key.verifying_key().to_bytes()),
        "kid": auth::key_id(&key.verifying_key().to_bytes()),
        "iss": auth::CAPABILITY_ISSUER,
        "aud": auth::CAPABILITY_AUDIENCE,
        "sub": USER,
        "iat": iat,
        "exp": exp,
        "jti": b64::encode(jti),
        "scope": "cloud-vault",
        "headerJson": text(parts[0]),
        "payloadJson": text(parts[1]),
        "token": token,
        "enclaveNowMs": T0 + 1_800_000,
    })
}

fn read_fixture(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("fixture file")).expect("fixture JSON")
}

#[test]
fn caller_fixture_verifies_and_is_reproduced() {
    let f = read_fixture(CALLER_FIXTURE);
    assert_eq!(f, caller_vector(), "caller-v1.json no longer matches the signer");
    let s = |k: &str| f["headers"][k].as_str().map(str::to_string);
    let h = CallHeaders { key: s("x-cave-key"), ts: s("x-cave-ts"), nonce: s("x-cave-nonce"), sig: s("x-cave-sig") };
    let body = f["body"].as_str().unwrap().as_bytes();
    let now = f["enclaveNowMs"].as_u64().unwrap();
    let mut cache = auth::NonceCache::default();
    let who = auth::verify_call(&AuthKeys::dev().caller, &mut cache, "challenge", &h, body, now).unwrap();
    assert_eq!((Some(who.kid), who.service), (s("x-cave-key"), "api"));
    assert_eq!(auth::verify_call(&AuthKeys::dev().caller, &mut cache, "challenge", &h, body, now).unwrap_err().reason, "replayed nonce");
    // The seed in the fixture is the one the label derives, in CAVE_CALLER_KEY's encoding.
    assert_eq!(b64::decode_n::<32>(f["seed"].as_str().unwrap()).unwrap(), keys::sha256(devkeys::caller_label("api").as_bytes()));
}

#[test]
fn capability_fixture_verifies_at_its_time_and_is_reproduced() {
    let f = read_fixture(CAPABILITY_FIXTURE);
    assert_eq!(f, capability_vector(), "capability-v1.json no longer matches the minter");
    let token = f["token"].as_str().unwrap();
    let now = f["enclaveNowMs"].as_u64().unwrap();
    // Its scope is cloud-vault: valid for the extension's methods, refused for the others.
    let c = auth::verify_capability(&AuthKeys::dev().capability, Some(&f["token"]), USER, "reveal", now).unwrap();
    assert_eq!((c.jti.as_str(), c.scope.as_str(), c.iat, c.exp), (f["jti"].as_str().unwrap(), "cloud-vault", f["iat"].as_u64().unwrap(), f["exp"].as_u64().unwrap()));
    for m in auth::CAPABILITY_METHODS {
        let r = auth::verify_capability(&AuthKeys::dev().capability, Some(&f["token"]), USER, m, now);
        assert_eq!(r.is_ok(), auth::scope_allows("cloud-vault", m), "{m}");
    }
    // Same bytes as minting from the fixture's fields.
    let jti = b64::decode_n::<16>(f["jti"].as_str().unwrap()).unwrap();
    let again = auth::mint_capability(&devkeys::capability_key(), USER, c.iat, c.exp, &jti, "cloud-vault");
    assert_eq!(again, token);
    assert_eq!(format!("{}.{}", b64::encode(f["headerJson"].as_str().unwrap()), b64::encode(f["payloadJson"].as_str().unwrap())), token.rsplit_once('.').unwrap().0);
    // Outside its window it is refused.
    assert!(auth::verify_capability(&AuthKeys::dev().capability, Some(&f["token"]), USER, "reveal", c.exp * 1000).is_err());
}

#[test]
#[ignore]
fn write_fixtures() {
    if std::env::var_os("CAVE_WRITE_FIXTURES").is_none() {
        return;
    }
    for (path, v) in [(CALLER_FIXTURE, caller_vector()), (CAPABILITY_FIXTURE, capability_vector())] {
        std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
}
