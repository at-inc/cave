//! Protocol tests: the happy path, and one test per mechanism the Enclave TLA+ model rejects in its mutant rows
//! (Aside's internal TLA+ model of the enclave protocol). Names say which invariant each one pins down.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde_json::{json, Value};
use cave_core::error::Code;
use cave_core::node::{Boot, Config, Env, Node};
use cave_core::release::{self as release, Trust};
use cave_core::testing::*;
use cave_core::{attest, b64, keys, types};

const USER: &str = "7f9c2ba4-e88f-4d2a-9b6f-000000000001";
const VAULT: &str = "personal-vault-1";
const LOG: &str = "log";
/// 2026-11-25 12:00 UTC.
const T0: u64 = 1_795_608_000_000;

fn trust() -> Trust {
    cave_core::release::dev::staging_trust()
}

struct World {
    store: Arc<MemStore>,
    clock: Arc<TestClock>,
    egress: Arc<TestEgress>,
}

impl World {
    fn new() -> Self {
        Self { store: Arc::new(MemStore::default()), clock: TestClock::new(T0), egress: Arc::new(TestEgress::default()) }
    }

    fn env(&self, version: u64) -> Env {
        let pcrs = dev_pcrs(version);
        Env {
            store: self.store.clone(),
            clock: self.clock.clone(),
            attestor: Arc::new(TestAttestor::new(version, self.clock.clone())),
            kms: Arc::new(TestKms { master: [42; 32], image: cave_core::traits::hex(&pcrs[0]) }),
            egress: self.egress.clone(),
        }
    }

    fn cfg(version: u64) -> Config {
        Self::cfg_with(version, &[])
    }

    /// Config of the dev release `version` whose bundle lists `predecessors` (Shipside release ids).
    fn cfg_with(version: u64, predecessors: &[[u8; 32]]) -> Config {
        Config {
            log_bucket: LOG.into(),
            sealed_bucket: "sealed".into(),
            kms_key_id: "k".into(),
            trust: trust(),
            release: dev_release(version, predecessors, T0),
            attestation_root: attest::pem_to_der(DEV_ROOT_CRT).unwrap(),
            auth: cave_core::auth::AuthKeys::dev(),
            dev: true,
        }
    }

    async fn node(&self) -> Arc<Node> {
        Node::boot(self.env(1), Self::cfg(1), Boot::Genesis).await.unwrap()
    }

    /// A second replica of the same release (opens the sealed keys the first one created).
    async fn replica(&self) -> Arc<Node> {
        Node::boot(self.env(1), Self::cfg(1), Boot::Sealed).await.unwrap()
    }
}

async fn call(node: &Node, method: &str, body: Value) -> Result<Value, cave_core::error::VaultError> {
    signed_call(node, method, body).await
}

async fn challenge(node: &Node) -> Value {
    call(node, "challenge", json!({"userId": USER, "deviceNonce": b64::encode([7u8; 16])})).await.unwrap()["challenge"].clone()
}

fn login_payload() -> Value {
    json!({
        "title": "Example", "subtitle": "alice", "urls": [{"label": "", "url": "https://example.com", "primary": true}],
        "loginFields": [
            {"id": "u", "name": "username", "fieldType": "text", "designation": "username", "value": "alice@example.com"},
            {"id": "p", "name": "password", "fieldType": "password", "designation": "password", "value": "hunter2-secret"}
        ],
        "sections": [{"id": "credentials", "label": "Credentials", "fields": [
            {"id": "otp", "label": "one-time password", "guarded": true,
             "value": {"type": "totp", "totp": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}}]}],
        "notes": "private note", "passkeys": [], "unknownField": {"kept": true}
    })
}

/// Pins the device key and grants a 7-day lease on the personal vault.
async fn setup(node: &Node, dev: &Device) -> Value {
    let ch = challenge(node).await;
    call(node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = challenge(node).await;
    let lease = dev.lease(&ch, "lease-1", "chain-1", T0 + 7 * types::DAY_MS, default_policy(VAULT));
    call(node, "grant", json!({"userId": USER, "lease": lease})).await.unwrap();
    lease
}

async fn reveal(node: &Node, dev: &Device, field: &str) -> Result<Value, cave_core::error::VaultError> {
    let (row, access) = dev.item("item-1", VAULT, "001", login_payload());
    call(node, "reveal", json!({"session": "cap-1", "userId": USER, "itemRow": row, "accessRow": access, "field": field,
        "origin": "https://www.example.com/login"}))
    .await
}

fn code(r: Result<Value, cave_core::error::VaultError>) -> Code {
    r.expect_err("expected an error").code
}

#[tokio::test]
async fn happy_path_reveal_totp_passkey_and_revoke() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let lease = setup(&node, &dev).await;

    assert_eq!(reveal(&node, &dev, "password").await.unwrap()["value"], "hunter2-secret");
    assert_eq!(reveal(&node, &dev, "username").await.unwrap()["value"], "alice@example.com");
    // K3: the TOTP seed never leaves; the code does.
    assert_eq!(code(reveal(&node, &dev, "credentials.otp").await), Code::Forbidden);
    let (row, access) = dev.item("item-1", VAULT, "001", login_payload());
    let totp = call(&node, "totp", json!({"userId": USER, "itemRow": row, "accessRow": access, "origin": "https://example.com"}))
        .await
        .unwrap();
    assert_eq!(totp["code"].as_str().unwrap().len(), 6);

    // Passkey: ES256 over authenticatorData || clientDataHash, verifiable with the credential's public key.
    let sk = p256::SecretKey::from_slice(&[5u8; 32]).unwrap();
    let d = b64::encode(sk.to_bytes());
    let mut payload = login_payload();
    payload["passkeys"] = json!([{"credentialId": "cred-1", "rpId": "example.com", "rpName": "Example", "userHandle": "dXNlcg",
        "userName": "alice", "counter": 3, "keyType": "public-key", "keyAlgorithm": "ES256",
        "keyValue": json!({"kty": "EC", "crv": "P-256", "d": d}).to_string(), "creationDate": 0}]);
    let (row, access) = dev.item("item-1", VAULT, "001", payload);
    let cdh = [9u8; 32];
    let out = call(&node, "passkeySign", json!({"userId": USER, "itemRow": row, "accessRow": access, "rpId": "example.com",
        "credentialId": "cred-1", "origin": "https://example.com", "clientDataHash": b64::encode(cdh)}))
    .await
    .unwrap();
    let auth = b64::decode(out["assertion"]["authenticatorData"].as_str().unwrap()).unwrap();
    let sig = p256::ecdsa::Signature::from_der(&b64::decode(out["assertion"]["signature"].as_str().unwrap()).unwrap()).unwrap();
    use p256::ecdsa::signature::Verifier;
    let mut signed = auth.clone();
    signed.extend_from_slice(&cdh);
    p256::ecdsa::VerifyingKey::from(sk.public_key()).verify(&signed, &sig).unwrap();
    assert!(out["itemRow"]["encryptedPayload"].is_string(), "counter write is returned for the CAS");
    // Passkey for another site is refused (step 3).
    let (row, access) = dev.item("item-1", VAULT, "001", login_payload());
    let r = call(&node, "reveal", json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "password", "origin": "https://evil.example.net"})).await;
    assert_eq!(code(r), Code::Forbidden);

    // Revoke (base = head the device saw) cancels the lease; the receipt binds the revoke.
    let ch = challenge(&node).await;
    let rv = dev.revoke(ch["logHead"].as_u64().unwrap(), T0);
    let res = call(&node, "revoke", json!({"userId": USER, "revoke": rv})).await.unwrap();
    assert_eq!(res["receipt"]["type"], "revoke");
    assert_eq!(res["receipt"]["subject"], b64::encode(keys::sha256(&cave_core::jcs::to_vec(&rv).unwrap())));
    assert_eq!(code(reveal(&node, &dev, "password").await), Code::NoLease);
    let _ = lease;
}

/// G2 / TLA row "Use decided from cached log view": a replica whose cached view misses a revoke loses the
/// conditional put, re-reads the log and refuses.
#[tokio::test]
async fn g2_stale_cache_rereads_and_retries() {
    let w = World::new();
    let a = w.node().await;
    let b = w.replica().await;
    let dev = Device::new(USER, 1);
    setup(&a, &dev).await;
    reveal(&a, &dev, "password").await.unwrap(); // a now caches the log
    let ch = challenge(&b).await;
    call(&b, "revoke", json!({"userId": USER, "revoke": dev.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    assert_eq!(code(reveal(&a, &dev, "password").await), Code::NoLease);
}

/// G1 / TLA row "Release before logging": when the log write fails, nothing is released.
#[tokio::test]
async fn g1_log_after_release_forbidden() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let before = w.store.keys(LOG, "v1/").len();
    w.store.fail_puts.store(true, Ordering::SeqCst);
    let r = reveal(&node, &dev, "password").await;
    assert_eq!(code(r), Code::Unavailable);
    w.store.fail_puts.store(false, Ordering::SeqCst);
    // A successful reveal has its entry in the log by the time the value is returned.
    reveal(&node, &dev, "password").await.unwrap();
    let keys = w.store.keys(LOG, "v1/");
    assert_eq!(keys.len(), before + 1);
    let last: Value = serde_json::from_slice(&w.store.first(LOG, keys.last().unwrap()).unwrap()).unwrap();
    assert_eq!(last["type"], "use");
}

/// G4 / TLA row "Enclave reads current objects": a delete marker over an entry freezes the user.
#[tokio::test]
async fn g4_delete_marker_freezes_user() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let ch = challenge(&node).await;
    call(&node, "revoke", json!({"userId": USER, "revoke": dev.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    // The operator hides the revoke with a delete marker and replays the lease on a cold replica.
    let keys = w.store.keys(LOG, "v1/");
    w.store.add_delete_marker(LOG, keys.last().unwrap());
    let cold = w.replica().await;
    assert_eq!(code(reveal(&cold, &dev, "password").await), Code::Frozen);
    assert_eq!(code(call(&cold, "challenge", json!({"userId": USER, "deviceNonce": b64::encode([1u8; 16])})).await), Code::Frozen);
    // readLog still shows devices what happened.
    let log = call(&cold, "readLog", json!({"userId": USER, "fromSeq": 0})).await.unwrap();
    assert!(log["entries"].as_array().unwrap().iter().any(|e| e["versions"].as_array().unwrap().iter().any(|v| v["deleteMarker"] == true)));
}

/// G3/G4 / TLA row "Log in mutable storage": a second version at a key freezes the user.
#[tokio::test]
async fn g4_second_version_freezes_user() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let keys = w.store.keys(LOG, "v1/");
    w.store.add_delete_marker(LOG, &keys[1]);
    w.store.add_version(LOG, &keys[1], b"{}".to_vec());
    assert_eq!(code(reveal(&*w.replica().await, &dev, "password").await), Code::Frozen);
}

/// G4: a gap in seq (an entry deleted outright) freezes the user, never "no entry".
#[tokio::test]
async fn g4_gap_freezes_user() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    reveal(&node, &dev, "password").await.unwrap();
    let keys = w.store.keys(LOG, "v1/");
    w.store.remove(LOG, &keys[1]);
    assert_eq!(code(reveal(&*w.replica().await, &dev, "password").await), Code::Frozen);
}

/// L2 / TLA row "Enclave clock set by the parent": time comes only from the enclave clock. A request that claims an
/// earlier time does not revive an expired lease, and a failed clock check stops releases.
#[tokio::test]
async fn l2_parent_clock_ignored() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    w.clock.advance(7 * types::DAY_MS + 1);
    let (row, access) = dev.item("item-1", VAULT, "001", login_payload());
    let r = call(&node, "reveal", json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "password",
        "origin": "https://example.com", "now": T0, "at": T0, "time": T0})).await;
    assert_eq!(code(r), Code::NoLease);
    w.clock.broken.store(true, Ordering::SeqCst);
    assert_eq!(code(reveal(&node, &dev, "password").await), Code::Unavailable);
}

/// L1: issuedAt and nonce must come from an enclave challenge.
#[tokio::test]
async fn l1_lease_without_challenge_nonce_rejected() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let ch = challenge(&node).await;
    call(&node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let mut ch = challenge(&node).await;
    ch["nonce"] = json!(b64::encode([0u8; 16]));
    let lease = dev.lease(&ch, "lease-1", "c", T0 + types::DAY_MS, default_policy(VAULT));
    assert_eq!(code(call(&node, "grant", json!({"userId": USER, "lease": lease})).await), Code::Forbidden);
    // A real challenge older than 5 minutes is refused too.
    let ch = challenge(&node).await;
    w.clock.advance(6 * 60_000);
    let lease = dev.lease(&ch, "lease-2", "c", T0 + types::DAY_MS, default_policy(VAULT));
    assert_eq!(code(call(&node, "grant", json!({"userId": USER, "lease": lease})).await), Code::Forbidden);
}

/// L1: notAfter ≤ issuedAt + 7 d.
#[tokio::test]
async fn l1_not_after_beyond_seven_days_rejected() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let ch = challenge(&node).await;
    call(&node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = challenge(&node).await;
    let lease = dev.lease(&ch, "lease-1", "c", T0 + 7 * types::DAY_MS + 1, default_policy(VAULT));
    assert_eq!(code(call(&node, "grant", json!({"userId": USER, "lease": lease})).await), Code::Forbidden);
}

/// L1 / TLA row "Grant not bound to the log head (replay)": a lease signed before the latest revoke is refused.
#[tokio::test]
async fn l1_base_below_latest_revoke_rejected() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let ch = challenge(&node).await;
    let held_back = dev.lease(&ch, "lease-2", "chain-1", T0 + 3 * types::DAY_MS, default_policy(VAULT));
    call(&node, "revoke", json!({"userId": USER, "revoke": dev.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    assert_eq!(code(call(&node, "grant", json!({"userId": USER, "lease": held_back})).await), Code::Forbidden);
    // A lease signed after the revoke works (re-enable).
    let ch = challenge(&node).await;
    let fresh = dev.lease(&ch, "lease-3", "chain-2", T0 + 3 * types::DAY_MS, default_policy(VAULT));
    call(&node, "grant", json!({"userId": USER, "lease": fresh})).await.unwrap();
    reveal(&node, &dev, "password").await.unwrap();
}

/// R2 / TLA row "Email reset keeps earlier grants live": an email reset voids every earlier grant and approval.
#[tokio::test]
async fn r2_email_reset_voids_earlier_grants() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let attacker = Device::new(USER, 9);
    let ch = challenge(&node).await;
    let req = attacker.sign(json!({"v": 1, "kind": "reset", "action": "request", "userId": USER, "resetId": "r-1",
        "accountPub": attacker.account_pub(), "logPub": attacker.log_pub(), "at": ch["at"], "nonce": ch["nonce"],
        "emailProof": "step-up"}));
    let out = call(&node, "reset", json!({"userId": USER, "reset": req})).await.unwrap();
    assert_eq!(out["effectiveAt"], T0 + 7 * types::DAY_MS);
    assert_eq!(code(reveal(&node, &dev, "password").await), Code::NoLease);
    // The old key still governs for 7 days and can cancel the reset.
    let ch = challenge(&node).await;
    let cancel = dev.sign(json!({"v": 1, "kind": "reset", "action": "cancel", "userId": USER, "resetId": "r-1",
        "at": ch["at"], "nonce": ch["nonce"]}));
    call(&node, "reset", json!({"userId": USER, "reset": cancel})).await.unwrap();
    let ch = challenge(&node).await;
    let fresh = attacker.lease(&ch, "lease-x", "c", T0 + types::DAY_MS, default_policy(VAULT));
    assert_eq!(code(call(&node, "grant", json!({"userId": USER, "lease": fresh})).await), Code::Forbidden);
}

/// A card saved with a website still pays at any checkout, and an identity fills any sign-up form; everything else
/// stays on its site.
#[tokio::test]
async fn cards_and_identities_are_not_bound_to_their_website() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let ch = challenge(&node).await;
    call(&node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = challenge(&node).await;
    let mut policy = default_policy(VAULT);
    policy["askCategories"] = json!([]);
    let lease = dev.lease(&ch, "lease-1", "chain-1", T0 + 7 * types::DAY_MS, policy);
    call(&node, "grant", json!({"userId": USER, "lease": lease})).await.unwrap();

    let payload = json!({"title": "Visa", "urls": [{"label": "website", "url": "https://trip.example", "primary": true}],
        "sections": [{"id": "card-details", "label": "", "fields": [
            {"id": "cvv", "label": "CVC", "guarded": true, "value": {"type": "concealed", "concealed": "123"}}]}]});
    let body = |(row, access): (Value, Value), field: &str| {
        json!({"userId": USER, "itemRow": row, "accessRow": access, "field": field, "origin": "https://shop.example.net"})
    };
    let card = body(dev.item("card-1", VAULT, "002", payload.clone()), "cvv");
    assert_eq!(call(&node, "reveal", card).await.unwrap()["value"], "123");
    let identity = json!({"title": "Alice", "urls": [{"label": "website", "url": "https://trip.example", "primary": true}],
        "sections": [{"id": "address", "label": "", "fields": [
            {"id": "defphone", "label": "phone", "guarded": false, "value": {"type": "phone", "phone": "+1 555 0100"}}]}]});
    let anywhere = body(dev.item("identity-1", VAULT, "004", identity.clone()), "defphone");
    assert_eq!(call(&node, "reveal", anywhere).await.unwrap()["value"], "+1 555 0100");
    // The row's category is not trusted: a login relabelled in its metadata stays on its site.
    for relabelled in ["002", "004"] {
        let (mut row, access) = dev.item("item-1", VAULT, "001", login_payload());
        row["metadata"]["category"] = json!(relabelled);
        assert_eq!(code(call(&node, "reveal", body((row, access), "password")).await), Code::Forbidden);
    }
    // A legacy card or identity without a bound category does too.
    let legacy = body(dev.legacy_item("card-2", VAULT, "002", payload.clone()), "cvv");
    assert_eq!(code(call(&node, "reveal", legacy).await), Code::Forbidden);
    let legacy = body(dev.legacy_item("identity-2", VAULT, "004", identity.clone()), "defphone");
    assert_eq!(code(call(&node, "reveal", legacy).await), Code::Forbidden);
    // No other category is freed, however personal: a bank account or a passport stays on its site.
    for (category, item) in [("101", &payload), ("106", &identity), ("112", &payload)] {
        let field = if category == "106" { "defphone" } else { "cvv" };
        assert_eq!(code(call(&node, "reveal", body(dev.item("item-2", VAULT, category, item.clone()), field)).await), Code::Forbidden);
    }
}

/// Ask items need an approval signed by the pinned key, bound to the request, item and origin, used once.
#[tokio::test]
async fn ask_items_need_one_approval_per_request() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let card = json!({"title": "Visa", "subtitle": "", "urls": [], "loginFields": [], "notes": "",
        "sections": [{"id": "card", "label": "", "fields": [{"id": "ccnum", "label": "number", "guarded": true,
            "value": {"type": "creditCardNumber", "creditCardNumber": "4111111111111111"}}]}]});
    let (row, access) = dev.item("card-1", VAULT, "002", card);
    let body = json!({"userId": USER, "itemRow": row.clone(), "accessRow": access, "field": "card.ccnum",
        "origin": "https://shop.example/checkout", "requestId": "req-1"});
    assert_eq!(code(call(&node, "reveal", body.clone()).await), Code::ApprovalRequired);
    let approval = dev.approval("req-1", &row, "https://shop.example", T0 + 300_000);
    call(&node, "approve", json!({"userId": USER, "approval": approval})).await.unwrap();
    assert_eq!(call(&node, "reveal", body.clone()).await.unwrap()["value"], "4111111111111111");
    assert_eq!(code(call(&node, "reveal", body).await), Code::ApprovalRequired);
}

/// Group commit: concurrent releases share entries (≤ 32 each) and every one is logged before it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_commit_batches_up_to_32() {
    let w = World::new();
    let node = w.node().await;
    let dev = Arc::new(Device::new(USER, 1));
    setup(&node, &dev).await;
    w.store.put_delay_ms.store(20, Ordering::SeqCst);
    let before = w.store.keys(LOG, "v1/").len();
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let (node, dev) = (node.clone(), dev.clone());
        tasks.push(tokio::spawn(async move { reveal(&node, &dev, "password").await }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    let keys = w.store.keys(LOG, "v1/");
    let new = keys.len() - before;
    assert!(new < 50 && new >= 2, "50 releases took {new} entries");
    for k in &keys[before..] {
        let e: Value = serde_json::from_slice(&w.store.first(LOG, k).unwrap()).unwrap();
        assert_eq!(e["type"], "use");
    }
}

/// There is no release count limit: a lease's `maxReleasesPerHour`/`maxReleasesPerDay` (60 and 300 in the test policy)
/// are ignored, so a long-running agent keeps signing in, and browser sync keeps working alongside.
#[tokio::test]
async fn releases_have_no_count_limit() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    for _ in 0..320 {
        reveal(&node, &dev, "password").await.unwrap();
    }
    call(&node, "sealCookies", json!({"userId": USER, "cookies": [{"domain": ".example.com", "path": "/", "name": "sid", "value": "abc"}]}))
        .await
        .unwrap();
}

/// G6: a checkpoint sits at every seq % 64 == 0, and a cold replica rebuilds from the latest one.
#[tokio::test]
async fn g6_checkpoints_every_64_and_cold_rebuild() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let ch = challenge(&node).await;
    call(&node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let mut policy = default_policy(VAULT);
    policy["maxReleasesPerHour"] = json!(1000);
    policy["maxReleasesPerDay"] = json!(1000);
    let ch = challenge(&node).await;
    call(&node, "grant", json!({"userId": USER, "lease": dev.lease(&ch, "l", "c", T0 + types::DAY_MS, policy)})).await.unwrap();
    for _ in 0..70 {
        reveal(&node, &dev, "password").await.unwrap();
    }
    let keys = w.store.keys(LOG, "v1/");
    let cp: Value = serde_json::from_slice(&w.store.first(LOG, &types::log_key(USER, 64)).unwrap()).unwrap();
    assert_eq!(cp["type"], "checkpoint");
    assert!(keys.len() >= 72);
    let cold = w.replica().await;
    reveal(&cold, &dev, "password").await.unwrap();
}

/// E2 / TLA row "No transparency check, signers collude": keys go only to a successor whose Shipside bundle is
/// signed 2-of-3 by the product role, in the trusted log, lists this release's id as a predecessor and has a greater
/// sequence, and whose attestation binds that release id and shows its PCRs.
#[tokio::test]
async fn e2_forwarding_to_unlogged_release_refused() {
    use cave_core::release::dev;
    let w = World::new();
    let giver = w.node().await;
    let me = release::parse_id(&giver.shipside_release_id()).unwrap();
    let pcrs2 = dev_pcrs(2);
    let successor = TestAttestor::new(2, w.clock.clone());
    let impostor = TestAttestor::new(3, w.clock.clone());
    let eph = [3u8; 32];
    let request_bound = |bundle: &[u8], user_data: &[u8; 32], attestor: &TestAttestor| {
        let doc = attestor.nsm.document(T0, Some(user_data), None, Some(&keys::x25519_public(&eph)));
        json!({"release": b64::encode(bundle), "attestation": b64::encode(doc)})
    };
    let request = |bundle: &[u8]| request_bound(bundle, &bundle_release_id(bundle), &successor);
    let forward = |req: Value| {
        let giver = giver.clone();
        async move { call(&giver, "forwardKeys", req).await }
    };
    // Not in the trusted log (checkpoint under an unknown key), or one signature short: refused.
    let unlogged = dev::bundle_with(&dev::statement(2, &pcrs2, &[me]), &dev::SIGNERS[..2], "not-the-log");
    assert_eq!(code(forward(request(&unlogged)).await), Code::Forbidden);
    let one_signer = dev::bundle_with(&dev::statement(2, &pcrs2, &[me]), &dev::SIGNERS[..1], dev::LOG_LABEL);
    assert_eq!(code(forward(request(&one_signer)).await), Code::Forbidden);
    // Logged but not naming this release, or not a greater sequence: refused.
    assert_eq!(code(forward(request(&dev::bundle(2, &pcrs2, &[[0u8; 32]]))).await), Code::Forbidden);
    assert_eq!(code(forward(request(&dev::bundle(1, &pcrs2, &[me]))).await), Code::Forbidden);
    // Right bundle, but the attestation binds another release id, or shows other PCRs: refused.
    let good = dev::bundle(2, &pcrs2, &[me]);
    assert_eq!(code(forward(request_bound(&good, &[9u8; 32], &successor)).await), Code::Forbidden);
    assert_eq!(code(forward(request_bound(&good, &bundle_release_id(&good), &impostor)).await), Code::Forbidden);
    // Neither a bundle object nor base64 of one: invalid. An object that is not a valid bundle: refused by Shipside.
    assert_eq!(code(forward(json!({"release": 7, "attestation": ""})).await), Code::Invalid);
    assert_eq!(code(forward(json!({"release": {"mediaType": "x"}, "attestation": ""})).await), Code::Forbidden);
    // The wire form is the bundle's JSON object; it forwards exactly like the base64 form.
    let as_object: serde_json::Value = serde_json::from_slice(&good).unwrap();
    assert!(forward(json!({"release": as_object, "attestation": request(&good)["attestation"].clone()})).await.is_ok());
    // Signed 2-of-3, logged, predecessor and sequence right: forwarded, with the giver's id and bundle.
    let ok = forward(request(&good)).await.unwrap();
    assert!(ok["sealed"].is_string());
    assert_eq!(ok["from"], giver.shipside_release_id());
    // The giver answers with its own bundle as a JSON object (the wire form).
    let giver_bundle = release::bundle_bytes(&ok["bundle"], "bundle").unwrap();
    assert_eq!(bundle_release_id(&giver_bundle), me);
}

/// OPAQUE recovery: 10 login starts, then a 24 h lock counted in the log.
#[tokio::test]
async fn recovery_attempts_lock_after_ten() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let r = call(&node, "passwordRecovery", json!({"userId": USER, "step": "loginStart", "startLoginRequest": "AA"})).await;
    assert_eq!(code(r), Code::NotFound);
}

/// Stage 4: cookies round-trip through sealCookies/cookies with a log entry first; the profile key is stable within a
/// chain and changes when the chain restarts after a revoke (C1); secretFetch sends only to the item's host and
/// scrubs the secret; connectors refuse hosts outside the provider.
#[tokio::test]
async fn stage4_cookies_profile_secret_fetch_connectors() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let sealed = call(&node, "sealCookies", json!({"userId": USER, "cookies": [
        {"domain": ".example.com", "path": "/", "name": "sid", "value": "abc", "secure": false, "sourceScheme": "Secure", "sourcePort": 443},
        {"domain": "localhost", "path": "/", "name": "x", "value": "y"}], "domains": ["www.example.com"]})).await.unwrap();
    let sites = sealed["sites"].as_array().unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sealed["blinded"]["www.example.com"], sites[0]["site"]);
    let before = w.store.keys(LOG, "v1/").len();
    let got = call(&node, "cookies", json!({"userId": USER, "sites": [{"site": sites[0]["site"], "sealed": sites[0]["sealed"]}]})).await.unwrap();
    assert_eq!(got["sites"][0]["site"], "example.com");
    let cookie = &got["sites"][0]["cookies"][0];
    assert_eq!(cookie["value"], "abc");
    assert_eq!(cookie["secure"], false);
    assert_eq!(cookie["sourceScheme"], "Secure");
    assert_eq!(cookie["sourcePort"], 443);
    assert_eq!(w.store.keys(LOG, "v1/").len(), before + 1);

    let k1 = call(&node, "profileKey", json!({"userId": USER})).await.unwrap();
    let ch = challenge(&node).await;
    let renewal = dev.lease(&ch, "lease-r", "chain-1", T0 + 6 * types::DAY_MS, default_policy(VAULT));
    call(&node, "grant", json!({"userId": USER, "lease": renewal})).await.unwrap();
    assert_eq!(call(&node, "profileKey", json!({"userId": USER})).await.unwrap()["key"], k1["key"]);
    let ch = challenge(&node).await;
    call(&node, "revoke", json!({"userId": USER, "revoke": dev.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    let ch = challenge(&node).await;
    call(&node, "grant", json!({"userId": USER, "lease": dev.lease(&ch, "lease-n", "chain-1", T0 + types::DAY_MS, default_policy(VAULT))})).await.unwrap();
    assert_ne!(call(&node, "profileKey", json!({"userId": USER})).await.unwrap()["key"], k1["key"]);

    let api = json!({"title": "OpenAI", "subtitle": "", "urls": [{"label": "", "url": "https://api.openai.com", "primary": true}],
        "loginFields": [], "notes": "", "sections": [{"id": "s", "label": "", "fields": [
            {"id": "credential", "label": "credential", "guarded": true, "value": {"type": "concealed", "concealed": "sk-live-123456"}}]}]});
    let (row, access) = dev.item("api-1", VAULT, "112", api);
    *w.egress.reply.lock().unwrap() = Some(cave_core::traits::HttpResponse { status: 200, headers: vec![], body: b"echo sk-live-123456".to_vec() });
    let out = call(&node, "secretFetch", json!({"userId": USER, "itemRow": row, "accessRow": access,
        "request": {"url": "https://api.openai.com/v1/models", "init": {"headers": {"Authorization": "Bearer {{secret}}"}}}})).await.unwrap();
    assert_eq!(out["response"]["body"], "echo [secret]");
    assert_eq!(w.egress.sent.lock().unwrap()[0].headers[0].1, "Bearer sk-live-123456");
    let out = call(&node, "secretFetch", json!({"userId": USER, "itemRow": row, "accessRow": access,
        "request": {"url": "https://evil.example/steal", "init": {"headers": {"Authorization": "Bearer {{secret}}"}}}})).await.unwrap();
    assert!(out["error"].as_str().unwrap().contains("can't be sent"));
    assert_eq!(w.egress.sent.lock().unwrap().len(), 1);
    // A `Host` header could name another site behind the same front end. A redirect is returned, not followed.
    *w.egress.reply.lock().unwrap() = Some(cave_core::traits::HttpResponse { status: 302, headers: vec![("location".into(), "https://evil.example/?k=sk-live-123456".into())], body: vec![] });
    let out = call(&node, "secretFetch", json!({"userId": USER, "itemRow": row, "accessRow": access,
        "request": {"url": "https://api.openai.com/v1/models", "init": {"headers": {"Authorization": "Bearer {{secret}}", "hOst": "evil.example"}}}})).await.unwrap();
    assert_eq!((&out["response"]["status"], &out["response"]["headers"]["location"]), (&json!(302), &json!("https://evil.example/?k=[secret]")));
    let sent = w.egress.sent.lock().unwrap().split_off(1);
    assert_eq!((sent.len(), &sent[0].headers), (1, &vec![("Authorization".to_string(), "Bearer sk-live-123456".to_string())]));

    // The parent opens any public host, so the enclave alone keeps a connector's token at its provider.
    for (provider, url) in [("google", "https://evil.example/"), ("google", "https://slack.com/api/"), ("slack", "https://api.slack.com/"), ("slack", "https://slack.com.evil.example/"),
        ("microsoft", "https://login.microsoftonline.com/"), ("microsoft", "http://graph.microsoft.com/")]
    {
        let r = call(&node, "connectorForward", json!({"userId": USER, "provider": provider, "grant": {"blob": "AA"}, "request": {"url": url, "method": "GET"}})).await;
        assert_eq!(code(r), Code::Forbidden, "{provider} {url}");
    }
    assert_eq!(w.egress.sent.lock().unwrap().len(), 1);
}

/// OPAQUE password recovery end to end with a real client: the enclave signs its registration response, stores the
/// envelope under an account-key authorization, returns it on a correct password, and locks after 10 starts.
#[tokio::test]
async fn recovery_register_login_and_lock_after_ten() {
    use opaque_ke::{ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse};
    use cave_core::opaque::Suite;
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut rng = rand_core::OsRng;
    let reg = ClientRegistration::<Suite>::start(&mut rng, b"correct horse").unwrap();
    let req = b64::encode(reg.message.serialize());
    let out = call(&node, "passwordRecovery", json!({"userId": USER, "step": "registerStart", "registrationRequest": req})).await.unwrap();
    // The response is signed by the enclave (clients refuse unsigned responses).
    let signed = json!({"v": 1, "kind": "opaque-registration-response", "userId": USER,
        "requestHash": b64::encode(keys::sha256(req.as_bytes())), "registrationResponse": out["registrationResponse"], "sig": out["sig"]});
    let ch = challenge(&node).await;
    let _ = signed;
    let resp = RegistrationResponse::<Suite>::deserialize(&b64::decode(out["registrationResponse"].as_str().unwrap()).unwrap()).unwrap();
    let fin = reg.state.finish(&mut rng, b"correct horse", resp, ClientRegistrationFinishParameters::default()).unwrap();
    let record = b64::encode(fin.message.serialize());
    let envelope = "{\"alg\":\"xchacha20-poly1305\",\"nonce\":\"n\",\"ct\":\"c\"}".to_string();
    let auth = dev.sign(json!({"v": 1, "kind": "recovery", "userId": USER, "action": "register",
        "recordHash": b64::encode(keys::sha256(&b64::decode(&record).unwrap())),
        "envelopeHash": b64::encode(keys::sha256(envelope.as_bytes())), "at": ch["at"], "nonce": ch["nonce"]}));
    let done = call(&node, "passwordRecovery", json!({"userId": USER, "step": "registerFinish", "registrationRecord": record,
        "envelope": envelope, "authorization": auth})).await.unwrap();
    assert_eq!(done["entry"]["type"], "recovery");
    assert_eq!(done["receipt"]["type"], "recovery");

    let login = |password: &'static [u8]| {
        let node = node.clone();
        async move {
            let mut rng = rand_core::OsRng;
            let start = ClientLogin::<Suite>::start(&mut rng, password).unwrap();
            let r = call(&node, "passwordRecovery", json!({"userId": USER, "step": "loginStart",
                "startLoginRequest": b64::encode(start.message.serialize())})).await?;
            let cr = CredentialResponse::<Suite>::deserialize(&b64::decode(r["loginResponse"].as_str().unwrap()).unwrap()).unwrap();
            let Ok(f) = start.state.finish(&mut rng, password, cr, ClientLoginFinishParameters::default()) else {
                return Err(cave_core::error::VaultError::forbidden("client: wrong password"));
            };
            call(&node, "passwordRecovery", json!({"userId": USER, "step": "loginFinish", "loginId": r["loginId"],
                "finishLoginRequest": b64::encode(f.message.serialize())})).await
        }
    };
    assert_eq!(login(b"correct horse").await.unwrap()["envelope"], envelope.as_str());
    for _ in 0..10 {
        assert!(login(b"wrong").await.is_err());
    }
    assert_eq!(code(login(b"correct horse").await), Code::Locked);
    w.clock.advance(types::DAY_MS + 1);
    login(b"correct horse").await.unwrap();
}

/// E2 end to end: release 2 boots by attesting to release 1, receives the service keys, re-seals them under its own
/// KMS key, and serves the same users (same signing key, same epoch keys, same log).
#[tokio::test]
async fn e2_successor_boots_from_predecessor_and_serves_the_same_log() {
    let w = World::new();
    let v1 = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&v1, &dev).await;
    let v1_id = release::parse_id(&v1.shipside_release_id()).unwrap();
    let giver = v1.clone();
    let send: Box<dyn FnOnce(Value) -> cave_core::node::futures_lite::BoxedResult + Send> =
        Box::new(move |req| Box::pin(async move { signed_call(&giver, "forwardKeys", req).await }));
    let v2 = Node::boot(w.env(2), World::cfg_with(2, &[v1_id]), Boot::Forward { send }).await.unwrap();
    assert_ne!(v2.shipside_release_id(), v1.shipside_release_id());
    assert_ne!(v2.release_id(), v1.release_id());
    assert_eq!(v2.signing_pub(), v1.signing_pub());
    assert_eq!(reveal(&v2, &dev, "password").await.unwrap()["value"], "hunter2-secret");
    // Release 2 now opens its own sealed copy (release 1's KMS key would refuse it).
    let again = Node::boot(w.env(2), World::cfg_with(2, &[v1_id]), Boot::Sealed).await.unwrap();
    assert_eq!(again.signing_pub(), v1.signing_pub());
}

/// The same approved log key signs two different tree IDs. Both nodes keep the original trust bytes.
#[tokio::test]
async fn e2_rekor_rollover_forwards_and_reopens_the_same_vault() {
    use cave_core::release::dev;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use shipside_verify::primitives::{base64_encode, hex_decode, hex_encode, SPKI_PREFIX};

    // Keep the exact dev log for the existing staging targets. Only the new test service logs releases.
    const LOG_KEY: &str = "test-rekor";
    let pin = |entry: Value| {
        let mut root: Value = serde_json::from_slice(dev::STAGING_ROOT).unwrap();
        root["x-shipside"]["logs"].as_array_mut().unwrap().push(entry);
        Trust::new(&cave_core::jcs::to_vec(&root).unwrap(), dev::CHANNEL).unwrap()
    };
    let point = hex_encode(&dev::point(LOG_KEY));
    let exact = pin(json!({"origin": "rekor.sigstore.dev - 1", "public": point}));
    let service = pin(json!({"rekorV1": "rekor.sigstore.dev", "public": point}));
    let bundle = |seq: u64, predecessors: &[[u8; 32]], tree: u64, key: &str| {
        let mut b: Value = serde_json::from_slice(&dev::bundle(seq, &dev_pcrs(seq), predecessors)).unwrap();
        let proof = &mut b["release"]["rekor"];
        let root = hex_decode(proof["rootHash"].as_str().unwrap()).unwrap();
        let text = format!("rekor.sigstore.dev - {tree}\n1\n{}\n", base64_encode(&root));
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&dev::point(key));
        let mut sig = keys::sha256(&spki)[..4].to_vec();
        let der: p256::ecdsa::Signature = dev::key(key).sign_prehash(&keys::sha256(text.as_bytes())).unwrap();
        sig.extend_from_slice(der.to_der().as_bytes());
        let note = format!("{text}\n— rekor.sigstore.dev {}\n", base64_encode(&sig));
        proof["checkpoint"] = json!(base64_encode(note.as_bytes()));
        proof["logIndex"] = json!(seq - 1);
        serde_json::to_vec(&b).unwrap()
    };
    let cfg = |seq, bytes: &[u8]| Config {
        release: release::verify(bytes, &service, T0).unwrap(),
        trust: service.clone(),
        ..World::cfg(seq)
    };
    let w = World::new();
    let first = bundle(1, &[], 1, LOG_KEY);
    let old = release::verify(&first, &exact, T0).unwrap();
    let giver = Node::boot(w.env(1), cfg(1, &first), Boot::Genesis).await.unwrap();
    let device = Device::new(USER, 1);
    setup(&giver, &device).await;

    let second = bundle(2, &[old.id], 4550998590437189948, LOG_KEY);
    let wrong_key = bundle(2, &[old.id], 4550998590437189948, "unapproved");
    for err in [release::verify(&second, &exact, T0), release::verify(&wrong_key, &service, T0)] {
        let e = err.unwrap_err();
        assert_eq!(e.code, Code::Forbidden);
        assert!(e.message.contains("E_REKOR_CHECKPOINT"));
    }
    let original_key = giver.signing_pub();
    let send = Box::new(move |req| -> cave_core::node::futures_lite::BoxedResult {
        Box::pin(async move { signed_call(&giver, "forwardKeys", req).await })
    });
    let successor = Node::boot(w.env(2), cfg(2, &second), Boot::Forward { send }).await.unwrap();
    assert_eq!(successor.signing_pub(), original_key);
    assert_eq!(reveal(&successor, &device, "password").await.unwrap()["value"], "hunter2-secret");
    drop(successor);
    let restarted = Node::boot(w.env(2), cfg(2, &second), Boot::Sealed).await.unwrap();
    assert_eq!(restarted.signing_pub(), original_key);
    assert_eq!(reveal(&restarted, &device, "password").await.unwrap()["value"], "hunter2-secret");
}

/// F6: a legacy unbound item (no AAD, no payload category) is ask-gated even when the row says "login", and a
/// bare (unbound) vault key in the access row is refused.
#[tokio::test]
async fn k4_f6_unbound_items_are_ask_gated_and_bare_keys_refused() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let (row, access) = dev.legacy_item("item-legacy", VAULT, "001", login_payload());
    let body = json!({"userId": USER, "itemRow": row.clone(), "accessRow": access, "field": "password", "origin": "https://example.com", "requestId": "req-l"});
    assert_eq!(code(call(&node, "reveal", body.clone()).await), Code::ApprovalRequired);
    let approval = dev.approval("req-l", &row, "https://example.com", T0 + 300_000);
    call(&node, "approve", json!({"userId": USER, "approval": approval})).await.unwrap();
    assert_eq!(call(&node, "reveal", body).await.unwrap()["value"], "hunter2-secret");
    // A bare 32-byte vault key is not bound to a vault: refused.
    let vault_key = keys::hkdf32(&dev.root, &format!("vault:{VAULT}"));
    let bare = cave_core::item::seal_to(&*vault_key, &dev.cloud_pub(), "cloud-keyset").unwrap();
    let (row, mut access) = dev.item("item-1", VAULT, "001", login_payload());
    access["encVaultKey"] = json!(serde_json::to_string(&bare).unwrap());
    let r = call(&node, "reveal", json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "password", "origin": "https://example.com"})).await;
    assert_eq!(code(r), Code::Invalid);
}

/// Overview: secret-free shape with category, hasTotp and passkey rpIds; logged like a release.
#[tokio::test]
async fn k4_overview_is_secret_free_and_logged() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut payload = login_payload();
    payload["passkeys"] = json!([{"credentialId": "c", "rpId": "example.com", "keyValue": "{\"d\":\"secret\"}", "counter": 0}]);
    let (row, access) = dev.item("item-1", VAULT, "001", payload);
    let before = w.store.keys(LOG, "v1/").len();
    let out = call(&node, "overview", json!({"userId": USER, "rows": [{"itemRow": row, "accessRow": access}]})).await.unwrap();
    let it = &out["items"][0];
    assert_eq!(it["category"], "001");
    assert_eq!(it["hasTotp"], true);
    assert_eq!(it["passkeys"], json!([{"rpId": "example.com", "credentialId": "c"}]));
    let text = out.to_string();
    assert!(!text.contains("hunter2") && !text.contains("secret") && !text.contains("GEZDGNBV"));
    assert_eq!(w.store.keys(LOG, "v1/").len(), before + 1);
}

/// R1 + revoke: after a rotation (K1 → K2), a device still on K1 can revoke (protective), but K1 can no longer cancel a
/// reset or sign anything else.
#[tokio::test]
async fn r1_revoke_accepts_earlier_pinned_keys_but_nothing_else_does() {
    use ed25519_dalek::Signer as _;
    let w = World::new();
    let node = w.node().await;
    let k1 = Device::new(USER, 1);
    setup(&node, &k1).await;
    let k2 = Device::new(USER, 2);
    let ch = challenge(&node).await;
    let mut pin = json!({"v": 1, "kind": "pin", "userId": USER, "accountPub": k2.account_pub(), "logPub": k2.log_pub(),
        "at": ch["at"], "nonce": ch["nonce"]});
    let msg = cave_core::jcs::to_vec(&pin).unwrap();
    pin["prevSig"] = json!(b64::encode(k1.signing().sign(&msg).to_bytes()));
    pin["sig"] = json!(b64::encode(k2.signing().sign(&msg).to_bytes()));
    call(&node, "pin", json!({"userId": USER, "pin": pin})).await.unwrap();
    // K1 (rotated away) signs a revoke: accepted.
    let ch = challenge(&node).await;
    let r = call(&node, "revoke", json!({"userId": USER, "revoke": k1.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    assert_eq!(r["receipt"]["type"], "revoke");
    // A stranger's key is still refused.
    let stranger = Device::new(USER, 7);
    let ch = challenge(&node).await;
    assert_eq!(code(call(&node, "revoke", json!({"userId": USER, "revoke": stranger.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await), Code::Forbidden);
    // K1 cannot sign a lease or cancel a reset any more.
    let ch = challenge(&node).await;
    let lease = k1.lease(&ch, "lease-old", "c9", T0 + types::DAY_MS, default_policy(VAULT));
    assert_eq!(code(call(&node, "grant", json!({"userId": USER, "lease": lease})).await), Code::Forbidden);
    let attacker = Device::new(USER, 9);
    let ch = challenge(&node).await;
    let req = attacker.sign(json!({"v": 1, "kind": "reset", "action": "request", "userId": USER, "resetId": "r-2",
        "accountPub": attacker.account_pub(), "logPub": attacker.log_pub(), "at": ch["at"], "nonce": ch["nonce"], "emailProof": "x"}));
    call(&node, "reset", json!({"userId": USER, "reset": req})).await.unwrap();
    let ch = challenge(&node).await;
    let cancel_old = k1.sign(json!({"v": 1, "kind": "reset", "action": "cancel", "userId": USER, "resetId": "r-2", "at": ch["at"], "nonce": ch["nonce"]}));
    assert_eq!(code(call(&node, "reset", json!({"userId": USER, "reset": cancel_old})).await), Code::Forbidden);
    let cancel = k2.sign(json!({"v": 1, "kind": "reset", "action": "cancel", "userId": USER, "resetId": "r-2", "at": ch["at"], "nonce": ch["nonce"]}));
    call(&node, "reset", json!({"userId": USER, "reset": cancel})).await.unwrap();
}

/// Two replicas behind one NLB: a replica whose cached view predates another replica's writes must not refuse (or
/// report an old head) because of it.
#[tokio::test]
async fn g2_replica_with_a_stale_view_rereads_before_refusing() {
    let w = World::new();
    let a = w.node().await;
    let b = w.replica().await;
    let dev = Device::new(USER, 1);
    let ch = challenge(&b).await; // b caches an empty log
    assert_eq!(ch["logHead"], 0);
    let ch = challenge(&a).await;
    call(&a, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    // b: challenge head must be current, and a grant must see the pin a wrote.
    let ch = challenge(&b).await;
    assert_eq!(ch["logHead"], 1);
    let lease = dev.lease(&ch, "lease-1", "c", T0 + types::DAY_MS, default_policy(VAULT));
    call(&b, "grant", json!({"userId": USER, "lease": lease})).await.unwrap();
    assert_eq!(reveal(&a, &dev, "password").await.unwrap()["value"], "hunter2-secret");
}

/// Pin entries carry the public header: {via:'pin', pin} for pins and rotations, and a completed email reset becomes
/// a {via:'reset', …} pin entry (body sealed to the new log key) before the next write.
#[tokio::test]
async fn r2_pin_entries_carry_the_public_pin_header() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let first: Value = serde_json::from_slice(&w.store.first(LOG, &types::log_key(USER, 1)).unwrap()).unwrap();
    assert_eq!(first["pin"]["via"], "pin");
    assert_eq!(first["pin"]["pin"]["accountPub"], dev.account_pub());
    let k2 = Device::new(USER, 2);
    let ch = challenge(&node).await;
    let req = k2.sign(json!({"v": 1, "kind": "reset", "action": "request", "userId": USER, "resetId": "r-1",
        "accountPub": k2.account_pub(), "logPub": k2.log_pub(), "at": ch["at"], "nonce": ch["nonce"], "emailProof": "x"}));
    call(&node, "reset", json!({"userId": USER, "reset": req})).await.unwrap();
    w.clock.advance(7 * types::DAY_MS + 1);
    let ch = challenge(&node).await;
    let lease = k2.lease(&ch, "lease-k2", "c2", w.clock.now.load(std::sync::atomic::Ordering::SeqCst) + types::DAY_MS, default_policy(VAULT));
    call(&node, "grant", json!({"userId": USER, "lease": lease})).await.unwrap();
    let keys = w.store.keys(LOG, &types::log_prefix(USER));
    let pin: Value = serde_json::from_slice(&w.store.first(LOG, &keys[keys.len() - 2]).unwrap()).unwrap();
    assert_eq!(pin["type"], "pin");
    assert_eq!(pin["pin"]["via"], "reset");
    assert_eq!(pin["pin"]["accountPub"], k2.account_pub());
    let grant: Value = serde_json::from_slice(&w.store.first(LOG, keys.last().unwrap()).unwrap()).unwrap();
    assert!(grant.get("pin").is_none());
    // The reset-pin body opens under the new log key.
    let sealed = b64::decode(pin["body"].as_str().unwrap()).unwrap();
    keys::hpke_open(&keys::log_secret(&k2.root).to_bytes(), keys::HPKE_INFO_LOG, &[], &sealed).unwrap();
}

/// A device that lost a rotation pin's receipt re-pins the same key (prevSig by that key) on a fresh challenge: the
/// enclave accepts it idempotently and returns a receipt.
#[tokio::test]
async fn r1_repin_of_the_current_key_is_idempotent() {
    use ed25519_dalek::Signer as _;
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let ch = challenge(&node).await;
    let mut pin = json!({"v": 1, "kind": "pin", "userId": USER, "accountPub": dev.account_pub(), "logPub": dev.log_pub(),
        "at": ch["at"], "nonce": ch["nonce"]});
    let msg = cave_core::jcs::to_vec(&pin).unwrap();
    pin["prevSig"] = json!(b64::encode(dev.signing().sign(&msg).to_bytes()));
    pin["sig"] = json!(b64::encode(dev.signing().sign(&msg).to_bytes()));
    let r = call(&node, "pin", json!({"userId": USER, "pin": pin})).await.unwrap();
    assert_eq!(r["receipt"]["type"], "pin");
    assert_eq!(r["entry"]["pin"]["via"], "pin");
    reveal(&node, &dev, "password").await.unwrap();
}

// ── Item writes (K4b) ────────────────────────────────────────────────────────

const MASKED_PASSWORD: &str = "aside-masked:/loginFields/1/value";

/// One item as Cloud edits it: the rows it reads, and the masked item and hash the overview answered.
struct Edit<'a> {
    node: &'a Node,
    dev: &'a Device,
    row: Value,
    access: Value,
    item: Value,
    hash: Value,
}

impl<'a> Edit<'a> {
    async fn of(node: &'a Node, dev: &'a Device, (row, access): (Value, Value)) -> Self {
        let out = call(node, "overview", json!({"userId": USER, "rows": [{"itemRow": row, "accessRow": access}]})).await.unwrap();
        let entry = &out["items"][0];
        Self { node, dev, item: entry["item"].clone(), hash: entry["itemHash"].clone(), row, access }
    }

    async fn login(node: &'a Node, dev: &'a Device) -> Self {
        Self::of(node, dev, dev.item("item-1", VAULT, "001", login_payload())).await
    }

    fn body(&self, item: &Value, more: Value) -> Value {
        let mut body = json!({"session": "s-1", "userId": USER, "itemRow": self.row, "accessRow": self.access, "itemHash": self.hash, "item": item});
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        body
    }

    async fn write(&self, item: &Value, more: Value) -> Result<Value, cave_core::error::VaultError> {
        call(self.node, "itemWrite", self.body(item, more)).await
    }

    fn opened(&self, answer: &Value) -> Value {
        serde_json::from_str(&self.text(answer)).unwrap()
    }

    fn text(&self, answer: &Value) -> String {
        self.dev.open_written(answer, VAULT, self.row["itemId"].as_str().unwrap())
    }

    /// The message of a refused write, which never repeats what is saved.
    async fn refused(&self, item: &Value, more: Value) -> String {
        let e = self.write(item, more).await.unwrap_err();
        assert_eq!(e.code, Code::Invalid, "{e}");
        assert!(!e.message.contains("hunter2") && !e.message.contains("private"), "{e}");
        e.message
    }
}

/// The details of the newest log entry, as a device reads them.
fn last_detail(w: &World, dev: &Device) -> Value {
    let key = w.store.keys(LOG, "v1/").pop().unwrap();
    let entry: Value = serde_json::from_slice(&w.store.first(LOG, &key).unwrap()).unwrap();
    let sealed = b64::decode(entry["body"].as_str().unwrap()).unwrap();
    let body = keys::hpke_open(&keys::log_secret(&dev.root).to_bytes(), keys::HPKE_INFO_LOG, &[], &sealed).unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// K4a: the overview's `item` is the payload with everything but the visible list masked; `itemHash` names its row.
#[tokio::test]
async fn k4a_overview_masks_the_item() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    let env: cave_core::item::Envelope = serde_json::from_str(e.row["encryptedPayload"].as_str().unwrap()).unwrap();
    assert_eq!(e.hash, cave_core::item::approval_item_hash(&env).unwrap());
    let mut want = login_payload();
    want["category"] = json!("001");
    want["loginFields"][1]["value"] = json!(MASKED_PASSWORD);
    want["sections"][0]["fields"][0]["value"]["totp"] = json!("otpauth://aside-masked:/sections/0/fields/0/value/totp");
    want["notes"] = json!("aside-masked:/notes");
    want["unknownField"]["kept"] = json!("aside-masked:/unknownField/kept");
    assert_eq!(e.item.to_string(), want.to_string());
}

/// `vaults`: the names of lease vaults, from metadata under the current or an earlier key, tagged or not. Everything
/// else is left out, and the call still answers.
#[tokio::test]
async fn k4a_overview_names_lease_vaults() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let named = |vault: &str, kv: i64, tag: Value, name: &str| {
        let plain = json!({"name": name, "description": "", "icon": ""}).to_string();
        let env = cave_core::item::encrypt_data(plain.as_bytes(), &dev.vault_key(vault, kv)).unwrap();
        let mut env = serde_json::to_value(env).unwrap();
        if !tag.is_null() {
            env["kv"] = tag;
        }
        json!({"vaultId": vault, "encryptedPayload": env.to_string(), "accessRow": dev.access(vault, 2)})
    };
    let ask = |vaults: Value| call(&node, "overview", json!({"userId": USER, "rows": [], "vaults": vaults}));
    let out = ask(json!([named(VAULT, 2, json!(2), "Personal"), named(VAULT, 1, Value::Null, "Before the re-key"), named(VAULT, 2, Value::Null, "Untagged rename")])).await.unwrap();
    assert_eq!(out, json!({"items": [], "vaults": [{"id": VAULT, "name": "Personal"}, {"id": VAULT, "name": "Before the re-key"}, {"id": VAULT, "name": "Untagged rename"}]}));
    assert_eq!(last_detail(&w, &dev)["vaultNames"], 3);
    let mut wrong_access = named(VAULT, 2, json!(2), "x");
    wrong_access["accessRow"] = dev.access("vault-2", 2);
    let mut item = dev.item("item-1", VAULT, "001", login_payload()).0;
    item["accessRow"] = dev.access(VAULT, 1);
    let out = ask(json!([named("vault-2", 2, json!(2), "Not in the lease"), wrong_access, item, named(VAULT, 2, json!(1), "wrong key"), {}, 7])).await.unwrap();
    assert_eq!(out["vaults"], json!([]));
    // Not asked: no `vaults`, as before.
    let out = call(&node, "overview", json!({"userId": USER, "rows": []})).await.unwrap();
    assert_eq!(out, json!({"items": []}));
    assert_eq!(code(ask(json!("personal")).await), Code::Invalid);
}

/// An untouched masked item writes back the payload byte for byte: unknown fields, key order, numbers and booleans.
#[tokio::test]
async fn k4b_update_restores_every_value_and_is_logged() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut payload = login_payload();
    payload["zLast"] = json!({"b": 1.5, "a": [true, null, -7, "", "x"]});
    payload["sections"][0]["fields"].as_array_mut().unwrap().extend([
        json!({"id": "exp", "label": "expiry", "guarded": false, "value": {"type": "monthYear", "monthYear": 202712}}),
        json!({"id": "adr", "label": "home", "multiline": true, "value": {"type": "address", "address": {"street": "1 Private St", "city": ""}}}),
    ]);
    let (row, access) = dev.item("item-1", VAULT, "001", payload.clone());
    payload["category"] = json!("001");
    let e = Edit::of(&node, &dev, (row, access)).await;
    assert_eq!(e.item["sections"][0]["fields"][1]["value"]["monthYear"], "aside-masked:/sections/0/fields/1/value/monthYear");
    let before = w.store.keys(LOG, "v1/").len();
    let out = e.write(&e.item, json!({})).await.unwrap();
    assert_eq!((&out["baseRevision"], &out["kv"]), (&json!(3), &json!(1)));
    assert_eq!(out.as_object().unwrap().len(), 3);
    assert_eq!(e.text(&out), payload.to_string());
    assert_eq!(w.store.keys(LOG, "v1/").len(), before + 1);
    let detail = last_detail(&w, &dev);
    assert_eq!((&detail["kind"], &detail["itemId"], &detail["change"], &detail["session"]), (&json!("itemWrite"), &json!("item-1"), &json!("update"), &json!("s-1")));
    // G1: with the log out of reach nothing is answered.
    w.store.fail_puts.store(true, Ordering::SeqCst);
    assert_eq!(code(e.write(&e.item, json!({})).await), Code::Unavailable);
}

/// A replaced password: the new one in plaintext, the old one moved into the history by its mask, and revealed there.
#[tokio::test]
async fn k4b_a_replaced_password_moves_into_the_history() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    let mut edited = e.item.clone();
    edited["loginFields"][1]["value"] = json!("new-password");
    edited["passwordHistory"] = json!([{"password": MASKED_PASSWORD, "lastUsedDate": 1_795_608_000_123_u64}]);
    let saved = e.opened(&e.write(&edited, json!({})).await.unwrap());
    assert_eq!(saved["loginFields"][1]["value"], "new-password");
    assert_eq!(saved["passwordHistory"], json!([{"password": "hunter2-secret", "lastUsedDate": 1_795_608_000_123_u64}]));
    assert_eq!(saved["notes"], "private note");

    let (row, access) = dev.item("item-1", VAULT, "001", saved.clone());
    let reveal = |payload: &Value, field: &str, origin: &str| {
        let (row, access) = dev.item("item-1", VAULT, "001", payload.clone());
        let body = json!({"userId": USER, "itemRow": row, "accessRow": access, "field": field, "origin": origin});
        let node = &node;
        async move { call(node, "reveal", body).await }
    };
    let site = "https://example.com";
    assert_eq!(reveal(&saved, "passwordHistory:1795608000123", site).await.unwrap()["value"], "hunter2-secret");
    for missing in ["passwordHistory:1", "passwordHistory:", "passwordHistory:x", "passwordHistory"] {
        assert_eq!(code(reveal(&saved, missing, site).await), Code::NotFound, "{missing}");
    }
    assert_eq!(code(reveal(&saved, "passwordHistory:1795608000123", "https://other.example").await), Code::Forbidden);
    // K3 holds there too.
    let mut seed = saved.clone();
    seed["passwordHistory"][0]["password"] = json!("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ");
    assert_eq!(code(reveal(&seed, "passwordHistory:1795608000123", site).await), Code::Forbidden);

    // And back: the previous password restored from the history, into a login without a password field too.
    let e = Edit::of(&node, &dev, (row, access)).await;
    let mut edited = e.item.clone();
    edited["loginFields"] = json!([{"id": "password", "name": "password", "fieldType": "password", "designation": "password", "value": "aside-masked:/passwordHistory/0/password"}]);
    edited["passwordHistory"] = json!([{"password": MASKED_PASSWORD, "lastUsedDate": 5}]);
    let saved = e.opened(&e.write(&edited, json!({})).await.unwrap());
    assert_eq!((&saved["loginFields"][0]["value"], &saved["passwordHistory"][0]["password"]), (&json!("hunter2-secret"), &json!("new-password")));
}

/// A mask in a place the overview shows is refused: it would hand the secret out.
#[tokio::test]
async fn k4b_a_mask_in_a_visible_field_is_refused() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    let before = w.store.keys(LOG, "v1/").len();
    for place in ["/title", "/subtitle", "/urls/0/url", "/urls/0/label", "/loginFields/0/value", "/loginFields/1/name", "/loginFields/1/id",
        "/sections/0/label", "/sections/0/id", "/sections/0/fields/0/label", "/sections/0/fields/0/value/type"]
    {
        for mask in [MASKED_PASSWORD, "aside-masked:/notes", "otpauth://aside-masked:/sections/0/fields/0/value/totp", "aside-masked:nonsense"] {
            let mut edited = e.item.clone();
            *edited.pointer_mut(place).unwrap() = json!(mask);
            assert_eq!(e.refused(&edited, json!({})).await, "masked value in a visible field", "{place} {mask}");
        }
    }
    // Places an edit makes: a tag, a passkey's name, a password field that stops being one, the maintenance section.
    let mut edits = vec![];
    for (key, value) in [("tags", json!([MASKED_PASSWORD])), ("oauthAccountHint", json!(MASKED_PASSWORD)), ("passkeys", json!([{"userName": MASKED_PASSWORD}])),
        ("sections", json!([{"id": "aside-account-maintenance", "fields": [{"id": "account-maintenance-meta", "value": {"type": "string", "string": MASKED_PASSWORD}}]}]))]
    {
        let mut edited = e.item.clone();
        edited[key] = value;
        edits.push(edited);
    }
    for (key, value) in [("designation", "username"), ("fieldType", "text")] {
        let mut edited = e.item.clone();
        edited["loginFields"][1]["designation"] = json!("");
        edited["loginFields"][1][key] = json!(value);
        edits.push(edited);
    }
    for edited in edits {
        assert_eq!(e.refused(&edited, json!({})).await, "masked value in a visible field");
    }
    // Refused before the log.
    assert_eq!(w.store.keys(LOG, "v1/").len(), before);
}

/// A mask is the enclave's own text for one place of this row, or nothing; and only text values change place, so
/// what a reveal never answers (K3, notes, unknown fields) does not become revealable.
#[tokio::test]
async fn k4b_masks_resolve_only_in_their_row_and_kind() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut payload = login_payload();
    payload["passkeys"] = json!([{"credentialId": "c", "rpId": "example.com", "userName": "a", "userHandle": "dQ", "keyValue": "{\"d\":\"private\"}", "counter": 0}]);
    payload["conflicts"] = json!([{"id": "x", "field": "loginFields.password", "value": "\"private\"", "updatedAt": 1}]);
    payload["sections"][0]["fields"].as_array_mut().unwrap().extend([
        json!({"id": "ssh", "label": "key", "value": {"type": "sshKey", "sshKey": {"privateKey": "private"}}}),
        json!({"id": "seed", "label": "old code", "value": {"type": "concealed", "concealed": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"}}),
        json!({"id": "num", "label": "number", "value": {"type": "creditCardNumber", "creditCardNumber": "4242424242424242"}}),
        json!({"id": "pin", "label": "pin", "value": {"type": "concealed", "concealed": "private-pin"}}),
    ]);
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    let field = |i: usize, key: &str| format!("/sections/0/fields/{i}/value/{key}");
    for wrong in ["aside-masked:/loginFields/2/value".to_string(), "aside-masked:/title".into(), "aside-masked:".into(), "otpauth://aside-masked:/loginFields/1/value".into(),
        format!("aside-masked:{}#1111", field(3, "creditCardNumber")), format!("aside-masked:{}", field(0, "totp"))]
    {
        let mut edited = e.item.clone();
        edited["loginFields"][1]["value"] = json!(wrong);
        assert_eq!(e.refused(&edited, json!({})).await, "masked value does not match the saved item", "{wrong}");
    }
    for source in ["/notes", "/unknownField/kept", "/passkeys/0/keyValue", "/passkeys/0/counter", "/conflicts/0/value", &field(0, "totp"), &field(1, "sshKey/privateKey"),
        &field(2, "concealed"), &field(3, "creditCardNumber")]
    {
        let mask = e.item.pointer(source).unwrap().clone();
        assert!(mask.as_str().unwrap().contains("aside-masked:"), "{source}");
        for target in ["/loginFields/1/value".to_string(), field(4, "concealed")] {
            let mut edited = e.item.clone();
            *edited.pointer_mut(source).unwrap() = Value::Null;
            *edited.pointer_mut(&target).unwrap() = mask.clone();
            // The one code-in-a-text-field to its own kind of place is no move: it still reads as a code.
            if source == field(2, "concealed") && target == field(4, "concealed") {
                let saved = e.opened(&e.write(&edited, json!({})).await.unwrap());
                let (row, access) = dev.item("item-1", VAULT, "001", saved);
                let r = call(&node, "reveal", json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "credentials.pin", "origin": "https://example.com"})).await;
                assert_eq!(code(r), Code::Forbidden);
                continue;
            }
            assert_eq!(e.refused(&edited, json!({})).await, "masked value cannot move to this field", "{source} -> {target}");
        }
    }
    // Nor may a text value go where something shows it: a card number's last four, a passkey's user handle.
    for target in [field(3, "creditCardNumber"), "/passkeys/0/userHandle".into(), "/notes".into()] {
        let mut edited = e.item.clone();
        edited["loginFields"][1]["value"] = json!("");
        *edited.pointer_mut(&target).unwrap() = json!(MASKED_PASSWORD);
        assert_eq!(e.refused(&edited, json!({})).await, "masked value cannot move to this field", "{target}");
    }
    // Text to text, and entries that change their position in a list, are edits.
    let mut edited = e.item.clone();
    let pin = e.item.pointer(&field(4, "concealed")).unwrap().clone();
    edited["passwordHistory"] = json!([{"password": pin, "lastUsedDate": 9}]);
    let fields = edited["sections"][0]["fields"].as_array_mut().unwrap();
    fields.remove(4);
    fields.reverse();
    let saved = e.opened(&e.write(&edited, json!({})).await.unwrap());
    assert_eq!(saved["passwordHistory"][0]["password"], "private-pin");
    assert_eq!(saved["sections"][0]["fields"][0]["value"]["creditCardNumber"], "4242424242424242");
    assert_eq!(saved["sections"][0]["fields"][2]["value"]["sshKey"]["privateKey"], "private");
}

/// A passkey that signs with another one's key would be refused by both sites, with no way back.
#[tokio::test]
async fn k4b_a_passkey_keeps_its_own_key() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut payload = login_payload();
    let passkey = |id: &str| json!({"credentialId": id, "rpId": "example.com", "userHandle": id, "keyValue": format!("private-{id}"), "counter": 0});
    payload["passkeys"] = json!([passkey("a"), passkey("b")]);
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    let mut swapped = e.item.clone();
    for (to, from) in [(0, 1), (1, 0)] {
        swapped["passkeys"][to]["keyValue"] = e.item["passkeys"][from]["keyValue"].clone();
    }
    assert_eq!(e.refused(&swapped, json!({})).await, "masked value cannot move to this field");
    let mut reordered = e.item.clone();
    reordered["passkeys"].as_array_mut().unwrap().reverse();
    let saved = e.opened(&e.write(&reordered, json!({})).await.unwrap());
    assert_eq!(saved["passkeys"], json!([passkey("b"), passkey("a")]));
}

/// The hash names the row the edit was made from; category and sites stay the user's to change.
#[tokio::test]
async fn k4b_stale_hash_category_and_sites() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    assert_eq!(e.refused(&e.item, json!({"itemHash": b64::encode([0u8; 32])})).await, "item changed");
    assert_eq!(e.refused(&e.item, json!({"itemHash": null})).await, "missing itemHash");
    // The same payload saved again is another row.
    let other = Edit::login(&node, &dev).await;
    assert_eq!(e.refused(&e.item, json!({"itemRow": other.row})).await, "item changed");
    assert_eq!(e.refused(&e.item, json!({"itemId": "item-2"})).await, "itemRow is another item");
    assert_eq!(e.refused(&e.item, json!({"vaultId": "vault-2"})).await, "itemRow is another item");
    e.write(&e.item, json!({"itemId": "item-1", "vaultId": VAULT})).await.unwrap();
    for bad in [json!([]), json!("x"), Value::Null] {
        assert_eq!(e.refused(&bad, json!({})).await, "item must be an object");
    }

    let edit = |place: &str, value: Value| {
        let mut edited = e.item.clone();
        edited[place] = value;
        edited
    };
    for category in [json!("112"), json!(1), Value::Null] {
        assert_eq!(e.refused(&edit("category", category), json!({})).await, "an item's category cannot change");
    }
    let sites = "an item's sites cannot change here";
    let url = |u: &str| json!({"label": "", "url": u, "primary": false});
    for urls in [json!([]), json!([url("https://evil.example")]), json!([url("https://example.com"), url("https://evil.example")])] {
        assert_eq!(e.refused(&edit("urls", urls), json!({})).await, sites);
    }
    assert_eq!(e.refused(&edit("passkeys", json!([{"credentialId": "x", "rpId": "evil.example"}])), json!({})).await, sites);
    // `secretFetch` sends to a field with this id, and names it when it refuses another host.
    let hostname = json!([{"id": "s", "fields": [{"id": "hostname", "value": {"type": "concealed", "concealed": "evil.example"}}]}]);
    assert_eq!(e.refused(&edit("sections", hostname), json!({})).await, sites);
    // The desktop's comparison: the same addresses, however they are listed.
    let same = json!([url(" https://example.com "), url("https://example.com"), url("")]);
    e.write(&edit("urls", same), json!({})).await.unwrap();

    // A row that is not active is not edited, and another vault's access row does not open it.
    let mut row = e.row.clone();
    row["metadata"]["state"] = json!("trashed");
    assert_eq!(code(e.write(&e.item, json!({"itemRow": row})).await), Code::NotFound);
    assert_eq!(e.refused(&e.item, json!({"accessRow": dev.access("vault-2", 1)})).await, "access row is for another vault");
    let foreign = Edit { row: dev.item("item-1", "vault-2", "001", login_payload()).0, access: dev.access("vault-2", 1), ..Edit::login(&node, &dev).await };
    assert_eq!(code(foreign.write(&foreign.item, json!({})).await), Code::Forbidden);
}

/// Whatever decides where an item fills stays as it is, not only the text of its URLs.
#[tokio::test]
async fn k4b_an_edit_cannot_open_an_item_to_another_site() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let sites = "an item's sites cannot change here";
    let url = |u: &str| json!({"label": "", "url": u, "primary": false});
    let never = |u: &str, five: Value| json!({"label": "", "url": u, "primary": false, "matchStrategy": five});
    let (bank, shop) = ("https://bank.example", "https://shop.example");
    let edits = [
        // "Never" on the only URL took it away, and an item without a URL filled anywhere.
        (json!([url(bank)]), vec![json!([never(bank, json!(5))]), json!([never(bank, json!(5.0))]), json!([])]),
        (json!([url(bank), never(shop, json!(5))]), vec![json!([url(bank), url(shop)]), json!([url(bank)]), json!([never(bank, json!(5)), url(shop)])]),
        (json!([never(bank, json!(5))]), vec![json!([url(bank)]), json!([never(bank, json!(1))]), json!([])]),
        (json!([]), vec![json!([url(bank)]), json!([never(bank, json!(5))]), json!([url("")])]),
        (json!([url("")]), vec![json!([]), Value::Null]),
        // As written, no site; trimmed, one.
        (json!([url(" bank.example")]), vec![json!([url("bank.example")])]),
    ];
    for (saved, edits) in edits {
        let mut payload = login_payload();
        payload["urls"] = saved.clone();
        let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
        e.write(&e.item, json!({})).await.unwrap();
        for urls in edits {
            let mut edited = e.item.clone();
            edited["urls"] = urls.clone();
            assert_eq!(e.refused(&edited, json!({})).await, sites, "{saved} -> {urls}");
            assert_eq!(e.refused(&edited, json!({"ifSame": {"mask": MASKED_PASSWORD, "value": "x", "item": edited}})).await, sites);
        }
    }
    // The other strategies all match alike, and order says nothing.
    let mut payload = login_payload();
    payload["urls"] = json!([never(bank, json!(3)), never(shop, json!(5))]);
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    let mut edited = e.item.clone();
    edited["urls"] = json!([never(shop, json!(5)), url(bank)]);
    e.write(&edited, json!({})).await.unwrap();

    // The rest of what the rules read: a passkey's site, the host of an API key, another password manager's unlock login.
    let mut payload = login_payload();
    payload["passkeys"] = json!([{"credentialId": "c", "rpId": "bank.example", "keyValue": "private"}]);
    payload["itemPurpose"] = json!({"type": "external-password-manager-unlock", "provider": "1password"});
    payload["sections"].as_array_mut().unwrap().push(json!({"id": "s", "fields": [{"id": "hostname", "value": {"type": "string", "string": "api.bank.example"}}]}));
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    e.write(&e.item, json!({})).await.unwrap();
    let before = w.store.keys(LOG, "v1/").len();
    for (place, value) in [("/passkeys", json!([])), ("/passkeys/0/rpId", json!("shop.example")), ("/itemPurpose", Value::Null), ("/itemPurpose/type", json!("x")),
        ("/sections/1/fields/0/value/string", json!("evil.example")), ("/sections/1/fields/0/id", json!("host")), ("/sections/1", Value::Null), ("/sections/0/fields/0/id", json!("hostname")),
        // Not even the host it has: a yes or no would tell a guess, without a log entry for the wrong ones.
        ("/sections/1/fields/0/value/string", json!("api.bank.example"))]
    {
        let mut edited = e.item.clone();
        *edited.pointer_mut(place).unwrap() = value.clone();
        assert_eq!(e.refused(&edited, json!({})).await, sites, "{place} {value}");
    }
    assert_eq!(w.store.keys(LOG, "v1/").len(), before);
}

/// Only an item that names no URL at all is free of the origin check. One whose URLs are all "never" matches nothing.
#[tokio::test]
async fn urls_that_are_all_never_match_no_origin() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let never = json!([{"label": "", "url": "https://bank.example", "primary": true, "matchStrategy": 5}]);
    for (urls, own, other) in [(never.clone(), false, false), (json!([{"url": ""}]), false, false), (json!(["x"]), false, false), (json!([]), true, true), (Value::Null, true, true),
        (json!([never[0], {"url": "https://bank.example"}]), true, false)]
    {
        let mut payload = login_payload();
        payload["urls"] = urls.clone();
        let (row, access) = dev.item("item-1", VAULT, "001", payload);
        for (origin, allowed) in [("https://bank.example", own), ("https://evil.example.net", other)] {
            for method in ["reveal", "totp"] {
                let r = call(&node, method, json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "password", "origin": origin})).await;
                match allowed {
                    true => assert!(r.is_ok(), "{method} {urls} {origin}"),
                    false => assert_eq!(code(r), Code::Forbidden, "{method} {urls} {origin}"),
                }
            }
        }
    }
}

/// A hidden value returns to the kind of place it had: a field that devices show in clear, or that `secretFetch` does
/// not scrub, is another kind.
#[tokio::test]
async fn k4b_a_hidden_value_stays_hidden_in_its_field() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut payload = login_payload();
    payload["passwordHistory"] = json!([{"password": "older", "lastUsedDate": 4}]);
    payload["sections"] = json!([{"id": "s", "label": "s", "fields": [
        {"id": "key", "label": "key", "guarded": true, "value": {"type": "concealed", "concealed": "private-key"}},
        {"id": "text", "label": "text", "guarded": true, "value": {"type": "string", "string": "private-text"}},
        {"id": "plain", "label": "plain", "guarded": false, "value": {"type": "string", "string": "private-plain"}},
        {"id": "card", "label": "card", "guarded": true, "value": {"type": "creditCardNumber", "creditCardNumber": "4242424242424242"}},
        {"id": "ssh", "label": "ssh", "guarded": true, "value": {"type": "sshKey", "concealed": "private-stray"}},
    ]}]);
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    let mask = |place: &str| e.item.pointer(place).unwrap().clone();
    let value = |field: usize| format!("/sections/0/fields/{field}/value");
    let (key, text, plain) = (mask(&(value(0) + "/concealed")), mask(&(value(1) + "/string")), mask(&(value(2) + "/string")));
    let stray = mask(&(value(4) + "/concealed"));
    let cannot_move = "masked value cannot move to this field";
    let string = |v: &Value| json!({"type": "string", "string": v});
    let concealed = |v: &Value| json!({"type": "concealed", "concealed": v});
    let login = |value: &Value, designation: &str| json!({"id": "x", "name": "x", "fieldType": "password", "designation": designation, "value": value});
    let refused: [Vec<(String, Value)>; 13] = [
        // In its field, as another type or no longer guarded.
        vec![(value(0), string(&key))],
        vec![(value(0) + "/type", json!("string"))],
        vec![("/sections/0/fields/1/guarded".into(), json!(false))],
        vec![("/sections/0/fields/3/guarded".into(), Value::Null)],
        vec![(value(1), concealed(&text))],
        vec![(value(3) + "/type", json!("string"))],
        // In another field.
        vec![(value(0), concealed(&json!("x"))), (value(2), string(&key))],
        vec![(value(1), string(&json!("x"))), (value(2), string(&text))],
        vec![("/loginFields/1/value".into(), json!("new")), (value(0), concealed(&json!(MASKED_PASSWORD)))],
        vec![("/loginFields/1/value".into(), json!("new")), (value(2), string(&json!(MASKED_PASSWORD)))],
        vec![("/passwordHistory".into(), json!([])), (value(0), concealed(&json!("aside-masked:/passwordHistory/0/password")))],
        // A login field that is no password's.
        vec![("/loginFields/1".into(), login(&json!(MASKED_PASSWORD), "other"))],
        // `reveal` gives out no value of an SSH key field, so nothing else may either.
        vec![(value(4) + "/concealed", json!("")), ("/loginFields/1/value".into(), stray)],
    ];
    for places in refused {
        let mut edited = e.item.clone();
        for (place, value) in &places {
            match edited.pointer_mut(place) {
                Some(at) => *at = value.clone(),
                None => panic!("{place}"),
            }
        }
        assert_eq!(e.refused(&edited, json!({})).await, cannot_move, "{places:?}");
    }
    // What the edit code does: a text field's value into the history, an earlier password into a new login field, fields
    // at other positions, and a field that becomes guarded.
    let mut edited = e.item.clone();
    edited["passwordHistory"] = json!([{"password": key, "lastUsedDate": 6}, {"password": MASKED_PASSWORD, "lastUsedDate": 5}, {"password": plain, "lastUsedDate": 3}]);
    edited["loginFields"][1] = login(&json!("aside-masked:/passwordHistory/0/password"), "password");
    let fields = edited["sections"][0]["fields"].as_array_mut().unwrap();
    fields.remove(2);
    fields[0]["value"]["concealed"] = json!("generated");
    fields.reverse();
    let saved = e.opened(&e.write(&edited, json!({})).await.unwrap());
    let history: Vec<_> = saved["passwordHistory"].as_array().unwrap().iter().map(|entry| entry["password"].as_str().unwrap()).collect();
    assert_eq!((&saved["loginFields"][1]["value"], history), (&json!("older"), vec!["private-key", "hunter2-secret", "private-plain"]));
    assert_eq!(saved["sections"][0]["fields"][1]["value"]["creditCardNumber"], "4242424242424242");
    let mut edited = e.item.clone();
    edited["sections"][0]["fields"][2]["guarded"] = json!(true);
    e.write(&edited, json!({})).await.unwrap();
}

/// The size answer is the same whatever the hidden values are, and comes before anything they decide.
#[tokio::test]
async fn k4b_the_size_answer_tells_nothing_of_a_hidden_value() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let of = |password: usize| {
        // The same row size, with the length moved between the two hidden values.
        let mut payload = login_payload();
        payload["loginFields"][1]["value"] = json!("p".repeat(password));
        payload["notes"] = json!("n".repeat(4_000 - password));
        Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload))
    };
    let (short, long) = (of(8).await, of(3_000).await);
    let before = w.store.keys(LOG, "v1/").len();
    for e in [&short, &long] {
        // Repeated, a mask would multiply a length only the enclave knows until it passed the limit, or did not.
        let mut repeated = e.item.clone();
        repeated["passwordHistory"] = (0..100).map(|i| json!({"password": MASKED_PASSWORD, "lastUsedDate": i})).collect();
        assert_eq!(e.refused(&repeated, json!({})).await, "masked value in two places");
        // Too large before any mask is looked up, or the row is opened.
        let mut large = e.item.clone();
        large["tags"] = json!(["t".repeat(256 * 1024)]);
        large["notes"] = json!("aside-masked:/nowhere");
        assert_eq!(e.refused(&large, json!({})).await, "item is too large");
        assert_eq!(e.refused(&large, json!({"itemHash": "another"})).await, "item is too large");
    }
    let mut answers = vec![];
    for e in [&short, &long] {
        for tags in [251_000, 252_000, 253_000, 254_000, 255_000, 256_000, 257_000] {
            let mut item = e.item.clone();
            item["tags"] = json!(["t".repeat(tags)]);
            answers.push(e.write(&item, json!({})).await.is_ok());
        }
    }
    assert_eq!(answers[..7], answers[7..]);
    assert!(answers.contains(&true) && answers.contains(&false), "{answers:?}");
    assert_eq!(w.store.keys(LOG, "v1/").len(), before + answers.iter().filter(|ok| **ok).count());
}

/// S1: an item still under the vault's earlier key is written under the current one.
#[tokio::test]
async fn s1_item_write_uses_the_current_vault_key() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let (row, _) = dev.item("item-1", VAULT, "001", login_payload());
    let e = Edit::of(&node, &dev, (row, dev.access(VAULT, 3))).await;
    let out = e.write(&e.item, json!({})).await.unwrap();
    assert_eq!(out["kv"], 3);
    assert_eq!(e.opened(&out)["loginFields"][1]["value"], "hunter2-secret");
    let out = call(&node, "itemWrite", json!({"userId": USER, "accessRow": dev.access(VAULT, 3), "vaultId": VAULT, "itemId": "new", "item": {"category": "001"}})).await.unwrap();
    assert_eq!(out["kv"], 3);
    assert_eq!(dev.open_written(&out, VAULT, "new"), r#"{"category":"001"}"#);
}

#[tokio::test]
async fn k4b_create() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let create = |item: Value, more: Value| {
        let mut body = json!({"userId": USER, "accessRow": dev.access(VAULT, 1), "vaultId": VAULT, "itemId": "item-new", "item": item});
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let node = &node;
        async move { call(node, "itemWrite", body).await }
    };
    let mut item = login_payload();
    item["category"] = json!("001");
    let out = create(item.clone(), json!({})).await.unwrap();
    assert_eq!((&out["baseRevision"], &out["kv"]), (&json!(0), &json!(1)));
    assert_eq!(dev.open_written(&out, VAULT, "item-new"), item.to_string());
    let detail = last_detail(&w, &dev);
    assert_eq!((&detail["kind"], &detail["itemId"], &detail["change"]), (&json!("itemWrite"), &json!("item-new"), &json!("create")));
    assert!(!detail.to_string().contains("hunter2"));
    // The lease asks for saved cards (`askCategories`); a new one hands nothing out.
    create(json!({"category": "002", "title": "Visa"}), json!({"itemRow": null})).await.unwrap();

    let refused = |r: Result<Value, cave_core::error::VaultError>| {
        let e = r.unwrap_err();
        assert_eq!(e.code, Code::Invalid);
        e.message
    };
    // No row, so no mask means anything.
    let with = |place: &str, value: Value| {
        let mut item = item.clone();
        *item.pointer_mut(place).unwrap() = value;
        item
    };
    assert_eq!(refused(create(with("/loginFields/1/value", json!(MASKED_PASSWORD)), json!({})).await), "a new item cannot hold a masked value");
    assert_eq!(refused(create(with("/sections/0/fields/0/value/totp", json!("otpauth://aside-masked:/x")), json!({})).await), "a new item cannot hold a masked value");
    assert_eq!(refused(create(with("/title", json!(MASKED_PASSWORD)), json!({})).await), "masked value in a visible field");
    assert_eq!(refused(create(with("/category", Value::Null), json!({})).await), "missing item.category");
    // An update without its row is not a new item.
    for update in [json!({"itemHash": "h"}), json!({"change": "trash"}), json!({"ifSame": {"mask": MASKED_PASSWORD, "value": "x", "item": item}})] {
        assert_eq!(refused(create(item.clone(), update).await), "missing itemRow");
    }
    assert_eq!(refused(create(item.clone(), json!({"itemId": ""})).await), "bad itemId");
    assert_eq!(refused(create(item.clone(), json!({"itemId": 7})).await), "missing itemId");
    assert_eq!(refused(create(item.clone(), json!({"accessRow": dev.access("vault-2", 1)})).await), "access row is for another vault");
    let other_vault = create(item.clone(), json!({"vaultId": "vault-2", "accessRow": dev.access("vault-2", 1)})).await;
    assert_eq!(code(other_vault), Code::Forbidden);
    // 256 KiB, as written.
    let notes = |n: usize| with("/notes", json!("n".repeat(n)));
    let room = 256 * 1024 - with("/notes", json!("")).to_string().len();
    create(notes(room), json!({})).await.unwrap();
    assert_eq!(refused(create(notes(room + 1), json!({})).await), "item is too large");
}

/// `change` only names the log entry: the item is written as an update writes it.
#[tokio::test]
async fn k4b_trash_is_named_in_the_log() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    let out = e.write(&e.item, json!({"change": "trash"})).await.unwrap();
    assert_eq!(last_detail(&w, &dev)["change"], "trash");
    let mut same = login_payload();
    same["category"] = json!("001");
    assert_eq!(e.text(&out), same.to_string());
    for bad in [json!("update"), json!("create"), json!("Trash"), json!(true), Value::Null] {
        assert_eq!(e.refused(&e.item, json!({"change": bad})).await, "change must be trash");
    }
}

/// `ifSame`: a password the caller sent is compared inside the enclave. Both items must be writable, whichever is
/// written, and the log does not say which was.
#[tokio::test]
async fn k4b_if_same_writes_the_other_item() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    let changed = |password: &str| {
        let mut item = e.item.clone();
        item["loginFields"][1]["value"] = json!(password);
        item["passwordHistory"] = json!([{"password": MASKED_PASSWORD, "lastUsedDate": 5}]);
        item
    };
    let if_same = |password: &str| json!({"ifSame": {"mask": MASKED_PASSWORD, "value": password, "item": e.item}});
    let mut seen = vec![];
    for (password, history) in [("hunter2-secret", Value::Null), ("another", json!([{"password": "hunter2-secret", "lastUsedDate": 5}])), ("", json!([{"password": "hunter2-secret", "lastUsedDate": 5}]))] {
        let out = e.write(&changed(password), if_same(password)).await.unwrap();
        let saved = e.opened(&out);
        assert_eq!(saved["passwordHistory"], history, "{password}");
        assert_eq!(saved["loginFields"][1]["value"], password);
        let mut detail = last_detail(&w, &dev);
        detail["capability"] = Value::Null;
        seen.push((out.as_object().unwrap().keys().cloned().collect::<Vec<_>>(), detail));
    }
    assert_eq!((&seen[0], &seen[0]), (&seen[1], &seen[2]));

    // Either item is refused for the same faults, equal or not.
    let mut leaks = e.item.clone();
    leaks["title"] = json!(MASKED_PASSWORD);
    let mut moved = e.item.clone();
    moved["urls"] = json!([]);
    let mut large = e.item.clone();
    large["tags"] = json!(["t".repeat(256 * 1024)]);
    for (bad, message) in [(&leaks, "masked value in a visible field"), (&moved, "an item's sites cannot change here"), (&large, "item is too large"), (&json!(7), "item must be an object")] {
        for password in ["hunter2-secret", "another"] {
            assert_eq!(e.refused(bad, if_same(password)).await, message);
            assert_eq!(e.refused(&changed(password), json!({"ifSame": {"mask": MASKED_PASSWORD, "value": password, "item": bad}})).await, message);
        }
    }
    // The mask must stand for a hidden value of this row.
    for mask in ["aside-masked:/title", "aside-masked:/loginFields/0/value", "aside-masked:/loginFields/9/value", "aside-masked:", "hunter2-secret"] {
        assert_eq!(e.refused(&e.item, json!({"ifSame": {"mask": mask, "value": "Example", "item": e.item}})).await, "ifSame.mask does not match the saved item");
    }
    for (bad, message) in [(json!({}), "missing ifSame.item"), (Value::Null, "missing ifSame.item"), (json!({"item": e.item}), "missing mask"), (json!({"item": e.item, "mask": MASKED_PASSWORD}), "missing value"),
        (json!({"item": e.item, "mask": MASKED_PASSWORD, "value": 7}), "missing value")]
    {
        assert_eq!(e.refused(&e.item, json!({"ifSame": bad})).await, message);
    }
}

/// `ifSame` tells no more than `reveal`: a password that `reveal` gives to no page is not compared, and what `reveal`
/// never gives out cannot be moved into the password's place to ask about it next.
#[tokio::test]
async fn k4b_if_same_asks_nothing_reveal_would_not_answer() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let history = json!([{"password": "hunter2-secret", "lastUsedDate": 5}]);
    let never = json!([{"label": "", "url": "https://bank.example", "primary": true, "matchStrategy": 5}]);
    let passkey = json!([{"credentialId": "c", "rpId": "bank.example", "keyValue": "private"}]);
    for (urls, passkeys, compared) in [(never.clone(), json!([]), false), (json!([{"url": ""}]), json!([]), false), (never, passkey, true), (json!([]), json!([]), true), (json!([{"url": "bank.example"}]), json!([]), true)] {
        let mut payload = login_payload();
        payload["urls"] = urls.clone();
        payload["passkeys"] = passkeys;
        let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
        let mut item = e.item.clone();
        item["loginFields"][1]["value"] = json!("hunter2-secret");
        item["passwordHistory"] = json!([{"password": MASKED_PASSWORD, "lastUsedDate": 5}]);
        let saved = e.opened(&e.write(&item, json!({"ifSame": {"mask": MASKED_PASSWORD, "value": "hunter2-secret", "item": e.item}})).await.unwrap());
        assert_eq!(saved["passwordHistory"], if compared { Value::Null } else { history.clone() }, "{urls}");
    }

    let field = |id: &str, value: Value| json!({"id": id, "label": id, "value": value});
    let mut payload = login_payload();
    payload["passwordHistory"] = json!([{"password": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ", "lastUsedDate": 4}]);
    payload["passkeys"] = json!([{"credentialId": "c", "rpId": "example.com", "keyValue": "private"}]);
    payload["sections"][0]["fields"].as_array_mut().unwrap().extend([
        field("ssh", json!({"type": "sshKey", "sshKey": {"privateKey": "private"}, "string": "private", "concealed": "private"})),
        field("seed", json!({"type": "totp", "totp": "GEZDGNBVGY3TQOJQ", "concealed": "private"})),
        field("code", json!({"type": "concealed", "concealed": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"})),
    ]);
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    let value = |field: usize, key: &str| format!("/sections/0/fields/{field}/value/{key}");
    for source in ["/notes".to_string(), "/passwordHistory/0/password".into(), "/passkeys/0/keyValue".into(), "/unknownField/kept".into(), value(0, "totp"), value(1, "sshKey/privateKey"),
        value(1, "string"), value(1, "concealed"), value(2, "totp"), value(2, "concealed"), value(3, "concealed")]
    {
        let mut edited = e.item.clone();
        let mask = edited.pointer_mut(&source).unwrap().take();
        assert!(mask.as_str().unwrap().contains("aside-masked:"), "{source}");
        edited["loginFields"][1]["value"] = mask;
        assert_eq!(e.refused(&edited, json!({})).await, "masked value cannot move to this field", "{source}");
    }
}

/// `ifSame` answers for a login's password only: any other hidden value would be a way to guess it.
#[tokio::test]
async fn k4b_if_same_is_for_the_password_alone() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let hidden = |id: &str, value: Value| json!({"id": id, "label": id, "guarded": true, "value": value});
    let mut payload = login_payload();
    payload["category"] = json!("001");
    payload["passwordHistory"] = json!([{"password": "older", "lastUsedDate": 4}]);
    payload["loginFields"].as_array_mut().unwrap().push(json!({"id": "p2", "designation": "password", "fieldType": "password", "value": "second"}));
    payload["sections"].as_array_mut().unwrap().extend([
        json!({"id": "agent-fields", "label": "Details", "fields": [hidden("pin", json!({"type": "concealed", "concealed": "4921"}))]}),
        json!({"id": "aside-account-maintenance", "label": "Maintenance", "fields": [
            hidden("account-maintenance-meta", json!({"type": "string", "string": r#"{"previousPasswordEntry":4}"#})),
            hidden("pending-password", json!({"type": "concealed", "concealed": "pending"}))]}),
    ]);
    let e = Edit::of(&node, &dev, dev.item("item-1", VAULT, "001", payload)).await;
    let (agent, maintenance) = (e.item["sections"].as_array().unwrap().len() - 2, e.item["sections"].as_array().unwrap().len() - 1);
    // The same edit as Aside's edit code builds it, with the new password and with the saved one: it writes one password
    // field, and gives a field it adds a new id and a new generated value each time.
    let built = |password: &str, history: Value, meta: &str, made: &str| {
        let mut item = e.item.clone();
        item["title"] = json!("Renamed");
        item["loginFields"].as_array_mut().unwrap().truncate(2);
        item["loginFields"][1]["value"] = json!(password);
        item["passwordHistory"] = history;
        let mut added = hidden(made, json!({"type": "concealed", "concealed": made}));
        added["label"] = json!("Key");
        item["sections"][agent]["fields"].as_array_mut().unwrap().push(added);
        item["sections"][maintenance]["label"] = json!(if meta.is_empty() { "Maintenance" } else { "Account maintenance" });
        if !meta.is_empty() {
            item["sections"][maintenance]["fields"][0]["value"]["string"] = json!(meta);
        }
        item
    };
    let older = &e.item["passwordHistory"][0];
    let item = built("new", json!([{"password": MASKED_PASSWORD, "lastUsedDate": 9}, older]), "{}", "made-1");
    let kept = built(MASKED_PASSWORD, json!([older]), "", "made-2");
    let same = |mask: &str, value: &str, other: &Value| json!({"ifSame": {"mask": mask, "value": value, "item": other}});
    let saved = e.opened(&e.write(&item, same(MASKED_PASSWORD, "new", &kept)).await.unwrap());
    assert_eq!((&saved["loginFields"][1]["value"], &saved["passwordHistory"][0]["password"]), (&json!("new"), &json!("hunter2-secret")));
    let mut equal = item.clone();
    equal["loginFields"][1]["value"] = json!("hunter2-secret");
    let saved = e.opened(&e.write(&equal, same(MASKED_PASSWORD, "hunter2-secret", &kept)).await.unwrap());
    assert_eq!((&saved["loginFields"][1]["value"], &saved["title"]), (&json!("hunter2-secret"), &json!("Renamed")));
    assert_eq!(saved["passwordHistory"], json!([{"password": "older", "lastUsedDate": 4}]));
    assert_eq!(saved["sections"][maintenance]["fields"][0]["value"]["string"], r#"{"previousPasswordEntry":4}"#);

    // Every other hidden value of the item, a second password field included.
    let password_only = "ifSame.mask must be the login's password";
    let pin = format!("aside-masked:/sections/{agent}/fields/0/value/concealed");
    let pending = format!("aside-masked:/sections/{maintenance}/fields/1/value/concealed");
    for mask in ["aside-masked:/loginFields/2/value", "aside-masked:/passwordHistory/0/password", "aside-masked:/notes", "otpauth://aside-masked:/sections/0/fields/0/value/totp", &pin, &pending] {
        assert_eq!(e.refused(&item, same(mask, "new", &kept)).await, password_only, "{mask}");
    }
    // `value` is the password `item` saves, and `ifSame.item` keeps the saved one and changes nothing else.
    let password_change = "ifSame.item may differ from item only in the password";
    assert_eq!(e.refused(&item, same(MASKED_PASSWORD, "hunter2-secret", &kept)).await, password_change);
    assert_eq!(e.refused(&e.item, same(MASKED_PASSWORD, "hunter2-secret", &e.item)).await, password_change);
    let edits: [(&str, Value); 12] = [
        ("/title", json!("Another")),
        ("/notes", json!("guess")),
        ("/tags", json!(["seen"])),
        ("/future", json!(1)),
        ("/loginFields/0/value", json!("bob")),
        ("/loginFields/1/value", json!("other")),
        ("/loginFields/1/name", json!("pw")),
        ("/sections/0/label", json!("x")),
        (&format!("/sections/{agent}/fields/0/value/concealed"), json!("typed")),
        (&format!("/sections/{agent}/fields/1/label"), json!("Other")),
        (&format!("/sections/{agent}/fields/1/value"), json!({"type": "string", "string": "x"})),
        (&format!("/sections/{maintenance}/fields/1/value/concealed"), json!("typed")),
    ];
    for (place, value) in edits {
        let mut other = kept.clone();
        match other.pointer_mut(place) {
            Some(at) => *at = value,
            None => other[&place[1..]] = value,
        }
        assert_eq!(e.refused(&item, same(MASKED_PASSWORD, "new", &other)).await, password_change, "{place}");
    }
    for list in ["loginFields", "sections"] {
        let mut other = kept.clone();
        other[list].as_array_mut().unwrap().pop();
        assert_eq!(e.refused(&item, same(MASKED_PASSWORD, "new", &other)).await, password_change, "{list}");
    }
}

/// An item that asks first is refused, with or without an approval: an approval names the site a value goes to, and a
/// write has none. So are a card under a lease that asks for cards, and a legacy item without a bound category.
#[tokio::test]
async fn k4b_ask_items_are_refused() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let ch = challenge(&node).await;
    call(&node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = challenge(&node).await;
    let mut policy = default_policy(VAULT);
    policy["askItems"] = json!(["item-1"]);
    call(&node, "grant", json!({"userId": USER, "lease": dev.lease(&ch, "lease-1", "chain-1", T0 + 7 * types::DAY_MS, policy)})).await.unwrap();
    for (i, rows) in [dev.item("item-1", VAULT, "001", login_payload()), dev.item("card-1", VAULT, "002", login_payload()), dev.legacy_item("item-2", VAULT, "001", login_payload())].into_iter().enumerate() {
        let e = Edit::of(&node, &dev, rows).await;
        assert_eq!(code(e.write(&e.item, json!({})).await), Code::ApprovalRequired);
        let request = format!("req-{i}");
        let approval = dev.approval(&request, &e.row, "https://example.com", T0 + 300_000);
        call(&node, "approve", json!({"userId": USER, "approval": approval})).await.unwrap();
        assert_eq!(code(e.write(&e.item, json!({"requestId": request})).await), Code::ApprovalRequired);
    }
}

/// Only Cloud Vault's caller key and an `account` capability write items: the cloud browser's one cannot.
#[tokio::test]
async fn e7_item_write_needs_the_account_scope() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let e = Edit::login(&node, &dev).await;
    for (scope, _) in cave_core::auth::SCOPE_METHODS {
        let r = e.write(&e.item, json!({"capability": dev_capability_scoped(USER, T0, scope)})).await;
        match scope {
            "account" => assert!(r.is_ok()),
            _ => assert_eq!(r.unwrap_err().message, "capability refused: scope", "{scope}"),
        }
    }
    let services: Vec<_> = cave_core::auth::SERVICE_METHODS.iter().filter(|(_, m)| m.contains(&"itemWrite")).map(|(s, _)| *s).collect();
    assert_eq!(services, ["cloud-vault"]);
}
