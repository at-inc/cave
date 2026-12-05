//! Ported from the independent review (F1-F10): each test asserts the secure behaviour and is named after the
//! invariant it protects.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use cave_core::error::{Code, Result as VResult, VaultError};
use cave_core::node::{Boot, Config, Env, Node};
use cave_core::release::Trust;
use cave_core::testing::*;
use cave_core::traits::{Kms, ObjectStore};
use cave_core::{attest, b64, epoch, jcs, keys, types};
use zeroize::Zeroizing;

const USER: &str = "victim-user-0001";
const ATTACKER: &str = "operator-made-user-0002";
const VAULT: &str = "personal-vault-1";
const LOG: &str = "log";
const T0: u64 = 1_795_608_000_000;

fn trust() -> Trust {
    cave_core::release::dev::staging_trust()
}

struct World {
    store: Arc<MemStore>,
    clock: Arc<TestClock>,
}

impl World {
    fn new() -> Self {
        Self { store: Arc::new(MemStore::default()), clock: TestClock::new(T0) }
    }
    fn env_with(&self, version: u64, kms: Arc<dyn Kms>) -> Env {
        Env {
            store: self.store.clone(),
            clock: self.clock.clone(),
            attestor: Arc::new(TestAttestor::new(version, self.clock.clone())),
            kms,
            egress: Arc::new(TestEgress::default()),
        }
    }
    fn env(&self, version: u64) -> Env {
        let pcrs = dev_pcrs(version);
        self.env_with(version, Arc::new(TestKms { master: [42; 32], image: cave_core::traits::hex(&pcrs[0]) }))
    }
    fn cfg(version: u64) -> Config {
        Self::cfg_with(version, &[])
    }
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
    async fn replica(&self) -> Arc<Node> {
        Node::boot(self.env(1), Self::cfg(1), Boot::Sealed).await.unwrap()
    }
}

async fn call(node: &Node, method: &str, body: Value) -> VResult<Value> {
    signed_call(node, method, body).await
}
async fn challenge_for(node: &Node, user: &str) -> Value {
    call(node, "challenge", json!({"userId": user, "deviceNonce": b64::encode([7u8; 16])})).await.unwrap()["challenge"].clone()
}
fn code(r: VResult<Value>) -> Code {
    r.expect_err("expected an error").code
}
fn login_payload() -> Value {
    json!({
        "title": "Example", "subtitle": "alice", "urls": [{"label": "", "url": "https://example.com", "primary": true}],
        "loginFields": [
            {"id": "u", "name": "username", "fieldType": "text", "designation": "username", "value": "alice@example.com"},
            {"id": "p", "name": "password", "fieldType": "password", "designation": "password", "value": "hunter2-secret"}
        ],
        "sections": [], "notes": "", "passkeys": []
    })
}
fn card_payload() -> Value {
    json!({"title": "Visa", "subtitle": "", "urls": [], "loginFields": [], "notes": "",
        "sections": [{"id": "card", "label": "", "fields": [{"id": "ccnum", "label": "number", "guarded": true,
            "value": {"type": "creditCardNumber", "creditCardNumber": "4111111111111111"}}]}]})
}
async fn setup_user(node: &Node, dev: &Device, user: &str, lease_id: &str) -> Value {
    let ch = challenge_for(node, user).await;
    call(node, "pin", json!({"userId": user, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = challenge_for(node, user).await;
    let lease = dev.lease(&ch, lease_id, "chain-1", T0 + 7 * types::DAY_MS, default_policy(VAULT));
    call(node, "grant", json!({"userId": user, "lease": lease})).await.unwrap();
    lease
}
async fn reveal_as(node: &Node, user: &str, row: &Value, access: &Value) -> VResult<Value> {
    call(node, "reveal", json!({"userId": user, "itemRow": row, "accessRow": access, "field": "password",
        "origin": "https://www.example.com/login"})).await
}

// ── F1: lease-secret cache is keyed by leaseId alone, across users ──────────────────────────────────────────

#[tokio::test]
async fn k1_f1_lease_secret_cache_is_per_user_and_lease() {
    let w = World::new();
    let node = w.node().await;
    let victim = Device::new(USER, 1);
    setup_user(&node, &victim, USER, "lease-1").await;
    // Operator creates its own account (TOFU pin) and grants a lease reusing the victim's leaseId.
    let attacker = Device::new(ATTACKER, 9);
    setup_user(&node, &attacker, ATTACKER, "lease-1").await;
    // Evict the cache entry: a grant that fails after its secrets were cached (Conflict) removes it.
    let ch = challenge_for(&node, ATTACKER).await;
    let dup = attacker.lease(&ch, "lease-1", "chain-1", T0 + types::DAY_MS, default_policy(VAULT));
    assert_eq!(code(call(&node, "grant", json!({"userId": ATTACKER, "lease": dup})).await), Code::Conflict);
    // Re-cache the victim's secrets under "lease-1" with an unlogged overview call.
    let (row, access) = victim.item("item-1", VAULT, "001", login_payload());
    call(&node, "overview", json!({"userId": USER, "rows": [{"itemRow": row, "accessRow": access}]})).await.unwrap();
    // Reveal as the attacker's user with the victim's item rows.
    let r = reveal_as(&node, ATTACKER, &row, &access).await;
    assert!(r.is_err(), "LEAK: attacker user got the victim's password: {:?}", r.ok());
}

// ── F2: a hot replica's put lands over a delete marker that hides another replica's revoke ─────────────────

#[tokio::test]
async fn g4_f2_delete_marker_over_another_replicas_revoke_freezes() {
    let w = World::new();
    let a = w.node().await;
    let b = w.replica().await;
    let dev = Device::new(USER, 1);
    setup_user(&a, &dev, USER, "lease-1").await;
    let (row, access) = dev.item("item-1", VAULT, "001", login_payload());
    reveal_as(&a, USER, &row, &access).await.unwrap(); // a caches head
    let ch = challenge_for(&b, USER).await;
    call(&b, "revoke", json!({"userId": USER, "revoke": dev.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    let keys = w.store.keys(LOG, &format!("v1/{USER}/"));
    w.store.add_delete_marker(LOG, keys.last().unwrap()); // hide the revoke
    let r = reveal_as(&a, USER, &row, &access).await;
    assert!(r.is_err(), "LEAK: released after a revoke hidden by a delete marker: {:?}", r.ok());
}

// ── F3: an approval can be re-submitted after it was consumed ───────────────────────────────────────────────

#[tokio::test]
async fn r2_f8_consumed_approval_is_not_replayable() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup_user(&node, &dev, USER, "lease-1").await;
    let (row, access) = dev.item("card-1", VAULT, "002", card_payload());
    let body = json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "card.ccnum",
        "origin": "https://shop.example/checkout", "requestId": "req-1"});
    let approval = dev.approval("req-1", &row, "https://shop.example", T0 + 300_000);
    call(&node, "approve", json!({"userId": USER, "approval": approval})).await.unwrap();
    call(&node, "reveal", body.clone()).await.unwrap();
    // Operator replays the same signed approval.
    let replay = call(&node, "approve", json!({"userId": USER, "approval": approval})).await;
    let second = call(&node, "reveal", body).await;
    assert!(replay.is_err() || second.is_err(), "approval replayed: second release {:?}", second.ok());
}

// ── F4: category and itemId are operator plaintext; relabeling skips askCategories / askItems ──────────────

#[tokio::test]
async fn k4_f6_relabelled_card_still_needs_approval() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup_user(&node, &dev, USER, "lease-1").await;
    let (mut row, access) = dev.item("card-1", VAULT, "002", card_payload());
    let body = |row: &Value| json!({"userId": USER, "itemRow": row, "accessRow": access, "field": "card.ccnum",
        "origin": "https://anything.example"});
    assert_eq!(code(call(&node, "reveal", body(&row)).await), Code::ApprovalRequired);
    row["metadata"]["category"] = json!("001"); // the operator says it is a login
    let r = call(&node, "reveal", body(&row)).await;
    assert!(r.is_err(), "LEAK: card number released without approval: {:?}", r.ok());
}

// ── F5: OPAQUE loginFinish is replayable and every replay clears the attempt counter ───────────────────────

mod opaque_client {
    use opaque_ke::*;
    use rand_core::OsRng;
    use cave_core::opaque::Suite;
    pub fn reg_start(pw: &[u8]) -> (ClientRegistration<Suite>, Vec<u8>) {
        let r = ClientRegistration::<Suite>::start(&mut OsRng, pw).unwrap();
        (r.state, r.message.serialize().to_vec())
    }
    pub fn reg_finish(st: ClientRegistration<Suite>, pw: &[u8], resp: &[u8]) -> Vec<u8> {
        st.finish(&mut OsRng, pw, RegistrationResponse::deserialize(resp).unwrap(), ClientRegistrationFinishParameters::default())
            .unwrap()
            .message
            .serialize()
            .to_vec()
    }
    pub fn login_start(pw: &[u8]) -> (ClientLogin<Suite>, Vec<u8>) {
        let r = ClientLogin::<Suite>::start(&mut OsRng, pw).unwrap();
        (r.state, r.message.serialize().to_vec())
    }
    pub fn login_finish(st: ClientLogin<Suite>, pw: &[u8], resp: &[u8]) -> Option<Vec<u8>> {
        st.finish(&mut OsRng, pw, CredentialResponse::deserialize(resp).unwrap(), ClientLoginFinishParameters::default())
            .ok()
            .map(|f| f.message.serialize().to_vec())
    }
}

#[tokio::test]
async fn k2_f7_recovery_attempts_bounded_under_finish_replay() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup_user(&node, &dev, USER, "lease-1").await;
    let pw = b"correct horse";
    let (st, req) = opaque_client::reg_start(pw);
    let r = call(&node, "passwordRecovery", json!({"userId": USER, "step": "registerStart", "registrationRequest": b64::encode(&req)})).await.unwrap();
    let rec_bytes = opaque_client::reg_finish(st, pw, &b64::decode(r["registrationResponse"].as_str().unwrap()).unwrap());
    let rec = b64::encode(&rec_bytes);
    let envelope = "envelope-R-under-export-key".to_string();
    let ch = challenge_for(&node, USER).await;
    let auth = dev.sign(json!({"v": 1, "kind": "recovery", "userId": USER, "action": "register",
        "recordHash": b64::encode(keys::sha256(&rec_bytes)), "envelopeHash": b64::encode(keys::sha256(envelope.as_bytes())),
        "at": ch["at"], "nonce": ch["nonce"]}));
    call(&node, "passwordRecovery", json!({"userId": USER, "step": "registerFinish", "registrationRecord": rec,
        "envelope": envelope, "authorization": auth})).await.unwrap();
    // A legitimate recovery the operator relays (and records).
    let (cst, creq) = opaque_client::login_start(pw);
    let s = call(&node, "passwordRecovery", json!({"userId": USER, "step": "loginStart", "startLoginRequest": b64::encode(&creq)})).await.unwrap();
    let fin = opaque_client::login_finish(cst, pw, &b64::decode(s["loginResponse"].as_str().unwrap()).unwrap()).unwrap();
    let legit = json!({"userId": USER, "step": "loginFinish", "loginId": s["loginId"], "finishLoginRequest": b64::encode(&fin)});
    call(&node, "passwordRecovery", legit.clone()).await.unwrap();
    // Operator: guess, replay the legit finish when close to the limit, guess again.
    let mut guesses = 0;
    for round in 0..4 {
        for _ in 0..9 {
            let (gst, greq) = opaque_client::login_start(b"wrong guess");
            let g = call(&node, "passwordRecovery", json!({"userId": USER, "step": "loginStart", "startLoginRequest": b64::encode(&greq)})).await;
            if let Ok(g) = g {
                guesses += 1;
                assert!(opaque_client::login_finish(gst, b"wrong guess", &b64::decode(g["loginResponse"].as_str().unwrap()).unwrap()).is_none());
            }
        }
        let _ = round;
        let _ = call(&node, "passwordRecovery", legit.clone()).await; // replay
    }
    assert!(guesses <= 10, "attempt limit bypassed: {guesses} online guesses inside one 5-minute window");
}

// ── F6: Boot::Sealed opens an operator-planted bundle; nothing but GenerateDataKey checks the KMS key (E1) ──

/// The operator's permissive KMS key: the operator knows `master`. GenerateDataKey is where the real AwsKms
/// checks E1; here it refuses, so any success proves the check never ran.
struct OperatorKms {
    inner: TestKms,
    generates: AtomicU64,
}
#[async_trait]
impl Kms for OperatorKms {
    async fn verify_key(&self, _key_id: &str) -> VResult<()> {
        Err(VaultError::forbidden("KMS key policy differs from the release template; refusing to use it"))
    }
    async fn generate_data_key(&self, _key_id: &str) -> VResult<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        self.generates.fetch_add(1, Ordering::SeqCst);
        Err(VaultError::forbidden("KMS key policy differs from the release template; refusing to seal"))
    }
    async fn decrypt(&self, key_id: &str, blob: &[u8]) -> VResult<Zeroizing<[u8; 32]>> {
        self.inner.decrypt(key_id, blob).await
    }
}

async fn operator_seal(kms: &TestKms, key: &str, plaintext: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let (blob, dk) = kms.generate_data_key("k").await.unwrap();
    let nonce = keys::random::<24>();
    let ct = XChaCha20Poly1305::new((&*dk).into()).encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: key.as_bytes() }).unwrap();
    jcs::to_vec(&json!({"v": 1, "kmsKeyId": "k", "blob": b64::encode(blob), "nonce": b64::encode(nonce), "ct": b64::encode(ct)})).unwrap()
}

fn operator_bundle() -> (Value, [u8; 32]) {
    let signing_seed = [0x51u8; 32];
    let setup = opaque_ke::ServerSetup::<cave_core::opaque::Suite>::new(&mut rand_core::OsRng).serialize().to_vec();
    (
        json!({"v": 1, "signingSeed": b64::encode(signing_seed), "macKey": b64::encode([0x52u8; 32]), "stateKey": b64::encode([0x53u8; 32]),
               "profileRoot": b64::encode([0x54u8; 32]), "opaqueSetup": b64::encode(setup)}),
        signing_seed,
    )
}

#[tokio::test]
async fn e1_f3_boot_refuses_an_unchecked_kms_key() {
    let w = World::new();
    let release = cave_core::traits::hex(&dev_pcrs(1)[0]);
    let op = TestKms { master: [0x99; 32], image: "operator".into() };
    let (bundle, _) = operator_bundle();
    w.store.put_if_absent("sealed", &format!("v1/{release}/bundle"), operator_seal(&op, &format!("v1/{release}/bundle"), &jcs::to_vec(&bundle).unwrap()).await).await.unwrap();
    let mut epoch_privs = std::collections::BTreeMap::new();
    for id in epoch::offered(T0) {
        let k = [0x60u8 + epoch_privs.len() as u8; 32];
        let name = format!("v1/{release}/epochs/{id}");
        w.store.put_if_absent("sealed", &name, operator_seal(&op, &name, &k).await).await.unwrap();
        epoch_privs.insert(id, k);
    }
    let kms = Arc::new(OperatorKms { inner: op, generates: AtomicU64::new(0) });
    let booted = Node::boot(w.env_with(1, kms.clone()), World::cfg(1), Boot::Sealed).await;
    let Ok(node) = booted else { return }; // refusing to boot is the secure outcome
    let ch = challenge_for(&node, USER).await;
    let known: Vec<bool> = ch["epochs"].as_array().unwrap().iter().map(|e| {
        let id = e["id"].as_str().unwrap();
        epoch_privs.get(id).is_some_and(|k| b64::encode(keys::x25519_public(k)) == e["pub"].as_str().unwrap())
    }).collect();
    panic!("node booted on operator keys without any E1 check (GenerateDataKey calls: {}); attested epoch pubs operator-known: {known:?}",
        kms.generates.load(Ordering::SeqCst));
}

// ── F7: Boot::Forward accepts any HPKE payload sealed to its ephemeral key (no sender authentication) ─────

#[tokio::test]
async fn e2_f4_successor_refuses_keys_from_a_non_predecessor() {
    let w = World::new();
    // Release 2 lists release 1. The operator answers in release 1's name: it has release 1's (public) bundle and
    // id, but no attestation from release 1 over this payload.
    let v1 = dev_release(1, &[], T0);
    let v2 = dev_release(2, &[v1.id], T0);
    let (bundle, seed) = operator_bundle();
    let op_epoch = [0x70u8; 32];
    let epochs: serde_json::Map<String, Value> = epoch::offered(T0).iter().map(|id| (id.clone(), Value::String(b64::encode(op_epoch)))).collect();
    let aad = v2.id;
    let (giver_bundle, giver_id) = (v1.bundle_b64(), v1.id_hex());
    let send = move |req: Value| -> cave_core::node::futures_lite::BoxedResult {
        Box::pin(async move {
            // The operator, not the predecessor, answers: it reads the ephemeral key from the attestation.
            let doc = attest::verify(&b64::decode(req["attestation"].as_str().unwrap())?, &attest::pem_to_der(DEV_ROOT_CRT)?)?;
            let eph: [u8; 32] = doc.public_key.unwrap().try_into().unwrap();
            let payload = jcs::to_vec(&json!({"bundle": bundle, "epochs": epochs}))?;
            Ok(json!({"sealed": b64::encode(keys::hpke_seal(&eph, keys::HPKE_INFO_FORWARD, &aad, &payload)?),
                "from": giver_id, "bundle": giver_bundle}))
        })
    };
    let booted = Node::boot(w.env(2), World::cfg_with(2, &[v1.id]), Boot::Forward { send: Box::new(send) }).await;
    let Ok(node) = booted else { return };
    let op_pub = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let ch = challenge_for(&node, USER).await;
    let epoch_known = ch["epochs"].as_array().unwrap().iter().any(|e| e["pub"].as_str() == Some(&b64::encode(keys::x25519_public(&op_epoch))));
    panic!("successor booted on operator-forged keys: signing key operator-known={}, attested epoch pub operator-known={epoch_known}",
        node.signing_pub() == op_pub);
}

// ── F8: overview of a malformed (but validly encrypted) item panics ────────────────────────────────────────

#[tokio::test]
async fn f9_no_panic_on_odd_item_shapes() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup_user(&node, &dev, USER, "lease-1").await;
    let mut p = login_payload();
    p["passwordHistory"] = json!(["old-password-as-a-bare-string"]);
    let (row, access) = dev.item("item-x", VAULT, "001", p);
    let node2 = node.clone();
    let h = tokio::spawn(async move { call(&node2, "overview", json!({"userId": USER, "rows": [{"itemRow": row, "accessRow": access}]})).await });
    let r = h.await;
    assert!(r.is_ok(), "overview panicked (release profile has panic = \"abort\": the whole enclave process dies)");
}

// ── F9: rotation away from a reset key never takes effect ──────────────────────────────────────────────────

#[tokio::test]
async fn r1_f10_rotation_after_reset_replaces_the_reset_key() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup_user(&node, &dev, USER, "lease-1").await;
    let k2 = Device::new(USER, 2); // the user's post-reset key (lost devices, email reset)
    let ch = challenge_for(&node, USER).await;
    let req = k2.sign(json!({"v": 1, "kind": "reset", "action": "request", "userId": USER, "resetId": "r-1",
        "accountPub": k2.account_pub(), "logPub": k2.log_pub(), "at": ch["at"], "nonce": ch["nonce"], "emailProof": "x"}));
    call(&node, "reset", json!({"userId": USER, "reset": req})).await.unwrap();
    w.clock.advance(7 * types::DAY_MS + 1);
    // K2 later leaks; the user rotates K2 -> K3 (signed by K3, prevSig by K2).
    let k3 = Device::new(USER, 3);
    let ch = challenge_for(&node, USER).await;
    let mut pin = json!({"v": 1, "kind": "pin", "userId": USER, "accountPub": k3.account_pub(), "logPub": k3.log_pub(),
        "at": ch["at"], "nonce": ch["nonce"]});
    let msg = jcs::to_vec(&pin).unwrap();
    use ed25519_dalek::Signer as _;
    pin["prevSig"] = json!(b64::encode(k2.signing().sign(&msg).to_bytes()));
    pin["sig"] = json!(b64::encode(k3.signing().sign(&msg).to_bytes()));
    call(&node, "pin", json!({"userId": USER, "pin": pin})).await.unwrap();
    // The leaked K2 must no longer sign leases.
    let ch = challenge_for(&node, USER).await;
    let lease = k2.lease(&ch, "lease-k2", "c2", w.clock.now.load(Ordering::SeqCst) + types::DAY_MS, default_policy(VAULT));
    let r = call(&node, "grant", json!({"userId": USER, "lease": lease})).await;
    assert!(r.is_err(), "rotated-away reset key still grants leases");
}
