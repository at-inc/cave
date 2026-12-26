//! One-time secrets (spec/aside-vault §3 K7-K9): a value sealed on the device to the Cloud keyset, opened only here,
//! for one field or one request at a time, logged without the value, and refused for good once closed.

use std::sync::Arc;

use serde_json::{json, Value};
use cave_core::error::{Code, VaultError};
use cave_core::node::{Boot, Config, Env, Node};
use cave_core::once::{self, HPKE_INFO_ONCE};
use cave_core::testing::*;
use cave_core::{attest, b64, jcs, keys, log, types};

const USER: &str = "7f9c2ba4-e88f-4d2a-9b6f-000000000001";
const OTHER: &str = "7f9c2ba4-e88f-4d2a-9b6f-000000000002";
const VAULT: &str = "personal-vault-1";
const LOG: &str = "log";
const ONCE: &str = "3b2f8f0e-6c1d-4a7e-9f00-000000000001";
/// 2026-11-25 12:00 UTC.
const T0: u64 = 1_795_608_000_000;

struct World {
    store: Arc<MemStore>,
    clock: Arc<TestClock>,
    egress: Arc<TestEgress>,
}

impl World {
    fn new() -> Self {
        Self { store: Arc::new(MemStore::default()), clock: TestClock::new(T0), egress: Arc::new(TestEgress::default()) }
    }

    fn env(&self) -> Env {
        let pcrs = dev_pcrs(1);
        Env {
            store: self.store.clone(),
            clock: self.clock.clone(),
            attestor: Arc::new(TestAttestor::new(1, self.clock.clone())),
            kms: Arc::new(TestKms { master: [42; 32], image: cave_core::traits::hex(&pcrs[0]) }),
            egress: self.egress.clone(),
        }
    }

    fn cfg() -> Config {
        Config {
            log_bucket: LOG.into(),
            sealed_bucket: "sealed".into(),
            kms_key_id: "k".into(),
            trust: cave_core::release::dev::staging_trust(),
            release: dev_release(1, &[], T0),
            attestation_root: attest::pem_to_der(DEV_ROOT_CRT).unwrap(),
            auth: cave_core::auth::AuthKeys::dev(),
            dev: true,
        }
    }

    async fn node(&self) -> Arc<Node> {
        Node::boot(self.env(), Self::cfg(), Boot::Genesis).await.unwrap()
    }

    async fn replica(&self) -> Arc<Node> {
        Node::boot(self.env(), Self::cfg(), Boot::Sealed).await.unwrap()
    }
}

async fn call(node: &Node, method: &str, body: Value) -> Result<Value, VaultError> {
    signed_call(node, method, body).await
}

async fn challenge(node: &Node) -> Value {
    call(node, "challenge", json!({"userId": USER, "deviceNonce": b64::encode([7u8; 16])})).await.unwrap()["challenge"].clone()
}

async fn setup(node: &Node, dev: &Device) {
    setup_with(node, dev, default_policy(VAULT)).await
}

async fn setup_with(node: &Node, dev: &Device, policy: Value) {
    let ch = challenge(node).await;
    call(node, "pin", json!({"userId": USER, "pin": dev.pin(&ch)})).await.unwrap();
    let ch = challenge(node).await;
    let lease = dev.lease(&ch, "lease-1", "chain-1", T0 + 7 * types::DAY_MS, policy);
    call(node, "grant", json!({"userId": USER, "lease": lease})).await.unwrap();
}

/// What the device builds (packages/crypto once.ts): HPKE to the Cloud keyset, AAD = JCS(header).
fn seal(header: &Value, cloud_pub: &[u8; 32], fields: Value) -> String {
    let ct = keys::hpke_seal(cloud_pub, HPKE_INFO_ONCE, &jcs::to_vec(header).unwrap(), &jcs::to_vec(&json!({"fields": fields})).unwrap()).unwrap();
    b64::encode(jcs::to_vec(&json!({"header": header, "ct": b64::encode(ct)})).unwrap())
}

fn header(dev: &Device, kind: &str, host: &str) -> Value {
    json!({"v": 1, "userId": USER, "onceId": ONCE, "sessionId": "session-1", "kind": kind, "host": host,
        "keysetId": once::cloud_keyset_id(&dev.cloud_pub()), "issuedAt": T0, "expiresAt": T0 + types::DAY_MS})
}

fn login(dev: &Device) -> String {
    seal(&header(dev, "login", "accounts.example.com"), &dev.cloud_pub(), json!({"username": "alice", "password": "hunter2-once"}))
}

async fn reveal(node: &Node, sealed: &str, field: &str, origin: &str) -> Result<Value, VaultError> {
    call(node, "onceReveal", json!({"session": "cloud-browser", "userId": USER, "sealed": sealed, "field": field, "origin": origin})).await
}

fn refusal(r: Result<Value, VaultError>) -> (Code, String) {
    let e = r.expect_err("expected a refusal");
    (e.code, e.message)
}

/// The entry bodies of the user's log, opened with the device's log key.
fn bodies(w: &World, dev: &Device) -> Vec<Value> {
    let secret = keys::log_secret(&dev.root).to_bytes();
    w.store
        .keys(LOG, "v1/")
        .iter()
        .filter_map(|k| {
            let entry: Value = serde_json::from_slice(&w.store.first(LOG, k).unwrap()).unwrap();
            let sealed = b64::decode(entry["body"].as_str()?).unwrap();
            let plain = keys::hpke_open(&secret, keys::HPKE_INFO_LOG, &[], &sealed).ok()?;
            serde_json::from_slice(&plain).ok()
        })
        .collect()
}

#[tokio::test]
async fn k7_reveal_one_field_logged_without_the_value() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let sealed = login(&dev);
    assert_eq!(reveal(&node, &sealed, "password", "https://login.example.com/signin").await.unwrap()["value"], "hunter2-once");
    assert_eq!(reveal(&node, &sealed, "username", "https://accounts.example.com/").await.unwrap()["value"], "alice");
    let logged = bodies(&w, &dev);
    let release = logged.iter().find(|b| b["kind"] == "onceReveal").expect("release entry");
    assert_eq!((release["onceId"].as_str(), release["onceKind"].as_str(), release["host"].as_str()), (Some(ONCE), Some("login"), Some("accounts.example.com")));
    assert_eq!((release["field"].as_str(), release["sessionId"].as_str()), (Some("password"), Some("session-1")));
    assert!(!serde_json::to_string(&logged).unwrap().contains("hunter2-once"));
    assert_eq!(refusal(reveal(&node, &sealed, "otp", "https://accounts.example.com/").await).0, Code::NotFound);
}

#[tokio::test]
async fn k7_origin_must_share_the_registrable_domain() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let sealed = login(&dev);
    let mut off_site = url::Url::parse("https://example.com.invalid/").unwrap();
    off_site.query_pairs_mut().append_pair("redirect_uri", "https://accounts.example.com/");
    let r = reveal(&node, &sealed, "password", off_site.as_str()).await;
    assert_eq!(refusal(r), (Code::Forbidden, "no open tab matches this item".into()));
}

#[tokio::test]
async fn k7_expired_long_lived_future_and_other_user_refused() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let fields = json!({"password": "p"});
    let mut h = header(&dev, "login", "example.com");
    h["expiresAt"] = json!(T0 + types::DAY_MS + 1);
    let r = reveal(&node, &seal(&h, &dev.cloud_pub(), fields.clone()), "password", "https://example.com/").await;
    assert_eq!(refusal(r), (Code::Forbidden, "a one-time secret lives at most 24 hours".into()));

    let mut h = header(&dev, "login", "example.com");
    h["issuedAt"] = json!(T0 + 120_000);
    h["expiresAt"] = json!(T0 + 120_000 + 3_600_000);
    let r = reveal(&node, &seal(&h, &dev.cloud_pub(), fields.clone()), "password", "https://example.com/").await;
    assert_eq!(refusal(r), (Code::Forbidden, "this one-time secret was issued in the future".into()));

    let mut h = header(&dev, "login", "example.com");
    h["userId"] = json!(OTHER);
    let r = reveal(&node, &seal(&h, &dev.cloud_pub(), fields.clone()), "password", "https://example.com/").await;
    assert_eq!(refusal(r), (Code::Forbidden, "this one-time secret was sealed for another user".into()));

    let sealed = seal(&header(&dev, "login", "example.com"), &dev.cloud_pub(), fields);
    reveal(&node, &sealed, "password", "https://example.com/").await.unwrap();
    w.clock.advance(types::DAY_MS);
    let r = reveal(&node, &sealed, "password", "https://example.com/").await;
    assert_eq!(refusal(r), (Code::Forbidden, "this one-time secret expired".into()));
}

#[tokio::test]
async fn k7_tampered_header_and_unknown_members_refused() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let h = header(&dev, "login", "example.com");
    let ct = keys::hpke_seal(&dev.cloud_pub(), HPKE_INFO_ONCE, &jcs::to_vec(&h).unwrap(), br#"{"fields":{"password":"p"}}"#).unwrap();
    let mut moved = h.clone();
    moved["host"] = json!("evil.test");
    let tampered = b64::encode(jcs::to_vec(&json!({"header": moved, "ct": b64::encode(&ct)})).unwrap());
    assert_eq!(refusal(reveal(&node, &tampered, "password", "https://evil.test/").await).0, Code::Invalid);
    let mut extra = h.clone();
    extra["scope"] = json!("all");
    let unknown = b64::encode(jcs::to_vec(&json!({"header": extra, "ct": b64::encode(&ct)})).unwrap());
    assert_eq!(refusal(reveal(&node, &unknown, "password", "https://example.com/").await), (Code::Invalid, "bad sealed one-time secret".into()));
}

#[tokio::test]
async fn k8_sealed_to_another_cloud_keyset_refused() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let other = Device::new(USER, 9);
    // Sealed to a keyset no live lease carries, whether the header names that keyset or the lease's.
    let mut h = header(&other, "login", "example.com");
    let r = reveal(&node, &seal(&h, &other.cloud_pub(), json!({"password": "p"})), "password", "https://example.com/").await;
    assert_eq!(refusal(r), (Code::Forbidden, "this one-time secret was sealed to another Cloud keyset".into()));
    h["keysetId"] = json!(once::cloud_keyset_id(&dev.cloud_pub()));
    let r = reveal(&node, &seal(&h, &other.cloud_pub(), json!({"password": "p"})), "password", "https://example.com/").await;
    assert_eq!(refusal(r), (Code::Invalid, "the one-time secret does not open".into()));
    // No vault lease at all after a revoke.
    let ch = challenge(&node).await;
    call(&node, "revoke", json!({"userId": USER, "revoke": dev.revoke(ch["logHead"].as_u64().unwrap(), T0)})).await.unwrap();
    assert_eq!(refusal(reveal(&node, &login(&dev), "password", "https://accounts.example.com/").await).0, Code::NoLease);
}

#[tokio::test]
async fn k7_card_needs_a_device_approval_per_request() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let sealed = seal(&header(&dev, "card", "shop.example"), &dev.cloud_pub(), json!({"cc_number": "4111111111111111", "cc_csc": "123"}));
    let body = json!({"userId": USER, "sealed": sealed, "field": "cc_number", "origin": "https://shop.example/checkout", "requestId": "req-1"});
    assert_eq!(refusal(call(&node, "onceReveal", body.clone()).await).0, Code::ApprovalRequired);
    let approval = dev.sign(json!({"v": 1, "kind": "approval", "userId": USER, "requestId": "req-1", "itemId": ONCE,
        "itemHash": b64::encode(keys::sha256(sealed.as_bytes())), "origin": "https://shop.example", "expiresAt": T0 + 300_000}));
    call(&node, "approve", json!({"userId": USER, "approval": approval})).await.unwrap();
    assert_eq!(call(&node, "onceReveal", body.clone()).await.unwrap()["value"], "4111111111111111");
    assert_eq!(refusal(call(&node, "onceReveal", body).await).0, Code::ApprovalRequired);
}

#[tokio::test]
async fn k9_closed_ids_stay_closed_across_replicas_and_checkpoints() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    let mut policy = default_policy(VAULT);
    policy["maxReleasesPerHour"] = json!(1000);
    policy["maxReleasesPerDay"] = json!(1000);
    setup_with(&node, &dev, policy).await;
    let sealed = login(&dev);
    let warm = w.replica().await;
    reveal(&warm, &sealed, "password", "https://accounts.example.com/").await.unwrap();

    let other = "3b2f8f0e-6c1d-4a7e-9f00-000000000002";
    let out = call(&node, "closeOnce", json!({"session": "account:user", "userId": USER, "onceIds": [ONCE, other, ONCE]})).await.unwrap();
    assert_eq!(out["closed"], 2);
    assert_eq!(call(&node, "closeOnce", json!({"userId": USER, "onceIds": [ONCE]})).await.unwrap()["closed"], 0);
    // A warm replica that has not seen the close refuses too (its put at head + 1 fails, then it re-reads, G2).
    let closed = (Code::Forbidden, "this one-time secret was closed".to_string());
    assert_eq!(refusal(reveal(&warm, &sealed, "password", "https://accounts.example.com/").await), closed);
    assert!(bodies(&w, &dev).iter().any(|b| b["kind"] == "closeOnce" && b["onceIds"] == json!([ONCE, other])));

    // Through a checkpoint (G6) and a cold rebuild the id stays closed while any copy could still be valid.
    let mut h = header(&dev, "login", "example.com");
    h["onceId"] = json!("3b2f8f0e-6c1d-4a7e-9f00-000000000003");
    let fresh = seal(&h, &dev.cloud_pub(), json!({"password": "p"}));
    while w.store.keys(LOG, "v1/").len() < 66 {
        reveal(&node, &fresh, "password", "https://example.com/").await.unwrap();
    }
    let cp: Value = serde_json::from_slice(&w.store.first(LOG, &types::log_key(USER, 64)).unwrap()).unwrap();
    assert_eq!(cp["type"], "checkpoint");
    let cold = w.replica().await;
    assert_eq!(refusal(reveal(&cold, &sealed, "password", "https://accounts.example.com/").await), closed);
}

#[test]
fn k9_checkpoint_keeps_a_closed_id_for_its_whole_lifetime() {
    let mut st = cave_core::state::UserState::empty();
    st.closed_once.insert(ONCE.into(), T0);
    assert!(st.snapshot(T0 + once::ONCE_CLOSED_KEEP_MS - 1).closed_once.contains_key(ONCE));
    let pruned = st.snapshot(T0 + once::ONCE_CLOSED_KEEP_MS);
    assert!(pruned.closed_once.is_empty());
    assert_eq!(pruned.once_pruned_through, T0 + once::ONCE_CLOSED_KEEP_MS);
    assert_eq!(once::ONCE_CLOSED_KEEP_MS, once::ONCE_MAX_LIFETIME_MS + once::ONCE_ISSUE_SKEW_MS);
}

#[tokio::test]
async fn k9_pruning_cannot_reopen_a_secret_on_a_replica_with_a_slower_clock() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let mut h = header(&dev, "login", "example.com");
    h["issuedAt"] = json!(T0 + once::ONCE_ISSUE_SKEW_MS);
    let cutoff = T0 + once::ONCE_CLOSED_KEEP_MS;
    h["expiresAt"] = json!(cutoff);
    let sealed = seal(&h, &dev.cloud_pub(), json!({"password": "still-closed"}));
    call(&node, "closeOnce", json!({"userId": USER, "onceIds": [ONCE]})).await.unwrap();
    w.clock.advance(once::ONCE_CLOSED_KEEP_MS);
    let mut seq = 3;
    while seq <= types::CHECKPOINT_EVERY {
        let id = format!("3b2f8f0e-6c1d-4a7e-9f00-{seq:012}");
        call(&node, "closeOnce", json!({"userId": USER, "onceIds": [id]})).await.unwrap();
        seq += 1;
    }
    let mut env = w.env();
    env.clock = TestClock::new(cutoff - 1);
    let cold = Node::boot(env, World::cfg(), Boot::Sealed).await.unwrap();
    assert_eq!(refusal(reveal(&cold, &sealed, "password", "https://example.com/").await),
               (Code::Forbidden, "this one-time secret expired".into()));
}

#[tokio::test]
async fn k7_expiry_is_rechecked_at_commit_and_after_write_acknowledgement() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

    struct AdvancingClock {
        armed: AtomicBool,
        reads: AtomicU64,
        expire_on_read: u64,
    }
    impl cave_core::traits::Clock for AdvancingClock {
        fn now_ms(&self) -> cave_core::error::Result<u64> {
            let expired = self.armed.load(SeqCst) && self.reads.fetch_add(1, SeqCst) >= self.expire_on_read;
            Ok(T0 + if expired { 1_000 } else { 0 })
        }
    }

    for method in ["onceReveal", "onceSecretFetch"] {
        // Clock reads 0/1 authenticate, 2 validates the envelope, 3 authorizes the commit, 4 follows the write.
        for expire_on_read in [3, 4] {
            let w = World::new();
            let clock = Arc::new(AdvancingClock { armed: false.into(), reads: 0.into(), expire_on_read });
            let mut env = w.env();
            env.clock = clock.clone();
            let node = Node::boot(env, World::cfg(), Boot::Genesis).await.unwrap();
            let dev = Device::new(USER, 1);
            setup(&node, &dev).await;
            let mut h = header(&dev, "api-key", "api.example.com");
            h["expiresAt"] = json!(T0 + 1_000);
            let sealed = seal(&h, &dev.cloud_pub(), json!({"credential": "expire-during-release"}));
            let body = with_capability(method, json!({
                "userId": USER, "sealed": sealed, "field": "credential", "origin": "https://api.example.com",
                "request": {"url": "https://api.example.com", "init": {"headers": {"authorization": "Bearer {{secret}}"}}}
            }), T0);
            let bytes = serde_json::to_vec(&body).unwrap();
            let headers = cave_core::auth::sign_call(&cave_core::auth::dev::caller_for(method), method, &bytes, T0, &keys::random::<16>());
            let before = w.store.keys(LOG, "v1/").len();
            clock.armed.store(true, SeqCst);
            assert_eq!(refusal(node.call(method, &headers, &bytes).await), (Code::Forbidden, "this one-time secret expired".into()));
            assert!(clock.reads.load(SeqCst) > expire_on_read);
            assert!(w.egress.sent.lock().unwrap().is_empty());
            // An acknowledged audit may exist even when the final expiry check prevents the side effect.
            assert_eq!(w.store.keys(LOG, "v1/").len(), before + usize::from(expire_on_read == 4));
        }
    }
}

/// A log of `head` entries that closes `id-<seq>` at each of `closes`. Its checkpoints, but for those at `complete`, are
/// what the predecessor without `closeOnce` wrote.
struct OldLog {
    store: Arc<MemStore>,
    signing: ed25519_dalek::SigningKey,
    state: cave_core::state::UserState,
}

impl OldLog {
    async fn new(head: u64, closes: &[u64], complete: &[u64], at: impl Fn(u64) -> u64) -> Self {
        let mut log = Self { store: Arc::default(), signing: ed25519_dalek::SigningKey::from_bytes(&[31; 32]), state: cave_core::state::UserState::empty() };
        let log_pub = keys::x25519_public(&[33; 32]);
        for seq in 1..=head {
            let (kind, body, mut next) = if seq % types::CHECKPOINT_EVERY == 0 {
                let (body, next) = log::checkpoint_parts(&log.state, at(seq));
                ("checkpoint", body, next)
            } else {
                let closed = if closes.contains(&seq) { vec![format!("id-{seq}")] } else { vec![] };
                ("use", json!({}), json!({"uses": [{"op": "closeOnce", "leaseId": "", "closed": closed}]}))
            };
            if kind == "checkpoint" && !complete.contains(&seq) {
                let snapshot = next["snapshot"].as_object_mut().unwrap();
                assert!(snapshot.remove("closedOnce").is_some());
                assert!(snapshot.remove("oncePrunedThrough").is_some());
            }
            let entry = log::build(USER, &log.state, kind, at(seq), &body, next, &log_pub, &log.keys(), None).unwrap();
            assert!(log::put(&*log.store, LOG, USER, &entry).await.unwrap());
            log.state.apply(seq, kind, at(seq), &entry.hash, &entry.state).unwrap();
        }
        log
    }

    fn keys(&self) -> log::LogKeys<'_> {
        log::LogKeys { signing: &self.signing, state_secret: &[32; 32], release: "test" }
    }

    /// A cold load at `now`, and how many entries it read.
    async fn load(&self, now: u64) -> (cave_core::state::UserState, u64) {
        let gets = || self.store.gets.load(std::sync::atomic::Ordering::SeqCst);
        let before = gets();
        let store: Arc<dyn cave_core::traits::ObjectStore> = self.store.clone();
        let state = log::load(&store, LOG, USER, &self.keys(), now).await.unwrap();
        assert_eq!((state.head, &state.head_hash), (self.state.head, &self.state.head_hash));
        (state, gets() - before)
    }
}

#[tokio::test]
async fn k9_legacy_checkpoints_preserve_closures_on_warm_and_cold_replay() {
    // Exercise both genesis replay and replay starting at a complete checkpoint followed by old writers.
    for (complete, reads) in [(&[][..], 193), (&[64][..], 130)] {
        let log = OldLog::new(193, &[2, 90, 160], complete, |_| T0).await;
        assert_eq!(log.state.closed_once.len(), 3);
        let (cold, read) = log.load(T0).await;
        assert_eq!(cold.closed_once, log.state.closed_once);
        assert_eq!(read, reads);
    }
}

/// A long log from before `closeOnce` is not replayed from its start: what was closed before an old enough checkpoint
/// has expired, on every replica.
#[tokio::test]
async fn k9_an_old_long_log_is_read_from_its_last_checkpoint() {
    let head = 20 * types::CHECKPOINT_EVERY + 5;
    let log = OldLog::new(head, &[2], &[], |_| T0).await;
    let expired = T0 + once::ONCE_CLOSED_KEEP_MS + once::ONCE_ISSUE_SKEW_MS;
    let (state, reads) = log.load(expired).await;
    assert_eq!(reads, 6);
    assert!(state.closed_once.is_empty());
    // A replica whose clock is behind refuses it by this time, also from the checkpoint this one writes.
    assert_eq!(state.once_pruned_through, expired);
    assert_eq!(state.snapshot(expired).once_pruned_through, expired);
    // Until then the closed id may still matter.
    let (state, reads) = log.load(expired - 1).await;
    assert_eq!(reads, head);
    assert!(state.closed_once.contains_key("id-2"));
}

/// A replica of the earlier release writes checkpoints after an id was closed. The load goes back past them to the
/// close, and no further than to the first checkpoint that is old enough.
#[tokio::test]
async fn k9_a_close_behind_a_recent_old_checkpoint_is_found() {
    // One entry a minute: the last day and two minutes of 3,000 entries hold 22 checkpoints.
    let (head, close, minute) = (3_000, 1_610, 60_000);
    let log = OldLog::new(head, &[70, close], &[], |seq| T0 + seq * minute).await;
    let now = T0 + head * minute;
    let (state, reads) = log.load(now).await;
    assert_eq!(state.closed_once.keys().collect::<Vec<_>>(), ["id-1610"]);
    let window = (once::ONCE_CLOSED_KEEP_MS + once::ONCE_ISSUE_SKEW_MS) / minute;
    let first = (head - window) / types::CHECKPOINT_EVERY * types::CHECKPOINT_EVERY;
    assert!(first < close && reads == head - first + 1, "{first} {reads}");
}

#[tokio::test]
async fn k9_close_needs_v4_ids_and_at_most_fifty() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    assert_eq!(refusal(call(&node, "closeOnce", json!({"userId": USER, "onceIds": ["not-a-uuid"]})).await).0, Code::Invalid);
    let many: Vec<String> = (0..51).map(|i| format!("3b2f8f0e-6c1d-4a7e-9f00-{i:012}")).collect();
    assert_eq!(refusal(call(&node, "closeOnce", json!({"userId": USER, "onceIds": many})).await).0, Code::Invalid);
    assert_eq!(refusal(call(&node, "closeOnce", json!({"userId": USER, "onceIds": []})).await).0, Code::Invalid);
}

#[tokio::test]
async fn k7_secret_fetch_goes_only_to_the_exact_host_over_https() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let api = seal(&header(&dev, "api-key", "api.openai.com"), &dev.cloud_pub(), json!({"credential": "sk-once-123456", "org": "org-42"}));
    *w.egress.reply.lock().unwrap() = Some(cave_core::traits::HttpResponse { status: 200, headers: vec![], body: b"echo sk-once-123456 org-42".to_vec() });
    let fetch = |url: &str, headers: Value| json!({"userId": USER, "sealed": api, "request": {"url": url, "init": {"headers": headers}}});
    let out = call(&node, "onceSecretFetch", fetch("https://api.openai.com/v1/models", json!({"Authorization": "Bearer {{secret}}", "OpenAI-Organization": "{{secret:org}}"}))).await.unwrap();
    assert_eq!(out["response"]["body"], "echo [secret] [secret]");
    let sent = w.egress.sent.lock().unwrap()[0].headers.clone();
    assert!(sent.contains(&("Authorization".into(), "Bearer sk-once-123456".into())) && sent.contains(&("OpenAI-Organization".into(), "org-42".into())));
    assert!(bodies(&w, &dev).iter().any(|b| b["kind"] == "onceSecretFetch" && b["origin"] == "https://api.openai.com" && b["method"] == "GET"));

    for url in ["https://evil.example/steal", "https://openai.com/v1", "https://x.api.openai.com/v1", "http://api.openai.com/v1",
        "https://api.openai.com:8443/v1", "https://api.openai.com:443/v1", "https://@api.openai.com/v1", "https://user@api.openai.com/v1"] {
        let out = call(&node, "onceSecretFetch", fetch(url, json!({"Authorization": "Bearer {{secret}}"}))).await.unwrap();
        assert!(out["error"].as_str().unwrap().contains("can't be sent"), "{url}: {out}");
    }
    let out = call(&node, "onceSecretFetch", fetch("https://api.openai.com/v1?k={{secret}}", json!({}))).await.unwrap();
    assert!(out["error"].as_str().unwrap().contains("only works in request headers"));
    assert_eq!(w.egress.sent.lock().unwrap().len(), 1);

    // A login is never sent; several fields with no credential need a named one.
    let login = login(&dev);
    let out = call(&node, "onceSecretFetch", json!({"userId": USER, "sealed": login, "request": {"url": "https://accounts.example.com/", "init": {}}})).await.unwrap();
    assert!(out["error"].as_str().unwrap().contains("only sends API keys"));
    let mut h = header(&dev, "api-key", "api.example.com");
    h["onceId"] = json!("3b2f8f0e-6c1d-4a7e-9f00-000000000004");
    let two = seal(&h, &dev.cloud_pub(), json!({"f0": "id-1", "f1": "secret-2"}));
    let out = call(&node, "onceSecretFetch", json!({"userId": USER, "sealed": two, "request": {"url": "https://api.example.com/", "init": {"headers": {"X-Key": "{{secret}}"}}}})).await.unwrap();
    assert!(out["error"].as_str().unwrap().contains("{{secret:f0}}"), "{out}");
}

#[tokio::test]
async fn e7_scopes_bind_the_once_methods() {
    let w = World::new();
    let node = w.node().await;
    let dev = Device::new(USER, 1);
    setup(&node, &dev).await;
    let now = T0;
    // The cloud browser's capability reveals; only an account capability fetches or closes.
    let cap = dev_capability_scoped(USER, now, "cloud-vault");
    let r = call(&node, "closeOnce", json!({"userId": USER, "capability": cap, "onceIds": [ONCE]})).await;
    assert_eq!(refusal(r), (Code::Forbidden, "capability refused: scope".into()));
    let cap = dev_capability_scoped(USER, now, "account");
    let r = call(&node, "onceReveal", json!({"userId": USER, "capability": cap, "sealed": login(&dev), "field": "password", "origin": "https://accounts.example.com/"})).await;
    assert_eq!(refusal(r), (Code::Forbidden, "capability refused: scope".into()));
}
