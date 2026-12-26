//! In-memory stand-ins for tests: an S3 with AWS's versioning, delete-marker and `If-None-Match` semantics, a
//! settable clock, the dev NSM, a KMS, and a device that signs like `@aside/crypto`. No IO.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::attest::{pem_to_der, DevNsm};
use crate::b64;
use crate::error::{Result, VaultError};
use crate::item;
use crate::jcs;
use crate::keys;
use crate::traits::*;

#[derive(Clone)]
struct Version {
    id: String,
    body: Option<Vec<u8>>,
}

/// S3 semantics that matter for G1-G4: a conditional put succeeds when the key is absent *or its current version is
/// a delete marker*; DELETE without a version id adds a marker; versions are never removed.
#[derive(Default)]
pub struct MemStore {
    objects: Mutex<BTreeMap<(String, String), Vec<Version>>>,
    counter: AtomicU64,
    pub fail_puts: AtomicBool,
    pub puts: AtomicU64,
    pub gets: AtomicU64,
    /// Simulated S3 round trip for puts, so concurrent releases queue up behind one write.
    pub put_delay_ms: AtomicU64,
}

impl MemStore {
    fn vid(&self) -> String {
        format!("v{}", self.counter.fetch_add(1, Ordering::SeqCst))
    }

    /// Operator action allowed under Object Lock: DELETE without a version id.
    pub fn add_delete_marker(&self, bucket: &str, key: &str) {
        let id = self.vid();
        self.objects.lock().unwrap().entry((bucket.into(), key.into())).or_default().push(Version { id, body: None });
    }

    /// A second version at an existing key (what a mutable bucket, or a put over a delete marker, produces).
    pub fn add_version(&self, bucket: &str, key: &str, body: Vec<u8>) {
        let id = self.vid();
        self.objects.lock().unwrap().entry((bucket.into(), key.into())).or_default().push(Version { id, body: Some(body) });
    }

    /// Mutable storage: remove an object entirely.
    pub fn remove(&self, bucket: &str, key: &str) {
        self.objects.lock().unwrap().remove(&(bucket.into(), key.into()));
    }

    pub fn keys(&self, bucket: &str, prefix: &str) -> Vec<String> {
        self.objects.lock().unwrap().keys().filter(|(b, k)| b == bucket && k.starts_with(prefix)).map(|(_, k)| k.clone()).collect()
    }

    pub fn first(&self, bucket: &str, key: &str) -> Option<Vec<u8>> {
        self.objects.lock().unwrap().get(&(bucket.into(), key.into()))?.first()?.body.clone()
    }
}

#[async_trait]
impl ObjectStore for MemStore {
    async fn put_if_absent(&self, bucket: &str, key: &str, body: Vec<u8>) -> Result<PutOutcome> {
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(VaultError::unavailable("S3 is down"));
        }
        self.puts.fetch_add(1, Ordering::SeqCst);
        let delay = self.put_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        let id = self.vid();
        let mut objects = self.objects.lock().unwrap();
        let versions = objects.entry((bucket.into(), key.into())).or_default();
        if versions.last().is_some_and(|v| v.body.is_some()) {
            return Ok(PutOutcome::Exists);
        }
        versions.push(Version { id, body: Some(body) });
        Ok(PutOutcome::Created)
    }

    async fn list_versions(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectVersion>> {
        let objects = self.objects.lock().unwrap();
        let mut out = Vec::new();
        for ((b, k), versions) in objects.iter() {
            if b == bucket && k.starts_with(prefix) {
                for v in versions.iter().rev() {
                    out.push(ObjectVersion { key: k.clone(), version_id: v.id.clone(), is_delete_marker: v.body.is_none() });
                }
            }
        }
        Ok(out)
    }

    async fn get(&self, bucket: &str, key: &str, version_id: Option<&str>) -> Result<Option<Vec<u8>>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        let objects = self.objects.lock().unwrap();
        let Some(versions) = objects.get(&(bucket.into(), key.into())) else { return Ok(None) };
        Ok(match version_id {
            Some(id) => versions.iter().find(|v| v.id == id).and_then(|v| v.body.clone()),
            None => versions.last().and_then(|v| v.body.clone()),
        })
    }

    async fn delete(&self, bucket: &str, key: &str) -> Result<()> {
        self.add_delete_marker(bucket, key);
        Ok(())
    }
}

/// The enclave clock under test control. `parent_claims` is what an operator would like the time to be: nothing in
/// the core reads it.
pub struct TestClock {
    pub now: AtomicU64,
    pub broken: AtomicBool,
}

impl TestClock {
    pub fn new(now: u64) -> Arc<Self> {
        Arc::new(Self { now: AtomicU64::new(now), broken: AtomicBool::new(false) })
    }
    pub fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> Result<u64> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(VaultError::unavailable("clock check failed"));
        }
        Ok(self.now.load(Ordering::SeqCst))
    }
}

pub const DEV_ROOT_CRT: &str = include_str!("../../../dev/dev-root.crt");
pub const DEV_INTERMEDIATE_CRT: &str = include_str!("../../../dev/dev-intermediate.crt");
pub const DEV_LEAF_CRT: &str = include_str!("../../../dev/dev-leaf.crt");
pub const DEV_LEAF_KEY: &str = include_str!("../../../dev/dev-leaf.pem");

pub fn dev_pcrs(version: u64) -> [[u8; 48]; 3] {
    use sha2::{Digest, Sha384};
    let p = |i: u8| -> [u8; 48] { Sha384::digest(format!("aside-vault-dev-pcr{i}-v{version}").as_bytes()).into() };
    [p(0), p(1), p(2)]
}

/// The dev Shipside release of `version` (dev PCRs, staging root), verified at `now_ms`.
pub fn dev_release(version: u64, predecessors: &[[u8; 32]], now_ms: u64) -> crate::release::Release {
    crate::release::dev::release(version, &dev_pcrs(version), predecessors, now_ms).expect("dev release")
}

/// The Shipside release id inside a bundle (signing digest of its release envelope), without verifying anything.
pub fn bundle_release_id(bundle: &[u8]) -> [u8; 32] {
    use shipside_verify::primitives::{base64_decode, json::parse, signing_digest};
    let v = parse(bundle).expect("bundle JSON");
    let env = v.get("release").expect("release envelope");
    let text = |k: &str| env.get(k).and_then(|x| x.as_str()).expect("envelope member").to_string();
    signing_digest(text("payloadType").as_bytes(), &base64_decode(&text("payload")).expect("payload base64"))
}

pub struct TestAttestor {
    pub nsm: DevNsm,
    pub clock: Arc<TestClock>,
}

impl TestAttestor {
    pub fn new(version: u64, clock: Arc<TestClock>) -> Self {
        use p384::pkcs8::DecodePrivateKey;
        let key = p384::SecretKey::from_sec1_pem(DEV_LEAF_KEY)
            .or_else(|_| p384::SecretKey::from_pkcs8_pem(DEV_LEAF_KEY))
            .expect("dev leaf key");
        Self {
            nsm: DevNsm {
                leaf_key: p384::ecdsa::SigningKey::from(key),
                leaf_der: pem_to_der(DEV_LEAF_CRT).unwrap(),
                cabundle: vec![pem_to_der(DEV_ROOT_CRT).unwrap(), pem_to_der(DEV_INTERMEDIATE_CRT).unwrap()],
                pcrs: dev_pcrs(version),
            },
            clock,
        }
    }
}

#[async_trait]
impl Attestor for TestAttestor {
    async fn attest(&self, req: AttestRequest<'_>) -> Result<Vec<u8>> {
        Ok(self.nsm.document(self.clock.now_ms()?, req.user_data, req.nonce, req.public_key))
    }
    fn pcrs(&self) -> [[u8; 48]; 3] {
        self.nsm.pcrs
    }
}

/// KMS that, like a key policy pinned to `kms:RecipientAttestation:ImageSha384`, opens only blobs for one image.
pub struct TestKms {
    pub master: [u8; 32],
    pub image: String,
}

#[async_trait]
impl Kms for TestKms {
    async fn verify_key(&self, _key_id: &str) -> Result<()> {
        Ok(())
    }
    async fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let dk = Zeroizing::new(keys::random::<32>());
        let env = item::encrypt_data(&*dk, &keys::hkdf32(&self.master, &format!("{key_id}|{}", self.image)))?;
        Ok((serde_json::to_vec(&env).unwrap(), dk))
    }
    async fn decrypt(&self, key_id: &str, blob: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let env: item::Envelope = serde_json::from_slice(blob).map_err(|_| VaultError::forbidden("kms"))?;
        let plain = item::decrypt_data(&env, &keys::hkdf32(&self.master, &format!("{key_id}|{}", self.image)))
            .map_err(|_| VaultError::forbidden("AccessDeniedException"))?;
        Ok(Zeroizing::new(plain.as_slice().try_into().map_err(|_| VaultError::forbidden("kms"))?))
    }
}

/// Egress that records requests and answers with a canned response.
#[derive(Default)]
pub struct TestEgress {
    pub sent: Mutex<Vec<HttpRequest>>,
    pub reply: Mutex<Option<HttpResponse>>,
}

#[async_trait]
impl Egress for TestEgress {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse> {
        self.sent.lock().unwrap().push(req);
        self.reply.lock().unwrap().clone().ok_or_else(|| VaultError::unavailable("no network in tests"))
    }
}

/// A device holding R: signs like `@aside/crypto/vault`.
pub struct Device {
    pub root: [u8; 32],
    pub user_id: String,
    pub cloud_keyset_priv: [u8; 32],
}

impl Device {
    pub fn new(user_id: &str, seed: u8) -> Self {
        Self { root: [seed; 32], user_id: user_id.into(), cloud_keyset_priv: [seed.wrapping_add(100); 32] }
    }
    pub fn signing(&self) -> ed25519_dalek::SigningKey {
        keys::account_signing_key(&self.root)
    }
    pub fn account_pub(&self) -> String {
        b64::encode(self.signing().verifying_key().to_bytes())
    }
    pub fn log_pub(&self) -> String {
        b64::encode(x25519_dalek::PublicKey::from(&keys::log_secret(&self.root)).to_bytes())
    }
    pub fn cloud_pub(&self) -> [u8; 32] {
        crypto_box::SecretKey::from(self.cloud_keyset_priv).public_key().to_bytes()
    }
    pub fn sign(&self, mut v: Value) -> Value {
        keys::sign_json(&mut v, &self.signing()).unwrap();
        v
    }
    pub fn pin(&self, ch: &Value) -> Value {
        self.sign(json!({"v": 1, "kind": "pin", "userId": self.user_id, "accountPub": self.account_pub(),
            "logPub": self.log_pub(), "at": ch["at"], "nonce": ch["nonce"]}))
    }
    /// A lease against challenge `ch`, sealed to the epoch containing `not_after`.
    pub fn lease(&self, ch: &Value, lease_id: &str, chain: &str, not_after: u64, policy: Value) -> Value {
        let epoch = crate::epoch::epoch_of(not_after);
        let epub = ch["epochs"].as_array().unwrap().iter().find(|e| e["id"] == epoch.as_str()).expect("epoch offered")["pub"]
            .as_str()
            .unwrap()
            .to_string();
        let mut lease = json!({
            "v": 1, "kind": "lease", "userId": self.user_id, "pwmAccountId": "pwm-1", "leaseId": lease_id,
            "deviceId": "device-1", "base": ch["logHead"], "nonce": ch["nonce"], "issuedAt": ch["at"],
            "notAfter": not_after, "epoch": epoch, "chain": chain, "policy": policy, "logPub": self.log_pub(),
        });
        let aad = keys::sha256(&jcs::to_vec(&lease).unwrap());
        let secrets = json!({
            "cloudKeysetPriv": b64::encode(self.cloud_keyset_priv),
            "cookieJarKey": b64::encode(*keys::hkdf32(&self.root, keys::INFO_COOKIE_JAR)),
            "connectorKey": b64::encode(*keys::hkdf32(&self.root, keys::INFO_CONNECTORS)),
        });
        let sealed = keys::hpke_seal(&b64::decode_n::<32>(&epub).unwrap(), keys::HPKE_INFO_LEASE, &aad, &jcs::to_vec(&secrets).unwrap()).unwrap();
        lease["sealed"] = Value::String(b64::encode(sealed));
        self.sign(lease)
    }
    pub fn revoke(&self, base: u64, at: u64) -> Value {
        self.sign(json!({"v": 1, "kind": "revoke", "userId": self.user_id, "base": base, "scope": "all", "at": at}))
    }
    /// An item row + access row for the cloud keyset, as the API serves them: a bound envelope (itemAad, kv 1)
    /// with the category in the payload, and the vault-keys chain sealed to the cloud keyset.
    pub fn item(&self, item_id: &str, vault_id: &str, category: &str, mut payload: Value) -> (Value, Value) {
        if let Some(o) = payload.as_object_mut() {
            o.entry("category").or_insert_with(|| Value::String(category.into()));
        }
        let aad = item::item_aad(vault_id, item_id, 1).unwrap();
        let mut env = item::encrypt_with_aad(&serde_json::to_vec(&payload).unwrap(), &self.vault_key(vault_id, 1), &aad).unwrap();
        env.kv = Some(1);
        env.bind = Some(1);
        (
            json!({"itemId": item_id, "vaultId": vault_id, "revision": 3, "encryptedPayload": serde_json::to_string(&env).unwrap(),
                   "metadata": {"category": category, "state": "active"}}),
            self.access(vault_id, 1),
        )
    }

    /// A vault's key at version `kv`.
    pub fn vault_key(&self, vault_id: &str, kv: i64) -> Zeroizing<[u8; 32]> {
        let version = if kv == 1 { String::new() } else { format!(":{kv}") };
        keys::hkdf32(&self.root, &format!("vault:{vault_id}{version}"))
    }

    /// The vault's Cloud access row once it was re-keyed to version `kv`; the chain keeps every earlier key.
    pub fn access(&self, vault_id: &str, kv: i64) -> Value {
        let key = |kv: i64| json!({"kv": kv, "key": b64::encode(*self.vault_key(vault_id, kv))});
        let chain = jcs::to_vec(&json!({"v": 1, "kind": "vault-keys", "vaultId": vault_id, "current": key(kv),
            "earlier": (1..kv).map(key).collect::<Vec<_>>()})).unwrap();
        let sealed = item::seal_to(&chain, &self.cloud_pub(), "cloud-keyset").unwrap();
        json!({"vaultId": vault_id, "accessorType": "cloud", "accessorId": "cloud-keyset",
               "encVaultKey": serde_json::to_string(&sealed).unwrap(), "vaultKeySn": kv, "encryptedBy": "cloud-keyset"})
    }

    /// The payload text of an `itemWrite` answer, opened as a device opens the saved row.
    pub fn open_written(&self, answer: &Value, vault_id: &str, item_id: &str) -> String {
        let env: item::Envelope = serde_json::from_str(answer["encryptedPayload"].as_str().unwrap()).unwrap();
        let kv = env.kv.unwrap();
        assert_eq!((env.bind, &answer["kv"]), (Some(1), &json!(kv)));
        let aad = item::item_aad(vault_id, item_id, kv).unwrap();
        String::from_utf8(item::decrypt_with_aad(&env, &self.vault_key(vault_id, kv), &aad).unwrap().to_vec()).unwrap()
    }

    /// A legacy unbound item (no AAD, no payload category), as rows look before the migration rewrite.
    pub fn legacy_item(&self, item_id: &str, vault_id: &str, category: &str, payload: Value) -> (Value, Value) {
        let (mut row, access) = self.item(item_id, vault_id, category, Value::Null);
        let env = item::encrypt_data(&serde_json::to_vec(&payload).unwrap(), &self.vault_key(vault_id, 1)).unwrap();
        row["encryptedPayload"] = Value::String(serde_json::to_string(&env).unwrap());
        (row, access)
    }

    /// An approval for exactly this item row's ciphertext.
    pub fn approval(&self, request_id: &str, row: &Value, origin: &str, expires_at: u64) -> Value {
        let env: item::Envelope = serde_json::from_str(row["encryptedPayload"].as_str().unwrap()).unwrap();
        self.sign(json!({"v": 1, "kind": "approval", "userId": self.user_id, "requestId": request_id,
            "itemId": row["itemId"], "itemHash": item::approval_item_hash(&env).unwrap(), "origin": origin, "expiresAt": expires_at}))
    }
}

pub fn default_policy(vault: &str) -> Value {
    json!({"vaults": [vault], "askItems": [], "askCategories": ["card"], "maxReleasesPerHour": 60,
           "maxReleasesPerDay": 300, "scopes": ["vault", "cookieJar", "profile", "connectors"]})
}

/// A dev capability for `user`: the dev capability key, `iat` = now, one hour, scope `cloud-vault`.
pub fn dev_capability(user: &str, now_ms: u64) -> String {
    dev_capability_scoped(user, now_ms, "cloud-vault")
}

/// A dev capability for `user` with `scope`: the dev capability key, `iat` = now, one hour.
pub fn dev_capability_scoped(user: &str, now_ms: u64, scope: &str) -> String {
    let iat = now_ms / 1000;
    crate::auth::mint_capability(&crate::auth::dev::capability_key(), user, iat, iat + 3600, &keys::random::<16>(), scope)
}

/// The first scope that allows a release method (`auth::SCOPE_METHODS` order); `cloud-vault` for any other.
pub fn scope_for(method: &str) -> &'static str {
    crate::auth::SCOPE_METHODS.iter().find(|(_, ms)| ms.contains(&method)).map_or("cloud-vault", |(s, _)| s)
}

/// Adds a dev capability for the body's `userId`, with a scope that allows the method, to a release method's body
/// that has no `capability` member.
pub fn with_capability(method: &str, mut body: Value, now_ms: u64) -> Value {
    if crate::auth::needs_capability(method) {
        if let Some(o) = body.as_object_mut() {
            if let (false, Some(user)) = (o.contains_key("capability"), o.get("userId").and_then(Value::as_str)) {
                let cap = dev_capability_scoped(user, now_ms, scope_for(method));
                o.insert("capability".into(), Value::String(cap));
            }
        }
    }
    body
}

/// Calls `method` the way a service's CAVE client does: the body serialized once, signed with the dev caller key of
/// the service allowed the method at enclave time with a fresh nonce; release methods get a dev capability unless the
/// body has one.
pub async fn signed_call(node: &crate::node::Node, method: &str, body: Value) -> Result<Value> {
    let now = node.now()?;
    let bytes = serde_json::to_vec(&with_capability(method, body, now)).expect("JSON");
    let headers = crate::auth::sign_call(&crate::auth::dev::caller_for(method), method, &bytes, now, &keys::random::<16>());
    node.call(method, &headers, &bytes).await
}
