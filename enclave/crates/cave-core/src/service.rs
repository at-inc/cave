//! Service keys (spec §5 State.1): the enclave signing key, the challenge MAC key, the log state key, the profile
//! root, the OPAQUE server setup, and weekly epoch keys. Stored in S3 only as KMS-sealed objects; opened with KMS
//! Decrypt under this release's attestation; forwarded to a successor release only under E2.

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{json, Value};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::attest;
use crate::b64;
use crate::epoch;
use crate::error::{crypto_err, Result, VaultError};
use crate::jcs;
use crate::keys;
use crate::release;
use crate::traits::{Kms, ObjectStore, PutOutcome};


pub struct ServiceKeys {
    pub signing: ed25519_dalek::SigningKey,
    pub mac: Zeroizing<[u8; 32]>,
    pub state: Zeroizing<[u8; 32]>,
    pub profile_root: Zeroizing<[u8; 32]>,
    pub opaque_setup: Zeroizing<Vec<u8>>,
    epochs: RwLock<BTreeMap<String, Zeroizing<[u8; 32]>>>,
}

pub struct SealedStore<'a> {
    pub store: &'a dyn ObjectStore,
    pub kms: &'a dyn Kms,
    pub bucket: &'a str,
    pub kms_key_id: &'a str,
    pub release: &'a str,
}

impl SealedStore<'_> {
    fn bundle_key(&self) -> String {
        format!("v1/{}/bundle", self.release)
    }

    fn epoch_key(&self, id: &str) -> String {
        format!("v1/{}/epochs/{id}", self.release)
    }

    /// `{v, kmsKeyId, blob, nonce, ct}`: the payload under a fresh KMS data key, XChaCha20-Poly1305 with the object
    /// key as AAD (so a sealed object cannot be moved to another name).
    async fn seal(&self, key: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (blob, dk) = self.kms.generate_data_key(self.kms_key_id).await?;
        let nonce = keys::random::<24>();
        let ct = XChaCha20Poly1305::new((&*dk).into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: key.as_bytes() })
            .map_err(crypto_err)?;
        let obj = json!({"v": 1, "kmsKeyId": self.kms_key_id, "blob": b64::encode(blob), "nonce": b64::encode(nonce), "ct": b64::encode(ct)});
        jcs::to_vec(&obj)
    }

    async fn open(&self, key: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let obj: Value = serde_json::from_slice(bytes).map_err(|_| VaultError::internal("sealed object is not JSON"))?;
        let field = |n: &str| obj[n].as_str().ok_or_else(|| VaultError::internal("sealed object is malformed"));
        let dk = self.kms.decrypt(self.kms_key_id, &b64::decode(field("blob")?)?).await?;
        let nonce = b64::decode(field("nonce")?)?;
        if nonce.len() != 24 {
            return Err(VaultError::internal("sealed object is malformed"));
        }
        XChaCha20Poly1305::new((&*dk).into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &b64::decode(field("ct")?)?, aad: key.as_bytes() })
            .map(Zeroizing::new)
            .map_err(|_| VaultError::internal("sealed object does not open"))
    }

    async fn read(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self.store.get(self.bucket, key, None).await? {
            Some(bytes) => Ok(Some(self.open(key, &bytes).await?)),
            None => Ok(None),
        }
    }

    /// Writes once; if another replica got there first, returns its value instead (both are then the same key).
    async fn write_once(&self, key: &str, plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let sealed = self.seal(key, plaintext).await?;
        match self.store.put_if_absent(self.bucket, key, sealed).await? {
            PutOutcome::Created => Ok(Zeroizing::new(plaintext.to_vec())),
            PutOutcome::Exists => self.read(key).await?.ok_or_else(|| VaultError::unavailable("sealed store changed")),
        }
    }
}

fn opaque_setup_new() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(opaque_ke::ServerSetup::<crate::opaque::Suite>::new(&mut rand_core::OsRng).serialize().to_vec())
}

impl ServiceKeys {
    fn generate() -> Self {
        Self {
            signing: ed25519_dalek::SigningKey::from_bytes(&keys::random::<32>()),
            mac: Zeroizing::new(keys::random()),
            state: Zeroizing::new(keys::random()),
            profile_root: Zeroizing::new(keys::random()),
            opaque_setup: opaque_setup_new(),
            epochs: RwLock::new(BTreeMap::new()),
        }
    }

    fn bundle_json(&self) -> Value {
        json!({
            "v": 1,
            "signingSeed": b64::encode(self.signing.to_bytes()),
            "macKey": b64::encode(*self.mac),
            "stateKey": b64::encode(*self.state),
            "profileRoot": b64::encode(*self.profile_root),
            "opaqueSetup": b64::encode(&*self.opaque_setup),
        })
    }

    fn from_bundle(v: &Value) -> Result<Self> {
        let f = |n: &str| -> Result<Zeroizing<[u8; 32]>> {
            Ok(Zeroizing::new(b64::decode_n::<32>(v[n].as_str().ok_or_else(|| VaultError::internal("bundle field"))?)?))
        };
        Ok(Self {
            signing: ed25519_dalek::SigningKey::from_bytes(&*f("signingSeed")?),
            mac: f("macKey")?,
            state: f("stateKey")?,
            profile_root: f("profileRoot")?,
            opaque_setup: Zeroizing::new(b64::decode(v["opaqueSetup"].as_str().ok_or_else(|| VaultError::internal("bundle field"))?)?),
            epochs: RwLock::new(BTreeMap::new()),
        })
    }

    pub fn signing_pub(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The private key of a usable epoch; `None` once `epochEnd + 7 d` has passed, even if a copy remains.
    pub async fn epoch_priv(&self, id: &str, now: u64) -> Option<Zeroizing<[u8; 32]>> {
        if !epoch::usable(id, now) {
            return None;
        }
        self.epochs.read().await.get(id).cloned()
    }

    /// Whether an epoch key is loaded (no await: used to decide whether maintenance is due).
    pub fn epoch_known(&self, id: &str) -> bool {
        self.epochs.try_read().map(|e| e.contains_key(id)).unwrap_or(true)
    }

    pub async fn epoch_pub(&self, id: &str, now: u64) -> Option<[u8; 32]> {
        self.epoch_priv(id, now).await.map(|k| keys::x25519_public(&k))
    }

    /// Loads or creates the epochs a challenge at `now` offers, drops expired ones from memory and deletes their
    /// sealed copies.
    pub async fn maintain_epochs(&self, sealed: &SealedStore<'_>, now: u64) -> Result<()> {
        let mut wanted: Vec<String> = (0..3).rev().map(|w| epoch::epoch_of(now.saturating_sub(w * epoch::WEEK_MS))).collect();
        wanted.extend(epoch::offered(now));
        wanted.dedup();
        for id in &wanted {
            if !epoch::usable(id, now) || self.epochs.read().await.contains_key(id) {
                continue;
            }
            let key = sealed.epoch_key(id);
            let existing = sealed.read(&key).await?;
            let bytes = match existing {
                Some(b) => b,
                // Only the current and the next epoch are ever created.
                None if epoch::offered(now).contains(id) => sealed.write_once(&key, &keys::random::<32>()).await?,
                None => continue,
            };
            let k: [u8; 32] = bytes.as_slice().try_into().map_err(|_| VaultError::internal("epoch key length"))?;
            self.epochs.write().await.insert(id.clone(), Zeroizing::new(k));
        }
        let expired: Vec<String> = self.epochs.read().await.keys().filter(|id| !epoch::usable(id, now)).cloned().collect();
        for id in expired {
            self.epochs.write().await.remove(&id);
            sealed.store.delete(sealed.bucket, &sealed.epoch_key(&id)).await?;
        }
        // Sealed copies of the two weeks before the oldest usable epoch.
        for w in 3..5 {
            let id = epoch::epoch_of(now.saturating_sub(w * epoch::WEEK_MS));
            if !epoch::usable(&id, now) {
                sealed.store.delete(sealed.bucket, &sealed.epoch_key(&id)).await?;
            }
        }
        Ok(())
    }

    async fn store_all(&self, sealed: &SealedStore<'_>, epochs: &BTreeMap<String, Zeroizing<[u8; 32]>>, now: u64) -> Result<()> {
        sealed.write_once(&sealed.bundle_key(), &jcs::to_vec(&self.bundle_json())?).await?;
        for (id, k) in epochs {
            if epoch::usable(id, now) {
                sealed.write_once(&sealed.epoch_key(id), &**k).await?;
            }
        }
        Ok(())
    }
}

pub enum BootSource<'a> {
    /// Open this release's sealed bundle; fail if it is missing.
    Sealed,
    /// First release only: create the keys if this release has none.
    Genesis,
    /// Receive the keys from a predecessor (E2): its response to `forwardKeys` and our ephemeral HPKE key. The answer
    /// must carry the giver's Shipside bundle (verified under `trust`, listed in `me.predecessors`, lower sequence)
    /// and an attestation under `attestation_root` with the giver's PCRs whose user_data binds the sealed payload to
    /// our key and release id (F4).
    Forwarded {
        response: Value,
        ephemeral: Zeroizing<[u8; 32]>,
        me: &'a release::Release,
        trust: &'a release::Trust,
        attestation_root: &'a [u8],
    },
}

/// Attestation documents in the E2 exchange must be this fresh (enclave clock, ms).
const FORWARD_FRESH_MS: u64 = 5 * 60_000;

fn pcrs_match(doc: &attest::AttestationDoc, pcrs: &[[u8; 48]; 3]) -> bool {
    pcrs.iter().enumerate().all(|(i, want)| doc.pcr(i as u64) == Some(&want[..]))
}

pub async fn boot(sealed: &SealedStore<'_>, source: BootSource<'_>, now: u64) -> Result<ServiceKeys> {
    // E1 before any Decrypt or GenerateDataKey: an operator-made key could otherwise hand us operator-known keys.
    sealed.kms.verify_key(sealed.kms_key_id).await?;
    if let Some(bytes) = sealed.read(&sealed.bundle_key()).await? {
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| VaultError::internal("bundle is not JSON"))?;
        let keys = ServiceKeys::from_bundle(&v)?;
        keys.maintain_epochs(sealed, now).await?;
        return Ok(keys);
    }
    match source {
        BootSource::Sealed => Err(VaultError::unavailable("this release has no sealed service keys")),
        BootSource::Genesis => {
            let keys = ServiceKeys::generate();
            sealed.write_once(&sealed.bundle_key(), &jcs::to_vec(&keys.bundle_json())?).await?;
            // Another replica may have won the race: read back what is stored.
            let bytes = sealed.read(&sealed.bundle_key()).await?.ok_or_else(|| VaultError::unavailable("bundle vanished"))?;
            let keys = ServiceKeys::from_bundle(&serde_json::from_slice(&bytes).map_err(|_| VaultError::internal("bundle"))?)?;
            keys.maintain_epochs(sealed, now).await?;
            Ok(keys)
        }
        BootSource::Forwarded { response, ephemeral, me, trust, attestation_root } => {
            let giver = release::verify(&release::bundle_bytes(&response["bundle"], "the predecessor's bundle")?, trust, now)?;
            if response["from"].as_str() != Some(giver.id_hex().as_str()) {
                return Err(VaultError::forbidden("the predecessor's answer is not from the release in its bundle"));
            }
            if !me.lists_predecessor(&giver.id) {
                return Err(VaultError::forbidden("the keys come from a release that is not a listed predecessor"));
            }
            if giver.sequence >= me.sequence {
                return Err(VaultError::forbidden("the predecessor's sequence is not lower than ours"));
            }
            let sealed_payload = b64::decode(response["sealed"].as_str().ok_or_else(|| VaultError::invalid("forward response"))?)?;
            let cose = b64::decode(response["attestation"].as_str().ok_or_else(|| VaultError::forbidden("the predecessor's answer is not attested"))?)?;
            let doc = attest::verify(&cose, attestation_root)?;
            if !pcrs_match(&doc, &giver.pcrs) {
                return Err(VaultError::forbidden("the predecessor's attested PCRs differ from its release"));
            }
            let aad = me.id;
            let binding = forward_binding(&sealed_payload, &keys::x25519_public(&ephemeral), &aad);
            if doc.user_data.as_deref() != Some(&binding[..]) || now.abs_diff(doc.timestamp) > FORWARD_FRESH_MS {
                return Err(VaultError::forbidden("the predecessor's attestation does not cover this payload"));
            }
            let plain = keys::hpke_open(&ephemeral, keys::HPKE_INFO_FORWARD, &aad, &sealed_payload)?;
            let v: Value = serde_json::from_slice(&plain).map_err(|_| VaultError::invalid("forward payload"))?;
            let keys = ServiceKeys::from_bundle(&v["bundle"])?;
            let mut epochs = BTreeMap::new();
            for (id, k) in v["epochs"].as_object().into_iter().flatten() {
                epochs.insert(id.clone(), Zeroizing::new(b64::decode_n::<32>(k.as_str().unwrap_or(""))?));
            }
            keys.store_all(sealed, &epochs, now).await?;
            *keys.epochs.write().await = epochs;
            keys.maintain_epochs(sealed, now).await?;
            Ok(keys)
        }
    }
}

/// user_data of the predecessor's attestation: SHA-256(sealed ‖ recipient public key ‖ successor release id).
pub fn forward_binding(sealed: &[u8], recipient: &[u8; 32], release_id: &[u8; 32]) -> [u8; 32] {
    let mut m = sealed.to_vec();
    m.extend_from_slice(recipient);
    m.extend_from_slice(release_id);
    keys::sha256(&m)
}

/// E2, giver side: forward the service keys to a successor only if its Shipside bundle verifies, lists this
/// release's id as a predecessor and has a greater sequence, and its attestation binds that release id and shows
/// exactly its PCRs. The answer carries this release's id and bundle so the successor can check the giver.
pub async fn forward_keys(
    attestor: &dyn crate::traits::Attestor,
    keys: &ServiceKeys,
    me: &release::Release,
    req: &Value,
    trust: &release::Trust,
    attestation_root: &[u8],
    now: u64,
) -> Result<Value> {
    let bundle = release::bundle_bytes(req.get("release").ok_or_else(|| VaultError::invalid("missing release"))?, "release")?;
    let successor = release::verify(&bundle, trust, now)?;
    if !successor.lists_predecessor(&me.id) {
        return Err(VaultError::forbidden("successor does not list this release as a predecessor"));
    }
    if successor.sequence <= me.sequence {
        return Err(VaultError::forbidden("successor sequence is not greater"));
    }
    let cose = b64::decode(req["attestation"].as_str().ok_or_else(|| VaultError::invalid("missing attestation"))?)?;
    let doc = attest::verify(&cose, attestation_root)?;
    if doc.user_data.as_deref() != Some(&successor.id[..]) {
        return Err(VaultError::forbidden("attestation is not bound to the successor's release id"));
    }
    if now.abs_diff(doc.timestamp) > FORWARD_FRESH_MS {
        return Err(VaultError::forbidden("attestation is stale"));
    }
    if !pcrs_match(&doc, &successor.pcrs) {
        return Err(VaultError::forbidden("attested PCRs differ from the successor's release"));
    }
    let recipient: [u8; 32] = doc
        .public_key
        .as_deref()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| VaultError::forbidden("attestation has no recipient key"))?;
    let epochs: serde_json::Map<String, Value> = keys
        .epochs
        .read()
        .await
        .iter()
        .filter(|(id, _)| epoch::usable(id, now))
        .map(|(id, k)| (id.clone(), Value::String(b64::encode(**k))))
        .collect();
    let payload = Zeroizing::new(jcs::to_vec(&json!({"bundle": keys.bundle_json(), "epochs": epochs}))?);
    let sealed = keys::hpke_seal(&recipient, keys::HPKE_INFO_FORWARD, &successor.id, &payload)?;
    // Attest the answer so the successor knows it came from a predecessor release (F4).
    let binding = forward_binding(&sealed, &recipient, &successor.id);
    let doc = attestor
        .attest(crate::traits::AttestRequest { user_data: Some(&binding), nonce: None, public_key: Some(&keys.signing_pub()) })
        .await?;
    Ok(json!({"sealed": b64::encode(sealed), "attestation": b64::encode(doc), "from": me.id_hex(), "bundle": me.bundle_value()}))
}
