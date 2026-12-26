//! Item crypto and item semantics, byte-compatible with Aside's TypeScript crypto library (`encryption.ts`, `sealed-box.ts`)
//! and Aside's cloud vault / the password-manager extension (TOTP, passkey assertions, autofill domain rule).

use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::b64;
use crate::error::{crypto_err, Result, VaultError};
use crate::keys;

pub const CATEGORY_LOGIN: &str = "001";
pub const CATEGORY_CARD: &str = "002";
pub const CATEGORY_IDENTITY: &str = "004";
pub const CATEGORY_API_CREDENTIAL: &str = "112";

// ── Envelopes ────────────────────────────────────────────────────────────────

/// `encryptedEnvelopeSchema`: XChaCha20-Poly1305 IETF, 24-byte nonce, standard base64.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub alg: String,
    pub nonce: String,
    pub ct: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv: Option<i64>,
    /// 1: the AEAD AAD is `itemAad({vaultId, itemId, kv})` (Aside's crypto library, `vault/item.ts`). Absent: legacy, no AAD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<u8>,
}

/// `sealedEnvelopeSchema`: libsodium `crypto_box_seal` to an X25519 key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub alg: String,
    pub ct: String,
    pub kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv: Option<i64>,
}

pub fn decrypt_data(env: &Envelope, key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_with_aad(env, key, &[])
}

/// `itemAad`: UTF-8 JCS {v:1, kind:'aside.item.v1', vaultId, itemId, kv}.
pub fn item_aad(vault_id: &str, item_id: &str, kv: i64) -> Result<Vec<u8>> {
    crate::jcs::to_vec(&serde_json::json!({"v": 1, "kind": "aside.item.v1", "vaultId": vault_id, "itemId": item_id, "kv": kv}))
}

/// `approvalItemHash`: b64url SHA-256(JCS(envelope)), the exact ciphertext an approval covers.
pub fn approval_item_hash(env: &Envelope) -> Result<String> {
    Ok(b64::encode(crate::keys::sha256(&crate::jcs::to_vec_of(env)?)))
}

pub fn decrypt_with_aad(env: &Envelope, key: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if env.alg != "xchacha20-poly1305" {
        return Err(VaultError::invalid("unsupported envelope algorithm"));
    }
    let nonce = b64::decode_any(&env.nonce)?;
    if nonce.len() != 24 {
        return Err(VaultError::invalid("bad nonce"));
    }
    let ct = b64::decode_any(&env.ct)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(&nonce), chacha20poly1305::aead::Payload { msg: ct.as_slice(), aad })
        .map(Zeroizing::new)
        .map_err(crypto_err)
}

pub fn encrypt_with_aad(plaintext: &[u8], key: &[u8; 32], aad: &[u8]) -> Result<Envelope> {
    let nonce = keys::random::<24>();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), chacha20poly1305::aead::Payload { msg: plaintext, aad })
        .map_err(crypto_err)?;
    Ok(Envelope { alg: "xchacha20-poly1305".into(), nonce: b64::encode_std(nonce), ct: b64::encode_std(ct), kv: None, bind: None })
}

pub fn encrypt_data(plaintext: &[u8], key: &[u8; 32]) -> Result<Envelope> {
    let nonce = keys::random::<24>();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(crypto_err)?;
    Ok(Envelope { alg: "xchacha20-poly1305".into(), nonce: b64::encode_std(nonce), ct: b64::encode_std(ct), kv: None, bind: None })
}

/// `openSealed`: libsodium sealed box (X25519 + XSalsa20-Poly1305, nonce = BLAKE2b(epk || pk)).
pub fn open_sealed(env: &SealedEnvelope, private_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    if env.alg != "x25519-sealed" {
        return Err(VaultError::invalid("expected a sealed envelope"));
    }
    let sk = crypto_box::SecretKey::from(*private_key);
    sk.unseal(&b64::decode_any(&env.ct)?).map(Zeroizing::new).map_err(crypto_err)
}

pub fn seal_to(plaintext: &[u8], public_key: &[u8; 32], kid: &str) -> Result<SealedEnvelope> {
    let pk = crypto_box::PublicKey::from(*public_key);
    let ct = pk.seal(&mut rand_core::OsRng, plaintext).map_err(crypto_err)?;
    Ok(SealedEnvelope { alg: "x25519-sealed".into(), ct: b64::encode_std(ct), kid: kid.into(), kv: None })
}

// ── Rows ─────────────────────────────────────────────────────────────────────

/// One item row as the API serves it: today's `ItemTableRow` (`id`, `encryptedData`) or the sync entity shape
/// (`itemId`, `encryptedPayload`, `metadata.{category,state}`). `raw` is echoed back on a counter write.
#[derive(Debug, Clone)]
pub struct ItemRow {
    pub id: String,
    pub vault_id: String,
    pub category: String,
    pub state: String,
    /// JSON text of an [`Envelope`].
    pub encrypted_data: String,
    pub revision: Option<i64>,
    pub raw: Value,
}

fn pick<'a>(v: &'a Value, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|n| v.get(*n).filter(|x| !x.is_null())).or_else(|| {
        let meta = v.get("metadata")?;
        names.iter().find_map(|n| meta.get(*n).filter(|x| !x.is_null()))
    })
}

fn text_or_json(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Object(_) => Some(v.to_string()),
        _ => None,
    }
}

impl ItemRow {
    pub fn from_value(v: &Value) -> Result<Self> {
        let s = |names: &[&str]| pick(v, names).and_then(Value::as_str).map(str::to_string);
        let bad = |f: &str| VaultError::invalid(format!("itemRow.{f} is missing"));
        Ok(Self {
            id: s(&["itemId", "id", "entityId"]).ok_or_else(|| bad("itemId"))?,
            vault_id: s(&["vaultId"]).ok_or_else(|| bad("vaultId"))?,
            category: s(&["category"]).ok_or_else(|| bad("metadata.category"))?,
            state: s(&["state"]).unwrap_or_else(|| "active".into()),
            encrypted_data: pick(v, &["encryptedPayload", "encryptedData"])
                .and_then(text_or_json)
                .ok_or_else(|| bad("encryptedPayload"))?,
            revision: pick(v, &["revision"]).and_then(Value::as_i64),
            raw: v.clone(),
        })
    }
}

/// One `vault_access` row (`VaultAccessRecord` / sharing-route `encVaultKey` shape).
#[derive(Debug, Clone)]
pub struct AccessRow {
    pub vault_id: String,
    pub encrypted_key: SealedEnvelope,
}

impl AccessRow {
    pub fn from_value(v: &Value) -> Result<Self> {
        let vault_id = pick(v, &["vaultId"]).and_then(Value::as_str).ok_or_else(|| VaultError::invalid("accessRow.vaultId is missing"))?;
        let key = pick(v, &["encVaultKey", "encryptedKey"]).ok_or_else(|| VaultError::invalid("accessRow.encVaultKey is missing"))?;
        let key: SealedEnvelope = match key {
            Value::String(s) => serde_json::from_str(s),
            other => serde_json::from_value(other.clone()),
        }
        .map_err(|_| VaultError::invalid("accessRow.encVaultKey is not a sealed envelope"))?;
        Ok(Self { vault_id: vault_id.to_string(), encrypted_key: key })
    }
}

/// A decrypted item: the row's plaintext columns plus the payload JSON, kept verbatim so a re-encryption preserves
/// unknown fields and key order (as `JSON.stringify` of the parsed payload does).
pub struct OpenItem {
    pub row: ItemRow,
    pub payload: Value,
    /// The vault's current key and its version, for writes (S1).
    pub vault_key: Zeroizing<[u8; 32]>,
    pub current_kv: i64,
    /// The envelope is bound to the row's vault and item ids (AAD). Unbound items are always ask-gated.
    pub bound: bool,
    /// `approvalItemHash` of this row's envelope.
    pub item_hash: String,
}

impl Drop for OpenItem {
    fn drop(&mut self) {
        zeroize_value(&mut self.payload);
    }
}

/// JSON that holds plaintext secrets: wiped when dropped, like `OpenItem.payload`.
pub struct Plain(Value);

impl Plain {
    pub fn new(v: Value) -> Self {
        Self(v)
    }
}

impl std::ops::Deref for Plain {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        zeroize_value(&mut self.0);
    }
}

fn zeroize_value(v: &mut Value) {
    use zeroize::Zeroize;
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(zeroize_value),
        Value::Object(o) => o.values_mut().for_each(zeroize_value),
        _ => {}
    }
}

/// The vault keys of a `vault_access` row: UTF-8 JCS
/// `{v:1, kind:'vault-keys', vaultId, current:{kv,key}, earlier:[{kv,key}]}` (Aside's crypto library, `vault-keys.ts`). The
/// chain must name the row's vault. Bare 32-byte keys (today's rows) are refused: they are not bound to a vault, so
/// an operator could pair a key with another vault's items. Cloud rows are written in the chain form.
struct VaultKeys(Plain);

impl VaultKeys {
    /// Opens the access row with the cloud keyset private key.
    fn open(access: &AccessRow, vault_id: &str, cloud_keyset_priv: &[u8; 32]) -> Result<Self> {
        if access.vault_id != vault_id {
            return Err(VaultError::invalid("access row is for another vault"));
        }
        let plain = open_sealed(&access.encrypted_key, cloud_keyset_priv)?;
        if plain.len() == 32 {
            return Err(VaultError::invalid("unbound vault key: the cloud access row must carry the vault-keys chain"));
        }
        let chain = Plain::new(serde_json::from_slice(&plain).map_err(|_| VaultError::invalid("bad vault key chain"))?);
        if chain.get("kind").and_then(Value::as_str) != Some("vault-keys") || chain.get("vaultId").and_then(Value::as_str) != Some(vault_id) {
            return Err(VaultError::forbidden("vault keys belong to another vault"));
        }
        Ok(Self(chain))
    }

    fn entry(e: &Value) -> Result<(i64, Zeroizing<[u8; 32]>)> {
        let key = Zeroizing::new(b64::decode(e.get("key").and_then(Value::as_str).ok_or_else(|| VaultError::invalid("bad vault key chain"))?)?);
        let key = key.as_slice().try_into().map_err(|_| VaultError::invalid("vault key length"))?;
        Ok((e.get("kv").and_then(Value::as_i64).unwrap_or(1), Zeroizing::new(key)))
    }

    /// The current key version and key: every write uses them (S1).
    fn current(&self) -> Result<(i64, Zeroizing<[u8; 32]>)> {
        Self::entry(self.0.get("current").unwrap_or(&Value::Null))
    }

    /// The key for an envelope at `kv`.
    fn at(&self, kv: i64) -> Result<Zeroizing<[u8; 32]>> {
        let (current, key) = self.current()?;
        if current == kv {
            return Ok(key);
        }
        for e in self.0.get("earlier").and_then(Value::as_array).into_iter().flatten() {
            let (earlier, key) = Self::entry(e)?;
            if earlier == kv {
                return Ok(key);
            }
        }
        Err(VaultError::invalid("no vault key for this item's key version"))
    }
}

/// A vault's current key version and key, for an item that has no row yet.
pub fn open_vault(access: &AccessRow, vault_id: &str, cloud_keyset_priv: &[u8; 32]) -> Result<(i64, Zeroizing<[u8; 32]>)> {
    VaultKeys::open(access, vault_id, cloud_keyset_priv)?.current()
}

/// A vault's name from its metadata envelope, as `openVaultMetadata` opens it (`key-chain.ts`): unbound, under the key
/// version it names. A rename from before metadata carried its `kv` is under the current key without saying so.
pub fn vault_name(encrypted: &Value, access: &AccessRow, vault_id: &str, cloud_keyset_priv: &[u8; 32]) -> Result<String> {
    let bad = || VaultError::invalid("bad vault metadata");
    let env: Envelope = serde_json::from_str(&text_or_json(encrypted).ok_or_else(bad)?).map_err(|_| bad())?;
    if env.bind.is_some() {
        return Err(bad());
    }
    let vault_keys = VaultKeys::open(access, vault_id, cloud_keyset_priv)?;
    let plain = match vault_keys.at(env.kv.unwrap_or(1)).and_then(|key| decrypt_data(&env, &key)) {
        Err(_) if env.kv.is_none() => decrypt_data(&env, &vault_keys.current()?.1)?,
        opened => opened?,
    };
    let metadata = Plain::new(serde_json::from_slice(&plain).map_err(|_| bad())?);
    if !metadata.is_object() {
        return Err(bad());
    }
    Ok(metadata.get("name").and_then(Value::as_str).unwrap_or("").to_string())
}

/// Encrypts a payload for its row. Writes are always bound, and at the vault's current key version (S1).
pub fn seal_payload(payload: &[u8], key: &[u8; 32], vault_id: &str, item_id: &str, kv: i64) -> Result<String> {
    let mut env = encrypt_with_aad(payload, key, &item_aad(vault_id, item_id, kv)?)?;
    env.kv = Some(kv);
    env.bind = Some(1);
    serde_json::to_string(&env).map_err(|_| VaultError::internal("serialize"))
}

/// Opens one item with the cloud keyset private key: the access row's sealed vault keys, then the item envelope.
/// A bound envelope (`bind: 1`) only opens for the row's own `vaultId`/`itemId`/`kv`, so relabelled rows fail.
pub fn open_item(row: &ItemRow, access: &AccessRow, cloud_keyset_priv: &[u8; 32]) -> Result<OpenItem> {
    let vault_keys = VaultKeys::open(access, &row.vault_id, cloud_keyset_priv)?;
    let env: Envelope = serde_json::from_str(&row.encrypted_data).map_err(|_| VaultError::invalid("bad item envelope"))?;
    let kv = env.kv.unwrap_or(1);
    let key = vault_keys.at(kv)?;
    let (current_kv, current) = vault_keys.current()?;
    let bound = match env.bind {
        Some(1) => true,
        None => false,
        Some(_) => return Err(VaultError::invalid("unknown envelope binding")),
    };
    let aad = if bound { item_aad(&row.vault_id, &row.id, kv)? } else { Vec::new() };
    let plain = decrypt_with_aad(&env, &key, &aad).map_err(|_| VaultError::forbidden("item does not open for this row"))?;
    let payload: Value = serde_json::from_slice(&plain).map_err(|_| VaultError::invalid("bad item payload"))?;
    if !payload.is_object() {
        return Err(VaultError::invalid("bad item payload"));
    }
    let item_hash = approval_item_hash(&env)?;
    Ok(OpenItem { row: row.clone(), payload, vault_key: current, current_kv, bound, item_hash })
}

impl OpenItem {
    /// The category policy uses: from the decrypted payload of a bound item, never from the row (F6). `None` when
    /// it cannot be trusted; the item is then ask-gated.
    pub fn trusted_category(&self) -> Option<&str> {
        if !self.bound {
            return None;
        }
        self.payload.get("category").and_then(Value::as_str)
    }

    pub fn title(&self) -> &str {
        self.payload.get("title").and_then(Value::as_str).unwrap_or("")
    }

    /// The saved URLs the item may match: all but those marked "never".
    pub fn urls(&self) -> Vec<String> {
        list(&self.payload, "urls").filter(|u| !never_fills(u)).filter_map(|u| u["url"].as_str().map(str::to_string)).collect()
    }

    /// Whether the item names any URL. One whose URLs are all "never" does: it matches no origin, not every origin.
    pub fn has_urls(&self) -> bool {
        has_urls(&self.payload)
    }

    fn login_fields(&self) -> impl Iterator<Item = &Value> {
        self.payload.get("loginFields").and_then(Value::as_array).into_iter().flatten().filter(|f| f.is_object())
    }

    fn section_fields(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.payload.get("sections").and_then(Value::as_array).into_iter().flatten().filter(|s| s.is_object()).flat_map(|section| {
            let sid = section.get("id").and_then(Value::as_str).unwrap_or("");
            section.get("fields").and_then(Value::as_array).into_iter().flatten().filter(|f| f.is_object()).map(move |f| (sid, f))
        })
    }

    pub fn username(&self) -> Option<&str> {
        self.login_fields()
            .find(|f| f.get("designation").and_then(Value::as_str) == Some("username"))
            .and_then(|f| f.get("value").and_then(Value::as_str))
    }

    /// Secret-free overview entry (spec §5 `overview`): title, username, URLs, category, whether a TOTP exists, the
    /// passkeys' rpId and credential id (so the cloud browser can offer them), and the hash `itemWrite` takes to name
    /// this row. Never a value.
    pub fn overview(&self) -> Value {
        let urls: Vec<Value> = self
            .payload
            .get("urls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|u| u.get("url").and_then(Value::as_str))
            .map(|u| json!({"url": u}))
            .collect();
        // Public credential ids so the cloud browser can match the RP's allowCredentials; never the key.
        let passkeys: Vec<Value> = self
            .passkeys()
            .iter()
            .filter_map(|p| Some(json!({"rpId": p.get("rpId")?.as_str()?, "credentialId": p.get("credentialId")?.as_str()?})))
            .collect();
        json!({
            "id": self.row.id,
            "vaultId": self.row.vault_id,
            "title": self.title(),
            "username": self.username(),
            "urls": urls,
            // From the bound payload only; null when the item is unbound (then every use asks first).
            "category": self.trusted_category(),
            "hasTotp": self.totp_raw().is_some(),
            "passkeys": passkeys,
            "itemHash": self.item_hash,
        })
    }

    /// One field's value (K4). TOTP seeds and passkey keys never leave (K3).
    pub fn field(&self, selector: &str) -> Result<Zeroizing<String>> {
        let found = match selector {
            "username" => self.username().map(str::to_string),
            "password" => self
                .login_fields()
                .find(|f| is_password_field(f))
                .and_then(|f| f.get("value").and_then(Value::as_str).map(str::to_string)),
            s if s.starts_with("loginField:") => {
                let id = &s["loginField:".len()..];
                self.login_fields()
                    .find(|f| f.get("id").and_then(Value::as_str) == Some(id))
                    .and_then(|f| f.get("value").and_then(Value::as_str).map(str::to_string))
            }
            s if s.starts_with("passwordHistory:") => {
                let at = &s["passwordHistory:".len()..];
                let entry = self
                    .payload
                    .get("passwordHistory")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|e| e.get("lastUsedDate").and_then(Value::as_number).is_some_and(|n| n.to_string() == at));
                let password = entry.and_then(|e| e.get("password").and_then(Value::as_str));
                if password.is_some_and(|p| p.starts_with("otpauth://")) {
                    return Err(VaultError::forbidden("one-time password seeds never leave CAVE"));
                }
                password.map(str::to_string)
            }
            s => {
                let (sid, fid) = s.split_once('.').map(|(a, b)| (Some(a), b)).unwrap_or((None, s));
                let field = self
                    .section_fields()
                    .find(|(section, f)| {
                        f.get("id").and_then(Value::as_str) == Some(fid) && sid.is_none_or(|sid| sid == *section)
                    })
                    .map(|(_, f)| f);
                match field {
                    Some(f) if is_totp_field(f) => {
                        return Err(VaultError::forbidden("one-time password seeds never leave CAVE"))
                    }
                    Some(f) if f["value"]["type"] == "sshKey" => {
                        return Err(VaultError::forbidden("SSH private keys never leave CAVE"))
                    }
                    Some(f) => field_string(&f["value"]),
                    None => None,
                }
            }
        };
        found.map(Zeroizing::new).ok_or_else(|| VaultError::not_found("field not found"))
    }

    pub fn passkeys(&self) -> Vec<&Value> {
        self.payload.get("passkeys").and_then(Value::as_array).map(|a| a.iter().filter(|p| p.is_object()).collect()).unwrap_or_default()
    }

    /// Sets one passkey's counter (by credential id) for the counter write. No-op on odd shapes.
    pub fn set_passkey_counter(&mut self, credential_id: &str, counter: u64) -> bool {
        let Some(list) = self.payload.get_mut("passkeys").and_then(Value::as_array_mut) else { return false };
        for p in list.iter_mut().filter_map(Value::as_object_mut) {
            if p.get("credentialId").and_then(Value::as_str) == Some(credential_id) {
                p.insert("counter".into(), counter.into());
                return true;
            }
        }
        false
    }

    pub fn totp_raw(&self) -> Option<String> {
        self.section_fields().find(|(_, f)| is_totp_field(f)).and_then(|(_, f)| {
            let v = &f["value"];
            v.get("totp").or_else(|| v.get("concealed")).or_else(|| v.get("string")).and_then(Value::as_str).map(str::to_string)
        })
    }

    /// Re-encrypts the payload for its row (S1).
    pub fn reencrypt(&self) -> Result<String> {
        let text = Zeroizing::new(serde_json::to_vec(&self.payload).map_err(|_| VaultError::internal("serialize"))?);
        seal_payload(&text, &self.vault_key, &self.row.vault_id, &self.row.id, self.current_kv)
    }
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

fn has_urls(payload: &Value) -> bool {
    match &payload["urls"] {
        Value::Null => false,
        Value::Array(urls) => !urls.is_empty(),
        _ => true,
    }
}

/// `matchStrategy` 5: the user keeps the item off this URL.
fn never_fills(url: &Value) -> bool {
    url["matchStrategy"].as_f64() == Some(5.0)
}

/// Whether an edit leaves alone everything that decides where the item's secrets may go, as each rule reads it: the
/// URLs and which of them are "never" (`url_match`, `secretFetch`), the `hostname` fields (`secretFetch`), the
/// passkeys' relying parties (`url_match`) and the mark of another password manager's unlock login, which agents never
/// fill. Only the user changes them (the desktop's `assertAgentKeepsSites`). Both items are as the overview shows them,
/// with masks, so a refusal says nothing about a hidden host.
pub fn same_sites(saved: &Value, edited: &Value) -> bool {
    fn urls(item: &Value) -> BTreeSet<(String, bool)> {
        list(item, "urls")
            .filter_map(|u| Some((u["url"].as_str().filter(|url| !url.trim().is_empty())?, never_fills(u))))
            .map(|(url, never)| (normalize_uri(url).trim().to_string(), never))
            .collect()
    }
    fn hostnames(item: &Value) -> impl Iterator<Item = &Value> {
        list(item, "sections").flat_map(|s| list(s, "fields")).filter(|f| f["id"] == "hostname").map(|f| &f["value"])
    }
    fn relying_parties(item: &Value) -> BTreeSet<Option<&str>> {
        list(item, "passkeys").map(|p| p["rpId"].as_str()).collect()
    }
    has_urls(saved) == has_urls(edited)
        && urls(saved) == urls(edited)
        && hostnames(saved).eq(hostnames(edited))
        && relying_parties(saved) == relying_parties(edited)
        && saved["itemPurpose"] == edited["itemPurpose"]
}

pub(crate) fn is_password_field(f: &Value) -> bool {
    f.get("designation").and_then(Value::as_str) == Some("password")
        || matches!(f.get("fieldType").and_then(Value::as_str), Some("password" | "P"))
}

/// `getFieldTotpRawValue`: a TOTP field, or a concealed / string field holding an otpauth URI.
fn is_totp_field(f: &Value) -> bool {
    let v = &f["value"];
    match v.get("type").and_then(Value::as_str) {
        Some("totp") => v.get("totp").and_then(Value::as_str).is_some_and(|s| !s.is_empty()),
        Some("concealed") => v.get("concealed").and_then(Value::as_str).is_some_and(|s| s.starts_with("otpauth://")),
        Some("string") => v.get("string").and_then(Value::as_str).is_some_and(|s| s.starts_with("otpauth://")),
        _ => false,
    }
}

fn field_string(v: &Value) -> Option<String> {
    let ty = v.get("type").and_then(Value::as_str)?;
    let key = match ty {
        "email" => return v.pointer("/email/email_address").and_then(Value::as_str).map(str::to_string),
        "creditCardNumber" => "creditCardNumber",
        "creditCardType" => "creditCardType",
        other => other,
    };
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Object(_) => Some(v.get(key)?.to_string()),
        _ => None,
    }
}

// ── Autofill domain rule (daemon search.ts `findMatchingLoginItemsByUrl`, default settings) ──────────────────

const EQUIVALENT_DOMAINS: &[&[&str]] = &[
    &["apple.com", "icloud.com"],
    &["google.com", "youtube.com", "gmail.com"],
    &["microsoft.com", "live.com", "outlook.com"],
    &["amazon.com", "aws.amazon.com"],
];

pub(crate) fn normalize_uri(uri: &str) -> String {
    if uri.contains("://") {
        uri.to_string()
    } else {
        format!("https://{uri}")
    }
}

fn host_of(uri: &str) -> Option<String> {
    url::Url::parse(uri).ok()?.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase())
}

/// Registrable domain (tldts `domain` with private suffixes, as the daemon's autofill matcher); `None` for IPs,
/// localhost and bare suffixes.
fn registrable(host: &str) -> Option<String> {
    crate::psl::domain(host, true)
}

fn equivalent(a: &str, b: &str) -> bool {
    a == b
        || EQUIVALENT_DOMAINS.iter().any(|group| {
            let inside = |d: &str| group.iter().any(|g| d == *g || d.ends_with(&format!(".{g}")));
            inside(a) && inside(b)
        })
}

fn candidates(page: &str) -> Vec<String> {
    let mut out = vec![page.to_string()];
    if let Ok(u) = url::Url::parse(page) {
        if let Some((_, redirect)) = u.query_pairs().find(|(k, _)| k == "redirect_uri") {
            if let Ok(r) = url::Url::parse(redirect.trim()) {
                if matches!(r.scheme(), "http" | "https") && r.as_str() != page {
                    out.push(r.to_string());
                }
            }
        }
    }
    out
}

/// True when `page` matches a stored URL under the autofill rule: same registrable domain (or an equivalent group),
/// or the same host when either side has no registrable domain.
pub fn url_matches(page: &str, stored: &str) -> bool {
    candidates(page).iter().any(|candidate| {
        let (Some(ph), Some(sh)) = (host_of(candidate), host_of(&normalize_uri(stored))) else { return false };
        match (registrable(&ph), registrable(&sh)) {
            (Some(pd), Some(sd)) => equivalent(&pd, &sd),
            _ => ph == sh,
        }
    })
}

/// `passkeyOrigin`: an https origin on the rpId or a subdomain (http only for localhost).
pub fn passkey_origin_ok(origin: &str, rp_id: &str) -> bool {
    let Ok(u) = url::Url::parse(origin) else { return false };
    let Some(host) = u.host_str() else { return false };
    (u.scheme() == "https" || (u.scheme() == "http" && host == "localhost"))
        && (host == rp_id || host.ends_with(&format!(".{rp_id}")))
}

// ── TOTP (otpauth defaults: SHA1, 6 digits, 30 s) ────────────────────────────────────────────────────────────

pub struct TotpConfig {
    secret: Zeroizing<Vec<u8>>,
    algorithm: String,
    pub digits: u32,
    pub period: u64,
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// `getItemOTPConfig`: a raw base32 secret (16+ chars) or an otpauth://totp URI.
pub fn totp_config(raw: &str) -> Result<TotpConfig> {
    let raw = raw.trim();
    let invalid = || VaultError::invalid("this item has no valid one-time password");
    let valid_secret = |s: &str| {
        let n: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
        let core = n.trim_end_matches('=');
        core.len() >= 16 && core.chars().all(|c| matches!(c, 'A'..='Z' | '2'..='7'))
    };
    if !raw.starts_with("otpauth://") {
        if !valid_secret(raw) {
            return Err(invalid());
        }
        return Ok(TotpConfig {
            secret: Zeroizing::new(base32_decode(raw).ok_or_else(invalid)?),
            algorithm: "SHA1".into(),
            digits: 6,
            period: 30,
        });
    }
    let u = url::Url::parse(raw).map_err(|_| invalid())?;
    if u.host_str().map(str::to_ascii_lowercase).as_deref() != Some("totp") {
        return Err(invalid());
    }
    let mut cfg = TotpConfig { secret: Zeroizing::new(Vec::new()), algorithm: "SHA1".into(), digits: 6, period: 30 };
    let mut secret = None;
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "secret" => secret = Some(Zeroizing::new(v.to_string())),
            "algorithm" => cfg.algorithm = v.to_ascii_uppercase(),
            "digits" => cfg.digits = v.parse().map_err(|_| invalid())?,
            "period" => cfg.period = v.parse().map_err(|_| invalid())?,
            _ => {}
        }
    }
    let secret = secret.ok_or_else(invalid)?;
    if !valid_secret(&secret) || !(1..=10).contains(&cfg.digits) || cfg.period == 0 {
        return Err(invalid());
    }
    cfg.secret = Zeroizing::new(base32_decode(&secret).ok_or_else(invalid)?);
    Ok(cfg)
}

/// RFC 6238 code at `now_ms`, plus seconds remaining in the period.
pub fn totp_code(cfg: &TotpConfig, now_ms: u64) -> Result<(String, u64)> {
    use hmac::{Hmac, Mac};
    let counter = (now_ms / 1000) / cfg.period;
    let msg = counter.to_be_bytes();
    let digest: Vec<u8> = match cfg.algorithm.as_str() {
        "SHA1" => {
            let mut m = <Hmac::<sha1::Sha1> as Mac>::new_from_slice(&cfg.secret).map_err(crypto_err)?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        "SHA256" => {
            let mut m = <Hmac::<sha2::Sha256> as Mac>::new_from_slice(&cfg.secret).map_err(crypto_err)?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut m = <Hmac::<sha2::Sha512> as Mac>::new_from_slice(&cfg.secret).map_err(crypto_err)?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        _ => return Err(VaultError::invalid("unsupported TOTP algorithm")),
    };
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
    let code = (bin as u64) % 10u64.pow(cfg.digits);
    let remaining = cfg.period - ((now_ms / 1000) % cfg.period);
    Ok((format!("{:0width$}", code, width = cfg.digits as usize), remaining))
}

// ── Passkey assertions (extension `modules/fido2/authenticator.ts`) ──────────────────────────────────────────

const TIME_COUNTER_EPOCH_MS: u64 = 1_767_225_600_000; // Date.UTC(2026, 0, 1)

/// `getNextAssertionCounter`.
pub fn next_counter(stored: u64, now_ms: u64) -> u64 {
    let time_counter = now_ms.saturating_sub(TIME_COUNTER_EPOCH_MS) / 1000;
    (stored + 1).max(time_counter).min(0xffff_ffff)
}

/// `parseStoredPrivateKeyJwk`: raw JWK JSON, or base64url JWK JSON (1Password imports). Returns the P-256 `d`.
pub fn passkey_private_key(key_value: &str) -> Result<p256::SecretKey> {
    let text = key_value.trim();
    let json: Zeroizing<Vec<u8>> = if text.starts_with('{') {
        Zeroizing::new(text.as_bytes().to_vec())
    } else {
        Zeroizing::new(b64::decode_any(text)?)
    };
    let jwk: Value = serde_json::from_slice(&json).map_err(|_| VaultError::invalid("bad passkey key"))?;
    if jwk.get("crv").and_then(Value::as_str).is_some_and(|c| c != "P-256") {
        return Err(VaultError::invalid("unsupported passkey curve"));
    }
    let d = Zeroizing::new(b64::decode(jwk.get("d").and_then(Value::as_str).ok_or_else(|| VaultError::invalid("bad passkey key"))?)?);
    p256::SecretKey::from_slice(&d).map_err(crypto_err)
}

pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature_der: Vec<u8>,
    pub new_counter: u64,
}

/// Signs `authenticatorData || clientDataHash` with ES256 and returns a DER signature, as `signAssertion` does.
pub fn sign_assertion(
    key: &p256::SecretKey,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    user_verified: bool,
    new_counter: u64,
) -> Assertion {
    use p256::ecdsa::signature::Signer;
    let mut auth = keys::sha256(rp_id.as_bytes()).to_vec();
    auth.push(0x01 | if user_verified { 0x04 } else { 0 });
    auth.extend_from_slice(&(new_counter as u32).to_be_bytes());
    let mut signed = auth.clone();
    signed.extend_from_slice(client_data_hash);
    let sig: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from(key).sign(&signed);
    Assertion { authenticator_data: auth, signature_der: sig.to_der().as_bytes().to_vec(), new_counter }
}

/// Category names used in lease `askCategories`, mapped to item category codes.
pub fn category_code(name: &str) -> &str {
    match name {
        "login" => CATEGORY_LOGIN,
        "card" | "credit-card" => CATEGORY_CARD,
        "api-credential" => CATEGORY_API_CREDENTIAL,
        "secure-note" => "003",
        "identity" => CATEGORY_IDENTITY,
        "bank-account" => "101",
        "passport" => "106",
        "social-security" => "108",
        "ssh-key" => "114",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_sha1() {
        // RFC 6238 appendix B, seed "12345678901234567890", T = 59 s → 94287082 (8 digits).
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let cfg = totp_config(&format!("otpauth://totp/x?secret={secret}&digits=8")).unwrap();
        assert_eq!(totp_code(&cfg, 59_000).unwrap().0, "94287082");
        let cfg = totp_config(secret).unwrap();
        assert_eq!(totp_code(&cfg, 59_000).unwrap(), ("287082".into(), 1));
    }

    #[test]
    fn domain_rule() {
        assert!(url_matches("https://accounts.google.com/signin", "google.com"));
        assert!(url_matches("https://www.youtube.com", "https://google.com"));
        assert!(!url_matches("https://alice.github.io", "https://bob.github.io"));
        assert!(url_matches("http://localhost:3000/x", "http://localhost:3000"));
        assert!(!url_matches("https://evil.com/?q=github.com", "github.com"));
        assert!(url_matches("https://sso.example.org/?redirect_uri=https%3A%2F%2Fapp.github.com%2Fcb", "github.com"));
        assert!(passkey_origin_ok("https://www.amazon.com", "amazon.com"));
        assert!(!passkey_origin_ok("http://www.amazon.com", "amazon.com"));
    }

    #[test]
    fn envelope_and_sealed_round_trip() {
        let key = [9u8; 32];
        let env = encrypt_data(b"hello", &key).unwrap();
        assert_eq!(&**decrypt_data(&env, &key).unwrap(), b"hello");
        let sk = [3u8; 32];
        let pk = crypto_box::SecretKey::from(sk).public_key();
        let sealed = seal_to(b"vault key", pk.as_bytes(), "kid").unwrap();
        assert_eq!(&**open_sealed(&sealed, &sk).unwrap(), b"vault key");
    }

    #[test]
    fn counter_follows_time() {
        assert_eq!(next_counter(5, TIME_COUNTER_EPOCH_MS), 6);
        assert_eq!(next_counter(5, TIME_COUNTER_EPOCH_MS + 100_000), 100);
    }
}
