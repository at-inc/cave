//! Caller authentication and user binding (cave-caller-auth design, 2026-11-26).
//!
//! 1. Caller signature: every `POST /v1/<method>` except `forwardKeys` carries `x-cave-key`, `x-cave-ts`,
//!    `x-cave-nonce` and `x-cave-sig`, an Ed25519 signature by a compiled-in caller key over
//!    `aside.cave.call.v1\n<method>\n<hex SHA-256 of the body bytes>\n<ts>\n<nonce>\n<key id>`. The enclave clock
//!    bounds `ts` to ±60 s and a per-process cache refuses a `(key id, nonce)` seen in the last 120 s. The header
//!    checks that need no body (`precheck_call`) run before the body is read.
//! 2. User capability: the release methods carry `capability`, a compact EdDSA JWT by a compiled-in capability key,
//!    `iss` `aside.app`, `aud` `aside-cloud-vault`, `sub` = `userId`, at most 1 h long, and a required `scope` that
//!    allows the method (`SCOPE_METHODS`).
//! 3. Keys: compiled in only (`deploy/cave-keys.json` in production, the public dev keys in dev and staging). Never
//!    from release.json, the parent or a request. Each caller key belongs to one service (`SERVICE_METHODS`) and may
//!    sign only that service's methods: the services call CAVE directly, with no front door narrowing them.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{json, Value};

use crate::b64;
use crate::error::{Code, Result, VaultError};
use crate::keys::sha256;
use crate::traits::hex;

pub const CALL_CONTEXT: &str = "aside.cave.call.v1";
pub const HEADER_KEY: &str = "x-cave-key";
pub const HEADER_TS: &str = "x-cave-ts";
pub const HEADER_NONCE: &str = "x-cave-nonce";
pub const HEADER_SIG: &str = "x-cave-sig";
/// `|ts - enclave clock|` limit for a signed call.
pub const MAX_SKEW_MS: u64 = 60_000;
/// How long a `(key id, nonce)` is remembered, from `max(ts, now)`; one more millisecond on top, so the entry outlives
/// every enclave time at which the skew window still accepts its `ts`.
pub const NONCE_TTL_MS: u64 = 120_000;
pub const NONCE_CACHE_MAX: usize = 100_000;
/// At most this many live entries per caller key, so one service (or one leaked key) cannot fill the cache and
/// lock the other services out.
pub const NONCE_PER_KEY_MAX: usize = 40_000;
/// The only refusal message a caller sees; the reason goes to the enclave's own log.
pub const UNAUTHENTICATED: &str = "caller not authenticated";
/// A signed call whose key's service may not call the method (`SERVICE_METHODS`).
pub const NOT_ALLOWED: &str = "caller may not call this method";
/// Authenticated by attestation instead (E2).
pub const UNSIGNED_METHODS: [&str; 1] = ["forwardKeys"];
/// Methods that also need a user capability whose `sub` is the body's `userId`.
pub const CAPABILITY_METHODS: [&str; 14] = [
    "overview",
    "reveal",
    "totp",
    "passkeySign",
    "secretFetch",
    "itemWrite",
    "onceReveal",
    "onceSecretFetch",
    "closeOnce",
    "cookies",
    "sealCookies",
    "profileKey",
    "connectorConnect",
    "connectorForward",
];
/// bro's `JWT_ISSUER`.
pub const CAPABILITY_ISSUER: &str = "aside.app";
/// bro's `CLOUD_VAULT_CAPABILITY_AUDIENCE`.
pub const CAPABILITY_AUDIENCE: &str = "aside-cloud-vault";
pub const CAPABILITY_MAX_LIFETIME_S: u64 = 3600;
pub const CAPABILITY_SKEW_S: u64 = 60;
pub const CAPABILITY_MAX_SEGMENT: usize = 4096;
pub const CAPABILITY_SCOPES: [&str; 4] = ["cloud-vault", "account", "connect", "cloud-agent"];
/// The release methods each (required) capability scope allows (design §5, review fixes). Anything else is
/// `capability refused: scope`.
pub const SCOPE_METHODS: [(&str, &[&str]); 4] = [
    // 1 h, the cloud browser's extension capability.
    ("cloud-vault", &["overview", "reveal", "totp", "passkeySign", "onceReveal"]),
    // 5 min, minted for an access-token caller (sealCookies: the access lookup blinds domains with an empty seal;
    // closeOnce: the Cloud session's user closes its one-time secrets at the end of a Turn).
    ("account", &["overview", "secretFetch", "sealCookies", "itemWrite", "onceSecretFetch", "closeOnce"]),
    // 5 min, the CloudComputer DO.
    ("cloud-agent", &["cookies", "sealCookies", "profileKey"]),
    // 5 min, connectors.
    ("connect", &["connectorConnect", "connectorForward"]),
];

pub fn needs_signature(method: &str) -> bool {
    !UNSIGNED_METHODS.contains(&method)
}

pub fn needs_capability(method: &str) -> bool {
    CAPABILITY_METHODS.contains(&method)
}

/// True when a capability with `scope` may be used for `method`.
pub fn scope_allows(scope: &str, method: &str) -> bool {
    SCOPE_METHODS.iter().any(|(s, methods)| *s == scope && methods.contains(&method))
}

/// Key id: lowercase hex of the first 8 bytes of SHA-256 of the raw 32-byte Ed25519 public key.
pub fn key_id(public: &[u8; 32]) -> String {
    hex(&sha256(public)[..8])
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ── Keys ─────────────────────────────────────────────────────────────────────

/// The services that call CAVE directly, each with the only methods its caller keys may sign (design §6). A key
/// compiled in for a service can call exactly these; any other method is `caller may not call this method`.
pub const SERVICE_METHODS: [(&str, &[&str]); 3] = [
    // browser-api-v2: device methods, the access lookup (sealCookies with no cookies) and connectors.
    (
        "api",
        &[
            "challenge",
            "grant",
            "revoke",
            "pin",
            "reset",
            "approve",
            "readLog",
            "passwordRecovery",
            "sealCookies",
            "connectorConnect",
            "connectorForward",
        ],
    ),
    // aside-cloud-vault-v2: the Cloud Vault releases and item writes.
    (
        "cloud-vault",
        &["overview", "reveal", "totp", "passkeySign", "secretFetch", "itemWrite", "onceReveal", "onceSecretFetch", "closeOnce"],
    ),
    // browser-cloud-agent-v2 (the CloudComputer DO): the cloud peer's cookie jar and the cloud profile key.
    ("cloud-agent", &["cookies", "sealCookies", "profileKey"]),
];

/// The methods `service` may call; `None` for an unknown service.
pub fn service_methods(service: &str) -> Option<&'static [&'static str]> {
    SERVICE_METHODS.iter().find(|(s, _)| *s == service).map(|(_, m)| *m)
}

fn decode_public(p: &[u8; 32]) -> Result<VerifyingKey> {
    let vk = VerifyingKey::from_bytes(p).map_err(|_| VaultError::invalid("not an Ed25519 public key"))?;
    if vk.is_weak() {
        return Err(VaultError::invalid("small-order Ed25519 public key"));
    }
    Ok(vk)
}

/// A set of Ed25519 public keys by key id (the capability keys).
#[derive(Clone, Debug, Default)]
pub struct KeySet {
    keys: Vec<(String, VerifyingKey)>,
}

impl KeySet {
    /// Refuses points that do not decode, small-order (weak) points, and two keys with one key id.
    pub fn new(publics: &[[u8; 32]]) -> Result<Self> {
        let mut keys: Vec<(String, VerifyingKey)> = Vec::new();
        for p in publics {
            let vk = decode_public(p)?;
            let kid = key_id(p);
            if keys.iter().any(|(k, _)| *k == kid) {
                return Err(VaultError::invalid("two keys with one key id"));
            }
            keys.push((kid, vk));
        }
        Ok(Self { keys })
    }

    pub fn get(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.iter().find(|(k, _)| k == kid).map(|(_, v)| v)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// `(key id, raw public key)` in order.
    pub fn entries(&self) -> Vec<(String, [u8; 32])> {
        self.keys.iter().map(|(k, v)| (k.clone(), v.to_bytes())).collect()
    }

    /// True when the set holds a public dev key (anyone can sign with it).
    pub fn has_dev_key(&self) -> bool {
        self.keys.iter().any(|(_, v)| dev::is_dev_public(&v.to_bytes()))
    }
}

/// One compiled-in caller key: the service it belongs to and, through `SERVICE_METHODS`, the methods it may call.
#[derive(Clone, Debug)]
pub struct CallerKey {
    pub service: &'static str,
    pub methods: &'static [&'static str],
    kid: String,
    vk: VerifyingKey,
}

impl CallerKey {
    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn allows(&self, method: &str) -> bool {
        self.methods.contains(&method)
    }
}

/// The caller keys by key id, each bound to one service's method allowlist.
#[derive(Clone, Debug, Default)]
pub struct CallerSet {
    keys: Vec<CallerKey>,
}

impl CallerSet {
    /// `(service, public key)` pairs. Refuses an unknown service, points that do not decode, small-order points, and
    /// two keys with one key id. A service may have several keys (rotation).
    pub fn new(entries: &[(&str, [u8; 32])]) -> Result<Self> {
        let mut keys: Vec<CallerKey> = Vec::new();
        for (service, p) in entries {
            let (service, methods) = SERVICE_METHODS
                .iter()
                .find(|(s, _)| s == service)
                .copied()
                .ok_or_else(|| VaultError::invalid(format!("unknown caller service {service:?}")))?;
            let vk = decode_public(p)?;
            let kid = key_id(p);
            if keys.iter().any(|k| k.kid == kid) {
                return Err(VaultError::invalid("two keys with one key id"));
            }
            keys.push(CallerKey { service, methods, kid, vk });
        }
        Ok(Self { keys })
    }

    pub fn get(&self, kid: &str) -> Option<&CallerKey> {
        self.keys.iter().find(|k| k.kid == kid)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// The services with at least one key.
    pub fn services(&self) -> Vec<&'static str> {
        let mut s: Vec<&'static str> = self.keys.iter().map(|k| k.service).collect();
        s.dedup();
        s
    }

    pub fn keys(&self) -> &[CallerKey] {
        &self.keys
    }

    /// True when the set holds a public dev key (anyone can sign with it).
    pub fn has_dev_key(&self) -> bool {
        self.keys.iter().any(|k| dev::is_dev_public(&k.vk.to_bytes()))
    }
}

/// The compiled-in key sets.
#[derive(Clone, Debug)]
pub struct AuthKeys {
    pub caller: CallerSet,
    pub capability: KeySet,
}

impl AuthKeys {
    /// Dev mode and staging builds: one public dev caller key per service, and the dev capability key.
    pub fn dev() -> Self {
        let callers: Vec<(&str, [u8; 32])> = SERVICE_METHODS.iter().map(|(s, _)| (*s, dev::caller_public(s))).collect();
        Self {
            caller: CallerSet::new(&callers).expect("dev caller keys"),
            capability: KeySet::new(&[dev::public(dev::CAPABILITY_LABEL)]).expect("dev capability key"),
        }
    }

    /// Parses `cave-keys.json`: exactly `{"callers": [{"service", "public"}...], "capabilityKeys": [<64 hex>...]}`,
    /// with `service` one of `SERVICE_METHODS` and every public key 64 lowercase hex. No policy: see `production`.
    pub fn parse(json: &[u8]) -> Result<Self> {
        let bad = |why: &str| VaultError::invalid(format!("cave-keys.json: {why}"));
        serde_json::from_slice::<NoDuplicates>(json).map_err(|_| bad("not JSON without duplicate members"))?;
        let StrictObject(members) =
            serde_json::from_slice(json).map_err(|_| bad("not a JSON object without duplicate members"))?;
        if members.len() != 2 {
            return Err(bad("exactly callers and capabilityKeys"));
        }
        let member = |name: &str| -> Result<&Vec<Value>> {
            let v = members.iter().find(|(k, _)| k == name).map(|(_, v)| v).ok_or_else(|| bad(&format!("missing {name}")))?;
            v.as_array().ok_or_else(|| bad(&format!("{name} is not an array")))
        };
        let public = |name: &str, v: Option<&Value>| -> Result<[u8; 32]> {
            let s = v.and_then(Value::as_str).filter(|s| is_lower_hex(s, 64)).ok_or_else(|| bad(&format!("{name}: not 64 lowercase hex")))?;
            let bytes = crate::traits::unhex(s).ok_or_else(|| bad("hex"))?;
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| bad("hex"))
        };
        let mut callers: Vec<(String, [u8; 32])> = Vec::new();
        for e in member("callers")? {
            // Exactly two members (duplicates were refused above), so a stray "methods" cannot look effective.
            let m = e.as_object().ok_or_else(|| bad("callers: an entry is not an object"))?;
            if m.len() != 2 {
                return Err(bad("callers: each entry is exactly {service, public}"));
            }
            let get = |k: &str| m.get(k);
            let service = get("service").and_then(Value::as_str).ok_or_else(|| bad("callers: service is not a string"))?;
            callers.push((service.to_string(), public("callers", get("public"))?));
        }
        let pairs: Vec<(&str, [u8; 32])> = callers.iter().map(|(s, p)| (s.as_str(), *p)).collect();
        let caller = CallerSet::new(&pairs).map_err(|e| bad(&format!("callers: {}", e.message)))?;
        let mut publics = Vec::new();
        for e in member("capabilityKeys")? {
            publics.push(public("capabilityKeys", Some(e))?);
        }
        let capability = KeySet::new(&publics).map_err(|e| bad(&format!("capabilityKeys: {}", e.message)))?;
        if caller.keys.iter().any(|k| capability.get(&k.kid).is_some()) {
            return Err(bad("one key is both a caller key and a capability key"));
        }
        Ok(Self { caller, capability })
    }

    /// The production rule: a caller key for every service, a capability key, and no dev key, or the image refuses to
    /// boot.
    pub fn production(json: &[u8]) -> Result<Self> {
        let keys = Self::complete(json)?;
        if keys.has_dev_key() {
            return Err(VaultError::forbidden("production image with a dev caller or capability key; refusing to boot"));
        }
        Ok(keys)
    }

    /// The staging rule: the dev keys plus `cave-keys-staging.json`, whose keys must cover every service and include a
    /// capability key, and are not dev keys themselves (the deployed staging Workers refuse dev seeds as secrets).
    pub fn staging(json: &[u8]) -> Result<Self> {
        let extra = Self::complete(json)?;
        if extra.has_dev_key() {
            return Err(VaultError::forbidden("cave-keys-staging.json lists a dev key; refusing to boot"));
        }
        let dev = Self::dev();
        let callers: Vec<(&str, [u8; 32])> =
            dev.caller.keys.iter().chain(&extra.caller.keys).map(|k| (k.service, k.vk.to_bytes())).collect();
        let caps: Vec<[u8; 32]> =
            dev.capability.entries().into_iter().chain(extra.capability.entries()).map(|(_, p)| p).collect();
        let caller = CallerSet::new(&callers).map_err(|e| VaultError::forbidden(format!("{}; refusing to boot", e.message)))?;
        let capability = KeySet::new(&caps).map_err(|e| VaultError::forbidden(format!("{}; refusing to boot", e.message)))?;
        Ok(Self { caller, capability })
    }

    /// `parse`, then a caller key for every service and a capability key, or the image refuses to boot.
    fn complete(json: &[u8]) -> Result<Self> {
        let keys = Self::parse(json).map_err(|e| VaultError::forbidden(format!("{}; refusing to boot", e.message)))?;
        let services = keys.caller.services();
        if let Some((missing, _)) = SERVICE_METHODS.iter().find(|(s, _)| !services.contains(s)) {
            return Err(VaultError::forbidden(format!("no caller key for {missing} compiled into this image; refusing to boot")));
        }
        if keys.capability.is_empty() {
            return Err(VaultError::forbidden("no capability key compiled into this image; refusing to boot"));
        }
        Ok(keys)
    }

    /// True when any public key of `self`, caller or capability, is also one of `other`'s.
    pub fn shares_key_with(&self, other: &Self) -> bool {
        let mine: Vec<[u8; 32]> = self.publics();
        other.publics().iter().any(|p| mine.contains(p))
    }

    fn publics(&self) -> Vec<[u8; 32]> {
        self.caller.keys.iter().map(|k| k.vk.to_bytes()).chain(self.capability.entries().into_iter().map(|(_, p)| p)).collect()
    }

    pub fn has_dev_key(&self) -> bool {
        self.caller.has_dev_key() || self.capability.has_dev_key()
    }

    /// `{"callers": [{service, kid, public, methods}], "capabilityKeys": [{kid, public}]}` (the `print-keys` shape).
    pub fn describe(&self) -> Value {
        let callers: Value = self
            .caller
            .keys
            .iter()
            .map(|k| json!({"service": k.service, "kid": k.kid, "public": hex(&k.vk.to_bytes()), "methods": k.methods}))
            .collect();
        let caps: Value = self.capability.entries().into_iter().map(|(kid, p)| json!({"kid": kid, "public": hex(&p)})).collect();
        json!({"callers": callers, "capabilityKeys": caps})
    }
}

/// Dev keys: each seed is SHA-256 of a public label, so anyone can sign with them. Only dev mode and staging builds
/// accept them; a production image refuses to boot with one compiled in.
pub mod dev {
    use super::*;

    /// A service's dev caller label is this prefix and the service name, e.g. `aside-vault-dev/cave-caller/api`.
    pub const CALLER_LABEL_PREFIX: &str = "aside-vault-dev/cave-caller/";
    /// The single dev caller key of the Worker front door (before each service called CAVE itself). No build accepts
    /// it any more; a production image still refuses to boot with it.
    pub const RETIRED_CALLER_LABEL: &str = "aside-vault-dev/cave-caller";
    pub const CAPABILITY_LABEL: &str = "aside-vault-dev/cave-capability";

    pub fn seed(label: &str) -> [u8; 32] {
        sha256(label.as_bytes())
    }

    pub fn signing_key(label: &str) -> SigningKey {
        SigningKey::from_bytes(&seed(label))
    }

    pub fn public(label: &str) -> [u8; 32] {
        signing_key(label).verifying_key().to_bytes()
    }

    pub fn caller_label(service: &str) -> String {
        format!("{CALLER_LABEL_PREFIX}{service}")
    }

    /// The dev caller key of `service`.
    pub fn caller_key(service: &str) -> SigningKey {
        signing_key(&caller_label(service))
    }

    pub fn caller_public(service: &str) -> [u8; 32] {
        public(&caller_label(service))
    }

    /// The dev caller key of the first service allowed `method` (`SERVICE_METHODS` order); the `api` key for any
    /// other method, which every caller key is refused.
    pub fn caller_for(method: &str) -> SigningKey {
        caller_key(SERVICE_METHODS.iter().find(|(_, ms)| ms.contains(&method)).map_or("api", |(s, _)| s))
    }

    pub fn capability_key() -> SigningKey {
        signing_key(CAPABILITY_LABEL)
    }

    /// True for any public dev key, current or retired.
    pub fn is_dev_public(p: &[u8; 32]) -> bool {
        *p == public(RETIRED_CALLER_LABEL)
            || *p == public(CAPABILITY_LABEL)
            || SERVICE_METHODS.iter().any(|(s, _)| *p == caller_public(s))
    }
}

// ── Caller signature ─────────────────────────────────────────────────────────

/// The four caller headers as received (`None` when absent or sent more than once).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallHeaders {
    pub key: Option<String>,
    pub ts: Option<String>,
    pub nonce: Option<String>,
    pub sig: Option<String>,
}

impl CallHeaders {
    /// `(name, value)` pairs to send.
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        [(HEADER_KEY, &self.key), (HEADER_TS, &self.ts), (HEADER_NONCE, &self.nonce), (HEADER_SIG, &self.sig)]
            .into_iter()
            .filter_map(|(n, v)| v.clone().map(|v| (n, v)))
            .collect()
    }
}

/// The signed message: six lines joined by `\n`, no trailing newline.
pub fn call_message(method: &str, body: &[u8], ts: &str, nonce: &str, kid: &str) -> String {
    format!("{CALL_CONTEXT}\n{method}\n{}\n{ts}\n{nonce}\n{kid}", hex(&sha256(body)))
}

/// Signs a call like each service's CAVE client (`cave-client.ts` in Aside's TypeScript crypto library).
pub fn sign_call(key: &SigningKey, method: &str, body: &[u8], ts_ms: u64, nonce: &[u8; 16]) -> CallHeaders {
    let kid = key_id(&key.verifying_key().to_bytes());
    let ts = ts_ms.to_string();
    let nonce = b64::encode(nonce);
    let sig = key.sign(call_message(method, body, &ts, &nonce, &kid).as_bytes());
    CallHeaders { key: Some(kid), ts: Some(ts), nonce: Some(nonce), sig: Some(b64::encode(sig.to_bytes())) }
}

/// Why a call was refused. `reason` is for the enclave's log only; the caller gets `error`.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub reason: &'static str,
    pub error: VaultError,
}

impl Refusal {
    fn forbidden(reason: &'static str) -> Self {
        Self { reason, error: VaultError::forbidden(UNAUTHENTICATED) }
    }
}

impl From<Refusal> for VaultError {
    fn from(r: Refusal) -> Self {
        r.error
    }
}

/// Why the nonce cache refused a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceRefusal {
    /// The `(key id, nonce)` is still remembered.
    Replay,
    /// The cache holds `max` live entries; the call is refused, never accepted unrecorded.
    Full,
}

type NonceKey = (String, [u8; 16]);

/// Seen `(key id, nonce)` pairs, bounded: a set for lookups plus a min-heap by expiry, so expired entries leave from
/// the front in expiry order (whatever order they arrived in, and whichever way the clock moved) with no sweep. When
/// it is still full after that, new calls are refused (RATE_LIMITED) rather than accepted unrecorded.
#[derive(Debug)]
pub struct NonceCache {
    seen: HashSet<NonceKey>,
    by_expiry: BinaryHeap<Reverse<(u64, NonceKey)>>,
    per_key: HashMap<String, usize>,
    max: usize,
    per_key_max: usize,
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::new(NONCE_CACHE_MAX)
    }
}

impl NonceCache {
    pub fn new(max: usize) -> Self {
        Self::with_per_key(max, NONCE_PER_KEY_MAX.min(max))
    }

    pub fn with_per_key(max: usize, per_key_max: usize) -> Self {
        Self { seen: HashSet::new(), by_expiry: BinaryHeap::new(), per_key: HashMap::new(), max, per_key_max }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Drops every entry whose expiry is at or before `now`. Each entry is in the heap exactly once.
    fn evict(&mut self, now: u64) {
        while self.by_expiry.peek().is_some_and(|Reverse((exp, _))| *exp <= now) {
            let Reverse((_, k)) = self.by_expiry.pop().expect("peeked");
            self.seen.remove(&k);
            if let Some(n) = self.per_key.get_mut(&k.0) {
                *n -= 1;
                if *n == 0 {
                    self.per_key.remove(&k.0);
                }
            }
        }
    }

    /// Records the pair for a call carrying `ts`, at enclave time `now`, or refuses it. The entry lives until
    /// `max(ts, now) + NONCE_TTL_MS + 1 ms`: past the last enclave time the skew window accepts `ts` at.
    pub fn record(&mut self, kid: &str, nonce: [u8; 16], ts: u64, now: u64) -> std::result::Result<(), NonceRefusal> {
        self.evict(now);
        let k = (kid.to_string(), nonce);
        if self.seen.contains(&k) {
            return Err(NonceRefusal::Replay);
        }
        if self.seen.len() >= self.max || self.per_key.get(kid).copied().unwrap_or(0) >= self.per_key_max {
            return Err(NonceRefusal::Full);
        }
        let exp = ts.max(now).saturating_add(NONCE_TTL_MS + 1);
        *self.per_key.entry(kid.to_string()).or_insert(0) += 1;
        self.seen.insert(k.clone());
        self.by_expiry.push(Reverse((exp, k)));
        Ok(())
    }
}

/// A call whose headers are well formed, whose key id is compiled in and whose `ts` is in the window: everything
/// that needs no body. `verify_call` finishes the check over the body.
#[derive(Debug)]
pub struct Prechecked<'k> {
    pub kid: &'k str,
    /// The service the key belongs to (logged with the call).
    pub service: &'static str,
    vk: &'k VerifyingKey,
    ts_ms: u64,
    nonce: [u8; 16],
    sig: [u8; 64],
}

/// The checks the server runs before reading the body: all four headers present and well formed, a compiled-in key
/// id whose service may call `method` (`SERVICE_METHODS`), and `ts` inside the skew window of enclave time `now_ms`
/// (stale when `ts + 60 s <= now`, future when `ts > now + 60 s`).
pub fn precheck_call<'k>(
    keys: &'k CallerSet,
    method: &str,
    h: &CallHeaders,
    now_ms: u64,
) -> std::result::Result<Prechecked<'k>, Refusal> {
    let (Some(kid), Some(ts), Some(nonce), Some(sig)) = (&h.key, &h.ts, &h.nonce, &h.sig) else {
        return Err(Refusal::forbidden("missing caller header"));
    };
    if !is_lower_hex(kid, 16) {
        return Err(Refusal::forbidden("malformed x-cave-key"));
    }
    if ts.is_empty() || ts.len() > 16 || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::forbidden("malformed x-cave-ts"));
    }
    let nonce: [u8; 16] = match b64::decode(nonce).ok().and_then(|b| b.try_into().ok()) {
        Some(n) => n,
        None => return Err(Refusal::forbidden("malformed x-cave-nonce")),
    };
    let sig: [u8; 64] = match b64::decode(sig).ok().and_then(|b| b.try_into().ok()) {
        Some(s) => s,
        None => return Err(Refusal::forbidden("malformed x-cave-sig")),
    };
    let Some(key) = keys.get(kid) else { return Err(Refusal::forbidden("unknown caller key")) };
    if !key.allows(method) {
        return Err(Refusal { reason: "method not allowed for this caller key", error: VaultError::forbidden(NOT_ALLOWED) });
    }
    let (kid, vk) = (key.kid.as_str(), &key.vk);
    let ts_ms: u64 = ts.parse().map_err(|_| Refusal::forbidden("malformed x-cave-ts"))?;
    if ts_ms.saturating_add(MAX_SKEW_MS) <= now_ms {
        return Err(Refusal::forbidden("stale x-cave-ts"));
    }
    if ts_ms > now_ms.saturating_add(MAX_SKEW_MS) {
        return Err(Refusal::forbidden("x-cave-ts in the future"));
    }
    Ok(Prechecked { kid, service: key.service, vk, ts_ms, nonce, sig })
}

/// A call whose caller signature checked: the key id and the service it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authenticated {
    pub kid: String,
    pub service: &'static str,
}

/// Checks a signed call at enclave time `now_ms` and records its nonce: `precheck_call`, then the signature over the
/// body and the nonce. Returns the caller key id and its service. A call is never accepted without its nonce
/// recorded.
pub fn verify_call(
    keys: &CallerSet,
    nonces: &mut NonceCache,
    method: &str,
    h: &CallHeaders,
    body: &[u8],
    now_ms: u64,
) -> std::result::Result<Authenticated, Refusal> {
    let p = precheck_call(keys, method, h, now_ms)?;
    // `precheck_call` returned, so all four headers are present and canonical.
    let (ts, nonce) = (h.ts.as_deref().unwrap_or_default(), h.nonce.as_deref().unwrap_or_default());
    let msg = call_message(method, body, ts, nonce, p.kid);
    if p.vk.verify_strict(msg.as_bytes(), &Signature::from_bytes(&p.sig)).is_err() {
        return Err(Refusal::forbidden("bad caller signature"));
    }
    match nonces.record(p.kid, p.nonce, p.ts_ms, now_ms) {
        Ok(()) => Ok(Authenticated { kid: p.kid.to_string(), service: p.service }),
        Err(NonceRefusal::Replay) => Err(Refusal::forbidden("replayed nonce")),
        Err(NonceRefusal::Full) => Err(Refusal {
            reason: "nonce cache full",
            error: VaultError::new(Code::RateLimited, "too many calls; try again shortly"),
        }),
    }
}

// ── Capability ───────────────────────────────────────────────────────────────

/// A JSON object whose members keep their order and must be unique (serde_json keeps the last of duplicates).
struct StrictObject(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for StrictObject {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictObject;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<StrictObject, A::Error> {
                let mut out: Vec<(String, Value)> = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    if out.iter().any(|(e, _)| *e == k) {
                        return Err(de::Error::custom("duplicate member"));
                    }
                    out.push((k, v));
                }
                Ok(StrictObject(out))
            }
        }
        d.deserialize_map(V)
    }
}

/// Any JSON value with no duplicate object member at any depth (only checked, then dropped).
struct NoDuplicates;

impl<'de> Deserialize<'de> for NoDuplicates {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NoDuplicates;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, _: bool) -> std::result::Result<NoDuplicates, E> {
                Ok(NoDuplicates)
            }
            fn visit_i64<E>(self, _: i64) -> std::result::Result<NoDuplicates, E> {
                Ok(NoDuplicates)
            }
            fn visit_u64<E>(self, _: u64) -> std::result::Result<NoDuplicates, E> {
                Ok(NoDuplicates)
            }
            fn visit_f64<E>(self, _: f64) -> std::result::Result<NoDuplicates, E> {
                Ok(NoDuplicates)
            }
            fn visit_str<E>(self, _: &str) -> std::result::Result<NoDuplicates, E> {
                Ok(NoDuplicates)
            }
            fn visit_unit<E>(self) -> std::result::Result<NoDuplicates, E> {
                Ok(NoDuplicates)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<NoDuplicates, A::Error> {
                while seq.next_element::<NoDuplicates>()?.is_some() {}
                Ok(NoDuplicates)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<NoDuplicates, A::Error> {
                let mut seen: Vec<String> = Vec::new();
                while let Some(k) = map.next_key::<String>()? {
                    if seen.contains(&k) {
                        return Err(de::Error::custom("duplicate member"));
                    }
                    map.next_value::<NoDuplicates>()?;
                    seen.push(k);
                }
                Ok(NoDuplicates)
            }
        }
        d.deserialize_any(V)
    }
}

impl StrictObject {
    fn get(&self, name: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }
}

/// A verified capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub kid: String,
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    pub scope: String,
}

impl Capability {
    /// What the log entry records next to `session`.
    pub fn log_detail(&self) -> Value {
        json!({"jti": self.jti, "scope": self.scope})
    }
}

fn refused(reason: &str) -> VaultError {
    VaultError::forbidden(format!("capability refused: {reason}"))
}

/// Verifies `token` (the body's `capability`) for `user` and `method` at enclave time `now_ms`, in the design's
/// order: structure and exact header; key id and signature; `iss` and `aud`; times; `sub`; then the required
/// `scope`, which must allow `method` (`SCOPE_METHODS`).
pub fn verify_capability(keys: &KeySet, token: Option<&Value>, user: &str, method: &str, now_ms: u64) -> Result<Capability> {
    let token = match token {
        None | Some(Value::Null) => return Err(refused("missing")),
        Some(Value::String(t)) => t.as_str(),
        Some(_) => return Err(refused("not a string")),
    };
    // 1. Three base64url segments, each at most 4096 bytes; the header is exactly {alg, typ, kid}.
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || p.len() > CAPABILITY_MAX_SEGMENT) {
        return Err(refused("malformed"));
    }
    let seg = |p: &str| b64::decode(p).map_err(|_| refused("malformed"));
    let (header_bytes, payload_bytes, sig_bytes) = (seg(parts[0])?, seg(parts[1])?, seg(parts[2])?);
    let header: StrictObject = serde_json::from_slice(&header_bytes).map_err(|_| refused("malformed header"))?;
    let kid = match (header.0.len(), header.get("alg"), header.get("typ"), header.get("kid")) {
        (3, Some(Value::String(alg)), Some(Value::String(typ)), Some(Value::String(kid))) if alg == "EdDSA" && typ == "JWT" => kid,
        _ => return Err(refused("header must be exactly alg EdDSA, typ JWT, kid")),
    };
    // 2. A compiled-in key, and a strict Ed25519 signature over `<header>.<payload>`.
    let Some(vk) = keys.get(kid) else { return Err(refused("unknown key")) };
    let sig: [u8; 64] = sig_bytes.try_into().map_err(|_| refused("bad signature"))?;
    let signed_len = parts[0].len() + 1 + parts[1].len();
    if vk.verify_strict(&token.as_bytes()[..signed_len], &Signature::from_bytes(&sig)).is_err() {
        return Err(refused("bad signature"));
    }
    let claims: StrictObject = serde_json::from_slice(&payload_bytes).map_err(|_| refused("malformed claims"))?;
    // 3. Issuer and audience (a string, never an array).
    if claims.get("iss").and_then(Value::as_str) != Some(CAPABILITY_ISSUER) {
        return Err(refused("issuer"));
    }
    match claims.get("aud") {
        Some(Value::String(a)) if a == CAPABILITY_AUDIENCE => {}
        _ => return Err(refused("audience")),
    }
    let int = |name: &str| claims.get(name).and_then(Value::as_u64).ok_or_else(|| refused(&format!("{name} is not a non-negative integer")));
    let (iat, exp) = (int("iat")?, int("exp")?);
    let jti = match claims.get("jti").and_then(Value::as_str) {
        Some(j) if b64::decode(j).is_ok_and(|b| b.len() == 16) => j.to_string(),
        _ => return Err(refused("jti must be 16 bytes of base64url")),
    };
    // 4. Times, in enclave seconds.
    let now = now_ms / 1000;
    if iat > now + CAPABILITY_SKEW_S {
        return Err(refused("issued in the future"));
    }
    if exp <= now {
        return Err(refused("expired"));
    }
    if exp <= iat || exp - iat > CAPABILITY_MAX_LIFETIME_S {
        return Err(refused("lifetime over 1 hour"));
    }
    // 5. Bound to the body's user.
    let sub = claims.get("sub").and_then(Value::as_str).ok_or_else(|| refused("missing sub"))?;
    if sub != user {
        return Err(refused("for another user"));
    }
    // 6. Required, known, and allows this method. Missing, unknown and other-method scopes are all one refusal.
    let scope = match claims.get("scope") {
        Some(Value::String(s)) if CAPABILITY_SCOPES.contains(&s.as_str()) && scope_allows(s, method) => s.clone(),
        _ => return Err(refused("scope")),
    };
    Ok(Capability { kid: kid.clone(), sub: sub.to_string(), iat, exp, jti, scope })
}

/// Mints a capability the way bro's api does: header `{"alg":"EdDSA","typ":"JWT","kid":...}` and payload
/// `{"iss","aud","sub","iat","exp","jti","scope"}` in that member order, compact JSON, base64url unpadded.
pub fn mint_capability(key: &SigningKey, sub: &str, iat: u64, exp: u64, jti: &[u8; 16], scope: &str) -> String {
    let kid = key_id(&key.verifying_key().to_bytes());
    let header = json!({"alg": "EdDSA", "typ": "JWT", "kid": kid});
    let payload =
        json!({"iss": CAPABILITY_ISSUER, "aud": CAPABILITY_AUDIENCE, "sub": sub, "iat": iat, "exp": exp, "jti": b64::encode(jti), "scope": scope});
    let enc = |v: &Value| b64::encode(serde_json::to_vec(v).expect("JSON"));
    let signing_input = format!("{}.{}", enc(&header), enc(&payload));
    let sig = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", b64::encode(sig.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use NonceRefusal::{Full, Replay};

    #[test]
    fn nonce_cache_evicts_expired_and_refuses_when_full() {
        let mut c = NonceCache::new(2);
        assert_eq!(c.record("k", [1; 16], 1000, 1000), Ok(()));
        assert_eq!(c.record("k", [1; 16], 1001, 1001), Err(Replay));
        assert_eq!(c.record("j", [1; 16], 1001, 1001), Ok(()), "the nonce is per key id");
        assert_eq!(c.record("k", [2; 16], 1002, 1002), Err(Full), "full: refused, never accepted unrecorded");
        assert_eq!(c.len(), 2, "a refused call is not recorded either");
        // Live through max(ts, now) + 120 s, gone 1 ms later; the old nonce is fresh again.
        assert_eq!(c.record("k", [1; 16], 1000, 1000 + NONCE_TTL_MS), Err(Replay));
        assert_eq!(c.record("k", [2; 16], 1000 + NONCE_TTL_MS + 1, 1000 + NONCE_TTL_MS + 1), Ok(()));
        assert_eq!(c.record("k", [1; 16], 1001 + NONCE_TTL_MS + 1, 1001 + NONCE_TTL_MS + 1), Ok(()));
        assert_eq!(c.len(), 2);
        // A clock stepped back: entries leave by expiry, not arrival, so the early-expiring one makes room.
        let mut c = NonceCache::new(2);
        c.record("a", [1; 16], 10_000_000, 10_000_000).unwrap();
        c.record("b", [1; 16], 1000, 1000).unwrap();
        assert_eq!(c.record("c", [1; 16], 1001 + NONCE_TTL_MS, 1001 + NONCE_TTL_MS), Ok(()));
        assert_eq!(c.record("a", [1; 16], 1001 + NONCE_TTL_MS, 1001 + NONCE_TTL_MS), Err(Replay));
    }

    #[test]
    fn nonce_expiry_follows_a_future_ts() {
        // Signed with ts = now + 60 s: remembered until ts + 120 s + 1 ms, not now + 120 s.
        let (now, ts) = (1_000_000, 1_060_000);
        let mut c = NonceCache::new(10);
        c.record("k", [1; 16], ts, now).unwrap();
        assert_eq!(c.record("k", [1; 16], ts, now + NONCE_TTL_MS), Err(Replay), "the reviewer's boundary");
        assert_eq!(c.record("k", [1; 16], ts, ts + NONCE_TTL_MS), Err(Replay));
        assert_eq!(c.record("k", [1; 16], ts, ts + NONCE_TTL_MS + 1), Ok(()));
        // A past ts is remembered from now.
        c.record("k", [2; 16], now - 59_000, now).unwrap();
        assert_eq!(c.record("k", [2; 16], now - 59_000, now + NONCE_TTL_MS), Err(Replay));
    }

    #[test]
    fn nonce_cache_stays_bounded_in_expiry_order() {
        // Many arrivals with mixed ts: never more than max live entries, and eviction is by expiry.
        let max = 1000;
        let mut c = NonceCache::new(max);
        let mut accepted = 0;
        for i in 0..5000u64 {
            let now = 1_000_000 + i * 50;
            let ts = now + (i % 7) * 10_000 - 30_000;
            let nonce: [u8; 16] = std::array::from_fn(|b| (i >> (8 * (b % 8))) as u8);
            match c.record("k", nonce, ts, now) {
                Ok(()) => accepted += 1,
                Err(Full) => {}
                Err(Replay) => panic!("fresh nonce refused as a replay"),
            }
            assert!(c.len() <= max);
            assert_eq!(c.len(), c.by_expiry.len(), "set and heap agree");
        }
        assert!(accepted > max, "expired entries made room");
    }

    fn signed(ts: u64, nonce: [u8; 16]) -> CallHeaders {
        sign_call(&dev::caller_key("api"), "challenge", b"{}", ts, &nonce)
    }

    #[test]
    fn precheck_needs_no_body_and_bounds_ts() {
        let keys = AuthKeys::dev().caller;
        let now = 1_795_608_000_000;
        assert_eq!(precheck_call(&keys, "challenge", &signed(now, [1; 16]), now).unwrap().kid, key_id(&dev::caller_public("api")));
        // The stale check is `<=`: ts + 60 s == now is stale; ts = now + 60 s is still accepted.
        assert!(precheck_call(&keys, "challenge", &signed(now - MAX_SKEW_MS + 1, [1; 16]), now).is_ok());
        assert_eq!(precheck_call(&keys, "challenge", &signed(now - MAX_SKEW_MS, [1; 16]), now).unwrap_err().reason, "stale x-cave-ts");
        assert!(precheck_call(&keys, "challenge", &signed(now + MAX_SKEW_MS, [1; 16]), now).is_ok());
        assert_eq!(precheck_call(&keys, "challenge", &signed(now + MAX_SKEW_MS + 1, [1; 16]), now).unwrap_err().reason, "x-cave-ts in the future");
        // Unknown key id and missing headers, with no body in sight.
        let stranger = sign_call(&SigningKey::from_bytes(&[9; 32]), "challenge", b"{}", now, &[1; 16]);
        assert_eq!(precheck_call(&keys, "challenge", &stranger, now).unwrap_err().reason, "unknown caller key");
        assert_eq!(precheck_call(&keys, "challenge", &CallHeaders::default(), now).unwrap_err().reason, "missing caller header");
        // A precheck records nothing: the same headers still verify once, then replay.
        let h = signed(now, [2; 16]);
        precheck_call(&keys, "challenge", &h, now).unwrap();
        let mut nonces = NonceCache::default();
        assert!(verify_call(&keys, &mut nonces, "challenge", &h, b"{}", now).is_ok());
        assert_eq!(verify_call(&keys, &mut nonces, "challenge", &h, b"{}", now).unwrap_err().reason, "replayed nonce");
        // Passing the precheck says nothing about the body or the signature.
        let mut nonces = NonceCache::default();
        let h = signed(now, [3; 16]);
        assert_eq!(verify_call(&keys, &mut nonces, "challenge", &h, b"{ }", now).unwrap_err().reason, "bad caller signature");
        assert!(nonces.is_empty(), "a bad signature is not recorded");
    }

    #[test]
    fn replay_of_a_future_ts_at_the_boundary_is_refused() {
        // The reviewer's case: signed with ts = now + 60 s, replayed at exactly now + 120 s.
        let keys = AuthKeys::dev().caller;
        let now = 1_795_608_000_000;
        let h = signed(now + MAX_SKEW_MS, [4; 16]);
        let mut nonces = NonceCache::default();
        verify_call(&keys, &mut nonces, "challenge", &h, b"{}", now).unwrap();
        assert!(verify_call(&keys, &mut nonces, "challenge", &h, b"{}", now + NONCE_TTL_MS).is_err());
        // Each fix alone refuses it: the stale check, and the nonce entry still being live.
        assert_eq!(precheck_call(&keys, "challenge", &h, now + NONCE_TTL_MS).unwrap_err().reason, "stale x-cave-ts");
        assert_eq!(nonces.record(&key_id(&dev::caller_public("api")), [4; 16], now + MAX_SKEW_MS, now + NONCE_TTL_MS), Err(Replay));
    }

    #[test]
    fn every_capability_method_has_a_scope_and_scopes_bind_methods() {
        for m in CAPABILITY_METHODS {
            assert!(SCOPE_METHODS.iter().any(|(_, ms)| ms.contains(&m)), "{m} has no scope");
        }
        for (s, ms) in SCOPE_METHODS {
            assert!(CAPABILITY_SCOPES.contains(&s));
            assert!(ms.iter().all(|m| needs_capability(m)), "{s} lists a method that needs no capability");
        }
        assert_eq!(SCOPE_METHODS.len(), CAPABILITY_SCOPES.len());
        assert!(scope_allows("cloud-vault", "reveal") && !scope_allows("cloud-vault", "secretFetch"));
        assert!(scope_allows("account", "sealCookies") && !scope_allows("account", "cookies") && scope_allows("cloud-agent", "cookies"));
        assert!(!scope_allows("connect", "profileKey") && !scope_allows("admin", "reveal"));
    }

    #[test]
    fn dev_keys_are_derived_from_their_labels() {
        assert_eq!(dev::seed(&dev::caller_label("api")), sha256(b"aside-vault-dev/cave-caller/api"));
        let k = AuthKeys::dev();
        assert!(k.caller.has_dev_key() && k.capability.has_dev_key());
        assert!(k.caller.get(&key_id(&dev::public(dev::CAPABILITY_LABEL))).is_none(), "the sets are separate");
    }

    #[test]
    fn caller_keys_sign_only_their_services_methods() {
        let keys = AuthKeys::dev().caller;
        let now = 1_795_608_000_000;
        let mut nonces = NonceCache::default();
        let device = ["challenge", "grant", "revoke", "pin", "reset", "approve", "readLog", "passwordRecovery"];
        let mut n = 0u8;
        for (service, methods) in SERVICE_METHODS {
            for m in UNSIGNED_METHODS.iter().chain(CAPABILITY_METHODS.iter()).chain(device.iter()) {
                n = n.wrapping_add(1);
                let h = sign_call(&dev::caller_key(service), m, b"{}", now, &[n; 16]);
                let got = verify_call(&keys, &mut nonces, m, &h, b"{}", now);
                if methods.contains(m) {
                    let want = Authenticated { kid: key_id(&dev::caller_public(service)), service };
                    assert_eq!(got.unwrap(), want, "{service} {m}");
                } else {
                    let r = got.unwrap_err();
                    let want = ("method not allowed for this caller key", NOT_ALLOWED);
                    assert_eq!((r.reason, r.error.message.as_str()), want, "{service} {m}");
                }
            }
        }
        // forwardKeys is no service's, and every release method is some service's.
        assert!(SERVICE_METHODS.iter().all(|(_, ms)| !ms.contains(&"forwardKeys")));
        for m in CAPABILITY_METHODS {
            assert!(SERVICE_METHODS.iter().any(|(_, ms)| ms.contains(&m)), "no service may call {m}");
        }
        // The retired single dev key is no caller key, and still a dev key.
        let retired = sign_call(&dev::signing_key(dev::RETIRED_CALLER_LABEL), "challenge", b"{}", now, &[200; 16]);
        assert_eq!(precheck_call(&keys, "challenge", &retired, now).unwrap_err().reason, "unknown caller key");
        assert!(dev::is_dev_public(&dev::public(dev::RETIRED_CALLER_LABEL)));
    }

    #[test]
    fn one_key_cannot_fill_the_nonce_cache_for_the_others() {
        let now = 1_795_608_000_000;
        let mut c = NonceCache::with_per_key(10, 4);
        for n in 0..4u8 {
            c.record("aaaa", [n; 16], now, now).unwrap();
        }
        assert_eq!(c.record("aaaa", [9; 16], now, now), Err(NonceRefusal::Full));
        // Another key still gets in, up to the total.
        for n in 0..4u8 {
            c.record("bbbb", [n; 16], now, now).unwrap();
        }
        c.record("cccc", [0; 16], now, now).unwrap();
        // Expiry frees the first key's quota.
        let later = now + NONCE_TTL_MS + 1;
        c.record("aaaa", [9; 16], later, later).unwrap();
        assert_eq!(c.len(), 1);
    }
}
