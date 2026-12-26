//! One-time secrets (spec/aside-vault §3 K7-K9, §4 Sealed once): a value the user typed into a secure form with
//! "Save to Aside Vault" off. The device HPKE-seals it to the user's current Cloud keyset; the Cloud session keeps only
//! that ciphertext for the Turn, and only a live `vault` lease carrying the same keyset opens it here. The value is
//! never written to the vault, the log or any store: the log gets a release entry without it, and `closeOnce` writes
//! the ids that may never open again.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::b64;
use crate::error::{Code, Result, VaultError};
use crate::item;
use crate::jcs;
use crate::keys;
use crate::methods::{str_field, user_of, Plan};
use crate::node::{LeaseSecrets, Node};
use crate::policy::{OriginMatch, ReleaseReq};
use crate::stage4::{self, SecretField};
use crate::types::{Lease, DAY_MS};

pub const HPKE_INFO_ONCE: &[u8] = b"aside.once.v1";
/// `expiresAt - issuedAt` at most this (the device sets exactly this).
pub const ONCE_MAX_LIFETIME_MS: u64 = DAY_MS;
/// `issuedAt` (the device takes it from an enclave challenge) may be at most this far ahead of the enclave clock.
pub const ONCE_ISSUE_SKEW_MS: u64 = 60_000;
/// A closed id is kept this long after its close: no envelope issued before the close outlives it.
pub const ONCE_CLOSED_KEEP_MS: u64 = ONCE_MAX_LIFETIME_MS + ONCE_ISSUE_SKEW_MS;
pub const CLOSE_ONCE_MAX: usize = 50;
const SEALED_MAX_CHARS: usize = 65_536;
const FIELDS_MAX: usize = 32;
const KINDS: [&str; 3] = ["login", "api-key", "card"];
const CLOUD_KEYSET_ID_LABEL: &[u8] = b"aside.cloud-keyset-id.v1";

/// The envelope's header: the HPKE AAD is its JCS, so every member is bound to the ciphertext.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OnceHeader {
    pub v: u32,
    pub user_id: String,
    pub once_id: String,
    pub session_id: String,
    pub kind: String,
    pub host: String,
    pub keyset_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    header: Value,
    ct: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    fields: BTreeMap<String, String>,
}

/// A parsed `SealedOnce`: base64url of the UTF-8 JCS of `{header, ct}`, `ct` = base64url(HPKE enc || ciphertext).
pub struct SealedOnce {
    pub header: OnceHeader,
    header_value: Value,
    ct: Vec<u8>,
    /// What an approval's `itemHash` names: base64url SHA-256 of the `SealedOnce` string.
    pub hash: String,
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_digit() || ('a'..='f').contains(&c) })
}

fn is_uuid_v4(s: &str) -> bool {
    is_uuid(s) && &s[14..15] == "4" && matches!(&s[19..20], "8" | "9" | "a" | "b")
}

/// A bare lowercase host, as the URL parser serializes it: no scheme, port, path, user or trailing dot.
pub fn host_is_normalized(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.ends_with('.')
        && url::Url::parse(&format!("https://{host}/")).ok().and_then(|u| u.host_str().map(|h| h == host)) == Some(true)
}

/// `cloudKeysetId` (packages/crypto derive.ts): SHA-256 of the label and the public key, first 16 bytes as a v4 UUID.
pub fn cloud_keyset_id(public: &[u8; 32]) -> String {
    let mut input = CLOUD_KEYSET_ID_LABEL.to_vec();
    input.extend_from_slice(public);
    let mut b: [u8; 16] = keys::sha256(&input)[..16].try_into().expect("16 bytes");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = crate::traits::hex(&b);
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// The item category a kind is released as: cards follow the lease's `askCategories` like card items do.
pub fn category(kind: &str) -> &'static str {
    match kind {
        "card" => item::CATEGORY_CARD,
        "api-key" => item::CATEGORY_API_CREDENTIAL,
        _ => item::CATEGORY_LOGIN,
    }
}

/// Check again after queueing, conditional-write retries and the write acknowledgement (K7).
pub(crate) fn check_expiry(expires_at: u64, now: u64) -> Result<()> {
    if expires_at <= now {
        return Err(VaultError::forbidden("this one-time secret expired"));
    }
    Ok(())
}

pub fn parse_sealed(sealed: &str) -> Result<SealedOnce> {
    let bad = || VaultError::invalid("bad sealed one-time secret");
    if sealed.len() > SEALED_MAX_CHARS {
        return Err(bad());
    }
    let env: Envelope = serde_json::from_slice(&b64::decode(sealed).map_err(|_| bad())?).map_err(|_| bad())?;
    let header: OnceHeader = serde_json::from_value(env.header.clone()).map_err(|_| bad())?;
    if header.v != 1
        || !KINDS.contains(&header.kind.as_str())
        || !is_uuid_v4(&header.once_id)
        || !is_uuid(&header.keyset_id)
        || header.session_id.is_empty()
        || header.session_id.len() > 256
        || !host_is_normalized(&header.host)
    {
        return Err(bad());
    }
    crate::types::check_user_id(&header.user_id)?;
    Ok(SealedOnce { header, header_value: env.header, ct: b64::decode(&env.ct).map_err(|_| bad())?, hash: b64::encode(keys::sha256(sealed.as_bytes())) })
}

impl SealedOnce {
    /// K7: for this user, inside its lifetime by enclave time, never longer than 24 hours, never issued ahead.
    pub fn check(&self, user: &str, now: u64) -> Result<()> {
        let h = &self.header;
        if h.user_id != user {
            return Err(VaultError::forbidden("this one-time secret was sealed for another user"));
        }
        if h.expires_at <= h.issued_at || h.expires_at - h.issued_at > ONCE_MAX_LIFETIME_MS {
            return Err(VaultError::forbidden("a one-time secret lives at most 24 hours"));
        }
        if h.issued_at > now + ONCE_ISSUE_SKEW_MS {
            return Err(VaultError::forbidden("this one-time secret was issued in the future"));
        }
        check_expiry(h.expires_at, now)
    }

    /// Opens the fields with the Cloud keyset private key; the AAD is the JCS of the header as received.
    pub fn open(&self, cloud_keyset_priv: &[u8; 32]) -> Result<BTreeMap<String, Zeroizing<String>>> {
        let plain = keys::hpke_open(cloud_keyset_priv, HPKE_INFO_ONCE, &jcs::to_vec(&self.header_value)?, &self.ct)
            .map_err(|_| VaultError::invalid("the one-time secret does not open"))?;
        let p: Payload = serde_json::from_slice(&plain).map_err(|_| VaultError::invalid("the one-time secret is malformed"))?;
        if p.fields.is_empty() || p.fields.len() > FIELDS_MAX || p.fields.keys().any(|k| k.is_empty() || k.len() > 128) {
            return Err(VaultError::invalid("the one-time secret is malformed"));
        }
        Ok(p.fields.into_iter().map(|(k, v)| (k, Zeroizing::new(v))).collect())
    }
}

impl Node {
    /// The live `vault` lease whose Cloud keyset is the one the envelope names (K8), on the warm view and then on a
    /// caught-up one before refusing. A closed id is refused here early; the commit checks it again (G2).
    async fn once_lease(&self, user: &str, once: &SealedOnce, now: u64) -> Result<(Lease, Arc<LeaseSecrets>)> {
        let mut refusal = VaultError::no_lease("no live lease covers this request");
        for fresh in [false, true] {
            let st = self.snapshot_of(user, fresh).await?;
            if st.closed_once.contains_key(&once.header.once_id) {
                refusal = VaultError::forbidden("this one-time secret was closed");
                continue;
            }
            let live: Vec<_> = st.live_leases(now).into_iter().filter(|(_, l)| l.has_scope("vault")).collect();
            if live.is_empty() {
                refusal = VaultError::no_lease("no live lease covers this request");
                continue;
            }
            for (g, lease) in live {
                let secrets = self.lease_secrets(user, &g.lease, &lease, now).await?;
                if secrets.cloud_keyset_priv.as_ref().is_some_and(|k| cloud_keyset_id(&keys::x25519_public(k)) == once.header.keyset_id) {
                    return Ok((lease, secrets));
                }
            }
            refusal = VaultError::forbidden("this one-time secret was sealed to another Cloud keyset");
        }
        Err(refusal)
    }

    fn once_release(&self, op: &str, lease: &Lease, once: &SealedOnce, origin: String, m: OriginMatch, body: &Value, extra: Value) -> ReleaseReq {
        let h = &once.header;
        let mut detail = json!({
            "kind": op,
            "onceId": h.once_id,
            "onceKind": h.kind,
            "host": h.host,
            "sessionId": h.session_id,
            "origin": origin,
            "session": body.get("session").cloned().unwrap_or(Value::Null),
            "capability": body.get("capability").cloned().unwrap_or(Value::Null),
        });
        if let (Value::Object(d), Value::Object(e)) = (&mut detail, extra) {
            d.extend(e);
        }
        ReleaseReq {
            op: op.into(),
            scope: "vault",
            lease_id: lease.lease_id.clone(),
            vault_id: None,
            item_id: Some(h.once_id.clone()),
            category: Some(category(&h.kind).into()),
            origin: Some(origin),
            origin_match: m,
            request_id: body.get("requestId").and_then(Value::as_str).map(str::to_string),
            unbound: false,
            item_hash: Some(once.hash.clone()),
            once_id: Some(h.once_id.clone()),
            once_expires_at: Some(h.expires_at),
            detail,
        }
    }

    /// One field of a one-time secret, for an origin under the host's registrable domain (the login reveal rule).
    pub(crate) async fn once_reveal(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let field = str_field(body, "field")?;
        let origin = str_field(body, "origin")?;
        let once = parse_sealed(str_field(body, "sealed")?)?;
        let now = self.now()?;
        once.check(&user, now)?;
        let (lease, secrets) = self.once_lease(&user, &once, now).await?;
        let k = secrets.cloud_keyset_priv.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no vault key"))?;
        let mut fields = once.open(k)?;
        let value = fields.remove(field).ok_or_else(|| VaultError::not_found("this one-time secret has no such field"))?;
        // K7 binds this envelope to the page's domain, independent of OAuth/autofill hints in its URL.
        let host = &once.header.host;
        let same_site = url::Url::parse(origin).is_ok_and(|page| {
            matches!(page.scheme(), "http" | "https") && page.host_str().is_some_and(|page_host| {
                let page_host = page_host.trim_end_matches('.');
                page_host == host || crate::psl::domain(page_host, true)
                    .zip(crate::psl::domain(host, true)).is_some_and(|(a, b)| a == b)
            })
        });
        let m = if same_site { OriginMatch::Matched } else { OriginMatch::Mismatch };
        let req = self.once_release("onceReveal", &lease, &once, origin.to_string(), m, body, json!({"field": field}));
        self.commit_release(&user, req).await?;
        check_expiry(once.header.expires_at, self.now()?)?;
        Ok(json!({"value": value.as_str()}))
    }

    /// One HTTPS request to exactly the envelope's host with an `api-key` secret's fields in its headers.
    pub(crate) async fn once_secret_fetch(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let request = &body["request"];
        let raw_url = str_field(request, "url")?;
        let init = &request["init"];
        let once = parse_sealed(str_field(body, "sealed")?)?;
        let now = self.now()?;
        once.check(&user, now)?;
        let refuse = |m: &str| Ok(json!({"error": m}));
        if once.header.kind != "api-key" {
            return refuse("secretFetch only sends API keys. Fill logins and cards in the cloud browser.");
        }
        let (lease, secrets) = self.once_lease(&user, &once, now).await?;
        let k = secrets.cloud_keyset_priv.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no vault key"))?;
        let opened = once.open(k)?;
        let body_text = stage4::request_body(init);
        if stage4::has_placeholder(raw_url) || body_text.as_deref().is_some_and(stage4::has_placeholder) {
            return refuse("{{secret}} only works in request headers, not in the URL or body.");
        }
        let url = url::Url::parse(raw_url).map_err(|_| VaultError::invalid("bad url"))?;
        let host = &once.header.host;
        // The URL parser normalizes away an explicit :443 and empty userinfo. Check the authority as sent too.
        let bare_authority = raw_url.split_once("://").is_some_and(|(scheme, rest)| {
            let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
            scheme.eq_ignore_ascii_case("https") && !authority.is_empty() && !authority.contains('@')
                && (authority.starts_with('[') && authority.ends_with(']') || !authority.contains(':'))
        });
        if url.scheme() != "https" || !bare_authority || url.host_str() != Some(host.as_str()) {
            return refuse(&format!("This key is for {host}, so it can't be sent to {}.", url.host_str().unwrap_or("")));
        }
        // `{{secret}}` is the field named `credential`, or the only field; `{{secret:<id>}}` names any field by id.
        let credential = opened.get("credential").or_else(|| (opened.len() == 1).then(|| opened.values().next()).flatten()).map(|v| v.to_string());
        let fields: Vec<SecretField> = opened.iter().map(|(id, v)| SecretField { label: id.clone(), value: v.clone(), secret: true }).collect();
        let mut scrub_with: Vec<String> = opened.values().map(|v| v.to_string()).collect();
        let empty = Map::new();
        let (headers, used) = match stage4::fill_headers(init["headers"].as_object().unwrap_or(&empty), &fields, credential.clone()) {
            Ok(x) => x,
            Err(e) if credential.is_none() && e.message == stage4::NO_SECRET_FIELD => {
                let ids: Vec<&str> = opened.keys().map(String::as_str).collect();
                return refuse(&format!("This key has several fields; name one in the header, e.g. {{{{secret:{}}}}} (fields: {}).", ids[0], ids.join(", ")));
            }
            Err(e) => return refuse(&stage4::scrub_values(&e.message, &scrub_with, 1)),
        };
        scrub_with.extend(used);
        let req = self.once_release("onceSecretFetch", &lease, &once, url.origin().ascii_serialization(), OriginMatch::Matched, body, json!({}));
        self.send_released(&user, req, &url, init, body_text, headers, &scrub_with).await
    }

    /// K9: closes one-time ids for good, in a log entry, so a replayed copy of their ciphertext never opens again.
    pub(crate) async fn close_once(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let ids: Vec<String> = body
            .get("onceIds")
            .and_then(Value::as_array)
            .ok_or_else(|| VaultError::invalid("missing onceIds"))?
            .iter()
            .map(|v| v.as_str().filter(|s| is_uuid_v4(s)).map(str::to_string).ok_or_else(|| VaultError::invalid("onceIds must be v4 UUIDs")))
            .collect::<Result<_>>()?;
        if ids.is_empty() || ids.len() > CLOSE_ONCE_MAX {
            return Err(VaultError::invalid("close 1 to 50 one-time secrets at a time"));
        }
        let mut closed = 0usize;
        let written = self
            .write_one(&user, |st, _, _| {
                let mut new: Vec<&String> = ids.iter().filter(|id| !st.closed_once.contains_key(*id)).collect();
                new.sort();
                new.dedup();
                if new.is_empty() {
                    return Err(VaultError::new(Code::Conflict, "already closed"));
                }
                closed = new.len();
                Ok(Plan {
                    kind: "use",
                    body: json!({"kind": "closeOnce", "onceIds": new, "session": body.get("session").cloned().unwrap_or(Value::Null),
                        "capability": body.get("capability").cloned().unwrap_or(Value::Null)}),
                    state: json!({"uses": [{"op": "closeOnce", "leaseId": "", "closed": new}]}),
                    log_pub: None,
                    pin_header: None,
                })
            })
            .await;
        match written {
            Ok(_) => Ok(json!({"closed": closed})),
            Err(e) if e.code == Code::Conflict => Ok(json!({"closed": 0})),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_ids() {
        assert!(host_is_normalized("api.openai.com") && host_is_normalized("www.example.com"));
        for h in ["API.openai.com", "api.openai.com:443", "https://a.com", "a.com/x", "u@a.com", "a.com.", ""] {
            assert!(!host_is_normalized(h), "{h}");
        }
        assert!(is_uuid_v4("00000000-0000-4000-8000-000000000001") && !is_uuid_v4("00000000-0000-1000-8000-000000000001"));
    }
}
