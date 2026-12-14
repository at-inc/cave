//! Stage-4 methods (spec §5, §7): secretFetch, the cookie jar, the cloud profile key, connectors. Each release
//! follows the same policy and write-ahead log as item releases; nothing secret leaves except what the method is
//! for (scrubbed HTTPS responses, cookies, the profile volume key).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::b64;
use crate::error::{Code, Result, VaultError};
use crate::item;
use crate::jcs;
use crate::keys;
use crate::methods::{str_field, user_of};
use crate::node::Node;
use crate::policy::{self, OriginMatch, ReleaseReq};
use crate::traits::{HttpRequest, HttpResponse};

const MAX_BODY_CHARS: usize = 200_000;
const MASK: &str = "[secret]";

fn plain_release(op: &str, scope: &'static str, lease_id: &str, detail: Value) -> ReleaseReq {
    ReleaseReq {
        op: op.into(),
        scope,
        lease_id: lease_id.into(),
        vault_id: None,
        item_id: None,
        category: None,
        origin: None,
        origin_match: OriginMatch::NotApplicable,
        request_id: None,
        unbound: false,
        item_hash: None,
        detail,
    }
}

// ── secretFetch (daemon secret-fetch.ts rules) ───────────────────────────────

fn std_b64(text: &str) -> String {
    b64::encode_std(text.as_bytes())
}

/// Every form an API might echo a secret in: raw, URL-encoded, base64 and base64url.
fn scrub(text: &str, secrets: &[String]) -> String {
    let mut forms: Vec<String> = Vec::new();
    for s in secrets.iter().filter(|s| s.len() >= 4) {
        let b = std_b64(s);
        let enc: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
        forms.extend([s.clone(), enc, b.clone(), b.trim_end_matches('=').into(), b.trim_end_matches('=').replace('+', "-").replace('/', "_")]);
    }
    forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    forms.dedup();
    forms.iter().fold(text.to_string(), |t, f| t.replace(f.as_str(), MASK))
}

struct SecretField {
    label: String,
    value: Zeroizing<String>,
    secret: bool,
}

fn secret_fields(open: &item::OpenItem) -> Vec<SecretField> {
    let mut fields: Vec<(String, SecretField)> = Vec::new();
    for section in open.payload["sections"].as_array().into_iter().flatten() {
        for f in section["fields"].as_array().into_iter().flatten() {
            let v = &f["value"];
            let value = match v["type"].as_str() {
                Some("concealed") => v["concealed"].as_str(),
                Some("string") => v["string"].as_str(),
                _ => None,
            };
            let id = f["id"].as_str().unwrap_or("");
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                if id != "hostname" {
                    fields.push((
                        id.into(),
                        SecretField {
                            label: f["label"].as_str().unwrap_or("").into(),
                            value: Zeroizing::new(value.into()),
                            secret: f["guarded"].as_bool() == Some(true) || v["type"] == "concealed",
                        },
                    ));
                }
            }
        }
    }
    let first = fields.iter().position(|(id, _)| id == "credential").or_else(|| fields.iter().position(|(_, f)| f.secret));
    if let Some(i) = first {
        let f = fields.remove(i);
        fields.insert(0, f);
    }
    fields.into_iter().map(|(_, f)| f).collect()
}

fn secret_hosts(open: &item::OpenItem) -> Vec<String> {
    let mut hosts: Vec<String> = open
        .payload["urls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|u| u["url"].as_str())
        .filter_map(|u| url::Url::parse(&if u.contains("://") { u.to_string() } else { format!("https://{u}") }).ok())
        .filter_map(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .collect();
    for section in open.payload["sections"].as_array().into_iter().flatten() {
        for f in section["fields"].as_array().into_iter().flatten() {
            if f["id"] == "hostname" {
                if let Some(h) = f["value"]["string"].as_str().or(f["value"]["concealed"].as_str()) {
                    hosts.push(h.trim().to_ascii_lowercase());
                }
            }
        }
    }
    hosts.retain(|h| !h.is_empty());
    hosts.dedup();
    hosts
}

/// `hostMatches`: the host or a subdomain of it.
fn host_ok(url: &url::Url, hosts: &[String]) -> bool {
    let Some(h) = url.host_str().map(str::to_ascii_lowercase) else { return false };
    hosts.iter().any(|allowed| {
        let allowed = allowed.split(':').next().unwrap_or("");
        h == allowed || h.ends_with(&format!(".{allowed}"))
    })
}

/// Fills `{{secret}}`, `{{secret:Label}}`, `{{basic}}`, `{{basic:User:Secret}}` in header values.
fn fill_headers(headers: &Map<String, Value>, fields: &[SecretField]) -> Result<(Vec<(String, String)>, Vec<String>)> {
    let by_label = |name: &str| -> Result<String> {
        fields
            .iter()
            .find(|f| f.label.trim().eq_ignore_ascii_case(name.trim()))
            .map(|f| f.value.to_string())
            .ok_or_else(|| VaultError::invalid(format!("no field \"{name}\" in this item")))
    };
    let credential = fields.first().filter(|f| f.secret).map(|f| f.value.to_string());
    let mut used = Vec::new();
    let mut out = Vec::new();
    for (name, value) in headers {
        let value = value.as_str().ok_or_else(|| VaultError::invalid("header values must be strings"))?;
        let mut filled = String::new();
        let mut rest = value;
        while let Some(start) = rest.find("{{") {
            let end = rest[start..].find("}}").ok_or_else(|| VaultError::invalid("unclosed placeholder"))? + start;
            filled.push_str(&rest[..start]);
            let inner = rest[start + 2..end].trim();
            let (kind, label) = inner.split_once(':').map(|(k, l)| (k.trim(), Some(l))).unwrap_or((inner, None));
            let secret = match kind {
                "secret" => match label {
                    Some(l) => by_label(l)?,
                    None => credential.clone().ok_or_else(|| VaultError::invalid("this item has no secret field"))?,
                },
                "basic" => {
                    let (u, s) = label.map(|l| l.split_once(':').map(|(a, b)| (Some(a), Some(b))).unwrap_or((Some(l), None))).unwrap_or((None, None));
                    let user = match u {
                        Some(u) => by_label(u)?,
                        None => fields.iter().find(|f| !f.secret).map(|f| f.value.to_string()).unwrap_or_default(),
                    };
                    let secret = match s {
                        Some(s) => by_label(s)?,
                        None => credential.clone().ok_or_else(|| VaultError::invalid("this item has no secret field"))?,
                    };
                    std_b64(&format!("{user}:{secret}"))
                }
                _ => {
                    filled.push_str(&rest[start..end + 2]);
                    rest = &rest[end + 2..];
                    continue;
                }
            };
            used.push(secret.clone());
            filled.push_str(&secret);
            rest = &rest[end + 2..];
        }
        filled.push_str(rest);
        out.push((name.clone(), filled));
    }
    if used.is_empty() {
        return Err(VaultError::invalid("put {{secret}} in a request header, e.g. { Authorization: \"Bearer {{secret}}\" }"));
    }
    Ok((out, used))
}

fn has_placeholder(text: &str) -> bool {
    let t = text.replace(' ', "");
    t.contains("{{secret") || t.contains("{{basic")
}

fn response_json(resp: &HttpResponse, url: &str, scrub_with: &[String]) -> Value {
    let text = String::from_utf8_lossy(&resp.body).to_string();
    let body = if text.len() > MAX_BODY_CHARS {
        let cut = (0..=MAX_BODY_CHARS).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
        format!("{}\n...[truncated {} chars]", &text[..cut], text.len() - cut)
    } else {
        text
    };
    let headers: Map<String, Value> = resp.headers.iter().map(|(k, v)| (k.clone(), Value::String(scrub(v, scrub_with)))).collect();
    json!({
        "ok": (200..300).contains(&resp.status),
        "status": resp.status,
        "statusText": "",
        "url": scrub(url, scrub_with),
        "headers": headers,
        "body": scrub(&body, scrub_with),
    })
}

// ── Cookie jar (Aside's crypto library, cookie-jar.ts) ───────────────────────

struct JarKeys {
    site: Zeroizing<[u8; 32]>,
    hash: Zeroizing<[u8; 32]>,
    seal: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<[u8; 32]>,
}

fn jar_keys(k: &[u8; 32]) -> JarKeys {
    JarKeys {
        site: keys::hkdf32(k, "aside.cookie-jar.site.v1"),
        hash: keys::hkdf32(k, "aside.cookie-jar.hash.v1"),
        seal: keys::hkdf32(k, "aside.cookie-jar.seal.v1"),
        nonce: keys::hkdf32(k, "aside.cookie-jar.nonce.v1"),
    }
}

pub(crate) fn jar_site_id(keys: &[u8; 32], domain: &str) -> String {
    b64::encode(crate::keys::hmac256(keys, domain.as_bytes()))
}

fn partition(c: &Value) -> Result<String> {
    match c.get("partitionKey") {
        None | Some(Value::Null) => Ok(String::new()),
        Some(pk) => pk["topLevelSite"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| VaultError::invalid("partitionKey needs topLevelSite")),
    }
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn sort_cookies(cookies: &mut Vec<Value>) -> Result<()> {
    *cookies = cookies.iter().map(canonical_cookie).collect::<Result<_>>()?;
    for c in cookies.iter() {
        if c["domain"].as_str().is_none_or(str::is_empty) || c["path"].as_str().is_none_or(str::is_empty) || !c["name"].is_string() || !c["value"].is_string() {
            return Err(VaultError::invalid("cookie needs domain, path, name and value"));
        }
        partition(c)?;
    }
    let key = |c: &Value| (c["domain"].as_str().unwrap_or("").to_string(), c["path"].as_str().unwrap_or("").to_string(), c["name"].as_str().unwrap_or("").to_string(), partition(c).unwrap_or_default());
    cookies.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        utf16_cmp(&ka.0, &kb.0).then(utf16_cmp(&ka.1, &kb.1)).then(utf16_cmp(&ka.2, &kb.2)).then(utf16_cmp(&ka.3, &kb.3))
    });
    for w in cookies.windows(2) {
        if key(&w[0]) == key(&w[1]) {
            return Err(VaultError::invalid("duplicate cookie identity"));
        }
    }
    Ok(())
}

/// `sealCookieJarSite`: deterministic, so every peer uploads byte-identical entries.
pub fn seal_jar_site(cookie_jar_key: &[u8; 32], domain: &str, mut cookies: Vec<Value>) -> Result<Value> {
    let k = jar_keys(cookie_jar_key);
    let site = jar_site_id(&k.site, domain);
    sort_cookies(&mut cookies)?;
    let identity: Vec<Value> = cookies
        .iter()
        .map(|c| json!({"domain": c["domain"], "path": c["path"], "name": c["name"], "partition": partition(c).unwrap_or_default(), "value": c["value"]}))
        .collect();
    let hash = b64::encode(keys::hmac256(&*k.hash, &jcs::to_vec(&Value::Array(identity))?));
    let plaintext = Zeroizing::new(jcs::to_vec(&json!({"v": 1, "kind": "cookie-jar-site", "domain": domain, "cookies": cookies}))?);
    let nonce: [u8; 24] = keys::hmac256(&*k.nonce, &plaintext)[..24].try_into().expect("24");
    let ct = XChaCha20Poly1305::new((&*k.seal).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plaintext, aad: site.as_bytes() })
        .map_err(crate::error::crypto_err)?;
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&ct);
    Ok(json!({"site": site, "hash": hash, "sealed": b64::encode(sealed)}))
}

pub fn open_jar_site(cookie_jar_key: &[u8; 32], site: &str, sealed: &str) -> Result<Value> {
    let k = jar_keys(cookie_jar_key);
    let bytes = b64::decode(sealed)?;
    if bytes.len() < 40 {
        return Err(VaultError::invalid("sealed cookies too short"));
    }
    let pt = Zeroizing::new(
        XChaCha20Poly1305::new((&*k.seal).into())
            .decrypt(XNonce::from_slice(&bytes[..24]), Payload { msg: &bytes[24..], aad: site.as_bytes() })
            .map_err(crate::error::crypto_err)?,
    );
    let body: Value = serde_json::from_slice(&pt).map_err(|_| VaultError::invalid("sealed cookies are malformed"))?;
    let domain = body["domain"].as_str().ok_or_else(|| VaultError::invalid("sealed cookies are malformed"))?;
    if body["kind"] != "cookie-jar-site" || jar_site_id(&k.site, domain) != site {
        return Err(VaultError::forbidden("sealed cookies belong to another site"));
    }
    let mut canon = body["cookies"].as_array().cloned().unwrap_or_default();
    sort_cookies(&mut canon)?;
    if Value::Array(canon) != body["cookies"] {
        return Err(VaultError::invalid("sealed cookies are not in canonical form"));
    }
    Ok(json!({"site": domain, "cookies": body["cookies"]}))
}

/// `canonicalJarCookie` (Aside's crypto library, cookie-jar.ts): `{domain, path, name, value, secure, httpOnly, sameSite?,
/// expires?, partitionKey?, sourceScheme?, sourcePort?}` with defaults filled and every other field dropped.
fn canonical_cookie(c: &Value) -> Result<Value> {
    let bad = || VaultError::invalid("cookie needs domain, path, name and value");
    let mut out = Map::new();
    out.insert("domain".into(), c.get("domain").and_then(Value::as_str).filter(|d| !d.is_empty()).ok_or_else(bad)?.into());
    out.insert("path".into(), c.get("path").and_then(Value::as_str).unwrap_or("/").into());
    out.insert("name".into(), c.get("name").and_then(Value::as_str).ok_or_else(bad)?.into());
    out.insert("value".into(), c.get("value").and_then(Value::as_str).ok_or_else(bad)?.into());
    out.insert("secure".into(), c.get("secure").and_then(Value::as_bool).unwrap_or(false).into());
    out.insert("httpOnly".into(), c.get("httpOnly").and_then(Value::as_bool).unwrap_or(false).into());
    if let Some(scheme) = c.get("sourceScheme") {
        if !matches!(scheme.as_str(), Some("Unset" | "NonSecure" | "Secure")) {
            return Err(VaultError::invalid("invalid cookie source scheme"));
        }
        out.insert("sourceScheme".into(), scheme.clone());
    }
    if let Some(port) = c.get("sourcePort") {
        if !matches!(port.as_i64(), Some(-1 | 1..=65535)) {
            return Err(VaultError::invalid("invalid cookie source port"));
        }
        out.insert("sourcePort".into(), port.clone());
    }
    let same_site = c.get("sameSite").and_then(Value::as_str).map(str::to_ascii_lowercase);
    if let Some(ss) = match same_site.as_deref() {
        Some("strict") => Some("Strict"),
        Some("lax") => Some("Lax"),
        Some("none") => Some("None"),
        _ => None,
    } {
        out.insert("sameSite".into(), ss.into());
    }
    if let Some(e) = c.get("expires").and_then(Value::as_f64).filter(|e| e.is_finite() && *e > 0.0) {
        let e = e.floor();
        if e > 0.0 {
            out.insert("expires".into(), (e as u64).into());
        }
    }
    match c.get("partitionKey") {
        None | Some(Value::Null) => {}
        Some(pk) => {
            let site = pk.get("topLevelSite").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| VaultError::invalid("partitionKey needs topLevelSite"))?;
            out.insert("partitionKey".into(), json!({"topLevelSite": site, "hasCrossSiteAncestor": pk.get("hasCrossSiteAncestor").and_then(Value::as_bool) == Some(true)}));
        }
    }
    Ok(Value::Object(out))
}

/// The Aside API's cookie-jar `isExcluded` (the cloud-excluded list is applied by the API before upload).
fn jar_excluded(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.contains(':')
        || host.chars().all(|c| c.is_ascii_digit() || c == '.')
        || host == "aside.com"
        || host.ends_with(".aside.com")
}

/// Cookie-jar site: tldts `parse(host).domain` with ICANN rules only (the daemon's and iOS's), so blinded site ids
/// match on every peer.
fn registrable_domain(host: &str) -> Option<String> {
    crate::psl::domain(host.trim_start_matches('.'), false)
}

// ── Connectors (§7) ──────────────────────────────────────────────────────────

struct Provider {
    authorize: &'static str,
    token: &'static str,
    identity: Option<&'static str>,
    api_hosts: &'static [&'static str],
}

/// Compiled-in provider hosts: tokens are sent nowhere else.
fn provider(name: &str) -> Result<Provider> {
    Ok(match name {
        "google" => Provider {
            authorize: "https://accounts.google.com/o/oauth2/v2/auth",
            token: "https://oauth2.googleapis.com/token",
            identity: Some("https://openidconnect.googleapis.com/v1/userinfo"),
            api_hosts: &["gmail.googleapis.com", "www.googleapis.com", "openidconnect.googleapis.com", "people.googleapis.com"],
        },
        "slack" => Provider {
            authorize: "https://slack.com/oauth/v2/authorize",
            token: "https://slack.com/api/oauth.v2.access",
            identity: None,
            api_hosts: &["slack.com"],
        },
        "microsoft" => Provider {
            authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            token: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            identity: Some("https://graph.microsoft.com/v1.0/me"),
            api_hosts: &["graph.microsoft.com"],
        },
        _ => return Err(VaultError::invalid("unknown connector provider")),
    })
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish().into_bytes()
}

fn seal_grant(connector_key: &[u8; 32], provider: &str, grant: &Value) -> Result<String> {
    let k = keys::hkdf32(connector_key, "aside.connectors.grant.v1");
    let nonce = keys::random::<24>();
    let pt = Zeroizing::new(jcs::to_vec(grant)?);
    let ct = XChaCha20Poly1305::new((&*k).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &pt, aad: provider.as_bytes() })
        .map_err(crate::error::crypto_err)?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(b64::encode(out))
}

fn open_grant(connector_key: &[u8; 32], provider: &str, blob: &str) -> Result<Value> {
    let k = keys::hkdf32(connector_key, "aside.connectors.grant.v1");
    let bytes = b64::decode(blob)?;
    if bytes.len() < 40 {
        return Err(VaultError::invalid("bad connector grant"));
    }
    let pt = Zeroizing::new(
        XChaCha20Poly1305::new((&*k).into())
            .decrypt(XNonce::from_slice(&bytes[..24]), Payload { msg: &bytes[24..], aad: provider.as_bytes() })
            .map_err(|_| VaultError::forbidden("connector grant does not open with this account's key"))?,
    );
    serde_json::from_slice(&pt).map_err(|_| VaultError::invalid("bad connector grant"))
}

/// OAuth client credentials: the API's app registration (operator-held; availability only). Request field
/// `client: {id, secret}` or `<PROVIDER>_CONNECTOR_CLIENT_ID/_SECRET` in the environment.
fn client(body: &Value, provider: &str) -> Result<(String, Option<String>)> {
    if let Some(id) = body["client"]["id"].as_str() {
        return Ok((id.into(), body["client"]["secret"].as_str().map(str::to_string)));
    }
    let p = provider.to_ascii_uppercase();
    let id = std::env::var(format!("{p}_CONNECTOR_CLIENT_ID")).map_err(|_| VaultError::unavailable("connector client id is not configured"))?;
    Ok((id, std::env::var(format!("{p}_CONNECTOR_CLIENT_SECRET")).ok()))
}

impl Node {
    /// The newest live lease with `scope` and its secrets.
    async fn scoped(&self, user: &str, scope: &str) -> Result<(crate::types::Lease, std::sync::Arc<crate::node::LeaseSecrets>)> {
        let now = self.now()?;
        let (_, lease_v, lease) = self.pick(user, now, scope, None).await?;
        let secrets = self.lease_secrets(user, &lease_v, &lease, now).await?;
        Ok((lease, secrets))
    }

    async fn https(&self, method: &str, url: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> Result<HttpResponse> {
        let u = url::Url::parse(url).map_err(|_| VaultError::invalid("bad url"))?;
        if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
            return Err(VaultError::forbidden("only plain https URLs"));
        }
        self.env.egress.send(HttpRequest { method: method.into(), url: url.into(), headers, body }).await
    }

    pub(crate) async fn secret_fetch(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let request = &body["request"];
        let raw_url = str_field(request, "url")?;
        let init = &request["init"];
        let (lease, open) = {
            let row = item::ItemRow::from_value(&body["itemRow"])?;
            let access = item::AccessRow::from_value(&body["accessRow"])?;
            let now = self.now()?;
            let (_, lease_v, lease) = self.pick(&user, now, "vault", Some(&row.vault_id)).await?;
            let secrets = self.lease_secrets(&user, &lease_v, &lease, now).await?;
            let k = secrets.cloud_keyset_priv.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no vault key"))?;
            (lease, item::open_item(&row, &access, k)?)
        };
        let refuse = |m: &str| Ok(json!({"error": m}));
        // F6: the category comes from the payload when the item is bound; an unbound item is ask-gated below.
        if open.trusted_category().unwrap_or(&open.row.category) != item::CATEGORY_API_CREDENTIAL {
            return refuse("secretFetch only sends api-credential items. Use autofillItem for logins, cards and identities.");
        }
        let hosts = secret_hosts(&open);
        if hosts.is_empty() {
            return refuse("This key has no website or hostname in Aside Vault, so secretFetch can't tell where it may be sent.");
        }
        let body_text = match &init["body"] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        };
        if has_placeholder(raw_url) || body_text.as_deref().is_some_and(has_placeholder) {
            return refuse("{{secret}} only works in request headers, not in the URL or body.");
        }
        let url = url::Url::parse(raw_url).map_err(|_| VaultError::invalid("bad url"))?;
        let fields = secret_fields(&open);
        let mut secrets: Vec<String> = fields.iter().filter(|f| f.secret).map(|f| f.value.to_string()).collect();
        let empty = Map::new();
        let (mut headers, used) = match fill_headers(init["headers"].as_object().unwrap_or(&empty), &fields) {
            Ok(x) => x,
            Err(e) => return refuse(&scrub(&e.message, &secrets)),
        };
        secrets.extend(used);
        let m = if url.scheme() == "https" && url.username().is_empty() && host_ok(&url, &hosts) { OriginMatch::Matched } else { OriginMatch::Mismatch };
        if m == OriginMatch::Mismatch {
            return refuse(&format!("This key is saved for {}, so it can't be sent to {}.", hosts.join(", "), url.host_str().unwrap_or("")));
        }
        if body_text.is_some() && !init["body"].is_string() && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
            headers.push(("content-type".into(), "application/json".into()));
        }
        let method = init["method"].as_str().map(str::to_ascii_uppercase).unwrap_or_else(|| if body_text.is_some() { "POST".into() } else { "GET".into() });
        let origin = url.origin().ascii_serialization();
        let mut req = ReleaseReq {
            op: "secretFetch".into(),
            scope: "vault",
            lease_id: lease.lease_id.clone(),
            vault_id: Some(open.row.vault_id.clone()),
            item_id: Some(open.row.id.clone()),
            category: open.trusted_category().map(str::to_string),
            origin: Some(origin.clone()),
            origin_match: m,
            request_id: body["requestId"].as_str().map(str::to_string),
            unbound: open.trusted_category().is_none(),
            item_hash: Some(open.item_hash.clone()),
            detail: json!({"kind": "secretFetch", "itemId": open.row.id, "origin": origin, "session": body.get("session"), "capability": body.get("capability")}),
        };
        req.detail["method"] = Value::String(method.clone());
        self.commit_release(&user, req).await?;
        match self.https(&method, url.as_str(), headers, body_text.unwrap_or_default().into_bytes()).await {
            Ok(resp) => Ok(json!({"response": response_json(&resp, url.as_str(), &secrets)})),
            Err(e) => Ok(json!({"error": scrub(&e.message, &secrets)})),
        }
    }

    pub(crate) async fn seal_cookies(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let (lease, secrets) = self.scoped(&user, "cookieJar").await?;
        let key = secrets.cookie_jar_key.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no cookie jar key"))?;
        let n = body["cookies"].as_array().map_or(0, Vec::len);
        let req = plain_release("sealCookies", "cookieJar", &lease.lease_id, json!({"kind": "sealCookies", "cookies": n, "session": body.get("session"), "capability": body.get("capability")}));
        self.commit_release(&user, req).await?;
        let now_sec = self.now()? / 1000;
        let mut by_site: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
        for c in body["cookies"].as_array().into_iter().flatten() {
            let Some(host) = c["domain"].as_str().map(|d| d.trim_start_matches('.').to_ascii_lowercase()) else { continue };
            if jar_excluded(&host) || c["expires"].as_f64().is_some_and(|e| e > 0.0 && e <= now_sec as f64) {
                continue;
            }
            if let Some(site) = registrable_domain(&host) {
                by_site.entry(site).or_default().push(c.clone());
            }
        }
        let mut sites = Vec::new();
        for (domain, cookies) in by_site {
            sites.push(seal_jar_site(key, &domain, cookies)?);
        }
        let mut out = json!({"sites": sites});
        if let Some(domains) = body["domains"].as_array() {
            let k = keys::hkdf32(&**key, "aside.cookie-jar.site.v1");
            let blinded: Map<String, Value> = domains
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|d| registrable_domain(d).map(|r| (d.to_string(), Value::String(jar_site_id(&k, &r)))))
                .collect();
            out["blinded"] = Value::Object(blinded);
        }
        Ok(out)
    }

    pub(crate) async fn cookies(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let (lease, secrets) = self.scoped(&user, "cookieJar").await?;
        let key = secrets.cookie_jar_key.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no cookie jar key"))?;
        let sites = body["sites"].as_array().ok_or_else(|| VaultError::invalid("missing sites"))?;
        let ids: Vec<&str> = sites.iter().filter_map(|s| s["site"].as_str()).collect();
        let req = plain_release("cookies", "cookieJar", &lease.lease_id, json!({"kind": "cookies", "sites": ids, "session": body.get("session"), "capability": body.get("capability")}));
        self.commit_release(&user, req).await?;
        let mut out = Vec::new();
        for s in sites {
            out.push(open_jar_site(key, str_field(s, "site")?, str_field(s, "sealed")?)?);
        }
        Ok(json!({"sites": out}))
    }

    /// The chain's volume key (C1): bound to the user, the chain id and the seq of the chain's first grant, so a
    /// chain that ends (expiry or revoke) never gets its key back.
    pub(crate) async fn profile_key(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let now = self.now()?;
        let (st, lease_v, lease) = self.pick(&user, now, "profile", None).await?;
        let grant = st.leases.get(&lease.lease_id).ok_or_else(|| VaultError::no_lease("lease not found"))?;
        let chain_start = grant.chain_start;
        let not_after = st.live_leases(now).iter().filter(|(g, l)| l.chain == lease.chain && g.chain_start == chain_start).map(|(_, l)| l.not_after).max();
        let _ = lease_v;
        let req = plain_release("profileKey", "profile", &lease.lease_id, json!({"kind": "profileKey", "chain": lease.chain, "session": body.get("session"), "capability": body.get("capability")}));
        self.commit_release(&user, req).await?;
        let key = keys::hkdf32(&*self.keys.profile_root, &format!("aside.profile.v1\n{user}\n{}\n{chain_start}", lease.chain));
        Ok(json!({"key": b64::encode(*key), "chain": lease.chain, "chainStart": chain_start, "notAfter": not_after}))
    }

    pub(crate) async fn connector_connect(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let prov_name = str_field(body, "provider")?;
        let prov = provider(prov_name)?;
        let (lease, secrets) = self.scoped(&user, "connectors").await?;
        let ck = secrets.connector_key.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no connector key"))?;
        let state = str_field(body, "state")?;
        let redirect = str_field(body, "redirectUri")?;
        // PKCE verifier derived inside the enclave from the connector key and the state: nothing to store.
        let verifier = b64::encode(keys::hmac256(&*keys::hkdf32(&**ck, "aside.connectors.pkce.v1"), format!("{user}\n{prov_name}\n{redirect}\n{state}").as_bytes()));
        let (client_id, client_secret) = client(body, prov_name)?;
        match body["step"].as_str().unwrap_or(if body.get("code").is_some() { "finish" } else { "start" }) {
            "start" => {
                let challenge = b64::encode(keys::sha256(verifier.as_bytes()));
                let scopes: Vec<&str> = body["scopes"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                let mut u = url::Url::parse(prov.authorize).expect("compiled-in URL");
                u.query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", &client_id)
                    .append_pair("redirect_uri", redirect)
                    .append_pair(if prov_name == "slack" { "user_scope" } else { "scope" }, &scopes.join(" "))
                    .append_pair("state", state)
                    .append_pair("code_challenge", &challenge)
                    .append_pair("code_challenge_method", "S256");
                if prov_name == "google" {
                    u.query_pairs_mut().append_pair("access_type", "offline").append_pair("prompt", "consent");
                }
                Ok(json!({"authorizeUrl": u.to_string()}))
            }
            "finish" => {
                let code = str_field(body, "code")?;
                let req = plain_release("connectorConnect", "connectors", &lease.lease_id, json!({"kind": "connectorConnect", "provider": prov_name, "session": body.get("session"), "capability": body.get("capability")}));
                self.commit_release(&user, req).await?;
                let mut pairs = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect), ("client_id", client_id.as_str()), ("code_verifier", verifier.as_str())];
                if let Some(s) = client_secret.as_deref() {
                    pairs.push(("client_secret", s));
                }
                let resp = self.https("POST", prov.token, vec![("content-type".into(), "application/x-www-form-urlencoded".into())], form(&pairs)).await?;
                let tok: Value = serde_json::from_slice(&resp.body).map_err(|_| VaultError::unavailable("token endpoint answered no JSON"))?;
                let (access, refresh, scope) = if prov_name == "slack" {
                    let u = &tok["authed_user"];
                    (u["access_token"].as_str().or(tok["access_token"].as_str()), u["refresh_token"].as_str().or(tok["refresh_token"].as_str()), u["scope"].as_str().or(tok["scope"].as_str()))
                } else {
                    (tok["access_token"].as_str(), tok["refresh_token"].as_str(), tok["scope"].as_str())
                };
                let access = access.ok_or_else(|| VaultError::forbidden(format!("token exchange failed: {}", tok["error"].as_str().unwrap_or("no access token"))))?;
                let expires_in = tok["expires_in"].as_u64().or(tok["authed_user"]["expires_in"].as_u64());
                let expires_at = expires_in.map(|s| self.now().unwrap_or(0) + s * 1000);
                let (external_id, account, label) = match prov.identity {
                    Some(id_url) => {
                        let r = self.https("GET", id_url, vec![("authorization".into(), format!("Bearer {access}"))], vec![]).await?;
                        let me: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
                        (
                            me["sub"].as_str().or(me["id"].as_str()).unwrap_or("").to_string(),
                            me["email"].as_str().or(me["userPrincipalName"].as_str()).or(me["mail"].as_str()).unwrap_or("").to_string(),
                            me["name"].as_str().or(me["displayName"].as_str()).map(str::to_string),
                        )
                    }
                    None => (
                        format!("{}:{}", tok["team"]["id"].as_str().unwrap_or(""), tok["authed_user"]["id"].as_str().unwrap_or("")),
                        tok["team"]["name"].as_str().unwrap_or("").to_string(),
                        tok["team"]["name"].as_str().map(str::to_string),
                    ),
                };
                let scopes: Vec<String> = scope.unwrap_or("").split([' ', ',']).filter(|s| !s.is_empty()).map(str::to_string).collect();
                let grant = json!({"v": 1, "kind": "connector-grant", "provider": prov_name, "accessToken": access, "refreshToken": refresh,
                    "expiresAt": expires_at, "scopes": scopes, "account": account, "externalId": external_id});
                let blob = seal_grant(ck, prov_name, &grant)?;
                Ok(json!({"externalId": external_id, "account": account, "label": label, "scopes": scopes, "expiresAt": expires_at, "blob": blob}))
            }
            _ => Err(VaultError::invalid("step must be start or finish")),
        }
    }

    pub(crate) async fn connector_forward(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let prov_name = body["provider"].as_str().or(body["connector"]["provider"].as_str()).ok_or_else(|| VaultError::invalid("missing provider"))?;
        let prov = provider(prov_name)?;
        let blob = body["grant"]["blob"].as_str().ok_or_else(|| VaultError::invalid("missing grant.blob"))?;
        let request = &body["request"];
        let url = url::Url::parse(str_field(request, "url")?).map_err(|_| VaultError::invalid("bad url"))?;
        if url.scheme() != "https" || !prov.api_hosts.iter().any(|h| url.host_str() == Some(*h)) {
            return Err(VaultError::forbidden("connectors only reach their provider's API hosts"));
        }
        let (lease, secrets) = self.scoped(&user, "connectors").await?;
        let ck = secrets.connector_key.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no connector key"))?;
        let mut grant = open_grant(ck, prov_name, blob)?;
        if !grant.is_object() {
            return Err(VaultError::invalid("bad connector grant"));
        }
        let req = plain_release("connectorForward", "connectors", &lease.lease_id, json!({"kind": "connectorForward", "provider": prov_name,
            "host": url.host_str(), "session": body.get("session"), "capability": body.get("capability")}));
        self.commit_release(&user, req).await?;
        let now = self.now()?;
        let mut rotated = None;
        if grant["expiresAt"].as_u64().is_some_and(|e| e <= now + 60_000) {
            let refresh = grant["refreshToken"].as_str().ok_or_else(|| VaultError::forbidden("the connector needs to be connected again"))?.to_string();
            let (client_id, client_secret) = client(body, prov_name)?;
            let mut pairs = vec![("grant_type", "refresh_token"), ("refresh_token", refresh.as_str()), ("client_id", client_id.as_str())];
            if let Some(s) = client_secret.as_deref() {
                pairs.push(("client_secret", s));
            }
            let resp = self.https("POST", prov.token, vec![("content-type".into(), "application/x-www-form-urlencoded".into())], form(&pairs)).await?;
            let tok: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
            let Some(access) = tok["access_token"].as_str() else {
                if matches!(tok["error"].as_str(), Some("invalid_grant" | "token_revoked" | "invalid_refresh_token")) {
                    return Ok(json!({"revoked": true}));
                }
                return Err(VaultError::unavailable("token refresh failed"));
            };
            grant["accessToken"] = json!(access);
            if let Some(r) = tok["refresh_token"].as_str() {
                grant["refreshToken"] = json!(r);
            }
            grant["expiresAt"] = json!(tok["expires_in"].as_u64().map(|s| now + s * 1000));
            rotated = Some(seal_grant(ck, prov_name, &grant)?);
        }
        let access = grant["accessToken"].as_str().unwrap_or("").to_string();
        let mut headers: Vec<(String, String)> = request["headers"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
            .collect();
        headers.push(("authorization".into(), format!("Bearer {access}")));
        let body_bytes = match &request["body"] {
            Value::Null => vec![],
            Value::String(s) => s.clone().into_bytes(),
            other => {
                if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
                    headers.push(("content-type".into(), "application/json".into()));
                }
                other.to_string().into_bytes()
            }
        };
        let method = request["method"].as_str().unwrap_or("GET").to_ascii_uppercase();
        let secrets_list = vec![access, grant["refreshToken"].as_str().unwrap_or("").to_string()];
        let resp = self.https(&method, url.as_str(), headers, body_bytes).await?;
        if resp.status == 401 && rotated.is_none() && grant["refreshToken"].is_null() {
            return Ok(json!({"revoked": true}));
        }
        let r = response_json(&resp, url.as_str(), &secrets_list);
        let mut out = json!({"response": {"status": r["status"], "headers": r["headers"], "body": r["body"]}});
        if let Some(b) = rotated {
            out["grant"] = json!({"blob": b});
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_all_forms() {
        let s = scrub("k=sk-live-123 b64=c2stbGl2ZS0xMjM= url=sk-live-123", &["sk-live-123".into()]);
        assert!(!s.contains("sk-live-123") && !s.contains("c2stbGl2ZS0xMjM"));
    }

    #[test]
    fn cookie_source_bounds() {
        let mut c = json!({"domain": ".example.com", "name": "pref", "value": "dark", "sourceScheme": "Unset", "sourcePort": -1});
        let canonical = canonical_cookie(&c).unwrap();
        assert_eq!(canonical["sourceScheme"], "Unset");
        assert_eq!(canonical["sourcePort"], -1);
        for port in [json!(0), json!(1.5), json!(65536)] {
            c["sourcePort"] = port;
            assert!(canonical_cookie(&c).is_err());
        }
        c["sourcePort"] = json!(443);
        c["sourceScheme"] = json!("https");
        assert!(canonical_cookie(&c).is_err());
    }

    #[test]
    fn excluded_jar_hosts() {
        assert!(jar_excluded("localhost") && jar_excluded("10.0.0.1") && jar_excluded("app.aside.com"));
        assert!(!jar_excluded("example.com"));
        assert_eq!(registrable_domain(".www.example.co.uk").as_deref(), Some("example.co.uk"));
    }

    #[test]
    fn code_unused_variants() {
        let _ = Code::Invalid;
    }
}
