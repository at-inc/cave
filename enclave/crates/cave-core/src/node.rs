//! The CAVE node: every §5 method, the release policy and the write-ahead commit with group commit.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::auth::{self, AuthKeys, CallHeaders, NonceCache, Refusal};
use crate::error::{Result, VaultError};
use crate::log::LogKeys;
use crate::release::{Release, Trust};
use crate::service::{self, BootSource, SealedStore, ServiceKeys};
use crate::state::UserState;
use crate::traits::{Attestor, Clock, Egress, Kms, ObjectStore};

/// Everything outside the enclave's own code. Only `clock` and `attestor` are trusted (Nitro hypervisor / NSM).
#[derive(Clone)]
pub struct Env {
    pub store: Arc<dyn ObjectStore>,
    pub clock: Arc<dyn Clock>,
    pub attestor: Arc<dyn Attestor>,
    pub kms: Arc<dyn Kms>,
    pub egress: Arc<dyn Egress>,
}

pub enum Boot {
    /// Open this release's sealed keys; refuse to start without them.
    Sealed,
    /// Create keys when this release has none (first release, and dev).
    Genesis,
    /// Ask a predecessor release for the keys (E2). `send` posts the request to the predecessor's `forwardKeys`; the
    /// request carries this release's bundle (`Config::release`), which must list the predecessor.
    Forward { send: Box<dyn FnOnce(Value) -> futures_lite::BoxedResult + Send> },
}

pub mod futures_lite {
    use std::future::Future;
    use std::pin::Pin;

    use serde_json::Value;

    pub type BoxedResult = Pin<Box<dyn Future<Output = crate::error::Result<Value>> + Send>>;
}

pub struct Config {
    /// `aside-vault-log-<account>` (Object Lock compliance, versioned).
    pub log_bucket: String,
    /// `aside-vault-sealed-<account>` (KMS-sealed service and epoch keys).
    pub sealed_bucket: String,
    pub kms_key_id: String,
    /// The compiled-in Shipside root and channel, for E2 (successor and predecessor bundles).
    pub trust: Trust,
    /// This image's release, verified under `trust` and matched against the attested PCRs and the compiled-in
    /// version. Its bundle is returned with challenges; its sequence orders E2.
    pub release: Release,
    /// DER of the attestation root successors must chain to (AWS Nitro root; dev root in dev).
    pub attestation_root: Vec<u8>,
    /// The compiled-in caller and capability keys (never from release.json, the parent or a request).
    pub auth: AuthKeys,
    pub dev: bool,
}

pub(crate) struct UserCtx {
    pub state: Option<UserState>,
    pub frozen: Option<VaultError>,
    /// Another writer may have appended since our view (a lost conditional put): catch up before the next use.
    pub stale: bool,
}

pub(crate) struct Pending {
    pub req: crate::policy::ReleaseReq,
    pub tx: oneshot::Sender<Result<u64>>,
}

pub(crate) struct UserSlot {
    pub ctx: tokio::sync::Mutex<UserCtx>,
    pub queue: std::sync::Mutex<VecDeque<Pending>>,
}

pub(crate) struct LeaseSecrets {
    pub cloud_keyset_priv: Option<Zeroizing<[u8; 32]>>,
    pub cookie_jar_key: Option<Zeroizing<[u8; 32]>>,
    pub connector_key: Option<Zeroizing<[u8; 32]>>,
    /// The lease's `notAfter`: the cache drops the entry after it.
    pub not_after: u64,
}

pub struct Node {
    pub(crate) env: Env,
    pub(crate) cfg: Config,
    pub(crate) keys: ServiceKeys,
    pub(crate) release_id: String,
    pub(crate) users: std::sync::Mutex<HashMap<String, Arc<UserSlot>>>,
    pub(crate) secrets: std::sync::Mutex<HashMap<String, Arc<LeaseSecrets>>>,
    /// Enclave time of the last epoch maintenance.
    pub(crate) maintained: std::sync::Mutex<u64>,
    /// Caller nonces seen by this process (per replica; see the design's two-replica note).
    pub(crate) nonces: std::sync::Mutex<NonceCache>,
}

/// A call whose caller signature checked (or a method that needs none). Only `Node::authenticate` makes one, and it
/// is bound to the method and the exact body bytes.
pub struct Caller {
    method: String,
    body_hash: [u8; 32],
    key_id: Option<String>,
    service: Option<&'static str>,
}

impl Caller {
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The caller key id; `None` for `forwardKeys`.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// The service the caller key belongs to (`auth::SERVICE_METHODS`); `None` for `forwardKeys`.
    pub fn service(&self) -> Option<&'static str> {
        self.service
    }
}

impl Node {
    /// Boots: opens (or creates, or receives) the service keys, then serves. User logs load lazily.
    pub async fn boot(env: Env, cfg: Config, boot: Boot) -> Result<Arc<Node>> {
        let now = env.clock.now_ms()?;
        if cfg.release.pcrs != env.attestor.pcrs() {
            return Err(VaultError::forbidden("the release bundle is for another image (PCRs differ from the attested ones)"));
        }
        let release_id = env.attestor.release_id();
        let sealed = SealedStore {
            store: &*env.store,
            kms: &*env.kms,
            bucket: &cfg.sealed_bucket,
            kms_key_id: &cfg.kms_key_id,
            release: &release_id,
        };
        let source = match boot {
            Boot::Sealed => BootSource::Sealed,
            Boot::Genesis => BootSource::Genesis,
            Boot::Forward { send } => {
                let ephemeral = Zeroizing::new(crate::keys::random::<32>());
                let public = crate::keys::x25519_public(&ephemeral);
                let doc = env
                    .attestor
                    .attest(crate::traits::AttestRequest { user_data: Some(&cfg.release.id), nonce: None, public_key: Some(&public) })
                    .await?;
                let response = send(json!({"release": cfg.release.bundle_value(), "attestation": crate::b64::encode(doc)})).await?;
                BootSource::Forwarded {
                    response,
                    ephemeral,
                    me: &cfg.release,
                    trust: &cfg.trust,
                    attestation_root: &cfg.attestation_root,
                }
            }
        };
        let keys = service::boot(&sealed, source, now).await?;
        Ok(Arc::new(Node {
            env,
            cfg,
            keys,
            release_id,
            users: Default::default(),
            secrets: Default::default(),
            maintained: std::sync::Mutex::new(now),
            nonces: Default::default(),
        }))
    }

    /// The image id used in log entries and the sealed store: lowercase hex PCR0.
    pub fn release_id(&self) -> &str {
        &self.release_id
    }

    /// The Shipside release id (hex of the release envelope's signing digest).
    pub fn shipside_release_id(&self) -> String {
        self.cfg.release.id_hex()
    }

    pub fn signing_pub(&self) -> [u8; 32] {
        self.keys.signing_pub()
    }

    pub(crate) fn now(&self) -> Result<u64> {
        self.env.clock.now_ms()
    }

    /// Whether the trusted clock answers; every release needs it, so `/healthz` reports it.
    pub fn clock_ok(&self) -> bool {
        self.env.clock.now_ms().is_ok()
    }

    pub(crate) fn log_keys(&self) -> LogKeys<'_> {
        LogKeys { signing: &self.keys.signing, state_secret: &self.keys.state, release: &self.release_id }
    }

    pub(crate) fn sealed_store(&self) -> SealedStore<'_> {
        SealedStore {
            store: &*self.env.store,
            kms: &*self.env.kms,
            bucket: &self.cfg.sealed_bucket,
            kms_key_id: &self.cfg.kms_key_id,
            release: &self.release_id,
        }
    }

    /// Step zero, before the body is read: the caller headers are present and well formed, the key id is compiled in
    /// and its service may call `method`, and `ts` is inside the window. Records nothing; `authenticate` repeats these checks after the body is read.
    /// `forwardKeys` needs none (E2 authenticates by attestation).
    pub fn precheck(&self, method: &str, headers: &CallHeaders) -> std::result::Result<(), Refusal> {
        if !auth::needs_signature(method) {
            return Ok(());
        }
        let now = self.now().map_err(|e| Refusal { reason: "enclave clock unavailable", error: e })?;
        auth::precheck_call(&self.cfg.auth.caller, method, headers, now).map(|_| ())
    }

    /// Step one of `POST /v1/<method>`: the caller signature over the raw body bytes, before the body is parsed.
    /// `forwardKeys` needs none (E2 authenticates by attestation).
    pub fn authenticate(&self, method: &str, headers: &CallHeaders, body: &[u8]) -> std::result::Result<Caller, Refusal> {
        let who = if auth::needs_signature(method) {
            let now = self.now().map_err(|e| Refusal { reason: "enclave clock unavailable", error: e })?;
            let mut nonces = self.nonces.lock().expect("nonces");
            Some(auth::verify_call(&self.cfg.auth.caller, &mut nonces, method, headers, body, now)?)
        } else {
            None
        };
        let (key_id, service) = who.map_or((None, None), |a| (Some(a.kid), Some(a.service)));
        Ok(Caller { method: method.to_string(), body_hash: crate::keys::sha256(body), key_id, service })
    }

    /// Step two: parses the body (empty is `{}`), checks the user capability of release methods (its scope must allow
    /// the method), and runs the method. The verified capability's `jti` and `scope` replace the token in the body,
    /// so the log records them.
    pub async fn call_as(&self, caller: Caller, body: &[u8]) -> Result<Value> {
        if crate::keys::sha256(body) != caller.body_hash {
            return Err(VaultError::internal("body changed after authentication"));
        }
        let mut body: Value = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(body).map_err(|_| VaultError::invalid("body is not JSON"))?
        };
        if auth::needs_capability(&caller.method) {
            let user = crate::methods::user_of(&body)?;
            let cap = auth::verify_capability(&self.cfg.auth.capability, body.get("capability"), &user, &caller.method, self.now()?)?;
            if let Some(o) = body.as_object_mut() {
                o.insert("capability".into(), cap.log_detail());
            }
        }
        crate::methods::dispatch(self, &caller.method, body).await
    }

    /// `POST /v1/<method>`: headers and the exact body bytes. Every §5 method plus `forwardKeys` (E2).
    pub async fn call(&self, method: &str, headers: &CallHeaders, body: &[u8]) -> Result<Value> {
        let caller = self.authenticate(method, headers, body)?;
        self.call_as(caller, body).await
    }
}
