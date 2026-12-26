//! §5 methods. Every grant, revoke, reset, pin, approval, recovery change and release is first written to the
//! user's log at `head + 1` (G1); a lost conditional put reloads the log and re-evaluates (G2).

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::b64;
use crate::epoch;
use crate::error::{Code, Result, VaultError};
use crate::item::{self, AccessRow, ItemRow, OpenItem, Plain};
use crate::jcs;
use crate::keys;
use crate::log::{self, NewEntry};
use crate::masked;
use crate::node::{LeaseSecrets, Node, Pending, UserCtx, UserSlot};
use crate::opaque;
use crate::policy::{self, OriginMatch, ReleaseReq};
use crate::state::UserState;
use crate::types::{self, Approval, Lease, Pin, Reset, Revoke, CHALLENGE_TTL_MS, CHECKPOINT_EVERY, DAY_MS, GROUP_COMMIT_MAX, MAX_LEASE_MS, RECOVERY_MAX_ATTEMPTS, RESET_WAIT_MS};

const MAX_RETRIES: usize = 8;
const HPKE_INFO_PIN: &[u8] = b"aside.pin.v1";

pub(crate) async fn dispatch(node: &Node, method: &str, body: Value) -> Result<Value> {
    match method {
        "challenge" => node.challenge(&body).await,
        "grant" => node.grant(&body).await,
        "revoke" => node.revoke(&body).await,
        "pin" => node.pin(&body).await,
        "reset" => node.reset(&body).await,
        "approve" => node.approve(&body).await,
        "overview" => node.overview(&body).await,
        "reveal" => node.reveal(&body).await,
        "totp" => node.totp(&body).await,
        "passkeySign" => node.passkey_sign(&body).await,
        "secretFetch" => node.secret_fetch(&body).await,
        // The body carries the secrets the caller saves.
        "itemWrite" => node.item_write(&Plain::new(body)).await,
        "onceReveal" => node.once_reveal(&body).await,
        "onceSecretFetch" => node.once_secret_fetch(&body).await,
        "closeOnce" => node.close_once(&body).await,
        "cookies" => node.cookies(&body).await,
        "sealCookies" => node.seal_cookies(&body).await,
        "profileKey" => node.profile_key(&body).await,
        "connectorConnect" => node.connector_connect(&body).await,
        "connectorForward" => node.connector_forward(&body).await,
        "readLog" => node.read_log(&body).await,
        "passwordRecovery" => node.password_recovery(&body).await,
        "forwardKeys" => node.forward_keys(&body).await,
        _ => Err(VaultError::not_found(format!("unknown method {method}"))),
    }
}

pub(crate) fn str_field<'a>(body: &'a Value, name: &str) -> Result<&'a str> {
    body.get(name).and_then(Value::as_str).ok_or_else(|| VaultError::invalid(format!("missing {name}")))
}

pub(crate) fn user_of(body: &Value) -> Result<String> {
    let u = str_field(body, "userId")?;
    types::check_user_id(u)?;
    Ok(u.to_string())
}

fn same_user(obj: &Value, user: &str) -> Result<()> {
    if obj.get("userId").and_then(Value::as_str) != Some(user) {
        return Err(VaultError::forbidden("signed object is for another user"));
    }
    Ok(())
}

/// What one log write needs: entry type, the device-facing body, the enclave state, and an optional log key to seal
/// the body to (pins and resets carry their own).
pub(crate) struct Plan {
    pub kind: &'static str,
    pub body: Value,
    pub state: Value,
    pub log_pub: Option<String>,
    /// The public `pin` header of a pin entry.
    pub pin_header: Option<Value>,
}

impl Node {
    pub(crate) fn slot(&self, user: &str) -> Arc<UserSlot> {
        let mut users = self.users.lock().expect("users lock");
        users
            .entry(user.to_string())
            .or_insert_with(|| {
                Arc::new(UserSlot {
                    ctx: tokio::sync::Mutex::new(UserCtx { state: None, frozen: None, stale: false }),
                    queue: Default::default(),
                })
            })
            .clone()
    }

    /// Loads the user's log on first use; after a lost conditional put, catches up. A warm view is used as is:
    /// every write is a conditional put at `head + 1`, so acting on it can only lose a race, never skip an entry
    /// (G2). Paths that would refuse or report the head on that view call `refresh` first. A freeze sticks (G4).
    pub(crate) async fn load(&self, user: &str, ctx: &mut UserCtx) -> Result<()> {
        if ctx.frozen.is_none() && ctx.state.is_some() && !ctx.stale {
            return Ok(());
        }
        self.refresh(user, ctx).await
    }

    /// `load` plus a catch-up probe of `head + 1` even on a warm view.
    pub(crate) async fn refresh(&self, user: &str, ctx: &mut UserCtx) -> Result<()> {
        if let Some(e) = &ctx.frozen {
            return Err(e.clone());
        }
        ctx.stale = false;
        if ctx.state.is_some() {
            // Another replica may have written since. Catch up entry by entry (G2: never act on a stale view; G7:
            // never report an old head). Each new entry must be its key's only version (G4) and chain onto ours.
            return match self.catch_up(user, ctx).await {
                Err(e) if e.code == Code::Frozen => {
                    ctx.state = None;
                    ctx.frozen = Some(e.clone());
                    Err(e)
                }
                Err(e) => {
                    ctx.state = None;
                    Err(e)
                }
                Ok(()) => Ok(()),
            };
        }
        match log::load(&self.env.store, &self.cfg.log_bucket, user, &self.log_keys(), self.now()?).await {
            Ok(st) => {
                ctx.state = Some(st);
                Ok(())
            }
            Err(e) if e.code == Code::Frozen => {
                ctx.frozen = Some(e.clone());
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Applies entries other replicas appended after our cached head: one `ListObjectVersions` after our head key,
    /// then the new entries fetched concurrently and applied in order. Each new seq must be its key's one version,
    /// contiguous, and chain onto ours (G4).
    async fn catch_up(&self, user: &str, ctx: &mut UserCtx) -> Result<()> {
        let keys = self.log_keys();
        let verify = keys.signing.verifying_key();
        let st = ctx.state.as_mut().expect("cached");
        let prefix = types::log_prefix(user);
        let versions = self.env.store.list_versions_after(&self.cfg.log_bucket, &prefix, &types::log_key(user, st.head)).await?;
        if versions.is_empty() {
            return Ok(());
        }
        let tamper = |why: &str| VaultError::frozen(format!("log tampering detected ({why}); releases and grants are stopped for this user"));
        let mut by_seq: std::collections::BTreeMap<u64, Vec<&crate::traits::ObjectVersion>> = Default::default();
        for v in &versions {
            let seq = v.key.strip_prefix(&prefix).filter(|r| r.len() == 20).and_then(|r| r.parse::<u64>().ok()).ok_or_else(|| tamper("foreign key"))?;
            by_seq.entry(seq).or_default().push(v);
        }
        let mut wanted = Vec::new();
        for (i, (seq, vs)) in by_seq.iter().enumerate() {
            if *seq != st.head + 1 + i as u64 {
                return Err(tamper("gap in seq"));
            }
            if vs.len() != 1 || vs[0].is_delete_marker {
                return Err(tamper("second version or delete marker"));
            }
            wanted.push((*seq, vs[0].version_id.clone()));
        }
        let fetched = log::fetch_all(&self.env.store, &self.cfg.log_bucket, user, &wanted).await?;
        for ((seq, _), bytes) in wanted.iter().zip(fetched) {
            let entry = log::verify_entry(bytes, user, *seq, &verify)?;
            if entry.value["prev"].as_str() != Some(st.head_hash.as_str()) {
                return Err(tamper("hash chain"));
            }
            let state = log::open_state(&entry.value, keys.state_secret)?;
            let kind = entry.value["type"].as_str().unwrap_or("").to_string();
            let at = entry.value["at"].as_u64().unwrap_or(0);
            st.apply(*seq, &kind, at, &entry.hash, &state)?;
        }
        Ok(())
    }

    /// Writes `plan` at `head + 1` (a checkpoint first when `head + 1` is a multiple of 64). `Ok(None)` when another
    /// writer took the seq: the cached view is dropped and the caller must re-evaluate.
    async fn append(&self, user: &str, ctx: &mut UserCtx, now: u64, plan: &Plan) -> Result<Option<NewEntry>> {
        let keys = self.log_keys();
        let st = ctx.state.as_ref().expect("loaded");
        let log_pub_text = plan.log_pub.clone().or_else(|| st.log_pub_at(now)).ok_or_else(|| {
            VaultError::invalid("no log key for this user yet: pin the account key with its logPub first")
        })?;
        let log_pub = b64::decode_n::<32>(&log_pub_text)?;
        if (st.head + 1) % CHECKPOINT_EVERY == 0 {
            let (body, state) = log::checkpoint_parts(st, now);
            let cp = log::build(user, st, "checkpoint", now, &body, state, &log_pub, &keys, None)?;
            if !self.put(user, ctx, &cp).await? {
                return Ok(None);
            }
        }
        // R2: a reset whose 7 days have passed becomes a public pin entry before anything else is written.
        let st = ctx.state.as_ref().expect("loaded");
        if let Some(r) = st.pending_reset.clone().filter(|r| now >= r.effective_at) {
            if (st.head + 1) % CHECKPOINT_EVERY == 0 {
                return Ok(None); // a checkpoint comes first; the caller retries
            }
            let header = json!({"via": "reset", "resetId": r.reset_id, "accountPub": r.account_pub, "logPub": r.log_pub,
                "requestedAt": r.effective_at - RESET_WAIT_MS});
            let lp = match &r.log_pub {
                Some(l) => b64::decode_n::<32>(l)?,
                None => log_pub,
            };
            let pe = log::build(user, st, "pin", now, &json!({"pin": header}), json!({"accountPub": r.account_pub, "logPub": r.log_pub}), &lp, &keys, Some(&header))?;
            if !self.put(user, ctx, &pe).await? {
                return Ok(None);
            }
        }
        let st = ctx.state.as_ref().expect("loaded");
        if (st.head + 1) % CHECKPOINT_EVERY == 0 {
            return Ok(None);
        }
        let log_pub = match &plan.log_pub {
            Some(l) => b64::decode_n::<32>(l)?,
            None => st.log_pub_at(now).map(|l| b64::decode_n::<32>(&l)).transpose()?.unwrap_or(log_pub),
        };
        let entry = log::build(user, st, plan.kind, now, &plan.body, plan.state.clone(), &log_pub, &keys, plan.pin_header.as_ref())?;
        if !self.put(user, ctx, &entry).await? {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    async fn put(&self, user: &str, ctx: &mut UserCtx, entry: &NewEntry) -> Result<bool> {
        match log::put(&*self.env.store, &self.cfg.log_bucket, user, entry).await {
            Ok(true) => {
                // F2: `If-None-Match` also succeeds over a delete marker, which can hide another replica's entry at
                // this seq. Our write is the entry only if it is the key's one and only version.
                let key = types::log_key(user, entry.seq);
                let versions = match self.env.store.list_versions(&self.cfg.log_bucket, &key).await {
                    Ok(v) => v,
                    Err(e) => {
                        ctx.state = None;
                        return Err(e);
                    }
                };
                let mine: Vec<_> = versions.iter().filter(|v| v.key == key).collect();
                if mine.len() != 1 || mine[0].is_delete_marker {
                    let e = VaultError::frozen("log tampering detected (a second version or delete marker at the seq just written); releases and grants are stopped for this user");
                    ctx.state = None;
                    ctx.frozen = Some(e.clone());
                    return Err(e);
                }
                let st = ctx.state.as_mut().expect("loaded");
                if let Err(e) = st.apply(entry.seq, &entry.kind, entry.at, &entry.hash, &entry.state) {
                    ctx.state = None;
                    return Err(e);
                }
                Ok(true)
            }
            // Another replica took this seq: keep our view; the next `load` catches up incrementally.
            Ok(false) => {
                ctx.stale = true;
                Ok(false)
            }
            Err(e) => {
                // The write may or may not have landed: never act on this view again.
                ctx.state = None;
                Err(e)
            }
        }
    }

    /// Evaluates and writes one entry, re-reading and re-evaluating after every lost conditional put (G2).
    pub(crate) async fn write_one<F>(&self, user: &str, mut eval: F) -> Result<NewEntry>
    where
        F: FnMut(&UserState, u64, u64) -> Result<Plan>,
    {
        let slot = self.slot(user);
        let mut ctx = slot.ctx.lock().await;
        let mut refreshed = false;
        for _ in 0..MAX_RETRIES {
            self.load(user, &mut ctx).await?;
            let now = self.now()?;
            let st = ctx.state.as_ref().expect("loaded");
            let next = st.head + 1 + u64::from((st.head + 1) % CHECKPOINT_EVERY == 0);
            let plan = match eval(st, now, next) {
                Ok(p) => p,
                // Never refuse on a view that may be behind another replica: catch up and evaluate once more.
                Err(_) if !refreshed => {
                    refreshed = true;
                    self.refresh(user, &mut ctx).await?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if let Some(entry) = self.append(user, &mut ctx, now, &plan).await? {
                return Ok(entry);
            }
        }
        Err(VaultError::unavailable("the log kept changing; try again"))
    }

    /// Group commit (spec §4): releases waiting on the same head share one `use` entry (at most 32). Each caller gets
    /// its result only after that entry's conditional put succeeded.
    pub(crate) async fn commit_release(&self, user: &str, req: ReleaseReq) -> Result<u64> {
        let slot = self.slot(user);
        let (tx, mut rx) = oneshot::channel();
        slot.queue.lock().expect("queue").push_back(Pending { req, tx });
        let mut ctx = slot.ctx.lock().await;
        loop {
            if let Ok(result) = rx.try_recv() {
                return result;
            }
            let batch: Vec<Pending> = {
                let mut q = slot.queue.lock().expect("queue");
                let n = q.len().min(GROUP_COMMIT_MAX);
                q.drain(..n).collect()
            };
            if batch.is_empty() {
                return Err(VaultError::internal("release lost"));
            }
            self.commit_batch(user, &mut ctx, batch).await;
        }
    }

    async fn commit_batch(&self, user: &str, ctx: &mut UserCtx, mut batch: Vec<Pending>) {
        let mut refreshed = false;
        for _ in 0..MAX_RETRIES {
            if let Err(e) = self.load(user, ctx).await {
                for p in batch {
                    let _ = p.tx.send(Err(e.clone()));
                }
                return;
            }
            let now = match self.now() {
                Ok(n) => n,
                Err(e) => {
                    for p in batch {
                        let _ = p.tx.send(Err(e.clone()));
                    }
                    return;
                }
            };
            // Policy steps 1-5 against the state at commit time.
            let st = ctx.state.as_ref().expect("loaded");
            // A refusal on a warm view may only mean another replica moved on: catch up once and re-evaluate all.
            if !refreshed {
                let mut reqs: Vec<String> = Vec::new();
                let any_refused = batch.iter().any(|p| {
                    let r = policy::check(st, now, &p.req, &reqs);
                    if r.is_ok() {
                        if let Some(id) = &p.req.request_id {
                            reqs.push(id.clone());
                        }
                    }
                    r.is_err()
                });
                if any_refused {
                    refreshed = true;
                    if let Err(e) = self.refresh(user, ctx).await {
                        for p in batch {
                            let _ = p.tx.send(Err(e.clone()));
                        }
                        return;
                    }
                    continue;
                }
            }
            let st = ctx.state.as_ref().expect("loaded");
            let mut accepted = Vec::new();
            let mut used_requests: Vec<String> = Vec::new();
            for p in batch {
                match policy::check(st, now, &p.req, &used_requests) {
                    Ok(()) => {
                        if let Some(r) = &p.req.request_id {
                            used_requests.push(r.clone());
                        }
                        accepted.push(p);
                    }
                    Err(e) => {
                        let _ = p.tx.send(Err(e));
                    }
                }
            }
            if accepted.is_empty() {
                return;
            }
            let details: Vec<Value> = accepted.iter().map(|p| p.req.detail.clone()).collect();
            let body = if details.len() == 1 { details[0].clone() } else { json!({ "uses": details }) };
            let uses: Vec<Value> = accepted.iter().map(|p| policy::use_state(&p.req)).collect();
            let plan = Plan { kind: "use", body, state: json!({ "uses": uses }), log_pub: None, pin_header: None };
            match self.append(user, ctx, now, &plan).await {
                Ok(Some(entry)) => {
                    for p in accepted {
                        let _ = p.tx.send(Ok(entry.seq));
                    }
                    return;
                }
                // Lost the race: re-read and re-evaluate every release (G2).
                Ok(None) => batch = accepted,
                Err(e) => {
                    for p in accepted {
                        let _ = p.tx.send(Err(e.clone()));
                    }
                    return;
                }
            }
        }
        for p in batch {
            let _ = p.tx.send(Err(VaultError::unavailable("the log kept changing; try again")));
        }
    }

    /// The user's state. `fresh`: caught up with other replicas first (challenge heads, refusals).
    pub(crate) async fn snapshot_of(&self, user: &str, fresh: bool) -> Result<UserState> {
        let slot = self.slot(user);
        let mut ctx = slot.ctx.lock().await;
        if fresh {
            self.refresh(user, &mut ctx).await?;
        } else {
            self.load(user, &mut ctx).await?;
        }
        Ok(ctx.state.clone().expect("loaded"))
    }

    async fn snapshot(&self, user: &str) -> Result<UserState> {
        self.snapshot_of(user, true).await
    }

    /// The live lease for a scope (and vault) on the warm view, re-checked on a caught-up view before refusing.
    pub(crate) async fn pick(&self, user: &str, now: u64, scope: &str, vault: Option<&str>) -> Result<(UserState, Value, Lease)> {
        let st = self.snapshot_of(user, false).await?;
        if let Ok((v, l)) = policy::pick_lease(&st, now, scope, vault) {
            return Ok((st, v, l));
        }
        let st = self.snapshot_of(user, true).await?;
        let (v, l) = policy::pick_lease(&st, now, scope, vault)?;
        Ok((st, v, l))
    }

    fn receipt(&self, user: &str, entry: &NewEntry, subject: &Value) -> Result<Value> {
        log::receipt(user, entry.seq, &entry.hash, &entry.kind, subject, &self.keys.signing)
    }

    fn entry_json(entry: &NewEntry) -> Value {
        serde_json::from_slice(&entry.bytes).unwrap_or(Value::Null)
    }

    // ── Challenges ───────────────────────────────────────────────────────────

    fn challenge_nonce(&self, user: &str, at: u64) -> String {
        let mac = keys::hmac256(&*self.keys.mac, format!("aside.challenge.v1\n{user}\n{at}").as_bytes());
        b64::encode(&mac[..16])
    }

    /// A signed object's `(nonce, at)` must come from one of this release's challenges, at most 5 minutes old.
    /// One challenge may back several distinct objects (pin, recovery authorization, first lease) in its window.
    fn check_challenge(&self, user: &str, nonce: &str, at: u64, now: u64) -> Result<()> {
        if !keys::ct_eq(self.challenge_nonce(user, at).as_bytes(), nonce.as_bytes()) {
            return Err(VaultError::forbidden("nonce did not come from an enclave challenge"));
        }
        if at > now + 60_000 || now.saturating_sub(at) > CHALLENGE_TTL_MS {
            return Err(VaultError::forbidden("challenge expired"));
        }
        Ok(())
    }

    async fn maintain(&self, now: u64) -> Result<()> {
        let due = {
            let mut last = self.maintained.lock().expect("maintained");
            let offered = epoch::offered(now);
            let due = now.saturating_sub(*last) > 3_600_000 || offered.iter().any(|id| !self.epoch_known(id));
            if due {
                *last = now;
            }
            due
        };
        if due {
            self.keys.maintain_epochs(&self.sealed_store(), now).await?;
        }
        Ok(())
    }

    fn epoch_known(&self, id: &str) -> bool {
        self.keys.epoch_known(id)
    }

    async fn challenge(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let device_nonce = str_field(body, "deviceNonce")?;
        if b64::decode(device_nonce)?.len() != 16 {
            return Err(VaultError::invalid("deviceNonce must be 16 bytes"));
        }
        let now = self.now()?;
        self.maintain(now).await?;
        let head = self.snapshot(&user).await?.head;
        let mut epochs = Vec::new();
        for id in epoch::offered(now) {
            let public = self.keys.epoch_pub(&id, now).await.ok_or_else(|| VaultError::unavailable("epoch keys are not ready"))?;
            epochs.push(json!({"id": id, "pub": b64::encode(public)}));
        }
        let mut ch = json!({
            "v": 1,
            "userId": user,
            "nonce": self.challenge_nonce(&user, now),
            "deviceNonce": device_nonce,
            "at": now,
            "logHead": head,
            "epochs": epochs,
        });
        let user_data = keys::sha256(&jcs::to_vec(&ch)?);
        let doc = self
            .env
            .attestor
            .attest(crate::traits::AttestRequest {
                user_data: Some(&user_data),
                nonce: None,
                public_key: Some(&self.keys.signing_pub()),
            })
            .await?;
        ch["attestation"] = Value::String(b64::encode(doc));
        Ok(json!({"challenge": ch, "release": self.cfg.release.bundle_value()}))
    }

    // ── Leases ───────────────────────────────────────────────────────────────

    /// Cache key for opened lease secrets: user, lease id and the hash of the exact lease (F1), so another user's
    /// lease with the same id, or a different lease under a reused id, never shares an entry.
    fn secrets_key(user: &str, lease_v: &Value, lease_id: &str) -> Result<String> {
        Ok(format!("{user}\n{lease_id}\n{}", b64::encode(keys::sha256(&jcs::to_vec(lease_v)?))))
    }

    /// Opens a lease's sealed secrets with its epoch key. Pure: no cache.
    fn open_lease(lease_v: &Value, lease: &Lease, epoch_priv: &[u8; 32]) -> Result<LeaseSecrets> {
        let aad = keys::sha256(&jcs::without(lease_v, &["sealed", "sig"])?);
        let plain = keys::hpke_open(epoch_priv, keys::HPKE_INFO_LEASE, &aad, &b64::decode(&lease.sealed)?)
            .map_err(|_| VaultError::invalid("lease secrets do not open"))?;
        let v: Value = serde_json::from_slice(&plain).map_err(|_| VaultError::invalid("lease secrets are malformed"))?;
        let get = |name: &str, scope: &str| -> Result<Option<Zeroizing<[u8; 32]>>> {
            match v.get(name).and_then(Value::as_str) {
                Some(t) if lease.has_scope(scope) => Ok(Some(Zeroizing::new(b64::decode_n::<32>(t)?))),
                _ => Ok(None),
            }
        };
        Ok(LeaseSecrets {
            cloud_keyset_priv: get("cloudKeysetPriv", "vault")?,
            cookie_jar_key: get("cookieJarKey", "cookieJar")?,
            connector_key: get("connectorKey", "connectors")?,
            not_after: lease.not_after,
        })
    }

    /// Secrets of a lease read from this user's verified log state (callers pass only leases from `pick_lease`).
    /// Cached per (user, lease id, lease hash); expired entries are dropped on every lookup.
    pub(crate) async fn lease_secrets(&self, user: &str, lease_v: &Value, lease: &Lease, now: u64) -> Result<Arc<LeaseSecrets>> {
        let key = Self::secrets_key(user, lease_v, &lease.lease_id)?;
        {
            let mut cache = self.secrets.lock().expect("secrets");
            cache.retain(|_, s| s.not_after > now);
            if let Some(s) = cache.get(&key) {
                return Ok(s.clone());
            }
        }
        let epoch_priv = self
            .keys
            .epoch_priv(&lease.epoch, now)
            .await
            .ok_or_else(|| VaultError::no_lease("the lease's epoch key is gone"))?;
        let secrets = Arc::new(Self::open_lease(lease_v, lease, &epoch_priv)?);
        self.secrets.lock().expect("secrets").insert(key, secrets.clone());
        Ok(secrets)
    }

    /// Drops every cached secret of one user (revoke, reset).
    fn forget_user_secrets(&self, user: &str) {
        let prefix = format!("{user}\n");
        self.secrets.lock().expect("secrets").retain(|k, _| !k.starts_with(&prefix));
    }

    async fn grant(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let lease_v = body.get("lease").cloned().ok_or_else(|| VaultError::invalid("missing lease"))?;
        let lease: Lease = types::parse(&lease_v, "lease")?;
        same_user(&lease_v, &user)?;
        if lease.v != 1 || lease.kind != "lease" {
            return Err(VaultError::invalid("not a lease"));
        }
        let now = self.now()?;
        self.check_challenge(&user, &lease.nonce, lease.issued_at, now)?;
        // L1: notAfter ≤ issuedAt + 7 d.
        if lease.not_after > lease.issued_at + MAX_LEASE_MS {
            return Err(VaultError::forbidden("lease longer than 7 days"));
        }
        if lease.not_after <= now {
            return Err(VaultError::forbidden("lease already expired"));
        }
        if lease.epoch != epoch::epoch_of(lease.not_after) {
            return Err(VaultError::invalid("lease epoch must contain notAfter"));
        }
        let epoch_priv = self
            .keys
            .epoch_priv(&lease.epoch, now)
            .await
            .ok_or_else(|| VaultError::invalid("the lease's epoch is not offered by this enclave"))?;
        let entry = self
            .write_one(&user, |st, now, seq| {
                let key = st.account_key(now).ok_or_else(|| VaultError::forbidden("no pinned account key"))?;
                keys::verify_json(&lease_v, "sig", &["sig"], &keys::verifying_key(&b64::decode_n::<32>(key)?)?)?;
                // Only a lease the account key signed is opened (F1), and it must open, or it is useless.
                let secrets = Self::open_lease(&lease_v, &lease, &epoch_priv)?;
                if lease.has_scope("vault") && secrets.cloud_keyset_priv.is_none() {
                    return Err(VaultError::invalid("the vault scope needs cloudKeysetPriv"));
                }
                if lease.base > st.head {
                    return Err(VaultError::invalid("lease base is beyond the log head"));
                }
                // L1: base ≥ seq of the latest revoke; and a revoke with base ≥ ours would cancel it at once.
                if st.latest_revoke.as_ref().is_some_and(|r| lease.base < r.seq) || st.max_revoke_base.is_some_and(|b| lease.base <= b) {
                    return Err(VaultError::forbidden("lease was signed before the latest revoke"));
                }
                if lease.base < st.void_before {
                    return Err(VaultError::forbidden("lease was signed before the account reset"));
                }
                if st.leases.contains_key(&lease.lease_id) {
                    return Err(VaultError::new(Code::Conflict, "lease already granted"));
                }
                let chain_start = st
                    .live_leases(now)
                    .into_iter()
                    .find(|(_, l)| l.chain == lease.chain && l.not_after >= lease.issued_at)
                    .map(|(g, _)| g.chain_start)
                    .unwrap_or(seq);
                Ok(Plan {
                    kind: "grant",
                    body: json!({"lease": lease_v}),
                    state: json!({"lease": lease_v, "chainStart": chain_start}),
                    log_pub: None,
                    pin_header: None,
                })
            })
            .await;
        let entry = entry?;
        Ok(json!({
            "receipt": self.receipt(&user, &entry, &lease_v)?,
            "entry": Self::entry_json(&entry),
            "leaseId": lease.lease_id,
            "renewBy": lease.not_after - DAY_MS * 7 / 2,
        }))
    }

    async fn revoke(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let rv = body.get("revoke").cloned().ok_or_else(|| VaultError::invalid("missing revoke"))?;
        let r: Revoke = types::parse(&rv, "revoke")?;
        same_user(&rv, &user)?;
        if r.v != 1 || r.kind != "revoke" || r.scope != "all" {
            return Err(VaultError::invalid("not a revoke of scope all"));
        }
        let entry = self
            .write_one(&user, |st, now, _| {
                // A revoke is protective: the key in force or any key pinned before it may sign one (a device left on
                // an older key after a stalled rotation must still be able to turn cloud access off). Nothing else
                // accepts an old key.
                let allowed = st.revoke_keys(now);
                if allowed.is_empty() {
                    return Err(VaultError::forbidden("no pinned account key"));
                }
                let ok = allowed.iter().any(|k| {
                    b64::decode_n::<32>(k)
                        .and_then(|k| keys::verifying_key(&k))
                        .map(|vk| keys::verify_json(&rv, "sig", &["sig"], &vk).is_ok())
                        .unwrap_or(false)
                });
                if !ok {
                    return Err(VaultError::forbidden("signature does not verify"));
                }
                // base < seq (format change 11): a revoke names a head the device has seen.
                if r.base > st.head {
                    return Err(VaultError::invalid("revoke base is beyond the log head"));
                }
                Ok(Plan { kind: "revoke", body: json!({"revoke": rv}), state: json!({"revoke": rv}), log_pub: None, pin_header: None })
            })
            .await?;
        // Forget this user's opened secrets; live leases reopen from the log on next use.
        self.forget_user_secrets(&user);
        Ok(json!({"receipt": self.receipt(&user, &entry, &rv)?, "entry": Self::entry_json(&entry)}))
    }

    async fn pin(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let now = self.now()?;
        let pin_v: Value = if let Some(sealed) = body.get("sealed").and_then(Value::as_str) {
            let ep = str_field(body, "epoch")?;
            let k = self.keys.epoch_priv(ep, now).await.ok_or_else(|| VaultError::invalid("unknown or expired epoch"))?;
            let plain = keys::hpke_open(&k, HPKE_INFO_PIN, &[], &b64::decode(sealed)?)?;
            serde_json::from_slice(&plain).map_err(|_| VaultError::invalid("pin is not JSON"))?
        } else if self.cfg.dev {
            body.get("pin").cloned().ok_or_else(|| VaultError::invalid("missing sealed pin"))?
        } else {
            return Err(VaultError::invalid("the pin must be sealed to the enclave"));
        };
        let pin: Pin = types::parse(&pin_v, "pin")?;
        same_user(&pin_v, &user)?;
        if pin.v != 1 || pin.kind != "pin" {
            return Err(VaultError::invalid("not a pin"));
        }
        self.check_challenge(&user, &pin.nonce, pin.at, now)?;
        let new_key = b64::decode_n::<32>(&pin.account_pub)?;
        keys::verify_json(&pin_v, "sig", &["sig", "prevSig"], &keys::verifying_key(&new_key)?)?;
        if let Some(l) = &pin.log_pub {
            b64::decode_n::<32>(l)?;
        }
        let entry = self
            .write_one(&user, |st, now, _| {
                match st.account_key(now) {
                    // First pin: trust on first use, inside the enclave only (format change 6).
                    None => {
                        if pin.log_pub.is_none() {
                            return Err(VaultError::invalid("the first pin must carry logPub"));
                        }
                    }
                    // R1: a rotation is signed by the pinned key too.
                    Some(current) if current != pin.account_pub => {
                        keys::verify_json(&pin_v, "prevSig", &["sig", "prevSig"], &keys::verifying_key(&b64::decode_n::<32>(current)?)?)
                            .map_err(|_| VaultError::forbidden("rotation needs prevSig by the pinned key"))?;
                    }
                    Some(_) => {}
                }
                Ok(Plan {
                    kind: "pin",
                    body: json!({"pin": pin_v}),
                    state: json!({"accountPub": pin.account_pub, "logPub": pin.log_pub}),
                    log_pub: pin.log_pub.clone(),
                    pin_header: Some(json!({"via": "pin", "pin": pin_v})),
                })
            })
            .await?;
        Ok(json!({"receipt": self.receipt(&user, &entry, &pin_v)?, "entry": Self::entry_json(&entry)}))
    }

    async fn reset(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let rv = body.get("reset").cloned().ok_or_else(|| VaultError::invalid("missing reset"))?;
        let r: Reset = types::parse(&rv, "reset")?;
        same_user(&rv, &user)?;
        if r.v != 1 || r.kind != "reset" {
            return Err(VaultError::invalid("not a reset"));
        }
        let now = self.now()?;
        self.check_challenge(&user, &r.nonce, r.at, now)?;
        let mut effective = None;
        let entry = self
            .write_one(&user, |st, now, _| {
                let pinned = st.account_key(now).ok_or_else(|| VaultError::invalid("nothing to reset: no pinned key"))?;
                match r.action.as_str() {
                    "request" => {
                        let k = r.account_pub.as_deref().ok_or_else(|| VaultError::invalid("reset request needs accountPub"))?;
                        keys::verify_json(&rv, "sig", &["sig"], &keys::verifying_key(&b64::decode_n::<32>(k)?)?)?;
                        if r.email_proof.as_deref().unwrap_or("").is_empty() {
                            return Err(VaultError::forbidden("reset request needs the email step-up"));
                        }
                        effective = Some(now + RESET_WAIT_MS);
                    }
                    "cancel" => {
                        keys::verify_json(&rv, "sig", &["sig"], &keys::verifying_key(&b64::decode_n::<32>(pinned)?)?)?;
                        if !st.pending_reset.as_ref().is_some_and(|p| p.reset_id == r.reset_id) {
                            return Err(VaultError::not_found("no pending reset with this id"));
                        }
                        effective = None;
                    }
                    _ => return Err(VaultError::invalid("reset action must be request or cancel")),
                }
                Ok(Plan { kind: "reset", body: json!({"reset": rv}), state: json!({"reset": rv}), log_pub: None, pin_header: None })
            })
            .await?;
        if r.action == "request" {
            // R2: every earlier grant is cancelled now; forget their opened secrets.
            self.forget_user_secrets(&user);
        }
        Ok(json!({"receipt": self.receipt(&user, &entry, &rv)?, "entry": Self::entry_json(&entry), "effectiveAt": effective}))
    }

    async fn approve(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let av = body.get("approval").cloned().ok_or_else(|| VaultError::invalid("missing approval"))?;
        let a: Approval = types::parse(&av, "approval")?;
        same_user(&av, &user)?;
        if a.v != 1 || a.kind != "approval" {
            return Err(VaultError::invalid("not an approval"));
        }
        let entry = self
            .write_one(&user, |st, now, _| {
                let key = st.account_key(now).ok_or_else(|| VaultError::forbidden("no pinned account key"))?;
                keys::verify_json(&av, "sig", &["sig"], &keys::verifying_key(&b64::decode_n::<32>(key)?)?)?;
                if a.expires_at <= now {
                    return Err(VaultError::forbidden("approval expired"));
                }
                if st.approvals.contains_key(&a.request_id) || st.consumed.contains_key(&a.request_id) {
                    return Err(VaultError::new(Code::Conflict, "this request was already approved"));
                }
                Ok(Plan { kind: "approval", body: json!({"approval": av}), state: json!({"approval": av}), log_pub: None, pin_header: None })
            })
            .await?;
        Ok(json!({"ok": true, "receipt": self.receipt(&user, &entry, &av)?, "entry": Self::entry_json(&entry)}))
    }

    // ── Log ──────────────────────────────────────────────────────────────────

    /// Raw entries and versions; devices verify (G7). Reads S3 directly, so a frozen user can still see why.
    async fn read_log(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let from = body.get("fromSeq").and_then(Value::as_u64).unwrap_or(0).max(1);
        let prefix = types::log_prefix(&user);
        let versions = self.env.store.list_versions(&self.cfg.log_bucket, &prefix).await?;
        let mut by_seq: std::collections::BTreeMap<u64, Vec<crate::traits::ObjectVersion>> = Default::default();
        for v in versions {
            if let Some(seq) = v.key.strip_prefix(&prefix).and_then(|s| s.parse::<u64>().ok()) {
                by_seq.entry(seq).or_default().push(v);
            }
        }
        let head = by_seq.keys().next_back().copied().unwrap_or(0);
        let mut entries = Vec::new();
        let mut more = false;
        for (seq, vs) in by_seq.range(from..) {
            if entries.len() >= 256 {
                more = true;
                break;
            }
            let mut out = Vec::new();
            for v in vs {
                let entry = if v.is_delete_marker {
                    Value::Null
                } else {
                    match self.env.store.get(&self.cfg.log_bucket, &v.key, Some(&v.version_id)).await {
                        Ok(Some(b)) => serde_json::from_slice(&b).unwrap_or(Value::Null),
                        _ => Value::Null,
                    }
                };
                out.push(json!({"versionId": v.version_id, "deleteMarker": v.is_delete_marker, "entry": entry}));
            }
            entries.push(json!({"seq": seq, "versions": out}));
        }
        Ok(json!({"head": head, "entries": entries, "more": more}))
    }

    // ── Items ────────────────────────────────────────────────────────────────

    /// The live lease for the item's vault and the opened item.
    async fn open_for(&self, user: &str, row_v: &Value, access_v: &Value) -> Result<(Lease, OpenItem)> {
        let row = ItemRow::from_value(row_v)?;
        let access = AccessRow::from_value(access_v)?;
        let now = self.now()?;
        let (_, lease_v, lease) = self.pick(user, now, "vault", Some(&row.vault_id)).await?;
        let secrets = self.lease_secrets(user, &lease_v, &lease, now).await?;
        let k = secrets.cloud_keyset_priv.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no vault key"))?;
        let open = item::open_item(&row, &access, k)?;
        Ok((lease, open))
    }

    fn item_release(&self, op: &str, lease: &Lease, open: &OpenItem, origin: Option<&str>, m: OriginMatch, body: &Value, extra: Value) -> ReleaseReq {
        let mut detail = json!({
            "kind": op,
            "itemId": open.row.id,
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
            vault_id: Some(open.row.vault_id.clone()),
            item_id: Some(open.row.id.clone()),
            // F6: category from the bound payload, never the row; untrusted items are ask-gated.
            category: open.trusted_category().map(str::to_string),
            origin: origin.map(str::to_string),
            origin_match: m,
            request_id: body.get("requestId").and_then(Value::as_str).map(str::to_string),
            unbound: open.trusted_category().is_none(),
            item_hash: Some(open.item_hash.clone()),
            once_id: None,
            once_expires_at: None,
            detail,
        }
    }

    fn url_match(open: &OpenItem, origin: &str) -> OriginMatch {
        // A card pays at any checkout and an identity fills any sign-up form, so a saved URL does not bind them (the
        // desktop's `agentMayFill`). Bound payloads only (F6).
        if matches!(open.trusted_category(), Some(item::CATEGORY_CARD | item::CATEGORY_IDENTITY)) {
            return OriginMatch::NotApplicable;
        }
        let passkey = open.passkeys().iter().any(|p| p["rpId"].as_str().is_some_and(|rp| item::passkey_origin_ok(origin, rp)));
        if open.urls().iter().any(|u| item::url_matches(origin, u)) || passkey {
            OriginMatch::Matched
        } else if !open.has_urls() {
            OriginMatch::NoUrls
        } else {
            OriginMatch::Mismatch
        }
    }

    /// Whether `reveal` gives the item's password out on any page at all.
    fn fills_anywhere(open: &OpenItem) -> bool {
        let sites = open.urls().into_iter().map(|url| item::normalize_uri(&url));
        let passkeys = open.passkeys().into_iter().filter_map(|p| Some(format!("https://{}", p["rpId"].as_str()?)));
        sites.chain(passkeys).chain([String::new()]).any(|origin| Self::url_match(open, &origin) != OriginMatch::Mismatch)
    }

    /// Title, username, URLs and the masked payload (`masked.rs`) of the lease vaults' items, and with `vaults` the
    /// names of those vaults. Logged like a release.
    async fn overview(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let rows = body.get("rows").and_then(Value::as_array).ok_or_else(|| VaultError::invalid("missing rows"))?;
        let vaults = match body.get("vaults") {
            None => None,
            Some(v) => Some(v.as_array().ok_or_else(|| VaultError::invalid("vaults must be a list"))?),
        };
        if rows.len() > 5000 || vaults.is_some_and(|v| v.len() > 5000) {
            return Err(VaultError::invalid("too many rows"));
        }
        let now = self.now()?;
        let (st, _, first) = self.pick(&user, now, "vault", None).await?;
        let mut items = Vec::new();
        let mut mask_budget = masked::MAX_OVERVIEW_MASKS;
        for r in rows {
            let Ok(row) = ItemRow::from_value(&r["itemRow"]) else { continue };
            let Ok((lease_v, lease)) = policy::pick_lease(&st, now, "vault", Some(&row.vault_id)) else { continue };
            let secrets = self.lease_secrets(&user, &lease_v, &lease, now).await?;
            let Some(k) = secrets.cloud_keyset_priv.as_ref() else { continue };
            let Ok(access) = AccessRow::from_value(&r["accessRow"]) else { continue };
            if let Ok(open) = item::open_item(&row, &access, k) {
                if open.row.state == "active" {
                    let mut entry = open.overview();
                    if let Some(item) = masked::mask_item(&open.payload, &mut mask_budget) {
                        entry["item"] = item;
                    }
                    items.push(entry);
                }
            }
        }
        // One that is not the lease's, or does not open, is left out like an item.
        let mut names = Vec::new();
        for v in vaults.into_iter().flatten() {
            let Some(id) = v["vaultId"].as_str() else { continue };
            let Ok((lease_v, lease)) = policy::pick_lease(&st, now, "vault", Some(id)) else { continue };
            let secrets = self.lease_secrets(&user, &lease_v, &lease, now).await?;
            let Some(k) = secrets.cloud_keyset_priv.as_ref() else { continue };
            let Ok(access) = AccessRow::from_value(&v["accessRow"]) else { continue };
            if let Ok(name) = item::vault_name(&v["encryptedPayload"], &access, id, k) {
                names.push(json!({"id": id, "name": name}));
            }
        }
        let mut detail = json!({"kind": "overview", "items": items.len(), "session": body.get("session").cloned().unwrap_or(Value::Null),
            "capability": body.get("capability").cloned().unwrap_or(Value::Null)});
        let mut answer = json!({"items": items});
        if vaults.is_some() {
            detail["vaultNames"] = names.len().into();
            answer["vaults"] = names.into();
        }
        let req = ReleaseReq {
            op: "overview".into(),
            scope: "vault",
            lease_id: first.lease_id.clone(),
            vault_id: None,
            item_id: None,
            category: None,
            origin: None,
            origin_match: OriginMatch::NotApplicable,
            request_id: None,
            unbound: false,
            item_hash: None,
            once_id: None,
            once_expires_at: None,
            detail,
        };
        self.commit_release(&user, req).await?;
        Ok(answer)
    }

    /// Writes one item's content for Cloud (K4b): `item` is the whole payload, with a mask for every stored value the
    /// caller does not have. An update names the row it edited by hash; without a row it is a new item. The answer is
    /// the bound envelope under the vault's current key, which the API saves against `baseRevision`.
    async fn item_write(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let item = body.get("item").ok_or_else(|| VaultError::invalid("missing item"))?;
        // The enclave cannot see the row's state, so a caller that trashes the item says so, for the log only.
        let trash = match body.get("change") {
            None => false,
            Some(v) if v == "trash" => true,
            Some(_) => return Err(VaultError::invalid("change must be trash")),
        };
        let Some(row) = body.get("itemRow").filter(|row| !row.is_null()) else {
            return self.item_create(&user, item, trash, body).await;
        };
        // First everything that needs nothing saved. What is refused after it depends on what the overview shows.
        let item_hash = str_field(body, "itemHash")?;
        let same = match body.get("ifSame") {
            None => None,
            Some(same) => {
                let other = same.get("item").ok_or_else(|| VaultError::invalid("missing ifSame.item"))?;
                Some((str_field(same, "mask")?, str_field(same, "value")?, other))
            }
        };
        let parsed = ItemRow::from_value(row)?;
        for item in [Some(item), same.map(|(_, _, other)| other)].into_iter().flatten() {
            masked::check_item(item, Some(&parsed))?;
        }
        let (lease, open) = self.open_for(&user, row, &body["accessRow"]).await?;
        let named = |key: &str, id: &str| body.get(key).is_none_or(|v| v == id);
        if !named("itemId", &open.row.id) || !named("vaultId", &open.row.vault_id) {
            return Err(VaultError::invalid("itemRow is another item"));
        }
        if item_hash != open.item_hash {
            return Err(VaultError::invalid("item changed"));
        }
        if open.row.state != "active" {
            return Err(VaultError::not_found("item is not active"));
        }
        let shown = masked::mask_item(&open.payload, &mut { masked::MAX_MASKS }).ok_or_else(|| VaultError::invalid("item is too large"))?;
        let edited = |item: &Value| -> Result<Plain> {
            if item.get("category") != shown.get("category") {
                return Err(VaultError::invalid("an item's category cannot change"));
            }
            if !item::same_sites(&shown, item) {
                return Err(VaultError::invalid("an item's sites cannot change here"));
            }
            masked::unmask_item(item, &open.payload)
        };
        let mut next = edited(item)?;
        // Only the enclave can tell that a password the caller sent is the one already saved. Both items are checked in
        // full either way. The caller can tell which was written, since they differ in length. It learns no more than
        // `reveal` tells it, so a password that `reveal` gives to no page counts as another one.
        if let Some((mask, value, other)) = same {
            let kept = edited(other)?;
            if masked::is_saved_password(&open.payload, mask, value, item, other)? && Self::fills_anywhere(&open) {
                next = kept;
            }
        }
        let payload = masked::payload_text(&next)?;
        let answer = json!({
            "encryptedPayload": item::seal_payload(&payload, &open.vault_key, &open.row.vault_id, &open.row.id, open.current_kv)?,
            "baseRevision": open.row.revision.unwrap_or(0),
            "kv": open.current_kv,
        });
        let change = if trash { "trash" } else { "update" };
        let req = self.item_release("itemWrite", &lease, &open, None, OriginMatch::NotApplicable, body, json!({"change": change}));
        self.commit_release(&user, req).await?;
        Ok(answer)
    }

    /// A new item: nothing stored, so nothing to restore, and nothing is released. The lease must cover the vault.
    async fn item_create(&self, user: &str, item: &Value, trash: bool, body: &Value) -> Result<Value> {
        if trash || body.get("ifSame").is_some() || body.get("itemHash").is_some() {
            return Err(VaultError::invalid("missing itemRow"));
        }
        let (vault_id, item_id) = (str_field(body, "vaultId")?, str_field(body, "itemId")?);
        if item_id.is_empty() || item_id.len() > 128 {
            return Err(VaultError::invalid("bad itemId"));
        }
        masked::check_item(item, None)?;
        let now = self.now()?;
        let (_, lease_v, lease) = self.pick(user, now, "vault", Some(vault_id)).await?;
        let secrets = self.lease_secrets(user, &lease_v, &lease, now).await?;
        let k = secrets.cloud_keyset_priv.as_ref().ok_or_else(|| VaultError::no_lease("the lease carries no vault key"))?;
        let (kv, key) = item::open_vault(&AccessRow::from_value(&body["accessRow"])?, vault_id, k)?;
        // Without one in the bound payload every later use would ask (F6).
        if !item["category"].is_string() {
            return Err(VaultError::invalid("missing item.category"));
        }
        let answer = json!({
            "encryptedPayload": item::seal_payload(&masked::payload_text(item)?, &key, vault_id, item_id, kv)?,
            "baseRevision": 0,
            "kv": kv,
        });
        let req = ReleaseReq {
            op: "itemWrite".into(),
            scope: "vault",
            lease_id: lease.lease_id.clone(),
            vault_id: Some(vault_id.into()),
            item_id: Some(item_id.into()),
            // `askCategories` guards what is saved; a new card hands nothing out.
            category: None,
            origin: None,
            origin_match: OriginMatch::NotApplicable,
            request_id: body.get("requestId").and_then(Value::as_str).map(str::to_string),
            unbound: false,
            item_hash: None,
            once_id: None,
            once_expires_at: None,
            detail: json!({"kind": "itemWrite", "itemId": item_id, "change": "create", "origin": null,
                "session": body.get("session").cloned().unwrap_or(Value::Null),
                "capability": body.get("capability").cloned().unwrap_or(Value::Null)}),
        };
        self.commit_release(user, req).await?;
        Ok(answer)
    }

    async fn reveal(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let field = str_field(body, "field")?;
        let origin = str_field(body, "origin")?;
        let (lease, open) = self.open_for(&user, &body["itemRow"], &body["accessRow"]).await?;
        if open.row.state != "active" {
            return Err(VaultError::not_found("item is not active"));
        }
        let value = open.field(field)?;
        let m = Self::url_match(&open, origin);
        let req = self.item_release("reveal", &lease, &open, Some(origin), m, body, json!({"field": field}));
        self.commit_release(&user, req).await?;
        Ok(json!({"value": value.as_str()}))
    }

    async fn totp(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let origin = str_field(body, "origin")?;
        let (lease, open) = self.open_for(&user, &body["itemRow"], &body["accessRow"]).await?;
        let raw = Zeroizing::new(open.totp_raw().ok_or_else(|| VaultError::not_found("this item has no one-time password"))?);
        let cfg = item::totp_config(&raw)?;
        let m = Self::url_match(&open, origin);
        let req = self.item_release("totp", &lease, &open, Some(origin), m, body, json!({}));
        self.commit_release(&user, req).await?;
        let (code, remaining) = item::totp_code(&cfg, self.now()?)?;
        Ok(json!({"code": code, "period": cfg.period, "remaining": remaining}))
    }

    async fn passkey_sign(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let rp_id = str_field(body, "rpId")?;
        let origin = str_field(body, "origin")?;
        let cdh = b64::decode_n::<32>(str_field(body, "clientDataHash")?)?;
        let user_verified = body.get("userVerified").and_then(Value::as_bool).unwrap_or(true);
        let (lease, mut open) = self.open_for(&user, &body["itemRow"], &body["accessRow"]).await?;
        let want = body.get("credentialId").and_then(Value::as_str);
        let idx = open
            .passkeys()
            .iter()
            .position(|p| p["rpId"].as_str() == Some(rp_id) && want.is_none_or(|c| p["credentialId"].as_str() == Some(c)))
            .ok_or_else(|| VaultError::not_found("passkey not found"))?;
        let pk = open.passkeys()[idx].clone();
        let m = if open.row.state == "active" && item::passkey_origin_ok(origin, rp_id) { OriginMatch::Matched } else { OriginMatch::Mismatch };
        let key = item::passkey_private_key(pk["keyValue"].as_str().unwrap_or(""))?;
        let stored = pk["counter"].as_u64().unwrap_or(0);
        let none = pk["counterMode"].as_str() == Some("none");
        let req = self.item_release("passkeySign", &lease, &open, Some(origin), m, body, json!({"rpId": rp_id}));
        self.commit_release(&user, req).await?;
        let new_counter = if none { 0 } else { item::next_counter(stored, self.now()?) };
        let a = item::sign_assertion(&key, rp_id, &cdh, user_verified, new_counter);
        let item_row = if none || new_counter == stored {
            Value::Null
        } else {
            if !open.set_passkey_counter(pk["credentialId"].as_str().unwrap_or(""), new_counter) {
                return Err(VaultError::invalid("passkey not found for the counter write"));
            }
            json!({"encryptedPayload": open.reencrypt()?, "baseRevision": open.row.revision.unwrap_or(0)})
        };
        Ok(json!({
            "assertion": {
                "credentialId": pk["credentialId"],
                "authenticatorData": b64::encode(&a.authenticator_data),
                "signature": b64::encode(&a.signature_der),
                "userHandle": pk.get("userHandle").filter(|u| u.as_str().is_some_and(|s| !s.is_empty())).cloned().unwrap_or(Value::Null),
                "newCounter": a.new_counter,
            },
            "itemRow": item_row,
        }))
    }

    // ── Password recovery (OPAQUE) ───────────────────────────────────────────

    /// Recovery changes are authorized by the account key over a fresh challenge.
    fn check_recovery_authorization(&self, st: &UserState, user: &str, auth: &Value, action: &str, now: u64) -> Result<()> {
        same_user(auth, user)?;
        if auth["v"] != 1 || auth["kind"] != "recovery" || auth["action"] != action {
            return Err(VaultError::invalid("bad recovery authorization"));
        }
        self.check_challenge(user, str_field(auth, "nonce")?, auth["at"].as_u64().unwrap_or(0), now)?;
        let key = st.account_key(now).ok_or_else(|| VaultError::forbidden("pin the account key before password recovery"))?;
        keys::verify_json(auth, "sig", &["sig"], &keys::verifying_key(&b64::decode_n::<32>(key)?)?)
    }

    async fn password_recovery(&self, body: &Value) -> Result<Value> {
        let user = user_of(body)?;
        let step = str_field(body, "step")?;
        match step {
            "registerStart" => {
                let req = str_field(body, "registrationRequest")?;
                let resp = opaque::register_start(&self.keys.opaque_setup, &user, &b64::decode_any(req)?)?;
                let response = b64::encode(resp);
                let mut signed = json!({
                    "v": 1,
                    "kind": "opaque-registration-response",
                    "userId": user,
                    "requestHash": b64::encode(keys::sha256(req.as_bytes())),
                    "registrationResponse": response,
                });
                keys::sign_json(&mut signed, &self.keys.signing)?;
                Ok(json!({"registrationResponse": response, "sig": signed["sig"]}))
            }
            "registerFinish" | "updateEnvelope" | "remove" => {
                let auth = body.get("authorization").cloned().ok_or_else(|| VaultError::invalid("missing authorization"))?;
                let action = match step {
                    "registerFinish" => "register",
                    "updateEnvelope" => "update",
                    _ => "remove",
                };
                let envelope = body.get("envelope").and_then(Value::as_str).map(str::to_string);
                let record = match step {
                    "registerFinish" => {
                        let rec = str_field(body, "registrationRecord")?;
                        let rec_bytes = b64::decode_any(rec)?;
                        if auth["recordHash"].as_str() != Some(&b64::encode(keys::sha256(&rec_bytes))) {
                            return Err(VaultError::forbidden("authorization is for another registration"));
                        }
                        Some(b64::encode(opaque::register_finish(&rec_bytes)?))
                    }
                    _ => None,
                };
                if let Some(env) = &envelope {
                    if auth["envelopeHash"].as_str() != Some(&b64::encode(keys::sha256(env.as_bytes()))) {
                        return Err(VaultError::forbidden("authorization is for another envelope"));
                    }
                } else if action != "remove" {
                    return Err(VaultError::invalid("missing envelope"));
                } else if auth["envelopeHash"].as_str() != Some(&b64::encode(keys::sha256(b""))) {
                    return Err(VaultError::forbidden("a remove authorization hashes the empty envelope"));
                }
                let entry = self
                    .write_one(&user, |st, now, _| {
                        self.check_recovery_authorization(st, &user, &auth, action, now)?;
                        let state = match action {
                            "register" => json!({"record": record, "envelope": envelope}),
                            "update" => {
                                let cur = st.recovery.as_ref().ok_or_else(|| VaultError::not_found("no password recovery registered"))?;
                                json!({"record": cur.record, "envelope": envelope})
                            }
                            _ => json!({"removed": true}),
                        };
                        Ok(Plan {
                            kind: "recovery",
                            body: json!({"recovery": {"action": action, "at": now}}),
                            state,
                            log_pub: None,
                            pin_header: None,
                        })
                    })
                    .await?;
                Ok(json!({"receipt": self.receipt(&user, &entry, &auth)?, "entry": Self::entry_json(&entry)}))
            }
            "loginStart" => {
                let req = b64::decode_any(str_field(body, "startLoginRequest")?)?;
                let st = self.snapshot(&user).await?;
                let rec = st.recovery.as_ref().ok_or_else(|| VaultError::not_found("no password recovery registered"))?;
                let (resp, login_id) =
                    opaque::login_start(&self.keys.opaque_setup, &self.keys.mac, &user, &b64::decode(&rec.record)?, &req, self.now()?)?;
                let login_hash = b64::encode(keys::sha256(login_id.as_bytes()));
                let mut left = 0usize;
                self.write_one(&user, |st, now, _| {
                    if st.recovery.is_none() {
                        return Err(VaultError::not_found("no password recovery registered"));
                    }
                    if st.recovery_locked_until().is_some_and(|t| now < t) {
                        return Err(VaultError::new(Code::Locked, "too many attempts; try again in 24 hours"));
                    }
                    let recent = st.attempts.iter().filter(|t| *t + DAY_MS > now).count();
                    left = RECOVERY_MAX_ATTEMPTS.saturating_sub(recent + 1);
                    // Counted in the log before the OPAQUE response leaves (10, then a 24 h lock). The login state
                    // hash is recorded so its finish can be consumed exactly once.
                    Ok(Plan { kind: "attempt", body: json!({"attempt": {"at": now}}), state: json!({"login": login_hash}), log_pub: None, pin_header: None })
                })
                .await?;
                Ok(json!({"loginResponse": b64::encode(resp), "loginId": login_id, "attemptsLeft": left}))
            }
            "loginFinish" => {
                let login_id = str_field(body, "loginId")?;
                let fin = b64::decode_any(str_field(body, "finishLoginRequest")?)?;
                opaque::login_finish(&self.keys.mac, &user, login_id, &fin, self.now()?)?;
                let login_hash = b64::encode(keys::sha256(login_id.as_bytes()));
                let mut envelope = Value::Null;
                self.write_one(&user, |st, _, _| {
                    // F7: each login state finishes once; a replayed finish releases nothing and resets nothing.
                    if !st.open_logins.contains_key(&login_hash) {
                        return Err(VaultError::forbidden("this login was already finished or never started"));
                    }
                    envelope = st.recovery.as_ref().ok_or_else(|| VaultError::not_found("no password recovery registered"))?.envelope.clone();
                    Ok(Plan {
                        kind: "use",
                        body: json!({"kind": "recovery", "session": body.get("session").cloned().unwrap_or(Value::Null)}),
                        state: json!({"uses": [{"op": "recovery", "leaseId": "", "login": login_hash}]}),
                        log_pub: None,
                        pin_header: None,
                    })
                })
                .await?;
                Ok(json!({"envelope": envelope}))
            }
            _ => Err(VaultError::invalid("unknown passwordRecovery step")),
        }
    }

    // ── E2 ───────────────────────────────────────────────────────────────────

    async fn forward_keys(&self, body: &Value) -> Result<Value> {
        let now = self.now()?;
        crate::service::forward_keys(&*self.env.attestor, &self.keys, &self.cfg.release, body, &self.cfg.trust, &self.cfg.attestation_root, now).await
    }
}
