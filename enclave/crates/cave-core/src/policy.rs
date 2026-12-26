//! Policy on every release (spec §5): steps 1-5 here, step 6 (the log append) in the commit.

use serde_json::{json, Value};

use crate::error::{Result, VaultError};
use crate::item;
use crate::state::UserState;
use crate::types::{self, Approval, Lease};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginMatch {
    /// One of the item's URLs (or the passkey rpId, or the API host) matches the origin.
    Matched,
    /// The item has no URL to bind to.
    NoUrls,
    Mismatch,
    /// Not bound to a site: a card, an identity, or not an item release (cookies, profile key, connectors, recovery).
    NotApplicable,
}

/// One release waiting for its log entry.
#[derive(Debug, Clone)]
pub struct ReleaseReq {
    pub op: String,
    pub scope: &'static str,
    /// The lease whose secrets opened the item; it must still be live when the entry is committed.
    pub lease_id: String,
    pub vault_id: Option<String>,
    pub item_id: Option<String>,
    pub category: Option<String>,
    pub origin: Option<String>,
    pub origin_match: OriginMatch,
    pub request_id: Option<String>,
    /// The item cannot be trusted for category or binding (legacy unbound envelope, or no payload category):
    /// always ask-gated (F6).
    pub unbound: bool,
    /// `approvalItemHash` of the row's envelope; approvals must name it.
    pub item_hash: Option<String>,
    /// A one-time secret's id: refused once a `closeOnce` entry names it (K9).
    pub once_id: Option<String>,
    /// Rechecked on every commit attempt, including after queueing or a lost conditional put (K7, G2).
    pub once_expires_at: Option<u64>,
    /// Release details for the entry body (sealed to the user's log key). Never secrets.
    pub detail: Value,
}

fn origin_of(url: &str) -> Option<String> {
    url::Url::parse(url).ok().map(|u| u.origin().ascii_serialization())
}

/// The newest live lease covering `scope` (and `vault`), by enclave time.
pub fn pick_lease(st: &UserState, now: u64, scope: &str, vault: Option<&str>) -> Result<(Value, Lease)> {
    let live = st.live_leases(now);
    let with_scope: Vec<_> = live.into_iter().filter(|(_, l)| l.has_scope(scope)).collect();
    if with_scope.is_empty() {
        return Err(VaultError::no_lease("no live lease covers this request"));
    }
    match vault {
        None => Ok((with_scope[0].0.lease.clone(), with_scope[0].1.clone())),
        Some(v) => with_scope
            .into_iter()
            .find(|(_, l)| l.policy.vaults.iter().any(|x| x == v))
            .map(|(g, l)| (g.lease, l))
            .ok_or_else(|| VaultError::forbidden("this vault is not in the lease policy")),
    }
}

/// Policy steps for one release against the state at commit time. `batch_requests` are the approvals consumed by
/// releases already accepted into the same group commit. There is no release count limit: the lease's
/// `maxReleasesPerHour`/`maxReleasesPerDay` are parsed for older leases and ignored, since a cap refused long-running
/// agents their sign-ins; every release is still logged.
pub fn check(st: &UserState, now: u64, req: &ReleaseReq, batch_requests: &[String]) -> Result<()> {
    // 1. A live lease for this user covers the scope, by enclave time.
    let live = st.live_leases(now);
    let (_, lease) = live
        .iter()
        .find(|(g, l)| l.lease_id == req.lease_id && g.lease["leaseId"] == req.lease_id.as_str())
        .ok_or_else(|| VaultError::no_lease("the lease is no longer live"))?;
    if !lease.has_scope(req.scope) {
        return Err(VaultError::no_lease("the lease does not grant this scope"));
    }
    if req.once_id.as_ref().is_some_and(|id| st.closed_once.contains_key(id)) {
        return Err(VaultError::forbidden("this one-time secret was closed"));
    }
    if let Some(expires) = req.once_expires_at {
        crate::once::check_expiry(expires, now.max(st.once_pruned_through))?;
    }
    // 2. The vault is in policy.vaults.
    if let Some(v) = &req.vault_id {
        if !lease.policy.vaults.iter().any(|x| x == v) {
            return Err(VaultError::forbidden("this vault is not in the lease policy"));
        }
    }
    // 3. The item's URLs match the origin (cards and identities fill anywhere).
    let ask_category = req
        .category
        .as_deref()
        .is_some_and(|c| lease.policy.ask_categories.iter().any(|a| item::category_code(a) == c));
    let ask_item = req.item_id.as_deref().is_some_and(|i| lease.policy.ask_items.iter().any(|a| a == i));
    match req.origin_match {
        OriginMatch::Mismatch => return Err(VaultError::forbidden("no open tab matches this item")),
        OriginMatch::Matched | OriginMatch::NoUrls | OriginMatch::NotApplicable => {}
    }
    // 4. Ask items need a valid approval for this requestId.
    if ask_item || ask_category || req.unbound {
        let need = || VaultError::new(crate::error::Code::ApprovalRequired, "this item needs approval on a device");
        let rid = req.request_id.as_deref().ok_or_else(need)?;
        if batch_requests.iter().any(|r| r == rid) {
            return Err(need());
        }
        let rec = st.approvals.get(rid).ok_or_else(need)?;
        let a: Approval = types::parse(&rec.approval, "approval").map_err(|_| need())?;
        let origin_ok = match (&req.origin, origin_of(&a.origin)) {
            (Some(o), Some(ao)) => origin_of(o).as_deref() == Some(ao.as_str()),
            _ => false,
        };
        if rec.seq < st.void_before
            || a.expires_at <= now
            || Some(&a.item_id) != req.item_id.as_ref()
            || Some(&a.item_hash) != req.item_hash.as_ref()
            || !origin_ok
        {
            return Err(need());
        }
    }
    Ok(())
}

pub fn use_state(req: &ReleaseReq) -> Value {
    let mut v = json!({"op": req.op, "leaseId": req.lease_id});
    if let Some(r) = &req.request_id {
        v["requestId"] = Value::String(r.clone());
    }
    v
}
