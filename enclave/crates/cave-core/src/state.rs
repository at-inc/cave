//! Per-user state, rebuilt only from the user's log (L3, L4). Each entry's `state` object is applied in seq order;
//! a checkpoint replaces everything before it (G6).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, VaultError};
use crate::types::{self, Approval, Lease, Reset, Revoke, DAY_MS, RECOVERY_LOCK_MS, RECOVERY_MAX_ATTEMPTS, RESET_WAIT_MS};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RevokeMark {
    pub seq: u64,
    pub base: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRec {
    pub seq: u64,
    /// Seq of the first grant of this lease chain instance. The profile key is bound to it (C1), so a chain id
    /// reused after a gap or a revoke gets a new key.
    pub chain_start: u64,
    pub lease: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRec {
    pub seq: u64,
    pub approval: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReset {
    pub reset_id: String,
    pub seq: u64,
    pub account_pub: String,
    pub log_pub: Option<String>,
    pub effective_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UseRec {
    pub at: u64,
    pub lease_id: String,
    /// The release's op. Checkpoints written before it was recorded have none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub op: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryRec {
    pub seq: u64,
    /// OPAQUE registration record (base64url).
    pub record: String,
    /// The device's envelope: R under the OPAQUE export key. Opaque to the enclave.
    pub envelope: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserState {
    pub head: u64,
    /// base64url SHA-256 of the head entry (the next entry's `prev`).
    pub head_hash: String,
    pub pinned: Option<String>,
    pub log_pub: Option<String>,
    pub latest_revoke: Option<RevokeMark>,
    pub max_revoke_base: Option<u64>,
    /// Grants and approvals written before this seq are cancelled (R2 email reset).
    pub void_before: u64,
    pub pending_reset: Option<PendingReset>,
    pub leases: BTreeMap<String, GrantRec>,
    pub approvals: BTreeMap<String, ApprovalRec>,
    pub uses: Vec<UseRec>,
    pub recovery: Option<RecoveryRec>,
    /// OPAQUE login starts since the last successful recovery.
    pub attempts: Vec<u64>,
    /// Login states handed out and not yet finished (hash of `loginId` → start time). A finish consumes one, so a
    /// replayed finish neither releases the envelope again nor resets the counter (F7).
    #[serde(default)]
    pub open_logins: BTreeMap<String, u64>,
    /// Approvals already used, kept until they expire so a re-submitted approval is refused (F8).
    #[serde(default)]
    pub consumed: BTreeMap<String, u64>,
    /// Every account key pinned before the current one. Only revokes (a protective action) may be signed by one,
    /// so a device left on an older key after a stalled rotation can still turn cloud access off.
    #[serde(default)]
    pub past_keys: Vec<String>,
    /// One-time secret ids a `closeOnce` entry closed (id → close time), kept a day and a minute after the close (K9).
    #[serde(default)]
    pub closed_once: BTreeMap<String, u64>,
    /// Latest possible expiry of an envelope whose closure has been pruned. Another replica's clock can lag.
    #[serde(default)]
    pub once_pruned_through: u64,
}

pub const GENESIS_PREV: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UseState {
    pub op: String,
    pub lease_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// For `recovery`: hash of the login state this finish consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// For `closeOnce`: the one-time secret ids this entry closes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<Vec<String>>,
}

impl UserState {
    pub fn empty() -> Self {
        Self { head_hash: crate::b64::encode(GENESIS_PREV), ..Default::default() }
    }

    /// The account key in force at `now`: a pending email reset takes over once its 7 days have passed (R2).
    pub fn account_key(&self, now: u64) -> Option<&str> {
        match &self.pending_reset {
            Some(r) if now >= r.effective_at => Some(&r.account_pub),
            _ => self.pinned.as_deref(),
        }
    }

    /// Keys a revoke may be signed by: the key in force and every key pinned before it.
    pub fn revoke_keys(&self, now: u64) -> Vec<String> {
        let mut keys: Vec<String> = self.account_key(now).map(str::to_string).into_iter().collect();
        if let Some(p) = &self.pinned {
            if !keys.contains(p) {
                keys.push(p.clone());
            }
        }
        for k in &self.past_keys {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
        keys
    }

    pub fn log_pub_at(&self, now: u64) -> Option<String> {
        match &self.pending_reset {
            Some(r) if now >= r.effective_at && r.log_pub.is_some() => r.log_pub.clone(),
            _ => self.log_pub.clone().or_else(|| self.newest_lease().map(|l| l.log_pub)),
        }
    }

    fn newest_lease(&self) -> Option<Lease> {
        self.leases.values().max_by_key(|g| g.seq).and_then(|g| types::parse::<Lease>(&g.lease, "lease").ok())
    }

    /// A revoke cancels every lease with `base ≤` its own base (ties: the revoke wins); a reset cancels every
    /// grant written before it.
    pub fn cancelled(&self, grant: &GrantRec, lease: &Lease) -> bool {
        grant.seq < self.void_before || self.max_revoke_base.is_some_and(|b| lease.base <= b)
    }

    /// Leases live at `now` by enclave time, newest first.
    pub fn live_leases(&self, now: u64) -> Vec<(GrantRec, Lease)> {
        let mut out: Vec<(GrantRec, Lease)> = self
            .leases
            .values()
            .filter_map(|g| types::parse::<Lease>(&g.lease, "lease").ok().map(|l| (g.clone(), l)))
            .filter(|(g, l)| l.not_after > now && !self.cancelled(g, l) && crate::epoch::usable(&l.epoch, now))
            .collect();
        out.sort_by(|a, b| b.0.seq.cmp(&a.0.seq));
        out
    }

    /// Password recovery lock: 10 starts without a success, then 24 h from the 10th.
    pub fn recovery_locked_until(&self) -> Option<u64> {
        if self.attempts.len() >= RECOVERY_MAX_ATTEMPTS {
            self.attempts.iter().max().map(|last| last + RECOVERY_LOCK_MS)
        } else {
            None
        }
    }

    /// Applies one log entry. `hash` is that entry's hash, `at` its enclave time.
    pub fn apply(&mut self, seq: u64, kind: &str, at: u64, hash: &str, state: &Value) -> Result<()> {
        if seq != self.head + 1 {
            return Err(VaultError::frozen("log entry out of order"));
        }
        let bad = || VaultError::frozen("log entry state is malformed");
        match kind {
            "checkpoint" => {
                let snapshot = state.get("snapshot").ok_or_else(bad)?;
                let mut snap: UserState = serde_json::from_value(snapshot.clone()).map_err(|_| bad())?;
                if snap.head != seq - 1 || snap.head_hash != self.head_hash {
                    return Err(VaultError::frozen("checkpoint does not match the log"));
                }
                // A predecessor cannot summarize closeOnce. Keep the closures replayed before its checkpoint (K9).
                if snapshot.get("closedOnce").is_none() {
                    snap.closed_once = std::mem::take(&mut self.closed_once);
                    snap.once_pruned_through = self.once_pruned_through;
                }
                *self = snap;
            }
            "pin" => {
                // A reset that already took effect is the key being rotated away from (F10).
                self.settle_reset(at);
                let next = state["accountPub"].as_str().ok_or_else(bad)?.to_string();
                if let Some(prev) = self.pinned.replace(next.clone()) {
                    if prev != next && !self.past_keys.contains(&prev) {
                        self.past_keys.push(prev);
                    }
                }
                if let Some(l) = state.get("logPub").and_then(Value::as_str) {
                    self.log_pub = Some(l.to_string());
                }
            }
            "grant" => {
                let lease = state.get("lease").cloned().ok_or_else(bad)?;
                let id = lease["leaseId"].as_str().ok_or_else(bad)?.to_string();
                let chain_start = state["chainStart"].as_u64().ok_or_else(bad)?;
                self.leases.insert(id, GrantRec { seq, chain_start, lease });
            }
            "revoke" => {
                let r: Revoke = serde_json::from_value(state["revoke"].clone()).map_err(|_| bad())?;
                self.latest_revoke = Some(RevokeMark { seq, base: r.base });
                self.max_revoke_base = Some(self.max_revoke_base.map_or(r.base, |b| b.max(r.base)));
            }
            "reset" => {
                let r: Reset = serde_json::from_value(state["reset"].clone()).map_err(|_| bad())?;
                match r.action.as_str() {
                    "request" => {
                        // Settle an earlier reset that already took effect before replacing it.
                        self.settle_reset(at);
                        self.void_before = seq;
                        self.approvals.clear();
                        self.pending_reset = Some(PendingReset {
                            reset_id: r.reset_id,
                            seq,
                            account_pub: r.account_pub.ok_or_else(bad)?,
                            log_pub: r.log_pub,
                            effective_at: at + RESET_WAIT_MS,
                        });
                    }
                    "cancel" => {
                        if self.pending_reset.as_ref().is_some_and(|p| p.reset_id == r.reset_id) {
                            self.pending_reset = None;
                        }
                    }
                    _ => return Err(bad()),
                }
            }
            "approval" => {
                let a: Approval = serde_json::from_value(state["approval"].clone()).map_err(|_| bad())?;
                self.approvals.insert(a.request_id.clone(), ApprovalRec { seq, approval: state["approval"].clone() });
            }
            "use" => {
                let uses: Vec<UseState> = serde_json::from_value(state["uses"].clone()).map_err(|_| bad())?;
                for u in uses {
                    if u.op == "closeOnce" {
                        for id in u.closed.unwrap_or_default() {
                            self.closed_once.insert(id, at);
                        }
                        continue;
                    }
                    if let Some(req) = &u.request_id {
                        if let Some(a) = self.approvals.remove(req) {
                            let exp = a.approval.get("expiresAt").and_then(Value::as_u64).unwrap_or(at + DAY_MS);
                            self.consumed.insert(req.clone(), exp);
                        }
                    }
                    if u.op == "recovery" {
                        if let Some(l) = &u.login {
                            if self.open_logins.remove(l).is_some() {
                                self.attempts.clear();
                            }
                        }
                    }
                    self.uses.push(UseRec { at, lease_id: u.lease_id, op: u.op });
                }
            }
            "recovery" if state.get("removed").and_then(Value::as_bool) == Some(true) => {
                self.recovery = None;
            }
            "recovery" => {
                self.recovery = Some(RecoveryRec {
                    seq,
                    record: state["record"].as_str().ok_or_else(bad)?.to_string(),
                    envelope: state.get("envelope").cloned().ok_or_else(bad)?,
                });
            }
            "attempt" => {
                self.attempts.push(at);
                if let Some(l) = state.get("login").and_then(Value::as_str) {
                    self.open_logins.insert(l.to_string(), at);
                }
            }
            _ => return Err(VaultError::frozen("unknown log entry type")),
        }
        self.head = seq;
        self.head_hash = hash.to_string();
        Ok(())
    }

    fn settle_reset(&mut self, now: u64) {
        if let Some(r) = self.pending_reset.take() {
            if now >= r.effective_at {
                if let Some(prev) = self.pinned.replace(r.account_pub.clone()) {
                    if prev != r.account_pub && !self.past_keys.contains(&prev) {
                        self.past_keys.push(prev);
                    }
                }
                if r.log_pub.is_some() {
                    self.log_pub = r.log_pub;
                }
            } else {
                self.pending_reset = Some(r);
            }
        }
    }

    /// The snapshot a checkpoint at `at` stores: only what can still matter (G6).
    pub fn snapshot(&self, at: u64) -> UserState {
        let mut s = self.clone();
        s.settle_reset(at);
        s.leases.retain(|_, g| {
            types::parse::<Lease>(&g.lease, "lease")
                .map(|l| l.not_after > at && !self.cancelled(g, &l))
                .unwrap_or(false)
        });
        s.approvals.retain(|_, a| a.seq >= s.void_before && a.approval["expiresAt"].as_u64().is_some_and(|e| e > at));
        s.uses.retain(|u| u.at + DAY_MS > at);
        s.attempts.retain(|t| t + RECOVERY_LOCK_MS > at);
        s.open_logins.retain(|_, t| *t + crate::opaque::LOGIN_STATE_TTL_MS > at);
        s.consumed.retain(|_, exp| *exp > at);
        s.closed_once.retain(|_, closed| {
            let cutoff = closed.saturating_add(crate::once::ONCE_CLOSED_KEEP_MS);
            if cutoff > at {
                return true;
            }
            s.once_pruned_through = s.once_pruned_through.max(cutoff);
            false
        });
        s
    }
}
