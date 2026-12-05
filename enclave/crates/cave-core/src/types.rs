//! Wire formats (spec §4). Signed messages are verified over the JSON value as received, so unknown fields are
//! covered by the signature; the typed structs below are read from that value afterwards.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, VaultError};

pub const DAY_MS: u64 = 86_400_000;
/// L1: `notAfter ≤ issuedAt + 7 d`.
pub const MAX_LEASE_MS: u64 = 7 * DAY_MS;
/// Lease `issuedAt` must equal a challenge `at` that is at most this old.
pub const CHALLENGE_TTL_MS: u64 = 5 * 60_000;
/// R2: an email reset takes effect after 7 days unless the old key cancels it.
pub const RESET_WAIT_MS: u64 = 7 * DAY_MS;
pub const CHECKPOINT_EVERY: u64 = 64;
pub const GROUP_COMMIT_MAX: usize = 32;
pub const RECOVERY_MAX_ATTEMPTS: usize = 10;
pub const RECOVERY_LOCK_MS: u64 = DAY_MS;

pub fn parse<T: for<'de> Deserialize<'de>>(value: &Value, what: &str) -> Result<T> {
    serde_json::from_value(value.clone()).map_err(|e| VaultError::invalid(format!("bad {what}: {e}")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochPub {
    pub id: String,
    #[serde(rename = "pub")]
    pub public: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    #[serde(default)]
    pub vaults: Vec<String>,
    #[serde(default)]
    pub ask_items: Vec<String>,
    #[serde(default)]
    pub ask_categories: Vec<String>,
    pub max_releases_per_hour: u64,
    pub max_releases_per_day: u64,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    pub v: u32,
    pub kind: String,
    pub user_id: String,
    pub pwm_account_id: String,
    pub lease_id: String,
    pub device_id: String,
    pub base: u64,
    pub nonce: String,
    pub issued_at: u64,
    pub not_after: u64,
    pub epoch: String,
    pub chain: String,
    pub policy: Policy,
    pub log_pub: String,
    pub sealed: String,
    pub sig: String,
}

impl Lease {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.policy.scopes.iter().any(|s| s == scope)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revoke {
    pub v: u32,
    pub kind: String,
    pub user_id: String,
    pub base: u64,
    pub scope: String,
    pub at: u64,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    pub v: u32,
    pub kind: String,
    pub user_id: String,
    pub request_id: String,
    pub item_id: String,
    /// `approvalItemHash` of the exact item envelope approved.
    pub item_hash: String,
    pub origin: String,
    pub expires_at: u64,
    pub sig: String,
}

/// First pin, or a rotation (`prevSig` by the pinned key over the same JCS).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pin {
    pub v: u32,
    pub kind: String,
    pub user_id: String,
    pub account_pub: String,
    pub at: u64,
    pub nonce: String,
    pub sig: String,
    #[serde(default)]
    pub prev_sig: Option<String>,
    /// The user's log public key, so the pin entry's body can be sealed before any lease exists.
    #[serde(default)]
    pub log_pub: Option<String>,
}

/// R2 reset. `request`: by email step-up, carrying the new account key and signed by it (the API vouches for the
/// email step-up; the enclave does not trust that, so the reset voids every earlier grant and approval and waits 7
/// days). `cancel`: signed by the pinned key, cancels a pending request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reset {
    pub v: u32,
    pub kind: String,
    pub action: String,
    pub user_id: String,
    pub reset_id: String,
    #[serde(default)]
    pub account_pub: Option<String>,
    #[serde(default)]
    pub log_pub: Option<String>,
    pub at: u64,
    pub nonce: String,
    #[serde(default)]
    pub email_proof: Option<String>,
    pub sig: String,
}

/// Log entry (spec §4). `state` is what a cold enclave needs to rebuild the user's state; it holds only material
/// that is already protected (leases with their sealed secrets, signed revokes and approvals, OPAQUE records) and
/// never a release's details, which go only in `body` (sealed to the user's log key, G5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub prev: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub at: u64,
    pub release: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<Value>,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub seq: u64,
    pub entry_hash: String,
    pub sig: String,
}

pub fn log_key(user_id: &str, seq: u64) -> String {
    format!("v1/{user_id}/{seq:020}")
}

pub fn log_prefix(user_id: &str) -> String {
    format!("v1/{user_id}/")
}

/// User ids become S3 key segments: restrict them to a safe alphabet.
pub fn check_user_id(user_id: &str) -> Result<()> {
    if user_id.is_empty()
        || user_id.len() > 128
        || !user_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VaultError::invalid("bad userId"));
    }
    Ok(())
}
