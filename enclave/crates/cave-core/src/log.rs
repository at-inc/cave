//! The per-user write-ahead log in S3 Object Lock (G1-G7).
//!
//! Reads use `ListObjectVersions` and the first version of every key; a delete marker, a second version, a gap, an
//! entry that does not verify or a failed read freezes the user (G4). Writes are conditional puts at `head + 1`
//! (G1); a failed put means another writer got there first, and the caller must reload and re-evaluate (G2).

use serde_json::{json, Value};

use crate::b64;
use crate::error::{Code, Result, VaultError};
use crate::jcs;
use crate::keys;
use crate::once::{ONCE_CLOSED_KEEP_MS, ONCE_ISSUE_SKEW_MS};
use crate::state::{UserState, GENESIS_PREV};
use crate::traits::{ObjectStore, PutOutcome};
use crate::types::{log_key, log_prefix, CHECKPOINT_EVERY};

pub const HPKE_INFO_STATE: &[u8] = b"aside.log.state.v1";

/// Keys the log needs: the enclave signing key (entry sigs) and the state key (enclave-readable `state`).
pub struct LogKeys<'a> {
    pub signing: &'a ed25519_dalek::SigningKey,
    pub state_secret: &'a [u8; 32],
    pub release: &'a str,
}

/// Why a read froze the user. Kept in memory until restart; never treated as "no entry".
fn frozen(reason: &str) -> VaultError {
    VaultError::frozen(format!("log tampering detected ({reason}); releases and grants are stopped for this user"))
}

fn seq_of(key: &str, prefix: &str) -> Option<u64> {
    let rest = key.strip_prefix(prefix)?;
    if rest.len() != 20 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// One stored entry, verified.
pub struct StoredEntry {
    pub seq: u64,
    pub value: Value,
    pub bytes: Vec<u8>,
    pub hash: String,
}

/// Lists the user's log and returns `(head, version id of every seq)`, freezing on any sign of tampering.
pub async fn list(store: &dyn ObjectStore, bucket: &str, user_id: &str) -> Result<(u64, Vec<String>)> {
    let prefix = log_prefix(user_id);
    let versions = store.list_versions(bucket, &prefix).await?;
    let mut by_seq: std::collections::BTreeMap<u64, Vec<&crate::traits::ObjectVersion>> = Default::default();
    for v in &versions {
        let seq = seq_of(&v.key, &prefix).ok_or_else(|| frozen("foreign key in the log prefix"))?;
        by_seq.entry(seq).or_default().push(v);
    }
    let mut ids = Vec::with_capacity(by_seq.len());
    for (i, (seq, vs)) in by_seq.iter().enumerate() {
        if *seq != i as u64 + 1 {
            return Err(frozen("gap in seq"));
        }
        if vs.iter().any(|v| v.is_delete_marker) {
            return Err(frozen("delete marker"));
        }
        if vs.len() != 1 {
            return Err(frozen("second version"));
        }
        ids.push(vs[0].version_id.clone());
    }
    Ok((ids.len() as u64, ids))
}

/// Reads and verifies one entry by version id. A missing or unreadable listed version freezes the user; a transport
/// failure is `Unavailable` (still no release: the caller has no state to act on).
pub async fn read_entry(
    store: &dyn ObjectStore,
    bucket: &str,
    user_id: &str,
    seq: u64,
    version_id: &str,
    verify: &ed25519_dalek::VerifyingKey,
) -> Result<StoredEntry> {
    let bytes = fetch(store, bucket, user_id, seq, version_id).await?;
    verify_entry(bytes, user_id, seq, verify)
}

async fn fetch(store: &dyn ObjectStore, bucket: &str, user_id: &str, seq: u64, version_id: &str) -> Result<Vec<u8>> {
    match store.get(bucket, &log_key(user_id, seq), Some(version_id)).await {
        Ok(Some(b)) => Ok(b),
        Ok(None) => Err(frozen("listed entry cannot be read")),
        Err(e) if e.code == Code::Unavailable => Err(e),
        Err(_) => Err(frozen("listed entry cannot be read")),
    }
}

/// Fetches listed versions concurrently (at most 16 in flight), in seq order.
pub async fn fetch_all(
    store: &std::sync::Arc<dyn ObjectStore>,
    bucket: &str,
    user_id: &str,
    wanted: &[(u64, String)],
) -> Result<Vec<Vec<u8>>> {
    let mut out: Vec<Option<Vec<u8>>> = vec![None; wanted.len()];
    for chunk in wanted.chunks(16).enumerate() {
        let (ci, chunk) = chunk;
        let mut set = tokio::task::JoinSet::new();
        for (i, (seq, vid)) in chunk.iter().enumerate() {
            let (store, bucket, user, vid, seq) = (store.clone(), bucket.to_string(), user_id.to_string(), vid.clone(), *seq);
            set.spawn(async move { (ci * 16 + i, fetch(&*store, &bucket, &user, seq, &vid).await) });
        }
        while let Some(r) = set.join_next().await {
            let (i, bytes) = r.map_err(|_| VaultError::internal("log fetch task"))?;
            out[i] = Some(bytes?);
        }
    }
    Ok(out.into_iter().map(|b| b.expect("fetched")).collect())
}

/// Checks one stored entry's bytes: seq and user, enclave signature, canonical form, checkpoint placement.
pub fn verify_entry(bytes: Vec<u8>, user_id: &str, seq: u64, verify: &ed25519_dalek::VerifyingKey) -> Result<StoredEntry> {
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| frozen("entry is not JSON"))?;
    if value.get("seq").and_then(Value::as_u64) != Some(seq) || value.get("userId").and_then(Value::as_str) != Some(user_id) {
        return Err(frozen("entry seq does not match its key"));
    }
    keys::verify_json(&value, "sig", &["sig"], verify).map_err(|_| frozen("entry signature"))?;
    let canonical = jcs::to_vec(&value).map_err(|_| frozen("entry is not canonical"))?;
    if canonical != bytes {
        return Err(frozen("entry is not canonical"));
    }
    let kind = value["type"].as_str().unwrap_or("");
    if (seq % CHECKPOINT_EVERY == 0) != (kind == "checkpoint") {
        return Err(frozen("checkpoint placement"));
    }
    Ok(StoredEntry { seq, hash: b64::encode(keys::sha256(&bytes)), value, bytes })
}

/// Opens an entry's enclave-readable state.
pub fn open_state(entry: &Value, state_secret: &[u8; 32]) -> Result<Value> {
    let Some(sealed) = entry.get("state").and_then(Value::as_str) else { return Ok(json!({})) };
    let plain = keys::hpke_open(state_secret, HPKE_INFO_STATE, &[], &b64::decode(sealed)?)
        .map_err(|_| frozen("entry state does not open"))?;
    serde_json::from_slice(&plain).map_err(|_| frozen("entry state is not JSON"))
}

/// Cold load (spec §5 State.2): list everything, then replay from the latest checkpoint that tells which one-time secrets
/// are closed. One written by a release without `closeOnce` does not, so the entries before it are replayed too (K9),
/// back to a checkpoint so old that every secret closed before it has expired. `now` is the enclave clock.
pub async fn load(store: &std::sync::Arc<dyn ObjectStore>, bucket: &str, user_id: &str, keys: &LogKeys<'_>, now: u64) -> Result<UserState> {
    let (head, ids) = list(&**store, bucket, user_id).await?;
    let verify = keys.signing.verifying_key();
    let mut state = UserState::empty();
    let (mut start, mut end) = (if head >= CHECKPOINT_EVERY { head / CHECKPOINT_EVERY * CHECKPOINT_EVERY } else { 1 }, head);
    let mut fetched: Vec<Vec<u8>> = Vec::new();
    loop {
        let wanted: Vec<(u64, String)> = (start..=end).map(|seq| (seq, ids[seq as usize - 1].clone())).collect();
        let mut older = fetch_all(store, bucket, user_id, &wanted).await?;
        older.append(&mut fetched);
        fetched = older;
        if start == 1 {
            break;
        }
        let checkpoint = verify_entry(fetched[0].clone(), user_id, start, &verify)?;
        if open_state(&checkpoint.value, keys.state_secret)?["snapshot"].get("closedOnce").is_some() {
            break;
        }
        // An earlier entry's time may be a little later than this one's: replicas' clocks differ.
        let expired = checkpoint.value["at"].as_u64().unwrap_or(u64::MAX).saturating_add(ONCE_CLOSED_KEEP_MS + ONCE_ISSUE_SKEW_MS);
        if expired <= now {
            // The next checkpoint repeats this, for a replica whose clock is behind ours.
            state.once_pruned_through = expired;
            break;
        }
        (start, end) = ((start - CHECKPOINT_EVERY).max(1), start - 1);
    }
    for (seq, bytes) in (start..).zip(fetched) {
        let entry = verify_entry(bytes, user_id, seq, &verify)?;
        let prev = entry.value["prev"].as_str().unwrap_or("");
        if seq == start {
            if start == 1 && b64::decode(prev).ok().as_deref() != Some(&GENESIS_PREV[..]) {
                return Err(frozen("genesis prev"));
            }
            state.head = seq - 1;
            state.head_hash = prev.to_string();
        } else if prev != state.head_hash {
            return Err(frozen("hash chain"));
        }
        let st = open_state(&entry.value, keys.state_secret)?;
        let kind = entry.value["type"].as_str().unwrap_or("").to_string();
        let at = entry.value["at"].as_u64().unwrap_or(0);
        state.apply(seq, &kind, at, &entry.hash, &st)?;
    }
    Ok(state)
}

/// An entry ready to be written: its bytes and hash.
pub struct NewEntry {
    pub seq: u64,
    pub kind: String,
    pub at: u64,
    pub bytes: Vec<u8>,
    pub hash: String,
    pub state: Value,
}

/// Builds entry `head + 1`. `body` is sealed to the user's log key (G5); `state` to the enclave state key.
#[allow(clippy::too_many_arguments)]
pub fn build(
    user_id: &str,
    prev_state: &UserState,
    kind: &str,
    at: u64,
    body: &Value,
    state: Value,
    log_pub: &[u8; 32],
    keys: &LogKeys<'_>,
    pin_header: Option<&Value>,
) -> Result<NewEntry> {
    let seq = prev_state.head + 1;
    let sealed_body = keys::hpke_seal(log_pub, keys::HPKE_INFO_LOG, &[], &jcs::to_vec(body)?)?;
    let state_pub = keys::x25519_public(keys.state_secret);
    let sealed_state = keys::hpke_seal(&state_pub, HPKE_INFO_STATE, &[], &jcs::to_vec(&state)?)?;
    let mut entry = json!({
        "userId": user_id,
        "seq": seq,
        "prev": prev_state.head_hash,
        "type": kind,
        "at": at,
        "release": keys.release,
        "body": b64::encode(sealed_body),
        "state": b64::encode(sealed_state),
    });
    // Pin entries carry the public `pin` header ({via:'pin', pin} or {via:'reset', …}) so a device on the previous
    // root can follow a rotation without opening the body (sealed to the new log key).
    if let Some(p) = pin_header {
        entry["pin"] = p.clone();
    }
    keys::sign_json(&mut entry, keys.signing)?;
    let bytes = jcs::to_vec(&entry)?;
    Ok(NewEntry { seq, kind: kind.into(), at, hash: b64::encode(keys::sha256(&bytes)), bytes, state })
}

/// Checkpoint body for devices (core lane format) and the enclave snapshot.
pub fn checkpoint_parts(state: &UserState, at: u64) -> (Value, Value) {
    let snap = state.snapshot(at);
    let live: Vec<&String> = snap.leases.keys().collect();
    let body = json!({
        "liveLeases": live,
        "pinnedKey": snap.pinned,
        "latestRevoke": snap.latest_revoke,
        "headHash": state.head_hash,
    });
    (body, json!({ "snapshot": snap }))
}

/// Conditional put of one entry (G1). `Ok(false)`: the seq is taken, reload and re-evaluate (G2).
pub async fn put(store: &dyn ObjectStore, bucket: &str, user_id: &str, entry: &NewEntry) -> Result<bool> {
    match store.put_if_absent(bucket, &log_key(user_id, entry.seq), entry.bytes.clone()).await? {
        PutOutcome::Created => Ok(true),
        PutOutcome::Exists => Ok(false),
    }
}

/// Enclave-signed receipt `{kind:"receipt", userId, seq, entryHash, type, subject, sig}`, sig over JCS without sig;
/// `subject` = SHA-256(JCS(the signed object the entry confirms)).
pub fn receipt(user_id: &str, seq: u64, entry_hash: &str, kind: &str, subject: &Value, signing: &ed25519_dalek::SigningKey) -> Result<Value> {
    let mut r = json!({
        "kind": "receipt",
        "userId": user_id,
        "seq": seq,
        "entryHash": entry_hash,
        "type": kind,
        "subject": b64::encode(keys::sha256(&jcs::to_vec(subject)?)),
    });
    keys::sign_json(&mut r, signing)?;
    Ok(r)
}
