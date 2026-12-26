//! The verification algorithm (FORMAT.md §7.3 to §7.7).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::{parse_der_signature, parse_pem_public_key, sha256, signing_digest, PublicKey};
use crate::encoding::{base64_decode, hex_decode_array, hex_encode};
use crate::json::{parse, parse_canonical, Value};
use crate::metadata::{
    arr_field, as_obj, field, obj_field, parse_root, parse_statement, parse_targets, str_field, u64_field, HolderRef,
    Object, Role, Root, Statement,
};
use crate::transparency::{leaf_hash, verify_checkpoint_with_logs, verify_inclusion, TrustedLogs};
use crate::Error;

/// Payload type of root and targets metadata envelopes.
pub const TUF_PAYLOAD_TYPE: &str = "application/vnd.tuf+json";
/// Payload type of release statement envelopes.
pub const RELEASE_PAYLOAD_TYPE: &str = "application/vnd.shipside.release.v1+json";
/// `mediaType` of a bundle.
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.shipside.bundle.v1+json";
/// Largest bundle accepted, in bytes (8 MiB).
pub const MAX_BUNDLE_SIZE: usize = 8 * 1024 * 1024;
/// Largest decoded payload accepted, in bytes (1 MiB).
pub const MAX_PAYLOAD_SIZE: usize = 1024 * 1024;

/// What a verifier remembers between verifications (FORMAT.md §7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct State {
    /// Highest root version accepted before; 0 if none.
    pub root_version: u64,
    /// Highest targets version accepted before; 0 if none.
    pub targets_version: u64,
    /// Lowest acceptable sequence for this product and channel; 0 if none.
    pub floor: u64,
}

/// Inputs to [`verify_bundle`] besides the bundle (FORMAT.md §7.2).
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    /// Payload bytes of a root document trusted without signature checks
    /// (compiled in, or [`Verified::root_payload`] of an earlier success).
    pub trusted_root: &'a [u8],
    /// The stored state.
    pub state: State,
    /// Current Unix time in seconds, from a trusted clock.
    pub now: u64,
    /// Product id the caller is installing.
    pub product: &'a str,
    /// Channel id the caller is installing.
    pub channel: &'a str,
}

/// A successfully verified release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The release id: the signing digest of the release envelope.
    pub release_id: [u8; 32],
    /// The parsed statement.
    pub statement: Statement,
    /// The statement payload bytes (canonical).
    pub statement_payload: Vec<u8>,
    /// Payload bytes of the newest root; store it as the next trusted root.
    pub root_payload: Vec<u8>,
    /// The state to persist after installing.
    pub new_state: State,
}

/// An opened envelope (FORMAT.md §7.4).
struct Opened<'a> {
    payload: Vec<u8>,
    value: Value,
    digest: [u8; 32],
    signatures: Vec<(&'a str, &'a str)>,
    rekor: &'a Object,
}

fn open<'a>(envelope: &'a Value, expected_type: &str) -> Result<Opened<'a>, Error> {
    let o = as_obj(envelope)?;
    let payload_type = str_field(o, "payloadType")?;
    let payload_b64 = str_field(o, "payload")?;
    let sig_values = arr_field(o, "signatures")?;
    if !(1..=16).contains(&sig_values.len()) {
        return Err(Error::Schema);
    }
    let mut signatures = Vec::with_capacity(sig_values.len());
    for sv in sig_values {
        let so = as_obj(sv)?;
        signatures.push((str_field(so, "keyid")?, str_field(so, "sig")?));
    }
    let rekor = obj_field(o, "rekor")?;
    if payload_type != expected_type {
        return Err(Error::PayloadType);
    }
    let payload = base64_decode(payload_b64).ok_or(Error::Schema)?;
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(Error::Parse);
    }
    let value = parse_canonical(&payload)?;
    let digest = signing_digest(payload_type.as_bytes(), &payload);
    Ok(Opened { payload, value, digest, signatures, rekor })
}

fn signature_verifies(sig: &str, key: &PublicKey, digest: &[u8; 32]) -> bool {
    base64_decode(sig).and_then(|der| parse_der_signature(&der)).is_some_and(|s| key.verify(digest, &s))
}

/// The result of threshold counting (FORMAT.md §3).
struct Count {
    /// Key ids of the role that signed: some signature names the id and verifies.
    signed_ids: Vec<String>,
    /// The counted keys (signed role keys, distinct points), for Rekor.
    keys: Vec<PublicKey>,
    /// Number of distinct holders of the signed keys.
    holders: u64,
}

/// Threshold counting (FORMAT.md §3, §3.1): a role key signed when some
/// signature naming its key id verifies; the count is the number of distinct
/// holders (resolved by point under `holders_root`) of the signed keys.
fn count(
    signatures: &[(&str, &str)],
    role: &Role,
    keys: &BTreeMap<String, PublicKey>,
    holders_root: &Root,
    digest: &[u8; 32],
) -> Count {
    let mut signed_ids = Vec::new();
    let mut counted: Vec<PublicKey> = Vec::new();
    for keyid in &role.keyids {
        let Some(key) = keys.get(keyid) else { continue };
        let signed = signatures
            .iter()
            .any(|(sig_keyid, sig)| *sig_keyid == keyid.as_str() && signature_verifies(sig, key, digest));
        if signed {
            signed_ids.push(keyid.clone());
            if !counted.contains(key) {
                counted.push(key.clone());
            }
        }
    }
    let mut holders: Vec<HolderRef<'_>> = Vec::new();
    for key in &counted {
        // A point without a holder under a registry is refused by the schema
        // checks before counting; if one slipped through it would not count.
        if let Some(h) = holders_root.holder_of(key.point()) {
            if !holders.contains(&h) {
                holders.push(h);
            }
        }
    }
    Count { signed_ids, holders: holders.len() as u64, keys: counted }
}

fn meets(count: &Count, role: &Role) -> bool {
    count.holders >= role.threshold
}

/// What the verifier remembers about holders across every root it walks,
/// starting from the trusted root (§7.3 step 2.5, "History").
#[derive(Default)]
struct History {
    /// The holder id each point has been under.
    points: Vec<([u8; 65], String)>,
    /// Every holder id that has existed.
    ids: Vec<String>,
}

fn record_history(history: &mut History, root: &Root) {
    for h in root.holders.iter().flatten() {
        for pt in &h.points {
            if !history.points.iter().any(|(p, _)| p == pt) {
                history.points.push((*pt, h.id.clone()));
            }
        }
        if !history.ids.contains(&h.id) {
            history.ids.push(h.id.clone());
        }
    }
}

/// The holder rules of §7.3 step 2.5 for a new root `p` replacing `r`.
fn check_holder_rules(
    signatures: &[(&str, &str)],
    digest: &[u8; 32],
    r: &Root,
    p: &Root,
    history: &History,
) -> Result<(), Error> {
    let Some(p_holders) = &p.holders else {
        // Once a root has a registry, every later root has one (Appendix B.19).
        return if r.holders.is_some() { Err(Error::Holders) } else { Ok(()) };
    };
    // Points with a valid signature on the envelope: the signature names a
    // key id of the point in R.keys or P.keys and verifies.
    let mut valid: Vec<[u8; 65]> = Vec::new();
    for (sig_keyid, sig) in signatures {
        for keys in [&r.keys, &p.keys] {
            if let Some(key) = keys.get(*sig_keyid) {
                if !valid.contains(key.point()) && signature_verifies(sig, key, digest) {
                    valid.push(*key.point());
                }
            }
        }
    }
    // Proof of possession for every new point.
    for key in p.keys.values() {
        if !r.has_point(key.point()) && !valid.contains(key.point()) {
            return Err(Error::Holders);
        }
    }
    // History: a point is only ever under one holder id, and a holder id
    // that existed and was removed never reappears.
    for h in p_holders {
        for pt in &h.points {
            if history.points.iter().any(|(q, id)| q == pt && *id != h.id) {
                return Err(Error::Holders);
            }
        }
        let in_r = r.holders.iter().flatten().any(|o| o.id == h.id);
        if !in_r && history.ids.contains(&h.id) {
            return Err(Error::Holders);
        }
    }
    let Some(r_holders) = &r.holders else {
        // The first root with holders names the existing signers without
        // changing who they are: every point of R stays, no holder groups two
        // points of R, every point of R signs. Holders of only new points
        // are new signers; recovery does not apply.
        for key in r.keys.values() {
            if !p.has_point(key.point()) || !valid.contains(key.point()) {
                return Err(Error::Holders);
            }
        }
        for h in p_holders {
            if h.points.iter().filter(|pt| r.has_point(pt)).count() > 1 {
                return Err(Error::Holders);
            }
        }
        return Ok(());
    };
    // No moves.
    for key in p.keys.values() {
        if let (Some(old), Some(new)) = (r.registered_holder(key.point()), p.registered_holder(key.point())) {
            if old.id != new.id {
                return Err(Error::Holders);
            }
        }
    }
    // No renames: removing a holder of R and adding a new one in one version.
    let removed = r_holders.iter().any(|o| !p_holders.iter().any(|h| h.id == o.id));
    let added = p_holders.iter().any(|h| !r_holders.iter().any(|o| o.id == h.id));
    if removed && added {
        return Err(Error::Holders);
    }
    for h in p_holders {
        let Some(old) = r_holders.iter().find(|o| o.id == h.id) else { continue };
        // rootOnly is permanent (Appendix B.20).
        if old.root_only && !h.root_only {
            return Err(Error::Holders);
        }
        if h.points.iter().all(|pt| old.points.contains(pt)) {
            continue; // unchanged, or only losing keys
        }
        // Holder consent, or a fresh recovery marker with disjoint keys.
        let consent = old.points.iter().any(|pt| valid.contains(pt));
        let recovered = h.recovery && !old.recovery && h.points.iter().all(|pt| !old.points.contains(pt));
        if !consent && !recovered {
            return Err(Error::Holders);
        }
    }
    Ok(())
}

/// Check a Rekor proof (FORMAT.md §7.5).
fn check_rekor(rekor: &Object, digest: &[u8; 32], counted: &[PublicKey], logs: &TrustedLogs) -> Result<(), Error> {
    // 1. Schema.
    u64_field(rekor, "logIndex")?;
    let leaf_index = u64_field(rekor, "leafIndex")?;
    let tree_size = u64_field(rekor, "treeSize")?;
    let root_hash: [u8; 32] = hex_decode_array(str_field(rekor, "rootHash")?).ok_or(Error::Schema)?;
    let hash_values = arr_field(rekor, "hashes")?;
    if hash_values.len() > 64 {
        return Err(Error::Schema);
    }
    let mut hashes = Vec::with_capacity(hash_values.len());
    for h in hash_values {
        let h: [u8; 32] = hex_decode_array(h.as_str().ok_or(Error::Schema)?).ok_or(Error::Schema)?;
        hashes.push(h);
    }
    let body = base64_decode(str_field(rekor, "body")?).ok_or(Error::Schema)?;
    let checkpoint = base64_decode(str_field(rekor, "checkpoint")?).ok_or(Error::Schema)?;

    // 2. The entry is for the digest.
    let entry = parse(&body).map_err(|_| Error::RekorEntry)?;
    let entry_for = || -> Option<bool> {
        let e = entry.as_object()?;
        let hash = e.get("spec")?.get("data")?.get("hash")?;
        Some(
            e.get("kind")?.as_str()? == "hashedrekord"
                && e.get("apiVersion")?.as_str()? == "0.0.1"
                && hash.get("algorithm")?.as_str()? == "sha256"
                && hash.get("value")?.as_str()? == hex_encode(digest),
        )
    };
    if entry_for() != Some(true) {
        return Err(Error::RekorEntry);
    }

    // 3. The entry is under a counted key, with a valid signature by it.
    let entry_under = || -> Option<bool> {
        let sig = entry.get("spec")?.get("signature")?;
        let pem = base64_decode(sig.get("publicKey")?.get("content")?.as_str()?)?;
        let key = parse_pem_public_key(&pem)?;
        let der = base64_decode(sig.get("content")?.as_str()?)?;
        Some(counted.contains(&key) && key.verify_der(digest, &der))
    };
    if entry_under() != Some(true) {
        return Err(Error::RekorSigner);
    }

    // 4. Inclusion.
    if !verify_inclusion(&leaf_hash(&body), leaf_index, tree_size, &hashes, &root_hash) {
        return Err(Error::RekorInclusion);
    }

    // 5. Checkpoint.
    if !verify_checkpoint_with_logs(&checkpoint, &logs.exact, &logs.rekor_v1, tree_size, &root_hash) {
        return Err(Error::RekorCheckpoint);
    }
    Ok(())
}

/// Verify a bundle (FORMAT.md §7.3). On success returns the release, the
/// newest root payload and the new state; persist the state only after
/// installing. On failure returns the code of the first failing check.
pub fn verify_bundle(bundle: &[u8], inputs: &Inputs) -> Result<Verified, Error> {
    // 1. Parse.
    if bundle.len() > MAX_BUNDLE_SIZE {
        return Err(Error::Parse);
    }
    let b = parse(bundle).map_err(|_| Error::Parse)?;
    let bo = as_obj(&b)?;
    if str_field(bo, "mediaType")? != BUNDLE_MEDIA_TYPE {
        return Err(Error::Schema);
    }
    let roots = arr_field(bo, "root")?;
    if roots.len() > 64 {
        return Err(Error::Schema);
    }
    let targets_env = field(bo, "targets")?;
    let release_env = field(bo, "release")?;
    as_obj(targets_env)?;
    as_obj(release_env)?;

    if inputs.trusted_root.len() > MAX_PAYLOAD_SIZE {
        return Err(Error::Parse);
    }
    let mut r: Root = parse_root(&parse_canonical(inputs.trusted_root)?)?;
    let mut history = History::default();
    record_history(&mut history, &r);
    let mut root_payload: Vec<u8> = inputs.trusted_root.to_vec();

    // 2. Root chain.
    for e in roots {
        let opened = open(e, TUF_PAYLOAD_TYPE)?;
        let p = parse_root(&opened.value)?;
        if p.version <= r.version {
            continue;
        }
        if Some(p.version) != r.version.checked_add(1) {
            return Err(Error::RootVersion);
        }
        let old = count(&opened.signatures, &r.root, &r.keys, &r, &opened.digest);
        let new = count(&opened.signatures, &p.root, &p.keys, &p, &opened.digest);
        if !meets(&old, &r.root) || !meets(&new, &p.root) {
            return Err(Error::RootSignatures);
        }
        check_holder_rules(&opened.signatures, &opened.digest, &r, &p, &history)?;
        // The log entry must be under a key counted by the old root, so that a
        // monitor watching the old keys sees the rotation (§7.3 step 2.6).
        check_rekor(opened.rekor, &opened.digest, &old.keys, &r.logs)?;
        record_history(&mut history, &p);
        r = p;
        root_payload = opened.payload;
    }
    if inputs.now >= r.expires {
        return Err(Error::RootExpired);
    }
    if r.version < inputs.state.root_version {
        return Err(Error::RootRollback);
    }

    // 3. Targets.
    let opened = open(targets_env, TUF_PAYLOAD_TYPE)?;
    let t = parse_targets(&opened.value)?;
    t.check_registered(&r)?;
    let counted = count(&opened.signatures, &r.targets, &r.keys, &r, &opened.digest);
    if !meets(&counted, &r.targets) {
        return Err(Error::TargetsSignatures);
    }
    check_rekor(opened.rekor, &opened.digest, &counted.keys, &r.logs)?;
    if inputs.now >= t.expires {
        return Err(Error::TargetsExpired);
    }
    if t.version < inputs.state.targets_version {
        return Err(Error::TargetsRollback);
    }

    // 4. Release.
    let opened = open(release_env, RELEASE_PAYLOAD_TYPE)?;
    let s = parse_statement(&opened.value)?;
    if s.product != inputs.product {
        return Err(Error::Product);
    }
    if s.channel != inputs.channel {
        return Err(Error::Channel);
    }
    let delegation = t.delegation_for(&s.product).ok_or(Error::NoDelegation)?;
    let counted = count(&opened.signatures, &delegation.role, &t.keys, &r, &opened.digest);
    let full_review_ok = !delegation.full_review_channels.contains(&s.channel)
        || counted.signed_ids.iter().any(|kid| t.full_review.contains(kid));
    if !meets(&counted, &delegation.role) || !full_review_ok {
        return Err(Error::ReleaseSignatures);
    }
    check_rekor(opened.rekor, &opened.digest, &counted.keys, &r.logs)?;
    if !t.builder_approved(&s.builder.id, &s.product) {
        return Err(Error::Builder);
    }
    if s.sequence < inputs.state.floor {
        return Err(Error::Floor);
    }

    // 5. Success.
    let new_state =
        State { root_version: r.version, targets_version: t.version, floor: inputs.state.floor.max(s.floor) };
    Ok(Verified { release_id: opened.digest, statement: s, statement_payload: opened.payload, root_payload, new_state })
}

/// Check an artifact against a verified statement (FORMAT.md §7.7): it must
/// be listed under `name` with this byte length and SHA-256.
pub fn verify_artifact(statement: &Statement, name: &str, bytes: &[u8]) -> Result<(), Error> {
    verify_artifact_digest(statement, name, bytes.len() as u64, &sha256(bytes))
}

/// Like [`verify_artifact`], for a caller that hashed the file itself
/// (for example while streaming it).
pub fn verify_artifact_digest(statement: &Statement, name: &str, size: u64, sha256: &[u8; 32]) -> Result<(), Error> {
    match statement.artifacts.iter().find(|a| a.name == name) {
        Some(a) if a.size == size && a.sha256 == *sha256 => Ok(()),
        _ => Err(Error::Artifact),
    }
}

/// Parse and check a release statement payload on its own: canonical
/// Shipside JSON (`E_PARSE`, `E_NONCANONICAL`) matching FORMAT.md §6
/// (`E_SCHEMA`). This does not verify signatures; use it only on payload
/// bytes that came out of [`verify_bundle`] or for tooling.
pub fn parse_statement_payload(payload: &[u8]) -> Result<Statement, Error> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(Error::Parse);
    }
    parse_statement(&parse_canonical(payload)?)
}
