//! Typed views of root and targets metadata (FORMAT.md §5) and the release
//! statement (FORMAT.md §6), each checked strictly against its schema.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::{key_id, PublicKey};
use crate::encoding::{hex_decode, hex_decode_array, is_artifact_name, is_id, parse_timestamp};
use crate::json::{canonicalize, Value};
use crate::transparency::{Log, TrustedLogs, REKOR_V1};
use crate::Error;

pub(crate) type Object = BTreeMap<String, Value>;

pub(crate) fn as_obj(v: &Value) -> Result<&Object, Error> {
    v.as_object().ok_or(Error::Schema)
}

pub(crate) fn field<'a>(o: &'a Object, k: &str) -> Result<&'a Value, Error> {
    o.get(k).ok_or(Error::Schema)
}

pub(crate) fn obj_field<'a>(o: &'a Object, k: &str) -> Result<&'a Object, Error> {
    as_obj(field(o, k)?)
}

pub(crate) fn str_field<'a>(o: &'a Object, k: &str) -> Result<&'a str, Error> {
    field(o, k)?.as_str().ok_or(Error::Schema)
}

pub(crate) fn u64_field(o: &Object, k: &str) -> Result<u64, Error> {
    field(o, k)?.as_u64().ok_or(Error::Schema)
}

pub(crate) fn arr_field<'a>(o: &'a Object, k: &str) -> Result<&'a [Value], Error> {
    field(o, k)?.as_array().ok_or(Error::Schema)
}

fn bool_field(o: &Object, k: &str) -> Result<bool, Error> {
    field(o, k)?.as_bool().ok_or(Error::Schema)
}

fn len_in(len: usize, min: usize, max: usize) -> Result<(), Error> {
    if (min..=max).contains(&len) {
        Ok(())
    } else {
        Err(Error::Schema)
    }
}

fn only_members(o: &Object, allowed: &[&str]) -> Result<(), Error> {
    if o.keys().all(|k| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(Error::Schema)
    }
}

fn timestamp_field(o: &Object, k: &str) -> Result<u64, Error> {
    parse_timestamp(str_field(o, k)?).ok_or(Error::Schema)
}

fn hex32(v: &Value) -> Result<[u8; 32], Error> {
    hex_decode_array(v.as_str().ok_or(Error::Schema)?).ok_or(Error::Schema)
}

/// Parse a 130-hex uncompressed P-256 point.
pub(crate) fn point_hex(s: &str) -> Result<PublicKey, Error> {
    if s.len() != 130 {
        return Err(Error::Schema);
    }
    let bytes = hex_decode(s).ok_or(Error::Schema)?;
    PublicKey::from_point(&bytes).ok_or(Error::Schema)
}

/// Check a key object (FORMAT.md §3). Returns its public key and whether it
/// carries `"x-shipside-review": "full"` (§3.1).
fn parse_key(v: &Value) -> Result<(PublicKey, bool), Error> {
    let o = as_obj(v)?;
    if str_field(o, "keytype")? != "ecdsa" || str_field(o, "scheme")? != "ecdsa-sha2-nistp256" {
        return Err(Error::Schema);
    }
    let key = point_hex(str_field(obj_field(o, "keyval")?, "public")?)?;
    if let Some(hw) = o.get("x-shipside-hardware") {
        match hw.as_str() {
            Some("yubikey-piv" | "secure-enclave" | "dev") => {}
            _ => return Err(Error::Schema),
        }
    }
    let full_review = match o.get("x-shipside-review") {
        None => false,
        Some(r) if r.as_str() == Some("full") => true,
        Some(_) => return Err(Error::Schema),
    };
    Ok((key, full_review))
}

/// A key map: key id to public key. `ids_ok` is false if some id is not the
/// hash of its key object; the caller reports `E_KEYID` after all schema
/// checks of the document passed.
pub(crate) struct KeyMap {
    pub keys: BTreeMap<String, PublicKey>,
    /// Key ids whose key object has `"x-shipside-review": "full"`.
    pub full_review: Vec<String>,
    pub ids_ok: bool,
}

fn parse_key_map(v: &Value) -> Result<KeyMap, Error> {
    let mut keys = BTreeMap::new();
    let mut full_review = Vec::new();
    let mut ids_ok = true;
    for (id, obj) in as_obj(v)? {
        let (key, full) = parse_key(obj)?;
        if key_id(obj) != *id {
            ids_ok = false;
        }
        if full {
            full_review.push(id.clone());
        }
        keys.insert(id.clone(), key);
    }
    Ok(KeyMap { keys, full_review, ids_ok })
}

/// A role: key ids (resolved in the document's key map) and a threshold.
#[derive(Clone, Debug)]
pub(crate) struct Role {
    pub keyids: Vec<String>,
    pub threshold: u64,
}

fn parse_role(o: &Object, keys: &BTreeMap<String, PublicKey>) -> Result<Role, Error> {
    let ids = arr_field(o, "keyids")?;
    len_in(ids.len(), 1, 16)?;
    let mut keyids: Vec<String> = Vec::with_capacity(ids.len());
    for id in ids {
        let id = id.as_str().ok_or(Error::Schema)?;
        if keyids.iter().any(|k| k == id) || !keys.contains_key(id) {
            return Err(Error::Schema);
        }
        keyids.push(String::from(id));
    }
    let threshold = u64_field(o, "threshold")?;
    if threshold < 1 || threshold > keyids.len() as u64 {
        return Err(Error::Schema);
    }
    Ok(Role { keyids, threshold })
}

/// One holder of a root's registry (FORMAT.md §3.1).
#[derive(Clone, Debug)]
pub(crate) struct Holder {
    pub id: String,
    /// The holder's distinct points (1 or 2).
    pub points: Vec<[u8; 65]>,
    pub root_only: bool,
    pub recovery: bool,
}

/// Who a point belongs to, for threshold counting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HolderRef<'a> {
    /// A holder of the registry.
    Named(&'a str),
    /// No registry: the point is its own holder.
    Point(&'a [u8; 65]),
}

/// Root metadata (FORMAT.md §5.1).
#[derive(Clone, Debug)]
pub(crate) struct Root {
    pub version: u64,
    pub expires: u64,
    pub keys: BTreeMap<String, PublicKey>,
    pub root: Role,
    pub targets: Role,
    pub logs: TrustedLogs,
    /// The holder registry, if the root has one.
    pub holders: Option<Vec<Holder>>,
}

impl Root {
    /// The registry holder listing this point, if any.
    pub fn registered_holder(&self, point: &[u8; 65]) -> Option<&Holder> {
        self.holders.as_ref()?.iter().find(|h| h.points.contains(point))
    }

    /// The holder of a point under this root: its registry holder, or the
    /// point itself when the root has no registry. `None` for a point that a
    /// registry does not list.
    pub fn holder_of<'a>(&'a self, point: &'a [u8; 65]) -> Option<HolderRef<'a>> {
        match &self.holders {
            None => Some(HolderRef::Point(point)),
            Some(_) => self.registered_holder(point).map(|h| HolderRef::Named(&h.id)),
        }
    }

    /// Whether some key id of `keys` has this point.
    pub fn has_point(&self, point: &[u8; 65]) -> bool {
        self.keys.values().any(|k| k.point() == point)
    }
}

fn optional_bool(o: &Object, k: &str) -> Result<bool, Error> {
    match o.get(k) {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or(Error::Schema),
    }
}

/// A registry entry after the shape checks, before point resolution.
struct HolderShape<'a> {
    id: &'a str,
    keyids: Vec<&'a str>,
    root_only: bool,
    recovery: bool,
}

/// Shape checks of the registry (§3.1), part of the first schema pass
/// (Appendix B.18): holder id syntax, 1 or 2 key ids, no key id twice
/// under one holder, booleans where present.
fn holder_shapes(v: &Value) -> Result<Vec<HolderShape<'_>>, Error> {
    let mut shapes = Vec::new();
    for (id, hv) in as_obj(v)? {
        if !is_id(id) {
            return Err(Error::Schema);
        }
        let ho = as_obj(hv)?;
        let key_values = arr_field(ho, "keys")?;
        len_in(key_values.len(), 1, 2)?;
        let mut keyids: Vec<&str> = Vec::with_capacity(2);
        for kv in key_values {
            let kid = kv.as_str().ok_or(Error::Schema)?;
            if keyids.contains(&kid) {
                return Err(Error::Schema);
            }
            keyids.push(kid);
        }
        let root_only = optional_bool(ho, "rootOnly")?;
        let recovery = optional_bool(ho, "recovery")?;
        shapes.push(HolderShape { id, keyids, root_only, recovery });
    }
    Ok(shapes)
}

/// The registry checks that need resolved points (§3.1), run after the key
/// id checks (Appendix B.17, B.18).
fn resolve_holders(
    shapes: Vec<HolderShape<'_>>,
    keys: &BTreeMap<String, PublicKey>,
    targets: &Role,
) -> Result<Vec<Holder>, Error> {
    let mut holders: Vec<Holder> = Vec::with_capacity(shapes.len());
    for shape in shapes {
        let mut points: Vec<[u8; 65]> = Vec::with_capacity(2);
        for kid in shape.keyids {
            let point = *keys.get(kid).ok_or(Error::Schema)?.point();
            if !points.contains(&point) {
                points.push(point);
            }
        }
        // No point under two holders, also not through two key ids.
        if holders.iter().any(|h| h.points.iter().any(|p| points.contains(p))) {
            return Err(Error::Schema);
        }
        holders.push(Holder {
            id: String::from(shape.id),
            points,
            root_only: shape.root_only,
            recovery: shape.recovery,
        });
    }
    // Every key is under exactly one holder.
    for key in keys.values() {
        if !holders.iter().any(|h| h.points.contains(key.point())) {
            return Err(Error::Schema);
        }
    }
    // A rootOnly holder's keys appear only in roles.root.
    for kid in &targets.keyids {
        let point = keys.get(kid).ok_or(Error::Schema)?.point();
        if holders.iter().any(|h| h.root_only && h.points.contains(point)) {
            return Err(Error::Schema);
        }
    }
    Ok(holders)
}

pub(crate) fn parse_root(v: &Value) -> Result<Root, Error> {
    let o = as_obj(v)?;
    if str_field(o, "_type")? != "root" {
        return Err(Error::Schema);
    }
    let version = u64_field(o, "version")?;
    if version < 1 {
        return Err(Error::Schema);
    }
    let expires = timestamp_field(o, "expires")?;
    let key_map = parse_key_map(field(o, "keys")?)?;
    let roles = obj_field(o, "roles")?;
    let root = parse_role(obj_field(roles, "root")?, &key_map.keys)?;
    let targets = parse_role(obj_field(roles, "targets")?, &key_map.keys)?;
    let xs = obj_field(o, "x-shipside")?;
    let log_values = arr_field(xs, "logs")?;
    len_in(log_values.len(), 1, 8)?;
    let mut logs = TrustedLogs::default();
    for lv in log_values {
        let lo = as_obj(lv)?;
        let key = point_hex(str_field(lo, "public")?)?;
        match (lo.get("origin"), lo.get("rekorV1")) {
            (Some(Value::Str(origin)), None) if !origin.is_empty() => {
                logs.exact.push(Log { origin: origin.clone(), key });
            }
            (None, Some(Value::Str(service))) if service == REKOR_V1 => logs.rekor_v1.push(key),
            _ => return Err(Error::Schema),
        }
    }
    // x-shipside.holders (§3.1): shape in the first pass, points last
    // (Appendix B.17, B.18).
    let shapes = match xs.get("holders") {
        None => None,
        Some(h) => Some(holder_shapes(h)?),
    };
    if !key_map.ids_ok {
        return Err(Error::KeyId);
    }
    let holders = match shapes {
        None => None,
        Some(shapes) => Some(resolve_holders(shapes, &key_map.keys, &targets)?),
    };
    Ok(Root { version, expires, keys: key_map.keys, root, targets, logs, holders })
}

/// A delegated role (FORMAT.md §5.2).
#[derive(Clone, Debug)]
pub(crate) struct Delegation {
    pub role: Role,
    pub paths: Vec<String>,
    /// Channels for which a signed key with `x-shipside-review = "full"` is
    /// required (`x-shipside-full-review`, §3.1).
    pub full_review_channels: Vec<String>,
}

/// Targets metadata (FORMAT.md §5.2).
#[derive(Clone, Debug)]
pub(crate) struct Targets {
    pub version: u64,
    pub expires: u64,
    pub keys: BTreeMap<String, PublicKey>,
    /// Delegation key ids whose key object has `"x-shipside-review": "full"`.
    pub full_review: Vec<String>,
    pub delegations: Vec<Delegation>,
    /// Builder id and the products it is approved for.
    pub builders: Vec<(String, Vec<String>)>,
}

impl Targets {
    /// The delegation whose paths contain the product id exactly (unique,
    /// since paths never repeat).
    pub fn delegation_for(&self, product: &str) -> Option<&Delegation> {
        self.delegations.iter().find(|d| d.paths.iter().any(|p| p == product))
    }

    /// Whether some builder entry has this id and lists the product.
    pub fn builder_approved(&self, id: &str, product: &str) -> bool {
        self.builders.iter().any(|(b, products)| b == id && products.iter().any(|p| p == product))
    }

    /// §7.3 step 3: with a registry in the governing root, every key of every
    /// delegated role is under a holder of that root that is not rootOnly.
    pub fn check_registered(&self, root: &Root) -> Result<(), Error> {
        if root.holders.is_none() {
            return Ok(());
        }
        for d in &self.delegations {
            for kid in &d.role.keyids {
                let point = self.keys.get(kid).ok_or(Error::Schema)?.point();
                match root.registered_holder(point) {
                    Some(h) if !h.root_only => {}
                    _ => return Err(Error::Schema),
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn parse_targets(v: &Value) -> Result<Targets, Error> {
    let o = as_obj(v)?;
    if str_field(o, "_type")? != "targets" {
        return Err(Error::Schema);
    }
    let version = u64_field(o, "version")?;
    if version < 1 {
        return Err(Error::Schema);
    }
    let expires = timestamp_field(o, "expires")?;
    let dele = obj_field(o, "delegations")?;
    let key_map = parse_key_map(field(dele, "keys")?)?;
    let role_values = arr_field(dele, "roles")?;
    len_in(role_values.len(), 0, 64)?;
    let mut delegations: Vec<Delegation> = Vec::with_capacity(role_values.len());
    let mut names: Vec<&str> = Vec::with_capacity(role_values.len());
    for rv in role_values {
        let ro = as_obj(rv)?;
        let name = str_field(ro, "name")?;
        // Role names are unique (§5.2, Appendix B.15).
        if !is_id(name) || names.contains(&name) {
            return Err(Error::Schema);
        }
        names.push(name);
        let role = parse_role(ro, &key_map.keys)?;
        let path_values = arr_field(ro, "paths")?;
        len_in(path_values.len(), 1, 64)?;
        let mut paths = Vec::with_capacity(path_values.len());
        for p in path_values {
            let p = p.as_str().ok_or(Error::Schema)?;
            // No path may appear twice, in one role or across roles, so the
            // delegation for a product is unique (§5.2, Appendix B.15).
            if paths.iter().any(|q| q == p) || delegations.iter().any(|d| d.paths.iter().any(|q| q == p)) {
                return Err(Error::Schema);
            }
            paths.push(String::from(p));
        }
        bool_field(ro, "terminating")?;
        let mut full_review_channels = Vec::new();
        if let Some(fr) = ro.get("x-shipside-full-review") {
            let channels = fr.as_array().ok_or(Error::Schema)?;
            len_in(channels.len(), 0, 16)?;
            for c in channels {
                let c = c.as_str().ok_or(Error::Schema)?;
                if !is_id(c) {
                    return Err(Error::Schema);
                }
                full_review_channels.push(String::from(c));
            }
        }
        delegations.push(Delegation { role, paths, full_review_channels });
    }
    let builder_values = arr_field(obj_field(o, "x-shipside")?, "builders")?;
    len_in(builder_values.len(), 0, 64)?;
    let mut builders: Vec<(String, Vec<String>)> = Vec::with_capacity(builder_values.len());
    for bv in builder_values {
        let bo = as_obj(bv)?;
        let id = str_field(bo, "id")?;
        len_in(id.len(), 1, 256)?;
        if builders.iter().any(|(b, _)| b == id) {
            return Err(Error::Schema);
        }
        let mut products = Vec::new();
        for p in arr_field(bo, "products")? {
            let p = p.as_str().ok_or(Error::Schema)?;
            if !is_id(p) {
                return Err(Error::Schema);
            }
            products.push(String::from(p));
        }
        builders.push((String::from(id), products));
    }
    if !key_map.ids_ok {
        return Err(Error::KeyId);
    }
    Ok(Targets { version, expires, keys: key_map.keys, full_review: key_map.full_review, delegations, builders })
}

/// One artifact listed in a release statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// File name, `[A-Za-z0-9._-]{1,128}`, unique within the statement.
    pub name: String,
    /// SHA-256 of the file.
    pub sha256: [u8; 32],
    /// Byte length of the file.
    pub size: u64,
}

/// The source a release was built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// Repository URL, starting with `https://`.
    pub repository: String,
    /// The commit built.
    pub commit: [u8; 20],
    /// The commit of the predecessor release; `None` for a first release
    /// (empty `predecessors`).
    pub previous_commit: Option<[u8; 20]>,
    /// The git ref (`source.ref`), possibly empty.
    pub git_ref: String,
}

/// A provenance record: the digest of the provenance bundle for an artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// Name of an element of `artifacts`.
    pub artifact: String,
    /// SHA-256 of the provenance bundle file.
    pub sha256: [u8; 32],
}

/// The builder that produced the artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Builder {
    /// Builder id, approved for the product in the targets metadata.
    pub id: String,
    /// Provenance bundle digests.
    pub provenance: Vec<Provenance>,
}

/// A release statement (FORMAT.md §6), fully schema-checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// Product id.
    pub product: String,
    /// Channel id.
    pub channel: String,
    /// Display version; never compared.
    pub version: String,
    /// Sequence number, the only ordering verifiers use.
    pub sequence: u64,
    /// Release floor (`0 <= floor <= sequence`).
    pub floor: u64,
    /// Artifacts, 1 to 64, unique names.
    pub artifacts: Vec<Artifact>,
    /// Source range.
    pub source: Source,
    /// Builder and provenance digests.
    pub builder: Builder,
    /// Release ids of the predecessor releases.
    pub predecessors: Vec<[u8; 32]>,
    /// The `custom` object in canonical form; product-defined.
    pub custom: Vec<u8>,
}

const STATEMENT_MEMBERS: &[&str] = &[
    "_type",
    "product",
    "channel",
    "version",
    "sequence",
    "floor",
    "artifacts",
    "source",
    "builder",
    "predecessors",
    "custom",
];

/// Check a release statement payload value against FORMAT.md §6.
pub(crate) fn parse_statement(v: &Value) -> Result<Statement, Error> {
    let o = as_obj(v)?;
    only_members(o, STATEMENT_MEMBERS)?;
    if str_field(o, "_type")? != "shipside/release/v1" {
        return Err(Error::Schema);
    }
    let product = str_field(o, "product")?;
    let channel = str_field(o, "channel")?;
    if !is_id(product) || !is_id(channel) {
        return Err(Error::Schema);
    }
    let version = str_field(o, "version")?;
    len_in(version.len(), 1, 64)?;
    let sequence = u64_field(o, "sequence")?;
    let floor = u64_field(o, "floor")?;
    if sequence < 1 || floor > sequence {
        return Err(Error::Schema);
    }

    let artifact_values = arr_field(o, "artifacts")?;
    len_in(artifact_values.len(), 1, 64)?;
    let mut artifacts: Vec<Artifact> = Vec::with_capacity(artifact_values.len());
    for av in artifact_values {
        let ao = as_obj(av)?;
        only_members(ao, &["name", "sha256", "size"])?;
        let name = str_field(ao, "name")?;
        if !is_artifact_name(name) || artifacts.iter().any(|a| a.name == name) {
            return Err(Error::Schema);
        }
        let sha256 = hex32(field(ao, "sha256")?)?;
        let size = u64_field(ao, "size")?;
        artifacts.push(Artifact { name: String::from(name), sha256, size });
    }

    let predecessor_values = arr_field(o, "predecessors")?;
    len_in(predecessor_values.len(), 0, 16)?;
    let mut predecessors: Vec<[u8; 32]> = Vec::with_capacity(predecessor_values.len());
    for pv in predecessor_values {
        let id = hex32(pv)?;
        if predecessors.contains(&id) {
            return Err(Error::Schema);
        }
        predecessors.push(id);
    }

    let so = obj_field(o, "source")?;
    only_members(so, &["repository", "commit", "previousCommit", "ref"])?;
    let repository = str_field(so, "repository")?;
    len_in(repository.len(), 9, 256)?;
    if !repository.starts_with("https://") {
        return Err(Error::Schema);
    }
    let commit: [u8; 20] = hex_decode_array(str_field(so, "commit")?).ok_or(Error::Schema)?;
    let previous = str_field(so, "previousCommit")?;
    // FORMAT.md §6 and Appendix B.3: 40 hex, or empty only when there are
    // no predecessors.
    let previous_commit = if previous.is_empty() && predecessors.is_empty() {
        None
    } else {
        Some(hex_decode_array::<20>(previous).ok_or(Error::Schema)?)
    };
    let git_ref = str_field(so, "ref")?;
    len_in(git_ref.len(), 0, 256)?;

    let bo = obj_field(o, "builder")?;
    only_members(bo, &["id", "provenance"])?;
    let builder_id = str_field(bo, "id")?;
    len_in(builder_id.len(), 1, 256)?;
    let provenance_values = arr_field(bo, "provenance")?;
    len_in(provenance_values.len(), 0, 64)?;
    let mut provenance = Vec::with_capacity(provenance_values.len());
    for pv in provenance_values {
        let po = as_obj(pv)?;
        only_members(po, &["artifact", "sha256"])?;
        let artifact = str_field(po, "artifact")?;
        if !artifacts.iter().any(|a| a.name == artifact) {
            return Err(Error::Schema);
        }
        let sha256 = hex32(field(po, "sha256")?)?;
        provenance.push(Provenance { artifact: String::from(artifact), sha256 });
    }

    let custom = field(o, "custom")?;
    as_obj(custom)?;

    Ok(Statement {
        product: String::from(product),
        channel: String::from(channel),
        version: String::from(version),
        sequence,
        floor,
        artifacts,
        source: Source {
            repository: String::from(repository),
            commit,
            previous_commit,
            git_ref: String::from(git_ref),
        },
        builder: Builder { id: String::from(builder_id), provenance },
        predecessors,
        custom: canonicalize(custom),
    })
}

/// PCR measurements of the `nitro` profile (FORMAT.md Appendix A.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NitroMeasurements {
    /// PCR0: enclave image file.
    pub pcr0: [u8; 48],
    /// PCR1: Linux kernel and bootstrap.
    pub pcr1: [u8; 48],
    /// PCR2: application.
    pub pcr2: [u8; 48],
}

/// The `nitro` profile accessor (FORMAT.md Appendix A.1): `custom` must be
/// exactly `{"nitro":{"pcr0":…,"pcr1":…,"pcr2":…}}`, each value 96 lowercase
/// hex characters; anything else is `E_SCHEMA`.
pub fn nitro(statement: &Statement) -> Result<NitroMeasurements, Error> {
    let custom = crate::json::parse(&statement.custom).map_err(|_| Error::Schema)?;
    let o = as_obj(&custom)?;
    only_members(o, &["nitro"])?;
    let n = obj_field(o, "nitro")?;
    only_members(n, &["pcr0", "pcr1", "pcr2"])?;
    let pcr = |k: &str| -> Result<[u8; 48], Error> { hex_decode_array(str_field(n, k)?).ok_or(Error::Schema) };
    Ok(NitroMeasurements { pcr0: pcr("pcr0")?, pcr1: pcr("pcr1")?, pcr2: pcr("pcr2")? })
}
