//! Deterministic generator of the shared Shipside test vectors (`vectors/v1`).
//!
//! Every key is a test key whose secret scalar is
//! `SHA-256("shipside-test/<label>")`; every signature is RFC 6979
//! deterministic. Running the generator twice gives the same bytes.
//!
//! This crate is test tooling: it panics on internal inconsistencies.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod bundles;
pub mod groups;
pub mod holders;

use std::collections::BTreeMap;
use std::rc::Rc;

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use shipside_verify::primitives::json::{canonicalize, Value};
use shipside_verify::primitives::{base64_encode, hex_encode, key_id, signing_digest, SPKI_PREFIX};

pub use shipside_verify::{RELEASE_PAYLOAD_TYPE as RELEASE, TUF_PAYLOAD_TYPE as TUF};

// ---------------------------------------------------------------------------
// Small helpers

/// SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A string value.
pub fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// An integer value.
pub fn n(v: u64) -> Value {
    Value::Int(v)
}

/// A boolean value.
pub fn b(v: bool) -> Value {
    Value::Bool(v)
}

/// An array value.
pub fn arr(items: Vec<Value>) -> Value {
    Value::Array(items)
}

/// An object value.
pub fn obj(members: Vec<(&str, Value)>) -> Value {
    let mut m = BTreeMap::new();
    for (k, v) in members {
        assert!(m.insert(k.to_string(), v).is_none(), "duplicate key {k}");
    }
    Value::Object(m)
}

/// Hex of SHA-256 of a label, truncated to `len` hex characters.
pub fn fake_hex(label: &str, len: usize) -> String {
    let mut out = String::new();
    let mut counter = 0u32;
    while out.len() < len {
        out.push_str(&hex_encode(&sha256(format!("shipside-test/{label}/{counter}").as_bytes())));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Mutable access to the value at `path` (object keys or array indices).
pub fn at<'a>(v: &'a mut Value, path: &[&str]) -> &'a mut Value {
    let mut cur = v;
    for seg in path {
        cur = match cur {
            Value::Object(m) => m.get_mut(*seg).unwrap_or_else(|| panic!("no member {seg}")),
            Value::Array(a) => {
                let i: usize = seg.parse().unwrap_or_else(|_| panic!("bad index {seg}"));
                a.get_mut(i).unwrap_or_else(|| panic!("no index {seg}"))
            }
            _ => panic!("cannot descend into {seg}"),
        };
    }
    cur
}

/// Set member `key` of the object at `path`.
pub fn set(v: &mut Value, path: &[&str], key: &str, new: Value) {
    match at(v, path) {
        Value::Object(m) => {
            m.insert(key.to_string(), new);
        }
        _ => panic!("not an object"),
    }
}

/// Remove member `key` of the object at `path`.
pub fn remove(v: &mut Value, path: &[&str], key: &str) -> Value {
    match at(v, path) {
        Value::Object(m) => m.remove(key).unwrap_or_else(|| panic!("no member {key}")),
        _ => panic!("not an object"),
    }
}

/// Serialize with object members in reverse key order (valid JSON, not canonical).
pub fn serialize_reversed(v: &Value) -> Vec<u8> {
    match v {
        Value::Object(m) => {
            let mut out = b"{".to_vec();
            for (i, (k, item)) in m.iter().rev().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(&canonicalize(&Value::Str(k.clone())));
                out.push(b':');
                out.extend_from_slice(&serialize_reversed(item));
            }
            out.push(b'}');
            out
        }
        Value::Array(a) => {
            let mut out = b"[".to_vec();
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(&serialize_reversed(item));
            }
            out.push(b']');
            out
        }
        other => canonicalize(other),
    }
}

/// Pretty-print a value as Shipside JSON (two-space indent, sorted keys).
pub fn pretty(v: &Value) -> Vec<u8> {
    fn go(v: &Value, indent: usize, out: &mut Vec<u8>) {
        let pad = |out: &mut Vec<u8>, k: usize| out.extend(std::iter::repeat_n(b' ', k));
        match v {
            Value::Object(m) if !m.is_empty() => {
                out.extend_from_slice(b"{\n");
                for (i, (k, item)) in m.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b",\n");
                    }
                    pad(out, indent + 2);
                    out.extend_from_slice(&canonicalize(&Value::Str(k.clone())));
                    out.extend_from_slice(b": ");
                    go(item, indent + 2, out);
                }
                out.push(b'\n');
                pad(out, indent);
                out.push(b'}');
            }
            Value::Array(a) if !a.is_empty() && a.iter().any(|x| matches!(x, Value::Object(_) | Value::Array(_))) => {
                out.extend_from_slice(b"[\n");
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b",\n");
                    }
                    pad(out, indent + 2);
                    go(item, indent + 2, out);
                }
                out.push(b'\n');
                pad(out, indent);
                out.push(b']');
            }
            Value::Array(a) => {
                out.push(b'[');
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        out.extend_from_slice(b", ");
                    }
                    go(item, indent, out);
                }
                out.push(b']');
            }
            other => out.extend_from_slice(&canonicalize(other)),
        }
    }
    let mut out = Vec::new();
    go(v, 0, &mut out);
    out.push(b'\n');
    out
}

/// Make a base64 string non-canonical while keeping its length: set unused
/// trailing bits if there is padding, else drop the last character.
pub fn b64_nonzero_trailing_bits(text: &str) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    assert!(pad > 0, "needs padding");
    let i = bytes.len() - pad - 1;
    let v = ALPHA.iter().position(|&c| c == bytes[i]).unwrap();
    let mut out = bytes.to_vec();
    out[i] = ALPHA[v | 1];
    String::from_utf8(out).unwrap()
}

// ---------------------------------------------------------------------------
// Keys and signatures

/// A deterministic test key.
pub struct TKey {
    pub label: String,
    sk: SigningKey,
    pub point: [u8; 65],
}

/// The test key for `label`: secret scalar SHA-256("shipside-test/<label>").
pub fn tkey(label: &str) -> TKey {
    let secret = sha256(format!("shipside-test/{label}").as_bytes());
    let sk = SigningKey::from_bytes(&secret.into()).expect("secret scalar in range");
    let encoded = sk.verifying_key().to_encoded_point(false);
    let point: [u8; 65] = encoded.as_bytes().try_into().unwrap();
    TKey { label: label.to_string(), sk, point }
}

impl TKey {
    /// Deterministic low-S signature as (r, s).
    pub fn sign(&self, digest: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let sig: Signature = self.sk.sign_prehash(digest).unwrap();
        let sig = sig.normalize_s().unwrap_or(sig);
        let (r, s) = sig.split_bytes();
        (r.into(), s.into())
    }

    /// The same signature with s replaced by n - s (high-S).
    pub fn sign_high_s(&self, digest: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let sig: Signature = self.sk.sign_prehash(digest).unwrap();
        let sig = sig.normalize_s().unwrap_or(sig);
        let neg = -*sig.s();
        let (r, _) = sig.split_bytes();
        (r.into(), neg.to_bytes().into())
    }

    pub fn spki(&self) -> Vec<u8> {
        let mut v = SPKI_PREFIX.to_vec();
        v.extend_from_slice(&self.point);
        v
    }

    pub fn hint(&self) -> [u8; 4] {
        let h = sha256(&self.spki());
        [h[0], h[1], h[2], h[3]]
    }

    /// PEM SubjectPublicKeyInfo with 64-character lines and a final newline.
    pub fn pem(&self, line_end: &str) -> Vec<u8> {
        let b64 = base64_encode(&self.spki());
        let mut out = format!("-----BEGIN PUBLIC KEY-----{line_end}");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push_str(line_end);
        }
        out.push_str(&format!("-----END PUBLIC KEY-----{line_end}"));
        out.into_bytes()
    }

    pub fn public_hex(&self) -> String {
        hex_encode(&self.point)
    }
}

/// Minimal DER INTEGER contents for a 32-byte big-endian value.
pub fn der_int_bytes(v: &[u8; 32]) -> Vec<u8> {
    let first = v.iter().position(|&c| c != 0).unwrap_or(31);
    let mut out = v[first..].to_vec();
    if out[0] >= 0x80 {
        out.insert(0, 0);
    }
    out
}

/// Assemble `30 L 02 Lr r 02 Ls s` from integer contents (no validation).
pub fn der_raw(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30, (r.len() + s.len() + 4) as u8, 0x02, r.len() as u8];
    out.extend_from_slice(r);
    out.push(0x02);
    out.push(s.len() as u8);
    out.extend_from_slice(s);
    out
}

/// Minimal DER encoding of (r, s).
pub fn der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    der_raw(&der_int_bytes(r), &der_int_bytes(s))
}

/// The hardware label used for a key's object, by label prefix.
pub fn hw(label: &str) -> &'static str {
    if label.starts_with("dev-") {
        "dev"
    } else if label.starts_with("cave-") || label.ends_with("-laptop") {
        "secure-enclave"
    } else {
        "yubikey-piv"
    }
}

/// The key object for a key with a given hardware label.
pub fn key_obj_hw(label: &str, hardware: &str) -> Value {
    obj(vec![
        ("keytype", s("ecdsa")),
        ("keyval", obj(vec![("public", s(&tkey(label).public_hex()))])),
        ("scheme", s("ecdsa-sha2-nistp256")),
        ("x-shipside-hardware", s(hardware)),
    ])
}

/// The key object for a key (default hardware label). Keys labelled
/// `*-laptop` are full-review keys (`"x-shipside-review": "full"`).
pub fn key_obj(label: &str) -> Value {
    let mut o = key_obj_hw(label, hw(label));
    if label.ends_with("-laptop") {
        if let Value::Object(m) = &mut o {
            m.insert("x-shipside-review".to_string(), s("full"));
        }
    }
    o
}

/// The key id of a key (default hardware label).
pub fn kid(label: &str) -> String {
    key_id(&key_obj(label))
}

// ---------------------------------------------------------------------------
// Merkle trees (RFC 9162 §2.1), written independently of the verifier.

fn mt_leaf(d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(d);
    h.finalize().into()
}

fn mt_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// Merkle tree hash of a list of leaves.
pub fn mth(leaves: &[Vec<u8>]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(b""),
        1 => mt_leaf(&leaves[0]),
        len => {
            let k = split_point(len);
            mt_node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// Audit path for leaf `m`.
pub fn audit_path(m: usize, leaves: &[Vec<u8>]) -> Vec<[u8; 32]> {
    let len = leaves.len();
    if len <= 1 {
        return Vec::new();
    }
    let k = split_point(len);
    if m < k {
        let mut p = audit_path(m, &leaves[..k]);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = audit_path(m - k, &leaves[k..]);
        p.push(mth(&leaves[..k]));
        p
    }
}

// ---------------------------------------------------------------------------
// Envelopes

/// An edit applied to a value after it was built.
pub type Edit = Rc<dyn Fn(&mut Value)>;

/// How a signature is produced.
#[derive(Clone)]
pub enum SigMode {
    /// Deterministic low-S signature, minimal DER.
    Normal,
    /// The same signature with s = n - s.
    HighS,
    /// A valid signature over a different digest (does not verify).
    OtherDigest,
    /// r with a superfluous leading 00 byte.
    DerNonMinimalR,
    /// Long-form (0x81) sequence length.
    DerLongLength,
    /// One byte after s.
    DerTrailing,
    /// Literal `sig` string.
    Text(String),
}

impl SigMode {
    /// The DER bytes (or `None` for `Text`).
    pub fn der(&self, key: &TKey, digest: &[u8; 32]) -> Option<Vec<u8>> {
        Some(match self {
            SigMode::Normal => {
                let (r, s) = key.sign(digest);
                der(&r, &s)
            }
            SigMode::HighS => {
                let (r, s) = key.sign_high_s(digest);
                der(&r, &s)
            }
            SigMode::OtherDigest => {
                let (r, s) = key.sign(&sha256(b"shipside-test/other-digest"));
                der(&r, &s)
            }
            SigMode::DerNonMinimalR => {
                let (r, s) = key.sign(digest);
                let mut ri = der_int_bytes(&r);
                ri.insert(0, 0);
                if ri[1] == 0 {
                    // Already had a sign byte; one more zero is still non-minimal.
                }
                der_raw(&ri, &der_int_bytes(&s))
            }
            SigMode::DerLongLength => {
                let (r, s) = key.sign(digest);
                let d = der(&r, &s);
                let mut out = vec![0x30, 0x81];
                out.extend_from_slice(&d[1..]);
                out
            }
            SigMode::DerTrailing => {
                let (r, s) = key.sign(digest);
                let mut d = der_raw(&der_int_bytes(&r), &der_int_bytes(&s));
                d.push(0x00);
                d
            }
            SigMode::Text(_) => return None,
        })
    }

    /// The base64 `sig` string.
    pub fn text(&self, key: &TKey, digest: &[u8; 32]) -> String {
        match self {
            SigMode::Text(t) => t.clone(),
            other => base64_encode(&other.der(key, digest).unwrap()),
        }
    }
}

/// One entry of an envelope's `signatures`.
#[derive(Clone)]
pub struct SigSpec {
    pub key: String,
    pub keyid: String,
    pub mode: SigMode,
}

impl SigSpec {
    pub fn new(label: &str) -> SigSpec {
        SigSpec { key: label.to_string(), keyid: kid(label), mode: SigMode::Normal }
    }

    pub fn mode(label: &str, mode: SigMode) -> SigSpec {
        SigSpec { mode, ..SigSpec::new(label) }
    }
}

/// How the checkpoint note is written.
#[derive(Clone)]
pub struct Ckpt {
    pub origin: String,
    pub size_text: Option<String>,
    pub root: Option<[u8; 32]>,
    pub signer: String,
    pub hint_of: Option<String>,
    pub extra_text_lines: Vec<String>,
    pub leading_sig_lines_by: Vec<String>,
    pub final_newline: bool,
    pub blank_line: bool,
    pub prefix: String,
    /// Name on the signature line (default: the origin up to " - ").
    pub name: Option<String>,
}

pub const LOG_ORIGIN: &str = "shipside-test-log - 1";
pub const OTHER_LOG_ORIGIN: &str = "shipside-test-other-log - 2";

impl Default for Ckpt {
    fn default() -> Ckpt {
        Ckpt {
            origin: LOG_ORIGIN.to_string(),
            size_text: None,
            root: None,
            signer: "log".to_string(),
            hint_of: None,
            extra_text_lines: Vec::new(),
            leading_sig_lines_by: Vec::new(),
            final_newline: true,
            blank_line: true,
            prefix: "\u{2014} ".to_string(),
            name: None,
        }
    }
}

/// How the Rekor proof is made.
#[derive(Clone)]
pub struct RekorSpec {
    /// Label of the key the entry is under (default: first signer).
    pub entry_key: Option<String>,
    pub entry_mode: SigMode,
    pub entry_digest: Option<[u8; 32]>,
    pub body_edit: Option<Edit>,
    pub body_raw: Option<Vec<u8>>,
    pub pem_line_end: String,
    /// Literal PEM bytes for the entry key (overrides `pem_line_end`).
    pub pem_raw: Option<Vec<u8>>,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub ckpt: Ckpt,
}

impl RekorSpec {
    pub fn tree(tree_size: u64, leaf_index: u64) -> RekorSpec {
        RekorSpec {
            entry_key: None,
            entry_mode: SigMode::Normal,
            entry_digest: None,
            body_edit: None,
            body_raw: None,
            pem_line_end: "\n".to_string(),
            pem_raw: None,
            tree_size,
            leaf_index,
            ckpt: Ckpt::default(),
        }
    }
}

/// An envelope to build.
#[derive(Clone)]
pub struct EnvSpec {
    pub payload_type: String,
    /// The payload document; serialized canonically unless `raw` is set.
    pub doc: Value,
    pub raw: Option<Vec<u8>>,
    pub sigs: Vec<SigSpec>,
    pub rekor: RekorSpec,
    /// Edits to the finished envelope object.
    pub edit: Option<Edit>,
}

impl EnvSpec {
    pub fn new(payload_type: &str, doc: Value, signers: &[&str], rekor: RekorSpec) -> EnvSpec {
        EnvSpec {
            payload_type: payload_type.to_string(),
            doc,
            raw: None,
            sigs: signers.iter().map(|l| SigSpec::new(l)).collect(),
            rekor,
            edit: None,
        }
    }

    pub fn payload(&self) -> Vec<u8> {
        self.raw.clone().unwrap_or_else(|| canonicalize(&self.doc))
    }

    pub fn digest(&self) -> [u8; 32] {
        signing_digest(self.payload_type.as_bytes(), &self.payload())
    }

    /// Build the envelope object.
    pub fn build(&self) -> Value {
        let payload = self.payload();
        let digest = self.digest();
        let sigs: Vec<Value> = self
            .sigs
            .iter()
            .map(|sg| {
                let key = tkey(&sg.key);
                obj(vec![("keyid", s(&sg.keyid)), ("sig", s(&sg.mode.text(&key, &digest)))])
            })
            .collect();
        let rk = &self.rekor;
        let entry_label = rk.entry_key.clone().unwrap_or_else(|| self.sigs[0].key.clone());
        let entry_key = tkey(&entry_label);
        let entry_digest = rk.entry_digest.unwrap_or(digest);
        let mut body = obj(vec![
            ("apiVersion", s("0.0.1")),
            ("kind", s("hashedrekord")),
            (
                "spec",
                obj(vec![
                    (
                        "data",
                        obj(vec![(
                            "hash",
                            obj(vec![("algorithm", s("sha256")), ("value", s(&hex_encode(&entry_digest)))]),
                        )]),
                    ),
                    (
                        "signature",
                        obj(vec![
                            ("content", s(&rk.entry_mode.text(&entry_key, &entry_digest))),
                            (
                                "publicKey",
                                obj(vec![(
                                    "content",
                                    s(&base64_encode(
                                        &rk.pem_raw.clone().unwrap_or_else(|| entry_key.pem(&rk.pem_line_end)),
                                    )),
                                )]),
                            ),
                        ]),
                    ),
                ]),
            ),
        ]);
        if let Some(e) = &rk.body_edit {
            e(&mut body);
        }
        let body_bytes = rk.body_raw.clone().unwrap_or_else(|| canonicalize(&body));

        // The tree: filler leaves unique to this envelope, the entry at leaf_index.
        let tag = hex_encode(&digest[..8]);
        let mut leaves: Vec<Vec<u8>> =
            (0..rk.tree_size).map(|i| format!("{{\"shipside-test-filler\":\"{tag}-{i}\"}}").into_bytes()).collect();
        let idx = rk.leaf_index as usize;
        if idx < leaves.len() {
            leaves[idx] = body_bytes.clone();
        }
        let root = mth(&leaves);
        let hashes = if idx < leaves.len() { audit_path(idx, &leaves) } else { Vec::new() };

        // The checkpoint.
        let c = &rk.ckpt;
        let mut text = format!(
            "{}\n{}\n{}\n",
            c.origin,
            c.size_text.clone().unwrap_or_else(|| rk.tree_size.to_string()),
            base64_encode(&c.root.unwrap_or(root))
        );
        for line in &c.extra_text_lines {
            text.push_str(line);
            text.push('\n');
        }
        let text_digest = sha256(text.as_bytes());
        let mut note = text.clone();
        if c.blank_line {
            note.push('\n');
        }
        let mut sig_lines: Vec<String> = Vec::new();
        for other in &c.leading_sig_lines_by {
            let k = tkey(other);
            let (r, sv) = k.sign(&text_digest);
            let mut blob = k.hint().to_vec();
            blob.extend_from_slice(&der(&r, &sv));
            sig_lines.push(format!("{}{} {}", c.prefix, other, base64_encode(&blob)));
        }
        let signer = tkey(&c.signer);
        let hint = tkey(c.hint_of.as_deref().unwrap_or(&c.signer)).hint();
        let (r, sv) = signer.sign(&text_digest);
        let mut blob = hint.to_vec();
        blob.extend_from_slice(&der(&r, &sv));
        let name = c.name.clone().unwrap_or_else(|| c.origin.split(" - ").next().unwrap_or("log").to_string());
        if name.is_empty() {
            sig_lines.push(format!("{}{}", c.prefix, base64_encode(&blob)));
        } else {
            sig_lines.push(format!("{}{} {}", c.prefix, name, base64_encode(&blob)));
        }
        note.push_str(&sig_lines.join("\n"));
        if c.final_newline {
            note.push('\n');
        }

        let rekor = obj(vec![
            ("logIndex", n(100_000_000 + u64::from(digest[0]) * 1000 + rk.leaf_index)),
            ("leafIndex", n(rk.leaf_index)),
            ("treeSize", n(rk.tree_size)),
            ("rootHash", s(&hex_encode(&root))),
            ("hashes", arr(hashes.iter().map(|h| s(&hex_encode(h))).collect())),
            ("body", s(&base64_encode(&body_bytes))),
            ("checkpoint", s(&base64_encode(note.as_bytes()))),
        ]);
        let mut env = obj(vec![
            ("payloadType", s(&self.payload_type)),
            ("payload", s(&base64_encode(&payload))),
            ("signatures", arr(sigs)),
            ("rekor", rekor),
        ]);
        if let Some(e) = &self.edit {
            e(&mut env);
        }
        env
    }
}

/// Write a generated file set to a directory map: relative path to bytes.
pub type Files = BTreeMap<String, Vec<u8>>;

/// Generate every vector file, keyed by path relative to `vectors/v1`.
pub fn generate() -> Files {
    let mut files = Files::new();
    bundles::generate(&mut files);
    groups::generate(&mut files);
    files
}
