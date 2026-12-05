//! Releases are Shipside bundles (at-inc/shipside `spec/FORMAT.md` v1, verified by the vendored `shipside-verify`):
//! product `cave`, profile `nitro` (Appendix A.1). The release id is the Shipside signing digest of the release
//! envelope; `sequence` is the only ordering; `predecessors` lists the release ids allowed to forward keys (E2).
//!
//! Transport: wherever CAVE carries a bundle in JSON (`release.json`, challenges, `forwardKeys`), it is the exact
//! bundle bytes in CAVE's wire base64 (url-safe, unpadded, spec §4), so every client verifies the same bytes the
//! signers signed and no JSON re-serialization (key order, `\/` escapes) can change them.

use serde_json::Value;

use shipside_verify::primitives::json::{self as sjson, Value as SValue};
use shipside_verify::primitives::{hex_decode, hex_encode};
use shipside_verify::{nitro, verify_bundle, Inputs, State};

use crate::b64;
use crate::error::{Result, VaultError};

/// The Shipside product id of the enclave.
pub const PRODUCT: &str = "cave";

/// What a verifier trusts: the Shipside root payload (compiled in) and the channel it installs.
#[derive(Clone, Debug)]
pub struct Trust {
    root: Vec<u8>,
    channel: String,
}

impl Trust {
    /// `root` must be a canonical Shipside root payload (`_type` `root`); it is fully checked on every verification.
    pub fn new(root: &[u8], channel: &str) -> Result<Self> {
        let v = sjson::parse_canonical(root).map_err(|e| VaultError::internal(format!("Shipside root: {}", e.code())))?;
        if v.get("_type").and_then(SValue::as_str) != Some("root") {
            return Err(VaultError::internal("Shipside root: not a root document"));
        }
        Ok(Self { root: root.to_vec(), channel: channel.into() })
    }

    pub fn root(&self) -> &[u8] {
        &self.root
    }

    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// True when the root holds a key anyone can use: one labelled `x-shipside-hardware: "dev"`, or a root, targets or
    /// log key equal to a public dev key (secret SHA-256("shipside-dev/<label>")). Such a root is never production.
    pub fn has_dev_keys(&self) -> bool {
        let Ok(v) = sjson::parse(&self.root) else { return true };
        let dev_points: Vec<String> = dev::SIGNERS.iter().chain([&dev::LOG_LABEL]).map(|l| hex_encode(&dev::point(l))).collect();
        let keys = v.get("keys").and_then(SValue::as_object).into_iter().flat_map(|m| m.values());
        for k in keys {
            if k.get("x-shipside-hardware").and_then(SValue::as_str) == Some("dev") {
                return true;
            }
            if let Some(p) = k.get("keyval").and_then(|kv| kv.get("public")).and_then(SValue::as_str) {
                if dev_points.iter().any(|d| d == p) {
                    return true;
                }
            }
        }
        let logs = v.get("x-shipside").and_then(|x| x.get("logs")).and_then(SValue::as_array).unwrap_or(&[]);
        logs.iter().any(|l| {
            l.get("public").and_then(SValue::as_str).is_some_and(|p| dev_points.iter().any(|d| d == p))
                || l.get("origin").and_then(SValue::as_str) == Some(dev::LOG_ORIGIN)
        })
    }
}

/// A verified release of this product and channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// Shipside release id: the signing digest of the release envelope.
    pub id: [u8; 32],
    pub sequence: u64,
    /// PCR0-2 from `custom.nitro`.
    pub pcrs: [[u8; 48]; 3],
    pub predecessors: Vec<[u8; 32]>,
    /// `source.commit`.
    pub commit: [u8; 20],
    /// The exact bundle bytes.
    pub bundle: Vec<u8>,
}

impl Release {
    pub fn id_hex(&self) -> String {
        hex_encode(&self.id)
    }

    /// The bundle as CAVE carries it on the wire: the bundle's own JSON object (challenge `release`, E2 `release` and
    /// `bundle`). It verified, so it parses.
    pub fn bundle_value(&self) -> Value {
        serde_json::from_slice(&self.bundle).unwrap_or(Value::Null)
    }

    /// Base64 of the exact bundle bytes, for callers that store the file as text.
    pub fn bundle_b64(&self) -> String {
        b64::encode(&self.bundle)
    }

    pub fn lists_predecessor(&self, id: &[u8; 32]) -> bool {
        self.predecessors.contains(id)
    }
}

fn refuse(code: &str) -> VaultError {
    VaultError::forbidden(format!("release bundle refused: {code}"))
}

/// Verifies a bundle (FORMAT §7.3) under `trust` for product `cave`, with state {0, 0, floor 0} and `now_ms` from
/// the enclave clock, then reads the `nitro` profile. Any failure is FORBIDDEN with the Shipside error code.
pub fn verify(bundle: &[u8], trust: &Trust, now_ms: u64) -> Result<Release> {
    let inputs = Inputs {
        trusted_root: &trust.root,
        state: State { root_version: 0, targets_version: 0, floor: 0 },
        now: now_ms / 1000,
        product: PRODUCT,
        channel: &trust.channel,
    };
    let v = verify_bundle(bundle, &inputs).map_err(|e| refuse(e.code()))?;
    let m = nitro(&v.statement).map_err(|e| refuse(e.code()))?;
    Ok(Release {
        id: v.release_id,
        sequence: v.statement.sequence,
        pcrs: [m.pcr0, m.pcr1, m.pcr2],
        predecessors: v.statement.predecessors.clone(),
        commit: v.statement.source.commit,
        bundle: bundle.to_vec(),
    })
}

/// The bytes of a bundle carried in JSON: the bundle object itself (the wire form), or base64 of the file bytes.
/// A bundle need not be canonical (FORMAT §7.1; signatures cover the payloads inside), so re-serializing the object
/// is safe. `what` names the field in errors.
pub fn bundle_bytes(v: &Value, what: &str) -> Result<Vec<u8>> {
    let bad = || VaultError::invalid(format!("{what} is not a Shipside bundle (a JSON object, or base64 of its bytes)"));
    match v {
        Value::Object(_) => serde_json::to_vec(v).map_err(|_| bad()),
        Value::String(t) => b64::decode_any(t).map_err(|_| bad()),
        _ => Err(bad()),
    }
}

/// Parses a 64-hex release id.
pub fn parse_id(text: &str) -> Option<[u8; 32]> {
    hex_decode(text).and_then(|b| b.try_into().ok())
}

/// Dev and staging: bundles built with the PUBLIC Shipside dev keys (secret = SHA-256("shipside-dev/<label>")), the
/// committed staging targets and a one-leaf dev log. They verify only under the staging root, which a production
/// image refuses (`Trust::has_dev_keys`).
pub mod dev {
    use std::collections::BTreeMap;

    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use sha2::{Digest, Sha256};
    use shipside_verify::primitives::json::{canonicalize, parse, Value};
    use shipside_verify::primitives::{base64_encode, hex_encode, key_id, leaf_hash, signing_digest, SPKI_PREFIX};
    use shipside_verify::{BUNDLE_MEDIA_TYPE, RELEASE_PAYLOAD_TYPE};

    use super::{Release, Trust};
    use crate::error::{Result, VaultError};

    /// The staging root payload (`ledger/trust/root/1.payload.json` in the release repository).
    pub const STAGING_ROOT: &[u8] = include_bytes!("../../../deploy/shipside-root-staging.json");
    /// The staging targets envelope (`.../trust/targets/1.json`), reused as is in every dev bundle.
    pub const STAGING_TARGETS: &[u8] = include_bytes!("../../../deploy/shipside-targets-staging.json");
    pub const CHANNEL: &str = "staging";
    pub const SIGNERS: [&str; 3] = ["signer-1", "signer-2", "signer-3"];
    pub const LOG_LABEL: &str = "log";
    pub const LOG_ORIGIN: &str = "shipside-dev-log - 0";
    /// The dev builder approved for `cave` in the staging targets.
    pub const BUILDER: &str = "dsse:dev-builder@93aed20fff89b691edb0e49bdc5f1d416d7f147b7277c38297e7dab793535802";
    pub const REPOSITORY: &str = "https://github.com/at-inc/cave";
    pub const COMMIT: &str = "0000000000000000000000000000000000000000";

    /// The dev key of a public label.
    pub fn key(label: &str) -> p256::ecdsa::SigningKey {
        let s: [u8; 32] = Sha256::digest(format!("shipside-dev/{label}").as_bytes()).into();
        p256::ecdsa::SigningKey::from_slice(&s).expect("dev key scalar")
    }

    /// Uncompressed SEC1 point of a dev key.
    pub fn point(label: &str) -> [u8; 65] {
        key(label).verifying_key().to_encoded_point(false).as_bytes().try_into().expect("65-byte point")
    }

    pub fn staging_trust() -> Trust {
        Trust::new(STAGING_ROOT, CHANNEL).expect("committed staging root")
    }

    fn s(v: &str) -> Value {
        Value::Str(v.into())
    }

    fn obj(members: Vec<(&str, Value)>) -> Value {
        Value::Object(members.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<BTreeMap<_, _>>())
    }

    fn sign(label: &str, digest: &[u8; 32]) -> Vec<u8> {
        let sig: p256::ecdsa::Signature = key(label).sign_prehash(digest).expect("dev signature");
        sig.to_der().as_bytes().to_vec()
    }

    fn pem(point: &[u8; 65]) -> String {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(point);
        let b64 = base64_encode(&spki);
        let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("ascii")).collect();
        format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", lines.join("\n"))
    }

    /// The dev release statement (FORMAT §6) for an image with these PCRs.
    pub fn statement(sequence: u64, pcrs: &[[u8; 48]; 3], predecessors: &[[u8; 32]]) -> Value {
        let previous = if predecessors.is_empty() { "" } else { COMMIT };
        obj(vec![
            ("_type", s("shipside/release/v1")),
            ("product", s(super::PRODUCT)),
            ("channel", s(CHANNEL)),
            ("version", s(&format!("dev.{sequence}"))),
            ("sequence", Value::Int(sequence)),
            ("floor", Value::Int(0)),
            (
                "artifacts",
                Value::Array(vec![obj(vec![
                    ("name", s("cave.eif")),
                    ("sha256", s(&hex_encode(&Sha256::digest(format!("cave dev image {sequence}").as_bytes())))),
                    ("size", Value::Int(0)),
                ])]),
            ),
            (
                "source",
                obj(vec![("repository", s(REPOSITORY)), ("commit", s(COMMIT)), ("previousCommit", s(previous)), ("ref", s(""))]),
            ),
            ("builder", obj(vec![("id", s(BUILDER)), ("provenance", Value::Array(vec![]))])),
            ("predecessors", Value::Array(predecessors.iter().map(|p| s(&hex_encode(p))).collect())),
            (
                "custom",
                obj(vec![(
                    "nitro",
                    obj(vec![
                        ("pcr0", s(&hex_encode(&pcrs[0]))),
                        ("pcr1", s(&hex_encode(&pcrs[1]))),
                        ("pcr2", s(&hex_encode(&pcrs[2]))),
                    ]),
                )]),
            ),
        ])
    }

    /// A bundle around `statement`: signed by `signers` (dev labels), with a Rekor proof whose hashedrekord is under
    /// the first signer, a one-leaf tree and a checkpoint of the dev log origin signed by the dev key `log_label`
    /// (`LOG_LABEL` for a valid one), the committed staging targets and an empty `root` array.
    pub fn bundle_with(statement: &Value, signers: &[&str], log_label: &str) -> Vec<u8> {
        let payload = canonicalize(statement);
        let digest = signing_digest(RELEASE_PAYLOAD_TYPE.as_bytes(), &payload);
        let key_obj = |label: &str| {
            obj(vec![
                ("keytype", s("ecdsa")),
                ("keyval", obj(vec![("public", s(&hex_encode(&point(label))))])),
                ("scheme", s("ecdsa-sha2-nistp256")),
                ("x-shipside-hardware", s("dev")),
            ])
        };
        let signatures = signers
            .iter()
            .map(|l| obj(vec![("keyid", s(&key_id(&key_obj(l)))), ("sig", s(&base64_encode(&sign(l, &digest))))]))
            .collect();
        let entry_signer = signers.first().copied().unwrap_or(SIGNERS[0]);
        let body = canonicalize(&obj(vec![
            ("apiVersion", s("0.0.1")),
            ("kind", s("hashedrekord")),
            (
                "spec",
                obj(vec![
                    ("data", obj(vec![("hash", obj(vec![("algorithm", s("sha256")), ("value", s(&hex_encode(&digest)))]))])),
                    (
                        "signature",
                        obj(vec![
                            ("content", s(&base64_encode(&sign(entry_signer, &digest)))),
                            ("publicKey", obj(vec![("content", s(&base64_encode(pem(&point(entry_signer)).as_bytes())))])),
                        ]),
                    ),
                ]),
            ),
        ]));
        let root = leaf_hash(&body);
        let text = format!("{LOG_ORIGIN}\n1\n{}\n", base64_encode(&root));
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&point(log_label));
        let mut blob = Sha256::digest(&spki)[..4].to_vec();
        let note_digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        blob.extend_from_slice(&sign(log_label, &note_digest));
        let name = LOG_ORIGIN.split(' ').next().unwrap_or(LOG_ORIGIN);
        let checkpoint = format!("{text}\n\u{2014} {name} {}\n", base64_encode(&blob));
        let rekor = obj(vec![
            ("logIndex", Value::Int(0)),
            ("leafIndex", Value::Int(0)),
            ("treeSize", Value::Int(1)),
            ("rootHash", s(&hex_encode(&root))),
            ("hashes", Value::Array(vec![])),
            ("body", s(&base64_encode(&body))),
            ("checkpoint", s(&base64_encode(checkpoint.as_bytes()))),
        ]);
        let release = obj(vec![
            ("payloadType", s(RELEASE_PAYLOAD_TYPE)),
            ("payload", s(&base64_encode(&payload))),
            ("signatures", Value::Array(signatures)),
            ("rekor", rekor),
        ]);
        let targets = parse(STAGING_TARGETS).expect("committed staging targets");
        canonicalize(&obj(vec![
            ("mediaType", s(BUNDLE_MEDIA_TYPE)),
            ("root", Value::Array(vec![])),
            ("targets", targets),
            ("release", release),
        ]))
    }

    /// The dev bundle for a release: signer-1 and signer-2, logged in the dev log.
    pub fn bundle(sequence: u64, pcrs: &[[u8; 48]; 3], predecessors: &[[u8; 32]]) -> Vec<u8> {
        bundle_with(&statement(sequence, pcrs, predecessors), &SIGNERS[..2], LOG_LABEL)
    }

    /// The dev release, verified under the staging trust at `now_ms`.
    pub fn release(sequence: u64, pcrs: &[[u8; 48]; 3], predecessors: &[[u8; 32]], now_ms: u64) -> Result<Release> {
        super::verify(&bundle(sequence, pcrs, predecessors), &staging_trust(), now_ms)
            .map_err(|e| VaultError::internal(format!("dev bundle does not verify: {}", e.message)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-25 12:00 UTC.
    const NOW_MS: u64 = 1_795_608_000_000;

    #[test]
    fn dev_bundle_verifies_under_the_staging_root() {
        let pcrs = [[1u8; 48], [2u8; 48], [3u8; 48]];
        let r = dev::release(1, &pcrs, &[], NOW_MS).unwrap();
        assert_eq!((r.sequence, r.pcrs, r.predecessors.len()), (1, pcrs, 0));
        let r2 = dev::release(2, &pcrs, &[r.id], NOW_MS).unwrap();
        assert!(r2.lists_predecessor(&r.id));
        assert_ne!(r.id, r2.id);
        // Deterministic (RFC 6979): the same release has the same id.
        assert_eq!(dev::release(1, &pcrs, &[], NOW_MS).unwrap().id, r.id);
    }

    #[test]
    fn dev_bundle_needs_two_signers_the_dev_log_and_the_staging_channel() {
        let st = dev::statement(1, &[[1u8; 48]; 3], &[]);
        let trust = dev::staging_trust();
        let code = |b: Vec<u8>| verify(&b, &trust, NOW_MS).unwrap_err().message;
        assert!(code(dev::bundle_with(&st, &dev::SIGNERS[..1], dev::LOG_LABEL)).ends_with("E_RELEASE_SIGNATURES"));
        assert!(code(dev::bundle_with(&st, &dev::SIGNERS[..2], "not-the-log")).ends_with("E_REKOR_CHECKPOINT"));
        let production = Trust::new(dev::STAGING_ROOT, "production").unwrap();
        assert!(verify(&dev::bundle_with(&st, &dev::SIGNERS[..2], dev::LOG_LABEL), &production, NOW_MS)
            .unwrap_err()
            .message
            .ends_with("E_CHANNEL"));
        // Past the staging targets' expiry (2027-11-26).
        let late = verify(&dev::bundle(1, &[[1u8; 48]; 3], &[]), &trust, 1_827_273_600_000).unwrap_err().message;
        assert!(late.ends_with("E_TARGETS_EXPIRED"), "{late}");
    }

    #[test]
    fn staging_root_has_dev_keys() {
        assert!(dev::staging_trust().has_dev_keys());
        assert!(Trust::new(b"{\"_type\":\"placeholder\"}", "production").is_err());
    }
}
