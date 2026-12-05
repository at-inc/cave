//! Rekor transparency: RFC 9162 inclusion proofs (FORMAT.md §4.2) and
//! signed-note checkpoints (FORMAT.md §4.3).

use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::crypto::{sha256, PublicKey};
use crate::encoding::base64_decode;
use crate::json::write_u64;

/// A transparency log trusted by a root (`x-shipside.logs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    /// The checkpoint origin line, for example `rekor.sigstore.dev - 1193050959916656506`.
    pub origin: String,
    /// The log's checkpoint signing key.
    pub key: PublicKey,
}

/// Leaf hash `SHA-256(0x00 || leaf)`.
pub fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    h.finalize().into()
}

/// Node hash `SHA-256(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Verify an inclusion proof with the RFC 9162 §2.1.3.2 algorithm.
pub fn verify_inclusion(
    leaf: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    hashes: &[[u8; 32]],
    root_hash: &[u8; 32],
) -> bool {
    if leaf_index >= tree_size {
        return false;
    }
    let mut fn_ = leaf_index;
    // tree_size > leaf_index >= 0, so tree_size >= 1.
    let mut sn = tree_size.saturating_sub(1);
    let mut r = *leaf;
    for p in hashes {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root_hash
}

const EM_DASH_SPACE: &[u8] = &[0xe2, 0x80, 0x94, 0x20];

/// Check a signed-note checkpoint (FORMAT.md §4.3) against the trusted logs,
/// the proof's tree size and root hash.
pub fn verify_checkpoint(note: &[u8], logs: &[Log], tree_size: u64, root_hash: &[u8; 32]) -> bool {
    let Some(split) = note.windows(2).position(|w| w == b"\n\n") else {
        return false;
    };
    let (Some(text), Some(rest)) = (note.get(..split.saturating_add(1)), note.get(split.saturating_add(2)..)) else {
        return false;
    };
    // `text` ends with the first `\n` of the blank-line separator.
    let Some(text_body) = text.strip_suffix(b"\n") else {
        return false;
    };
    let mut lines = text_body.split(|&c| c == b'\n');
    let (Some(origin), Some(size), Some(root)) = (lines.next(), lines.next(), lines.next()) else {
        return false;
    };
    let candidates: Vec<&Log> = logs.iter().filter(|l| l.origin.as_bytes() == origin).collect();
    if candidates.is_empty() {
        return false;
    }
    let mut size_text = Vec::new();
    write_u64(tree_size, &mut size_text);
    if size != size_text.as_slice() {
        return false;
    }
    let root_text: String = root.iter().map(|&c| char::from(c)).collect();
    match base64_decode(&root_text) {
        Some(decoded) if decoded.as_slice() == root_hash.as_slice() => {}
        _ => return false,
    }
    let digest = sha256(text);
    for line in rest.split(|&c| c == b'\n') {
        // `— <name> <base64>`: a non-empty name without spaces and exactly
        // one space before the base64 (Appendix B.9); other lines are ignored.
        let Some(after) = line.strip_prefix(EM_DASH_SPACE) else {
            continue;
        };
        let mut parts = after.split(|&c| c == b' ');
        let (Some(name), Some(sig_text), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let sig_text: String = sig_text.iter().map(|&c| char::from(c)).collect();
        let Some(blob) = base64_decode(&sig_text) else {
            continue;
        };
        let (Some(hint), Some(der)) = (blob.get(..4), blob.get(4..)) else {
            continue;
        };
        for log in &candidates {
            if hint == log.key.key_hint().as_slice() && log.key.verify_der(&digest, der) {
                return true;
            }
        }
    }
    false
}
