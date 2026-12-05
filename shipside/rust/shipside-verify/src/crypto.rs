//! Keys, signatures, DSSE pre-authentication encoding and key ids
//! (FORMAT.md §3, §4, §4.1).

use alloc::string::String;
use alloc::vec::Vec;

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::encoding::{base64_decode, hex_encode};
use crate::json::{canonicalize, write_u64, Value};

/// DER prefix of a P-256 SubjectPublicKeyInfo with an uncompressed point:
/// SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING 00 || point }.
pub const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A validated P-256 public key: an uncompressed point on the curve.
#[derive(Clone, Debug)]
pub struct PublicKey {
    point: [u8; 65],
    vk: VerifyingKey,
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.point == other.point
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// Parse a 65-byte uncompressed SEC1 point `04 || X || Y`; it must be on
    /// the curve (the identity has no such encoding).
    pub fn from_point(bytes: &[u8]) -> Option<PublicKey> {
        let point: [u8; 65] = bytes.try_into().ok()?;
        if point[0] != 0x04 {
            return None;
        }
        let vk = VerifyingKey::from_sec1_bytes(&point).ok()?;
        Some(PublicKey { point, vk })
    }

    /// The 65-byte uncompressed point.
    pub fn point(&self) -> &[u8; 65] {
        &self.point
    }

    /// The 91-byte DER SubjectPublicKeyInfo.
    pub fn spki_der(&self) -> [u8; 91] {
        let mut out = [0u8; 91];
        let (head, tail) = out.split_at_mut(SPKI_PREFIX.len());
        head.copy_from_slice(&SPKI_PREFIX);
        tail.copy_from_slice(&self.point);
        out
    }

    /// The checkpoint key hint: the first 4 bytes of SHA-256(SPKI DER).
    pub fn key_hint(&self) -> [u8; 4] {
        let h = sha256(&self.spki_der());
        [h[0], h[1], h[2], h[3]]
    }

    /// Whether `der` is a valid DER signature (§3) by this key over the
    /// 32-byte `digest`. High-S signatures are accepted.
    pub fn verify_der(&self, digest: &[u8; 32], der: &[u8]) -> bool {
        match parse_der_signature(der) {
            Some(sig) => self.verify(digest, &sig),
            None => false,
        }
    }

    /// Verify a parsed signature over the 32-byte `digest`.
    pub fn verify(&self, digest: &[u8; 32], sig: &Signature) -> bool {
        // ECDSA validity does not depend on the sign of s; normalize so that
        // a verifier that insists on low-S would give the same answer.
        let sig = sig.normalize_s().unwrap_or(*sig);
        self.vk.verify_prehash(digest, &sig).is_ok()
    }
}

/// Parse one DER INTEGER per FORMAT.md §3: tag 02, single-byte length 1 to
/// 33, minimal two's complement, non-negative. Returns the value as 32
/// big-endian bytes and the remaining input.
fn der_integer(input: &[u8]) -> Option<([u8; 32], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != 0x02 {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    let len = usize::from(len);
    if !(1..=33).contains(&len) || rest.len() < len {
        return None;
    }
    let (int, rest) = rest.split_at(len);
    let (&first, after_first) = int.split_first()?;
    if first & 0x80 != 0 {
        return None; // negative
    }
    let digits = if first == 0 {
        match after_first.first() {
            None => int, // the value zero, encoded minimally as 00
            Some(&next) if next >= 0x80 => after_first,
            Some(_) => return None, // non-minimal leading zero
        }
    } else {
        int
    };
    if digits.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    let start = out.len().checked_sub(digits.len())?;
    out.get_mut(start..)?.copy_from_slice(digits);
    Some((out, rest))
}

/// Parse an ECDSA-Sig-Value with exactly the grammar of FORMAT.md §3:
/// `30 L 02 Lr r 02 Ls s`, single-byte lengths, minimal integers, nothing
/// trailing, and `1 <= r, s <= n - 1`. Returns `None` on any deviation.
pub fn parse_der_signature(der: &[u8]) -> Option<Signature> {
    let (&tag, rest) = der.split_first()?;
    if tag != 0x30 {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    if len >= 0x80 || usize::from(len) != rest.len() {
        return None;
    }
    let (r, rest) = der_integer(rest)?;
    let (s, rest) = der_integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    // from_scalars rejects zero and values >= n.
    Signature::from_scalars(r, s).ok()
}

/// Parse a DER signature into fixed `r || s` (64 bytes), or `None` if it is
/// not valid per FORMAT.md §3.
pub fn parse_der_signature_bytes(der: &[u8]) -> Option<[u8; 64]> {
    let sig = parse_der_signature(der)?;
    let (r, s) = sig.split_bytes();
    let mut out = [0u8; 64];
    let (a, b) = out.split_at_mut(32);
    a.copy_from_slice(&r);
    b.copy_from_slice(&s);
    Some(out)
}

/// DSSE pre-authentication encoding:
/// `"DSSEv1" SP len(type) SP type SP len(payload) SP payload`.
pub fn pae(payload_type: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(payload_type.len()).saturating_add(48));
    out.extend_from_slice(b"DSSEv1 ");
    write_u64(payload_type.len() as u64, &mut out);
    out.push(b' ');
    out.extend_from_slice(payload_type);
    out.push(b' ');
    write_u64(payload.len() as u64, &mut out);
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

/// The signing digest `SHA-256(PAE(payloadType, payload))`. Its hex form is
/// the release id of a release envelope.
pub fn signing_digest(payload_type: &[u8], payload: &[u8]) -> [u8; 32] {
    sha256(&pae(payload_type, payload))
}

/// The key id of a key object: `hex(SHA-256(canonical(key object)))`.
pub fn key_id(key_object: &Value) -> String {
    hex_encode(&sha256(&canonicalize(key_object)))
}

const PEM_BEGIN: &[u8] = b"-----BEGIN PUBLIC KEY-----\n";
const PEM_END: &[u8] = b"\n-----END PUBLIC KEY-----";

/// Parse a PEM public key as stored in a Rekor `hashedrekord` entry
/// (FORMAT.md §4.1, Appendix B.5): `-----BEGIN PUBLIC KEY-----\n`, one or
/// more non-empty base64 lines joined by `\n` (any length), then
/// `\n-----END PUBLIC KEY-----` and an optional final `\n`. The
/// concatenated base64 must be canonical and decode to the 91-byte P-256
/// SPKI with an on-curve point.
pub fn parse_pem_public_key(pem: &[u8]) -> Option<PublicKey> {
    let rest = pem.strip_prefix(PEM_BEGIN)?;
    let rest = rest.strip_suffix(b"\n").unwrap_or(rest);
    let body = rest.strip_suffix(PEM_END)?;
    let mut joined = String::new();
    for line in body.split(|&c| c == b'\n') {
        if line.is_empty() {
            return None;
        }
        for &c in line {
            joined.push(char::from(c));
        }
    }
    let der = base64_decode(&joined)?;
    let point = der.strip_prefix(&SPKI_PREFIX[..])?;
    PublicKey::from_point(point)
}
