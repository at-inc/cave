//! Key derivation (spec §1), Ed25519 signatures over JCS, HPKE (RFC 9180 base mode,
//! DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305) and randomness.

use ed25519_dalek::{Signer, Verifier};
use hkdf::Hkdf;
use hpke::{Deserializable, Serializable};
use rand_core::{OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::b64;
use crate::error::{crypto_err, Result, VaultError};
use crate::jcs;

pub const INFO_SIGN: &str = "aside.root.sign.v1";
pub const INFO_LOG: &str = "aside.root.log.v1";
pub const INFO_COOKIE_JAR: &str = "aside.root.cookie-jar.v1";
pub const INFO_CONNECTORS: &str = "aside.root.connectors.v1";
pub const HPKE_INFO_LEASE: &[u8] = b"aside.lease.v1";
pub const HPKE_INFO_LOG: &[u8] = b"aside.log.v1";
pub const HPKE_INFO_FORWARD: &[u8] = b"aside.forward.v1";

/// HKDF-SHA256 with an empty salt, as `@aside/crypto` `hkdfSha256`.
pub fn hkdf32(ikm: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(&[]), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn hmac256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac::<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// Constant-time equality for MACs and nonces.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ── Ed25519 over JCS ─────────────────────────────────────────────────────────

pub fn verifying_key(bytes: &[u8; 32]) -> Result<ed25519_dalek::VerifyingKey> {
    ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(crypto_err)
}

/// Verifies `value[sig_field]` over JCS(value without `omit`).
pub fn verify_json(value: &Value, sig_field: &str, omit: &[&str], key: &ed25519_dalek::VerifyingKey) -> Result<()> {
    let sig = value
        .get(sig_field)
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::invalid(format!("missing {sig_field}")))?;
    let sig = ed25519_dalek::Signature::from_bytes(&b64::decode_n::<64>(sig)?);
    let msg = jcs::without(value, omit)?;
    key.verify_strict(&msg, &sig).map_err(|_| VaultError::forbidden("signature does not verify"))
}

pub fn sign_json(value: &mut Value, key: &ed25519_dalek::SigningKey) -> Result<()> {
    let msg = jcs::without(value, &["sig"])?;
    let sig = key.sign(&msg);
    value
        .as_object_mut()
        .ok_or_else(|| VaultError::internal("sign non-object"))?
        .insert("sig".into(), Value::String(b64::encode(sig.to_bytes())));
    Ok(())
}

/// The account signing key a device derives from R (spec §1). Used by tests and fixtures; the enclave never holds R.
pub fn account_signing_key(root: &[u8]) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&hkdf32(root, INFO_SIGN))
}

/// The log key pair a device derives from R: the HKDF output is the X25519 secret scalar (clamped by X25519).
pub fn log_secret(root: &[u8]) -> x25519_dalek::StaticSecret {
    x25519_dalek::StaticSecret::from(*hkdf32(root, INFO_LOG))
}

// ── HPKE ─────────────────────────────────────────────────────────────────────

type Kem = hpke::kem::X25519HkdfSha256;
type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

/// HPKE single-shot seal; wire form is `enc (32 bytes) || ciphertext`.
pub fn hpke_seal(recipient_pub: &[u8; 32], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient_pub).map_err(crypto_err)?;
    let (enc, ct) = hpke::single_shot_seal::<Aead, Kdf, Kem, _>(&hpke::OpModeS::Base, &pk, info, plaintext, aad, &mut OsRng)
        .map_err(crypto_err)?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn hpke_open(recipient_priv: &[u8; 32], info: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 32 + 16 {
        return Err(VaultError::invalid("sealed payload too short"));
    }
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(recipient_priv).map_err(crypto_err)?;
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&sealed[..32]).map_err(crypto_err)?;
    hpke::single_shot_open::<Aead, Kdf, Kem>(&hpke::OpModeR::Base, &sk, &enc, info, &sealed[32..], aad)
        .map(Zeroizing::new)
        .map_err(crypto_err)
}

/// X25519 public key of a secret, as HPKE uses it.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_round_trip_and_aad_binding() {
        let sk = random::<32>();
        let pk = x25519_public(&sk);
        let sealed = hpke_seal(&pk, HPKE_INFO_LEASE, b"aad", b"secret").unwrap();
        assert_eq!(&**hpke_open(&sk, HPKE_INFO_LEASE, b"aad", &sealed).unwrap(), b"secret");
        assert!(hpke_open(&sk, HPKE_INFO_LEASE, b"other", &sealed).is_err());
        assert!(hpke_open(&sk, HPKE_INFO_LOG, b"aad", &sealed).is_err());
    }

    #[test]
    fn sign_and_verify_json() {
        let key = account_signing_key(&[7u8; 32]);
        let mut v = serde_json::json!({"v": 1, "kind": "revoke", "base": 3});
        sign_json(&mut v, &key).unwrap();
        verify_json(&v, "sig", &["sig"], &key.verifying_key()).unwrap();
        v["base"] = 4.into();
        assert!(verify_json(&v, "sig", &["sig"], &key.verifying_key()).is_err());
    }
}
