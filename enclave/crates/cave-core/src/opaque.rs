//! Enclave password recovery: the OPAQUE (RFC 9807) server with `@serenity-kit/opaque`'s default suite
//! (ristretto255 OPRF, TripleDH over ristretto255 with SHA-512). The KSF runs only on the client, so the server
//! suite's KSF type never runs. Login state is sealed back to the client, so any replica can finish a login.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use opaque_ke::{
    CipherSuite, CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup,
};
use serde_json::json;
use zeroize::Zeroizing;

use crate::b64;
use crate::error::{crypto_err, Result, VaultError};
use crate::keys;

pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = opaque_ke::ksf::Identity;
}

pub const LOGIN_STATE_TTL_MS: u64 = 5 * 60_000;

fn setup(bytes: &[u8]) -> Result<ServerSetup<Suite>> {
    ServerSetup::<Suite>::deserialize(bytes).map_err(|_| VaultError::internal("OPAQUE server setup"))
}

fn opaque_err<E>(_: E) -> VaultError {
    VaultError::invalid("OPAQUE message rejected")
}

pub fn register_start(setup_bytes: &[u8], user_id: &str, request: &[u8]) -> Result<Vec<u8>> {
    let req = RegistrationRequest::<Suite>::deserialize(request).map_err(opaque_err)?;
    let res = ServerRegistration::<Suite>::start(&setup(setup_bytes)?, req, user_id.as_bytes()).map_err(opaque_err)?;
    Ok(res.message.serialize().to_vec())
}

/// The registration record the server stores (`ServerRegistration`), from the client's upload.
pub fn register_finish(upload: &[u8]) -> Result<Vec<u8>> {
    let upload = RegistrationUpload::<Suite>::deserialize(upload).map_err(opaque_err)?;
    Ok(ServerRegistration::<Suite>::finish(upload).serialize().to_vec())
}

fn state_key(mac: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    keys::hkdf32(mac, "aside.opaque.login-state.v1")
}

/// Returns `(credentialResponse, loginId)`; `loginId` is the server login state sealed under a key only the
/// release's replicas hold, bound to the user and an expiry.
pub fn login_start(setup_bytes: &[u8], mac: &[u8; 32], user_id: &str, record: &[u8], request: &[u8], now: u64) -> Result<(Vec<u8>, String)> {
    let record = ServerRegistration::<Suite>::deserialize(record).map_err(|_| VaultError::internal("stored OPAQUE record"))?;
    let req = CredentialRequest::<Suite>::deserialize(request).map_err(opaque_err)?;
    let res = ServerLogin::start(
        &mut rand_core::OsRng,
        &setup(setup_bytes)?,
        Some(record),
        req,
        user_id.as_bytes(),
        ServerLoginParameters::default(),
    )
    .map_err(opaque_err)?;
    let state = Zeroizing::new(res.state.serialize().to_vec());
    let exp = now + LOGIN_STATE_TTL_MS;
    let nonce = keys::random::<24>();
    let aad = format!("{user_id}|{exp}");
    let ct = XChaCha20Poly1305::new((&*state_key(mac)).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &state, aad: aad.as_bytes() })
        .map_err(crypto_err)?;
    let id = json!({"exp": exp, "n": b64::encode(nonce), "s": b64::encode(ct)});
    Ok((res.message.serialize().to_vec(), b64::encode(id.to_string())))
}

/// Verifies the client's finalization. `Ok(())` means the client knew the password.
pub fn login_finish(mac: &[u8; 32], user_id: &str, login_id: &str, finalization: &[u8], now: u64) -> Result<()> {
    let bad = || VaultError::invalid("login state is invalid or expired");
    let id: serde_json::Value = serde_json::from_slice(&b64::decode(login_id)?).map_err(|_| bad())?;
    let exp = id["exp"].as_u64().ok_or_else(bad)?;
    if now > exp {
        return Err(bad());
    }
    let nonce = b64::decode(id["n"].as_str().ok_or_else(bad)?)?;
    if nonce.len() != 24 {
        return Err(bad());
    }
    let aad = format!("{user_id}|{exp}");
    let state = Zeroizing::new(
        XChaCha20Poly1305::new((&*state_key(mac)).into())
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: &b64::decode(id["s"].as_str().ok_or_else(bad)?)?, aad: aad.as_bytes() })
            .map_err(|_| bad())?,
    );
    let state = ServerLogin::<Suite>::deserialize(&state).map_err(|_| bad())?;
    let fin = CredentialFinalization::<Suite>::deserialize(finalization).map_err(opaque_err)?;
    state
        .finish(fin, ServerLoginParameters::default())
        .map(|_| ())
        .map_err(|_| VaultError::forbidden("wrong password"))
}
