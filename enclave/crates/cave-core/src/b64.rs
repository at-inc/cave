//! Base64: url-safe unpadded on output (spec §4); decoders accept url-safe or standard, padded or not.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::error::{Result, VaultError};

pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Standard padded base64, the encoding of today's item envelopes (`@aside/crypto` `toBase64`).
pub fn encode_std(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

/// Strict wire decoding: canonical url-safe unpadded base64 only (format change 9).
pub fn decode(text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| VaultError::invalid("bad base64 (expected canonical url-safe unpadded)"))
}

/// Lenient decoding for item envelopes (standard padded base64) and library outputs (OPAQUE, Rekor).
pub fn decode_any(text: &str) -> Result<Vec<u8>> {
    let normalized: String = text
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    URL_SAFE_NO_PAD.decode(normalized).map_err(|_| VaultError::invalid("bad base64"))
}

pub fn decode_n<const N: usize>(text: &str) -> Result<[u8; N]> {
    decode(text)?
        .try_into()
        .map_err(|_| VaultError::invalid(format!("expected {N} bytes")))
}
