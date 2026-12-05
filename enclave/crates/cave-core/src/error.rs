//! Errors that cross the RPC boundary. Messages never carry key material or item secrets.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Code {
    Invalid,
    /// No live lease covers the request (L1, policy step 1).
    NoLease,
    Forbidden,
    NotFound,
    Conflict,
    /// G4: the user's log was tampered with; nothing is released or granted.
    #[serde(rename = "LOG_FROZEN")]
    Frozen,
    /// Password recovery attempt limit reached.
    #[serde(rename = "RECOVERY_LOCKED")]
    Locked,
    RateLimited,
    #[serde(rename = "ASK_REQUIRED")]
    ApprovalRequired,
    Unavailable,
    Internal,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct VaultError {
    pub code: Code,
    pub message: String,
}

impl VaultError {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
    pub fn no_lease(m: impl Into<String>) -> Self {
        Self::new(Code::NoLease, m)
    }
    /// The wire code (`{code, message}` in HTTP error bodies).
    pub fn code_str(&self) -> String {
        serde_json::to_value(self.code).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
    }
    pub fn invalid(m: impl Into<String>) -> Self {
        Self::new(Code::Invalid, m)
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(Code::Forbidden, m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(Code::NotFound, m)
    }
    pub fn frozen(m: impl Into<String>) -> Self {
        Self::new(Code::Frozen, m)
    }
    pub fn unavailable(m: impl Into<String>) -> Self {
        Self::new(Code::Unavailable, m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(Code::Internal, m)
    }
    pub fn http_status(&self) -> u16 {
        match self.code {
            Code::Invalid => 400,
            Code::Forbidden | Code::ApprovalRequired | Code::NoLease => 403,
            Code::NotFound => 404,
            Code::Conflict => 409,
            Code::Frozen => 423,
            Code::Locked => 429,
            Code::RateLimited => 429,
            Code::Unavailable => 503,
            Code::Internal => 500,
        }
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Crypto failures are reported without detail: the detail can be an oracle.
pub fn crypto_err<E>(_: E) -> VaultError {
    VaultError::invalid("cryptographic check failed")
}
