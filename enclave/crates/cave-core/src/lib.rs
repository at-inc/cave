//! CAVE core, the Confidential And Verifiable Enclave behind Aside Vault (spec §3-§5, §7). Pure logic: every effect
//! goes through the traits in [`traits`], implemented by `cave` for dev mode (MinIO, file KMS, mock NSM) and Nitro mode.
//! "spec §N" in comments names a section of the Aside Vault design spec, which is internal and not published.

pub mod attest;
pub mod auth;
pub mod b64;
pub mod epoch;
pub mod error;
pub mod item;
pub mod jcs;
pub mod keys;
pub mod log;
pub mod masked;
pub mod methods;
pub mod node;
pub mod once;
pub mod opaque;
pub mod policy;
pub mod psl;
pub mod release;
pub mod service;
pub mod stage4;
pub mod state;
pub mod testing;
pub mod traits;
pub mod types;
