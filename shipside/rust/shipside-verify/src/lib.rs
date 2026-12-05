//! Reference verifier for Shipside release bundles, format v1.
//!
//! [`verify_bundle`] implements the algorithm of `spec/FORMAT.md` §7.3 step
//! by step and returns the error code of the first failing check. After a
//! successful verification, check each installed file with
//! [`verify_artifact`] (or [`verify_artifact_digest`]), and persist
//! [`Verified::new_state`] and [`Verified::root_payload`] only after
//! installing.
//!
//! The crate is `no_std` (it needs `alloc`), contains no unsafe code, does
//! not panic on any input, bounds JSON recursion at depth 32 and enforces the
//! size limits of the format (8 MiB bundles, 1 MiB payloads). It depends only
//! on `p256` (ECDSA verification) and `sha2`.
//!
//! ```no_run
//! use shipside_verify::{verify_bundle, verify_artifact, Inputs, State};
//! # fn run(bundle: &[u8], root: &[u8], image: &[u8]) -> Result<(), shipside_verify::Error> {
//! let inputs = Inputs {
//!     trusted_root: root,
//!     state: State { root_version: 1, targets_version: 0, floor: 0 },
//!     now: 1_795_000_000,
//!     product: "cave",
//!     channel: "production",
//! };
//! let verified = verify_bundle(bundle, &inputs)?;
//! verify_artifact(&verified.statement, "cave.eif", image)?;
//! let pcrs = shipside_verify::nitro(&verified.statement)?;
//! # let _ = pcrs; Ok(()) }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

extern crate alloc;

mod crypto;
mod encoding;
mod error;
mod json;
mod metadata;
mod transparency;
mod verify;

pub use error::Error;
pub use metadata::{nitro, Artifact, Builder, NitroMeasurements, Provenance, Source, Statement};
pub use verify::{
    parse_statement_payload, verify_artifact, verify_artifact_digest, verify_bundle, Inputs, State, Verified,
    BUNDLE_MEDIA_TYPE, MAX_BUNDLE_SIZE, MAX_PAYLOAD_SIZE, RELEASE_PAYLOAD_TYPE, TUF_PAYLOAD_TYPE,
};

/// Building blocks of the format, exported so that tooling and verifiers in
/// other languages can mirror them exactly.
pub mod primitives {
    /// Shipside JSON (FORMAT.md §2).
    pub mod json {
        pub use crate::json::{canonicalize, parse, parse_canonical, JsonError, Value, MAX_DEPTH, MAX_INTEGER};
    }
    pub use crate::crypto::{
        key_id, pae, parse_der_signature, parse_der_signature_bytes, parse_pem_public_key, sha256, signing_digest,
        PublicKey, SPKI_PREFIX,
    };
    pub use crate::encoding::{
        base64_decode, base64_encode, hex_decode, hex_decode_array, hex_encode, is_artifact_name, is_id,
        parse_timestamp,
    };
    pub use crate::transparency::{leaf_hash, node_hash, verify_checkpoint, verify_inclusion, Log};
}
