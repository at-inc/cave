//! Verification error codes (FORMAT.md §7.6).

use core::fmt;

/// A verification failure. Every failure of [`crate::verify_bundle`] and
/// [`crate::verify_artifact`] is exactly one of these; the variant is the code
/// of the first failing check in FORMAT.md §7.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// `E_PARSE`: not Shipside JSON, or over a size limit.
    Parse,
    /// `E_NONCANONICAL`: a payload is not in canonical form.
    NonCanonical,
    /// `E_SCHEMA`: a member is missing, has the wrong type or violates a rule.
    Schema,
    /// `E_KEYID`: a key is stored under an id that is not its hash.
    KeyId,
    /// `E_PAYLOAD_TYPE`: envelope of the wrong type.
    PayloadType,
    /// `E_ROOT_VERSION`: root chain not consecutive.
    RootVersion,
    /// `E_ROOT_SIGNATURES`: a new root lacks the old or its own root threshold.
    RootSignatures,
    /// `E_HOLDERS`: a new root adds a key without its proof of possession,
    /// moves a key to another holder, or changes a holder's keys without that
    /// holder's consent or a recovery marker.
    Holders,
    /// `E_ROOT_EXPIRED`: newest root expired.
    RootExpired,
    /// `E_ROOT_ROLLBACK`: newest root older than one accepted before.
    RootRollback,
    /// `E_TARGETS_SIGNATURES`: targets lacks the root's targets threshold.
    TargetsSignatures,
    /// `E_TARGETS_EXPIRED`: targets expired.
    TargetsExpired,
    /// `E_TARGETS_ROLLBACK`: targets older than one accepted before.
    TargetsRollback,
    /// `E_PRODUCT`: release is for another product.
    Product,
    /// `E_CHANNEL`: release is for another channel.
    Channel,
    /// `E_NO_DELEGATION`: targets delegates no role for the product.
    NoDelegation,
    /// `E_RELEASE_SIGNATURES`: release lacks the product role's threshold.
    ReleaseSignatures,
    /// `E_BUILDER`: builder not approved for the product.
    Builder,
    /// `E_FLOOR`: sequence below the floor.
    Floor,
    /// `E_REKOR_ENTRY`: log entry missing, malformed or for another digest.
    RekorEntry,
    /// `E_REKOR_SIGNER`: log entry not under a counted signer.
    RekorSigner,
    /// `E_REKOR_INCLUSION`: inclusion proof does not verify.
    RekorInclusion,
    /// `E_REKOR_CHECKPOINT`: checkpoint unknown, mismatched or badly signed.
    RekorCheckpoint,
    /// `E_ARTIFACT`: artifact not listed, or wrong size or digest.
    Artifact,
}

const ALL: [Error; 24] = [
    Error::Parse,
    Error::NonCanonical,
    Error::Schema,
    Error::KeyId,
    Error::PayloadType,
    Error::RootVersion,
    Error::RootSignatures,
    Error::Holders,
    Error::RootExpired,
    Error::RootRollback,
    Error::TargetsSignatures,
    Error::TargetsExpired,
    Error::TargetsRollback,
    Error::Product,
    Error::Channel,
    Error::NoDelegation,
    Error::ReleaseSignatures,
    Error::Builder,
    Error::Floor,
    Error::RekorEntry,
    Error::RekorSigner,
    Error::RekorInclusion,
    Error::RekorCheckpoint,
    Error::Artifact,
];

impl Error {
    /// The stable wire code, for example `"E_PARSE"`.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Parse => "E_PARSE",
            Error::NonCanonical => "E_NONCANONICAL",
            Error::Schema => "E_SCHEMA",
            Error::KeyId => "E_KEYID",
            Error::PayloadType => "E_PAYLOAD_TYPE",
            Error::RootVersion => "E_ROOT_VERSION",
            Error::RootSignatures => "E_ROOT_SIGNATURES",
            Error::Holders => "E_HOLDERS",
            Error::RootExpired => "E_ROOT_EXPIRED",
            Error::RootRollback => "E_ROOT_ROLLBACK",
            Error::TargetsSignatures => "E_TARGETS_SIGNATURES",
            Error::TargetsExpired => "E_TARGETS_EXPIRED",
            Error::TargetsRollback => "E_TARGETS_ROLLBACK",
            Error::Product => "E_PRODUCT",
            Error::Channel => "E_CHANNEL",
            Error::NoDelegation => "E_NO_DELEGATION",
            Error::ReleaseSignatures => "E_RELEASE_SIGNATURES",
            Error::Builder => "E_BUILDER",
            Error::Floor => "E_FLOOR",
            Error::RekorEntry => "E_REKOR_ENTRY",
            Error::RekorSigner => "E_REKOR_SIGNER",
            Error::RekorInclusion => "E_REKOR_INCLUSION",
            Error::RekorCheckpoint => "E_REKOR_CHECKPOINT",
            Error::Artifact => "E_ARTIFACT",
        }
    }

    /// The error with the given wire code, if there is one.
    pub fn from_code(code: &str) -> Option<Error> {
        ALL.iter().copied().find(|e| e.code() == code)
    }

    /// Every error code, in the order of FORMAT.md §7.6.
    pub fn all() -> &'static [Error] {
        &ALL
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl core::error::Error for Error {}
