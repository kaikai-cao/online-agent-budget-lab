//! P2.5.1-C.1 ResourceEdgeRoot Trust Adapter.
//!
//! This crate adds a server-side trust boundary around the already frozen
//! three-proof verifier. It does not modify R1CS, Groth16 keys, or the frozen
//! verifier. A caller supplies only a root id; the adapter derives the trusted
//! root commitment from a fully validated `VerifiedRootRecord`.

use std::fmt;

pub mod anchor_store;
pub(crate) mod clock;
pub mod freshness;
pub mod identity;
pub mod projection;
pub mod publisher_registry;
pub mod record;
pub mod signature;
#[cfg(any(test, feature = "b2-1-r1-test-hooks"))]
pub(crate) mod test_hooks;
pub mod verifier_adapter;

/// Fail-closed errors shared by all trust-adapter stages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustError {
    InvalidRootId,
    InvalidPublisherKeyId,
    InvalidResourceScopeId,
    InvalidDomain,
    InvalidSchema,
    InvalidIdentityDomain,
    InvalidIdentitySchema,
    InvalidIdentityEncoding(&'static str),
    InvalidFrEncoding(&'static str),
    InvalidU64Encoding(&'static str),
    InvalidSignature,
    RootCommitmentMismatch,
    UnknownPublisher,
    UnknownRootIdentityBinding,
    RootIdentityBindingMismatch,
    RootIdScopeConflict,
    RevokedPublisherKey,
    PublisherKeyNotYetValid,
    PublisherKeyExpired,
    PublisherCommitmentMismatch,
    InvalidValidityWindow,
    RegistryUnavailable,
    UnknownRootId,
    ClockUnavailable,
    ClockRollback,
    LegacyAnchorRequiresMigration,
    StaleMapEpoch,
    MappingVersionRollback,
    LedgerStateVersionRollback,
    SameVersionContentConflict,
    AnchorStoreUnavailable,
    ConcurrentAnchorUpdate,
    DuplicatePublisherKeyId,
    ConfigBindingMismatch,
    ConfigGenerationMismatch,
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidRootId => "root id must be non-empty and at most 128 bytes".to_string(),
            Self::InvalidPublisherKeyId => {
                "publisher key id must be non-empty and at most 128 bytes".to_string()
            }
            Self::InvalidResourceScopeId => {
                "resource scope id must be non-empty, NUL-free, and at most 128 bytes".to_string()
            }
            Self::InvalidDomain => {
                "RootRecord domain does not match the frozen signature domain".to_string()
            }
            Self::InvalidSchema => {
                "RootRecord schema does not match the frozen signature schema".to_string()
            }
            Self::InvalidIdentityDomain => {
                "RootIdentityBinding domain does not match the versioned identity domain"
                    .to_string()
            }
            Self::InvalidIdentitySchema => {
                "RootIdentityBinding schema does not match the versioned identity schema"
                    .to_string()
            }
            Self::InvalidIdentityEncoding(field) => {
                format!("RootIdentityBinding {field} has invalid canonical encoding")
            }
            Self::InvalidFrEncoding(field) => {
                format!("{field} has non-canonical 32-byte little-endian Fr encoding")
            }
            Self::InvalidU64Encoding(field) => {
                format!("{field} is not a canonical decimal u64")
            }
            Self::InvalidSignature => {
                "Ed25519 signature is malformed or did not verify".to_string()
            }
            Self::RootCommitmentMismatch => {
                "RootRecord root_commitment does not equal resource_edge_root_commit_native"
                    .to_string()
            }
            Self::UnknownPublisher => {
                "publisher_key_id is not present in the trusted registry".to_string()
            }
            Self::UnknownRootIdentityBinding => {
                "root id is absent from the server-side identity binding directory".to_string()
            }
            Self::RootIdentityBindingMismatch => {
                "RootIdentityBinding fields do not match the RootRecord or registry key".to_string()
            }
            Self::RootIdScopeConflict => {
                "root id is already bound to a different resource_scope_id".to_string()
            }
            Self::RevokedPublisherKey => "publisher key is revoked".to_string(),
            Self::PublisherKeyNotYetValid => {
                "publisher key validity window has not started".to_string()
            }
            Self::PublisherKeyExpired => "publisher key validity window has ended".to_string(),
            Self::PublisherCommitmentMismatch => {
                "record publisher_commitment does not match the registry key".to_string()
            }
            Self::InvalidValidityWindow => {
                "publisher key validity window must satisfy valid_from < valid_until".to_string()
            }
            Self::RegistryUnavailable => {
                "publisher key registry is unavailable; fail closed".to_string()
            }
            Self::UnknownRootId => {
                "root id is absent from the server-side record directory".to_string()
            }
            Self::ClockUnavailable => "trusted wall clock reading failed; fail closed".to_string(),
            Self::ClockRollback => {
                "system clock moved below the persisted high-water mark; fail closed".to_string()
            }
            Self::LegacyAnchorRequiresMigration => {
                "legacy RootId-keyed anchor rows require explicit migration; fail closed"
                    .to_string()
            }
            Self::StaleMapEpoch => "map_epoch would roll back".to_string(),
            Self::MappingVersionRollback => "mapping_version would roll back".to_string(),
            Self::LedgerStateVersionRollback => "ledger_state_version would roll back".to_string(),
            Self::SameVersionContentConflict => {
                "same protected versions were already committed with different content".to_string()
            }
            Self::AnchorStoreUnavailable => "persistent anchor store is unavailable".to_string(),
            Self::ConcurrentAnchorUpdate => {
                "concurrent anchor update lost the transaction CAS race".to_string()
            }
            Self::DuplicatePublisherKeyId => {
                "duplicate publisher key id in trusted configuration".to_string()
            }
            Self::ConfigBindingMismatch => {
                "anchor database is bound to a different manifest fingerprint; fail closed"
                    .to_string()
            }
            Self::ConfigGenerationMismatch => {
                "anchor database config generation does not match the loaded manifest".to_string()
            }
        };
        f.write_str(&message)
    }
}

impl std::error::Error for TrustError {}
