//! Canonical ResourceEdgeRootRecord representation and validation.

use std::collections::HashMap;
use std::fmt;

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use p2_5_1_b3_3_1_auth_scope_chain::host::{
    resource_edge_root_record_signature_message, D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
    RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA,
};
use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;

use crate::publisher_registry::PublisherKeyId;
use crate::signature::Ed25519Signature;
use crate::TrustError;

/// A field element accompanied by proof that its encoding is canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalFr(Fr);

impl CanonicalFr {
    /// Parse exactly 32 little-endian bytes and reject non-canonical values.
    pub fn from_canonical_le_bytes(bytes: &[u8]) -> Result<Self, TrustError> {
        if bytes.len() != 32 {
            return Err(TrustError::InvalidFrEncoding("field"));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(bytes);
        let value = Fr::from_le_bytes_mod_order(&raw);
        let round_trip = value.into_bigint().to_bytes_le();
        if round_trip.len() != 32 || round_trip != raw.to_vec() {
            return Err(TrustError::InvalidFrEncoding("field"));
        }
        Ok(Self(value))
    }

    /// Wrap an in-memory field element. No modular reduction is performed.
    pub fn from_fr(value: Fr) -> Self {
        Self(value)
    }

    pub fn as_fr(self) -> Fr {
        self.0
    }

    pub fn to_canonical_le_bytes(self) -> [u8; 32] {
        let bytes = self.0.into_bigint().to_bytes_le();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes[..32]);
        out
    }
}

impl fmt::Display for CanonicalFr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.to_canonical_le_bytes().iter().rev() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Parse a canonical unsigned decimal string without truncation or saturation.
pub fn parse_canonical_u64(input: &str, field: &'static str) -> Result<u64, TrustError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(TrustError::InvalidU64Encoding(field));
    }
    if bytes[0] == b'0' && bytes.len() > 1 {
        return Err(TrustError::InvalidU64Encoding(field));
    }
    if !bytes.iter().all(|byte| byte.is_ascii_digit()) {
        return Err(TrustError::InvalidU64Encoding(field));
    }
    input
        .parse::<u64>()
        .map_err(|_| TrustError::InvalidU64Encoding(field))
}

/// Stable server-side root reference; not a commitment and not caller-trusted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RootId(String);

impl RootId {
    pub fn new(value: impl Into<String>) -> Result<Self, TrustError> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            return Err(TrustError::InvalidRootId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Untrusted input projection. Every field is checked before constructing a
/// `ResourceEdgeRootRecord`; no modular reduction or silent truncation occurs.
pub struct ResourceEdgeRootRecordInput<'a> {
    pub id: &'a str,
    pub domain: &'a [u8],
    pub schema: u32,
    pub resource_edge_root_le: &'a [u8],
    pub allocation_state_commit_le: &'a [u8],
    pub mapping_version: &'a str,
    pub map_epoch: &'a str,
    pub ledger_state_version: &'a str,
    pub publisher_commitment_le: &'a [u8],
    pub publisher_key_id: &'a str,
    pub root_commitment_le: &'a [u8],
    pub signature: &'a [u8],
}

impl ResourceEdgeRootRecordInput<'_> {
    /// Build the frozen canonical Ed25519 message by calling the existing Host
    /// helper. This function never duplicates the byte layout.
    pub fn canonical_signature_message(&self) -> Result<Vec<u8>, TrustError> {
        let resource_edge_root = CanonicalFr::from_canonical_le_bytes_checked(
            self.resource_edge_root_le,
            "resource_edge_root",
        )?;
        let allocation_state_commit = CanonicalFr::from_canonical_le_bytes_checked(
            self.allocation_state_commit_le,
            "allocation_state_commit",
        )?;
        let mapping_version = parse_canonical_u64(self.mapping_version, "mapping_version")?;
        let map_epoch = parse_canonical_u64(self.map_epoch, "map_epoch")?;
        let ledger_state_version =
            parse_canonical_u64(self.ledger_state_version, "ledger_state_version")?;
        let publisher_commitment = CanonicalFr::from_canonical_le_bytes_checked(
            self.publisher_commitment_le,
            "publisher_commitment",
        )?;
        resource_edge_root_record_signature_message(
            resource_edge_root.as_fr(),
            allocation_state_commit.as_fr(),
            Fr::from(mapping_version),
            Fr::from(map_epoch),
            Fr::from(ledger_state_version),
            publisher_commitment.as_fr(),
        )
        .map_err(|_| TrustError::InvalidU64Encoding("signature_message_u64"))
    }

    fn computed_root_commitment(&self) -> Result<CanonicalFr, TrustError> {
        let resource_edge_root = CanonicalFr::from_canonical_le_bytes_checked(
            self.resource_edge_root_le,
            "resource_edge_root",
        )?;
        let allocation_state_commit = CanonicalFr::from_canonical_le_bytes_checked(
            self.allocation_state_commit_le,
            "allocation_state_commit",
        )?;
        let mapping_version = parse_canonical_u64(self.mapping_version, "mapping_version")?;
        let map_epoch = parse_canonical_u64(self.map_epoch, "map_epoch")?;
        let ledger_state_version =
            parse_canonical_u64(self.ledger_state_version, "ledger_state_version")?;
        let publisher_commitment = CanonicalFr::from_canonical_le_bytes_checked(
            self.publisher_commitment_le,
            "publisher_commitment",
        )?;
        let computed = resource_edge_root_commit_native(
            resource_edge_root.as_fr(),
            allocation_state_commit.as_fr(),
            Fr::from(mapping_version),
            Fr::from(map_epoch),
            Fr::from(ledger_state_version),
            publisher_commitment.as_fr(),
        );
        Ok(CanonicalFr::from_fr(computed))
    }
}

/// A strong-typed, fully canonical ResourceEdgeRootRecord. Construction is the
/// only place where raw API projections are accepted.
#[derive(Clone, Debug)]
pub struct ResourceEdgeRootRecord {
    id: RootId,
    domain: Vec<u8>,
    schema: u32,
    resource_edge_root: CanonicalFr,
    allocation_state_commit: CanonicalFr,
    mapping_version: u64,
    map_epoch: u64,
    ledger_state_version: u64,
    publisher_commitment: CanonicalFr,
    publisher_key_id: PublisherKeyId,
    root_commitment: CanonicalFr,
    signature: Ed25519Signature,
}

impl ResourceEdgeRootRecord {
    pub fn from_input(input: &ResourceEdgeRootRecordInput<'_>) -> Result<Self, TrustError> {
        let id = RootId::new(input.id)?;
        let publisher_key_id = PublisherKeyId::new(input.publisher_key_id)?;
        if input.domain != D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE {
            return Err(TrustError::InvalidDomain);
        }
        if input.schema != RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA {
            return Err(TrustError::InvalidSchema);
        }

        let resource_edge_root = CanonicalFr::from_canonical_le_bytes_checked(
            input.resource_edge_root_le,
            "resource_edge_root",
        )?;
        let allocation_state_commit = CanonicalFr::from_canonical_le_bytes_checked(
            input.allocation_state_commit_le,
            "allocation_state_commit",
        )?;
        let publisher_commitment = CanonicalFr::from_canonical_le_bytes_checked(
            input.publisher_commitment_le,
            "publisher_commitment",
        )?;
        let supplied_commitment = CanonicalFr::from_canonical_le_bytes_checked(
            input.root_commitment_le,
            "root_commitment",
        )?;
        let computed_commitment = input.computed_root_commitment()?;
        if supplied_commitment != computed_commitment {
            return Err(TrustError::RootCommitmentMismatch);
        }

        let mapping_version = parse_canonical_u64(input.mapping_version, "mapping_version")?;
        let map_epoch = parse_canonical_u64(input.map_epoch, "map_epoch")?;
        let ledger_state_version =
            parse_canonical_u64(input.ledger_state_version, "ledger_state_version")?;
        let signature = Ed25519Signature::from_bytes(input.signature)?;

        Ok(Self {
            id,
            domain: input.domain.to_vec(),
            schema: input.schema,
            resource_edge_root,
            allocation_state_commit,
            mapping_version,
            map_epoch,
            ledger_state_version,
            publisher_commitment,
            publisher_key_id,
            root_commitment: supplied_commitment,
            signature,
        })
    }

    pub fn id(&self) -> &RootId {
        &self.id
    }

    pub fn domain(&self) -> &[u8] {
        &self.domain
    }

    pub fn schema(&self) -> u32 {
        self.schema
    }

    pub fn resource_edge_root(&self) -> CanonicalFr {
        self.resource_edge_root
    }

    pub fn allocation_state_commit(&self) -> CanonicalFr {
        self.allocation_state_commit
    }

    pub fn mapping_version(&self) -> u64 {
        self.mapping_version
    }

    pub fn map_epoch(&self) -> u64 {
        self.map_epoch
    }

    pub fn ledger_state_version(&self) -> u64 {
        self.ledger_state_version
    }

    pub fn publisher_commitment(&self) -> CanonicalFr {
        self.publisher_commitment
    }

    pub fn publisher_key_id(&self) -> &PublisherKeyId {
        &self.publisher_key_id
    }

    pub fn declared_root_commitment(&self) -> CanonicalFr {
        self.root_commitment
    }

    pub fn signature(&self) -> &Ed25519Signature {
        &self.signature
    }

    /// Re-check frozen domain/schema constants at verification time.
    pub fn check_domain_schema(&self) -> Result<(), TrustError> {
        if self.domain != D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE {
            return Err(TrustError::InvalidDomain);
        }
        if self.schema != RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA {
            return Err(TrustError::InvalidSchema);
        }
        Ok(())
    }

    /// Rebuild the canonical signature message through the frozen Host helper.
    pub fn canonical_signature_message(&self) -> Result<Vec<u8>, TrustError> {
        resource_edge_root_record_signature_message(
            self.resource_edge_root.as_fr(),
            self.allocation_state_commit.as_fr(),
            Fr::from(self.mapping_version),
            Fr::from(self.map_epoch),
            Fr::from(self.ledger_state_version),
            self.publisher_commitment.as_fr(),
        )
        .map_err(|_| TrustError::InvalidU64Encoding("signature_message_u64"))
    }

    /// Recompute the Poseidon root commitment at verification time.
    pub fn recomputed_root_commitment(&self) -> CanonicalFr {
        let computed = resource_edge_root_commit_native(
            self.resource_edge_root.as_fr(),
            self.allocation_state_commit.as_fr(),
            Fr::from(self.mapping_version),
            Fr::from(self.map_epoch),
            Fr::from(self.ledger_state_version),
            self.publisher_commitment.as_fr(),
        );
        CanonicalFr::from_fr(computed)
    }

    /// Deterministic byte projection used only by the anti-rollback anchor.
    /// It is not a signature message and not a Poseidon commitment.
    pub fn content_fingerprint(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.id.as_str().as_bytes());
        out.push(0x00);
        out.extend_from_slice(&self.domain);
        out.push(0x00);
        out.extend_from_slice(&self.schema.to_le_bytes());
        out.extend_from_slice(&self.resource_edge_root.to_canonical_le_bytes());
        out.extend_from_slice(&self.allocation_state_commit.to_canonical_le_bytes());
        out.extend_from_slice(&self.mapping_version.to_le_bytes());
        out.extend_from_slice(&self.map_epoch.to_le_bytes());
        out.extend_from_slice(&self.ledger_state_version.to_le_bytes());
        out.extend_from_slice(&self.publisher_commitment.to_canonical_le_bytes());
        out.extend_from_slice(self.publisher_key_id.as_str().as_bytes());
        out.push(0x00);
        out.extend_from_slice(&self.root_commitment.to_canonical_le_bytes());
        out.extend_from_slice(&self.signature.to_bytes());
        out
    }
}

impl CanonicalFr {
    fn from_canonical_le_bytes_checked(
        bytes: &[u8],
        field: &'static str,
    ) -> Result<Self, TrustError> {
        Self::from_canonical_le_bytes(bytes).map_err(|_| TrustError::InvalidFrEncoding(field))
    }
}

/// Server-side record directory. Callers provide only the id; records are
/// installed by trusted server configuration/ingestion, not by proof bundles.
#[derive(Default)]
pub struct RootRecordDirectory {
    records: HashMap<RootId, ResourceEdgeRootRecord>,
}

impl RootRecordDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, record: ResourceEdgeRootRecord) -> Result<(), TrustError> {
        if self.records.contains_key(record.id()) {
            return Err(TrustError::SameVersionContentConflict);
        }
        self.records.insert(record.id().clone(), record);
        Ok(())
    }

    pub fn get(&self, id: &RootId) -> Result<&ResourceEdgeRootRecord, TrustError> {
        self.records.get(id).ok_or(TrustError::UnknownRootId)
    }
}
