//! Trust adapter and upper-layer three-proof verification API.

use std::fmt;

use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::Proof;
use p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs as RAuthPublicInputs;
use p2_5_1_b3_cross_proof_verifier::{
    B318PublicInputs, O2PublicInputs, O2RAuthB318ThreeProofVerifier, ThreeProofBundle,
    ThreeProofVerificationError,
};

use crate::anchor_store::SqliteAnchorStore;
use crate::freshness::FreshnessState;
use crate::publisher_registry::{PublisherKeyId, PublisherKeyRegistry};
use crate::record::{CanonicalFr, ResourceEdgeRootRecord, RootId, RootRecordDirectory};
use crate::signature::verify_canonical_message;
use crate::TrustError;

/// A proof bundle that intentionally has no caller-supplied trusted root.
#[derive(Clone, Copy, Debug)]
pub struct UntrustedThreeProofBundle<'a> {
    pub o2_proof: &'a Proof<Bls12_381>,
    pub o2_inputs: &'a O2PublicInputs,
    pub r_auth_proof: &'a Proof<Bls12_381>,
    pub r_auth_inputs: &'a RAuthPublicInputs,
    pub b318_proof: &'a Proof<Bls12_381>,
    pub b318_inputs: &'a B318PublicInputs,
}

/// A capability obtained only after every trust-adapter stage succeeds.
#[derive(Clone, Debug)]
pub struct VerifiedRootRecord {
    record: ResourceEdgeRootRecord,
    trusted_root_commitment: CanonicalFr,
}

impl VerifiedRootRecord {
    fn new(record: ResourceEdgeRootRecord, trusted_root_commitment: CanonicalFr) -> Self {
        Self {
            record,
            trusted_root_commitment,
        }
    }

    pub fn id(&self) -> &RootId {
        self.record.id()
    }

    pub fn resource_edge_root(&self) -> CanonicalFr {
        self.record.resource_edge_root()
    }

    pub fn allocation_state_commit(&self) -> CanonicalFr {
        self.record.allocation_state_commit()
    }

    pub fn mapping_version(&self) -> u64 {
        self.record.mapping_version()
    }

    pub fn map_epoch(&self) -> u64 {
        self.record.map_epoch()
    }

    pub fn ledger_state_version(&self) -> u64 {
        self.record.ledger_state_version()
    }

    pub fn publisher_commitment(&self) -> CanonicalFr {
        self.record.publisher_commitment()
    }

    pub fn publisher_key_id(&self) -> &PublisherKeyId {
        self.record.publisher_key_id()
    }

    /// Read-only projection for the frozen verifier. This is not a setter and
    /// cannot be supplied by an HTTP caller.
    pub fn trusted_root_commitment(&self) -> Fr {
        self.trusted_root_commitment.as_fr()
    }
}

/// Executes canonical validation, registry lookup, signature verification,
/// freshness, and persistent anti-rollback in that order.
pub struct TrustAdapter<'a> {
    registry: &'a PublisherKeyRegistry,
    anchor_store: &'a SqliteAnchorStore,
    now: u64,
}

impl<'a> TrustAdapter<'a> {
    pub fn new(
        registry: &'a PublisherKeyRegistry,
        anchor_store: &'a SqliteAnchorStore,
        now: u64,
    ) -> Self {
        Self {
            registry,
            anchor_store,
            now,
        }
    }

    pub fn verify_root_record(
        &self,
        record: &ResourceEdgeRootRecord,
    ) -> Result<VerifiedRootRecord, TrustError> {
        record.check_domain_schema()?;

        let key = self.registry.lookup(record.publisher_key_id(), self.now)?;
        if key.publisher_commitment() != record.publisher_commitment() {
            return Err(TrustError::PublisherCommitmentMismatch);
        }

        let message = record.canonical_signature_message()?;
        verify_canonical_message(&message, record.signature(), key)?;

        let recomputed = record.recomputed_root_commitment();
        if recomputed != record.declared_root_commitment() {
            return Err(TrustError::RootCommitmentMismatch);
        }

        let candidate = FreshnessState::from_record(record);
        self.anchor_store.commit(record.id(), &candidate)?;

        Ok(VerifiedRootRecord::new(record.clone(), recomputed))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThreeProofAdapterError {
    RootTrust(TrustError),
    ProofVerification(ThreeProofVerificationError),
}

impl fmt::Display for ThreeProofAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootTrust(error) => write!(f, "root trust validation failed: {error}"),
            Self::ProofVerification(error) => write!(f, "three proof verification failed: {error}"),
        }
    }
}

impl std::error::Error for ThreeProofAdapterError {}

impl From<TrustError> for ThreeProofAdapterError {
    fn from(value: TrustError) -> Self {
        Self::RootTrust(value)
    }
}

/// Preserves root trust and proof verification as separate outcomes.
#[derive(Clone, Debug)]
pub struct RootBoundProofVerification {
    pub verified_root: VerifiedRootRecord,
    pub proof_result: Result<(), ThreeProofVerificationError>,
}

/// Upper-layer API. The caller supplies only a root id, never a commitment.
pub struct ThreeProofRootAdapter<'a> {
    root_directory: &'a RootRecordDirectory,
    trust_adapter: &'a TrustAdapter<'a>,
    verifier: &'a O2RAuthB318ThreeProofVerifier,
}

impl<'a> ThreeProofRootAdapter<'a> {
    pub fn new(
        root_directory: &'a RootRecordDirectory,
        trust_adapter: &'a TrustAdapter<'a>,
        verifier: &'a O2RAuthB318ThreeProofVerifier,
    ) -> Self {
        Self {
            root_directory,
            trust_adapter,
            verifier,
        }
    }

    pub fn verify_three_proof_with_root_id(
        &self,
        bundle: &UntrustedThreeProofBundle<'_>,
        resource_edge_root_id: &RootId,
    ) -> Result<RootBoundProofVerification, ThreeProofAdapterError> {
        let record = self.root_directory.get(resource_edge_root_id)?;
        let verified_root = self.trust_adapter.verify_root_record(record)?;

        let trusted_bundle = ThreeProofBundle {
            o2_proof: bundle.o2_proof,
            o2_inputs: bundle.o2_inputs,
            r_auth_proof: bundle.r_auth_proof,
            r_auth_inputs: bundle.r_auth_inputs,
            b318_proof: bundle.b318_proof,
            b318_inputs: bundle.b318_inputs,
            trusted_resource_edge_root_commit: verified_root.trusted_root_commitment(),
        };
        let proof_result = self.verifier.verify_three_proof(&trusted_bundle);

        Ok(RootBoundProofVerification {
            verified_root,
            proof_result,
        })
    }
}
