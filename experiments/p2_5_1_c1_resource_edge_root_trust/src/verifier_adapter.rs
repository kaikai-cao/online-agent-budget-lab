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
use crate::clock::{system_clock_unix_time, ClockFn};
use crate::freshness::FreshnessState;
use crate::identity::{ResourceScopeId, RootIdentityBinding, RootIdentityBindingDirectory};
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
    resource_scope_id: ResourceScopeId,
    trusted_root_commitment: CanonicalFr,
}

impl VerifiedRootRecord {
    fn new(
        record: ResourceEdgeRootRecord,
        resource_scope_id: ResourceScopeId,
        trusted_root_commitment: CanonicalFr,
    ) -> Self {
        Self {
            record,
            resource_scope_id,
            trusted_root_commitment,
        }
    }

    pub fn id(&self) -> &RootId {
        self.record.id()
    }

    pub fn resource_scope_id(&self) -> &ResourceScopeId {
        &self.resource_scope_id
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

/// Executes canonical validation, trusted clock observation, registry lookup,
/// both signatures, freshness, and persistent scope-keyed anti-rollback.
pub struct TrustAdapter<'a> {
    registry: &'a PublisherKeyRegistry,
    anchor_store: &'a SqliteAnchorStore,
    clock: ClockFn,
}

impl<'a> TrustAdapter<'a> {
    /// Production constructor: time always comes from the server system clock.
    pub fn new(registry: &'a PublisherKeyRegistry, anchor_store: &'a SqliteAnchorStore) -> Self {
        Self {
            registry,
            anchor_store,
            clock: system_clock_unix_time,
        }
    }

    /// Crate-internal test constructor. It accepts only a function pointer and
    /// is never exposed to ordinary callers.
    #[cfg(test)]
    pub(crate) fn new_with_clock_for_tests(
        registry: &'a PublisherKeyRegistry,
        anchor_store: &'a SqliteAnchorStore,
        clock: ClockFn,
    ) -> Self {
        Self {
            registry,
            anchor_store,
            clock,
        }
    }

    pub fn verify_root_record(
        &self,
        record: &ResourceEdgeRootRecord,
        binding: &RootIdentityBinding,
    ) -> Result<VerifiedRootRecord, TrustError> {
        let now = (self.clock)()?;
        self.anchor_store.observe_time(now)?;
        // B2-1-R1 test-only barrier: after the clock transaction commits but
        // before the Anchor Store transaction starts. This is the exact point
        // where an external SQLite write lock can be made to cover the real
        // Anchor update path. No-op in production builds.
        #[cfg(any(test, feature = "b2-1-r1-test-hooks"))]
        crate::test_hooks::maybe_pause(crate::test_hooks::STAGE_PRE_ANCHOR_COMMIT)?;

        record.check_domain_schema()?;

        let key = self.registry.lookup(record.publisher_key_id(), now)?;
        if key.publisher_commitment() != record.publisher_commitment() {
            return Err(TrustError::PublisherCommitmentMismatch);
        }

        binding.verify_signature(key)?;
        binding.check_consistency_with_record(record)?;

        let message = record.canonical_signature_message()?;
        verify_canonical_message(&message, record.signature(), key)?;

        let recomputed = record.recomputed_root_commitment();
        if recomputed != record.declared_root_commitment() {
            return Err(TrustError::RootCommitmentMismatch);
        }

        let candidate = FreshnessState::from_record(record);
        self.anchor_store
            .commit_identity(record.id(), binding, &candidate)?;

        Ok(VerifiedRootRecord::new(
            record.clone(),
            binding.resource_scope_id().clone(),
            recomputed,
        ))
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

/// Upper-layer API. The caller supplies only a root id, never a commitment,
/// trusted time, scope id, or public key.
pub struct ThreeProofRootAdapter<'a> {
    root_directory: &'a RootRecordDirectory,
    identity_directory: &'a RootIdentityBindingDirectory,
    trust_adapter: &'a TrustAdapter<'a>,
    verifier: &'a O2RAuthB318ThreeProofVerifier,
}

impl<'a> ThreeProofRootAdapter<'a> {
    pub fn new(
        root_directory: &'a RootRecordDirectory,
        identity_directory: &'a RootIdentityBindingDirectory,
        trust_adapter: &'a TrustAdapter<'a>,
        verifier: &'a O2RAuthB318ThreeProofVerifier,
    ) -> Self {
        Self {
            root_directory,
            identity_directory,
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
        let binding = self.identity_directory.get(resource_edge_root_id)?;
        let verified_root = self.trust_adapter.verify_root_record(record, binding)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::failing_clock;
    use crate::identity::{
        RootIdentityBinding, RootIdentityBindingInput, D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
    };
    use crate::publisher_registry::{PublisherKeyRecord, PublisherKeyStatus};
    use crate::record::ResourceEdgeRootRecordInput;
    use ark_bls12_381::Fr;
    use ed25519_dalek::{Signer, SigningKey};
    use p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE;
    use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn clock_failure_inputs() -> (
        ResourceEdgeRootRecord,
        RootIdentityBinding,
        PublisherKeyRegistry,
    ) {
        let signing_key = SigningKey::from_bytes(&[0x31; 32]);
        let key_id = "publisher-key-clock";
        let root_id = "clock-fail-root";
        let scope = "clock-fail-scope";
        let resource_root = Fr::from(1u64);
        let allocation = Fr::from(2u64);
        let publisher = Fr::from(3u64);
        let commitment = resource_edge_root_commit_native(
            resource_root,
            allocation,
            Fr::from(0u64),
            Fr::from(0u64),
            Fr::from(0u64),
            publisher,
        );
        let resource_le = CanonicalFr::from_fr(resource_root).to_canonical_le_bytes();
        let allocation_le = CanonicalFr::from_fr(allocation).to_canonical_le_bytes();
        let publisher_le = CanonicalFr::from_fr(publisher).to_canonical_le_bytes();
        let commitment_le = CanonicalFr::from_fr(commitment).to_canonical_le_bytes();

        let unsigned_record = ResourceEdgeRootRecordInput {
            id: root_id,
            domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
            schema: 1,
            resource_edge_root_le: &resource_le,
            allocation_state_commit_le: &allocation_le,
            mapping_version: "0",
            map_epoch: "0",
            ledger_state_version: "0",
            publisher_commitment_le: &publisher_le,
            publisher_key_id: key_id,
            root_commitment_le: &commitment_le,
            signature: &[0u8; 64],
        };
        let record_message = unsigned_record
            .canonical_signature_message()
            .expect("record message");
        let record_signature = signing_key.sign(&record_message).to_bytes();
        let signed_record = ResourceEdgeRootRecordInput {
            signature: &record_signature,
            ..unsigned_record
        };
        let record = ResourceEdgeRootRecord::from_input(&signed_record).expect("record");

        let unsigned_binding = RootIdentityBindingInput {
            root_id,
            resource_scope_id: scope,
            publisher_key_id: key_id,
            publisher_commitment_le: &publisher_le,
            domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
            schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
            signature: &[0u8; 64],
        };
        let binding_message = unsigned_binding
            .canonical_signature_message()
            .expect("binding message");
        let binding_signature = signing_key.sign(&binding_message).to_bytes();
        let signed_binding = RootIdentityBindingInput {
            signature: &binding_signature,
            ..unsigned_binding
        };
        let binding = RootIdentityBinding::from_input(&signed_binding).expect("binding");

        let registry_key = PublisherKeyRecord::new(
            PublisherKeyId::new(key_id).expect("key id"),
            CanonicalFr::from_fr(publisher),
            *signing_key.verifying_key().as_bytes(),
            PublisherKeyStatus::Active,
            0,
            u64::MAX,
        )
        .expect("registry key");
        (
            record,
            binding,
            PublisherKeyRegistry::new(vec![registry_key]),
        )
    }

    #[test]
    fn clock_read_failure_fails_closed_before_trust_capability() {
        let (record, binding, registry) = clock_failure_inputs();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let db = std::env::temp_dir().join(format!(
            "p2-5-1-c1-clock-fail-{}-{nanos}.sqlite",
            std::process::id()
        ));
        let store = SqliteAnchorStore::open(&db).expect("anchor store");
        let adapter = TrustAdapter::new_with_clock_for_tests(&registry, &store, failing_clock);

        assert_eq!(
            adapter.verify_root_record(&record, &binding).unwrap_err(),
            TrustError::ClockUnavailable
        );
        assert_eq!(store.observed_time_high_water_mark().expect("clock"), 0);
    }

    fn zero_clock() -> Result<u64, TrustError> {
        Ok(0)
    }

    #[test]
    fn clock_rollback_fails_closed_before_trust_capability() {
        let (record, binding, registry) = clock_failure_inputs();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let db = std::env::temp_dir().join(format!(
            "p2-5-1-c1-clock-rollback-{}-{nanos}.sqlite",
            std::process::id()
        ));
        let store = SqliteAnchorStore::open(&db).expect("anchor store");
        store.observe_time(1).expect("high-water mark");
        let adapter = TrustAdapter::new_with_clock_for_tests(&registry, &store, zero_clock);

        assert_eq!(
            adapter.verify_root_record(&record, &binding).unwrap_err(),
            TrustError::ClockRollback
        );
    }
}
