//! Rust-side runtime adapter for the Web Proof API.
//!
//! This crate only parses wire data and delegates to the frozen three-proof
//! verifier and the C.1 root-trust adapter. It does not implement an HTTP API,
//! does not accept caller-supplied verifying keys or trusted roots, and does
//! not duplicate any Groth16 verification logic.

pub mod cli;
pub mod config;
pub mod encoding;
pub mod errors;
pub mod limits;
/// P6-C-2-1 trusted root task mapping commitment and verification.
pub mod root_task_mapping;
pub mod wire;

use std::collections::HashMap;

use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use p2_5_1_b3_cross_proof_verifier::{O2RAuthB318ThreeProofVerifier, ThreeProofVerificationError};
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_c1_resource_edge_root_trust::identity::RootIdentityBindingDirectory;
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::PublisherKeyRegistry;
use p2_5_1_c1_resource_edge_root_trust::record::{RootId, RootRecordDirectory};
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::{
    ThreeProofAdapterError, ThreeProofRootAdapter, TrustAdapter, VerifiedRootRecord,
};

use crate::errors::{proof_failure_code, wire_failure_code, AdapterError, WireError};
use crate::wire::ProofVerifyWireRequest;

/// A server-pinned set of three verifying keys. The caller can only select a
/// set by id; it can never submit key material through the wire request.
pub struct PinnedVkSet {
    pub id: String,
    pub o2_vk: VerifyingKey<Bls12_381>,
    pub r_auth_vk: VerifyingKey<Bls12_381>,
    pub b318_vk: VerifyingKey<Bls12_381>,
}

impl PinnedVkSet {
    pub fn new(
        id: impl Into<String>,
        o2_vk: VerifyingKey<Bls12_381>,
        r_auth_vk: VerifyingKey<Bls12_381>,
        b318_vk: VerifyingKey<Bls12_381>,
    ) -> Self {
        Self {
            id: id.into(),
            o2_vk,
            r_auth_vk,
            b318_vk,
        }
    }
}

#[derive(Default)]
pub struct TrustedVkRegistry {
    sets: HashMap<String, PinnedVkSet>,
}

impl TrustedVkRegistry {
    pub fn new(sets: Vec<PinnedVkSet>) -> Result<Self, AdapterError> {
        let mut registry = Self::default();
        for set in sets {
            if registry.sets.contains_key(&set.id) {
                return Err(AdapterError::DuplicateVkSet(set.id));
            }
            registry.sets.insert(set.id.clone(), set);
        }
        Ok(registry)
    }

    pub fn get(&self, id: &str) -> Result<&PinnedVkSet, AdapterError> {
        self.sets
            .get(id)
            .ok_or_else(|| AdapterError::UnknownVkSet(id.to_string()))
    }
}

/// Server-owned trust configuration. All references must be prepared by the
/// server before any request is parsed.
pub struct TrustedRuntime<'a> {
    pub vk_registry: &'a TrustedVkRegistry,
    pub root_directory: &'a RootRecordDirectory,
    pub identity_directory: &'a RootIdentityBindingDirectory,
    pub publisher_registry: &'a PublisherKeyRegistry,
    pub anchor_store: &'a SqliteAnchorStore,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofVerification {
    Valid,
    Invalid(ThreeProofVerificationError),
}

impl ProofVerification {
    pub fn failure_code(&self) -> Option<String> {
        match self {
            Self::Valid => None,
            Self::Invalid(error) => Some(proof_failure_code(error)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeVerificationResult {
    pub verified_root: VerifiedRootRecord,
    pub proof: ProofVerification,
}

impl RuntimeVerificationResult {
    pub fn failure_code(&self) -> Option<String> {
        self.proof.failure_code()
    }
}

impl AdapterError {
    pub fn failure_code(&self) -> String {
        match self {
            Self::Wire(error) => wire_failure_code(error),
            Self::Trust(error) => errors::trust_failure_code(error),
            Self::ProofVerification(error) => proof_failure_code(error),
            Self::UnknownVkSet(id) => format!("UnknownVkSet({id})"),
            Self::DuplicateVkSet(id) => format!("DuplicateVkSet({id})"),
        }
    }

    pub fn is_root_trust_failure(&self) -> bool {
        matches!(self, Self::Trust(_))
    }
}

impl<'a> TrustedRuntime<'a> {
    pub fn new(
        vk_registry: &'a TrustedVkRegistry,
        root_directory: &'a RootRecordDirectory,
        identity_directory: &'a RootIdentityBindingDirectory,
        publisher_registry: &'a PublisherKeyRegistry,
        anchor_store: &'a SqliteAnchorStore,
    ) -> Self {
        Self {
            vk_registry,
            root_directory,
            identity_directory,
            publisher_registry,
            anchor_store,
        }
    }

    pub fn verify(
        &self,
        request: &ProofVerifyWireRequest,
    ) -> Result<RuntimeVerificationResult, AdapterError> {
        let parsed = request.parse()?;
        let vk_set = self.vk_registry.get(&parsed.vk_set_id)?;
        let root_id = RootId::new(parsed.resource_edge_root_id.clone())
            .map_err(|_| WireError::InvalidUuid)?;

        let trust_adapter = TrustAdapter::new(self.publisher_registry, self.anchor_store);
        let three_verifier =
            O2RAuthB318ThreeProofVerifier::new(&vk_set.o2_vk, &vk_set.r_auth_vk, &vk_set.b318_vk);
        let root_adapter = ThreeProofRootAdapter::new(
            self.root_directory,
            self.identity_directory,
            &trust_adapter,
            &three_verifier,
        );
        let bundle = parsed.proof_bundle.as_untrusted_bundle();
        let outcome = match root_adapter.verify_three_proof_with_root_id(&bundle, &root_id) {
            Ok(outcome) => outcome,
            Err(ThreeProofAdapterError::RootTrust(error)) => {
                return Err(AdapterError::Trust(error))
            }
            Err(ThreeProofAdapterError::ProofVerification(error)) => {
                return Err(AdapterError::ProofVerification(error))
            }
        };
        let proof = match outcome.proof_result {
            Ok(()) => ProofVerification::Valid,
            Err(error) => ProofVerification::Invalid(error),
        };
        Ok(RuntimeVerificationResult {
            verified_root: outcome.verified_root,
            proof,
        })
    }
}
