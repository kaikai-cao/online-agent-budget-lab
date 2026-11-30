//! Independent verifier API.
//!
//! The verifier never reads prover-side witness values. It resolves the
//! approval commitment from a trusted registry and enforces nullifier
//! single-use with a ledger. Both checks are outside the circuit and are
//! reported as such; they are not claimed as ZK-proved statements.

use crate::relation::{PublicInputs, Scalar};
use ark_bls12_381::Bls12_381;
use ark_crypto_primitives::snark::SNARK;
use ark_groth16::{prepare_verifying_key, Groth16, Proof, VerifyingKey};
use std::collections::HashSet;

pub trait ApprovalAnchorRegistry {
    fn commitment_for(&self, approval_id: &Scalar) -> Option<Scalar>;
}

#[derive(Clone, Default)]
pub struct InMemoryApprovalRegistry {
    entries: Vec<(Scalar, Scalar)>,
}

impl InMemoryApprovalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, approval_id: Scalar, commitment: Scalar) {
        self.entries.retain(|(id, _)| *id != approval_id);
        self.entries.push((approval_id, commitment));
    }
}

impl ApprovalAnchorRegistry for InMemoryApprovalRegistry {
    fn commitment_for(&self, approval_id: &Scalar) -> Option<Scalar> {
        self.entries
            .iter()
            .find(|(id, _)| id == approval_id)
            .map(|(_, c)| *c)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    ApprovalNotRegistered,
    ApprovalCommitmentMismatch,
    NullifierReplayed,
    ProofInvalid,
}

#[derive(Clone, Default)]
pub struct NullifierLedger {
    seen: HashSet<String>,
}

impl NullifierLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, nullifier: &Scalar) -> bool {
        self.seen.contains(&format!("{nullifier:?}"))
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Cryptographic verification only. Does not check registry or replay ledger.
pub fn cryptographic_verify(
    vk: &VerifyingKey<Bls12_381>,
    public: &PublicInputs,
    proof: &Proof<Bls12_381>,
) -> Result<(), VerifyError> {
    let pvk = prepare_verifying_key(vk);
    match Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public.as_vec(), proof) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(VerifyError::ProofInvalid),
    }
}

/// Full verifier path used by the prototype: trusted registry anchor +
/// fresh nullifier + Groth16 verification. On success the nullifier is consumed.
pub fn verify<R: ApprovalAnchorRegistry>(
    vk: &VerifyingKey<Bls12_381>,
    public: &PublicInputs,
    proof: &Proof<Bls12_381>,
    registry: &R,
    ledger: &mut NullifierLedger,
) -> Result<(), VerifyError> {
    let anchored = registry
        .commitment_for(&public.approval_id)
        .ok_or(VerifyError::ApprovalNotRegistered)?;
    if anchored != public.approval_commit {
        return Err(VerifyError::ApprovalCommitmentMismatch);
    }
    if ledger.contains(&public.nullifier) {
        return Err(VerifyError::NullifierReplayed);
    }
    cryptographic_verify(vk, public, proof)?;
    ledger.seen.insert(format!("{:?}", public.nullifier));
    Ok(())
}
