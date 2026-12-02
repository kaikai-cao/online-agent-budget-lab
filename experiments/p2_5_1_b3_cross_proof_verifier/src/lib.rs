//! P2.5.1-B.3.1.9 — independent dual Groth16 proof verification with a single
//! cross-proof request linkage check.
//!
//! This crate does not aggregate proofs and does not verify one proof inside
//! another. It verifies each Groth16 proof under its own prepared verifying
//! key, and only then checks that the logical public field
//! `O2.public_inputs[1] == B3.1.8.expected_o2_request_commit`.

use std::fmt;

use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::SNARK;
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::{
    check_resource_edge_root_commit, ResourceEdgeRootCommitError,
};
use p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs as RAuthPublicInputs;

/// Logical O2 public input count, excluding Arkworks' implicit constant term.
pub const O2_PUBLIC_INPUT_COUNT: usize = 5;
/// Logical B.3.1.8 public input count, excluding Arkworks' implicit constant term.
pub const B318_PUBLIC_INPUT_COUNT: usize = 3;
/// Logical R_auth public input count, excluding Arkworks' implicit constant term.
pub const R_AUTH_PUBLIC_INPUT_COUNT: usize = 13;

/// O2 public inputs in the frozen order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct O2PublicInputs {
    pub approval_tag: Fr,
    pub request_commit: Fr,
    pub policy_version: Fr,
    pub op_digest: Fr,
    pub nullifier: Fr,
}

impl O2PublicInputs {
    pub fn as_vec(&self) -> Vec<Fr> {
        vec![
            self.approval_tag,
            self.request_commit,
            self.policy_version,
            self.op_digest,
            self.nullifier,
        ]
    }

    pub fn from_slice(values: &[Fr]) -> Result<Self, VerificationError> {
        if values.len() != O2_PUBLIC_INPUT_COUNT {
            return Err(VerificationError::InvalidO2PublicInputCount);
        }
        Ok(Self {
            approval_tag: values[0],
            request_commit: values[1],
            policy_version: values[2],
            op_digest: values[3],
            nullifier: values[4],
        })
    }
}

/// B.3.1.8 public inputs in the frozen order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct B318PublicInputs {
    pub expected_allocation_state_commit: Fr,
    pub expected_o2_request_commit: Fr,
    pub expected_o2_edge_binding_commit: Fr,
}

impl B318PublicInputs {
    pub fn as_vec(&self) -> Vec<Fr> {
        vec![
            self.expected_allocation_state_commit,
            self.expected_o2_request_commit,
            self.expected_o2_edge_binding_commit,
        ]
    }

    pub fn from_slice(values: &[Fr]) -> Result<Self, VerificationError> {
        if values.len() != B318_PUBLIC_INPUT_COUNT {
            return Err(VerificationError::InvalidB318PublicInputCount);
        }
        Ok(Self {
            expected_allocation_state_commit: values[0],
            expected_o2_request_commit: values[1],
            expected_o2_edge_binding_commit: values[2],
        })
    }
}

/// Fail-closed errors for dual proof verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    InvalidO2PublicInputCount,
    InvalidB318PublicInputCount,
    InvalidO2Proof,
    InvalidB318Proof,
    RequestCommitMismatch,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidO2PublicInputCount => "O2 public input count must be exactly 5",
            Self::InvalidB318PublicInputCount => "B3.1.8 public input count must be exactly 3",
            Self::InvalidO2Proof => "O2 Groth16 proof did not verify",
            Self::InvalidB318Proof => "B3.1.8 Groth16 proof did not verify",
            Self::RequestCommitMismatch => {
                "O2.public_inputs[1] does not equal B3.1.8.expected_o2_request_commit"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for VerificationError {}

/// Holds two independently prepared Groth16 verifying keys.
///
/// The verifier never accepts a proof bundle-supplied VK and never uses one
/// relation's VK to verify the other relation's proof.
#[derive(Clone, Debug)]
pub struct DualProofVerifier {
    o2_pvk: PreparedVerifyingKey<Bls12_381>,
    b318_pvk: PreparedVerifyingKey<Bls12_381>,
}

impl DualProofVerifier {
    pub fn new(o2_vk: &VerifyingKey<Bls12_381>, b318_vk: &VerifyingKey<Bls12_381>) -> Self {
        Self {
            o2_pvk: prepare_verifying_key(o2_vk),
            b318_pvk: prepare_verifying_key(b318_vk),
        }
    }

    /// Verify both proofs independently, then link them by request_commit.
    pub fn verify_dual_proof(
        &self,
        o2_proof: &Proof<Bls12_381>,
        o2_inputs: &[Fr],
        b318_proof: &Proof<Bls12_381>,
        b318_inputs: &[Fr],
    ) -> Result<(), VerificationError> {
        let o2 = O2PublicInputs::from_slice(o2_inputs)?;
        let b318 = B318PublicInputs::from_slice(b318_inputs)?;
        self.verify_dual_typed(o2_proof, &o2, b318_proof, &b318)
    }

    /// Typed variant used by callers that already parsed the frozen layouts.
    pub fn verify_dual_typed(
        &self,
        o2_proof: &Proof<Bls12_381>,
        o2_inputs: &O2PublicInputs,
        b318_proof: &Proof<Bls12_381>,
        b318_inputs: &B318PublicInputs,
    ) -> Result<(), VerificationError> {
        let o2_ok = Groth16::<Bls12_381>::verify_with_processed_vk(
            &self.o2_pvk,
            &o2_inputs.as_vec(),
            o2_proof,
        )
        .unwrap_or(false);
        if !o2_ok {
            return Err(VerificationError::InvalidO2Proof);
        }

        let b318_ok = Groth16::<Bls12_381>::verify_with_processed_vk(
            &self.b318_pvk,
            &b318_inputs.as_vec(),
            b318_proof,
        )
        .unwrap_or(false);
        if !b318_ok {
            return Err(VerificationError::InvalidB318Proof);
        }

        if o2_inputs.request_commit != b318_inputs.expected_o2_request_commit {
            return Err(VerificationError::RequestCommitMismatch);
        }

        Ok(())
    }
}

// ---- P2.5.1-B.3.3.5.2 R_auth + B318 dual proof verification ----------------

/// Fail-closed errors for the R_auth + B318 dual proof verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RAuthB318VerificationError {
    InvalidRAuthProof,
    InvalidB318Proof,
    AllocationStateCommitMismatch,
    RequestCommitMismatch,
    EdgeBindingCommitMismatch,
    UntrustedResourceEdgeRootCommitment,
}

impl fmt::Display for RAuthB318VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidRAuthProof => "R_auth Groth16 proof did not verify",
            Self::InvalidB318Proof => "B3.1.8 Groth16 proof did not verify",
            Self::AllocationStateCommitMismatch => {
                "R_auth.PI[10] does not equal B3.1.8.PI[0] (allocation_state_commit)"
            }
            Self::RequestCommitMismatch => {
                "R_auth.PI[7] does not equal B3.1.8.PI[1] (o2_request_commit)"
            }
            Self::EdgeBindingCommitMismatch => {
                "R_auth.PI[11] does not equal B3.1.8.PI[2] (o2_edge_binding_commit)"
            }
            Self::UntrustedResourceEdgeRootCommitment => {
                "R_auth.PI[12] does not equal the trusted resource_edge_root_commit"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for RAuthB318VerificationError {}

/// Holds two independently prepared Groth16 verifying keys for the R_auth and
/// B318 relations. This type is independent from the legacy O2+B318
/// [`DualProofVerifier`]; neither verifier's API or VK slot is reused.
#[derive(Clone, Debug)]
pub struct RAuthB318DualProofVerifier {
    r_auth_pvk: PreparedVerifyingKey<Bls12_381>,
    b318_pvk: PreparedVerifyingKey<Bls12_381>,
}

impl RAuthB318DualProofVerifier {
    pub fn new(r_auth_vk: &VerifyingKey<Bls12_381>, b318_vk: &VerifyingKey<Bls12_381>) -> Self {
        Self {
            r_auth_pvk: prepare_verifying_key(r_auth_vk),
            b318_pvk: prepare_verifying_key(b318_vk),
        }
    }

    /// Verify both proofs under their own prepared VKs, then check the three
    /// shared B318 anchors and the trusted ResourceEdgeMap root commitment.
    ///
    /// The caller-supplied trusted root commitment must already come from a
    /// RootRecord that passed the external trust checks; this method only
    /// compares field values and does not verify signatures, freshness, or CAS.
    pub fn verify_dual_proof(
        &self,
        r_auth_proof: &Proof<Bls12_381>,
        r_auth_inputs: &RAuthPublicInputs,
        b318_proof: &Proof<Bls12_381>,
        b318_inputs: &B318PublicInputs,
        trusted_resource_edge_root_commit: Fr,
    ) -> Result<(), RAuthB318VerificationError> {
        let r_auth_inputs_vec = r_auth_inputs.as_vec();
        debug_assert_eq!(r_auth_inputs_vec.len(), R_AUTH_PUBLIC_INPUT_COUNT);

        let r_auth_ok = Groth16::<Bls12_381>::verify_with_processed_vk(
            &self.r_auth_pvk,
            &r_auth_inputs_vec,
            r_auth_proof,
        )
        .unwrap_or(false);
        if !r_auth_ok {
            return Err(RAuthB318VerificationError::InvalidRAuthProof);
        }

        let b318_ok = Groth16::<Bls12_381>::verify_with_processed_vk(
            &self.b318_pvk,
            &b318_inputs.as_vec(),
            b318_proof,
        )
        .unwrap_or(false);
        if !b318_ok {
            return Err(RAuthB318VerificationError::InvalidB318Proof);
        }

        if r_auth_inputs.allocation_state_commit != b318_inputs.expected_allocation_state_commit {
            return Err(RAuthB318VerificationError::AllocationStateCommitMismatch);
        }
        if r_auth_inputs.o2_request_commit != b318_inputs.expected_o2_request_commit {
            return Err(RAuthB318VerificationError::RequestCommitMismatch);
        }
        if r_auth_inputs.o2_edge_binding_commit != b318_inputs.expected_o2_edge_binding_commit {
            return Err(RAuthB318VerificationError::EdgeBindingCommitMismatch);
        }

        match check_resource_edge_root_commit(
            r_auth_inputs.resource_edge_root_commit,
            trusted_resource_edge_root_commit,
        ) {
            Ok(()) => Ok(()),
            Err(ResourceEdgeRootCommitError::UntrustedRootCommitment) => {
                Err(RAuthB318VerificationError::UntrustedResourceEdgeRootCommitment)
            }
        }
    }
}

// ---- P2.5.1-B.3.3.5.3 O2 + R_auth + B318 three-proof verification ---------

/// Fail-closed errors for the three-proof verifier.
///
/// This type is intentionally independent from [`VerificationError`] (O2+B318)
/// and [`RAuthB318VerificationError`] (R_auth+B318) so that failures in the
/// combined path cannot be confused with failures in either two-proof path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreeProofVerificationError {
    InvalidO2Proof,
    InvalidRAuthProof,
    InvalidB318Proof,

    O2RequestCommitMismatch,
    O2PolicyVersionMismatch,
    O2OpDigestMismatch,

    AllocationStateCommitMismatch,
    RAuthB318RequestCommitMismatch,
    EdgeBindingCommitMismatch,

    UntrustedResourceEdgeRootCommitment,
}

impl fmt::Display for ThreeProofVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidO2Proof => "O2 AC-1 Groth16 proof did not verify",
            Self::InvalidRAuthProof => "R_auth Groth16 proof did not verify",
            Self::InvalidB318Proof => "B3.1.8 Groth16 proof did not verify",
            Self::O2RequestCommitMismatch => {
                "O2.PI[1] does not equal R_auth.PI[7] (request_commit)"
            }
            Self::O2PolicyVersionMismatch => {
                "O2.PI[2] does not equal R_auth.PI[8] (policy_version)"
            }
            Self::O2OpDigestMismatch => "O2.PI[3] does not equal R_auth.PI[9] (op_digest)",
            Self::AllocationStateCommitMismatch => {
                "R_auth.PI[10] does not equal B3.1.8.PI[0] (allocation_state_commit)"
            }
            Self::RAuthB318RequestCommitMismatch => {
                "R_auth.PI[7] does not equal B3.1.8.PI[1] (o2_request_commit)"
            }
            Self::EdgeBindingCommitMismatch => {
                "R_auth.PI[11] does not equal B3.1.8.PI[2] (o2_edge_binding_commit)"
            }
            Self::UntrustedResourceEdgeRootCommitment => {
                "R_auth.PI[12] does not equal the trusted resource_edge_root_commit"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for ThreeProofVerificationError {}

/// Typed proof/input bundle for the three-proof verifier.
///
/// The bundle carries only proofs and typed public inputs; it never carries a
/// verifying key.
#[derive(Clone, Copy, Debug)]
pub struct ThreeProofBundle<'a> {
    pub o2_proof: &'a Proof<Bls12_381>,
    pub o2_inputs: &'a O2PublicInputs,
    pub r_auth_proof: &'a Proof<Bls12_381>,
    pub r_auth_inputs: &'a RAuthPublicInputs,
    pub b318_proof: &'a Proof<Bls12_381>,
    pub b318_inputs: &'a B318PublicInputs,
    pub trusted_resource_edge_root_commit: Fr,
}

/// Holds three independently prepared Groth16 verifying keys for O2 AC-1,
/// R_auth and B3.1.8. No proof bundle-supplied VK is accepted, and VK slots
/// are never interchanged.
#[derive(Clone, Debug)]
pub struct O2RAuthB318ThreeProofVerifier {
    o2_pvk: PreparedVerifyingKey<Bls12_381>,
    r_auth_pvk: PreparedVerifyingKey<Bls12_381>,
    b318_pvk: PreparedVerifyingKey<Bls12_381>,
}

impl O2RAuthB318ThreeProofVerifier {
    pub fn new(
        o2_vk: &VerifyingKey<Bls12_381>,
        r_auth_vk: &VerifyingKey<Bls12_381>,
        b318_vk: &VerifyingKey<Bls12_381>,
    ) -> Self {
        Self {
            o2_pvk: prepare_verifying_key(o2_vk),
            r_auth_pvk: prepare_verifying_key(r_auth_vk),
            b318_pvk: prepare_verifying_key(b318_vk),
        }
    }

    /// Verify all three proofs under their own VKs, then enforce the frozen
    /// cross-proof equalities in the documented order.
    ///
    /// `trusted_resource_edge_root_commit` is treated as an already trusted
    /// external projection. This method only compares field values; it does
    /// not verify publisher signatures, registry authenticity, epoch
    /// freshness, ledger CAS, or rollback protection.
    pub fn verify_three_proof(
        &self,
        bundle: &ThreeProofBundle<'_>,
    ) -> Result<(), ThreeProofVerificationError> {
        let o2_proof = bundle.o2_proof;
        let o2_inputs = bundle.o2_inputs;
        let r_auth_proof = bundle.r_auth_proof;
        let r_auth_inputs = bundle.r_auth_inputs;
        let b318_proof = bundle.b318_proof;
        let b318_inputs = bundle.b318_inputs;
        let trusted_resource_edge_root_commit = bundle.trusted_resource_edge_root_commit;

        let o2_inputs_vec = o2_inputs.as_vec();
        let r_auth_inputs_vec = r_auth_inputs.as_vec();
        let b318_inputs_vec = b318_inputs.as_vec();
        debug_assert_eq!(o2_inputs_vec.len(), O2_PUBLIC_INPUT_COUNT);
        debug_assert_eq!(r_auth_inputs_vec.len(), R_AUTH_PUBLIC_INPUT_COUNT);
        debug_assert_eq!(b318_inputs_vec.len(), B318_PUBLIC_INPUT_COUNT);

        let o2_ok =
            Groth16::<Bls12_381>::verify_with_processed_vk(&self.o2_pvk, &o2_inputs_vec, o2_proof)
                .unwrap_or(false);
        if !o2_ok {
            return Err(ThreeProofVerificationError::InvalidO2Proof);
        }

        let r_auth_ok = Groth16::<Bls12_381>::verify_with_processed_vk(
            &self.r_auth_pvk,
            &r_auth_inputs_vec,
            r_auth_proof,
        )
        .unwrap_or(false);
        if !r_auth_ok {
            return Err(ThreeProofVerificationError::InvalidRAuthProof);
        }

        let b318_ok = Groth16::<Bls12_381>::verify_with_processed_vk(
            &self.b318_pvk,
            &b318_inputs_vec,
            b318_proof,
        )
        .unwrap_or(false);
        if !b318_ok {
            return Err(ThreeProofVerificationError::InvalidB318Proof);
        }

        if o2_inputs.request_commit != r_auth_inputs.o2_request_commit {
            return Err(ThreeProofVerificationError::O2RequestCommitMismatch);
        }
        if o2_inputs.policy_version != r_auth_inputs.o2_policy_version {
            return Err(ThreeProofVerificationError::O2PolicyVersionMismatch);
        }
        if o2_inputs.op_digest != r_auth_inputs.o2_op_digest {
            return Err(ThreeProofVerificationError::O2OpDigestMismatch);
        }

        if r_auth_inputs.allocation_state_commit != b318_inputs.expected_allocation_state_commit {
            return Err(ThreeProofVerificationError::AllocationStateCommitMismatch);
        }
        if r_auth_inputs.o2_request_commit != b318_inputs.expected_o2_request_commit {
            return Err(ThreeProofVerificationError::RAuthB318RequestCommitMismatch);
        }
        if r_auth_inputs.o2_edge_binding_commit != b318_inputs.expected_o2_edge_binding_commit {
            return Err(ThreeProofVerificationError::EdgeBindingCommitMismatch);
        }

        match check_resource_edge_root_commit(
            r_auth_inputs.resource_edge_root_commit,
            trusted_resource_edge_root_commit,
        ) {
            Ok(()) => Ok(()),
            Err(ResourceEdgeRootCommitError::UntrustedRootCommitment) => {
                Err(ThreeProofVerificationError::UntrustedResourceEdgeRootCommitment)
            }
        }
    }
}
