//! Host trust-boundary helpers for B.3.3.2 / B.3.3.3.
//!
//! This module does not verify signatures and is not part of the R1CS relation.
//! It pins trusted configuration, constructs the canonical byte message for an
//! external signature verifier, and projects O2 verifier inputs from the
//! R_auth public inputs. It does not implement the O2/R_auth DualProofVerifier.

use ark_ff::{BigInteger, PrimeField};

use crate::native::{PublicInputs, Scalar};

pub const PARENT_TASK_ASSIGNMENT_DOMAIN: &[u8] = b"P2_5_1_PARENT_TASK_ASSIGNMENT_V1";
pub const PARENT_TASK_ASSIGNMENT_SCHEMA: u32 = 1;
pub const O2_POLICY_VERSION: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootTaskPinError {
    TrustedRootTaskMismatch,
}

/// Host-side trust gate. A public input value is not trusted by itself; it must
/// equal the Verifier's pinned configuration.
pub fn check_root_task_pin(
    proof_root_task_commit: Scalar,
    trusted_root_task_commit: Scalar,
) -> Result<(), RootTaskPinError> {
    if proof_root_task_commit == trusted_root_task_commit {
        Ok(())
    } else {
        Err(RootTaskPinError::TrustedRootTaskMismatch)
    }
}

fn fr_le_bytes(value: Scalar) -> [u8; 32] {
    let bytes = value.into_bigint().to_bytes_le();
    assert_eq!(
        bytes.len(),
        32,
        "BLS12-381 Fr must canonicalize to 32 bytes"
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum O2PolicyVersionError {
    UnsupportedPolicyVersion,
}

/// Host-side fixed configuration check. The circuit only enforces policy_version=1;
/// the Host must also reject any other configured value before proof preparation.
pub fn check_o2_policy_version(policy_version: Scalar) -> Result<(), O2PolicyVersionError> {
    if policy_version == Scalar::from(O2_POLICY_VERSION) {
        Ok(())
    } else {
        Err(O2PolicyVersionError::UnsupportedPolicyVersion)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct O2VerifierSlice {
    pub request_commit: Scalar,
    pub policy_version: Scalar,
    pub op_digest: Scalar,
}

/// Project the three appended R_auth public inputs into the O2 verifier fields.
/// This is data preparation only; it does not verify an O2 proof or compare
/// approval_tag / nullifier with the full AC-1 public input vector.
pub fn o2_verifier_slice_from_public_inputs(pi: &PublicInputs) -> O2VerifierSlice {
    O2VerifierSlice {
        request_commit: pi.o2_request_commit,
        policy_version: pi.o2_policy_version,
        op_digest: pi.o2_op_digest,
    }
}

/// The three frozen B.3.1.8 public inputs. This struct is the named mapping
/// from R_auth public inputs to the B318 verifier slice; it is not a verifier
/// and does not compare Groth16 proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct B318VerifierSlice {
    pub allocation_state_commit: Scalar,
    pub o2_request_commit: Scalar,
    pub o2_edge_binding_commit: Scalar,
}

pub fn b318_verifier_slice_from_public_inputs(pi: &PublicInputs) -> B318VerifierSlice {
    B318VerifierSlice {
        allocation_state_commit: pi.allocation_state_commit,
        o2_request_commit: pi.o2_request_commit,
        o2_edge_binding_commit: pi.o2_edge_binding_commit,
    }
}

/// Canonical Parent Agent assignment message:
///
/// ASCII(domain) || 0x00 || schema_u32_le || parent_agent_commit_fr_le_32 ||
/// subtask_commit_fr_le_32 || assignment_commit_fr_le_32
pub fn parent_task_assignment_message(
    parent_agent_commit: Scalar,
    subtask_commit: Scalar,
    assignment_commit: Scalar,
) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(PARENT_TASK_ASSIGNMENT_DOMAIN.len() + 1 + 4 + 32 + 32 + 32);
    message.extend_from_slice(PARENT_TASK_ASSIGNMENT_DOMAIN);
    message.push(0x00);
    message.extend_from_slice(&PARENT_TASK_ASSIGNMENT_SCHEMA.to_le_bytes());
    message.extend_from_slice(&fr_le_bytes(parent_agent_commit));
    message.extend_from_slice(&fr_le_bytes(subtask_commit));
    message.extend_from_slice(&fr_le_bytes(assignment_commit));
    message
}
