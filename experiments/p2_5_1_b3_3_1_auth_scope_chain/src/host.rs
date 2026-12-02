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

pub const D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE: &[u8] =
    b"P2_5_1_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_V1";
pub const RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA: u32 = 1;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceEdgeRootCommitError {
    UntrustedRootCommitment,
}

/// Host-side authority comparison. The R1CS relation recomputes the root
/// commitment; it does not know which commitment is currently authoritative.
pub fn check_resource_edge_root_commit(
    proof_resource_edge_root_commit: Scalar,
    trusted_resource_edge_root_commit: Scalar,
) -> Result<(), ResourceEdgeRootCommitError> {
    if proof_resource_edge_root_commit == trusted_resource_edge_root_commit {
        Ok(())
    } else {
        Err(ResourceEdgeRootCommitError::UntrustedRootCommitment)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceEdgeVerifierSlice {
    pub resource_edge_root_commit: Scalar,
    pub allocation_state_commit: Scalar,
    pub o2_request_commit: Scalar,
    pub o2_edge_binding_commit: Scalar,
}

pub fn resource_edge_verifier_slice_from_public_inputs(
    pi: &PublicInputs,
) -> ResourceEdgeVerifierSlice {
    ResourceEdgeVerifierSlice {
        resource_edge_root_commit: pi.resource_edge_root_commit,
        allocation_state_commit: pi.allocation_state_commit,
        o2_request_commit: pi.o2_request_commit,
        o2_edge_binding_commit: pi.o2_edge_binding_commit,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceEdgeRecordEncodingError {
    NonU64Field(&'static str),
}

fn scalar_to_u64(
    value: Scalar,
    field: &'static str,
) -> Result<u64, ResourceEdgeRecordEncodingError> {
    let bytes = value.into_bigint().to_bytes_le();
    if bytes.len() != 32 || bytes[8..].iter().any(|byte| *byte != 0) {
        return Err(ResourceEdgeRecordEncodingError::NonU64Field(field));
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[..8]);
    Ok(u64::from_le_bytes(out))
}

/// Canonical external-signature message for the frozen ResourceEdgeRootRecord.
/// This is Host input normalization only; R1CS proves the Poseidon root
/// commitment, not the signature or the encoding validity of these u64 fields.
#[allow(clippy::too_many_arguments)]
pub fn resource_edge_root_record_signature_message(
    resource_edge_root: Scalar,
    allocation_state_commit: Scalar,
    mapping_version: Scalar,
    map_epoch: Scalar,
    ledger_state_version: Scalar,
    publisher_commitment: Scalar,
) -> Result<Vec<u8>, ResourceEdgeRecordEncodingError> {
    let mapping_version = scalar_to_u64(mapping_version, "mapping_version")?;
    let map_epoch = scalar_to_u64(map_epoch, "map_epoch")?;
    let ledger_state_version = scalar_to_u64(ledger_state_version, "ledger_state_version")?;

    let mut message = Vec::with_capacity(
        D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE.len() + 1 + 4 + 32 + 32 + 8 + 8 + 8 + 32,
    );
    message.extend_from_slice(D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE);
    message.push(0x00);
    message.extend_from_slice(&RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA.to_le_bytes());
    message.extend_from_slice(&fr_le_bytes(resource_edge_root));
    message.extend_from_slice(&fr_le_bytes(allocation_state_commit));
    message.extend_from_slice(&mapping_version.to_le_bytes());
    message.extend_from_slice(&map_epoch.to_le_bytes());
    message.extend_from_slice(&ledger_state_version.to_le_bytes());
    message.extend_from_slice(&fr_le_bytes(publisher_commitment));
    Ok(message)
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
