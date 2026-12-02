//! Host trust-boundary helpers for B.3.3.2.
//!
//! This module does not verify signatures and is not part of the R1CS relation.
//! It only pins the trusted Root Task commitment and constructs the canonical
//! byte message that the Host must submit to an external signature verifier.

use ark_ff::{BigInteger, PrimeField};

use crate::native::Scalar;

pub const PARENT_TASK_ASSIGNMENT_DOMAIN: &[u8] = b"P2_5_1_PARENT_TASK_ASSIGNMENT_V1";
pub const PARENT_TASK_ASSIGNMENT_SCHEMA: u32 = 1;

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
