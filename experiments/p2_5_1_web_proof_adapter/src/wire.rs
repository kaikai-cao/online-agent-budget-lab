use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::Proof;
use p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs as RAuthPublicInputs;
use p2_5_1_b3_cross_proof_verifier::{B318PublicInputs, O2PublicInputs};
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::UntrustedThreeProofBundle;
use serde::{Deserialize, Serialize};

use crate::encoding::{
    decode_canonical_fr_hex, decode_proof_compressed_base64, validate_uuid_string,
};
use crate::errors::WireError;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct O2PublicInputsWire {
    pub approval_tag: String,
    pub request_commit: String,
    pub policy_version: String,
    pub op_digest: String,
    pub nullifier: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RAuthPublicInputsWire {
    pub root_authorization_commit: String,
    pub terminal_credential_commitment: String,
    pub root_task_commit: String,
    pub subtask_commit: String,
    pub assignment_commit: String,
    pub task_commit: String,
    pub parent_agent_commit: String,
    pub o2_request_commit: String,
    pub o2_policy_version: String,
    pub o2_op_digest: String,
    pub allocation_state_commit: String,
    pub o2_edge_binding_commit: String,
    pub resource_edge_root_commit: String,
    pub terminal_arguments_commit: String,
    pub terminal_requested_cost: String,
    pub terminal_exec_agent_commit: String,
    pub terminal_resource_commit: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct B318PublicInputsWire {
    pub expected_allocation_state_commit: String,
    pub expected_o2_request_commit: String,
    pub expected_o2_edge_binding_commit: String,
}

/// Caller-provided wire request. It deliberately contains no VK material, no
/// trusted root commitment, no publisher registry material and no actor field.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProofVerifyWireRequest {
    pub authorization_request_id: String,
    pub vk_set_id: String,
    pub resource_edge_root_id: String,
    pub o2_proof: String,
    pub r_auth_proof: String,
    pub b318_proof: String,
    pub o2_public_inputs: O2PublicInputsWire,
    pub r_auth_public_inputs: RAuthPublicInputsWire,
    pub b318_public_inputs: B318PublicInputsWire,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedProofBundle {
    pub o2_proof: Proof<Bls12_381>,
    pub o2_inputs: O2PublicInputs,
    pub r_auth_proof: Proof<Bls12_381>,
    pub r_auth_inputs: RAuthPublicInputs,
    pub b318_proof: Proof<Bls12_381>,
    pub b318_inputs: B318PublicInputs,
}

impl ParsedProofBundle {
    pub fn as_untrusted_bundle(&self) -> UntrustedThreeProofBundle<'_> {
        UntrustedThreeProofBundle {
            o2_proof: &self.o2_proof,
            o2_inputs: &self.o2_inputs,
            r_auth_proof: &self.r_auth_proof,
            r_auth_inputs: &self.r_auth_inputs,
            b318_proof: &self.b318_proof,
            b318_inputs: &self.b318_inputs,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedVerifyRequest {
    pub authorization_request_id: String,
    pub vk_set_id: String,
    pub resource_edge_root_id: String,
    pub proof_bundle: ParsedProofBundle,
}

impl ProofVerifyWireRequest {
    pub fn parse(&self) -> Result<ParsedVerifyRequest, WireError> {
        validate_uuid_string(&self.authorization_request_id)?;
        validate_uuid_string(&self.resource_edge_root_id)?;
        Ok(ParsedVerifyRequest {
            authorization_request_id: self.authorization_request_id.clone(),
            vk_set_id: self.vk_set_id.clone(),
            resource_edge_root_id: self.resource_edge_root_id.clone(),
            proof_bundle: ParsedProofBundle {
                o2_proof: decode_proof_compressed_base64(&self.o2_proof)?,
                r_auth_proof: decode_proof_compressed_base64(&self.r_auth_proof)?,
                b318_proof: decode_proof_compressed_base64(&self.b318_proof)?,
                o2_inputs: parse_o2_public_inputs(&self.o2_public_inputs)?,
                r_auth_inputs: parse_r_auth_public_inputs(&self.r_auth_public_inputs)?,
                b318_inputs: parse_b318_public_inputs(&self.b318_public_inputs)?,
            },
        })
    }
}

/// Parse a DATA_MODEL canonical u64: `^(0|[1-9][0-9]*)$`, at most 20 digits,
/// numeric range `0..=u64::MAX`. No float, sign, whitespace, normalization or
/// saturating/truncating conversion is used.
pub fn parse_canonical_u64_decimal(value: &str) -> Result<u64, WireError> {
    if value.is_empty() {
        return Err(WireError::InvalidCanonicalU64);
    }
    if value.len() > 20 {
        return Err(WireError::CanonicalU64TooLong);
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(WireError::InvalidCanonicalU64);
    }
    if value.len() > 1 && value.as_bytes()[0] == b'0' {
        return Err(WireError::NonCanonicalU64);
    }
    value.parse::<u64>().map_err(|_| WireError::U64Overflow)
}

fn policy_version(value: &str) -> Result<Fr, WireError> {
    Ok(Fr::from(parse_canonical_u64_decimal(value)?))
}

pub fn parse_o2_public_inputs(wire: &O2PublicInputsWire) -> Result<O2PublicInputs, WireError> {
    Ok(O2PublicInputs {
        approval_tag: decode_canonical_fr_hex(&wire.approval_tag)?,
        request_commit: decode_canonical_fr_hex(&wire.request_commit)?,
        policy_version: policy_version(&wire.policy_version)?,
        op_digest: decode_canonical_fr_hex(&wire.op_digest)?,
        nullifier: decode_canonical_fr_hex(&wire.nullifier)?,
    })
}

pub fn parse_r_auth_public_inputs(
    wire: &RAuthPublicInputsWire,
) -> Result<RAuthPublicInputs, WireError> {
    Ok(RAuthPublicInputs {
        root_authorization_commit: decode_canonical_fr_hex(&wire.root_authorization_commit)?,
        terminal_credential_commitment: decode_canonical_fr_hex(
            &wire.terminal_credential_commitment,
        )?,
        root_task_commit: decode_canonical_fr_hex(&wire.root_task_commit)?,
        subtask_commit: decode_canonical_fr_hex(&wire.subtask_commit)?,
        assignment_commit: decode_canonical_fr_hex(&wire.assignment_commit)?,
        task_commit: decode_canonical_fr_hex(&wire.task_commit)?,
        parent_agent_commit: decode_canonical_fr_hex(&wire.parent_agent_commit)?,
        o2_request_commit: decode_canonical_fr_hex(&wire.o2_request_commit)?,
        o2_policy_version: policy_version(&wire.o2_policy_version)?,
        o2_op_digest: decode_canonical_fr_hex(&wire.o2_op_digest)?,
        allocation_state_commit: decode_canonical_fr_hex(&wire.allocation_state_commit)?,
        o2_edge_binding_commit: decode_canonical_fr_hex(&wire.o2_edge_binding_commit)?,
        resource_edge_root_commit: decode_canonical_fr_hex(&wire.resource_edge_root_commit)?,
        terminal_arguments_commit: decode_canonical_fr_hex(&wire.terminal_arguments_commit)?,
        terminal_requested_cost: decode_canonical_fr_hex(&wire.terminal_requested_cost)?,
        terminal_exec_agent_commit: decode_canonical_fr_hex(&wire.terminal_exec_agent_commit)?,
        terminal_resource_commit: decode_canonical_fr_hex(&wire.terminal_resource_commit)?,
    })
}

pub fn parse_b318_public_inputs(
    wire: &B318PublicInputsWire,
) -> Result<B318PublicInputs, WireError> {
    Ok(B318PublicInputs {
        expected_allocation_state_commit: decode_canonical_fr_hex(
            &wire.expected_allocation_state_commit,
        )?,
        expected_o2_request_commit: decode_canonical_fr_hex(&wire.expected_o2_request_commit)?,
        expected_o2_edge_binding_commit: decode_canonical_fr_hex(
            &wire.expected_o2_edge_binding_commit,
        )?,
    })
}
