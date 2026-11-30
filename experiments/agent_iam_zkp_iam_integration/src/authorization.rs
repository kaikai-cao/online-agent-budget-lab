//! Groth16 authorization gate for the IAM execution chain.
//!
//! This module CALLS the frozen P2.1.1 verifier. It does not reimplement
//! Groth16 verification. Order is strict:
//!   1. recompute expected public inputs from the IAM request + approval;
//!   2. compare submitted public inputs against expected (field binding);
//!   3. run P2.1.1 `cryptographic_verify` (real Groth16 verify);
//!   4. only after a valid proof, consult/consume the persistent nullifier store.
//! An invalid proof therefore never consumes a nullifier.

use crate::attribute_credential::{
    verify_context, verify_signature, CredentialContext, PublicAttributeCredential,
};
use crate::bridge::{expected_public, MappingInput, PublicInputsView};
use crate::nullifier_store::{ConsumeDecision, ConsumeRequest, NullifierStore};
use crate::verifier_config::VerifierConfig;
use agent_iam_zkp::verifier::cryptographic_verify;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GateInput {
    pub mapping: MappingInput,
    pub submitted_public: PublicInputsView,
    pub proof_hex: String,
    pub operation_id: String,
    pub binding_digest: String,
    pub created_at: i64,
    /// Path B of the performance comparison verifies but does not persist.
    #[serde(default)]
    pub skip_consume: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GateResult {
    pub decision: String,
    pub proof_valid: bool,
    pub field_binding_ok: bool,
    pub nullifier_decision: Option<String>,
    pub verify_ms: u128,
    pub mapping_ms: u128,
    pub store_ms: u128,
    pub total_ms: u128,
    pub detail: String,
}

fn parse_hex<T: CanonicalDeserialize>(value: &str, label: &str) -> Result<T, String> {
    let bytes = hex::decode(value).map_err(|e| format!("{label} hex decode: {e}"))?;
    T::deserialize_compressed(&mut bytes.as_slice())
        .map_err(|e| format!("{label} deserialize: {e}"))
}

pub fn load_vk(path: &Path) -> Result<VerifyingKey<Bls12_381>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read vk: {e}"))?;
    parse_hex_from_bytes(&bytes, "vk")
}

fn parse_hex_from_bytes<T: CanonicalDeserialize>(bytes: &[u8], label: &str) -> Result<T, String> {
    T::deserialize_compressed(&mut &bytes[..]).map_err(|e| format!("{label} deserialize: {e}"))
}

pub fn run_gate(
    vk: &VerifyingKey<Bls12_381>,
    store: &NullifierStore,
    input: &GateInput,
) -> Result<GateResult, String> {
    let t0 = Instant::now();

    // 1+2. Field mapping and binding check.
    let t_map = Instant::now();
    let (expected, _mapping) = expected_public(&input.mapping)?;
    let submitted = input.submitted_public.to_public()?;
    let expected_view = PublicInputsView::from_public(&expected);
    let field_binding_ok = expected_view == input.submitted_public;
    let mapping_ms = t_map.elapsed().as_millis();
    if !field_binding_ok {
        return Ok(GateResult {
            decision: "REJECT_FIELD_BINDING".to_string(),
            proof_valid: false,
            field_binding_ok: false,
            nullifier_decision: None,
            verify_ms: 0,
            mapping_ms,
            store_ms: 0,
            total_ms: t0.elapsed().as_millis(),
            detail: format!(
                "submitted public inputs differ from IAM-derived expected: expected={:?}, got={:?}",
                expected_view, input.submitted_public
            ),
        });
    }

    // 3. Real P2.1.1 Groth16 verification.
    let proof: Proof<Bls12_381> = parse_hex(&input.proof_hex, "proof")?;
    let t_verify = Instant::now();
    let proof_result = cryptographic_verify(vk, &submitted, &proof);
    let verify_ms = t_verify.elapsed().as_millis();
    if proof_result.is_err() {
        return Ok(GateResult {
            decision: "REJECT_INVALID_PROOF".to_string(),
            proof_valid: false,
            field_binding_ok: true,
            nullifier_decision: None,
            verify_ms,
            mapping_ms,
            store_ms: 0,
            total_ms: t0.elapsed().as_millis(),
            detail: format!("P2.1.1 verifier rejected proof: {proof_result:?}"),
        });
    }

    // 4. Only now consume the nullifier. Path B skips persistence.
    if input.skip_consume {
        return Ok(GateResult {
            decision: "ACCEPT_VERIFY_ONLY".to_string(),
            proof_valid: true,
            field_binding_ok: true,
            nullifier_decision: None,
            verify_ms,
            mapping_ms,
            store_ms: 0,
            total_ms: t0.elapsed().as_millis(),
            detail: "P2.1.1 verifier accepted; nullifier persistence skipped (path B)".to_string(),
        });
    }

    let t_store = Instant::now();
    let consume = store.consume(&ConsumeRequest {
        nullifier: &input.submitted_public.nullifier,
        operation_id: &input.operation_id,
        binding_digest: &input.binding_digest,
        approval_id: &input.submitted_public.approval_id,
        created_at: input.created_at,
    })?;
    let store_ms = t_store.elapsed().as_millis();

    let decision = if consume.accepted() {
        match consume {
            ConsumeDecision::AcceptFirst => "ACCEPT_FIRST",
            ConsumeDecision::RecoveryAllowed => "RECOVERY_ALLOWED",
            _ => unreachable!(),
        }
    } else {
        consume.as_str()
    };

    Ok(GateResult {
        decision: decision.to_string(),
        proof_valid: true,
        field_binding_ok: true,
        nullifier_decision: Some(consume.as_str().to_string()),
        verify_ms,
        mapping_ms,
        store_ms,
        total_ms: t0.elapsed().as_millis(),
        detail: "proof verified by P2.1.1 verifier; nullifier store consumed".to_string(),
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CredentialGateInput {
    pub credential: PublicAttributeCredential,
    pub context: CredentialContext,
    pub submitted_public: PublicInputsView,
    pub proof_hex: String,
    pub operation_id: String,
    pub binding_digest: String,
    pub created_at: i64,
    pub now: i64,
    #[serde(default)]
    pub skip_consume: bool,
}

fn credential_reject(t0: Instant, decision: &str, detail: String, mapping_ms: u128) -> GateResult {
    GateResult {
        decision: decision.to_string(),
        proof_valid: false,
        field_binding_ok: false,
        nullifier_decision: None,
        verify_ms: 0,
        mapping_ms,
        store_ms: 0,
        total_ms: t0.elapsed().as_millis(),
        detail,
    }
}

/// T1 gate: verify the AA credential, bind public inputs, then Groth16 verify.
///
/// This is not an Approval Anchor implementation. It intentionally does not
/// claim the final three-authority trust closure.
pub fn run_gate_with_credential(
    config: &VerifierConfig,
    store: &NullifierStore,
    input: &CredentialGateInput,
) -> Result<GateResult, String> {
    let t0 = Instant::now();
    let t_map = Instant::now();

    if !config.matches_credential(&input.credential.issuer_id, &input.credential.key_id) {
        return Ok(credential_reject(
            t0,
            "REJECT_CREDENTIAL_UNKNOWN_KEY",
            "credential issuer/key_id not in pinned verifier config".to_string(),
            t_map.elapsed().as_millis(),
        ));
    }
    let aa_vk = config
        .aa_verifying_key()
        .map_err(|e| format!("verifier config AA key: {e}"))?;
    if let Err(e) = verify_signature(&input.credential, &aa_vk, &config.aa_key_id) {
        return Ok(credential_reject(
            t0,
            "REJECT_CREDENTIAL_SIGNATURE",
            format!("AA credential signature invalid: {e}"),
            t_map.elapsed().as_millis(),
        ));
    }
    if let Err(e) = verify_context(&input.credential, &input.context, input.now) {
        return Ok(credential_reject(
            t0,
            "REJECT_CREDENTIAL_CONTEXT",
            format!("AA credential context invalid: {e}"),
            t_map.elapsed().as_millis(),
        ));
    }
    if input.submitted_public != input.credential.public_inputs {
        return Ok(credential_reject(
            t0,
            "REJECT_FIELD_BINDING",
            "submitted public inputs differ from AA-credential public inputs".to_string(),
            t_map.elapsed().as_millis(),
        ));
    }
    let mapping_ms = t_map.elapsed().as_millis();

    let proof: Proof<Bls12_381> = parse_hex(&input.proof_hex, "proof")?;
    let vk = config
        .groth16_vk()
        .map_err(|e| format!("verifier config Groth16 VK: {e}"))?;
    let t_verify = Instant::now();
    let submitted = input.submitted_public.to_public()?;
    let proof_result = cryptographic_verify(&vk, &submitted, &proof);
    let verify_ms = t_verify.elapsed().as_millis();
    if proof_result.is_err() {
        return Ok(GateResult {
            decision: "REJECT_INVALID_PROOF".to_string(),
            proof_valid: false,
            field_binding_ok: true,
            nullifier_decision: None,
            verify_ms,
            mapping_ms,
            store_ms: 0,
            total_ms: t0.elapsed().as_millis(),
            detail: format!("P2.1.1 verifier rejected proof: {proof_result:?}"),
        });
    }

    if input.skip_consume {
        return Ok(GateResult {
            decision: "ACCEPT_VERIFY_ONLY".to_string(),
            proof_valid: true,
            field_binding_ok: true,
            nullifier_decision: None,
            verify_ms,
            mapping_ms,
            store_ms: 0,
            total_ms: t0.elapsed().as_millis(),
            detail: "credential gate accepted; nullifier persistence skipped".to_string(),
        });
    }

    let t_store = Instant::now();
    let consume = store.consume(&ConsumeRequest {
        nullifier: &input.submitted_public.nullifier,
        operation_id: &input.operation_id,
        binding_digest: &input.binding_digest,
        approval_id: &input.submitted_public.approval_id,
        created_at: input.created_at,
    })?;
    let store_ms = t_store.elapsed().as_millis();
    let decision = if consume.accepted() {
        match consume {
            ConsumeDecision::AcceptFirst => "ACCEPT_FIRST",
            ConsumeDecision::RecoveryAllowed => "RECOVERY_ALLOWED",
            _ => unreachable!(),
        }
    } else {
        consume.as_str()
    };
    Ok(GateResult {
        decision: decision.to_string(),
        proof_valid: true,
        field_binding_ok: true,
        nullifier_decision: Some(consume.as_str().to_string()),
        verify_ms,
        mapping_ms,
        store_ms,
        total_ms: t0.elapsed().as_millis(),
        detail: "AA credential verified; proof verified; nullifier store consumed".to_string(),
    })
}
