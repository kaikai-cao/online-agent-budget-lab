//! Field binding helpers for the trusted attribute credential path.
//!
//! These helpers reuse the frozen P2.1.1 Poseidon relation and the frozen
//! P2.2 SHA256-to-Fr encoding domains. They are encoding helpers, not proofs.

use crate::attribute_credential::CredentialContext;
use crate::bridge::{DOMAIN_APPROVAL_ID, DOMAIN_NONCE, DOMAIN_REQUEST, GROUP_REGISTRY};
use agent_iam_zkp::relation::{poseidon_hash_native, PublicInputs, Scalar};
use ark_ff::PrimeField;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::str::FromStr;

pub const NULLIFIER_DOMAIN_U64: u64 = 0x505f324e;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivedCommitments {
    pub op_code: u64,
    pub target_code: u64,
    pub request_ref_fr: Scalar,
    pub nonce_fr: Scalar,
    pub approval_id_fr: Scalar,
    pub attribute_commit: Scalar,
    pub holder_commit: Scalar,
    pub approval_commit: Scalar,
    pub op_digest: Scalar,
    pub nullifier: Scalar,
}

/// Commitments derived during AA issuance, before holder secrets are known.
///
/// `holder_commit` and `nullifier` are supplied by the holder/prover side; the
/// Attribute Authority never sees or generates holder secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuanceCommitments {
    pub op_code: u64,
    pub target_code: u64,
    pub request_ref_fr: Scalar,
    pub nonce_fr: Scalar,
    pub approval_id_fr: Scalar,
    pub attribute_commit: Scalar,
    pub holder_commit: Scalar,
    pub approval_commit: Scalar,
    pub op_digest: Scalar,
    pub nullifier: Scalar,
}

pub fn s(v: u64) -> Scalar {
    Scalar::from(v)
}

pub fn fr_dec(v: Scalar) -> String {
    v.into_bigint().to_string()
}

pub fn fr_parse(value: &str) -> Result<Scalar, String> {
    Scalar::from_str(value).map_err(|e| format!("invalid Fr decimal {value:?}: {e:?}"))
}

pub fn hash_to_fr(domain: &str, payload: &[u8]) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(payload);
    Scalar::from_le_bytes_mod_order(&hasher.finalize())
}

fn canonical_json(value: &Value) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| format!("canonical json failed: {e}"))
}

pub fn map_operation(operation: &str) -> Result<u64, String> {
    match operation {
        "AddMember" => Ok(1),
        "RemoveMember" => Ok(2),
        other => Err(format!(
            "operation {other:?} not expressible in frozen circuit (op in {{1,2}})"
        )),
    }
}

pub fn map_group(group_id: &str) -> Result<u64, String> {
    GROUP_REGISTRY
        .iter()
        .find(|(name, _)| *name == group_id)
        .map(|(_, code)| *code)
        .ok_or_else(|| format!("group_id {group_id:?} not in controlled registry"))
}

/// The same request-binding payload used by the frozen P2.2 bridge.
pub fn request_binding_fr(ctx: &CredentialContext) -> Result<Scalar, String> {
    let payload = canonical_json(&json!({
        "provider_id": ctx.provider_id,
        "tenant_id": ctx.tenant_id,
        "client_id": ctx.client_id,
        "endpoint_scope": ctx.endpoint_scope,
        "request_ref": ctx.request_ref,
        "member_id": ctx.member_id,
        "group_id": ctx.group_id,
        "operation": ctx.operation,
        "if_match": ctx.if_match,
        "request_digest": ctx.request_digest,
        "approval_digest": ctx.approval_digest,
        "approval_nonce": ctx.approval_nonce,
    }))?;
    Ok(hash_to_fr(DOMAIN_REQUEST, payload.as_bytes()))
}

pub fn nonce_fr(ctx: &CredentialContext) -> Scalar {
    hash_to_fr(DOMAIN_NONCE, ctx.approval_nonce.as_bytes())
}

pub fn approval_id_fr(ctx: &CredentialContext) -> Scalar {
    hash_to_fr(DOMAIN_APPROVAL_ID, ctx.approval_digest.as_bytes())
}

/// Holder-side commitment; AA never needs the underlying holder secrets.
pub fn holder_commit_fr(holder_secret: Scalar, holder_blinding: Scalar) -> Scalar {
    poseidon_hash_native(&[holder_secret, holder_blinding])
}

/// Holder-side nullifier; derived only from public nonce and holder secret.
pub fn nullifier_fr(ctx: &CredentialContext, holder_secret: Scalar) -> Scalar {
    poseidon_hash_native(&[s(NULLIFIER_DOMAIN_U64), nonce_fr(ctx), holder_secret])
}

#[allow(clippy::too_many_arguments)]
pub fn derive_commitments(
    ctx: &CredentialContext,
    clearance: Scalar,
    attribute_blinding: Scalar,
    holder_secret: Scalar,
    holder_blinding: Scalar,
) -> Result<DerivedCommitments, String> {
    if ctx.policy_version != 1 {
        return Err("policy_version must be 1 in frozen circuit".to_string());
    }
    let op_code = map_operation(&ctx.operation)?;
    let target_code = map_group(&ctx.group_id)?;
    let request_ref_fr = request_binding_fr(ctx)?;
    let nonce = nonce_fr(ctx);
    let approval_id = approval_id_fr(ctx);

    let attribute_commit = poseidon_hash_native(&[clearance, attribute_blinding]);
    let holder_commit = poseidon_hash_native(&[holder_secret, holder_blinding]);
    let approval_commit = poseidon_hash_native(&[
        s(op_code),
        s(target_code),
        nonce,
        s(1),
        holder_commit,
        attribute_commit,
        request_ref_fr,
    ]);
    let op_digest = poseidon_hash_native(&[s(op_code), s(target_code), nonce, request_ref_fr]);
    let nullifier = poseidon_hash_native(&[s(NULLIFIER_DOMAIN_U64), nonce, holder_secret]);

    Ok(DerivedCommitments {
        op_code,
        target_code,
        request_ref_fr,
        nonce_fr: nonce,
        approval_id_fr: approval_id,
        attribute_commit,
        holder_commit,
        approval_commit,
        op_digest,
        nullifier,
    })
}

/// Derive issuance-time public commitments from AA-owned attribute material and
/// holder-provided public commitments. This function deliberately does not
/// accept holder secrets.
#[allow(clippy::too_many_arguments)]
pub fn derive_commitments_for_issuance(
    ctx: &CredentialContext,
    clearance: Scalar,
    attribute_blinding: Scalar,
    holder_commit: Scalar,
    nullifier: Scalar,
) -> Result<IssuanceCommitments, String> {
    if ctx.policy_version != 1 {
        return Err("policy_version must be 1 in frozen circuit".to_string());
    }
    let op_code = map_operation(&ctx.operation)?;
    let target_code = map_group(&ctx.group_id)?;
    let request_ref_fr = request_binding_fr(ctx)?;
    let nonce = nonce_fr(ctx);
    let approval_id = approval_id_fr(ctx);
    let attribute_commit = poseidon_hash_native(&[clearance, attribute_blinding]);
    let approval_commit = poseidon_hash_native(&[
        s(op_code),
        s(target_code),
        nonce,
        s(1),
        holder_commit,
        attribute_commit,
        request_ref_fr,
    ]);
    let op_digest = poseidon_hash_native(&[s(op_code), s(target_code), nonce, request_ref_fr]);
    Ok(IssuanceCommitments {
        op_code,
        target_code,
        request_ref_fr,
        nonce_fr: nonce,
        approval_id_fr: approval_id,
        attribute_commit,
        holder_commit,
        approval_commit,
        op_digest,
        nullifier,
    })
}

/// Recompute the five Groth16 public inputs from public commitments only.
///
/// This is used by the Anchor Issuer, which must bind the submitted public
/// inputs without learning clearance, attribute_blinding or holder secrets.
pub fn public_inputs_from_public_commitments(
    ctx: &CredentialContext,
    attribute_commit: Scalar,
    holder_commit: Scalar,
    nullifier: Scalar,
) -> Result<PublicInputs, String> {
    if ctx.policy_version != 1 {
        return Err("policy_version must be 1 in frozen circuit".to_string());
    }
    let op_code = map_operation(&ctx.operation)?;
    let target_code = map_group(&ctx.group_id)?;
    let request_ref_fr = request_binding_fr(ctx)?;
    let nonce = nonce_fr(ctx);
    let approval_commit = poseidon_hash_native(&[
        s(op_code),
        s(target_code),
        nonce,
        s(1),
        holder_commit,
        attribute_commit,
        request_ref_fr,
    ]);
    let op_digest = poseidon_hash_native(&[s(op_code), s(target_code), nonce, request_ref_fr]);
    Ok(PublicInputs {
        approval_id: approval_id_fr(ctx),
        approval_commit,
        policy_version: s(1),
        op_digest,
        nullifier,
    })
}

pub fn public_inputs_from_issuance(d: &IssuanceCommitments) -> PublicInputs {
    PublicInputs {
        approval_id: d.approval_id_fr,
        approval_commit: d.approval_commit,
        policy_version: s(1),
        op_digest: d.op_digest,
        nullifier: d.nullifier,
    }
}

pub fn public_inputs_from_derived(ctx: &CredentialContext, d: &DerivedCommitments) -> PublicInputs {
    let _ = ctx;
    PublicInputs {
        approval_id: d.approval_id_fr,
        approval_commit: d.approval_commit,
        policy_version: s(1),
        op_digest: d.op_digest,
        nullifier: d.nullifier,
    }
}
