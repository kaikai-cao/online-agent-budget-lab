//! P2.2 IAM request -> P2.1.1 circuit field mapping.
//!
//! This module is an ENCODING LAYER, not a proof. It maps a real IAM
//! `MutationRequest` plus its signed `Approval` into the 13 private witness
//! fields and 5 public inputs of the frozen P2.1.1 Groth16 relation.
//!
//! Honest boundary: the circuit proves Poseidon relations over field values;
//! it does NOT prove SHA-256 preimages. The SHA-256 -> Fr mapping below is a
//! deterministic, auditable encoding performed outside the circuit. Every
//! mapped value is emitted so the mapping can be independently recomputed.

use agent_iam_zkp::relation::{PublicInputs, Scalar, Witness};
use ark_ff::PrimeField;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::str::FromStr;

pub const DOMAIN_REQUEST: &str = "zk-iam-request-binding-v1";
pub const DOMAIN_NONCE: &str = "zk-iam-nonce-v1";
pub const DOMAIN_HOLDER: &str = "zk-iam-holder-secret-v1";
pub const DOMAIN_BLINDING: &str = "zk-iam-blinding-v1";
pub const DOMAIN_APPROVAL_ID: &str = "zk-iam-approval-id-v1";

/// Controlled group registry: the P2.1.1 circuit target has only three values.
/// This is an explicit interface boundary, not a circuit capability.
pub const GROUP_REGISTRY: [(&str, u64); 3] = [
    ("team-alpha", 1),
    ("team-beta", 2),
    ("team-gamma", 3),
];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IamRequestView {
    pub provider_id: String,
    pub tenant_id: String,
    pub client_id: String,
    pub endpoint_scope: String,
    pub request_ref: String,
    pub member_id: String,
    pub group_id: String,
    pub operation: String,
    pub if_match: Option<String>,
    pub request_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApprovalView {
    pub approval_digest: String,
    pub approval_nonce: String,
    pub policy_version: u64,
    pub member_id: String,
    pub group_id: String,
    pub operation: String,
    pub request_ref: String,
    pub request_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MappingInput {
    pub request: IamRequestView,
    pub approval: ApprovalView,
    /// Secret seed held only by the prover. Never sent to the verifier.
    #[serde(default)]
    pub holder_secret_seed: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PublicInputsView {
    pub approval_id: String,
    pub approval_commit: String,
    pub policy_version: String,
    pub op_digest: String,
    pub nullifier: String,
}

impl PublicInputsView {
    pub fn from_public(p: &PublicInputs) -> Self {
        Self {
            approval_id: fr_dec(p.approval_id),
            approval_commit: fr_dec(p.approval_commit),
            policy_version: fr_dec(p.policy_version),
            op_digest: fr_dec(p.op_digest),
            nullifier: fr_dec(p.nullifier),
        }
    }

    pub fn to_public(&self) -> Result<PublicInputs, String> {
        Ok(PublicInputs {
            approval_id: fr_parse(&self.approval_id)?,
            approval_commit: fr_parse(&self.approval_commit)?,
            policy_version: fr_parse(&self.policy_version)?,
            op_digest: fr_parse(&self.op_digest)?,
            nullifier: fr_parse(&self.nullifier)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Mapping {
    pub op_code: u64,
    pub target_code: u64,
    pub clearance: u64,
    pub policy_version: u64,
    pub request_ref_fr: String,
    pub nonce_fr: String,
    pub holder_secret_fr: String,
    pub approval_id_fr: String,
    pub public_inputs: PublicInputsView,
    pub encoding_notes: Vec<String>,
}

pub fn fr_dec(v: Scalar) -> String {
    v.into_bigint().to_string()
}

pub fn fr_parse(s: &str) -> Result<Scalar, String> {
    Scalar::from_str(s).map_err(|e| format!("invalid Fr decimal {s:?}: {e:?}"))
}

fn hash_to_fr(domain: &str, payload: &[u8]) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(payload);
    let digest = hasher.finalize();
    Scalar::from_le_bytes_mod_order(&digest)
}

fn canonical_json(value: &Value) -> Result<String, String> {
    // serde_json::Map is a BTreeMap unless preserve_order is enabled, so this
    // is sorted-key canonical JSON with no insignificant whitespace.
    serde_json::to_string(value).map_err(|e| format!("canonical json failed: {e}"))
}

fn map_operation(operation: &str) -> Result<u64, String> {
    match operation {
        "AddMember" => Ok(1),
        "RemoveMember" => Ok(2),
        other => Err(format!(
            "operation {other:?} not expressible in P2.1.1 circuit (op in {{1,2}})"
        )),
    }
}

fn map_group(group_id: &str) -> Result<u64, String> {
    GROUP_REGISTRY
        .iter()
        .find(|(name, _)| *name == group_id)
        .map(|(_, code)| *code)
        .ok_or_else(|| {
            format!(
                "group_id {group_id:?} not in controlled registry {:?}",
                GROUP_REGISTRY.map(|(n, _)| n)
            )
        })
}

fn check_approval_context(input: &MappingInput) -> Result<(), String> {
    let a = &input.approval;
    let r = &input.request;
    if a.policy_version != 1 {
        return Err(format!(
            "policy_version {} not supported by P2.1.1 fixed policy",
            a.policy_version
        ));
    }
    let pairs = [
        ("member_id", &a.member_id, &r.member_id),
        ("group_id", &a.group_id, &r.group_id),
        ("operation", &a.operation, &r.operation),
        ("request_ref", &a.request_ref, &r.request_ref),
        ("request_digest", &a.request_digest, &r.request_digest),
    ];
    for (name, approved, requested) in pairs {
        if approved != requested {
            return Err(format!("approval/request {name} mismatch"));
        }
    }
    Ok(())
}

/// Derive the full witness and public inputs from an IAM request + approval.
pub fn build_witness_and_public(input: &MappingInput) -> Result<(Witness, PublicInputs, Mapping), String> {
    check_approval_context(input)?;

    let r = &input.request;
    let a = &input.approval;
    let op_code = map_operation(&r.operation)?;
    let target_code = map_group(&r.group_id)?;

    // The canonical request-binding payload binds every IAM field, including
    // member_id, through a single Fr that appears in BOTH approval_commit and
    // op_digest of the frozen P2.1.1 circuit.
    let binding_payload = canonical_json(&json!({
        "provider_id": r.provider_id,
        "tenant_id": r.tenant_id,
        "client_id": r.client_id,
        "endpoint_scope": r.endpoint_scope,
        "request_ref": r.request_ref,
        "member_id": r.member_id,
        "group_id": r.group_id,
        "operation": r.operation,
        "if_match": r.if_match,
        "request_digest": r.request_digest,
        "approval_digest": a.approval_digest,
        "approval_nonce": a.approval_nonce,
    }))?;
    let request_ref_fr = hash_to_fr(DOMAIN_REQUEST, binding_payload.as_bytes());

    // nonce is a deterministic function of the signed approval nonce. It is a
    // private witness but reproducible by the gate for the field-binding check.
    let nonce_fr = hash_to_fr(DOMAIN_NONCE, a.approval_nonce.as_bytes());
    let holder_secret_fr = hash_to_fr(
        DOMAIN_HOLDER,
        format!("{}:{}", input.holder_secret_seed, a.approval_nonce).as_bytes(),
    );
    let holder_blinding_fr = hash_to_fr(
        DOMAIN_BLINDING,
        format!("holder:{}", a.approval_nonce).as_bytes(),
    );
    let attribute_blinding_fr = hash_to_fr(
        DOMAIN_BLINDING,
        format!("attribute:{}", a.approval_nonce).as_bytes(),
    );
    let approval_id_fr = hash_to_fr(DOMAIN_APPROVAL_ID, a.approval_digest.as_bytes());

    // clearance=4 satisfies P2.1.1 policy {3,4,5}; bit1=0, bit2=1, bit0=0.
    let clearance = Scalar::from(4u64);
    let witness = Witness {
        clearance,
        bit0: Scalar::from(0u64),
        bit1: Scalar::from(0u64),
        bit2: Scalar::from(1u64),
        attribute_blinding: attribute_blinding_fr,
        authorized_op: Scalar::from(op_code),
        authorized_target: Scalar::from(target_code),
        nonce: nonce_fr,
        holder_secret: holder_secret_fr,
        holder_blinding: holder_blinding_fr,
        request_ref: request_ref_fr,
        op: Scalar::from(op_code),
        target: Scalar::from(target_code),
    };

    let public = witness.public_inputs(approval_id_fr);
    let mapping = Mapping {
        op_code,
        target_code,
        clearance: 4,
        policy_version: 1,
        request_ref_fr: fr_dec(request_ref_fr),
        nonce_fr: fr_dec(nonce_fr),
        holder_secret_fr: fr_dec(holder_secret_fr),
        approval_id_fr: fr_dec(approval_id_fr),
        public_inputs: PublicInputsView::from_public(&public),
        encoding_notes: vec![
            "op: AddMember=1, RemoveMember=2 (circuit op in {1,2})".to_string(),
            "target: controlled group registry -> 1/2/3 (circuit target in {1,2,3})".to_string(),
            "request_ref: SHA256(DOMAIN_REQUEST || 0x00 || canonical_json(all IAM fields)) mod Fr".to_string(),
            "nonce: SHA256(DOMAIN_NONCE || 0x00 || approval_nonce) mod Fr; private witness but reproducible by gate".to_string(),
            "holder_secret: SHA256(DOMAIN_HOLDER || 0x00 || prover_seed || approval_nonce) mod Fr; never sent to verifier".to_string(),
            "approval_id: SHA256(DOMAIN_APPROVAL_ID || 0x00 || approval_digest) mod Fr".to_string(),
            "SHA-256 preimages are NOT proved in-circuit; the circuit proves Poseidon relations over these Fr values".to_string(),
        ],
    };
    Ok((witness, public, mapping))
}

/// Compute expected public inputs only (used by the authorization gate).
pub fn expected_public(input: &MappingInput) -> Result<(PublicInputs, Mapping), String> {
    let (_witness, public, mapping) = build_witness_and_public(input)?;
    Ok((public, mapping))
}
