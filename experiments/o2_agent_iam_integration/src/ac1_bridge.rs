//! Mapping from frozen IAM objects to the frozen O2 AC-1 private witness.
//!
//! SHA-256 field encoding is performed outside the circuit. The circuit proves
//! Poseidon relations over these field elements only. Authenticity of the
//! source IAM objects remains an Anchor Issuer trust responsibility.

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::{
    hash_to_fr, Scalar, FIELD_APPROVAL_DIGEST, FIELD_CLIENT_ID, FIELD_GROUP_ID, FIELD_MEMBER_ID,
    FIELD_PROVIDER_ID, FIELD_REQUEST_REF, FIELD_TENANT_ID,
};
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness;
use agent_iam_zkp_iam_integration::attribute_credential::CredentialContext;
use agent_iam_zkp_iam_integration::private_witness::{
    AttributePrivateHandle, HolderPrivateWitness,
};
use ark_ff::{PrimeField, UniformRand};
use ark_std::rand::{CryptoRng, RngCore};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::str::FromStr;

pub const FIELD_APPROVAL_NONCE: &str = "AC1_FIELD/approval_nonce";

pub const GROUP_REGISTRY: [(&str, u64); 3] =
    [("team-alpha", 1), ("team-beta", 2), ("team-gamma", 3)];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ac1PublicInputsView {
    pub approval_tag: String,
    pub request_commit: String,
    pub policy_version: String,
    pub op_digest: String,
    pub nullifier: String,
}

impl Ac1PublicInputsView {
    pub fn from_public(public: &Ac1PublicInputs) -> Self {
        Self {
            approval_tag: fr_dec(public.approval_tag),
            request_commit: fr_dec(public.request_commit),
            policy_version: fr_dec(public.policy_version),
            op_digest: fr_dec(public.op_digest),
            nullifier: fr_dec(public.nullifier),
        }
    }

    pub fn parse(&self) -> Result<Ac1PublicInputs, String> {
        Ok(Ac1PublicInputs {
            approval_tag: fr_parse(&self.approval_tag)?,
            request_commit: fr_parse(&self.request_commit)?,
            policy_version: fr_parse(&self.policy_version)?,
            op_digest: fr_parse(&self.op_digest)?,
            nullifier: fr_parse(&self.nullifier)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ac1RandomMaterial {
    pub identity_blinding: String,
    pub rho_req: String,
    pub rho_tag: String,
    pub anchor_tag: String,
}

impl Ac1RandomMaterial {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            identity_blinding: fr_dec(Scalar::rand(rng)),
            rho_req: fr_dec(Scalar::rand(rng)),
            rho_tag: fr_dec(Scalar::rand(rng)),
            anchor_tag: fr_dec(Scalar::rand(rng)),
        }
    }

    pub fn generate_with_os_rng() -> Self {
        let mut rng = OsRng;
        Self::generate(&mut rng)
    }

    pub fn parse(&self) -> Result<(Scalar, Scalar, Scalar, Scalar), String> {
        Ok((
            fr_parse(&self.identity_blinding)?,
            fr_parse(&self.rho_req)?,
            fr_parse(&self.rho_tag)?,
            fr_parse(&self.anchor_tag)?,
        ))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Ac1WitnessInput {
    pub context: CredentialContext,
    pub attribute_handle_path: PathBuf,
    pub holder_witness_path: PathBuf,
    pub random_path: PathBuf,
}

pub fn fr_dec(value: Scalar) -> String {
    value.into_bigint().to_string()
}

pub fn fr_parse(value: &str) -> Result<Scalar, String> {
    Scalar::from_str(value).map_err(|e| format!("invalid AC-1 Fr {value:?}: {e:?}"))
}

fn map_operation(operation: &str) -> Result<u64, String> {
    match operation {
        "AddMember" => Ok(1),
        "RemoveMember" => Ok(2),
        other => Err(format!(
            "operation {other:?} not supported by AC-1 relation"
        )),
    }
}

fn map_group(group_id: &str) -> Result<u64, String> {
    GROUP_REGISTRY
        .iter()
        .find(|(name, _)| *name == group_id)
        .map(|(_, code)| *code)
        .ok_or_else(|| format!("group {group_id:?} not in controlled AC-1 registry"))
}

fn clearance_bits(clearance: Scalar) -> Result<(Scalar, Scalar, Scalar), String> {
    let value = fr_dec(clearance)
        .parse::<u64>()
        .map_err(|_| "clearance is not a small integer".to_string())?;
    match value {
        3 => Ok((Scalar::from(1u64), Scalar::from(1u64), Scalar::from(0u64))),
        4 => Ok((Scalar::from(0u64), Scalar::from(0u64), Scalar::from(1u64))),
        5 => Ok((Scalar::from(1u64), Scalar::from(0u64), Scalar::from(1u64))),
        other => Err(format!("clearance {other} not in AC-1 policy {{3,4,5}}")),
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn read_anchor_tag(path: &PathBuf) -> Result<String, String> {
    let material: Ac1RandomMaterial = read_json(path)?;
    Ok(material.anchor_tag)
}

/// Build the frozen O2 witness and public inputs from an IAM context plus
/// separately held private files. No private value is returned in JSON.
pub fn build_witness(
    input: &Ac1WitnessInput,
) -> Result<(Ac1Witness, Ac1PublicInputs, Ac1PublicInputsView), String> {
    let ctx = &input.context;
    if ctx.policy_version != 1 {
        return Err("AC-1 integration supports only policy_version=1".to_string());
    }

    let handle: AttributePrivateHandle = read_json(&input.attribute_handle_path)?;
    let holder: HolderPrivateWitness = read_json(&input.holder_witness_path)?;
    let random_material: Ac1RandomMaterial = read_json(&input.random_path)?;

    let (clearance, attribute_blinding) = handle.parse()?;
    let (holder_secret, holder_blinding) = holder.parse()?;
    let (identity_blinding, rho_req, rho_tag, anchor_tag) = random_material.parse()?;
    let (bit0, bit1, bit2) = clearance_bits(clearance)?;

    let op_code = map_operation(&ctx.operation)?;
    let target_code = map_group(&ctx.group_id)?;
    let authorized_op = Scalar::from(op_code);
    let authorized_target = Scalar::from(target_code);

    let witness = Ac1Witness {
        member_id: hash_to_fr(FIELD_MEMBER_ID, &ctx.member_id),
        group_id: hash_to_fr(FIELD_GROUP_ID, &ctx.group_id),
        tenant_id: hash_to_fr(FIELD_TENANT_ID, &ctx.tenant_id),
        provider_id: hash_to_fr(FIELD_PROVIDER_ID, &ctx.provider_id),
        client_id: hash_to_fr(FIELD_CLIENT_ID, &ctx.client_id),
        identity_blinding,
        clearance,
        bit0,
        bit1,
        bit2,
        attribute_blinding,
        authorized_op,
        authorized_target,
        approval_digest_fr: hash_to_fr(FIELD_APPROVAL_DIGEST, &ctx.approval_digest),
        approval_nonce: hash_to_fr(FIELD_APPROVAL_NONCE, &ctx.approval_nonce),
        holder_secret,
        holder_blinding,
        request_ref: hash_to_fr(FIELD_REQUEST_REF, &ctx.request_ref),
        rho_req,
        rho_tag,
        anchor_tag,
        op: authorized_op,
        target: authorized_target,
    };

    let public = public_inputs_from_witness(&witness);
    let view = Ac1PublicInputsView::from_public(&public);
    Ok((witness, public, view))
}
