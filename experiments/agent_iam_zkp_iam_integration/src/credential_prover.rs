//! Credential-gated Groth16 proving.
//!
//! Private witness material is accepted only as an in-process Rust value and
//! is never serialized into the returned bundle.

use crate::attribute_credential::{
    verify_context, verify_signature, CredentialContext, CredentialError, PublicAttributeCredential,
};
use crate::bridge::PublicInputsView;
use crate::credential_binding::{
    derive_commitments, fr_dec, fr_parse, public_inputs_from_derived, s,
};
use crate::private_witness::PrivateWitness;
use agent_iam_zkp::prover::prove;
use agent_iam_zkp::relation::{PublicInputs, Scalar, Witness};
use agent_iam_zkp::verifier::cryptographic_verify;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey, VerifyingKey};
use ark_serialize::CanonicalSerialize;
use ark_std::rand::{CryptoRng, RngCore};
use ed25519_dalek::VerifyingKey as AAVerifyingKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverError {
    Credential(CredentialError),
    Binding(String),
    WitnessMismatch,
    PublicInputMismatch,
    Proof(String),
    Verify(String),
}

impl fmt::Display for ProverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProverError {}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProofBundle {
    pub credential_id: String,
    pub issuer_id: String,
    pub key_id: String,
    pub proof_hex: String,
    pub proof_bytes: usize,
    pub public_inputs: PublicInputsView,
    pub binding_status: String,
    pub prove_ms: u128,
}

fn clearance_bits(clearance: Scalar) -> Result<(u64, u64, u64), ProverError> {
    if clearance == s(3) {
        Ok((1, 1, 0))
    } else if clearance == s(4) {
        Ok((0, 0, 1))
    } else if clearance == s(5) {
        Ok((1, 0, 1))
    } else {
        Err(ProverError::WitnessMismatch)
    }
}

fn build_witness(
    ctx: &CredentialContext,
    private: &PrivateWitness,
) -> Result<
    (
        Witness,
        PublicInputs,
        crate::credential_binding::DerivedCommitments,
    ),
    ProverError,
> {
    let derived = derive_commitments(
        ctx,
        private.clearance(),
        private.attribute_blinding(),
        private.holder_secret(),
        private.holder_blinding(),
    )
    .map_err(ProverError::Binding)?;
    let (bit0, bit1, bit2) = clearance_bits(private.clearance())?;
    let witness = Witness {
        clearance: private.clearance(),
        bit0: s(bit0),
        bit1: s(bit1),
        bit2: s(bit2),
        attribute_blinding: private.attribute_blinding(),
        authorized_op: s(derived.op_code),
        authorized_target: s(derived.target_code),
        nonce: derived.nonce_fr,
        holder_secret: private.holder_secret(),
        holder_blinding: private.holder_blinding(),
        request_ref: derived.request_ref_fr,
        op: s(derived.op_code),
        target: s(derived.target_code),
    };
    let public = public_inputs_from_derived(ctx, &derived);
    Ok((witness, public, derived))
}

pub fn prove_with_credential<R: RngCore + CryptoRng>(
    pk: &ProvingKey<Bls12_381>,
    credential: &PublicAttributeCredential,
    private: &PrivateWitness,
    ctx: &CredentialContext,
    aa_vk: &AAVerifyingKey,
    expected_key_id: &str,
    now: i64,
    rng: &mut R,
    extra_constraints: usize,
) -> Result<ProofBundle, ProverError> {
    verify_signature(credential, aa_vk, expected_key_id).map_err(ProverError::Credential)?;
    verify_context(credential, ctx, now).map_err(ProverError::Credential)?;

    let (witness, public, derived) = build_witness(ctx, private)?;
    if credential.attribute_commit != fr_dec(derived.attribute_commit)
        || credential.holder_commit != fr_dec(derived.holder_commit)
        || credential.nullifier != fr_dec(derived.nullifier)
    {
        return Err(ProverError::WitnessMismatch);
    }
    let public_view = PublicInputsView::from_public(&public);
    if credential.public_inputs != public_view {
        return Err(ProverError::PublicInputMismatch);
    }

    let t0 = Instant::now();
    let proof: Proof<Bls12_381> = prove(pk, &public, &witness, extra_constraints, rng)
        .map_err(|e| ProverError::Proof(format!("{e:?}")))?;
    let prove_ms = t0.elapsed().as_millis();
    let mut proof_bytes = Vec::new();
    proof
        .serialize_compressed(&mut proof_bytes)
        .map_err(|e| ProverError::Proof(format!("serialize proof: {e:?}")))?;

    Ok(ProofBundle {
        credential_id: credential.credential_id.clone(),
        issuer_id: credential.issuer_id.clone(),
        key_id: credential.key_id.clone(),
        proof_hex: hex::encode(&proof_bytes),
        proof_bytes: proof_bytes.len(),
        public_inputs: public_view,
        binding_status: "ATTRIBUTE_WITNESS_AND_PUBLIC_INPUTS_MATCH".to_string(),
        prove_ms,
    })
}

pub fn verify_bundle(
    vk: &VerifyingKey<Bls12_381>,
    bundle: &ProofBundle,
    credential: &PublicAttributeCredential,
    aa_vk: &AAVerifyingKey,
    expected_key_id: &str,
) -> Result<(), ProverError> {
    verify_signature(credential, aa_vk, expected_key_id).map_err(ProverError::Credential)?;
    if credential.credential_id != bundle.credential_id
        || credential.key_id != bundle.key_id
        || credential.issuer_id != bundle.issuer_id
        || credential.public_inputs != bundle.public_inputs
    {
        return Err(ProverError::PublicInputMismatch);
    }
    let proof_bytes =
        hex::decode(&bundle.proof_hex).map_err(|e| ProverError::Verify(format!("hex: {e}")))?;
    let proof = Proof::<Bls12_381>::deserialize_compressed(&mut proof_bytes.as_slice())
        .map_err(|e| ProverError::Verify(format!("deserialize: {e:?}")))?;
    let public = PublicInputs {
        approval_id: fr_parse(&bundle.public_inputs.approval_id).map_err(ProverError::Binding)?,
        approval_commit: fr_parse(&bundle.public_inputs.approval_commit)
            .map_err(ProverError::Binding)?,
        policy_version: fr_parse(&bundle.public_inputs.policy_version)
            .map_err(ProverError::Binding)?,
        op_digest: fr_parse(&bundle.public_inputs.op_digest).map_err(ProverError::Binding)?,
        nullifier: fr_parse(&bundle.public_inputs.nullifier).map_err(ProverError::Binding)?,
    };
    cryptographic_verify(vk, &public, &proof).map_err(|e| ProverError::Verify(format!("{e:?}")))
}

use ark_serialize::CanonicalDeserialize;
