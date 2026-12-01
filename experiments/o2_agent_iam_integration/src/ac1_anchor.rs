//! Minimal AC-1/O2 Anchor Issuer and verifier-side Anchor validation.
//!
//! The Anchor Issuer sees the full trusted IAM/AA context. A normal Verifier
//! receives only this minimized signed Anchor, the O2 public inputs, proof,
//! and randomized execution-chain tags.

use crate::ac1_bridge::{build_witness, read_anchor_tag, Ac1PublicInputsView, Ac1WitnessInput};
use crate::tags;
use agent_iam_zkp_ac1_perf::opt_identity_direct::RELATION_ID;
use agent_iam_zkp_iam_integration::anchor::{
    credential_digest, verify_approval_detailed, AnchorIssuerConfig, SignedApprovalView,
};
use agent_iam_zkp_iam_integration::attribute_credential::{
    verify_context, verify_signature, CredentialContext, PublicAttributeCredential,
};
use agent_iam_zkp_iam_integration::canonical;
use agent_iam_zkp_iam_integration::t1_trust_config::T1TrustConfig;
use ark_std::rand::{CryptoRng, RngCore};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const AC1_ANCHOR_DOMAIN: &str = "zk-iam-ac1-o2-anchor-v1";
pub const AC1_ANCHOR_SCHEMA: u32 = 1;
pub const ANCHOR_ISSUER_ID: &str = "ac1-o2-anchor-issuer-v1";
pub const ANCHOR_KEY_ID: &str = "ac1-o2-anchor-key-v1";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ac1Anchor {
    pub domain: String,
    pub schema_version: u32,
    pub anchor_id: String,
    pub anchor_issuer_id: String,
    pub anchor_key_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub approval_issuer: String,
    pub approval_key_id: String,
    pub credential_id: String,
    pub credential_digest: String,
    pub relation_id: String,
    pub public_inputs: Ac1PublicInputsView,
    pub anchor_tag: String,
    pub execution_link_tag: String,
    pub operation_id: String,
    pub binding_digest: String,
    pub signature: String,
}

impl Ac1Anchor {
    pub fn signing_payload(&self) -> Result<Value, String> {
        let value = serde_json::to_value(self).map_err(|e| format!("serialize anchor: {e}"))?;
        canonical::signing_payload(&value, "signature")
            .map_err(|e| format!("anchor signing payload: {e:?}"))
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let payload = self.signing_payload()?;
        canonical::sign_bytes(AC1_ANCHOR_DOMAIN, &payload)
            .map_err(|e| format!("anchor signing bytes: {e:?}"))
    }
}

#[derive(Clone)]
pub struct Ac1AnchorIssuer {
    issuer_id: String,
    key_id: String,
    signing_key: SigningKey,
}

impl Ac1AnchorIssuer {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            issuer_id: ANCHOR_ISSUER_ID.to_string(),
            key_id: ANCHOR_KEY_ID.to_string(),
            signing_key: SigningKey::generate(rng),
        }
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            issuer_id: ANCHOR_ISSUER_ID.to_string(),
            key_id: ANCHOR_KEY_ID.to_string(),
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn issuer_id_for_config(&self) -> String {
        self.issuer_id.clone()
    }

    pub fn key_id_for_config(&self) -> String {
        self.key_id.clone()
    }

    pub fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.signing_key)
    }

    pub fn matches_config(&self, config: &AnchorIssuerConfig) -> Result<(), String> {
        if self.issuer_id != config.anchor_issuer_id || self.key_id != config.anchor_key_id {
            return Err("AC-1 anchor issuer/key id mismatch".to_string());
        }
        let expected = config
            .anchor_verifying_key()
            .map_err(|e| format!("anchor config key: {e:?}"))?;
        if expected.to_bytes() != self.verifying_key().to_bytes() {
            return Err("AC-1 anchor keypair mismatch".to_string());
        }
        Ok(())
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[allow(clippy::too_many_arguments)]
pub fn issue_anchor(
    issuer: &Ac1AnchorIssuer,
    config: &AnchorIssuerConfig,
    aa_trust: &T1TrustConfig,
    approval: &SignedApprovalView,
    credential: &PublicAttributeCredential,
    context: &CredentialContext,
    witness_input: &Ac1WitnessInput,
    issued_at: i64,
    expires_at: i64,
    now: i64,
) -> Result<(Ac1Anchor, Ac1PublicInputsView), String> {
    issuer.matches_config(config)?;
    let (approval_digest, approval_issued_at, approval_expires_at) =
        verify_approval_detailed(approval, config, context, now)
            .map_err(|e| format!("approval trust validation failed: {e:?}"))?;

    let aa_vk = aa_trust
        .verifying_key()
        .map_err(|e| format!("AA trust config key: {e:?}"))?;
    verify_signature(credential, &aa_vk, &aa_trust.aa_key_id)
        .map_err(|e| format!("credential signature validation failed: {e:?}"))?;
    verify_context(credential, context, now)
        .map_err(|e| format!("credential context validation failed: {e:?}"))?;

    if issued_at > now || expires_at <= now || expires_at <= issued_at {
        return Err("invalid anchor validity window".to_string());
    }
    let valid_from = approval_issued_at.max(credential.issued_at);
    let valid_until = approval_expires_at.min(credential.expires_at);
    if issued_at < valid_from || issued_at >= valid_until || expires_at > valid_until {
        return Err("anchor validity exceeds approval/credential window".to_string());
    }
    if approval_digest != credential.approval_digest || approval_digest != context.approval_digest {
        return Err("approval digest mismatch between trusted objects".to_string());
    }

    let (_witness, _public, public_view) = build_witness(witness_input)?;
    let anchor_tag = read_anchor_tag(&witness_input.random_path)?;
    let (link, op, binding) = tags::all(&public_view, &anchor_tag)?;

    let mut anchor = Ac1Anchor {
        domain: AC1_ANCHOR_DOMAIN.to_string(),
        schema_version: AC1_ANCHOR_SCHEMA,
        anchor_id: format!("ac1-o2-anchor:{}", public_view.approval_tag),
        anchor_issuer_id: issuer.issuer_id.clone(),
        anchor_key_id: issuer.key_id.clone(),
        issued_at,
        expires_at,
        approval_issuer: config.approval_issuer_id.clone(),
        approval_key_id: config.approval_key_id.clone(),
        credential_id: credential.credential_id.clone(),
        credential_digest: credential_digest(credential)
            .map_err(|e| format!("credential digest: {e:?}"))?,
        relation_id: RELATION_ID.to_string(),
        public_inputs: public_view.clone(),
        anchor_tag,
        execution_link_tag: link,
        operation_id: op,
        binding_digest: binding,
        signature: String::new(),
    };
    let signature = issuer.signing_key.sign(&anchor.signing_bytes()?);
    anchor.signature = hex::encode(signature.to_bytes());
    Ok((anchor, public_view))
}

pub fn verify_anchor(
    anchor: &Ac1Anchor,
    config: &AnchorIssuerConfig,
    submitted_public: &Ac1PublicInputsView,
    now: i64,
) -> Result<(), String> {
    if anchor.domain != AC1_ANCHOR_DOMAIN || anchor.schema_version != AC1_ANCHOR_SCHEMA {
        return Err("AC1_ANCHOR_SCHEMA_MISMATCH".to_string());
    }
    if anchor.relation_id != RELATION_ID {
        return Err("AC1_ANCHOR_RELATION_MISMATCH".to_string());
    }
    if anchor.anchor_issuer_id != config.anchor_issuer_id
        || anchor.anchor_key_id != config.anchor_key_id
        || anchor.approval_issuer != config.approval_issuer_id
        || anchor.approval_key_id != config.approval_key_id
    {
        return Err("AC1_ANCHOR_ISSUER_MISMATCH".to_string());
    }
    let signature_bytes =
        hex::decode(&anchor.signature).map_err(|_| "AC1_ANCHOR_SIGNATURE_HEX".to_string())?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| "AC1_ANCHOR_SIGNATURE_LENGTH".to_string())?;
    let vk = config
        .anchor_verifying_key()
        .map_err(|e| format!("AC1_ANCHOR_CONFIG_KEY: {e:?}"))?;
    vk.verify(&anchor.signing_bytes()?, &signature)
        .map_err(|_| "AC1_ANCHOR_SIGNATURE_INVALID".to_string())?;
    if now < anchor.issued_at || now >= anchor.expires_at {
        return Err("AC1_ANCHOR_TIME_INVALID".to_string());
    }
    if &anchor.public_inputs != submitted_public {
        return Err("AC1_PUBLIC_INPUT_ANCHOR_MISMATCH".to_string());
    }
    if !is_sha256_hex(&anchor.execution_link_tag)
        || !is_sha256_hex(&anchor.operation_id)
        || !is_sha256_hex(&anchor.binding_digest)
    {
        return Err("AC1_ANCHOR_TAG_FORMAT".to_string());
    }
    let (link, op, binding) = tags::all(&anchor.public_inputs, &anchor.anchor_tag)?;
    if anchor.execution_link_tag != link
        || anchor.operation_id != op
        || anchor.binding_digest != binding
    {
        return Err("AC1_ANCHOR_TAG_MISMATCH".to_string());
    }
    Ok(())
}
