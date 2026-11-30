//! Independent Anchor Issuer and final Anchor verification.
//!
//! The Anchor Issuer verifies the original IAM Approval signature and the AA
//! Attribute Credential signature, then signs a versioned Anchor that binds
//! both approval instances to the five Groth16 public inputs. This module does
//! not modify the frozen circuit, IAM approval protocol, or verifier logic.

use crate::attribute_credential::{
    verify_context, verify_signature, CredentialContext, PublicAttributeCredential,
};
use crate::bridge::PublicInputsView;
use crate::canonical::{self, CanonicalError};
use crate::credential_binding::{
    approval_id_fr, fr_dec, fr_parse, public_inputs_from_public_commitments, request_binding_fr,
};
use crate::t1_trust_config::T1TrustConfig;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

pub const ANCHOR_DOMAIN: &str = "zk-iam-approval-anchor-v1";
pub const ANCHOR_SCHEMA: u32 = 1;
pub const ANCHOR_TRUST_DOMAIN: &str = "zk-iam-anchor-issuer-config-v1";
pub const ANCHOR_TRUST_SCHEMA: u32 = 1;

pub const APPROVAL_FIELDS: [&str; 14] = [
    "agent_id",
    "approval_nonce",
    "expires_at",
    "group_id",
    "issued_at",
    "issuer",
    "member_id",
    "operation",
    "policy_version",
    "provider_id",
    "request_digest",
    "request_ref",
    "status",
    "tenant_id",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorError {
    ConfigRead,
    ConfigParse,
    ConfigDomain,
    ConfigSchema,
    ConfigDigest,
    AnchorKeypairMismatch,
    AnchorIssueTime,
    AnchorExpiryRange,
    AnchorExpiryBound,
    Canonical(CanonicalError),
    PublicKeyHex,
    PublicKeyLength,
    PublicKeyDigest,
    ApprovalFieldSet,
    ApprovalIssuer,
    ApprovalSignatureBase64,
    ApprovalSignatureLength,
    ApprovalSignatureInvalid,
    ApprovalDigestFormat,
    ApprovalDigestMismatch,
    ApprovalTime,
    ApprovalStatus,
    ApprovalContext,
    CredentialSignature,
    CredentialContext,
    CredentialDigest,
    AnchorDomain,
    AnchorSchema,
    AnchorIssuer,
    AnchorKey,
    AnchorSignatureHex,
    AnchorSignatureLength,
    AnchorSignatureInvalid,
    AnchorTime,
    AnchorFieldMismatch,
    PublicInputMismatch,
    FrEncoding,
    MissingAnchorTrust,
    Io(String),
    Json(String),
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AnchorError {}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AnchorIssuerConfig {
    pub domain: String,
    pub schema_version: u32,
    pub anchor_issuer_id: String,
    pub anchor_key_id: String,
    pub anchor_public_key_hex: String,
    pub anchor_public_key_sha256: String,
    pub approval_issuer_id: String,
    pub approval_key_id: String,
    pub approval_public_key_hex: String,
    pub approval_public_key_sha256: String,
    pub config_digest: String,
}

impl AnchorIssuerConfig {
    pub fn new(
        anchor_issuer_id: String,
        anchor_key_id: String,
        anchor_verifying_key: &VerifyingKey,
        approval_issuer_id: String,
        approval_key_id: String,
        approval_public_key_hex: &str,
    ) -> Result<Self, AnchorError> {
        let approval_bytes =
            hex::decode(approval_public_key_hex).map_err(|_| AnchorError::PublicKeyHex)?;
        let approval_array: [u8; 32] = approval_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AnchorError::PublicKeyLength)?;
        let _ =
            VerifyingKey::from_bytes(&approval_array).map_err(|_| AnchorError::PublicKeyLength)?;
        let mut config = Self {
            domain: ANCHOR_TRUST_DOMAIN.to_string(),
            schema_version: ANCHOR_TRUST_SCHEMA,
            anchor_issuer_id,
            anchor_key_id,
            anchor_public_key_hex: hex::encode(anchor_verifying_key.to_bytes()),
            anchor_public_key_sha256: canonical::sha256_hex(&anchor_verifying_key.to_bytes()),
            approval_issuer_id,
            approval_key_id,
            approval_public_key_hex: approval_public_key_hex.to_string(),
            approval_public_key_sha256: canonical::sha256_hex(&approval_bytes),
            config_digest: String::new(),
        };
        config.config_digest = config.compute_digest()?;
        Ok(config)
    }

    fn compute_digest(&self) -> Result<String, AnchorError> {
        let value = serde_json::to_value(self).map_err(|e| AnchorError::Json(e.to_string()))?;
        let payload =
            canonical::signing_payload(&value, "config_digest").map_err(AnchorError::Canonical)?;
        let bytes = canonical::canonical_bytes(&payload).map_err(AnchorError::Canonical)?;
        Ok(canonical::sha256_hex(&bytes))
    }

    pub fn load_from_trusted_location(path: &Path) -> Result<Self, AnchorError> {
        let bytes = std::fs::read(path).map_err(|_| AnchorError::ConfigRead)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| AnchorError::ConfigParse)?;
        let config: Self = canonical::parse_strict(text).map_err(|_| AnchorError::ConfigParse)?;
        if config.domain != ANCHOR_TRUST_DOMAIN {
            return Err(AnchorError::ConfigDomain);
        }
        if config.schema_version != ANCHOR_TRUST_SCHEMA {
            return Err(AnchorError::ConfigSchema);
        }
        if config.compute_digest()? != config.config_digest {
            return Err(AnchorError::ConfigDigest);
        }
        let _ = config.anchor_verifying_key()?;
        let _ = config.approval_verifying_key()?;
        Ok(config)
    }

    pub fn anchor_verifying_key(&self) -> Result<VerifyingKey, AnchorError> {
        let bytes =
            hex::decode(&self.anchor_public_key_hex).map_err(|_| AnchorError::PublicKeyHex)?;
        if canonical::sha256_hex(&bytes) != self.anchor_public_key_sha256 {
            return Err(AnchorError::PublicKeyDigest);
        }
        let array: [u8; 32] = bytes.try_into().map_err(|_| AnchorError::PublicKeyLength)?;
        VerifyingKey::from_bytes(&array).map_err(|_| AnchorError::PublicKeyLength)
    }

    pub fn approval_verifying_key(&self) -> Result<VerifyingKey, AnchorError> {
        let bytes =
            hex::decode(&self.approval_public_key_hex).map_err(|_| AnchorError::PublicKeyHex)?;
        if canonical::sha256_hex(&bytes) != self.approval_public_key_sha256 {
            return Err(AnchorError::PublicKeyDigest);
        }
        let array: [u8; 32] = bytes.try_into().map_err(|_| AnchorError::PublicKeyLength)?;
        VerifyingKey::from_bytes(&array).map_err(|_| AnchorError::PublicKeyLength)
    }
}

#[derive(Clone, Debug)]
pub struct AnchorVerifierTrust {
    pub anchor_issuer_id: String,
    pub anchor_key_id: String,
    pub anchor_verifying_key: VerifyingKey,
    pub approval_issuer_id: String,
    pub approval_key_id: String,
}

impl AnchorIssuerConfig {
    pub fn verifier_trust(&self) -> Result<AnchorVerifierTrust, AnchorError> {
        Ok(AnchorVerifierTrust {
            anchor_issuer_id: self.anchor_issuer_id.clone(),
            anchor_key_id: self.anchor_key_id.clone(),
            anchor_verifying_key: self.anchor_verifying_key()?,
            approval_issuer_id: self.approval_issuer_id.clone(),
            approval_key_id: self.approval_key_id.clone(),
        })
    }
}

#[derive(Clone)]
pub struct AnchorIssuer {
    issuer_id: String,
    key_id: String,
    signing_key: SigningKey,
}

impl AnchorIssuer {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            issuer_id: "anchor-issuer-experiment-1".to_string(),
            key_id: "anchor-key-1".to_string(),
            signing_key: SigningKey::generate(rng),
        }
    }

    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.signing_key)
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, AnchorError> {
        Ok(Self {
            issuer_id: "anchor-issuer-experiment-1".to_string(),
            key_id: "anchor-key-1".to_string(),
            signing_key: SigningKey::from_bytes(bytes),
        })
    }

    /// Bind the signing key to the startup-pinned issuer identity and public key.
    pub fn matches_config(&self, config: &AnchorIssuerConfig) -> Result<(), AnchorError> {
        if self.issuer_id() != config.anchor_issuer_id || self.key_id() != config.anchor_key_id {
            return Err(AnchorError::AnchorIssuer);
        }
        let expected = config.anchor_verifying_key()?;
        if expected.to_bytes() != self.verifying_key().to_bytes() {
            return Err(AnchorError::AnchorKeypairMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SignedApprovalView {
    pub payload: BTreeMap<String, Value>,
    pub signature_b64: String,
}

impl SignedApprovalView {
    pub fn signature_bytes(&self) -> Result<Vec<u8>, AnchorError> {
        let value = Value::Object(self.payload.clone().into_iter().collect());
        canonical::canonical_bytes(&value).map_err(AnchorError::Canonical)
    }

    pub fn approval_digest(&self) -> Result<String, AnchorError> {
        let mut object = Map::new();
        object.insert(
            "payload".to_string(),
            serde_json::to_value(&self.payload).map_err(|e| AnchorError::Json(e.to_string()))?,
        );
        object.insert(
            "signature_b64".to_string(),
            Value::String(self.signature_b64.clone()),
        );
        let bytes =
            canonical::canonical_bytes(&Value::Object(object)).map_err(AnchorError::Canonical)?;
        Ok(format!("sha256:{}", canonical::sha256_hex(&bytes)))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ApprovalAnchor {
    pub domain: String,
    pub schema_version: u32,
    pub anchor_id: String,
    pub anchor_issuer_id: String,
    pub anchor_key_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub approval_digest: String,
    pub approval_id: String,
    pub approval_issuer: String,
    pub approval_key_id: String,
    pub credential_id: String,
    pub credential_digest: String,
    pub attribute_commit: String,
    pub holder_commit: String,
    pub nullifier: String,
    pub subject_binding: String,
    pub tenant_id: String,
    pub request_ref: String,
    pub request_digest: String,
    pub approval_nonce: String,
    pub policy_version: u64,
    pub operation: String,
    pub public_inputs: PublicInputsView,
    pub signature: String,
}

impl ApprovalAnchor {
    pub fn signing_payload(&self) -> Result<Value, AnchorError> {
        let value = serde_json::to_value(self).map_err(|e| AnchorError::Json(e.to_string()))?;
        canonical::signing_payload(&value, "signature").map_err(AnchorError::Canonical)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, AnchorError> {
        let payload = self.signing_payload()?;
        canonical::sign_bytes(ANCHOR_DOMAIN, &payload).map_err(AnchorError::Canonical)
    }
}

fn payload_str<'a>(
    payload: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, AnchorError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .ok_or(AnchorError::ApprovalFieldSet)
}

fn payload_u64(payload: &BTreeMap<String, Value>, key: &str) -> Result<u64, AnchorError> {
    payload
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(AnchorError::ApprovalFieldSet)
}

fn payload_i64(payload: &BTreeMap<String, Value>, key: &str) -> Result<i64, AnchorError> {
    payload
        .get(key)
        .and_then(Value::as_i64)
        .ok_or(AnchorError::ApprovalFieldSet)
}

fn validate_approval_shape(approval: &SignedApprovalView) -> Result<(), AnchorError> {
    let mut keys: Vec<&str> = approval.payload.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != APPROVAL_FIELDS {
        return Err(AnchorError::ApprovalFieldSet);
    }
    for key in [
        "agent_id",
        "approval_nonce",
        "group_id",
        "issuer",
        "member_id",
        "operation",
        "provider_id",
        "request_digest",
        "request_ref",
        "status",
        "tenant_id",
    ] {
        let _ = payload_str(&approval.payload, key)?;
    }
    let _ = payload_u64(&approval.payload, "policy_version")?;
    let _ = payload_i64(&approval.payload, "issued_at")?;
    let _ = payload_i64(&approval.payload, "expires_at")?;
    Ok(())
}

pub fn verify_approval_detailed(
    approval: &SignedApprovalView,
    config: &AnchorIssuerConfig,
    ctx: &CredentialContext,
    now: i64,
) -> Result<(String, i64, i64), AnchorError> {
    validate_approval_shape(approval)?;
    let issuer = payload_str(&approval.payload, "issuer")?;
    if issuer != config.approval_issuer_id {
        return Err(AnchorError::ApprovalIssuer);
    }
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(&approval.signature_b64)
        .map_err(|_| AnchorError::ApprovalSignatureBase64)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| AnchorError::ApprovalSignatureLength)?;
    let vk = config.approval_verifying_key()?;
    let signed = approval.signature_bytes()?;
    vk.verify(&signed, &signature)
        .map_err(|_| AnchorError::ApprovalSignatureInvalid)?;

    let expected_fields = [
        ("provider_id", ctx.provider_id.as_str()),
        ("tenant_id", ctx.tenant_id.as_str()),
        ("member_id", ctx.member_id.as_str()),
        ("group_id", ctx.group_id.as_str()),
        ("operation", ctx.operation.as_str()),
        ("request_ref", ctx.request_ref.as_str()),
        ("request_digest", ctx.request_digest.as_str()),
        ("approval_nonce", ctx.approval_nonce.as_str()),
    ];
    for (key, expected) in expected_fields {
        if payload_str(&approval.payload, key)? != expected {
            return Err(AnchorError::ApprovalContext);
        }
    }
    if payload_u64(&approval.payload, "policy_version")? != ctx.policy_version {
        return Err(AnchorError::ApprovalContext);
    }
    let issued_at = payload_i64(&approval.payload, "issued_at")?;
    let expires_at = payload_i64(&approval.payload, "expires_at")?;
    if issued_at > now || now >= expires_at {
        return Err(AnchorError::ApprovalTime);
    }
    if payload_str(&approval.payload, "status")? != "ACTIVE" {
        return Err(AnchorError::ApprovalStatus);
    }

    let digest = approval.approval_digest()?;
    if !is_sha256_hex(&digest) {
        return Err(AnchorError::ApprovalDigestFormat);
    }
    if digest != ctx.approval_digest {
        return Err(AnchorError::ApprovalDigestMismatch);
    }
    Ok((digest, issued_at, expires_at))
}

pub fn verify_approval(
    approval: &SignedApprovalView,
    config: &AnchorIssuerConfig,
    ctx: &CredentialContext,
    now: i64,
) -> Result<String, AnchorError> {
    Ok(verify_approval_detailed(approval, config, ctx, now)?.0)
}

pub fn credential_digest(credential: &PublicAttributeCredential) -> Result<String, AnchorError> {
    let value = serde_json::to_value(credential).map_err(|e| AnchorError::Json(e.to_string()))?;
    let payload =
        canonical::signing_payload(&value, "signature").map_err(AnchorError::Canonical)?;
    let bytes = canonical::canonical_bytes(&payload).map_err(AnchorError::Canonical)?;
    Ok(canonical::sha256_hex(&bytes))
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
    issuer: &AnchorIssuer,
    config: &AnchorIssuerConfig,
    aa_trust: &T1TrustConfig,
    approval: &SignedApprovalView,
    credential: &PublicAttributeCredential,
    ctx: &CredentialContext,
    issued_at: i64,
    expires_at: i64,
    now: i64,
) -> Result<ApprovalAnchor, AnchorError> {
    issuer.matches_config(config)?;
    let (approval_digest, approval_issued_at, approval_expires_at) =
        verify_approval_detailed(approval, config, ctx, now)?;
    let aa_vk = aa_trust
        .verifying_key()
        .map_err(|_| AnchorError::CredentialSignature)?;
    verify_signature(credential, &aa_vk, &aa_trust.aa_key_id)
        .map_err(|_| AnchorError::CredentialSignature)?;
    verify_context(credential, ctx, now).map_err(|_| AnchorError::CredentialContext)?;

    if issued_at > now || expires_at <= now {
        return Err(AnchorError::AnchorIssueTime);
    }
    if expires_at <= issued_at {
        return Err(AnchorError::AnchorExpiryRange);
    }
    let valid_from = approval_issued_at.max(credential.issued_at);
    let valid_until = approval_expires_at.min(credential.expires_at);
    if issued_at < valid_from || issued_at >= valid_until {
        return Err(AnchorError::AnchorIssueTime);
    }
    if expires_at > valid_until {
        return Err(AnchorError::AnchorExpiryBound);
    }

    if approval_digest != credential.approval_digest || approval_digest != ctx.approval_digest {
        return Err(AnchorError::ApprovalDigestMismatch);
    }
    if credential.tenant_id != ctx.tenant_id
        || credential.request_ref != ctx.request_ref
        || credential.request_digest != ctx.request_digest
        || credential.approval_nonce != ctx.approval_nonce
        || credential.policy_version != ctx.policy_version
    {
        return Err(AnchorError::CredentialContext);
    }
    let expected_subject =
        fr_dec(request_binding_fr(ctx).map_err(|_| AnchorError::CredentialContext)?);
    if credential.subject_binding != expected_subject {
        return Err(AnchorError::CredentialContext);
    }
    let digest = credential_digest(credential)?;
    let attribute_commit =
        fr_parse(&credential.attribute_commit).map_err(|_| AnchorError::FrEncoding)?;
    let holder_commit = fr_parse(&credential.holder_commit).map_err(|_| AnchorError::FrEncoding)?;
    let nullifier = fr_parse(&credential.nullifier).map_err(|_| AnchorError::FrEncoding)?;
    let expected_public =
        public_inputs_from_public_commitments(ctx, attribute_commit, holder_commit, nullifier)
            .map_err(|_| AnchorError::PublicInputMismatch)?;
    if PublicInputsView::from_public(&expected_public) != credential.public_inputs {
        return Err(AnchorError::PublicInputMismatch);
    }

    let mut anchor = ApprovalAnchor {
        domain: ANCHOR_DOMAIN.to_string(),
        schema_version: ANCHOR_SCHEMA,
        anchor_id: format!("anchor:{approval_digest}:{digest}"),
        anchor_issuer_id: issuer.issuer_id().to_string(),
        anchor_key_id: issuer.key_id().to_string(),
        issued_at,
        expires_at,
        approval_digest,
        approval_id: credential.approval_id.clone(),
        approval_issuer: config.approval_issuer_id.clone(),
        approval_key_id: config.approval_key_id.clone(),
        credential_id: credential.credential_id.clone(),
        credential_digest: digest,
        attribute_commit: credential.attribute_commit.clone(),
        holder_commit: credential.holder_commit.clone(),
        nullifier: credential.nullifier.clone(),
        subject_binding: credential.subject_binding.clone(),
        tenant_id: credential.tenant_id.clone(),
        request_ref: credential.request_ref.clone(),
        request_digest: credential.request_digest.clone(),
        approval_nonce: credential.approval_nonce.clone(),
        policy_version: credential.policy_version,
        operation: ctx.operation.clone(),
        public_inputs: credential.public_inputs.clone(),
        signature: String::new(),
    };
    let bytes = anchor.signing_bytes()?;
    let sig = issuer.signing_key.sign(&bytes);
    anchor.signature = hex::encode(sig.to_bytes());
    Ok(anchor)
}

pub fn verify_anchor(
    anchor: &ApprovalAnchor,
    trust: &AnchorVerifierTrust,
    credential: &PublicAttributeCredential,
    ctx: &CredentialContext,
    submitted_public: &PublicInputsView,
    now: i64,
) -> Result<(), AnchorError> {
    if anchor.domain != ANCHOR_DOMAIN {
        return Err(AnchorError::AnchorDomain);
    }
    if anchor.schema_version != ANCHOR_SCHEMA {
        return Err(AnchorError::AnchorSchema);
    }
    if anchor.anchor_issuer_id != trust.anchor_issuer_id
        || anchor.anchor_key_id != trust.anchor_key_id
    {
        return Err(AnchorError::AnchorIssuer);
    }
    let sig_bytes = hex::decode(&anchor.signature).map_err(|_| AnchorError::AnchorSignatureHex)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| AnchorError::AnchorSignatureLength)?;
    let signed = anchor.signing_bytes()?;
    trust
        .anchor_verifying_key
        .verify(&signed, &signature)
        .map_err(|_| AnchorError::AnchorSignatureInvalid)?;
    if now < anchor.issued_at || now >= anchor.expires_at {
        return Err(AnchorError::AnchorTime);
    }
    if anchor.issued_at < credential.issued_at || anchor.expires_at > credential.expires_at {
        return Err(AnchorError::AnchorTime);
    }
    if anchor.approval_issuer != trust.approval_issuer_id
        || anchor.approval_key_id != trust.approval_key_id
    {
        return Err(AnchorError::AnchorIssuer);
    }
    if anchor.approval_digest != ctx.approval_digest
        || anchor.approval_digest != credential.approval_digest
        || !is_sha256_hex(&anchor.approval_digest)
    {
        return Err(AnchorError::ApprovalDigestMismatch);
    }
    let expected_approval_id = fr_dec(approval_id_fr(ctx));
    if anchor.approval_id != expected_approval_id || anchor.approval_id != credential.approval_id {
        return Err(AnchorError::AnchorFieldMismatch);
    }
    if anchor.credential_id != credential.credential_id
        || anchor.credential_digest != credential_digest(credential)?
    {
        return Err(AnchorError::AnchorFieldMismatch);
    }
    let expected_fields = [
        (
            "tenant_id",
            anchor.tenant_id.as_str(),
            credential.tenant_id.as_str(),
        ),
        (
            "request_ref",
            anchor.request_ref.as_str(),
            credential.request_ref.as_str(),
        ),
        (
            "request_digest",
            anchor.request_digest.as_str(),
            credential.request_digest.as_str(),
        ),
        (
            "approval_nonce",
            anchor.approval_nonce.as_str(),
            credential.approval_nonce.as_str(),
        ),
        (
            "attribute_commit",
            anchor.attribute_commit.as_str(),
            credential.attribute_commit.as_str(),
        ),
        (
            "holder_commit",
            anchor.holder_commit.as_str(),
            credential.holder_commit.as_str(),
        ),
        (
            "nullifier",
            anchor.nullifier.as_str(),
            credential.nullifier.as_str(),
        ),
        (
            "subject_binding",
            anchor.subject_binding.as_str(),
            credential.subject_binding.as_str(),
        ),
    ];
    for (_, a, b) in expected_fields {
        if a != b {
            return Err(AnchorError::AnchorFieldMismatch);
        }
    }
    if anchor.policy_version != credential.policy_version
        || anchor.policy_version != ctx.policy_version
        || anchor.tenant_id != ctx.tenant_id
        || anchor.request_ref != ctx.request_ref
        || anchor.request_digest != ctx.request_digest
        || anchor.approval_nonce != ctx.approval_nonce
        || anchor.operation != ctx.operation
        || anchor.subject_binding
            != fr_dec(request_binding_fr(ctx).map_err(|_| AnchorError::AnchorFieldMismatch)?)
    {
        return Err(AnchorError::AnchorFieldMismatch);
    }
    let attribute_commit =
        fr_parse(&anchor.attribute_commit).map_err(|_| AnchorError::FrEncoding)?;
    let holder_commit = fr_parse(&anchor.holder_commit).map_err(|_| AnchorError::FrEncoding)?;
    let nullifier = fr_parse(&anchor.nullifier).map_err(|_| AnchorError::FrEncoding)?;
    let expected_public =
        public_inputs_from_public_commitments(ctx, attribute_commit, holder_commit, nullifier)
            .map_err(|_| AnchorError::PublicInputMismatch)?;
    let expected_view = PublicInputsView::from_public(&expected_public);
    if expected_view != credential.public_inputs
        || anchor.public_inputs != credential.public_inputs
        || *submitted_public != credential.public_inputs
    {
        return Err(AnchorError::PublicInputMismatch);
    }
    Ok(())
}
