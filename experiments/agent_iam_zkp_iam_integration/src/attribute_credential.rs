//! Public attribute credential and context verification.
//!
//! This module never stores clearance, attribute_blinding, holder_secret or
//! holder_blinding. It only handles the signed public commitment object.

use crate::bridge::PublicInputsView;
use crate::canonical::{self, CanonicalError};
use crate::credential_binding::{approval_id_fr, fr_dec, request_binding_fr};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const ATTRIBUTE_CREDENTIAL_DOMAIN: &str = "zk-iam-attribute-credential-v1";
pub const ATTRIBUTE_CREDENTIAL_SCHEMA: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CredentialContext {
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
    pub approval_digest: String,
    pub approval_nonce: String,
    pub policy_version: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PublicAttributeCredential {
    pub schema_version: u32,
    pub issuer_id: String,
    pub key_id: String,
    pub tenant_id: String,
    pub subject_binding: String,
    pub approval_digest: String,
    pub approval_id: String,
    pub request_ref: String,
    pub request_digest: String,
    pub approval_nonce: String,
    pub policy_version: u64,
    pub attribute_commit: String,
    pub holder_commit: String,
    pub nullifier: String,
    pub public_inputs: PublicInputsView,
    pub credential_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialError {
    SignatureDomain,
    SignatureHex,
    SignatureLength,
    SignatureInvalid,
    Canonical(CanonicalError),
    SchemaVersion,
    KeyIdMismatch,
    UnknownKey,
    CredentialIdMismatch,
    TenantMismatch,
    SubjectBindingMismatch,
    ApprovalDigestMismatch,
    ApprovalIdMismatch,
    RequestRefMismatch,
    RequestDigestMismatch,
    ApprovalNonceMismatch,
    PolicyVersionMismatch,
    Expired,
    NotYetValid,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CredentialError {}

impl PublicAttributeCredential {
    pub fn signing_payload(&self) -> Result<Value, CanonicalError> {
        let value = serde_json::to_value(self).map_err(|_| CanonicalError::SerializeFailed)?;
        canonical::signing_payload(&value, "signature")
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, CanonicalError> {
        canonical::sign_bytes(ATTRIBUTE_CREDENTIAL_DOMAIN, &self.signing_payload()?)
    }
}

pub fn verify_signature(
    credential: &PublicAttributeCredential,
    verifying_key: &VerifyingKey,
    expected_key_id: &str,
) -> Result<(), CredentialError> {
    if credential.schema_version != ATTRIBUTE_CREDENTIAL_SCHEMA {
        return Err(CredentialError::SchemaVersion);
    }
    if credential.key_id != expected_key_id {
        return Err(CredentialError::KeyIdMismatch);
    }
    let bytes = hex::decode(&credential.signature).map_err(|_| CredentialError::SignatureHex)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| CredentialError::SignatureLength)?;
    let payload = credential
        .signing_bytes()
        .map_err(CredentialError::Canonical)?;
    verifying_key
        .verify(payload.as_slice(), &sig)
        .map_err(|_| CredentialError::SignatureInvalid)
}

pub fn verify_context(
    credential: &PublicAttributeCredential,
    ctx: &CredentialContext,
    now: i64,
) -> Result<(), CredentialError> {
    let expected_credential_id = format!("attrcred:{}", credential.approval_digest);
    if credential.credential_id != expected_credential_id {
        return Err(CredentialError::CredentialIdMismatch);
    }
    if credential.tenant_id != ctx.tenant_id {
        return Err(CredentialError::TenantMismatch);
    }
    let expected_subject =
        request_binding_fr(ctx).map_err(|_| CredentialError::SubjectBindingMismatch)?;
    if credential.subject_binding != fr_dec(expected_subject) {
        return Err(CredentialError::SubjectBindingMismatch);
    }
    if credential.approval_digest != ctx.approval_digest {
        return Err(CredentialError::ApprovalDigestMismatch);
    }
    if credential.approval_id != fr_dec(approval_id_fr(ctx)) {
        return Err(CredentialError::ApprovalIdMismatch);
    }
    if credential.request_ref != ctx.request_ref {
        return Err(CredentialError::RequestRefMismatch);
    }
    if credential.request_digest != ctx.request_digest {
        return Err(CredentialError::RequestDigestMismatch);
    }
    if credential.approval_nonce != ctx.approval_nonce {
        return Err(CredentialError::ApprovalNonceMismatch);
    }
    if credential.policy_version != ctx.policy_version {
        return Err(CredentialError::PolicyVersionMismatch);
    }
    if now < credential.issued_at {
        return Err(CredentialError::NotYetValid);
    }
    if now >= credential.expires_at {
        return Err(CredentialError::Expired);
    }
    Ok(())
}
