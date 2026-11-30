//! Experimental Attribute Authority.
//!
//! The registry is an explicit experiment trust root. It is not a real
//! organizational identity source and is not a production PKI.
//!
//! T1.1 boundary: AA issuance never generates holder secrets. The holder side
//! supplies only the public `holder_commit` and `nullifier`; AA returns a
//! private handle containing `clearance` and `attribute_blinding` only.

use crate::attribute_credential::{
    CredentialContext, PublicAttributeCredential, ATTRIBUTE_CREDENTIAL_DOMAIN,
    ATTRIBUTE_CREDENTIAL_SCHEMA,
};
use crate::credential_binding::{
    derive_commitments_for_issuance, fr_dec, fr_parse, public_inputs_from_issuance,
};
use crate::private_witness::AttributePrivateHandle;
use agent_iam_zkp::relation::Scalar;
use ark_ff::UniformRand;
use ark_std::rand::{CryptoRng, RngCore, SeedableRng};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;

const REGISTRY_JSON: &str = include_str!("../fixtures/attribute_registry.experiment.json");

#[derive(Clone, Debug, Deserialize)]
struct RegistryFile {
    domain: String,
    entries: Vec<RegistryEntry>,
}

#[derive(Clone, Debug, Deserialize)]
struct RegistryEntry {
    tenant_id: String,
    member_id: String,
    clearance: u64,
    attribute_version: u64,
    valid_from: i64,
    valid_to: i64,
    #[allow(dead_code)]
    updated_by: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttributeError {
    RegistryJson,
    DuplicateJointKey,
    UnknownSubject,
    IllegalClearance,
    AttributeExpired,
    CredentialWindowInvalid,
    UnsupportedPolicy,
    InvalidCommitment,
    Binding(String),
    Canonical,
}

impl fmt::Display for AttributeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AttributeError {}

#[derive(Clone, Debug)]
pub struct AttributeRegistry {
    file: RegistryFile,
}

impl AttributeRegistry {
    pub fn from_json(json: &str) -> Result<Self, AttributeError> {
        let file: RegistryFile =
            serde_json::from_str(json).map_err(|_| AttributeError::RegistryJson)?;
        if file.domain != "zk-iam-attribute-registry-experiment-v1" {
            return Err(AttributeError::RegistryJson);
        }
        let mut seen = HashSet::new();
        for entry in &file.entries {
            if !seen.insert((entry.tenant_id.clone(), entry.member_id.clone())) {
                return Err(AttributeError::DuplicateJointKey);
            }
        }
        Ok(Self { file })
    }

    pub fn experiment_default() -> Result<Self, AttributeError> {
        Self::from_json(REGISTRY_JSON)
    }

    pub fn experiment_default_json() -> &'static str {
        REGISTRY_JSON
    }

    /// Exact joint-key lookup. A non-matching tenant never reveals whether the
    /// member_id exists under another tenant.
    fn lookup(
        &self,
        tenant_id: &str,
        member_id: &str,
        now: i64,
    ) -> Result<(u64, u64), AttributeError> {
        let entry = self
            .file
            .entries
            .iter()
            .find(|e| e.tenant_id == tenant_id && e.member_id == member_id)
            .ok_or(AttributeError::UnknownSubject)?;
        if !(entry.valid_from <= now && now < entry.valid_to) {
            return Err(AttributeError::AttributeExpired);
        }
        if !(3..=5).contains(&entry.clearance) {
            return Err(AttributeError::IllegalClearance);
        }
        Ok((entry.clearance, entry.attribute_version))
    }
}

#[derive(Clone)]
pub struct AttributeAuthority {
    issuer_id: String,
    key_id: String,
    signing_key: SigningKey,
    registry: AttributeRegistry,
}

impl fmt::Debug for AttributeAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttributeAuthority")
            .field("issuer_id", &self.issuer_id)
            .field("key_id", &self.key_id)
            .field("signing_key", &"<redacted>")
            .field("registry", &self.registry)
            .finish()
    }
}

impl AttributeAuthority {
    pub fn new(
        issuer_id: String,
        key_id: String,
        signing_key: SigningKey,
        registry: AttributeRegistry,
    ) -> Self {
        Self {
            issuer_id,
            key_id,
            signing_key,
            registry,
        }
    }

    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, AttributeError> {
        Ok(Self::new(
            "aa-experiment-1".to_string(),
            "aa-key-1".to_string(),
            SigningKey::generate(rng),
            AttributeRegistry::experiment_default()?,
        ))
    }

    pub fn from_secret_bytes(secret: &[u8; 32]) -> Result<Self, AttributeError> {
        Ok(Self::new(
            "aa-experiment-1".to_string(),
            "aa-key-1".to_string(),
            SigningKey::from_bytes(secret),
            AttributeRegistry::experiment_default()?,
        ))
    }

    pub fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.signing_key)
    }

    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn issue_credential(
        &self,
        ctx: &CredentialContext,
        holder_commit: Scalar,
        nullifier: Scalar,
        issued_at: i64,
        expires_at: i64,
        now: i64,
    ) -> Result<(PublicAttributeCredential, AttributePrivateHandle), AttributeError> {
        let mut rng = OsRng;
        self.issue_credential_with_rng(
            ctx,
            holder_commit,
            nullifier,
            issued_at,
            expires_at,
            now,
            &mut rng,
        )
    }

    pub fn issue_credential_with_rng<R: RngCore + CryptoRng>(
        &self,
        ctx: &CredentialContext,
        holder_commit: Scalar,
        nullifier: Scalar,
        issued_at: i64,
        expires_at: i64,
        now: i64,
        rng: &mut R,
    ) -> Result<(PublicAttributeCredential, AttributePrivateHandle), AttributeError> {
        if ctx.policy_version != 1 {
            return Err(AttributeError::UnsupportedPolicy);
        }
        if issued_at > now || now >= expires_at {
            return Err(AttributeError::CredentialWindowInvalid);
        }
        let (clearance_u64, _attribute_version) =
            self.registry.lookup(&ctx.tenant_id, &ctx.member_id, now)?;

        let clearance = Scalar::from(clearance_u64);
        let attribute_blinding = Scalar::rand(rng);
        let handle = AttributePrivateHandle::new(clearance, attribute_blinding);
        let derived = derive_commitments_for_issuance(
            ctx,
            clearance,
            attribute_blinding,
            holder_commit,
            nullifier,
        )
        .map_err(AttributeError::Binding)?;
        let public = public_inputs_from_issuance(&derived);
        let public_inputs = crate::bridge::PublicInputsView::from_public(&public);

        let mut credential = PublicAttributeCredential {
            schema_version: ATTRIBUTE_CREDENTIAL_SCHEMA,
            issuer_id: self.issuer_id.clone(),
            key_id: self.key_id.clone(),
            tenant_id: ctx.tenant_id.clone(),
            subject_binding: fr_dec(derived.request_ref_fr),
            approval_digest: ctx.approval_digest.clone(),
            approval_id: fr_dec(derived.approval_id_fr),
            request_ref: ctx.request_ref.clone(),
            request_digest: ctx.request_digest.clone(),
            approval_nonce: ctx.approval_nonce.clone(),
            policy_version: ctx.policy_version,
            attribute_commit: fr_dec(derived.attribute_commit),
            holder_commit: fr_dec(derived.holder_commit),
            nullifier: fr_dec(derived.nullifier),
            public_inputs,
            credential_id: format!("attrcred:{}", ctx.approval_digest),
            issued_at,
            expires_at,
            signature: String::new(),
        };
        let bytes = credential
            .signing_bytes()
            .map_err(|_| AttributeError::Canonical)?;
        let sig = self.signing_key.sign(bytes.as_slice());
        credential.signature = hex::encode(sig.to_bytes());
        let _ = ATTRIBUTE_CREDENTIAL_DOMAIN;
        Ok((credential, handle))
    }
}

pub fn parse_commitment(value: &str) -> Result<Scalar, AttributeError> {
    fr_parse(value).map_err(|_| AttributeError::InvalidCommitment)
}

/// Test-only deterministic RNG helper. Never used by the CLI prove path.
pub fn test_rng(seed: u64) -> ark_std::rand::rngs::StdRng {
    ark_std::rand::rngs::StdRng::seed_from_u64(seed)
}
