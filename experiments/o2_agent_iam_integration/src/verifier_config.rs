//! Startup-pinned Verifier configuration for the O2 AC-1 relation.

use agent_iam_zkp_ac1_perf::opt_identity_direct::RELATION_ID;
use agent_iam_zkp_iam_integration::anchor::AnchorIssuerConfig;
use agent_iam_zkp_iam_integration::canonical;
use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use ark_serialize::CanonicalDeserialize;
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const VERIFIER_CONFIG_DOMAIN: &str = "zk-iam-ac1-o2-verifier-config-v1";
pub const VERIFIER_CONFIG_SCHEMA: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct O2VerifierConfig {
    pub domain: String,
    pub schema_version: u32,
    pub relation_id: String,
    pub anchor_issuer_id: String,
    pub anchor_key_id: String,
    pub anchor_public_key_hex: String,
    pub anchor_public_key_sha256: String,
    pub approval_issuer_id: String,
    pub approval_key_id: String,
    pub groth16_vk_hex: String,
    pub groth16_vk_sha256: String,
    pub config_digest: String,
}

impl O2VerifierConfig {
    pub fn new(anchor_config: &AnchorIssuerConfig, vk_bytes: &[u8]) -> Result<Self, String> {
        let mut config = Self {
            domain: VERIFIER_CONFIG_DOMAIN.to_string(),
            schema_version: VERIFIER_CONFIG_SCHEMA,
            relation_id: RELATION_ID.to_string(),
            anchor_issuer_id: anchor_config.anchor_issuer_id.clone(),
            anchor_key_id: anchor_config.anchor_key_id.clone(),
            anchor_public_key_hex: anchor_config.anchor_public_key_hex.clone(),
            anchor_public_key_sha256: anchor_config.anchor_public_key_sha256.clone(),
            approval_issuer_id: anchor_config.approval_issuer_id.clone(),
            approval_key_id: anchor_config.approval_key_id.clone(),
            groth16_vk_hex: hex::encode(vk_bytes),
            groth16_vk_sha256: canonical::sha256_hex(vk_bytes),
            config_digest: String::new(),
        };
        config.config_digest = config.compute_digest()?;
        Ok(config)
    }

    fn signing_payload(&self) -> Result<Value, String> {
        let value = serde_json::to_value(self).map_err(|e| format!("serialize config: {e}"))?;
        canonical::signing_payload(&value, "config_digest")
            .map_err(|e| format!("config signing payload: {e:?}"))
    }

    fn compute_digest(&self) -> Result<String, String> {
        let bytes = canonical::canonical_bytes(&self.signing_payload()?)
            .map_err(|e| format!("config canonical bytes: {e:?}"))?;
        Ok(canonical::sha256_hex(&bytes))
    }

    pub fn load_from_trusted_location(path: &std::path::Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("read verifier config: {e}"))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "verifier config is not UTF-8")?;
        let config: Self =
            canonical::parse_strict(text).map_err(|e| format!("parse verifier config: {e:?}"))?;
        if config.domain != VERIFIER_CONFIG_DOMAIN
            || config.schema_version != VERIFIER_CONFIG_SCHEMA
        {
            return Err("verifier config domain/schema mismatch".to_string());
        }
        if config.relation_id != RELATION_ID {
            return Err("verifier config relation mismatch".to_string());
        }
        if config.compute_digest()? != config.config_digest {
            return Err("verifier config digest mismatch".to_string());
        }
        let _ = config.anchor_verifying_key()?;
        let _ = config.groth16_vk()?;
        Ok(config)
    }

    pub fn anchor_config_view(&self) -> AnchorIssuerConfig {
        AnchorIssuerConfig {
            domain: agent_iam_zkp_iam_integration::anchor::ANCHOR_TRUST_DOMAIN.to_string(),
            schema_version: agent_iam_zkp_iam_integration::anchor::ANCHOR_TRUST_SCHEMA,
            anchor_issuer_id: self.anchor_issuer_id.clone(),
            anchor_key_id: self.anchor_key_id.clone(),
            anchor_public_key_hex: self.anchor_public_key_hex.clone(),
            anchor_public_key_sha256: self.anchor_public_key_sha256.clone(),
            approval_issuer_id: self.approval_issuer_id.clone(),
            approval_key_id: self.approval_key_id.clone(),
            approval_public_key_hex: String::new(),
            approval_public_key_sha256: String::new(),
            config_digest: String::new(),
        }
    }

    pub fn anchor_verifying_key(&self) -> Result<EdVerifyingKey, String> {
        let bytes = hex::decode(&self.anchor_public_key_hex)
            .map_err(|_| "anchor public key hex invalid".to_string())?;
        if canonical::sha256_hex(&bytes) != self.anchor_public_key_sha256 {
            return Err("anchor public key digest mismatch".to_string());
        }
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "anchor public key length invalid".to_string())?;
        EdVerifyingKey::from_bytes(&array).map_err(|_| "anchor public key invalid".to_string())
    }

    pub fn groth16_vk(&self) -> Result<VerifyingKey<Bls12_381>, String> {
        let bytes =
            hex::decode(&self.groth16_vk_hex).map_err(|_| "Groth16 VK hex invalid".to_string())?;
        if canonical::sha256_hex(&bytes) != self.groth16_vk_sha256 {
            return Err("Groth16 VK digest mismatch".to_string());
        }
        VerifyingKey::<Bls12_381>::deserialize_compressed(&mut bytes.as_slice())
            .map_err(|e| format!("Groth16 VK deserialize: {e}"))
    }
}
