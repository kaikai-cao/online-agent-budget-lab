//! Minimal experimental public trust config for T1 AA signature verification.
//!
//! This is a local read-only trust root, not a production PKI.

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

pub const T1_TRUST_CONFIG_DOMAIN: &str = "zk-iam-t1-trust-config-v1";
pub const T1_TRUST_CONFIG_SCHEMA: u32 = 1;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct T1TrustConfig {
    pub domain: String,
    pub schema_version: u32,
    pub aa_issuer_id: String,
    pub aa_key_id: String,
    pub aa_public_key_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustConfigError {
    Read,
    Parse,
    Domain,
    Schema,
    KeyId,
    PublicKeyHex,
    PublicKeyLength,
}

impl fmt::Display for TrustConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TrustConfigError {}

impl T1TrustConfig {
    pub fn new(aa_issuer_id: String, aa_key_id: String, public_key: &VerifyingKey) -> Self {
        Self {
            domain: T1_TRUST_CONFIG_DOMAIN.to_string(),
            schema_version: T1_TRUST_CONFIG_SCHEMA,
            aa_issuer_id,
            aa_key_id,
            aa_public_key_hex: hex::encode(public_key.to_bytes()),
        }
    }

    pub fn load(path: &Path) -> Result<Self, TrustConfigError> {
        let bytes = std::fs::read(path).map_err(|_| TrustConfigError::Read)?;
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| TrustConfigError::Parse)?;
        if config.domain != T1_TRUST_CONFIG_DOMAIN {
            return Err(TrustConfigError::Domain);
        }
        if config.schema_version != T1_TRUST_CONFIG_SCHEMA {
            return Err(TrustConfigError::Schema);
        }
        Ok(config)
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, TrustConfigError> {
        let bytes =
            hex::decode(&self.aa_public_key_hex).map_err(|_| TrustConfigError::PublicKeyHex)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| TrustConfigError::PublicKeyLength)?;
        VerifyingKey::from_bytes(&array).map_err(|_| TrustConfigError::PublicKeyLength)
    }

    pub fn matches_credential(&self, issuer_id: &str, key_id: &str) -> bool {
        self.aa_issuer_id == issuer_id && self.aa_key_id == key_id
    }
}
