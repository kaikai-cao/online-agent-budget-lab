//! Strict Ed25519 signature parsing and verification.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::publisher_registry::PublisherKeyRecord;
use crate::TrustError;

/// A parsed 64-byte Ed25519 signature. Construction rejects malformed bytes.
#[derive(Clone, Copy, Debug)]
pub struct Ed25519Signature(Signature);

impl Ed25519Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TrustError> {
        if bytes.len() != 64 {
            return Err(TrustError::InvalidSignature);
        }
        let mut raw = [0u8; 64];
        raw.copy_from_slice(bytes);
        let signature = Signature::from_bytes(&raw);
        Ok(Self(signature))
    }

    pub fn to_bytes(self) -> [u8; 64] {
        self.0.to_bytes()
    }

    fn as_signature(&self) -> &Signature {
        &self.0
    }
}

/// Verify the full canonical message with a key taken only from the trusted
/// registry. There is no fallback path and no record-supplied public key.
pub fn verify_canonical_message(
    message: &[u8],
    signature: &Ed25519Signature,
    key: &PublisherKeyRecord,
) -> Result<(), TrustError> {
    let verifying_key =
        VerifyingKey::from_bytes(key.public_key()).map_err(|_| TrustError::InvalidSignature)?;
    verifying_key
        .verify_strict(message, signature.as_signature())
        .map_err(|_| TrustError::InvalidSignature)
}
