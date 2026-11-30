//! Prover-private witness material.
//!
//! The four secret values are split by authority boundary:
//! - `AttributePrivateHandle` is produced only by AA issuance and carries
//!   `clearance` + `attribute_blinding`.
//! - `HolderPrivateWitness` is produced only by the holder/prover side and
//!   carries `holder_secret` + `holder_blinding`.
//! - `PrivateWitness` is the in-process combination used by Groth16 proving.
//!
//! The handle and holder witness are serializable only as decimal strings so
//! they can cross a controlled local file boundary. `PrivateWitness` itself is
//! intentionally not Serialize/Deserialize and always redacts Debug output.

use crate::attribute_credential::CredentialContext;
use crate::credential_binding::{fr_dec, fr_parse, holder_commit_fr, nullifier_fr};
use agent_iam_zkp::relation::Scalar;
use ark_ff::UniformRand;
use ark_std::rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct PrivateWitness {
    clearance: Scalar,
    attribute_blinding: Scalar,
    holder_secret: Scalar,
    holder_blinding: Scalar,
}

impl fmt::Debug for PrivateWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateWitness")
            .field("clearance", &"<redacted>")
            .field("attribute_blinding", &"<redacted>")
            .field("holder_secret", &"<redacted>")
            .field("holder_blinding", &"<redacted>")
            .finish()
    }
}

impl PrivateWitness {
    pub fn new(
        clearance: Scalar,
        attribute_blinding: Scalar,
        holder_secret: Scalar,
        holder_blinding: Scalar,
    ) -> Self {
        Self {
            clearance,
            attribute_blinding,
            holder_secret,
            holder_blinding,
        }
    }

    /// Combine an AA-issued private attribute handle with holder-owned secrets.
    pub fn from_parts(
        handle: &AttributePrivateHandle,
        holder: &HolderPrivateWitness,
    ) -> Result<Self, String> {
        let (clearance, attribute_blinding) = handle.parse()?;
        let (holder_secret, holder_blinding) = holder.parse()?;
        Ok(Self::new(
            clearance,
            attribute_blinding,
            holder_secret,
            holder_blinding,
        ))
    }

    /// Test/legacy helper: generate all four values in one process.
    /// Production CLI paths use `from_parts` after the separated flows.
    pub fn generate_holder_secrets<R: RngCore + CryptoRng>(
        clearance: Scalar,
        attribute_blinding: Scalar,
        rng: &mut R,
    ) -> Self {
        Self {
            clearance,
            attribute_blinding,
            holder_secret: Scalar::rand(rng),
            holder_blinding: Scalar::rand(rng),
        }
    }

    pub fn clearance(&self) -> Scalar {
        self.clearance
    }

    pub fn attribute_blinding(&self) -> Scalar {
        self.attribute_blinding
    }

    pub fn holder_secret(&self) -> Scalar {
        self.holder_secret
    }

    pub fn holder_blinding(&self) -> Scalar {
        self.holder_blinding
    }
}

/// Private material produced only by Attribute Authority issuance.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AttributePrivateHandle {
    clearance: String,
    attribute_blinding: String,
}

impl fmt::Debug for AttributePrivateHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttributePrivateHandle")
            .field("clearance", &"<redacted>")
            .field("attribute_blinding", &"<redacted>")
            .finish()
    }
}

impl AttributePrivateHandle {
    pub fn new(clearance: Scalar, attribute_blinding: Scalar) -> Self {
        Self {
            clearance: fr_dec(clearance),
            attribute_blinding: fr_dec(attribute_blinding),
        }
    }

    pub fn parse(&self) -> Result<(Scalar, Scalar), String> {
        Ok((
            fr_parse(&self.clearance)?,
            fr_parse(&self.attribute_blinding)?,
        ))
    }
}

/// Private material produced only by the holder/prover side.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct HolderPrivateWitness {
    holder_secret: String,
    holder_blinding: String,
}

impl fmt::Debug for HolderPrivateWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HolderPrivateWitness")
            .field("holder_secret", &"<redacted>")
            .field("holder_blinding", &"<redacted>")
            .finish()
    }
}

impl HolderPrivateWitness {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            holder_secret: fr_dec(Scalar::rand(rng)),
            holder_blinding: fr_dec(Scalar::rand(rng)),
        }
    }

    pub fn parse(&self) -> Result<(Scalar, Scalar), String> {
        Ok((
            fr_parse(&self.holder_secret)?,
            fr_parse(&self.holder_blinding)?,
        ))
    }

    /// Public commitments the holder sends to the AA. Secrets stay local.
    pub fn public_commitments(&self, ctx: &CredentialContext) -> Result<(Scalar, Scalar), String> {
        let (secret, blinding) = self.parse()?;
        Ok((
            holder_commit_fr(secret, blinding),
            nullifier_fr(ctx, secret),
        ))
    }
}
