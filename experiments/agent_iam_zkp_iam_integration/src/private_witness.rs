//! Prover-private witness material.
//!
//! This type is intentionally not Serialize/Deserialize. It is passed only as
//! an in-process Rust value. Debug output is redacted.

use agent_iam_zkp::relation::Scalar;
use ark_ff::UniformRand;
use ark_std::rand::{CryptoRng, RngCore};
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

    /// Generate holder-side secrets with a CSPRNG. AA never sees these values.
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
