//! Domain separation and field encoding for the AC-1 relation.
//!
//! The circuit works over `ark_bls12_381::Fr`.  UTF-8 identity/request strings
//! are encoded to field elements outside the circuit with SHA-256 and a
//! field-specific domain string.  The circuit does NOT prove SHA-256 preimages;
//! an issuer-side verifier is responsible for checking that the encoded values
//! correspond to the original IAM objects before anchoring them.

use ark_ff::PrimeField;
use sha2::{Digest, Sha256};

pub use agent_iam_zkp::relation::{poseidon_hash_native, poseidon_parameters, Scalar};

pub const DOMAIN_APPROVAL: &str = "AC1_APPROVAL_TAG_V1";
pub const DOMAIN_APPROVAL_DIGEST: &str = "AC1_APPROVAL_DIGEST_V1";
pub const DOMAIN_REQUEST: &str = "AC1_REQUEST_COMMIT_V1";
pub const DOMAIN_OPERATION: &str = "AC1_OP_DIGEST_V1";
pub const DOMAIN_NULLIFIER: &str = "AC1_NULLIFIER_V1";
pub const DOMAIN_IDENTITY: &str = "AC1_IDENTITY_COMMIT_V1";
pub const DOMAIN_ATTRIBUTE: &str = "AC1_ATTRIBUTE_COMMIT_V1";
pub const DOMAIN_HOLDER: &str = "AC1_HOLDER_COMMIT_V1";

pub const FIELD_MEMBER_ID: &str = "AC1_FIELD/member_id";
pub const FIELD_GROUP_ID: &str = "AC1_FIELD/group_id";
pub const FIELD_TENANT_ID: &str = "AC1_FIELD/tenant_id";
pub const FIELD_PROVIDER_ID: &str = "AC1_FIELD/provider_id";
pub const FIELD_CLIENT_ID: &str = "AC1_FIELD/client_id";
pub const FIELD_REQUEST_REF: &str = "AC1_FIELD/request_ref";
pub const FIELD_APPROVAL_DIGEST: &str = "AC1_FIELD/approval_digest";

/// Fixed field element for a domain string.
///
/// This is a separator, not a cryptographic hash.  Each domain is a distinct
/// ASCII constant and Poseidon absorbs it as one dedicated input element.
pub fn domain_fr(domain: &str) -> Scalar {
    Scalar::from_le_bytes_mod_order(domain.as_bytes())
}

/// Canonical UTF-8 string to Fr encoding: SHA256(domain || 0x00 || value).
///
/// The NUL separator and the field-specific domain prevent cross-field
/// concatenation ambiguity.  This encoding is outside the circuit.
pub fn hash_to_fr(domain: &str, value: &str) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(value.as_bytes());
    Scalar::from_le_bytes_mod_order(&hasher.finalize())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ac1Commitments {
    /// Poseidon of five private identity fields plus a fresh blinding factor.
    pub identity_commit: Scalar,
    /// Poseidon of the private clearance and its blinding factor.
    pub attribute_commit: Scalar,
    /// Poseidon of holder secret and holder blinding.
    pub holder_commit: Scalar,
    /// Public request commitment: Poseidon of encoded request_ref and rho_req.
    pub request_commit: Scalar,
    /// Private approval digest commitment `ad`.
    pub ad: Scalar,
    /// Public randomized approval instance tag.
    pub approval_tag: Scalar,
    /// Public operation digest.
    pub op_digest: Scalar,
    /// Public deterministic anti-replay tag.
    pub nullifier: Scalar,
}
