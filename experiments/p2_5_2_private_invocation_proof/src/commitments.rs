//! Native commitments. Field order and domain tags are frozen by P1-R1-FINAL.

use crate::witness::Witness;
use agent_iam_zkp::relation::{poseidon_hash_native, Scalar};
use ark_ff::PrimeField;

pub const DOMAIN_PARENT_ID: &str = "P252_PARENT_ID_V1";
pub const DOMAIN_SCOPE: &str = "P252_SCOPE_V1";
pub const DOMAIN_DELEGATION: &str = "P252_DELEGATION_V1";
pub const DOMAIN_CREDENTIAL: &str = "P252_CREDENTIAL_V1";
pub const DOMAIN_INVOCATION: &str = "P252_INVOCATION_V1";
pub const DOMAIN_NULLIFIER: &str = "P252_NULLIFIER_V1";

// AC-1 frozen domain strings, reused verbatim.
pub const DOMAIN_IDENTITY: &str = "AC1_IDENTITY_COMMIT_V1";
pub const DOMAIN_ATTRIBUTE: &str = "AC1_ATTRIBUTE_COMMIT_V1";
pub const DOMAIN_HOLDER: &str = "AC1_HOLDER_COMMIT_V1";

pub fn domain_fr(domain: &str) -> Scalar {
    Scalar::from_le_bytes_mod_order(domain.as_bytes())
}

pub fn nonce_limbs(nonce: u128) -> (u64, u64) {
    (nonce as u64, (nonce >> 64) as u64)
}

pub fn parent_commit(w: &Witness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_PARENT_ID),
        Scalar::from(w.parent_member),
        Scalar::from(w.parent_group),
        Scalar::from(w.parent_tenant),
        Scalar::from(w.parent_provider),
        Scalar::from(w.parent_client),
        w.parent_blinding,
    ])
}

pub fn identity_commit(w: &Witness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_IDENTITY),
        Scalar::from(w.child_member),
        Scalar::from(w.child_group),
        Scalar::from(w.child_tenant),
        Scalar::from(w.child_provider),
        Scalar::from(w.child_client),
        w.identity_blinding,
    ])
}

pub fn attribute_commit(w: &Witness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_ATTRIBUTE),
        Scalar::from(w.credential.clearance),
        w.credential.attribute_blinding,
    ])
}

pub fn holder_commit(w: &Witness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_HOLDER),
        w.credential.holder_secret,
        w.credential.holder_blinding,
    ])
}

pub fn parent_scope_commit(w: &Witness) -> Scalar {
    let (scope_lo, scope_hi) = nonce_limbs(w.scope_nonce);
    let mut values = Vec::with_capacity(20);
    values.push(domain_fr(DOMAIN_SCOPE));
    values.push(parent_commit(w));
    for slot in w.slots.iter() {
        values.push(Scalar::from(slot.tool_id));
        values.push(Scalar::from(slot.schema_id));
        values.push(Scalar::from(u64::from(slot.enabled)));
    }
    values.push(Scalar::from(w.parent_quota));
    values.push(Scalar::from(w.parent_valid_from));
    values.push(Scalar::from(w.parent_valid_until));
    values.push(Scalar::from(w.parent_policy_version));
    values.push(Scalar::from(scope_lo));
    values.push(Scalar::from(scope_hi));
    debug_assert_eq!(values.len(), 20);
    poseidon_hash_native(&values)
}

pub fn delegation_commit(w: &Witness) -> Scalar {
    let (nonce_lo, nonce_hi) = nonce_limbs(w.delegation.nonce);
    poseidon_hash_native(&[
        domain_fr(DOMAIN_DELEGATION),
        parent_commit(w),
        identity_commit(w),
        Scalar::from(w.delegation.tool_id),
        Scalar::from(w.delegation.schema_id),
        Scalar::from(w.delegation.quota),
        Scalar::from(w.delegation.valid_from),
        Scalar::from(w.delegation.valid_until),
        Scalar::from(w.delegation.policy_version),
        Scalar::from(nonce_lo),
        Scalar::from(nonce_hi),
    ])
}

pub fn credential_commit(w: &Witness) -> Scalar {
    let (nonce_lo, nonce_hi) = nonce_limbs(w.credential.nonce);
    poseidon_hash_native(&[
        domain_fr(DOMAIN_CREDENTIAL),
        identity_commit(w),
        attribute_commit(w),
        holder_commit(w),
        Scalar::from(w.credential.policy_version),
        Scalar::from(w.credential.valid_from),
        Scalar::from(w.credential.valid_until),
        Scalar::from(nonce_lo),
        Scalar::from(nonce_hi),
    ])
}

pub fn invocation_commit(w: &Witness) -> Scalar {
    let (tag_lo, tag_hi) = nonce_limbs(w.operation_tag);
    let tag = Scalar::from(tag_lo) + Scalar::from(tag_hi) * Scalar::from(1u128 << 64);
    poseidon_hash_native(&[
        domain_fr(DOMAIN_INVOCATION),
        Scalar::from(w.delegation.tool_id),
        Scalar::from(w.delegation.schema_id),
        Scalar::from(w.args[0]),
        Scalar::from(w.args[1]),
        Scalar::from(w.args[2]),
        Scalar::from(w.args[3]),
        Scalar::from(w.args[4]),
        Scalar::from(w.cost),
        tag,
        delegation_commit(w),
    ])
}

pub fn nullifier(w: &Witness) -> Scalar {
    let (nonce_lo, nonce_hi) = nonce_limbs(w.delegation.nonce);
    let (tag_lo, tag_hi) = nonce_limbs(w.operation_tag);
    let tag = Scalar::from(tag_lo) + Scalar::from(tag_hi) * Scalar::from(1u128 << 64);
    poseidon_hash_native(&[
        domain_fr(DOMAIN_NULLIFIER),
        Scalar::from(nonce_lo),
        Scalar::from(nonce_hi),
        w.credential.holder_secret,
        tag,
    ])
}
