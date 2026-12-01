//! Prover-private witness material for the AC-1 relation.

use crate::ac1_relation::{
    domain_fr, hash_to_fr, poseidon_hash_native, Ac1Commitments, Scalar, DOMAIN_APPROVAL,
    DOMAIN_APPROVAL_DIGEST, DOMAIN_ATTRIBUTE, DOMAIN_HOLDER, DOMAIN_IDENTITY, DOMAIN_NULLIFIER,
    DOMAIN_OPERATION, DOMAIN_REQUEST, FIELD_APPROVAL_DIGEST, FIELD_CLIENT_ID, FIELD_GROUP_ID,
    FIELD_MEMBER_ID, FIELD_PROVIDER_ID, FIELD_REQUEST_REF, FIELD_TENANT_ID,
};

pub const WITNESS_FIELD_NAMES: [&str; 23] = [
    "member_id",
    "group_id",
    "tenant_id",
    "provider_id",
    "client_id",
    "identity_blinding",
    "clearance",
    "bit0",
    "bit1",
    "bit2",
    "attribute_blinding",
    "authorized_op",
    "authorized_target",
    "approval_digest_fr",
    "approval_nonce",
    "holder_secret",
    "holder_blinding",
    "request_ref",
    "rho_req",
    "rho_tag",
    "anchor_tag",
    "op",
    "target",
];

#[derive(Clone, Debug)]
pub struct Ac1Witness {
    /// Encoded private member identity.
    pub member_id: Scalar,
    /// Encoded private group identity.
    pub group_id: Scalar,
    /// Encoded private tenant identity.
    pub tenant_id: Scalar,
    /// Encoded private provider identity.
    pub provider_id: Scalar,
    /// Encoded private client identity.
    pub client_id: Scalar,
    /// Fresh blinding for the identity commitment.
    pub identity_blinding: Scalar,
    /// Private clearance attribute; policy in v1 permits {3,4,5}.
    pub clearance: Scalar,
    /// Little-endian bit decomposition of clearance.
    pub bit0: Scalar,
    pub bit1: Scalar,
    pub bit2: Scalar,
    /// Blinding for the attribute commitment.
    pub attribute_blinding: Scalar,
    /// Approved operation code, private but equality-constrained to `op`.
    pub authorized_op: Scalar,
    /// Approved target code, private but equality-constrained to `target`.
    pub authorized_target: Scalar,
    /// Encoded approval digest supplied by the trusted issuer.
    pub approval_digest_fr: Scalar,
    /// Approval nonce.
    pub approval_nonce: Scalar,
    /// Holder secret used for holder commitment and nullifier.
    pub holder_secret: Scalar,
    /// Blinding for holder commitment.
    pub holder_blinding: Scalar,
    /// Encoded request reference.
    pub request_ref: Scalar,
    /// Fresh blinding for request commitment.
    pub rho_req: Scalar,
    /// Fresh blinding for approval tag.
    pub rho_tag: Scalar,
    /// Per-presentation anchor tag.
    pub anchor_tag: Scalar,
    /// Concrete operation code.
    pub op: Scalar,
    /// Concrete target code.
    pub target: Scalar,
}

impl Ac1Witness {
    pub fn commitments(&self) -> Ac1Commitments {
        let one = Scalar::from(1u64);

        let identity_commit = poseidon_hash_native(&[
            domain_fr(DOMAIN_IDENTITY),
            self.member_id,
            self.group_id,
            self.tenant_id,
            self.provider_id,
            self.client_id,
            self.identity_blinding,
        ]);
        let attribute_commit = poseidon_hash_native(&[
            domain_fr(DOMAIN_ATTRIBUTE),
            self.clearance,
            self.attribute_blinding,
        ]);
        let holder_commit = poseidon_hash_native(&[
            domain_fr(DOMAIN_HOLDER),
            self.holder_secret,
            self.holder_blinding,
        ]);
        let request_commit =
            poseidon_hash_native(&[domain_fr(DOMAIN_REQUEST), self.request_ref, self.rho_req]);
        let ad = poseidon_hash_native(&[
            domain_fr(DOMAIN_APPROVAL_DIGEST),
            self.approval_digest_fr,
            identity_commit,
            attribute_commit,
            holder_commit,
            self.authorized_op,
            self.authorized_target,
            self.approval_nonce,
            one,
            request_commit,
        ]);
        let approval_tag = poseidon_hash_native(&[domain_fr(DOMAIN_APPROVAL), ad, self.rho_tag]);
        let op_digest = poseidon_hash_native(&[
            domain_fr(DOMAIN_OPERATION),
            self.op,
            self.target,
            request_commit,
            self.anchor_tag,
        ]);
        let nullifier = poseidon_hash_native(&[
            domain_fr(DOMAIN_NULLIFIER),
            self.approval_nonce,
            self.holder_secret,
        ]);

        Ac1Commitments {
            identity_commit,
            attribute_commit,
            holder_commit,
            request_commit,
            ad,
            approval_tag,
            op_digest,
            nullifier,
        }
    }
}

fn s(v: u64) -> Scalar {
    Scalar::from(v)
}

/// Deterministic fixture witness. Random-looking values are fixed only for
/// reproducibility of the experiment; production blinding must be fresh.
pub fn valid_witness() -> Ac1Witness {
    Ac1Witness {
        member_id: hash_to_fr(FIELD_MEMBER_ID, "member-ac1-001"),
        group_id: hash_to_fr(FIELD_GROUP_ID, "group-ac1-01"),
        tenant_id: hash_to_fr(FIELD_TENANT_ID, "tenant-ac1-01"),
        provider_id: hash_to_fr(FIELD_PROVIDER_ID, "provider-ac1-01"),
        client_id: hash_to_fr(FIELD_CLIENT_ID, "client-ac1-01"),
        identity_blinding: s(29),
        clearance: s(4),
        bit0: s(0),
        bit1: s(0),
        bit2: s(1),
        attribute_blinding: s(23),
        authorized_op: s(1),
        authorized_target: s(1),
        approval_digest_fr: hash_to_fr(FIELD_APPROVAL_DIGEST, "approval-digest-ac1-001"),
        approval_nonce: s(5),
        holder_secret: s(7),
        holder_blinding: s(11),
        request_ref: hash_to_fr(FIELD_REQUEST_REF, "request-ac1-ref-001"),
        rho_req: s(13),
        rho_tag: s(17),
        anchor_tag: s(19),
        op: s(1),
        target: s(1),
    }
}
