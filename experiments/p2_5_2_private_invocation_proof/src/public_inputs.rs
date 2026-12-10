use crate::commitments;
use crate::witness::Witness;
use agent_iam_zkp::relation::Scalar;

/// Frozen public-input order for P2.5.2 v1.
pub const PUBLIC_INPUT_NAMES: [&str; 9] = [
    "parent_commit",
    "child_commit",
    "parent_scope_commit",
    "delegation_commit",
    "attribute_credential_commit",
    "invocation_commit",
    "policy_version",
    "now",
    "nullifier",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    pub parent_commit: Scalar,
    pub child_commit: Scalar,
    pub parent_scope_commit: Scalar,
    pub delegation_commit: Scalar,
    pub attribute_credential_commit: Scalar,
    pub invocation_commit: Scalar,
    pub policy_version: Scalar,
    pub now: Scalar,
    pub nullifier: Scalar,
}

impl PublicInputs {
    pub fn as_vec(&self) -> Vec<Scalar> {
        vec![
            self.parent_commit,
            self.child_commit,
            self.parent_scope_commit,
            self.delegation_commit,
            self.attribute_credential_commit,
            self.invocation_commit,
            self.policy_version,
            self.now,
            self.nullifier,
        ]
    }

    pub fn from_witness(w: &Witness) -> Self {
        Self {
            parent_commit: commitments::parent_commit(w),
            child_commit: commitments::identity_commit(w),
            parent_scope_commit: commitments::parent_scope_commit(w),
            delegation_commit: commitments::delegation_commit(w),
            attribute_credential_commit: commitments::credential_commit(w),
            invocation_commit: commitments::invocation_commit(w),
            policy_version: Scalar::from(w.policy_version),
            now: Scalar::from(w.now),
            nullifier: commitments::nullifier(w),
        }
    }
}
