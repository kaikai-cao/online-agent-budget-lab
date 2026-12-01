//! Public inputs of the AC-1 relation. Order is fixed and tested.

use crate::ac1_relation::Scalar;
use crate::ac1_witness::Ac1Witness;

pub const PUBLIC_INPUT_NAMES: [&str; 5] = [
    "approval_tag",
    "request_commit",
    "policy_version",
    "op_digest",
    "nullifier",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ac1PublicInputs {
    pub approval_tag: Scalar,
    pub request_commit: Scalar,
    pub policy_version: Scalar,
    pub op_digest: Scalar,
    pub nullifier: Scalar,
}

impl Ac1PublicInputs {
    pub fn as_vec(&self) -> Vec<Scalar> {
        vec![
            self.approval_tag,
            self.request_commit,
            self.policy_version,
            self.op_digest,
            self.nullifier,
        ]
    }

    pub fn from_witness(witness: &Ac1Witness) -> Self {
        let c = witness.commitments();
        Self {
            approval_tag: c.approval_tag,
            request_commit: c.request_commit,
            policy_version: Scalar::from(1u64),
            op_digest: c.op_digest,
            nullifier: c.nullifier,
        }
    }
}
