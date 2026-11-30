//! P2.1 / P2.1.1 minimal authorization relation.
//!
//! This module defines the public/private boundary of the executable relation.
//! P2.1.1 closes two approval-instance binding gaps found during independent
//! review:
//!   - the private attribute `clearance` is opened from a blinded attribute
//!     commitment that is itself folded into `approval_commit`;
//!   - `request_ref` is folded into `approval_commit`, so an auditor can reject
//!     a request reference that the approval authority did not commit to.
//!
//! The authority/registry is still an external trust anchor for
//! `approval_commit`; in-circuit credential signature verification,
//! revocation, Merkle paths, dynamic policy hiding and Provider execution
//! evidence remain explicitly out of scope.

use ark_bls12_381::Fr;
use ark_crypto_primitives::sponge::poseidon::{
    find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
};
use ark_crypto_primitives::sponge::{CryptographicSponge, FieldBasedCryptographicSponge};
use ark_ff::PrimeField;

pub type Scalar = Fr;

pub const PUBLIC_INPUT_NAMES: [&str; 5] = [
    "approval_id",
    "approval_commit",
    "policy_version",
    "op_digest",
    "nullifier",
];

pub const WITNESS_FIELD_NAMES: [&str; 13] = [
    "clearance",
    "bit0",
    "bit1",
    "bit2",
    "attribute_blinding",
    "authorized_op",
    "authorized_target",
    "nonce",
    "holder_secret",
    "holder_blinding",
    "request_ref",
    "op",
    "target",
];

/// Public inputs. The order is the Groth16 public input order.
#[derive(Clone, Debug)]
pub struct PublicInputs {
    pub approval_id: Scalar,
    pub approval_commit: Scalar,
    pub policy_version: Scalar,
    pub op_digest: Scalar,
    pub nullifier: Scalar,
}

impl PublicInputs {
    pub fn as_vec(&self) -> Vec<Scalar> {
        vec![
            self.approval_id,
            self.approval_commit,
            self.policy_version,
            self.op_digest,
            self.nullifier,
        ]
    }
}

/// Private witness for the minimal relation.
#[derive(Clone, Debug)]
pub struct Witness {
    /// Private attribute. Policy permits clearance in {3, 4, 5}.
    pub clearance: Scalar,
    /// Little-endian bit decomposition of `clearance`.
    pub bit0: Scalar,
    pub bit1: Scalar,
    pub bit2: Scalar,
    /// Full-domain blinding used by the authority to commit to `clearance`.
    /// A fixed value is used in prototype fixtures for reproducibility; it is
    /// not claimed to be a production-grade random beacon.
    pub attribute_blinding: Scalar,
    /// Approved operation and target committed by the approval authority.
    pub authorized_op: Scalar,
    pub authorized_target: Scalar,
    /// Approval nonce, hidden from the auditor.
    pub nonce: Scalar,
    /// Secret used to derive an unlinkable-by-context nullifier.
    pub holder_secret: Scalar,
    /// Blinding for the holder commitment.
    pub holder_blinding: Scalar,
    /// Request reference, hidden but bound into the operation digest.
    pub request_ref: Scalar,
    /// Concrete operation being authorized.
    pub op: Scalar,
    /// Concrete target/resource class being authorized.
    pub target: Scalar,
}

#[derive(Clone, Debug)]
pub struct Commitments {
    pub attribute_commit: Scalar,
    pub holder_commit: Scalar,
    pub approval_commit: Scalar,
    pub op_digest: Scalar,
    pub nullifier: Scalar,
}

pub fn poseidon_parameters() -> PoseidonConfig<Scalar> {
    // Prototype parameters: BLS12-381 Fr, rate 2, capacity 1, alpha 17.
    // These are generated deterministically from the Arkworks Grain LFSR helper.
    // They are frozen for P2.1 and are not claimed as production-audited params.
    let rate = 2usize;
    let capacity = 1usize;
    let full_rounds = 8usize;
    let partial_rounds = 57usize;
    let alpha = 17u64;
    let skip_matrices = 0u64;
    let (ark, mds) = find_poseidon_ark_and_mds::<Scalar>(
        Scalar::MODULUS_BIT_SIZE as u64,
        rate,
        full_rounds as u64,
        partial_rounds as u64,
        skip_matrices,
    );
    PoseidonConfig::new(full_rounds, partial_rounds, alpha, mds, ark, rate, capacity)
}

pub fn poseidon_hash_native(values: &[Scalar]) -> Scalar {
    let params = poseidon_parameters();
    let mut sponge = PoseidonSponge::<Scalar>::new(&params);
    sponge.absorb(&values.to_vec());
    sponge.squeeze_native_field_elements(1)[0]
}

fn s(v: u64) -> Scalar {
    Scalar::from(v)
}

impl Witness {
    /// Recompute all native commitments. Used by tests, prover and benchmark.
    pub fn commitments(&self) -> Commitments {
        // Blinded attribute opening. The authority commits to the validated
        // clearance together with a full-domain blinding factor; the prover
        // must open this exact commitment inside the circuit.
        let attribute_commit = poseidon_hash_native(&[self.clearance, self.attribute_blinding]);
        let holder_commit = poseidon_hash_native(&[self.holder_secret, self.holder_blinding]);
        // P2.1.1: `attribute_commit` and `request_ref` are now part of the
        // approval commitment. Substituting either requires breaking the
        // Poseidon binding already anchored by the registry.
        let approval_commit = poseidon_hash_native(&[
            self.authorized_op,
            self.authorized_target,
            self.nonce,
            self.policy_version_for_commit(),
            holder_commit,
            attribute_commit,
            self.request_ref,
        ]);
        let op_digest = poseidon_hash_native(&[self.op, self.target, self.nonce, self.request_ref]);
        let nullifier = poseidon_hash_native(&[s(0x505f324e), self.nonce, self.holder_secret]);
        Commitments {
            attribute_commit,
            holder_commit,
            approval_commit,
            op_digest,
            nullifier,
        }
    }

    fn policy_version_for_commit(&self) -> Scalar {
        // Fixed in the first prototype. The public input is checked in-circuit.
        s(1)
    }

    pub fn public_inputs(&self, approval_id: Scalar) -> PublicInputs {
        let c = self.commitments();
        PublicInputs {
            approval_id,
            approval_commit: c.approval_commit,
            policy_version: self.policy_version_for_commit(),
            op_digest: c.op_digest,
            nullifier: c.nullifier,
        }
    }
}

/// A valid baseline instance: clearance=4 (policy allows 3/4/5), op=1, target=1.
pub fn valid_witness() -> Witness {
    Witness {
        clearance: s(4),
        bit0: s(0),
        bit1: s(0),
        bit2: s(1),
        attribute_blinding: s(23),
        authorized_op: s(1),
        authorized_target: s(1),
        nonce: s(5),
        holder_secret: s(7),
        holder_blinding: s(11),
        request_ref: s(13),
        op: s(1),
        target: s(1),
    }
}

pub fn approval_id() -> Scalar {
    s(101)
}
