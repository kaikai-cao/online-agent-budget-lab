//! Minimal R1CS circuit for P2.1 / P2.1.1.
//!
//! Implemented constraints:
//!   - hidden attribute policy: clearance in {3,4,5}, proved over committed bits;
//!   - attribute opening: clearance is opened from a blinded attribute commitment;
//!   - approval binding: approval_commit covers authorized_op, authorized_target,
//!     nonce, policy_version, holder_commit, attribute_commit and request_ref;
//!   - scope coverage: op and target equal approval-committed authorized values;
//!   - operation digest binding over (op, target, nonce, request_ref);
//!   - nullifier binding over (nonce, holder_secret) with holder commitment anchored
//!     in the approval commitment.
//!
//! Explicitly not implemented in-circuit:
//!   - issuer/approver signature verification (trusted registry commitment anchor);
//!   - revocation status and Merkle paths;
//!   - dynamic policy hiding (policy is a fixed relation in this circuit);
//!   - Provider execution evidence (R_exec_link is out of scope).

use crate::relation::{
    poseidon_parameters, PublicInputs, Scalar, Witness, PUBLIC_INPUT_NAMES, WITNESS_FIELD_NAMES,
};
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_std::One;

#[derive(Clone)]
pub struct AuthorizationCircuit {
    pub public: PublicInputs,
    pub witness: Option<Witness>,
    pub extra_constraints: usize,
}

impl AuthorizationCircuit {
    pub fn new(public: PublicInputs, witness: Witness, extra_constraints: usize) -> Self {
        Self {
            public,
            witness: Some(witness),
            extra_constraints,
        }
    }

    /// Circuit shape only. The Groth16 setup path must not need real witness values.
    pub fn setup_shape(public: PublicInputs, extra_constraints: usize) -> Self {
        Self {
            public,
            witness: None,
            extra_constraints,
        }
    }
}

fn poseidon_hash_var(
    cs: ConstraintSystemRef<Scalar>,
    params: &PoseidonConfig<Scalar>,
    values: &[FpVar<Scalar>],
) -> Result<FpVar<Scalar>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::<Scalar>::new(cs, params);
    sponge.absorb(&values.to_vec())?;
    let squeezed = sponge.squeeze_field_elements(1)?;
    Ok(squeezed[0].clone())
}

fn witness_or_zero<F>(w: &Option<Witness>, f: F) -> Scalar
where
    F: FnOnce(&Witness) -> Scalar,
{
    w.as_ref().map(f).unwrap_or_else(|| Scalar::from(0u64))
}

impl ConstraintSynthesizer<Scalar> for AuthorizationCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();

        // ---------------- public inputs (fixed order) ----------------
        let approval_id = FpVar::new_input(cs.clone(), || Ok(self.public.approval_id))?;
        let approval_commit_pub = FpVar::new_input(cs.clone(), || Ok(self.public.approval_commit))?;
        let policy_version = FpVar::new_input(cs.clone(), || Ok(self.public.policy_version))?;
        let op_digest_pub = FpVar::new_input(cs.clone(), || Ok(self.public.op_digest))?;
        let nullifier_pub = FpVar::new_input(cs.clone(), || Ok(self.public.nullifier))?;
        debug_assert_eq!(PUBLIC_INPUT_NAMES.len(), 5);

        // `approval_id` is public so the verifier can resolve the trusted commitment,
        // but it is not used in any arithmetic constraint in this minimal relation.
        let _ = approval_id;

        // ---------------- private witness ----------------
        let clearance = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.clearance))
        })?;
        let bit0_bool = Boolean::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.bit0) == Scalar::one())
        })?;
        let bit1_bool = Boolean::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.bit1) == Scalar::one())
        })?;
        let bit2_bool = Boolean::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.bit2) == Scalar::one())
        })?;
        let bit0 = FpVar::from(bit0_bool);
        let bit1 = FpVar::from(bit1_bool);
        let bit2 = FpVar::from(bit2_bool);
        let attribute_blinding = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.attribute_blinding))
        })?;

        let authorized_op = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.authorized_op))
        })?;
        let authorized_target = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.authorized_target))
        })?;
        let nonce = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.nonce))
        })?;
        let holder_secret = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.holder_secret))
        })?;
        let holder_blinding = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.holder_blinding))
        })?;
        let request_ref = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.request_ref))
        })?;
        let op = FpVar::new_witness(cs.clone(), || Ok(witness_or_zero(&self.witness, |w| w.op)))?;
        let target = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.target))
        })?;
        debug_assert_eq!(WITNESS_FIELD_NAMES.len(), 13);

        // ---------------- policy: clearance in {3,4,5} ----------------
        // bit decomposition of the private attribute
        let reconstructed =
            bit0.clone() + bit1.clone() * Scalar::from(2u64) + bit2.clone() * Scalar::from(4u64);
        reconstructed.enforce_equal(&clearance)?;

        let not_bit1 = FpVar::<Scalar>::one() - bit1.clone();
        let not_bit2 = FpVar::<Scalar>::one() - bit2.clone();
        let case_3 = not_bit2 * bit1.clone() * bit0;
        let case_4_5 = bit2 * not_bit1;
        (case_3 + case_4_5).enforce_equal(&FpVar::<Scalar>::one())?;

        // ---------------- well-formed operation and target ----------------
        let op_minus_1 = op.clone() - Scalar::from(1u64);
        let op_minus_2 = op.clone() - Scalar::from(2u64);
        (op_minus_1 * op_minus_2).enforce_equal(&FpVar::<Scalar>::zero())?;

        let t_minus_1 = target.clone() - Scalar::from(1u64);
        let t_minus_2 = target.clone() - Scalar::from(2u64);
        let t_minus_3 = target.clone() - Scalar::from(3u64);
        (t_minus_1 * t_minus_2 * t_minus_3).enforce_equal(&FpVar::<Scalar>::zero())?;

        // ---------------- scope coverage ----------------
        op.enforce_equal(&authorized_op)?;
        target.enforce_equal(&authorized_target)?;

        // ---------------- approval commitment opening ----------------
        // P2.1.1: clearance is not merely checked against a policy; it is
        // opened from a blinded commitment that the approval authority folded
        // into approval_commit. A prover cannot self-select a different
        // clearance without producing a different attribute_commit.
        let attribute_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[clearance.clone(), attribute_blinding],
        )?;

        // holder_commit = Poseidon(holder_secret, holder_blinding)
        let holder_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[holder_secret.clone(), holder_blinding],
        )?;

        // approval_commit = Poseidon(authorized_op, authorized_target, nonce,
        //     policy_version, holder_commit, attribute_commit, request_ref)
        // `request_ref` is now bound to the approval instance as well, so an
        // unapproved request reference cannot be substituted by the prover.
        let approval_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                authorized_op,
                authorized_target,
                nonce.clone(),
                policy_version,
                holder_commit,
                attribute_commit,
                request_ref.clone(),
            ],
        )?;
        approval_commit_calc.enforce_equal(&approval_commit_pub)?;

        // ---------------- operation digest binding ----------------
        // op_digest = Poseidon(op, target, nonce, request_ref)
        let op_digest_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[op.clone(), target, nonce.clone(), request_ref],
        )?;
        op_digest_calc.enforce_equal(&op_digest_pub)?;

        // ---------------- nullifier binding ----------------
        // nullifier = Poseidon(domain, nonce, holder_secret)
        let nullifier_domain = FpVar::<Scalar>::constant(Scalar::from(0x505f324eu64));
        let nullifier_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[nullifier_domain, nonce, holder_secret],
        )?;
        nullifier_calc.enforce_equal(&nullifier_pub)?;

        // ---------------- controlled constraint-count stress ----------------
        // Each iteration adds one real quadratic constraint and one witness variable.
        let op_value = witness_or_zero(&self.witness, |w| w.op);
        for _ in 0..self.extra_constraints {
            let squared = FpVar::new_witness(cs.clone(), || Ok(op_value * op_value))?;
            (op.clone() * op.clone()).enforce_equal(&squared)?;
        }

        Ok(())
    }
}
