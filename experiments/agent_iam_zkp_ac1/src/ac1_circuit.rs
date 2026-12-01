//! R1CS circuit for the AC-1 relation.
//!
//! In-circuit relations:
//!   identity_commit = Poseidon(DOMAIN_IDENTITY, member, group, tenant,
//!                              provider, client, identity_blinding)
//!   attribute_commit = Poseidon(DOMAIN_ATTRIBUTE, clearance, attribute_blinding)
//!   holder_commit = Poseidon(DOMAIN_HOLDER, holder_secret, holder_blinding)
//!   request_commit = Poseidon(DOMAIN_REQUEST, request_ref, rho_req)
//!   ad = Poseidon(DOMAIN_APPROVAL_DIGEST, approval_digest_fr, identity_commit,
//!                 attribute_commit, holder_commit, authorized_op,
//!                 authorized_target, nonce, policy_version, request_commit)
//!   approval_tag = Poseidon(DOMAIN_APPROVAL, ad, rho_tag)
//!   op_digest = Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag)
//!   nullifier = Poseidon(DOMAIN_NULLIFIER, nonce, holder_secret)
//!
//! Not in-circuit: SHA-256 preimage checks for encoded strings, issuer
//! signatures, revocation, and Provider execution evidence.

use crate::ac1_public_inputs::Ac1PublicInputs;
use crate::ac1_relation::{
    domain_fr, poseidon_parameters, Scalar, DOMAIN_APPROVAL, DOMAIN_APPROVAL_DIGEST,
    DOMAIN_ATTRIBUTE, DOMAIN_HOLDER, DOMAIN_IDENTITY, DOMAIN_NULLIFIER, DOMAIN_OPERATION,
    DOMAIN_REQUEST,
};
use crate::ac1_witness::Ac1Witness;
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use ark_std::One;

#[derive(Clone)]
pub struct Ac1Circuit {
    pub public: Ac1PublicInputs,
    pub witness: Option<Ac1Witness>,
}

impl Ac1Circuit {
    pub fn new(public: Ac1PublicInputs, witness: Ac1Witness) -> Self {
        Self {
            public,
            witness: Some(witness),
        }
    }

    pub fn setup_shape(public: Ac1PublicInputs) -> Self {
        Self {
            public,
            witness: None,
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

fn witness_or_zero<F>(w: &Option<Ac1Witness>, f: F) -> Scalar
where
    F: FnOnce(&Ac1Witness) -> Scalar,
{
    w.as_ref().map(f).unwrap_or_else(|| Scalar::from(0u64))
}

impl ConstraintSynthesizer<Scalar> for Ac1Circuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();

        // Fixed public input order.
        let approval_tag_pub = FpVar::new_input(cs.clone(), || Ok(self.public.approval_tag))?;
        let request_commit_pub = FpVar::new_input(cs.clone(), || Ok(self.public.request_commit))?;
        let policy_version = FpVar::new_input(cs.clone(), || Ok(self.public.policy_version))?;
        let op_digest_pub = FpVar::new_input(cs.clone(), || Ok(self.public.op_digest))?;
        let nullifier_pub = FpVar::new_input(cs.clone(), || Ok(self.public.nullifier))?;
        debug_assert_eq!(crate::ac1_public_inputs::PUBLIC_INPUT_NAMES.len(), 5);

        // v1 relation supports exactly one policy version.
        policy_version.enforce_equal(&FpVar::one())?;

        // Private identity fields.
        let member_id = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.member_id))
        })?;
        let group_id = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.group_id))
        })?;
        let tenant_id = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.tenant_id))
        })?;
        let provider_id = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.provider_id))
        })?;
        let client_id = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.client_id))
        })?;
        let identity_blinding = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.identity_blinding))
        })?;

        // Private attribute witness and bit decomposition.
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

        // Approval scope and holder witness.
        let authorized_op = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.authorized_op))
        })?;
        let authorized_target = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.authorized_target))
        })?;
        let approval_digest_fr = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.approval_digest_fr))
        })?;
        let nonce = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.approval_nonce))
        })?;
        let holder_secret = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.holder_secret))
        })?;
        let holder_blinding = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.holder_blinding))
        })?;

        // Request/presentation witness.
        let request_ref = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.request_ref))
        })?;
        let rho_req = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.rho_req))
        })?;
        let rho_tag = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.rho_tag))
        })?;
        let anchor_tag = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.anchor_tag))
        })?;
        let op = FpVar::new_witness(cs.clone(), || Ok(witness_or_zero(&self.witness, |w| w.op)))?;
        let target = FpVar::new_witness(cs.clone(), || {
            Ok(witness_or_zero(&self.witness, |w| w.target))
        })?;

        // Policy: clearance in {3,4,5}.
        let reconstructed =
            bit0.clone() + bit1.clone() * Scalar::from(2u64) + bit2.clone() * Scalar::from(4u64);
        reconstructed.enforce_equal(&clearance)?;
        let not_bit1 = FpVar::<Scalar>::one() - bit1.clone();
        let not_bit2 = FpVar::<Scalar>::one() - bit2.clone();
        let case_3 = not_bit2 * bit1.clone() * bit0;
        let case_4_5 = bit2 * not_bit1;
        (case_3 + case_4_5).enforce_equal(&FpVar::<Scalar>::one())?;

        // Operation/target domain and scope coverage.
        let op_minus_1 = op.clone() - Scalar::from(1u64);
        let op_minus_2 = op.clone() - Scalar::from(2u64);
        (op_minus_1 * op_minus_2).enforce_equal(&FpVar::<Scalar>::zero())?;
        let t_minus_1 = target.clone() - Scalar::from(1u64);
        let t_minus_2 = target.clone() - Scalar::from(2u64);
        let t_minus_3 = target.clone() - Scalar::from(3u64);
        (t_minus_1 * t_minus_2 * t_minus_3).enforce_equal(&FpVar::<Scalar>::zero())?;
        op.enforce_equal(&authorized_op)?;
        target.enforce_equal(&authorized_target)?;

        // Identity, attribute and holder commitments. Identity fields are used
        // here, not merely carried in the witness struct.
        let identity_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_IDENTITY)),
                member_id,
                group_id,
                tenant_id,
                provider_id,
                client_id,
                identity_blinding,
            ],
        )?;
        let attribute_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_ATTRIBUTE)),
                clearance,
                attribute_blinding,
            ],
        )?;
        let holder_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_HOLDER)),
                holder_secret.clone(),
                holder_blinding,
            ],
        )?;
        let request_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_REQUEST)),
                request_ref,
                rho_req,
            ],
        )?;
        request_commit.enforce_equal(&request_commit_pub)?;

        // Approval digest commitment `ad`: folds identity/attribute/holder
        // commitments, approval scope, nonce, policy and request commitment.
        let ad = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_APPROVAL_DIGEST)),
                approval_digest_fr,
                identity_commit,
                attribute_commit,
                holder_commit,
                authorized_op,
                authorized_target,
                nonce.clone(),
                policy_version,
                request_commit.clone(),
            ],
        )?;
        let approval_tag_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[FpVar::constant(domain_fr(DOMAIN_APPROVAL)), ad, rho_tag],
        )?;
        approval_tag_calc.enforce_equal(&approval_tag_pub)?;

        let op_digest_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_OPERATION)),
                op,
                target,
                request_commit,
                anchor_tag,
            ],
        )?;
        op_digest_calc.enforce_equal(&op_digest_pub)?;

        let nullifier_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_NULLIFIER)),
                nonce,
                holder_secret,
            ],
        )?;
        nullifier_calc.enforce_equal(&nullifier_pub)?;

        Ok(())
    }
}

/// Native R1CS satisfaction check. Used only for test classification; it is
/// never used by the verifier and never substitutes for a Groth16 proof.
pub fn is_satisfied(public: &Ac1PublicInputs, witness: Option<&Ac1Witness>) -> bool {
    let cs = ConstraintSystem::new_ref();
    let circuit = match witness {
        Some(w) => Ac1Circuit::new(*public, w.clone()),
        None => Ac1Circuit::setup_shape(*public),
    };
    if circuit.generate_constraints(cs.clone()).is_err() {
        return false;
    }
    cs.is_satisfied().unwrap_or(false)
}

pub fn structural_counts(public: &Ac1PublicInputs) -> (usize, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    let circuit = Ac1Circuit::setup_shape(*public);
    circuit
        .generate_constraints(cs.clone())
        .expect("AC-1 shape must build");
    (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    )
}
