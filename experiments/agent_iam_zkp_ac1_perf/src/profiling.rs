//! Real Arkworks constraint-system ablation for the frozen A-stage relation.
//!
//! `AblationCircuit { modules: k }` generates the first k logical modules of
//! AC-1 in exactly the same order as the A-stage circuit. Skipped Poseidon
//! outputs are allocated as witness variables so later modules keep the same
//! input shape. Marginal differences are therefore exact prefix ablations,
//! not averages per Poseidon call.

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::{
    domain_fr, poseidon_parameters, Scalar, DOMAIN_APPROVAL, DOMAIN_APPROVAL_DIGEST,
    DOMAIN_ATTRIBUTE, DOMAIN_HOLDER, DOMAIN_IDENTITY, DOMAIN_NULLIFIER, DOMAIN_OPERATION,
    DOMAIN_REQUEST,
};
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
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

pub const MODULE_NAMES: [&str; 9] = [
    "policy_constraints",
    "identity_commitment",
    "attribute_commitment",
    "holder_commitment",
    "request_commitment",
    "approval_digest",
    "approval_tag",
    "operation_digest",
    "nullifier",
];

/// Poseidon input arities in A-stage order, including the domain element.
pub const POSEIDON_INPUT_COUNTS: [(&str, usize); 8] = [
    ("identity_commitment", 7),
    ("attribute_commitment", 3),
    ("holder_commitment", 3),
    ("request_commitment", 3),
    ("approval_digest", 10),
    ("approval_tag", 3),
    ("operation_digest", 5),
    ("nullifier", 3),
];

#[derive(Clone)]
pub struct AblationCircuit {
    /// Prefix length: 0 = no constraints, 9 = full A-stage relation.
    pub modules: usize,
    pub public: Ac1PublicInputs,
    pub witness: Option<Ac1Witness>,
}

impl AblationCircuit {
    pub fn new(modules: usize, public: Ac1PublicInputs, witness: Option<Ac1Witness>) -> Self {
        assert!(modules <= MODULE_NAMES.len());
        Self {
            modules,
            public,
            witness,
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

impl ConstraintSynthesizer<Scalar> for AblationCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();

        let approval_tag_pub = FpVar::new_input(cs.clone(), || Ok(self.public.approval_tag))?;
        let request_commit_pub = FpVar::new_input(cs.clone(), || Ok(self.public.request_commit))?;
        let policy_version = FpVar::new_input(cs.clone(), || Ok(self.public.policy_version))?;
        let op_digest_pub = FpVar::new_input(cs.clone(), || Ok(self.public.op_digest))?;
        let nullifier_pub = FpVar::new_input(cs.clone(), || Ok(self.public.nullifier))?;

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

        // Module 1: policy constraints.
        if self.modules >= 1 {
            policy_version.enforce_equal(&FpVar::one())?;
            let reconstructed = bit0.clone()
                + bit1.clone() * Scalar::from(2u64)
                + bit2.clone() * Scalar::from(4u64);
            reconstructed.enforce_equal(&clearance)?;
            let not_bit1 = FpVar::<Scalar>::one() - bit1.clone();
            let not_bit2 = FpVar::<Scalar>::one() - bit2.clone();
            let case_3 = not_bit2 * bit1.clone() * bit0;
            let case_4_5 = bit2 * not_bit1;
            (case_3 + case_4_5).enforce_equal(&FpVar::<Scalar>::one())?;

            let op_minus_1 = op.clone() - Scalar::from(1u64);
            let op_minus_2 = op.clone() - Scalar::from(2u64);
            (op_minus_1 * op_minus_2).enforce_equal(&FpVar::<Scalar>::zero())?;
            let t_minus_1 = target.clone() - Scalar::from(1u64);
            let t_minus_2 = target.clone() - Scalar::from(2u64);
            let t_minus_3 = target.clone() - Scalar::from(3u64);
            (t_minus_1 * t_minus_2 * t_minus_3).enforce_equal(&FpVar::<Scalar>::zero())?;
            op.enforce_equal(&authorized_op)?;
            target.enforce_equal(&authorized_target)?;
        }

        // Module 2: identity commitment.
        let identity_commit = if self.modules >= 2 {
            poseidon_hash_var(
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
            )?
        } else {
            FpVar::new_witness(cs.clone(), || {
                Ok(witness_or_zero(&self.witness, |w| {
                    w.commitments().identity_commit
                }))
            })?
        };

        // Module 3: attribute commitment.
        let attribute_commit = if self.modules >= 3 {
            poseidon_hash_var(
                cs.clone(),
                &params,
                &[
                    FpVar::constant(domain_fr(DOMAIN_ATTRIBUTE)),
                    clearance,
                    attribute_blinding,
                ],
            )?
        } else {
            FpVar::new_witness(cs.clone(), || {
                Ok(witness_or_zero(&self.witness, |w| {
                    w.commitments().attribute_commit
                }))
            })?
        };

        // Module 4: holder commitment.
        let holder_commit = if self.modules >= 4 {
            poseidon_hash_var(
                cs.clone(),
                &params,
                &[
                    FpVar::constant(domain_fr(DOMAIN_HOLDER)),
                    holder_secret.clone(),
                    holder_blinding,
                ],
            )?
        } else {
            FpVar::new_witness(cs.clone(), || {
                Ok(witness_or_zero(&self.witness, |w| {
                    w.commitments().holder_commit
                }))
            })?
        };

        // Module 5: request commitment and public equality.
        let request_commit = if self.modules >= 5 {
            let calc = poseidon_hash_var(
                cs.clone(),
                &params,
                &[
                    FpVar::constant(domain_fr(DOMAIN_REQUEST)),
                    request_ref,
                    rho_req,
                ],
            )?;
            calc.enforce_equal(&request_commit_pub)?;
            calc
        } else {
            FpVar::new_witness(cs.clone(), || {
                Ok(witness_or_zero(&self.witness, |w| {
                    w.commitments().request_commit
                }))
            })?
        };

        // Module 6: approval digest commitment.
        let ad = if self.modules >= 6 {
            poseidon_hash_var(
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
            )?
        } else {
            FpVar::new_witness(cs.clone(), || {
                Ok(witness_or_zero(&self.witness, |w| w.commitments().ad))
            })?
        };

        // Module 7: approval tag and public equality.
        if self.modules >= 7 {
            let calc = poseidon_hash_var(
                cs.clone(),
                &params,
                &[FpVar::constant(domain_fr(DOMAIN_APPROVAL)), ad, rho_tag],
            )?;
            calc.enforce_equal(&approval_tag_pub)?;
        }

        // Module 8: operation digest and public equality.
        if self.modules >= 8 {
            let calc = poseidon_hash_var(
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
            calc.enforce_equal(&op_digest_pub)?;
        }

        // Module 9: nullifier and public equality.
        if self.modules >= 9 {
            let calc = poseidon_hash_var(
                cs.clone(),
                &params,
                &[
                    FpVar::constant(domain_fr(DOMAIN_NULLIFIER)),
                    nonce,
                    holder_secret,
                ],
            )?;
            calc.enforce_equal(&nullifier_pub)?;
        }

        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct ProfileRow {
    pub module: &'static str,
    pub marginal_constraints: usize,
    pub cumulative_constraints: usize,
    pub poseidon_inputs: Option<usize>,
}

pub fn prefix_counts(public: &Ac1PublicInputs) -> Vec<usize> {
    (0..=MODULE_NAMES.len())
        .map(|k| {
            let cs = ConstraintSystem::new_ref();
            let circuit = AblationCircuit::new(k, *public, None);
            circuit
                .generate_constraints(cs.clone())
                .expect("ablation circuit must build");
            cs.num_constraints()
        })
        .collect()
}

pub fn profile(public: &Ac1PublicInputs) -> Vec<ProfileRow> {
    let counts = prefix_counts(public);
    let mut rows = Vec::new();

    // `prefix_counts(0)` is not zero because Boolean witness allocation already
    // contributes constraints before the first named logical module. Record it
    // explicitly so the marginal column sums to the full A-stage constraint
    // count without an unexplained remainder.
    if counts[0] > 0 {
        rows.push(ProfileRow {
            module: "baseline_allocation",
            marginal_constraints: counts[0],
            cumulative_constraints: counts[0],
            poseidon_inputs: None,
        });
    }

    rows.extend(MODULE_NAMES.iter().enumerate().map(|(idx, name)| {
        let poseidon_inputs = if idx == 0 {
            None
        } else {
            Some(POSEIDON_INPUT_COUNTS[idx - 1].1)
        };
        ProfileRow {
            module: name,
            marginal_constraints: counts[idx + 1] - counts[idx],
            cumulative_constraints: counts[idx + 1],
            poseidon_inputs,
        }
    }));
    rows
}
