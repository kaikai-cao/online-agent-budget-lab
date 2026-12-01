//! Optimization O2: absorb private identity fields directly into the approval
//! digest instead of first computing a separate identity_commit Poseidon.
//!
//! Public input names/order are unchanged. Identity fields remain private
//! witnesses and are still constrained through `ad` and public `approval_tag`.

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::{
    domain_fr, poseidon_hash_native, poseidon_parameters, Scalar, DOMAIN_APPROVAL,
    DOMAIN_APPROVAL_DIGEST, DOMAIN_ATTRIBUTE, DOMAIN_HOLDER, DOMAIN_NULLIFIER, DOMAIN_OPERATION,
    DOMAIN_REQUEST,
};
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use ark_bls12_381::Bls12_381;
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_crypto_primitives::sponge::constraints::CryptographicSpongeVar;
use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_groth16::{prepare_verifying_key, Groth16, Proof, ProvingKey, VerifyingKey};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use ark_serialize::CanonicalSerialize;
use ark_std::rand::{CryptoRng, RngCore};
use ark_std::One;

pub const RELATION_ID: &str = "p2-3-2-2-b-ac1-identity-direct-v1";

pub fn approval_digest_direct(w: &Ac1Witness) -> Scalar {
    let base = w.commitments();
    poseidon_hash_native(&[
        domain_fr(DOMAIN_APPROVAL_DIGEST),
        w.approval_digest_fr,
        w.member_id,
        w.group_id,
        w.tenant_id,
        w.provider_id,
        w.client_id,
        w.identity_blinding,
        base.attribute_commit,
        base.holder_commit,
        w.authorized_op,
        w.authorized_target,
        w.approval_nonce,
        Scalar::from(1u64),
        base.request_commit,
    ])
}

pub fn public_inputs_from_witness(w: &Ac1Witness) -> Ac1PublicInputs {
    let base = w.commitments();
    let ad = approval_digest_direct(w);
    let approval_tag = poseidon_hash_native(&[domain_fr(DOMAIN_APPROVAL), ad, w.rho_tag]);
    Ac1PublicInputs {
        approval_tag,
        request_commit: base.request_commit,
        policy_version: Scalar::from(1u64),
        op_digest: base.op_digest,
        nullifier: base.nullifier,
    }
}

#[derive(Clone)]
pub struct IdentityDirectCircuit {
    pub public: Ac1PublicInputs,
    pub witness: Option<Ac1Witness>,
}

impl IdentityDirectCircuit {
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

impl ConstraintSynthesizer<Scalar> for IdentityDirectCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();

        let approval_tag_pub = FpVar::new_input(cs.clone(), || Ok(self.public.approval_tag))?;
        let request_commit_pub = FpVar::new_input(cs.clone(), || Ok(self.public.request_commit))?;
        let policy_version = FpVar::new_input(cs.clone(), || Ok(self.public.policy_version))?;
        let op_digest_pub = FpVar::new_input(cs.clone(), || Ok(self.public.op_digest))?;
        let nullifier_pub = FpVar::new_input(cs.clone(), || Ok(self.public.nullifier))?;

        policy_version.enforce_equal(&FpVar::one())?;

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

        let reconstructed =
            bit0.clone() + bit1.clone() * Scalar::from(2u64) + bit2.clone() * Scalar::from(4u64);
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

        // O2: identity fields absorbed directly into `ad`.
        let ad = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_APPROVAL_DIGEST)),
                approval_digest_fr,
                member_id,
                group_id,
                tenant_id,
                provider_id,
                client_id,
                identity_blinding,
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

pub fn structural_counts(public: &Ac1PublicInputs) -> (usize, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    IdentityDirectCircuit::setup_shape(*public)
        .generate_constraints(cs.clone())
        .expect("identity-direct shape must build");
    (
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    )
}

pub fn is_satisfied(public: &Ac1PublicInputs, witness: &Ac1Witness) -> bool {
    let cs = ConstraintSystem::new_ref();
    if IdentityDirectCircuit::new(*public, witness.clone())
        .generate_constraints(cs.clone())
        .is_err()
    {
        return false;
    }
    cs.is_satisfied().unwrap_or(false)
}

pub struct Artifacts {
    pub pk: ProvingKey<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

pub fn setup<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Artifacts, SynthesisError> {
    let witness = agent_iam_zkp_ac1::ac1_witness::valid_witness();
    let public = public_inputs_from_witness(&witness);
    let (pk, vk) = Groth16::<Bls12_381>::setup(IdentityDirectCircuit::setup_shape(public), rng)?;
    Ok(Artifacts { pk, vk })
}

pub fn prove<R: RngCore + CryptoRng>(
    pk: &ProvingKey<Bls12_381>,
    public: &Ac1PublicInputs,
    witness: &Ac1Witness,
    rng: &mut R,
) -> Result<Proof<Bls12_381>, SynthesisError> {
    Groth16::<Bls12_381>::prove(
        pk,
        IdentityDirectCircuit::new(*public, witness.clone()),
        rng,
    )
}

pub fn verify_raw(
    vk: &VerifyingKey<Bls12_381>,
    public: &[Scalar],
    proof: &Proof<Bls12_381>,
) -> bool {
    let pvk = prepare_verifying_key(vk);
    matches!(
        Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, public, proof),
        Ok(true)
    )
}

pub fn serialized_size<T: CanonicalSerialize>(value: &T) -> usize {
    let mut bytes = Vec::new();
    value
        .serialize_with_mode(&mut bytes, ark_serialize::Compress::Yes)
        .expect("serialization must succeed");
    bytes.len()
}
