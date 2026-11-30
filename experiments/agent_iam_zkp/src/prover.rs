//! Prover-side API. Uses real Arkworks Groth16 setup and proving.

use crate::circuit::AuthorizationCircuit;
use crate::relation::{approval_id, PublicInputs, Witness};
use ark_bls12_381::Bls12_381;
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::SynthesisError;
use ark_std::rand::{CryptoRng, RngCore};

pub struct SetupArtifacts {
    pub pk: ProvingKey<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

pub fn setup<R: RngCore + CryptoRng>(
    public: &PublicInputs,
    extra_constraints: usize,
    rng: &mut R,
) -> Result<SetupArtifacts, SynthesisError> {
    let circuit = AuthorizationCircuit::setup_shape(public.clone(), extra_constraints);
    let (pk, vk) = Groth16::<Bls12_381>::setup(circuit, rng)?;
    Ok(SetupArtifacts { pk, vk })
}

pub fn prove<R: RngCore + CryptoRng>(
    pk: &ProvingKey<Bls12_381>,
    public: &PublicInputs,
    witness: &Witness,
    extra_constraints: usize,
    rng: &mut R,
) -> Result<Proof<Bls12_381>, SynthesisError> {
    let circuit = AuthorizationCircuit::new(public.clone(), witness.clone(), extra_constraints);
    Groth16::<Bls12_381>::prove(pk, circuit, rng)
}

/// Native check used only to confirm that a test witness is in the relation.
/// It is never used by the verifier and never substitutes for Groth16 proof.
pub fn witness_is_satisfied(public: &PublicInputs, witness: &Witness) -> bool {
    witness.public_inputs(approval_id()).as_vec() == public.as_vec()
}
