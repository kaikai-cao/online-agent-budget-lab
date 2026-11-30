#![allow(dead_code)]

use agent_iam_zkp::prover::{prove, setup, SetupArtifacts};
use agent_iam_zkp::relation::{approval_id, PublicInputs, Scalar, Witness};
use agent_iam_zkp::verifier::InMemoryApprovalRegistry;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;

pub struct TestRig {
    pub artifacts: SetupArtifacts,
    pub public: PublicInputs,
    pub witness: Witness,
    pub registry: InMemoryApprovalRegistry,
}

pub fn new_rig() -> TestRig {
    let mut rng = StdRng::seed_from_u64(0x505f3241);
    let witness = agent_iam_zkp::relation::valid_witness();
    let public = witness.public_inputs(approval_id());
    let artifacts = setup(&public, 0, &mut rng).expect("setup must succeed");

    let mut registry = InMemoryApprovalRegistry::new();
    registry.insert(public.approval_id, public.approval_commit);

    TestRig {
        artifacts,
        public,
        witness,
        registry,
    }
}

pub fn prove_valid(rig: &TestRig) -> ark_groth16::Proof<ark_bls12_381::Bls12_381> {
    prove_with(rig, &rig.public, &rig.witness)
}

pub fn prove_with(
    rig: &TestRig,
    public: &PublicInputs,
    witness: &Witness,
) -> ark_groth16::Proof<ark_bls12_381::Bls12_381> {
    let mut rng = StdRng::seed_from_u64(0x505f3242);
    prove(&rig.artifacts.pk, public, witness, 0, &mut rng)
        .expect("Groth16 prover must return a proof even for an invalid assignment")
}

pub fn s(v: u64) -> Scalar {
    Scalar::from(v)
}
