use agent_iam_zkp_ac1::ac1_io::{prove, setup, verify_raw};
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;

#[test]
fn old_and_new_verifying_keys_cross_reject() {
    let mut new_setup_rng = StdRng::seed_from_u64(0x41433100);
    let new_artifacts = setup(&mut new_setup_rng).expect("new setup must succeed");
    let new_witness = valid_witness();
    let new_public = Ac1PublicInputs::from_witness(&new_witness);
    let mut new_prove_rng = StdRng::seed_from_u64(0x41439001);
    let new_proof = prove(
        &new_artifacts.pk,
        &new_public,
        &new_witness,
        &mut new_prove_rng,
    )
    .expect("new proof must succeed");

    let mut old_setup_rng = StdRng::seed_from_u64(0x505f3241);
    let old_witness = agent_iam_zkp::relation::valid_witness();
    let old_public = old_witness.public_inputs(agent_iam_zkp::relation::approval_id());
    let old_artifacts = agent_iam_zkp::prover::setup(&old_public, 0, &mut old_setup_rng)
        .expect("old setup must succeed");
    let mut old_prove_rng = StdRng::seed_from_u64(0x505f9000);
    let old_proof = agent_iam_zkp::prover::prove(
        &old_artifacts.pk,
        &old_public,
        &old_witness,
        0,
        &mut old_prove_rng,
    )
    .expect("old proof must succeed");

    assert!(
        !verify_raw(&old_artifacts.vk, &new_public.as_vec(), &new_proof),
        "old VK must reject AC-1 proof"
    );
    assert!(
        !verify_raw(&new_artifacts.vk, &old_public.as_vec(), &old_proof),
        "new VK must reject P2.1.1 proof"
    );
}
