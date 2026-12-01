use agent_iam_zkp_ac1::ac1_circuit::is_satisfied;
use agent_iam_zkp_ac1::ac1_io::{cryptographic_verify, prove, setup};
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;

fn s(v: u64) -> agent_iam_zkp_ac1::ac1_relation::Scalar {
    agent_iam_zkp_ac1::ac1_relation::Scalar::from(v)
}

#[test]
fn randomization_outputs_change_and_nullifier_stays_stable() {
    let mut rng = StdRng::seed_from_u64(0x41433100);
    let artifacts = setup(&mut rng).expect("setup must succeed");
    let base = valid_witness();
    let base_public = Ac1PublicInputs::from_witness(&base);
    let base_c = base.commitments();

    let mut identity_variant = base.clone();
    identity_variant.identity_blinding += s(1);
    let id_public = Ac1PublicInputs::from_witness(&identity_variant);
    let id_c = identity_variant.commitments();
    assert_ne!(id_c.identity_commit, base_c.identity_commit);
    assert_ne!(id_public.approval_tag, base_public.approval_tag);
    assert_eq!(id_public.request_commit, base_public.request_commit);
    assert_eq!(id_public.op_digest, base_public.op_digest);
    assert_eq!(id_public.nullifier, base_public.nullifier);

    let mut tag_variant = base.clone();
    tag_variant.rho_tag += s(1);
    let tag_public = Ac1PublicInputs::from_witness(&tag_variant);
    let tag_c = tag_variant.commitments();
    assert_ne!(tag_public.approval_tag, base_public.approval_tag);
    assert_eq!(tag_c.identity_commit, base_c.identity_commit);
    assert_eq!(tag_public.request_commit, base_public.request_commit);
    assert_eq!(tag_public.op_digest, base_public.op_digest);
    assert_eq!(tag_public.nullifier, base_public.nullifier);

    let mut request_variant = base.clone();
    request_variant.rho_req += s(1);
    let req_public = Ac1PublicInputs::from_witness(&request_variant);
    let req_c = request_variant.commitments();
    assert_ne!(req_public.request_commit, base_public.request_commit);
    assert_ne!(req_public.approval_tag, base_public.approval_tag);
    assert_ne!(req_public.op_digest, base_public.op_digest);
    assert_eq!(req_c.identity_commit, base_c.identity_commit);
    assert_eq!(req_public.nullifier, base_public.nullifier);

    for (label, witness, public) in [
        ("identity_blinding", &identity_variant, &id_public),
        ("rho_tag", &tag_variant, &tag_public),
        ("rho_req", &request_variant, &req_public),
    ] {
        assert!(
            is_satisfied(public, Some(witness)),
            "{label}: R1CS must be satisfied"
        );
        let mut prove_rng = StdRng::seed_from_u64(0x41439000 + label.len() as u64);
        let proof = prove(&artifacts.pk, public, witness, &mut prove_rng)
            .expect("{label}: proof must be generated");
        assert!(
            cryptographic_verify(&artifacts.vk, public, &proof).is_ok(),
            "{label}: verifier must accept"
        );
        println!("RANDOMIZATION {label}: proof_accepted=true");
    }

    println!("NULLIFIER_STABILITY identity_blinding=true rho_tag=true rho_req=true");
}
