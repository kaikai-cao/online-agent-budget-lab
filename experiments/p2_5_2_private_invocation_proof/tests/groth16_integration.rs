use agent_iam_zkp::relation::Scalar;
use ark_bls12_381::Bls12_381;
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::Witness;

#[test]
fn groth16_setup_prove_verify_and_pi_tamper() {
    let witness = Witness::valid();
    let public = PublicInputs::from_witness(&witness);

    let mut rng = StdRng::seed_from_u64(0x5052_5000);
    let (pk, vk) = Groth16::<Bls12_381>::setup(Circuit::setup_shape(public), &mut rng)
        .expect("setup");

    let mut prove_rng = StdRng::seed_from_u64(0x5052_5001);
    let proof = Groth16::<Bls12_381>::prove(
        &pk,
        Circuit::new(public, witness.clone()),
        &mut prove_rng,
    )
    .expect("valid witness must prove");

    let pvk = prepare_verifying_key(&vk);
    assert!(matches!(
        Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public.as_vec(), &proof),
        Ok(true)
    ));

    // Each public input is bound: tampering any one must fail verification.
    for index in 0..public.as_vec().len() {
        let mut tampered = public.as_vec();
        tampered[index] += Scalar::from(1u64);
        assert!(
            !matches!(
                Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &tampered, &proof),
                Ok(true)
            ),
            "tampered public input {index} was accepted"
        );
    }

    // Serialization round-trip.
    let mut bytes = Vec::new();
    proof.serialize_compressed(&mut bytes).expect("serialize");
    let decoded = ark_groth16::Proof::<Bls12_381>::deserialize_compressed(&bytes[..])
        .expect("deserialize");
    assert!(matches!(
        Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public.as_vec(), &decoded),
        Ok(true)
    ));

    println!("proof_bytes={}", bytes.len());
}
