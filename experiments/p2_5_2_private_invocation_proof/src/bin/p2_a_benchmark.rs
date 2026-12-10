use agent_iam_zkp::relation::Scalar;
use ark_bls12_381::Bls12_381;
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::CanonicalSerialize;
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::Witness;
use std::time::Instant;

fn percentile(values: &mut [f64], p: f64) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((values.len() - 1) as f64 * p).round() as usize;
    values[idx]
}

fn main() {
    let witness = Witness::valid();
    let public = PublicInputs::from_witness(&witness);

    let cs = ConstraintSystem::<Scalar>::new_ref();
    Circuit::new(public, witness.clone())
        .generate_constraints(cs.clone())
        .expect("synthesis");
    println!("constraints={}", cs.num_constraints());
    println!("instance_variables={}", cs.num_instance_variables());
    println!("witness_variables={}", cs.num_witness_variables());

    let mut rng = StdRng::seed_from_u64(0x5052_5000);
    let setup_start = Instant::now();
    let (pk, vk) = Groth16::<Bls12_381>::setup(Circuit::setup_shape(public), &mut rng)
        .expect("setup");
    println!("setup_ms={:.3}", setup_start.elapsed().as_secs_f64() * 1000.0);
    let pvk = prepare_verifying_key(&vk);

    let mut prove_rng = StdRng::seed_from_u64(0x5052_5001);
    for _ in 0..3 {
        let _ = Groth16::<Bls12_381>::prove(
            &pk,
            Circuit::new(public, witness.clone()),
            &mut prove_rng,
        )
        .expect("warmup prove");
    }

    let mut prove_times = Vec::new();
    let mut verify_times = Vec::new();
    let mut proof_bytes = 0usize;
    for _ in 0..10 {
        let start = Instant::now();
        let proof = Groth16::<Bls12_381>::prove(
            &pk,
            Circuit::new(public, witness.clone()),
            &mut prove_rng,
        )
        .expect("prove");
        prove_times.push(start.elapsed().as_secs_f64() * 1000.0);

        let start = Instant::now();
        assert!(matches!(
            Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public.as_vec(), &proof),
            Ok(true)
        ));
        verify_times.push(start.elapsed().as_secs_f64() * 1000.0);

        let mut bytes = Vec::new();
        proof.serialize_compressed(&mut bytes).expect("serialize");
        proof_bytes = bytes.len();
    }

    let mut prove_p50 = prove_times.clone();
    let mut prove_p95 = prove_times;
    let mut verify_p50 = verify_times.clone();
    let mut verify_p95 = verify_times;
    println!("prove_p50_ms={:.3}", percentile(&mut prove_p50, 0.50));
    println!("prove_p95_ms={:.3}", percentile(&mut prove_p95, 0.95));
    println!("verify_p50_ms={:.3}", percentile(&mut verify_p50, 0.50));
    println!("verify_p95_ms={:.3}", percentile(&mut verify_p95, 0.95));
    println!("proof_bytes={proof_bytes}");
}
