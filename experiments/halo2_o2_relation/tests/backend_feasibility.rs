use agent_iam_zkp::relation::{poseidon_hash_native, poseidon_parameters, Scalar};
use ark_ff::{BigInteger, PrimeField as ArkPrimeField};
use ff::PrimeField as MidnightPrimeField;
use halo2_o2_relation::{
    ark_to_midnight, midnight_to_ark, smoke_instances, FrozenPoseidonParams, SmokeCircuit,
    BLS12_381_FR_MODULUS_LE, MIDNIGHT_BACKEND_COMMIT,
};
use midnight_curves::{Bls12, Fq as MidnightFr};
use midnight_proofs::{
    circuit::Value,
    plonk::{create_proof, keygen_pk, keygen_vk_with_k, prepare},
    poly::{
        commitment::Guard,
        kzg::{params::ParamsKZG, KZGCommitmentScheme},
    },
    transcript::{Blake2b256, CircuitTranscript, Transcript},
};
use rand::{rngs::StdRng, SeedableRng};

#[test]
fn midnight_backend_pins_are_exact() {
    assert_eq!(
        MIDNIGHT_BACKEND_COMMIT,
        "4575056ad96a2e70321f0bd8577dea2cd8d8b2e3"
    );
    assert_eq!(
        Scalar::MODULUS.to_bytes_le(),
        BLS12_381_FR_MODULUS_LE.to_vec()
    );
}

#[test]
fn canonical_ark_midnight_field_roundtrip() {
    let mut cases: Vec<Scalar> = [0u64, 1, 2, 3, 5, 17, 23, 29]
        .into_iter()
        .map(Scalar::from)
        .collect();
    let mut modulus_minus_one = BLS12_381_FR_MODULUS_LE;
    modulus_minus_one[0] -= 1;
    cases.push(Scalar::from_le_bytes_mod_order(&modulus_minus_one));

    for ark in cases {
        let expected_bytes: [u8; 32] = ark.into_bigint().to_bytes_le().try_into().unwrap();
        let midnight = ark_to_midnight(ark);
        assert_eq!(midnight.to_repr(), expected_bytes);
        assert_eq!(midnight_to_ark(midnight), ark);
        assert_eq!(ark_to_midnight(midnight_to_ark(midnight)), midnight);
    }
}

#[test]
fn frozen_poseidon_ark_and_mds_convert_elementwise() {
    let frozen = poseidon_parameters();
    let adapted = FrozenPoseidonParams::from_frozen_source();
    assert_eq!(adapted.ark.len(), frozen.ark.len());
    assert_eq!(adapted.mds.len(), frozen.mds.len());
    for (row_a, row_f) in adapted.ark.iter().zip(frozen.ark.iter()) {
        assert_eq!(row_a.len(), row_f.len());
        for (a, f) in row_a.iter().zip(row_f.iter()) {
            assert_eq!(midnight_to_ark(*a), *f);
        }
    }
    for (row_a, row_f) in adapted.mds.iter().zip(frozen.mds.iter()) {
        assert_eq!(row_a.len(), row_f.len());
        for (a, f) in row_a.iter().zip(row_f.iter()) {
            assert_eq!(midnight_to_ark(*a), *f);
        }
    }
}

#[test]
fn native_midnight_poseidon_matches_frozen_arkworks_hash() {
    let params = FrozenPoseidonParams::from_frozen_source();
    let values: Vec<Scalar> = [1u64, 2, 3, 5, 17].into_iter().map(Scalar::from).collect();
    let expected = poseidon_hash_native(&values);
    let converted: Vec<MidnightFr> = values.into_iter().map(ark_to_midnight).collect();
    let got = params.hash(&converted);
    assert_eq!(midnight_to_ark(got), expected);
}

#[test]
fn bls12381_kzg_smoke_proof_and_verify() {
    let k = 4u32;
    let a = MidnightFr::from(2u64);
    let b = MidnightFr::from(3u64);
    let product = a * b;
    let circuit = SmokeCircuit {
        a: Value::known(a),
        b: Value::known(b),
        expected: product,
    };
    let public_values = smoke_instances(product);
    let instances: Vec<&[MidnightFr]> = vec![public_values.as_slice()];
    let mut rng = StdRng::seed_from_u64(0x4d49_444e_4947_4854);
    let params = ParamsKZG::<Bls12>::unsafe_setup(k, &mut rng);
    let vk = keygen_vk_with_k::<_, KZGCommitmentScheme<Bls12>, _>(&params, &circuit, k)
        .expect("keygen_vk");
    let pk = keygen_pk(vk, &circuit).expect("keygen_pk");

    let mut transcript = CircuitTranscript::<Blake2b256>::init();
    create_proof::<MidnightFr, KZGCommitmentScheme<Bls12>, _, _>(
        &params,
        &pk,
        &circuit,
        0,
        &instances,
        &mut transcript,
        &mut rng,
    )
    .expect("create_proof");
    let proof = transcript.finalize();
    assert!(!proof.is_empty());

    let mut transcript = CircuitTranscript::<Blake2b256>::init_from_bytes(&proof);
    prepare::<MidnightFr, KZGCommitmentScheme<Bls12>, _>(
        pk.get_vk(),
        &[],
        &instances,
        &mut transcript,
    )
    .expect("prepare")
    .verify(&params.verifier_params())
    .expect("verify");

    println!("MIDNIGHT_KZG_SMOKE=PASS");
    println!("MIDNIGHT_KZG_SMOKE_PROOF_BYTES={}", proof.len());
    println!(
        "MIDNIGHT_KZG_SMOKE_VK_BYTES={}",
        pk.get_vk()
            .to_bytes(midnight_proofs::utils::SerdeFormat::RawBytes)
            .len()
    );
    println!(
        "MIDNIGHT_KZG_SMOKE_PK_BYTES={}",
        pk.to_bytes(midnight_proofs::utils::SerdeFormat::RawBytes)
            .len()
    );
}
