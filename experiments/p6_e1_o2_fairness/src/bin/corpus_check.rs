//! Corpus equivalence check for the frozen V0–V7 vectors on both backends.
//!
//! For every vector and every backend this binary records seven cases:
//!   * the honest proof must be accepted;
//!   * tampering each of the five public inputs in turn must be rejected;
//!   * verifying the honest proof under a wrong verifying key must be rejected.
//!
//! One JSON line per case is written to `results/raw/corpus_check.jsonl`.

use agent_iam_zkp_ac1::ac1_relation::Scalar;
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ff::Field;
use halo2_o2_relation::{expected_public, public_inputs_midnight, O2Circuit};
use midnight_curves::{Bls12, Fq as MidnightFr};
use midnight_proofs::{
    plonk::{create_proof, keygen_pk, keygen_vk_with_k, prepare, VerifyingKey},
    poly::{
        commitment::Guard,
        kzg::{params::ParamsKZG, KZGCommitmentScheme},
    },
    transcript::{Blake2b256, CircuitTranscript, Transcript},
};
use p6_e1_o2_fairness::{
    output_dir, utc_compact_now, utc_now, vector_witness, JsonlOut, BACKEND_GROTH16, BACKEND_HALO2,
    HALO2_K, PUBLIC_INPUT_NAMES, RELATION_ID, SEED_GROTH16_SETUP, SEED_GROTH16_PROVE_BASE,
    SEED_GROTH16_WRONG_SETUP, SEED_HALO2_PROVE_BASE, SEED_HALO2_SRS, SEED_HALO2_SRS_WRONG,
    VECTOR_NAMES,
};
use rand::{rngs::StdRng, SeedableRng};

type Pcs = KZGCommitmentScheme<Bls12>;

fn corpus_row(
    run_id: &str,
    backend: &str,
    case_id: &str,
    vector: &str,
    check: &str,
    expected: bool,
    observed: Option<bool>,
    detail: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "corpus",
        "experiment_id": p6_e1_o2_fairness::EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": backend,
        "case_id": case_id,
        "vector": vector,
        "check": check,
        "timestamp_utc": utc_now(),
        "expected": expected,
        "observed": observed,
        "pass": observed == Some(expected),
        "detail": detail,
    })
}

fn halo2_verify(
    vk: &VerifyingKey<MidnightFr, Pcs>,
    params: &ParamsKZG<Bls12>,
    proof: &[u8],
    instances_owned: &[MidnightFr],
) -> bool {
    let instances: Vec<&[MidnightFr]> = vec![instances_owned];
    let mut transcript = CircuitTranscript::<Blake2b256>::init_from_bytes(proof);
    match prepare::<MidnightFr, Pcs, _>(vk, &[], &instances, &mut transcript) {
        Ok(guard) => guard.verify(&params.verifier_params()).is_ok(),
        Err(_) => false,
    }
}

fn main() {
    let out_dir = output_dir();
    std::fs::create_dir_all(&out_dir).expect("results/raw must be creatable");
    let run_id = format!("corpus-{}", utc_compact_now());
    let mut out = JsonlOut::create(out_dir.join("corpus_check.jsonl"))
        .expect("corpus_check.jsonl must be writable");
    println!("P6E1_RUN_ID={run_id}");

    // ---------------- Groth16 ----------------
    let mut rng = StdRng::seed_from_u64(SEED_GROTH16_SETUP);
    let groth16 = opt_identity_direct::setup(&mut rng).expect("Groth16 setup must succeed");
    let mut wrong_rng = StdRng::seed_from_u64(SEED_GROTH16_WRONG_SETUP);
    let groth16_wrong =
        opt_identity_direct::setup(&mut wrong_rng).expect("second Groth16 setup must succeed");

    let counts_public = opt_identity_direct::public_inputs_from_witness(&vector_witness("V0"));
    let (num_constraints, num_instance, num_witness) =
        opt_identity_direct::structural_counts(&counts_public);
    out.append(serde_json::json!({
        "kind": "corpus",
        "experiment_id": p6_e1_o2_fairness::EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": BACKEND_GROTH16,
        "case_id": "groth16/structural_counts",
        "vector": "V0",
        "check": "structural_counts",
        "timestamp_utc": utc_now(),
        "expected": null,
        "observed": null,
        "pass": true,
        "detail": {
            "num_constraints": num_constraints,
            "num_instance_variables": num_instance,
            "num_witness_variables": num_witness,
            "public_inputs": 5,
        },
    }))
    .expect("corpus row must be writable");

    for name in VECTOR_NAMES {
        let witness = vector_witness(name);
        let public = opt_identity_direct::public_inputs_from_witness(&witness);
        let public_vec = public.as_vec();
        let mut prove_rng = StdRng::seed_from_u64(SEED_GROTH16_PROVE_BASE + 7);
        let proof = match opt_identity_direct::prove(
            &groth16.pk,
            &public,
            &witness,
            &mut prove_rng,
        ) {
            Ok(proof) => proof,
            Err(err) => {
                out.append(corpus_row(
                    &run_id,
                    BACKEND_GROTH16,
                    &format!("groth16/{name}/valid"),
                    name,
                    "valid_proof_accepts",
                    true,
                    None,
                    serde_json::json!({"error": format!("prove failed: {err}")}),
                ))
                .expect("corpus row must be writable");
                continue;
            }
        };

        let observed = opt_identity_direct::verify_raw(&groth16.vk, &public_vec, &proof);
        out.append(corpus_row(
            &run_id,
            BACKEND_GROTH16,
            &format!("groth16/{name}/valid"),
            name,
            "valid_proof_accepts",
            true,
            Some(observed),
            serde_json::json!({"proof_bytes": opt_identity_direct::serialized_size(&proof)}),
        ))
        .expect("corpus row must be writable");

        for (index, input_name) in PUBLIC_INPUT_NAMES.iter().enumerate() {
            let mut tampered = public_vec.clone();
            tampered[index] = tampered[index] + Scalar::from(1u64);
            let tampered_observed =
                opt_identity_direct::verify_raw(&groth16.vk, &tampered, &proof);
            out.append(corpus_row(
                &run_id,
                BACKEND_GROTH16,
                &format!("groth16/{name}/tamper_{input_name}"),
                name,
                "tampered_public_input_rejects",
                false,
                Some(tampered_observed),
                serde_json::json!({"tampered_index": index, "tampered_input": input_name}),
            ))
            .expect("corpus row must be writable");
        }

        let wrong_vk_observed =
            opt_identity_direct::verify_raw(&groth16_wrong.vk, &public_vec, &proof);
        out.append(corpus_row(
            &run_id,
            BACKEND_GROTH16,
            &format!("groth16/{name}/wrong_vk"),
            name,
            "wrong_verifying_key_rejects",
            false,
            Some(wrong_vk_observed),
            serde_json::json!({"note": "second independent Groth16 setup"}),
        ))
        .expect("corpus row must be writable");
    }
    println!("P6E1_CORPUS_GROTH16_DONE");

    // ---------------- Halo2-derived ----------------
    let mut srs_rng = StdRng::seed_from_u64(SEED_HALO2_SRS);
    let params = ParamsKZG::<Bls12>::unsafe_setup(HALO2_K, &mut srs_rng);
    let mut srs_rng_wrong = StdRng::seed_from_u64(SEED_HALO2_SRS_WRONG);
    let wrong_params = ParamsKZG::<Bls12>::unsafe_setup(HALO2_K, &mut srs_rng_wrong);

    let v0_witness = vector_witness("V0");
    let v0_public = expected_public(&v0_witness);
    let shape = O2Circuit::setup_shape(v0_public);
    let vk = keygen_vk_with_k::<_, Pcs, _>(&params, &shape, HALO2_K).expect("halo2 keygen_vk");
    let pk = keygen_pk(vk.clone(), &shape).expect("halo2 keygen_pk");
    let wrong_vk = keygen_vk_with_k::<_, Pcs, _>(&wrong_params, &shape, HALO2_K)
        .expect("wrong halo2 keygen_vk");

    let mut shape_recorded = false;
    for name in VECTOR_NAMES {
        let witness = vector_witness(name);
        let public = expected_public(&witness);
        let instances_owned = public_inputs_midnight(&witness);
        let circuit = O2Circuit::new(witness, public);
        let instances: Vec<&[MidnightFr]> = vec![instances_owned.as_slice()];
        let mut prove_rng = StdRng::seed_from_u64(SEED_HALO2_PROVE_BASE + 7);
        let mut transcript = CircuitTranscript::<Blake2b256>::init();
        let proof_result = create_proof::<MidnightFr, Pcs, _, _>(
            &params,
            &pk,
            &circuit,
            0,
            &instances,
            &mut transcript,
            &mut prove_rng,
        );
        if let Err(err) = proof_result {
            out.append(corpus_row(
                &run_id,
                BACKEND_HALO2,
                &format!("halo2/{name}/valid"),
                name,
                "valid_proof_accepts",
                true,
                None,
                serde_json::json!({"error": format!("create_proof failed: {err:?}")}),
            ))
            .expect("corpus row must be writable");
            continue;
        }
        let proof = transcript.finalize();

        if !shape_recorded {
            out.append(serde_json::json!({
                "kind": "corpus",
                "experiment_id": p6_e1_o2_fairness::EXPERIMENT_ID,
                "relation_id": RELATION_ID,
                "run_id": run_id,
                "backend": BACKEND_HALO2,
                "case_id": "halo2/circuit_shape",
                "vector": "V0",
                "check": "circuit_shape",
                "timestamp_utc": utc_now(),
                "expected": null,
                "observed": null,
                "pass": true,
                "detail": {
                    "rows": circuit.rows(),
                    "advice_columns": 6,
                    "fixed_columns": 18,
                    "selectors": 6,
                    "k": HALO2_K,
                    "domain_size": 1u64 << HALO2_K,
                },
            }))
            .expect("corpus row must be writable");
            shape_recorded = true;
        }

        let observed = halo2_verify(&vk, &params, &proof, &instances_owned);
        out.append(corpus_row(
            &run_id,
            BACKEND_HALO2,
            &format!("halo2/{name}/valid"),
            name,
            "valid_proof_accepts",
            true,
            Some(observed),
            serde_json::json!({"proof_bytes": proof.len()}),
        ))
        .expect("corpus row must be writable");

        for (index, input_name) in PUBLIC_INPUT_NAMES.iter().enumerate() {
            let mut tampered = instances_owned.clone();
            tampered[index] += MidnightFr::ONE;
            let tampered_observed = halo2_verify(&vk, &params, &proof, &tampered);
            out.append(corpus_row(
                &run_id,
                BACKEND_HALO2,
                &format!("halo2/{name}/tamper_{input_name}"),
                name,
                "tampered_public_input_rejects",
                false,
                Some(tampered_observed),
                serde_json::json!({"tampered_index": index, "tampered_input": input_name}),
            ))
            .expect("corpus row must be writable");
        }

        let wrong_vk_observed = halo2_verify(&wrong_vk, &wrong_params, &proof, &instances_owned);
        out.append(corpus_row(
            &run_id,
            BACKEND_HALO2,
            &format!("halo2/{name}/wrong_vk"),
            name,
            "wrong_verifying_key_rejects",
            false,
            Some(wrong_vk_observed),
            serde_json::json!({"note": "vk generated from a second independent unsafe_setup SRS"}),
        ))
        .expect("corpus row must be writable");
    }

    println!("P6E1_CORPUS_HALO2_DONE");
}
