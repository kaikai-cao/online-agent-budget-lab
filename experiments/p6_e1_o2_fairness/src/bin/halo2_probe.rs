//! Halo2-derived (Midnight Proofs) probe for the frozen O2 relation.
//!
//! Protocol: `protocol/EXPERIMENT_PROTOCOL.md`.
//! - SRS `unsafe_setup(K=14)`, `keygen_vk`, `keygen_pk` happen once, outside
//!   every timer, and the SRS params object is kept alive for verification;
//! - 3 untimed warm-up iterations;
//! - 30 formal iterations, each producing one `verify_from_bytes_ns`, one
//!   duplicate `verify_core_ns`, one `prove_total_ns` and one `synthesis_ns`
//!   sample;
//! - failures are recorded as rows, never dropped and never retried.

use halo2_o2_relation::{public_inputs_midnight, O2Circuit};
use midnight_curves::{Bls12, Fq as MidnightFr};
use midnight_proofs::{
    plonk::{create_proof, keygen_pk, keygen_vk_with_k, prepare},
    poly::{
        commitment::Guard,
        kzg::{params::ParamsKZG, KZGCommitmentScheme},
    },
    transcript::{Blake2b256, CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use p6_e1_o2_fairness::{
    order_for_iteration, output_dir, utc_compact_now, utc_now, JsonlOut, BACKEND_HALO2,
    BOUNDARY_H_PROVE, BOUNDARY_H_SETUP, BOUNDARY_H_SRS_SETUP, BOUNDARY_H_SYNTHESIS,
    BOUNDARY_H_VERIFY_CORE, BOUNDARY_H_VERIFY_FROM_BYTES, COHORT_SEPARATE, FORMAL_ITERATIONS,
    HALO2_K, METRIC_PROVE_TOTAL, METRIC_SETUP, METRIC_SRS_SETUP, METRIC_SYNTHESIS,
    METRIC_VERIFY_CORE, METRIC_VERIFY_FROM_BYTES, RELATION_ID, SEED_HALO2_PROVE_BASE,
    SEED_HALO2_SRS, WARMUP_ITERATIONS,
};
use rand::{rngs::StdRng, SeedableRng};
use std::time::Instant;

// This binary is the `separate_process` cohort: one process per backend, kept as
// a supplementary consistency check. The formal statistics come from
// `src/bin/interleaved_probe.rs` (cohort `interleaved`).
fn sample_row(
    run_id: &str,
    backend: &str,
    metric: &str,
    iteration: u64,
    value_ns: Option<u64>,
    success: bool,
    error: Option<&str>,
    boundary: &str,
) -> serde_json::Value {
    p6_e1_o2_fairness::sample_row(
        run_id,
        backend,
        metric,
        iteration,
        COHORT_SEPARATE,
        None,
        value_ns,
        success,
        error,
        boundary,
    )
}

fn one_shot_row(
    run_id: &str,
    backend: &str,
    metric: &str,
    value_ns: Option<u64>,
    success: bool,
    error: Option<&str>,
    boundary: &str,
) -> serde_json::Value {
    p6_e1_o2_fairness::one_shot_row(
        run_id, backend, metric, COHORT_SEPARATE, value_ns, success, error, boundary,
    )
}

fn artifact_row(
    run_id: &str,
    backend: &str,
    artifact: &str,
    value: serde_json::Value,
    unit: &str,
    note: &str,
) -> serde_json::Value {
    p6_e1_o2_fairness::artifact_row(
        run_id,
        backend,
        COHORT_SEPARATE,
        artifact,
        value,
        unit,
        note,
    )
}

type Pcs = KZGCommitmentScheme<Bls12>;

fn verify_from_bytes(
    vk: &midnight_proofs::plonk::VerifyingKey<MidnightFr, Pcs>,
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
    let run_id = format!("{}-{}", BACKEND_HALO2, utc_compact_now());
    println!("P6E1_RUN_ID={run_id}");

    let mut samples = JsonlOut::create(out_dir.join("samples_halo2.jsonl"))
        .expect("samples_halo2.jsonl must be writable");
    let mut warmups = JsonlOut::create(out_dir.join("warmup_halo2.jsonl"))
        .expect("warmup_halo2.jsonl must be writable");
    let mut one_shots = JsonlOut::create(out_dir.join("setup_halo2.jsonl"))
        .expect("setup_halo2.jsonl must be writable");
    let mut artifacts = JsonlOut::create(out_dir.join("artifacts_halo2.jsonl"))
        .expect("artifacts_halo2.jsonl must be writable");

    let witness = p6_e1_o2_fairness::vector_witness("V0");
    let public = halo2_o2_relation::expected_public(&witness);
    let instances_owned = public_inputs_midnight(&witness);

    // ---- preparation: SRS, then vk/pk. All outside every timer. ---------
    let mut srs_rng = StdRng::seed_from_u64(SEED_HALO2_SRS);
    let started = Instant::now();
    let params = ParamsKZG::<Bls12>::unsafe_setup(HALO2_K, &mut srs_rng);
    let srs_ns = started.elapsed().as_nanos() as u64;
    one_shots
        .append(one_shot_row(
            &run_id,
            BACKEND_HALO2,
            METRIC_SRS_SETUP,
            Some(srs_ns),
            true,
            None,
            BOUNDARY_H_SRS_SETUP,
        ))
        .expect("srs row must be writable");
    println!("P6E1_HALO2_SRS_SETUP_NS={srs_ns}");

    let mut srs_bytes = Vec::new();
    params
        .write(&mut srs_bytes, SerdeFormat::RawBytes)
        .expect("SRS must serialize");
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_HALO2,
            "srs_params",
            serde_json::json!(srs_bytes.len()),
            "bytes",
            "ParamsKZG<Bls12>::write(SerdeFormat::RawBytes)",
        ))
        .expect("artifact row must be writable");

    let shape = O2Circuit::setup_shape(public.clone());
    let started = Instant::now();
    let vk_result = keygen_vk_with_k::<_, Pcs, _>(&params, &shape, HALO2_K);
    let vk = match vk_result {
        Ok(vk) => vk,
        Err(err) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_HALO2,
                    METRIC_SETUP,
                    None,
                    false,
                    Some(&format!("keygen_vk_with_k failed: {err:?}")),
                    BOUNDARY_H_SETUP,
                ))
                .expect("setup row must be writable");
            eprintln!("P6E1_HALO2_KEYGEN_VK_FAILED={err:?}");
            std::process::exit(2);
        }
    };
    let pk_result = keygen_pk(vk.clone(), &shape);
    let setup_ns = started.elapsed().as_nanos() as u64;
    let pk = match pk_result {
        Ok(pk) => pk,
        Err(err) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_HALO2,
                    METRIC_SETUP,
                    Some(setup_ns),
                    false,
                    Some(&format!("keygen_pk failed after vk succeeded: {err:?}")),
                    BOUNDARY_H_SETUP,
                ))
                .expect("setup row must be writable");
            eprintln!("P6E1_HALO2_KEYGEN_PK_FAILED={err:?}");
            std::process::exit(2);
        }
    };
    one_shots
        .append(one_shot_row(
            &run_id,
            BACKEND_HALO2,
            METRIC_SETUP,
            Some(setup_ns),
            true,
            None,
            BOUNDARY_H_SETUP,
        ))
        .expect("setup row must be writable");
    println!("P6E1_HALO2_SETUP_NS={setup_ns}");

    let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes).len();
    let pk_bytes = pk.to_bytes(SerdeFormat::RawBytes).len();
    for (name, bytes, note) in [
        ("verifying_key", vk_bytes, "VerifyingKey::to_bytes(SerdeFormat::RawBytes)"),
        ("proving_key", pk_bytes, "ProvingKey::to_bytes(SerdeFormat::RawBytes)"),
    ] {
        artifacts
            .append(artifact_row(
                &run_id,
                BACKEND_HALO2,
                name,
                serde_json::json!(bytes),
                "bytes",
                note,
            ))
            .expect("artifact row must be writable");
    }

    // ---- warm-up: 3 untimed iterations ----------------------------------
    for i in 1..=WARMUP_ITERATIONS {
        let circuit = O2Circuit::new(witness.clone(), public);
        let instances: Vec<&[MidnightFr]> = vec![instances_owned.as_slice()];
        let mut prover_rng = StdRng::seed_from_u64(SEED_HALO2_PROVE_BASE + i);
        let mut transcript = CircuitTranscript::<Blake2b256>::init();
        create_proof::<MidnightFr, Pcs, _, _>(
            &params,
            &pk,
            &circuit,
            0,
            &instances,
            &mut transcript,
            &mut prover_rng,
        )
        .expect("warm-up proof must succeed");
        let proof = transcript.finalize();
        let ok = verify_from_bytes(&vk, &params, &proof, &instances_owned);
        warmups
            .append(serde_json::json!({
                "kind": "warmup",
                "relation_id": RELATION_ID,
                "run_id": run_id,
                "backend": BACKEND_HALO2,
                "cohort": COHORT_SEPARATE,
                "position_in_iteration": serde_json::Value::Null,
                "iteration": i,
                "order": order_for_iteration(i),
                "timestamp_utc": utc_now(),
                "value_ns": serde_json::Value::Null,
                "success": ok,
                "note": "untimed warm-up; no duration recorded by design",
            }))
            .expect("warm-up row must be writable");
        assert!(ok, "warm-up proof {i} must verify");
    }
    println!("P6E1_HALO2_WARMUP={WARMUP_ITERATIONS}");

    // ---- formal iterations ----------------------------------------------
    let mut proof_bytes_artifact_written = false;
    let mut rows_recorded = false;
    for i in 1..=FORMAL_ITERATIONS {
        let circuit = O2Circuit::new(witness.clone(), public);
        let instances: Vec<&[MidnightFr]> = vec![instances_owned.as_slice()];
        let mut prover_rng = StdRng::seed_from_u64(SEED_HALO2_PROVE_BASE + 1000 + i);
        let mut transcript = CircuitTranscript::<Blake2b256>::init();

        let started = Instant::now();
        let prove_result = create_proof::<MidnightFr, Pcs, _, _>(
            &params,
            &pk,
            &circuit,
            0,
            &instances,
            &mut transcript,
            &mut prover_rng,
        );
        let prove_ns = started.elapsed().as_nanos() as u64;
        let synthesis_ns = circuit.synthesis_ns();

        match &prove_result {
            Ok(()) => {
                samples
                    .append(sample_row(
                        &run_id,
                        BACKEND_HALO2,
                        METRIC_PROVE_TOTAL,
                        i,
                        Some(prove_ns),
                        true,
                        None,
                        BOUNDARY_H_PROVE,
                    ))
                    .expect("prove row must be writable");
                samples
                    .append(sample_row(
                        &run_id,
                        BACKEND_HALO2,
                        METRIC_SYNTHESIS,
                        i,
                        Some(synthesis_ns),
                        true,
                        None,
                        BOUNDARY_H_SYNTHESIS,
                    ))
                    .expect("synthesis row must be writable");
            }
            Err(err) => {
                samples
                    .append(sample_row(
                        &run_id,
                        BACKEND_HALO2,
                        METRIC_PROVE_TOTAL,
                        i,
                        Some(prove_ns),
                        false,
                        Some(&format!("create_proof returned an error: {err:?}")),
                        BOUNDARY_H_PROVE,
                    ))
                    .expect("prove row must be writable");
                samples
                    .append(sample_row(
                        &run_id,
                        BACKEND_HALO2,
                        METRIC_SYNTHESIS,
                        i,
                        None,
                        false,
                        Some(
                            "not recorded: create_proof failed, so the circuit's synthesis counter was not finalised",
                        ),
                        BOUNDARY_H_SYNTHESIS,
                    ))
                    .expect("synthesis row must be writable");
                for metric in [METRIC_VERIFY_FROM_BYTES, METRIC_VERIFY_CORE] {
                    samples
                        .append(sample_row(
                            &run_id,
                            BACKEND_HALO2,
                            metric,
                            i,
                            None,
                            false,
                            Some(
                                "not attempted: create_proof failed in this iteration, so there was no proof to verify",
                            ),
                            if metric == METRIC_VERIFY_FROM_BYTES {
                                BOUNDARY_H_VERIFY_FROM_BYTES
                            } else {
                                BOUNDARY_H_VERIFY_CORE
                            },
                        ))
                        .expect("verify row must be writable");
                }
                continue;
            }
        }

        let proof = transcript.finalize();
        if !proof_bytes_artifact_written {
            artifacts
                .append(artifact_row(
                    &run_id,
                    BACKEND_HALO2,
                    "proof",
                    serde_json::json!(proof.len()),
                    "bytes",
                    "transcript.finalize(), iteration 1",
                ))
                .expect("artifact row must be writable");
            proof_bytes_artifact_written = true;
        }
        if !rows_recorded {
            artifacts
                .append(artifact_row(
                    &run_id,
                    BACKEND_HALO2,
                    "circuit_shape",
                    serde_json::json!({
                        "rows": circuit.rows(),
                        "advice_columns": 6,
                        "fixed_columns": 18,
                        "selectors": 6,
                        "k": HALO2_K,
                        "domain_size": 1u64 << HALO2_K,
                    }),
                    "count",
                    "O2Circuit::rows() after create_proof of vector V0, iteration 1",
                ))
                .expect("artifact row must be writable");
            rows_recorded = true;
        }

        // verify_from_bytes_ns
        let started = Instant::now();
        let verified = verify_from_bytes(&vk, &params, &proof, &instances_owned);
        let verify_ns = started.elapsed().as_nanos() as u64;
        samples
            .append(sample_row(
                &run_id,
                BACKEND_HALO2,
                METRIC_VERIFY_FROM_BYTES,
                i,
                Some(verify_ns),
                verified,
                if verified {
                    None
                } else {
                    Some("prepare/Guard::verify rejected a freshly generated proof")
                },
                BOUNDARY_H_VERIFY_FROM_BYTES,
            ))
            .expect("verify row must be writable");

        // verify_core_ns: same_as_primary, re-measured and recorded separately
        // so the duplicate is visible in the raw data instead of being assumed.
        let started = Instant::now();
        let core_verified = verify_from_bytes(&vk, &params, &proof, &instances_owned);
        let core_ns = started.elapsed().as_nanos() as u64;
        samples
            .append(sample_row(
                &run_id,
                BACKEND_HALO2,
                METRIC_VERIFY_CORE,
                i,
                Some(core_ns),
                core_verified,
                if core_verified {
                    None
                } else {
                    Some("prepare/Guard::verify rejected a freshly generated proof")
                },
                BOUNDARY_H_VERIFY_CORE,
            ))
            .expect("verify core row must be writable");
    }

    println!("P6E1_HALO2_DONE samples={}", FORMAL_ITERATIONS * 4);
}
