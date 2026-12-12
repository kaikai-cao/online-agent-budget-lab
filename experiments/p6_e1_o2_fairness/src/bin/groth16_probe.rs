//! Groth16 (arkworks, BLS12-381) probe for the frozen O2 relation.
//!
//! Protocol: `protocol/EXPERIMENT_PROTOCOL.md`.
//! - preparation (setup, key generation) happens once, outside every timer;
//! - 3 untimed warm-up iterations;
//! - 30 formal iterations, each producing one `verify_from_bytes_ns`,
//!   one `verify_core_ns` and one `prove_total_ns` sample;
//! - failures are recorded as rows, never dropped and never retried.

use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::Bls12_381;
use ark_groth16::Proof;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use p6_e1_o2_fairness::{
    output_dir, utc_compact_now, JsonlOut, BACKEND_GROTH16, BOUNDARY_G_PROVE, BOUNDARY_G_SETUP,
    BOUNDARY_G_VERIFY_CORE, BOUNDARY_G_VERIFY_FROM_BYTES, COHORT_SEPARATE, FORMAL_ITERATIONS,
    METRIC_PROVE_TOTAL, METRIC_SETUP, METRIC_SRS_SETUP, METRIC_SYNTHESIS, METRIC_VERIFY_CORE,
    METRIC_VERIFY_FROM_BYTES, RELATION_ID, SEED_GROTH16_PROVE_BASE, SEED_GROTH16_SETUP,
    VECTOR_NAMES, WARMUP_ITERATIONS,
};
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

fn not_measured_row(
    run_id: &str,
    backend: &str,
    metric: &str,
    reason: &str,
) -> serde_json::Value {
    p6_e1_o2_fairness::not_measured_row(run_id, backend, metric, COHORT_SEPARATE, reason)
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

fn main() {
    let out_dir = output_dir();
    std::fs::create_dir_all(&out_dir).expect("results/raw must be creatable");
    let run_id = format!("{}-{}", BACKEND_GROTH16, utc_compact_now());
    println!("P6E1_RUN_ID={run_id}");

    let mut samples = JsonlOut::create(out_dir.join("samples_groth16.jsonl"))
        .expect("samples_groth16.jsonl must be writable");
    let mut warmups = JsonlOut::create(out_dir.join("warmup_groth16.jsonl"))
        .expect("warmup_groth16.jsonl must be writable");
    let mut one_shots = JsonlOut::create(out_dir.join("setup_groth16.jsonl"))
        .expect("setup_groth16.jsonl must be writable");
    let mut artifacts = JsonlOut::create(out_dir.join("artifacts_groth16.jsonl"))
        .expect("artifacts_groth16.jsonl must be writable");

    // ---- preparation: once, outside every timer -------------------------
    let mut setup_rng = StdRng::seed_from_u64(SEED_GROTH16_SETUP);
    let started = Instant::now();
    let setup_result = opt_identity_direct::setup(&mut setup_rng);
    let setup_ns = started.elapsed().as_nanos() as u64;
    match &setup_result {
        Ok(_) => one_shots
            .append(one_shot_row(
                &run_id,
                BACKEND_GROTH16,
                METRIC_SETUP,
                Some(setup_ns),
                true,
                None,
                BOUNDARY_G_SETUP,
            ))
            .expect("setup row must be writable"),
        Err(err) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_GROTH16,
                    METRIC_SETUP,
                    None,
                    false,
                    Some(&format!("Groth16 setup failed: {err}")),
                    BOUNDARY_G_SETUP,
                ))
                .expect("setup row must be writable");
            eprintln!("P6E1_GROTH16_SETUP_FAILED={err}");
            std::process::exit(2);
        }
    }
    let artifacts_set = setup_result.expect("setup checked above");
    println!("P6E1_GROTH16_SETUP_NS={setup_ns}");

    one_shots
        .append(not_measured_row(
            &run_id,
            BACKEND_GROTH16,
            METRIC_SRS_SETUP,
            "Groth16::setup on BLS12-381 produces its circuit-specific SRS together with pk/vk inside one arkworks call; there is no separable SRS phase to time. The SRS cost is therefore inside setup_ns and cannot be reported as its own metric.",
        ))
        .expect("srs row must be writable");
    one_shots
        .append(not_measured_row(
            &run_id,
            BACKEND_GROTH16,
            METRIC_SYNTHESIS,
            "arkworks Groth16::prove fuses constraint generation with proving and exposes no separable synthesis phase or counter, so the metric is NOT_MEASURED. No substitute timer is recorded because a standalone generate_constraints() call would not be the synthesis performed by prove().",
        ))
        .expect("synthesis row must be writable");

    let pk_bytes = opt_identity_direct::serialized_size(&artifacts_set.pk);
    let vk_bytes = opt_identity_direct::serialized_size(&artifacts_set.vk);
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_GROTH16,
            "proving_key",
            serde_json::json!(pk_bytes),
            "bytes",
            "CanonicalSerialize, Compress::Yes",
        ))
        .expect("artifact row must be writable");
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_GROTH16,
            "verifying_key",
            serde_json::json!(vk_bytes),
            "bytes",
            "CanonicalSerialize, Compress::Yes",
        ))
        .expect("artifact row must be writable");

    let (constraints, instance_variables, witness_variables) =
        opt_identity_direct::structural_counts(&opt_identity_direct::public_inputs_from_witness(
            &p6_e1_o2_fairness::vector_witness("V0"),
        ));
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_GROTH16,
            "constraint_system",
            serde_json::json!({
                "num_constraints": constraints,
                "num_instance_variables": instance_variables,
                "num_witness_variables": witness_variables,
                "public_inputs": 5,
            }),
            "count",
            "IdentityDirectCircuit::setup_shape(V0) constraint system",
        ))
        .expect("artifact row must be writable");

    let witness = p6_e1_o2_fairness::vector_witness("V0");
    let public = opt_identity_direct::public_inputs_from_witness(&witness);
    let public_vec = public.as_vec();

    // ---- warm-up: 3 untimed iterations ----------------------------------
    for i in 1..=WARMUP_ITERATIONS {
        let mut rng = StdRng::seed_from_u64(SEED_GROTH16_PROVE_BASE + i);
        let proof = opt_identity_direct::prove(&artifacts_set.pk, &public, &witness, &mut rng)
            .expect("warm-up proof must succeed");
        let mut bytes = Vec::new();
        proof
            .serialize_with_mode(&mut bytes, Compress::Yes)
            .expect("warm-up proof must serialize");
        let mut cursor = bytes.as_slice();
        let decoded = Proof::<Bls12_381>::deserialize_with_mode(&mut cursor, Compress::Yes, Validate::No)
            .expect("warm-up proof must deserialize");
        let ok = opt_identity_direct::verify_raw(&artifacts_set.vk, &public_vec, &decoded);
        warmups
            .append(serde_json::json!({
                "kind": "warmup",
                "relation_id": RELATION_ID,
                "run_id": run_id,
                "backend": BACKEND_GROTH16,
                "cohort": COHORT_SEPARATE,
                "position_in_iteration": serde_json::Value::Null,
                "iteration": i,
                "order": p6_e1_o2_fairness::order_for_iteration(i),
                "timestamp_utc": p6_e1_o2_fairness::utc_now(),
                "value_ns": serde_json::Value::Null,
                "success": ok,
                "note": "untimed warm-up; no duration recorded by design",
            }))
            .expect("warm-up row must be writable");
        assert!(ok, "warm-up proof {i} must verify");
    }
    println!("P6E1_GROTH16_WARMUP={WARMUP_ITERATIONS}");

    // ---- formal iterations ----------------------------------------------
    let mut proof_bytes_artifact_written = false;
    for i in 1..=FORMAL_ITERATIONS {
        let mut rng = StdRng::seed_from_u64(SEED_GROTH16_PROVE_BASE + 1000 + i);

        // prove_total_ns
        let started = Instant::now();
        let prove_result = opt_identity_direct::prove(&artifacts_set.pk, &public, &witness, &mut rng);
        let prove_ns = started.elapsed().as_nanos() as u64;
        match &prove_result {
            Ok(_) => samples
                .append(sample_row(
                    &run_id,
                    BACKEND_GROTH16,
                    METRIC_PROVE_TOTAL,
                    i,
                    Some(prove_ns),
                    true,
                    None,
                    BOUNDARY_G_PROVE,
                ))
                .expect("prove row must be writable"),
            Err(err) => samples
                .append(sample_row(
                    &run_id,
                    BACKEND_GROTH16,
                    METRIC_PROVE_TOTAL,
                    i,
                    Some(prove_ns),
                    false,
                    Some(&format!("Groth16::prove returned an error: {err}")),
                    BOUNDARY_G_PROVE,
                ))
                .expect("prove row must be writable"),
        }

        let proof = match prove_result {
            Ok(proof) => proof,
            Err(err) => {
                for metric in [METRIC_VERIFY_FROM_BYTES, METRIC_VERIFY_CORE] {
                    samples
                        .append(sample_row(
                            &run_id,
                            BACKEND_GROTH16,
                            metric,
                            i,
                            None,
                            false,
                            Some(&format!(
                                "not attempted: Groth16::prove failed in this iteration: {err}"
                            )),
                            if metric == METRIC_VERIFY_FROM_BYTES {
                                BOUNDARY_G_VERIFY_FROM_BYTES
                            } else {
                                BOUNDARY_G_VERIFY_CORE
                            },
                        ))
                        .expect("verify row must be writable");
                }
                continue;
            }
        };

        // Serialization is outside every timer on both backends.
        let mut bytes = Vec::new();
        proof
            .serialize_with_mode(&mut bytes, Compress::Yes)
            .expect("proof serialization must succeed");
        if !proof_bytes_artifact_written {
            artifacts
                .append(artifact_row(
                    &run_id,
                    BACKEND_GROTH16,
                    "proof",
                    serde_json::json!(bytes.len()),
                    "bytes",
                    "CanonicalSerialize, Compress::Yes, iteration 1",
                ))
                .expect("artifact row must be writable");
            proof_bytes_artifact_written = true;
        }

        // verify_from_bytes_ns: deserialize then verify.
        let started = Instant::now();
        let mut cursor = bytes.as_slice();
        let decoded =
            Proof::<Bls12_381>::deserialize_with_mode(&mut cursor, Compress::Yes, Validate::No);
        let (verified, verify_error) = match &decoded {
            Ok(decoded_proof) => {
                let ok = opt_identity_direct::verify_raw(&artifacts_set.vk, &public_vec, decoded_proof);
                (
                    ok,
                    if ok {
                        None
                    } else {
                        Some("verify_raw returned false for a freshly generated proof".to_string())
                    },
                )
            }
            Err(err) => (
                false,
                Some(format!(
                    "Proof::deserialize_with_mode failed inside verify_from_bytes_ns: {err}"
                )),
            ),
        };
        let verify_ns = started.elapsed().as_nanos() as u64;
        samples
            .append(sample_row(
                &run_id,
                BACKEND_GROTH16,
                METRIC_VERIFY_FROM_BYTES,
                i,
                Some(verify_ns),
                verified,
                verify_error.as_deref(),
                BOUNDARY_G_VERIFY_FROM_BYTES,
            ))
            .expect("verify row must be writable");

        // verify_core_ns: deserialization deliberately outside the timer.
        let core_proof =
            Proof::<Bls12_381>::deserialize_with_mode(bytes.as_slice(), Compress::Yes, Validate::No)
                .ok();
        let started = Instant::now();
        let core_verified = match &core_proof {
            Some(core_proof) => {
                opt_identity_direct::verify_raw(&artifacts_set.vk, &public_vec, core_proof)
            }
            None => false,
        };
        let core_ns = started.elapsed().as_nanos() as u64;
        samples
            .append(sample_row(
                &run_id,
                BACKEND_GROTH16,
                METRIC_VERIFY_CORE,
                i,
                Some(core_ns),
                core_verified,
                if core_verified {
                    None
                } else {
                    Some("verify_raw (proof already in memory) returned false")
                },
                BOUNDARY_G_VERIFY_CORE,
            ))
            .expect("verify core row must be writable");
    }

    println!(
        "P6E1_GROTH16_DONE samples={} vectors={}",
        FORMAL_ITERATIONS * 3,
        VECTOR_NAMES.len()
    );
}
