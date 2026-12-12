//! Interleaved probe: ONE process that measures both backends inside the same
//! formal iteration, alternating the execution order.
//!
//! Protocol: `protocol/EXPERIMENT_PROTOCOL.md`.
//! - both backends are prepared once, outside every timer;
//! - 3 untimed warm-up iterations per backend, in the same alternating order;
//! - 30 formal iterations; odd iteration runs Groth16 first then the
//!   Halo2-derived backend, even iteration runs them in the opposite order;
//! - every timer boundary is byte-for-byte the boundary of the separate-process
//!   probes (`verify_from_bytes_ns` primary, `verify_core_ns`, `prove_total_ns`,
//!   `synthesis_ns` where the backend exposes it);
//! - every row carries `cohort = "interleaved"` and `position_in_iteration`.
//!
//! This cohort carries the formal statistics. The per-backend files written by
//! `groth16_probe` / `halo2_probe` are the `separate_process` cohort and are
//! kept only as a supplementary consistency check.

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::Scalar;
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use halo2_o2_relation::{public_inputs_midnight, O2Circuit};
use midnight_curves::{Bls12, Fq as MidnightFr};
use midnight_proofs::{
    plonk::{
        create_proof, keygen_pk, keygen_vk_with_k, prepare, ProvingKey as Halo2ProvingKey,
        VerifyingKey as Halo2VerifyingKey,
    },
    poly::{
        commitment::Guard,
        kzg::{params::ParamsKZG, KZGCommitmentScheme},
    },
    transcript::{Blake2b256, CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use p6_e1_o2_fairness::{
    artifact_row, not_measured_row, one_shot_row, order_for_iteration, output_dir, sample_row,
    utc_compact_now, utc_now, vector_witness, JsonlOut, BACKEND_GROTH16, BACKEND_HALO2,
    BOUNDARY_G_PROVE, BOUNDARY_G_SETUP, BOUNDARY_G_VERIFY_CORE, BOUNDARY_G_VERIFY_FROM_BYTES,
    BOUNDARY_H_PROVE, BOUNDARY_H_SETUP, BOUNDARY_H_SRS_SETUP, BOUNDARY_H_SYNTHESIS,
    BOUNDARY_H_VERIFY_CORE, BOUNDARY_H_VERIFY_FROM_BYTES, COHORT_INTERLEAVED, FORMAL_ITERATIONS,
    HALO2_K, METRIC_PROVE_TOTAL, METRIC_SETUP, METRIC_SRS_SETUP, METRIC_SYNTHESIS,
    METRIC_VERIFY_CORE, METRIC_VERIFY_FROM_BYTES, RELATION_ID, SEED_GROTH16_PROVE_BASE,
    SEED_GROTH16_SETUP, SEED_HALO2_PROVE_BASE, SEED_HALO2_SRS, WARMUP_ITERATIONS,
};
use rand::{rngs::StdRng, SeedableRng};
use std::time::Instant;

type Pcs = KZGCommitmentScheme<Bls12>;

struct Groth16State {
    pk: ProvingKey<Bls12_381>,
    vk: VerifyingKey<Bls12_381>,
    public: Ac1PublicInputs,
    public_vec: Vec<Scalar>,
    witness: Ac1Witness,
}

struct Halo2State {
    params: ParamsKZG<Bls12>,
    vk: Halo2VerifyingKey<MidnightFr, Pcs>,
    pk: Halo2ProvingKey<MidnightFr, Pcs>,
    public: Ac1PublicInputs,
    instances: Vec<MidnightFr>,
    witness: Ac1Witness,
}

fn halo2_verify(
    vk: &Halo2VerifyingKey<MidnightFr, Pcs>,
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

#[allow(clippy::too_many_arguments)]
fn sample(
    out: &mut JsonlOut,
    run_id: &str,
    backend: &str,
    metric: &str,
    iteration: u64,
    position: u64,
    value_ns: Option<u64>,
    success: bool,
    error: Option<&str>,
    boundary: &str,
) {
    out.append(sample_row(
        run_id,
        backend,
        metric,
        iteration,
        COHORT_INTERLEAVED,
        Some(position),
        value_ns,
        success,
        error,
        boundary,
    ))
    .expect("sample row must be writable");
}

#[allow(clippy::too_many_arguments)]
fn warmup(
    out: &mut JsonlOut,
    run_id: &str,
    backend: &str,
    iteration: u64,
    position: u64,
    success: bool,
) {
    out.append(serde_json::json!({
        "kind": "warmup",
        "experiment_id": p6_e1_o2_fairness::EXPERIMENT_ID,
        "relation_id": RELATION_ID,
        "run_id": run_id,
        "backend": backend,
        "cohort": COHORT_INTERLEAVED,
        "position_in_iteration": position,
        "iteration": iteration,
        "order": order_for_iteration(iteration),
        "timestamp_utc": utc_now(),
        "value_ns": serde_json::Value::Null,
        "success": success,
        "note": "untimed warm-up; no duration recorded by design",
    }))
    .expect("warm-up row must be writable");
}

/// One formal Groth16 iteration. Boundaries are identical to `groth16_probe`.
fn groth16_iteration(
    state: &Groth16State,
    samples: &mut JsonlOut,
    artifacts: &mut JsonlOut,
    run_id: &str,
    iteration: u64,
    position: u64,
    proof_bytes_recorded: &mut bool,
) {
    let mut rng = StdRng::seed_from_u64(SEED_GROTH16_PROVE_BASE + 2000 + iteration);

    // prove_total_ns
    let started = Instant::now();
    let prove_result = opt_identity_direct::prove(&state.pk, &state.public, &state.witness, &mut rng);
    let prove_ns = started.elapsed().as_nanos() as u64;
    match &prove_result {
        Ok(_) => sample(
            samples,
            run_id,
            BACKEND_GROTH16,
            METRIC_PROVE_TOTAL,
            iteration,
            position,
            Some(prove_ns),
            true,
            None,
            BOUNDARY_G_PROVE,
        ),
        Err(err) => sample(
            samples,
            run_id,
            BACKEND_GROTH16,
            METRIC_PROVE_TOTAL,
            iteration,
            position,
            Some(prove_ns),
            false,
            Some(&format!("Groth16::prove returned an error: {err}")),
            BOUNDARY_G_PROVE,
        ),
    }

    let proof = match prove_result {
        Ok(proof) => proof,
        Err(err) => {
            for (metric, boundary) in [
                (METRIC_VERIFY_FROM_BYTES, BOUNDARY_G_VERIFY_FROM_BYTES),
                (METRIC_VERIFY_CORE, BOUNDARY_G_VERIFY_CORE),
            ] {
                sample(
                    samples,
                    run_id,
                    BACKEND_GROTH16,
                    metric,
                    iteration,
                    position,
                    None,
                    false,
                    Some(&format!(
                        "not attempted: Groth16::prove failed in this iteration: {err}"
                    )),
                    boundary,
                );
            }
            return;
        }
    };

    // Serialization is outside every timer on both backends.
    let mut bytes = Vec::new();
    proof
        .serialize_with_mode(&mut bytes, Compress::Yes)
        .expect("proof serialization must succeed");
    if !*proof_bytes_recorded {
        artifacts
            .append(artifact_row(
                run_id,
                BACKEND_GROTH16,
                COHORT_INTERLEAVED,
                "proof",
                serde_json::json!(bytes.len()),
                "bytes",
                "CanonicalSerialize, Compress::Yes, interleaved iteration 1",
            ))
            .expect("artifact row must be writable");
        *proof_bytes_recorded = true;
    }

    // verify_from_bytes_ns
    let started = Instant::now();
    let mut cursor = bytes.as_slice();
    let decoded =
        Proof::<Bls12_381>::deserialize_with_mode(&mut cursor, Compress::Yes, Validate::No);
    let (verified, error) = match &decoded {
        Ok(decoded_proof) => {
            let ok = opt_identity_direct::verify_raw(&state.vk, &state.public_vec, decoded_proof);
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
    sample(
        samples,
        run_id,
        BACKEND_GROTH16,
        METRIC_VERIFY_FROM_BYTES,
        iteration,
        position,
        Some(verify_ns),
        verified,
        error.as_deref(),
        BOUNDARY_G_VERIFY_FROM_BYTES,
    );

    // verify_core_ns: deserialization outside the timer.
    let core_proof =
        Proof::<Bls12_381>::deserialize_with_mode(bytes.as_slice(), Compress::Yes, Validate::No)
            .ok();
    let started = Instant::now();
    let core_verified = match &core_proof {
        Some(core_proof) => opt_identity_direct::verify_raw(&state.vk, &state.public_vec, core_proof),
        None => false,
    };
    let core_ns = started.elapsed().as_nanos() as u64;
    sample(
        samples,
        run_id,
        BACKEND_GROTH16,
        METRIC_VERIFY_CORE,
        iteration,
        position,
        Some(core_ns),
        core_verified,
        if core_verified {
            None
        } else {
            Some("verify_raw (proof already in memory) returned false")
        },
        BOUNDARY_G_VERIFY_CORE,
    );
}

/// One formal Halo2-derived iteration. Boundaries are identical to `halo2_probe`.
fn halo2_iteration(
    state: &Halo2State,
    samples: &mut JsonlOut,
    artifacts: &mut JsonlOut,
    run_id: &str,
    iteration: u64,
    position: u64,
    proof_bytes_recorded: &mut bool,
    shape_recorded: &mut bool,
) {
    let circuit = O2Circuit::new(state.witness.clone(), state.public);
    let instances: Vec<&[MidnightFr]> = vec![state.instances.as_slice()];
    let mut prover_rng = StdRng::seed_from_u64(SEED_HALO2_PROVE_BASE + 2000 + iteration);
    let mut transcript = CircuitTranscript::<Blake2b256>::init();

    let started = Instant::now();
    let prove_result = create_proof::<MidnightFr, Pcs, _, _>(
        &state.params,
        &state.pk,
        &circuit,
        0,
        &instances,
        &mut transcript,
        &mut prover_rng,
    );
    let prove_ns = started.elapsed().as_nanos() as u64;
    let synthesis_ns = circuit.synthesis_ns();

    if let Err(err) = &prove_result {
        sample(
            samples,
            run_id,
            BACKEND_HALO2,
            METRIC_PROVE_TOTAL,
            iteration,
            position,
            Some(prove_ns),
            false,
            Some(&format!("create_proof returned an error: {err:?}")),
            BOUNDARY_H_PROVE,
        );
        sample(
            samples,
            run_id,
            BACKEND_HALO2,
            METRIC_SYNTHESIS,
            iteration,
            position,
            None,
            false,
            Some(
                "not recorded: create_proof failed, so the circuit's synthesis counter was not finalised",
            ),
            BOUNDARY_H_SYNTHESIS,
        );
        for (metric, boundary) in [
            (METRIC_VERIFY_FROM_BYTES, BOUNDARY_H_VERIFY_FROM_BYTES),
            (METRIC_VERIFY_CORE, BOUNDARY_H_VERIFY_CORE),
        ] {
            sample(
                samples,
                run_id,
                BACKEND_HALO2,
                metric,
                iteration,
                position,
                None,
                false,
                Some("not attempted: create_proof failed in this iteration, so there was no proof to verify"),
                boundary,
            );
        }
        return;
    }

    sample(
        samples,
        run_id,
        BACKEND_HALO2,
        METRIC_PROVE_TOTAL,
        iteration,
        position,
        Some(prove_ns),
        true,
        None,
        BOUNDARY_H_PROVE,
    );
    sample(
        samples,
        run_id,
        BACKEND_HALO2,
        METRIC_SYNTHESIS,
        iteration,
        position,
        Some(synthesis_ns),
        true,
        None,
        BOUNDARY_H_SYNTHESIS,
    );

    let proof = transcript.finalize();
    if !*proof_bytes_recorded {
        artifacts
            .append(artifact_row(
                run_id,
                BACKEND_HALO2,
                COHORT_INTERLEAVED,
                "proof",
                serde_json::json!(proof.len()),
                "bytes",
                "transcript.finalize(), interleaved iteration 1",
            ))
            .expect("artifact row must be writable");
        *proof_bytes_recorded = true;
    }
    if !*shape_recorded {
        artifacts
            .append(artifact_row(
                run_id,
                BACKEND_HALO2,
                COHORT_INTERLEAVED,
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
                "O2Circuit::rows() after create_proof of vector V0, interleaved iteration 1",
            ))
            .expect("artifact row must be writable");
        *shape_recorded = true;
    }

    // verify_from_bytes_ns
    let started = Instant::now();
    let verified = halo2_verify(&state.vk, &state.params, &proof, &state.instances);
    let verify_ns = started.elapsed().as_nanos() as u64;
    sample(
        samples,
        run_id,
        BACKEND_HALO2,
        METRIC_VERIFY_FROM_BYTES,
        iteration,
        position,
        Some(verify_ns),
        verified,
        if verified {
            None
        } else {
            Some("prepare/Guard::verify rejected a freshly generated proof")
        },
        BOUNDARY_H_VERIFY_FROM_BYTES,
    );

    // verify_core_ns: same_as_primary, measured and recorded separately.
    let started = Instant::now();
    let core_verified = halo2_verify(&state.vk, &state.params, &proof, &state.instances);
    let core_ns = started.elapsed().as_nanos() as u64;
    sample(
        samples,
        run_id,
        BACKEND_HALO2,
        METRIC_VERIFY_CORE,
        iteration,
        position,
        Some(core_ns),
        core_verified,
        if core_verified {
            None
        } else {
            Some("prepare/Guard::verify rejected a freshly generated proof")
        },
        BOUNDARY_H_VERIFY_CORE,
    );
}

fn main() {
    let out_dir = output_dir();
    std::fs::create_dir_all(&out_dir).expect("results/raw must be creatable");
    let run_id = format!("interleaved-{}", utc_compact_now());
    println!("P6E1_RUN_ID={run_id}");

    let mut samples = JsonlOut::create(out_dir.join("samples_interleaved.jsonl"))
        .expect("samples_interleaved.jsonl must be writable");
    let mut warmups = JsonlOut::create(out_dir.join("warmup_interleaved.jsonl"))
        .expect("warmup_interleaved.jsonl must be writable");
    let mut one_shots = JsonlOut::create(out_dir.join("setup_interleaved.jsonl"))
        .expect("setup_interleaved.jsonl must be writable");
    let mut artifacts = JsonlOut::create(out_dir.join("artifacts_interleaved.jsonl"))
        .expect("artifacts_interleaved.jsonl must be writable");

    let witness = vector_witness("V0");
    let groth16_public = opt_identity_direct::public_inputs_from_witness(&witness);
    let halo2_public = halo2_o2_relation::expected_public(&witness);
    let instances = public_inputs_midnight(&witness);

    // ---- preparation, both backends, outside every timed iteration --------
    let mut groth16_setup_rng = StdRng::seed_from_u64(SEED_GROTH16_SETUP);
    let started = Instant::now();
    let groth16_setup = opt_identity_direct::setup(&mut groth16_setup_rng);
    let groth16_setup_ns = started.elapsed().as_nanos() as u64;
    let groth16 = match groth16_setup {
        Ok(artifacts) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_GROTH16,
                    METRIC_SETUP,
                    COHORT_INTERLEAVED,
                    Some(groth16_setup_ns),
                    true,
                    None,
                    BOUNDARY_G_SETUP,
                ))
                .expect("setup row must be writable");
            artifacts
        }
        Err(err) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_GROTH16,
                    METRIC_SETUP,
                    COHORT_INTERLEAVED,
                    None,
                    false,
                    Some(&format!("Groth16 setup failed: {err}")),
                    BOUNDARY_G_SETUP,
                ))
                .expect("setup row must be writable");
            eprintln!("P6E1_GROTH16_SETUP_FAILED={err}");
            std::process::exit(2);
        }
    };
    one_shots
        .append(not_measured_row(
            &run_id,
            BACKEND_GROTH16,
            METRIC_SRS_SETUP,
            COHORT_INTERLEAVED,
            "Groth16::setup on BLS12-381 produces its circuit-specific SRS together with pk/vk inside one arkworks call; there is no separable SRS phase to time. The SRS cost is therefore inside setup_ns.",
        ))
        .expect("srs row must be writable");
    one_shots
        .append(not_measured_row(
            &run_id,
            BACKEND_GROTH16,
            METRIC_SYNTHESIS,
            COHORT_INTERLEAVED,
            "arkworks Groth16::prove fuses constraint generation with proving and exposes no separable synthesis phase or counter, so the metric is NOT_MEASURED. No substitute timer is recorded because a standalone generate_constraints() call would not be the synthesis performed by prove().",
        ))
        .expect("synthesis row must be writable");

    let groth16_pk_bytes = opt_identity_direct::serialized_size(&groth16.pk);
    let groth16_vk_bytes = opt_identity_direct::serialized_size(&groth16.vk);
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_GROTH16,
            COHORT_INTERLEAVED,
            "proving_key",
            serde_json::json!(groth16_pk_bytes),
            "bytes",
            "CanonicalSerialize, Compress::Yes",
        ))
        .expect("artifact row must be writable");
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_GROTH16,
            COHORT_INTERLEAVED,
            "verifying_key",
            serde_json::json!(groth16_vk_bytes),
            "bytes",
            "CanonicalSerialize, Compress::Yes",
        ))
        .expect("artifact row must be writable");
    let (constraints, instance_variables, witness_variables) =
        opt_identity_direct::structural_counts(&groth16_public);
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_GROTH16,
            COHORT_INTERLEAVED,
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

    let mut srs_rng = StdRng::seed_from_u64(SEED_HALO2_SRS);
    let started = Instant::now();
    let params = ParamsKZG::<Bls12>::unsafe_setup(HALO2_K, &mut srs_rng);
    let srs_ns = started.elapsed().as_nanos() as u64;
    one_shots
        .append(one_shot_row(
            &run_id,
            BACKEND_HALO2,
            METRIC_SRS_SETUP,
            COHORT_INTERLEAVED,
            Some(srs_ns),
            true,
            None,
            BOUNDARY_H_SRS_SETUP,
        ))
        .expect("srs row must be writable");
    let mut srs_bytes = Vec::new();
    params
        .write(&mut srs_bytes, SerdeFormat::RawBytes)
        .expect("SRS must serialize");
    artifacts
        .append(artifact_row(
            &run_id,
            BACKEND_HALO2,
            COHORT_INTERLEAVED,
            "srs_params",
            serde_json::json!(srs_bytes.len()),
            "bytes",
            "ParamsKZG<Bls12>::write(SerdeFormat::RawBytes)",
        ))
        .expect("artifact row must be writable");

    let shape = O2Circuit::setup_shape(halo2_public);
    let started = Instant::now();
    let vk = match keygen_vk_with_k::<_, Pcs, _>(&params, &shape, HALO2_K) {
        Ok(vk) => vk,
        Err(err) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_HALO2,
                    METRIC_SETUP,
                    COHORT_INTERLEAVED,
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
    let pk = match keygen_pk(vk.clone(), &shape) {
        Ok(pk) => pk,
        Err(err) => {
            one_shots
                .append(one_shot_row(
                    &run_id,
                    BACKEND_HALO2,
                    METRIC_SETUP,
                    COHORT_INTERLEAVED,
                    Some(started.elapsed().as_nanos() as u64),
                    false,
                    Some(&format!("keygen_pk failed after vk succeeded: {err:?}")),
                    BOUNDARY_H_SETUP,
                ))
                .expect("setup row must be writable");
            eprintln!("P6E1_HALO2_KEYGEN_PK_FAILED={err:?}");
            std::process::exit(2);
        }
    };
    let halo2_setup_ns = started.elapsed().as_nanos() as u64;
    one_shots
        .append(one_shot_row(
            &run_id,
            BACKEND_HALO2,
            METRIC_SETUP,
            COHORT_INTERLEAVED,
            Some(halo2_setup_ns),
            true,
            None,
            BOUNDARY_H_SETUP,
        ))
        .expect("setup row must be writable");
    for (name, bytes, note) in [
        (
            "verifying_key",
            vk.to_bytes(SerdeFormat::RawBytes).len(),
            "VerifyingKey::to_bytes(SerdeFormat::RawBytes)",
        ),
        (
            "proving_key",
            pk.to_bytes(SerdeFormat::RawBytes).len(),
            "ProvingKey::to_bytes(SerdeFormat::RawBytes)",
        ),
    ] {
        artifacts
            .append(artifact_row(
                &run_id,
                BACKEND_HALO2,
                COHORT_INTERLEAVED,
                name,
                serde_json::json!(bytes),
                "bytes",
                note,
            ))
            .expect("artifact row must be writable");
    }
    println!("P6E1_INTERLEAVED_PREPARE_DONE");

    let groth16_state = Groth16State {
        pk: groth16.pk,
        vk: groth16.vk,
        public: groth16_public,
        public_vec: groth16_public.as_vec(),
        witness: witness.clone(),
    };
    let halo2_state = Halo2State {
        params,
        vk,
        pk,
        public: halo2_public,
        instances,
        witness,
    };

    // ---- warm-up: 3 untimed iterations per backend, alternating ----------
    for iteration in 1..=WARMUP_ITERATIONS {
        // odd iteration: Groth16 at position 1, Halo2-derived at position 2 (and the reverse on even).
        let groth16_position = if iteration % 2 == 1 { 1 } else { 2 };
        let _halo2_position = 3 - groth16_position;
        for position in 1..=2u64 {
            if position == groth16_position {
                let mut rng = StdRng::seed_from_u64(SEED_GROTH16_PROVE_BASE + 3000 + iteration);
                let proof = opt_identity_direct::prove(
                    &groth16_state.pk,
                    &groth16_state.public,
                    &groth16_state.witness,
                    &mut rng,
                )
                .expect("warm-up proof must succeed");
                let mut bytes = Vec::new();
                proof
                    .serialize_with_mode(&mut bytes, Compress::Yes)
                    .expect("warm-up proof must serialize");
                let decoded = Proof::<Bls12_381>::deserialize_with_mode(
                    bytes.as_slice(),
                    Compress::Yes,
                    Validate::No,
                )
                .expect("warm-up proof must deserialize");
                let ok = opt_identity_direct::verify_raw(
                    &groth16_state.vk,
                    &groth16_state.public_vec,
                    &decoded,
                );
                warmup(
                    &mut warmups,
                    &run_id,
                    BACKEND_GROTH16,
                    iteration,
                    position,
                    ok,
                );
                assert!(ok, "Groth16 warm-up proof {iteration} must verify");
            } else {
                let circuit = O2Circuit::new(halo2_state.witness.clone(), halo2_state.public);
                let instances: Vec<&[MidnightFr]> = vec![halo2_state.instances.as_slice()];
                let mut rng = StdRng::seed_from_u64(SEED_HALO2_PROVE_BASE + 3000 + iteration);
                let mut transcript = CircuitTranscript::<Blake2b256>::init();
                create_proof::<MidnightFr, Pcs, _, _>(
                    &halo2_state.params,
                    &halo2_state.pk,
                    &circuit,
                    0,
                    &instances,
                    &mut transcript,
                    &mut rng,
                )
                .expect("warm-up proof must succeed");
                let proof = transcript.finalize();
                let ok = halo2_verify(
                    &halo2_state.vk,
                    &halo2_state.params,
                    &proof,
                    &halo2_state.instances,
                );
                warmup(
                    &mut warmups,
                    &run_id,
                    BACKEND_HALO2,
                    iteration,
                    position,
                    ok,
                );
                assert!(ok, "Halo2 warm-up proof {iteration} must verify");
            }
        }
    }
    println!("P6E1_INTERLEAVED_WARMUP={WARMUP_ITERATIONS}");

    // ---- formal iterations: strictly alternating order --------------------
    let mut groth16_proof_bytes_recorded = false;
    let mut halo2_proof_bytes_recorded = false;
    let mut halo2_shape_recorded = false;
    for iteration in 1..=FORMAL_ITERATIONS {
        // odd iteration: Groth16 at position 1, Halo2-derived at position 2 (and the reverse on even).
        let groth16_position = if iteration % 2 == 1 { 1 } else { 2 };
        let _halo2_position = 3 - groth16_position;
        let started = Instant::now();
        for position in 1..=2u64 {
            if position == groth16_position {
                groth16_iteration(
                    &groth16_state,
                    &mut samples,
                    &mut artifacts,
                    &run_id,
                    iteration,
                    position,
                    &mut groth16_proof_bytes_recorded,
                );
            } else {
                halo2_iteration(
                    &halo2_state,
                    &mut samples,
                    &mut artifacts,
                    &run_id,
                    iteration,
                    position,
                    &mut halo2_proof_bytes_recorded,
                    &mut halo2_shape_recorded,
                );
            }
        }
        println!(
            "P6E1_INTERLEAVED_ITERATION={iteration} order={} wall_ns={}",
            order_for_iteration(iteration),
            started.elapsed().as_nanos()
        );
    }

    println!(
        "P6E1_INTERLEAVED_DONE samples={}",
        FORMAL_ITERATIONS * 7
    );
}
