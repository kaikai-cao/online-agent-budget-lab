use halo2_o2_relation::{
    expected_public, public_inputs_midnight, vector_witness, O2Circuit, BACKEND_CLASSIFICATION,
    HALO2_O2_RELATION_ID, MIDNIGHT_BACKEND_COMMIT,
};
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
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::{fs::File, time::Instant};

const K: u32 = 14;
type Pcs = KZGCommitmentScheme<Bls12>;

fn ms(ns: u128) -> f64 {
    ns as f64 / 1_000_000.0
}

fn main() {
    let out_path = std::env::args()
        .nth(1)
        .expect("usage: halo2_o2_measure <output.json>");
    let mut srs_setup_ms = Vec::new();
    let mut circuit_synthesis_during_vk_ms = Vec::new();
    let mut circuit_synthesis_during_pk_ms = Vec::new();
    let mut vk_generation_total_ms = Vec::new();
    let mut vk_generation_excluding_synthesis_ms = Vec::new();
    let mut pk_generation_total_ms = Vec::new();
    let mut pk_generation_excluding_synthesis_ms = Vec::new();
    let mut prove_total_ms = Vec::new();
    let mut prove_excluding_synthesis_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut proof_bytes = Vec::new();
    let mut vk_bytes = Vec::new();
    let mut pk_bytes = Vec::new();
    let mut srs_bytes = Vec::new();
    let mut rows = Vec::new();

    for iteration in 0..5u64 {
        let witness = vector_witness("V0");
        let public = expected_public(&witness);
        let instances_owned = public_inputs_midnight(&witness);
        let instances: Vec<&[MidnightFr]> = vec![instances_owned.as_slice()];

        let mut srs_rng = StdRng::seed_from_u64(0x48414c4f5f4f0000 + iteration);
        let started = Instant::now();
        let params = ParamsKZG::<Bls12>::unsafe_setup(K, &mut srs_rng);
        let srs_ns = started.elapsed().as_nanos();
        let mut encoded_params = Vec::new();
        params
            .write(&mut encoded_params, SerdeFormat::RawBytes)
            .expect("serialize SRS");
        srs_bytes.push(encoded_params.len());
        srs_setup_ms.push(ms(srs_ns));

        let shape = O2Circuit::setup_shape(public.clone());
        shape.reset_metrics();
        let started = Instant::now();
        let vk = keygen_vk_with_k::<_, Pcs, _>(&params, &shape, K).expect("keygen_vk");
        let vk_total_ns = started.elapsed().as_nanos();
        let vk_synth_ns = shape.synthesis_ns() as u128;
        vk_generation_total_ms.push(ms(vk_total_ns));
        vk_generation_excluding_synthesis_ms.push(ms(vk_total_ns.saturating_sub(vk_synth_ns)));
        circuit_synthesis_during_vk_ms.push(ms(vk_synth_ns));
        vk_bytes.push(vk.to_bytes(SerdeFormat::RawBytes).len());
        rows.push(shape.rows());

        shape.reset_metrics();
        let started = Instant::now();
        let pk = keygen_pk(vk.clone(), &shape).expect("keygen_pk");
        let pk_total_ns = started.elapsed().as_nanos();
        let pk_synth_ns = shape.synthesis_ns() as u128;
        pk_generation_total_ms.push(ms(pk_total_ns));
        pk_generation_excluding_synthesis_ms.push(ms(pk_total_ns.saturating_sub(pk_synth_ns)));
        circuit_synthesis_during_pk_ms.push(ms(pk_synth_ns));
        pk_bytes.push(pk.to_bytes(SerdeFormat::RawBytes).len());

        let circuit = O2Circuit::new(witness, public);
        let mut prover_rng = StdRng::seed_from_u64(0x50524f56455f0000 + iteration);
        let mut transcript = CircuitTranscript::<Blake2b256>::init();
        let started = Instant::now();
        create_proof::<MidnightFr, Pcs, _, _>(
            &params,
            &pk,
            &circuit,
            0,
            &instances,
            &mut transcript,
            &mut prover_rng,
        )
        .expect("create_proof");
        let prove_total_ns = started.elapsed().as_nanos();
        let prove_synth_ns = circuit.synthesis_ns() as u128;
        prove_total_ms.push(ms(prove_total_ns));
        prove_excluding_synthesis_ms.push(ms(prove_total_ns.saturating_sub(prove_synth_ns)));
        let proof = transcript.finalize();
        proof_bytes.push(proof.len());

        let started = Instant::now();
        let mut verifier_transcript = CircuitTranscript::<Blake2b256>::init_from_bytes(&proof);
        let prepared =
            prepare::<MidnightFr, Pcs, _>(&vk, &[], &instances, &mut verifier_transcript);
        let verified = match prepared {
            Ok(guard) => guard.verify(&params.verifier_params()).is_ok(),
            Err(_) => false,
        };
        let verify_ns = started.elapsed().as_nanos();
        assert!(verified, "iteration {iteration}: proof must verify");
        verify_ms.push(ms(verify_ns));

        println!(
            "HALO2_MEASURE_ITERATION={iteration} proof_bytes={} rows={}",
            proof.len(),
            rows[rows.len() - 1]
        );
    }

    let result = json!({
        "relation_id": HALO2_O2_RELATION_ID,
        "backend_classification": BACKEND_CLASSIFICATION,
        "backend_commit": MIDNIGHT_BACKEND_COMMIT,
        "k": K,
        "domain_size": 1u64 << K,
        "srs_setup_ms": srs_setup_ms,
        "circuit_synthesis_during_vk_ms": circuit_synthesis_during_vk_ms,
        "circuit_synthesis_during_pk_ms": circuit_synthesis_during_pk_ms,
        "vk_generation_total_ms": vk_generation_total_ms,
        "vk_generation_excluding_synthesis_ms": vk_generation_excluding_synthesis_ms,
        "pk_generation_total_ms": pk_generation_total_ms,
        "pk_generation_excluding_synthesis_ms": pk_generation_excluding_synthesis_ms,
        "prove_total_ms": prove_total_ms,
        "prove_excluding_synthesis_ms": prove_excluding_synthesis_ms,
        "verify_ms": verify_ms,
        "proof_bytes": proof_bytes,
        "vk_bytes": vk_bytes,
        "pk_bytes": pk_bytes,
        "srs_bytes": srs_bytes,
        "rows": rows,
        "advice_columns": 6,
        "fixed_columns": 18,
        "selectors": 6,
        "peak_memory": "NOT_MEASURED",
        "srs_note": "ParamsKZG::unsafe_setup is a research-test-only local SRS generator, not a trusted ceremony"
    });

    let mut file = File::create(&out_path).expect("create output JSON");
    serde_json::to_writer_pretty(&mut file, &result).expect("write output JSON");
    println!("HALO2_MEASURE_OUTPUT={out_path}");
}
