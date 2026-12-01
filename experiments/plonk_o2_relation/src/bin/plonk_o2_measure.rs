//! P2.4.2 performance driver for the PLONK implementation of the frozen O2 relation.
//!
//! Each iteration builds a fresh circuit, generates a fresh local KZG SRS,
//! preprocesses it, proves V0, serializes the proof, and verifies it. The
//! driver writes raw nanosecond measurements as JSON; statistics are computed
//! separately so the raw evidence remains inspectable.

use ark_bls12_381::Bls12_381;
use ark_serialize::CanonicalSerialize;
use plonk::{preprocess, prove, required_srs_degree, verify, Srs};
use plonk_o2_relation::{build_o2_circuit, expected_public, vector_witness, PLONK_BACKEND_COMMIT, PLONK_O2_RELATION_ID};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

fn rustc_version() -> String {
    Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "NOT_MEASURED".to_string())
}

fn main() {
    let iterations = 5usize;
    let output = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "results/plonk/performance_raw.json".to_string());
    if let Some(parent) = Path::new(&output).parent() {
        fs::create_dir_all(parent).expect("create output directory");
    }

    let mut runs = Vec::with_capacity(iterations);
    for i in 0..iterations {
        let witness = vector_witness("V0");
        let public = expected_public(&witness);

        let t = Instant::now();
        let circuit = build_o2_circuit(black_box(&witness), black_box(&public));
        let circuit_build_ns = t.elapsed().as_nanos() as u64;
        assert!(circuit.is_satisfied(), "V0 circuit must be satisfied");
        let gates = circuit.num_gates();
        let variables = circuit.num_variables();
        let public_inputs = circuit.num_public_inputs();
        let degree = required_srs_degree(gates);

        let setup_seed = 0x504c_4f4e_4b32_7631u64
            .wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut setup_rng = StdRng::seed_from_u64(setup_seed);
        let t = Instant::now();
        let srs = Srs::<Bls12_381>::setup(degree, &mut setup_rng);
        let srs_setup_ns = t.elapsed().as_nanos() as u64;

        let srs_ceremony_text_bytes = srs.to_ceremony_text().into_bytes().len();

        let t = Instant::now();
        let pk = preprocess(&circuit, &srs).expect("preprocess");
        let preprocess_ns = t.elapsed().as_nanos() as u64;
        let vk = pk.vk.clone();

        let mut vk_bytes = Vec::new();
        vk.serialize_compressed(&mut vk_bytes).expect("serialize vk");
        let vk_compressed_bytes = vk_bytes.len();

        let prove_seed = 0x5052_4f56_455f_0001u64
            .wrapping_add((i as u64).wrapping_mul(0xd1b5_4a32_d192_ed03));
        let mut prove_rng = StdRng::seed_from_u64(prove_seed);
        let t = Instant::now();
        let proof = prove(&srs, &pk, &circuit, &mut prove_rng).expect("prove");
        let prove_ns = t.elapsed().as_nanos() as u64;
        let proof_bytes = proof.to_bytes().len();

        let public_vec = public.as_vec();
        let t = Instant::now();
        let verify_ok = black_box(verify(&vk, &public_vec, &proof).is_ok());
        let verify_ns = t.elapsed().as_nanos() as u64;
        assert!(verify_ok, "V0 proof must verify");

        runs.push(json!({
            "iteration": i + 1,
            "relation_id": PLONK_O2_RELATION_ID,
            "backend_commit": PLONK_BACKEND_COMMIT,
            "field": "ark_bls12_381::Fr",
            "pcs": "KZG10 over BLS12-381",
            "gates": gates,
            "variables": variables,
            "public_inputs": public_inputs,
            "required_srs_degree": degree,
            "circuit_build_ns": circuit_build_ns,
            "srs_setup_ns": srs_setup_ns,
            "srs_ceremony_text_bytes": srs_ceremony_text_bytes,
            "preprocess_ns": preprocess_ns,
            "vk_compressed_bytes": vk_compressed_bytes,
            "prove_ns": prove_ns,
            "proof_bytes": proof_bytes,
            "verify_ns": verify_ns,
            "verify_ok": verify_ok,
            "vk_generation_ns": "NOT_SEPARATELY_MEASURABLE_INCLUDED_IN_PREPROCESS",
            "peak_memory": "NOT_MEASURED"
        }));
        eprintln!(
            "P2_4_2_MEASURE round={} gates={} degree={} proof_bytes={} verify_ok={}",
            i + 1, gates, degree, proof_bytes, verify_ok
        );
    }

    let report = json!({
        "schema": "P2_4_2_PLONK_PERFORMANCE_RAW_V1",
        "relation_id": PLONK_O2_RELATION_ID,
        "backend_commit": PLONK_BACKEND_COMMIT,
        "field": "ark_bls12_381::Fr",
        "pcs": "KZG10 over BLS12-381",
        "iterations": iterations,
        "environment": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "rustc_version": rustc_version()
        },
        "timing_boundaries": {
            "circuit_build_ns": "build_o2_circuit() only; includes Poseidon parameter load and all constraint creation; excludes native expected_public()",
            "srs_setup_ns": "Srs::<Bls12_381>::setup(required_degree, rng) only; local tau, research use only",
            "preprocess_ns": "plonk::preprocess(circuit, srs) only; builds selector/permutation polynomials and all KZG commitments including the VK",
            "prove_ns": "plonk::prove(srs, pk, circuit, rng) only; excludes proof serialization",
            "verify_ns": "plonk::verify(vk, public_inputs, proof) only; excludes proof deserialization",
            "vk_generation_ns": "not separately exposed by the pinned backend; included in preprocess_ns",
            "peak_memory": "not measured by this driver"
        },
        "runs": runs
    });
    fs::write(&output, serde_json::to_string_pretty(&report).expect("serialize report"))
        .expect("write report");
    println!("P2_4_2_PERFORMANCE_RAW={}", output);
}
