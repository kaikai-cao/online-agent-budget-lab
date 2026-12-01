//! P2.4.5-B independent Groth16 O2 circuit build probe.
//!
//! One process performs exactly one timed build. The timer boundary matches
//! the frozen perf_benchmark.rs circuit_build boundary: it starts immediately
//! before ConstraintSystem::new_ref() and stops immediately after
//! IdentityDirectCircuit::setup_shape(o2_public).generate_constraints(cs)
//! returns. This is a new metric named circuit_build_probe; it never
//! overwrites or relabels the historical circuit_build value.

use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::{self, IdentityDirectCircuit};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use serde_json::json;
use std::{
    env,
    fs,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const SOURCE_COMMIT: &str = "cf4e271534ad334643079fcfaf6983772e87e2ad";

fn unix_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after UNIX epoch")
        .as_nanos()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let sample_id = args
        .get(1)
        .expect("usage: p2-4-5-b-build-probe <sample_id> <output.json>")
        .clone();
    let output = args
        .get(2)
        .expect("usage: p2-4-5-b-build-probe <sample_id> <output.json>")
        .clone();

    let witness = valid_witness();
    let o2_public = opt_identity_direct::public_inputs_from_witness(&witness);

    let timer_start_unix_ns = unix_ns();
    let started = Instant::now();
    let cs = ConstraintSystem::new_ref();
    IdentityDirectCircuit::setup_shape(o2_public)
        .generate_constraints(cs.clone())
        .expect("identity-direct shape must build");
    let elapsed_ns = started.elapsed().as_nanos();
    let timer_stop_unix_ns = unix_ns();

    let record = json!({
        "schema": "P2_4_5_B_CIRCUIT_BUILD_PROBE_V1",
        "sample_id": sample_id,
        "system": "Groth16 O2",
        "metric": "circuit_build_probe",
        "relation_id": opt_identity_direct::RELATION_ID,
        "source_commit": SOURCE_COMMIT,
        "vector": "V0",
        "public_inputs": 5,
        "seed_source": "NONE_DETERMINISTIC_V0",
        "timer_start_unix_ns": timer_start_unix_ns,
        "timer_stop_unix_ns": timer_stop_unix_ns,
        "elapsed_ns": elapsed_ns,
        "elapsed_ms": elapsed_ns as f64 / 1_000_000.0,
        "constraints": cs.num_constraints(),
        "instance_variables": cs.num_instance_variables(),
        "witness_variables": cs.num_witness_variables(),
        "timer_boundary": "ConstraintSystem::new_ref() through generate_constraints(cs); same logical boundary as frozen circuit_build"
    });

    if let Some(parent) = std::path::Path::new(&output).parent() {
        fs::create_dir_all(parent).expect("output parent must be creatable");
    }
    fs::write(
        &output,
        serde_json::to_string_pretty(&record).expect("serialize probe record"),
    )
    .expect("write probe record");

    println!(
        "P2_4_5_B_BUILD_PROBE sample_id={} elapsed_ns={}",
        sample_id, elapsed_ns
    );
}
