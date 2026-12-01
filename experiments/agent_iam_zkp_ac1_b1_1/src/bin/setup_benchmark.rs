//! B.1.1 pure Groth16 setup timing.
//!
//! The timer starts immediately before
//! `Groth16::generate_random_parameters_with_reduction` and stops immediately
//! after it returns. PK/VK serialization size measurement happens outside the
//! timer. No file writes, hashing or logging occur inside the timer.

use agent_iam_zkp::circuit::AuthorizationCircuit;
use agent_iam_zkp_ac1::ac1_circuit::Ac1Circuit;
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::IdentityDirectCircuit;
use agent_iam_zkp_ac1_perf::opt_policy_poly::PolicyPolyCircuit;
use ark_bls12_381::Bls12_381;
use ark_groth16::Groth16;
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const RUNS: usize = 5;

fn serialized_size<T: CanonicalSerialize>(value: &T) -> usize {
    let mut bytes = Vec::new();
    value
        .serialize_with_mode(&mut bytes, Compress::Yes)
        .expect("serialization must succeed");
    bytes.len()
}

fn main() {
    let out_dir = PathBuf::from(
        std::env::var("B1_1_RESULTS_DIR").unwrap_or_else(|_| "results/b1_1".to_string()),
    );
    fs::create_dir_all(&out_dir).expect("results dir must be creatable");

    let old_witness = agent_iam_zkp::relation::valid_witness();
    let old_public = old_witness.public_inputs(agent_iam_zkp::relation::approval_id());
    let ac_public = Ac1PublicInputs::from_witness(&valid_witness());

    let variants = ["old", "ac1_original", "o1", "o2"];
    let mut csv = String::from("variant,run_id,seed,setup_ms,pk_bytes,vk_bytes\n");

    for (variant_index, variant) in variants.iter().enumerate() {
        for run_id in 0..RUNS {
            let seed = 0xB1B1_0000u64 + (variant_index as u64) * 0x1000 + run_id as u64;
            let mut rng = StdRng::seed_from_u64(seed);

            let (setup_ms, pk_bytes, vk_bytes) = match *variant {
                "old" => {
                    let circuit = AuthorizationCircuit::setup_shape(old_public.clone(), 0);
                    let started = Instant::now();
                    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
                        circuit, &mut rng,
                    )
                    .expect("old setup must succeed");
                    let setup_ms = started.elapsed().as_millis();
                    let vk = pk.vk.clone();
                    (setup_ms, serialized_size(&pk), serialized_size(&vk))
                }
                "ac1_original" => {
                    let circuit = Ac1Circuit::setup_shape(ac_public);
                    let started = Instant::now();
                    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
                        circuit, &mut rng,
                    )
                    .expect("AC-1 setup must succeed");
                    let setup_ms = started.elapsed().as_millis();
                    let vk = pk.vk.clone();
                    (setup_ms, serialized_size(&pk), serialized_size(&vk))
                }
                "o1" => {
                    let circuit = PolicyPolyCircuit::setup_shape(ac_public);
                    let started = Instant::now();
                    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
                        circuit, &mut rng,
                    )
                    .expect("O1 setup must succeed");
                    let setup_ms = started.elapsed().as_millis();
                    let vk = pk.vk.clone();
                    (setup_ms, serialized_size(&pk), serialized_size(&vk))
                }
                "o2" => {
                    let circuit = IdentityDirectCircuit::setup_shape(ac_public);
                    let started = Instant::now();
                    let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
                        circuit, &mut rng,
                    )
                    .expect("O2 setup must succeed");
                    let setup_ms = started.elapsed().as_millis();
                    let vk = pk.vk.clone();
                    (setup_ms, serialized_size(&pk), serialized_size(&vk))
                }
                other => panic!("unknown variant {other}"),
            };

            csv.push_str(&format!(
                "{variant},{run_id},{seed},{setup_ms},{pk_bytes},{vk_bytes}\n"
            ));
        }
    }

    let path = out_dir.join("setup_benchmark.csv");
    fs::write(&path, csv.as_bytes()).expect("setup_benchmark.csv must be writable");
    println!("WROTE {}", path.display());
}
