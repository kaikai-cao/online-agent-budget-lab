//! Five independent setup measurements per benchmark variant.
//!
//! These are setup-only measurements. They do not rewrite or delete the
//! original B-stage `benchmark.csv`, where one setup value was copied into five
//! rows.

use agent_iam_zkp_ac1::ac1_io::setup as ac1_setup;
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use agent_iam_zkp_ac1_perf::opt_policy_poly;
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const REPEATS: usize = 5;

fn serialized_size<T: CanonicalSerialize>(value: &T) -> usize {
    let mut bytes = Vec::new();
    value
        .serialize_with_mode(&mut bytes, Compress::Yes)
        .expect("serialization must succeed");
    bytes.len()
}

fn main() {
    let out_dir =
        PathBuf::from(std::env::var("B1_RESULTS_DIR").unwrap_or_else(|_| "results/b1".to_string()));
    fs::create_dir_all(&out_dir).expect("results dir must be creatable");

    let old_witness = agent_iam_zkp::relation::valid_witness();
    let old_public = old_witness.public_inputs(agent_iam_zkp::relation::approval_id());

    let variants = [
        "old_p2_1_1",
        "ac1_original",
        "ac1_policy_poly",
        "ac1_identity_direct",
    ];

    let mut csv = String::from("variant,repeat,setup_ms,pk_bytes,vk_bytes,seed,ok\n");
    for (variant_index, variant) in variants.iter().enumerate() {
        for repeat in 0..REPEATS {
            let seed = 0x4231_0000u64 + (variant_index as u64) * 0x1000 + repeat as u64;
            let mut rng = StdRng::seed_from_u64(seed);

            let started = Instant::now();
            let (pk_bytes, vk_bytes) = match *variant {
                "old_p2_1_1" => {
                    let artifacts = agent_iam_zkp::prover::setup(&old_public, 0, &mut rng)
                        .expect("old setup must succeed");
                    (
                        serialized_size(&artifacts.pk),
                        serialized_size(&artifacts.vk),
                    )
                }
                "ac1_original" => {
                    let artifacts = ac1_setup(&mut rng).expect("AC-1 setup must succeed");
                    (
                        serialized_size(&artifacts.pk),
                        serialized_size(&artifacts.vk),
                    )
                }
                "ac1_policy_poly" => {
                    let artifacts =
                        opt_policy_poly::setup(&mut rng).expect("O1 setup must succeed");
                    (
                        serialized_size(&artifacts.pk),
                        serialized_size(&artifacts.vk),
                    )
                }
                "ac1_identity_direct" => {
                    let artifacts =
                        opt_identity_direct::setup(&mut rng).expect("O2 setup must succeed");
                    (
                        serialized_size(&artifacts.pk),
                        serialized_size(&artifacts.vk),
                    )
                }
                other => panic!("unknown variant {other}"),
            };
            let setup_ms = started.elapsed().as_millis();

            csv.push_str(&format!(
                "{variant},{repeat},{setup_ms},{pk_bytes},{vk_bytes},{seed},true\n"
            ));
        }
    }

    let path = out_dir.join("setup_benchmark.csv");
    fs::write(&path, csv.as_bytes()).expect("setup_benchmark.csv must be writable");
    println!("WROTE {}", path.display());
}
