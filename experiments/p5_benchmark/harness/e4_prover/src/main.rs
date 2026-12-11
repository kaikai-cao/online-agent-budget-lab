//! E4 batch generator: one setup, N proofs with unique operation tags.
//!
//! This is an E4-only copy of the `e2_batch` generator with a parameterised
//! invocation cost. The shared `rust/` crate is left untouched: E1/E2/E3
//! artifacts keep the `cost = 9` semantics they were measured with. E4 needs a
//! lower per-call cost because one delegation can only carry
//! `floor(quota / cost) = floor(1000 / 9) = 111` successful operations, while a
//! c=8 run performs 160 operations against a single shared database.
//!
//! Usage: e4_prover <out_dir> <count> [tag_offset] [quota] [cost]
//!
//! Output layout (identical to e2_batch):
//!   verification_key.bin
//!   operations/operation_<n>/proof.bin
//!   operations/operation_<n>/public_inputs.json
//!   manifest.json

use std::fs;
use std::path::Path;

use ark_bls12_381::Bls12_381;
use ark_ff::PrimeField;
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::Witness;
use rand::thread_rng;
use serde_json::json;
use sha2::{Digest, Sha256};

pub const BASE_TAG: u128 = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
/// Parent quota in `Witness::valid()`; the circuit enforces
/// `delegation.quota <= parent_quota`.
pub const E4_QUOTA: u64 = 1000;
/// Per-invocation cost. 1000 / 5 = 200 operations fit in one delegation.
pub const E4_COST: u64 = 5;

pub fn base_witness(quota: u64, cost: u64) -> Witness {
    let mut witness = Witness::valid();
    witness.delegation.quota = quota;
    witness.cost = cost;
    witness
}

pub fn args_for(index: usize) -> [u64; 5] {
    [11, 22, 33, 44, 55 + (index as u64 % 1000)]
}

pub fn operation_tag(index: usize) -> u128 {
    BASE_TAG + index as u128
}

pub fn decimal<F: PrimeField>(value: &F) -> String {
    value.into_bigint().to_string()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn generate(
    out_dir: &Path,
    count: usize,
    offset: usize,
    quota: u64,
    cost: u64,
) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut witness = base_witness(quota, cost);
    witness.operation_tag = operation_tag(0);
    witness.args = args_for(0);
    let shape_public = PublicInputs::from_witness(&witness);

    let mut rng = thread_rng();
    let (pk, vk) = Groth16::<Bls12_381>::setup(Circuit::setup_shape(shape_public), &mut rng)
        .map_err(|e| format!("setup failed: {e}"))?;
    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("verification_key.bin"), &vk_bytes).map_err(|e| e.to_string())?;

    let mut operations = Vec::new();
    for local in 0..count {
        let index = offset + local;
        let mut witness = base_witness(quota, cost);
        witness.operation_tag = operation_tag(index);
        witness.args = args_for(index);
        let public = PublicInputs::from_witness(&witness);
        let proof = Groth16::<Bls12_381>::prove(&pk, Circuit::new(public.clone(), witness), &mut rng)
            .map_err(|e| format!("prove failed at {index}: {e}"))?;

        let mut proof_bytes = Vec::new();
        proof
            .serialize_compressed(&mut proof_bytes)
            .map_err(|e| e.to_string())?;
        let pi: Vec<String> = public.as_vec().iter().map(decimal).collect();
        let operation_dir = out_dir.join("operations").join(format!("operation_{local}"));
        fs::create_dir_all(&operation_dir).map_err(|e| e.to_string())?;
        fs::write(operation_dir.join("proof.bin"), &proof_bytes).map_err(|e| e.to_string())?;
        fs::write(
            operation_dir.join("public_inputs.json"),
            serde_json::to_vec_pretty(&json!({ "public_inputs": pi })).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

        operations.push(json!({
            "index": local,
            "global_index": index,
            "operation_id": format!("{:032x}", operation_tag(index)),
            "operation_tag": format!("0x{:032x}", operation_tag(index)),
            "args": args_for(index),
            "cost": cost,
            "quota": quota,
            "proof_sha256": sha256_hex(&proof_bytes),
            "proof_len": proof_bytes.len(),
        }));
    }

    let manifest = json!({
        "generator_version": "p5-b-e4-v1",
        "generator": "experiments/p5_benchmark/harness/e4_prover",
        "setup_generation_method": "CSPRNG one-shot test setup; not a production trusted setup",
        "relation_id": p2_5_2_private_invocation_proof::RELATION_ID,
        "quota": quota,
        "cost": cost,
        "count": count,
        "tag_offset": offset,
        "verification_key_sha256": sha256_hex(&vk_bytes),
        "operations": operations,
    });
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("{}", out_dir.display());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 || args.len() > 6 {
        eprintln!("usage: e4_prover <out_dir> <count> [tag_offset] [quota] [cost]");
        std::process::exit(2);
    }
    let out_dir = Path::new(&args[1]);
    let count: usize = args[2].parse().unwrap_or(0);
    let offset: usize = if args.len() >= 4 {
        args[3].parse().unwrap_or(0)
    } else {
        0
    };
    let quota: u64 = if args.len() >= 5 {
        args[4].parse().unwrap_or(E4_QUOTA)
    } else {
        E4_QUOTA
    };
    let cost: u64 = if args.len() >= 6 {
        args[5].parse().unwrap_or(E4_COST)
    } else {
        E4_COST
    };
    if count == 0 {
        eprintln!("count must be positive");
        std::process::exit(2);
    }
    if cost == 0 || cost > quota {
        eprintln!("cost must be in 1..=quota");
        std::process::exit(2);
    }
    if let Err(message) = generate(out_dir, count, offset, quota, cost) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
