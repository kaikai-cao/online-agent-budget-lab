//! E2 batch generator: one setup, N proofs with unique operation tags.
//!
//! Usage: e2_batch <out_dir> <count>
//!
//! Output layout:
//!   verification_key.bin
//!   operations/operation_<n>/proof.bin
//!   operations/operation_<n>/public_inputs.json
//!   manifest.json

use std::fs;
use std::path::Path;

use ark_bls12_381::Bls12_381;
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use rand::thread_rng;
use serde_json::json;

#[path = "../common.rs"]
mod common;

fn generate(out_dir: &Path, count: usize, offset: usize) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut witness = common::base_witness(common::E2_QUOTA, common::E2_COST);
    witness.operation_tag = common::operation_tag(0);
    witness.args = common::args_for(0);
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
        let mut witness = common::base_witness(common::E2_QUOTA, common::E2_COST);
        witness.operation_tag = common::operation_tag(index);
        witness.args = common::args_for(index);
        let public = PublicInputs::from_witness(&witness);
        let proof = Groth16::<Bls12_381>::prove(
            &pk,
            Circuit::new(public.clone(), witness),
            &mut rng,
        )
        .map_err(|e| format!("prove failed at {index}: {e}"))?;

        let mut proof_bytes = Vec::new();
        proof
            .serialize_compressed(&mut proof_bytes)
            .map_err(|e| e.to_string())?;
        let pi: Vec<String> = public.as_vec().iter().map(common::decimal).collect();
        let operation_dir = out_dir.join("operations").join(format!("operation_{local}"));
        fs::create_dir_all(&operation_dir).map_err(|e| e.to_string())?;
        fs::write(operation_dir.join("proof.bin"), &proof_bytes).map_err(|e| e.to_string())?;
        common::write_public_inputs(&operation_dir.join("public_inputs.json"), &pi)?;

        operations.push(json!({
            "index": local,
            "global_index": index,
            "operation_id": format!("{:032x}", common::operation_tag(index)),
            "operation_tag": format!("0x{:032x}", common::operation_tag(index)),
            "args": common::args_for(index),
            "cost": common::E2_COST,
            "quota": common::E2_QUOTA,
            "proof_sha256": common::sha256_hex(&proof_bytes),
            "proof_len": proof_bytes.len(),
        }));
    }

    let manifest = json!({
        "generator_version": "p5-b-r1-v1",
        "setup_generation_method": "CSPRNG one-shot test setup; not a production trusted setup",
        "relation_id": p2_5_2_private_invocation_proof::RELATION_ID,
        "quota": common::E2_QUOTA,
        "cost": common::E2_COST,
        "count": count,
        "verification_key_sha256": common::sha256_hex(&vk_bytes),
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
    if args.len() != 3 && args.len() != 4 {
        eprintln!("usage: e2_batch <out_dir> <count> [tag_offset]");
        std::process::exit(2);
    }
    let out_dir = Path::new(&args[1]);
    let count: usize = args[2].parse().unwrap_or(0);
    let offset: usize = if args.len() == 4 {
        args[3].parse().unwrap_or(0)
    } else {
        0
    };
    if count == 0 {
        eprintln!("count must be positive");
        std::process::exit(2);
    }
    if let Err(message) = generate(out_dir, count, offset) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
