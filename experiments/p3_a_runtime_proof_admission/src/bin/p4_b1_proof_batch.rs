//! P4-B1 test-artifact generator.
//!
//! One Groth16 setup, three proofs for three distinct operations that share
//! the same parent / scope / delegation / credential but differ in
//! `operation_tag` and `args`. Output is a throw-away test setup; it is not a
//! production trusted setup and the proving key is intentionally not kept.
//!
//! Usage: p4-b1-proof-batch <out_dir>

use std::fs;
use std::path::{Path, PathBuf};

use agent_iam_zkp::relation::Scalar;
use ark_bls12_381::Bls12_381;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::Witness;
use serde_json::json;
use sha2::{Digest, Sha256};

const QUOTA: u64 = 250;
const COST: u64 = 100;
const BASE_TAG: u128 = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;

fn decimal(s: &Scalar) -> String {
    s.into_bigint().to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn operation_specs() -> [(u128, [u64; 5]); 3] {
    [
        (BASE_TAG, [11, 22, 33, 44, 55]),
        (BASE_TAG + 1, [11, 22, 33, 44, 66]),
        (BASE_TAG + 2, [11, 22, 33, 44, 77]),
    ]
}

fn generate(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;

    let mut witness = Witness::valid();
    witness.delegation.quota = QUOTA;
    witness.cost = COST;

    let specs = operation_specs();
    let first_tag = specs[0].0;
    let first_args = specs[0].1;
    witness.operation_tag = first_tag;
    witness.args = first_args;
    let first_public = PublicInputs::from_witness(&witness);

    let mut rng = rand::thread_rng();
    let (pk, vk) = Groth16::<Bls12_381>::setup(Circuit::setup_shape(first_public), &mut rng)
        .map_err(|e| format!("setup failed: {e}"))?;

    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes)
        .map_err(|e| e.to_string())?;
    fs::write(out_dir.join("verification_key.bin"), &vk_bytes).map_err(|e| e.to_string())?;

    let mut manifest_ops = Vec::new();
    for (index, (tag, args)) in specs.iter().enumerate() {
        let number = index + 1;
        witness.operation_tag = *tag;
        witness.args = *args;
        let public = PublicInputs::from_witness(&witness);
        let proof = Groth16::<Bls12_381>::prove(
            &pk,
            Circuit::new(public, witness.clone()),
            &mut rng,
        )
        .map_err(|e| format!("prove failed for operation {number}: {e}"))?;

        let mut proof_bytes = Vec::new();
        proof
            .serialize_compressed(&mut proof_bytes)
            .map_err(|e| e.to_string())?;
        let pi: Vec<String> = public.as_vec().iter().map(decimal).collect();
        let pi_bytes = serde_json::to_vec_pretty(&json!({ "public_inputs": pi }))
            .map_err(|e| e.to_string())?;

        let op_dir: PathBuf = out_dir.join(format!("operation_{number}"));
        fs::create_dir_all(&op_dir).map_err(|e| e.to_string())?;
        fs::write(op_dir.join("proof.bin"), &proof_bytes).map_err(|e| e.to_string())?;
        fs::write(op_dir.join("public_inputs.json"), &pi_bytes).map_err(|e| e.to_string())?;

        manifest_ops.push(json!({
            "index": number,
            "operation_id": format!("{tag:032x}"),
            "operation_tag": format!("0x{tag:032x}"),
            "args": args,
            "cost": COST,
            "quota": QUOTA,
            "proof_sha256": sha256_hex(&proof_bytes),
            "public_inputs_sha256": sha256_hex(&pi_bytes),
            "proof_len": proof_bytes.len(),
        }));
    }

    let manifest = json!({
        "generator_version": "p4-b1-v1",
        "setup_generation_method": "CSPRNG one-shot test setup; not a production trusted setup",
        "relation_id": p2_5_2_private_invocation_proof::RELATION_ID,
        "quota": QUOTA,
        "cost": COST,
        "verification_key_sha256": sha256_hex(&vk_bytes),
        "operations": manifest_ops,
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
    if args.len() != 2 {
        eprintln!("usage: p4-b1-proof-batch <out_dir>");
        std::process::exit(2);
    }
    if let Err(message) = generate(Path::new(&args[1])) {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
