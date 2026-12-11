//! E1 cryptography baseline: setup / prove / in-process verify timing.
//!
//! Usage:
//!   e1_crypto setup       <bundle_dir> <samples> <warmup>
//!   e1_crypto prove       <bundle_dir> <samples> <warmup>
//!   e1_crypto verify-core <bundle_dir> <samples> <warmup>
//!
//! Every measured call prints one JSON line: {"metric": ..., "us": ...}.
//! The bundle directory keeps the last setup's `pk.bin` / `verification_key.bin`
//! and the last proof's `proof.bin` / `public_inputs.json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ark_bls12_381::Bls12_381;
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use rand::thread_rng;

#[path = "../common.rs"]
mod common;

fn micros(start: Instant) -> f64 {
    start.elapsed().as_nanos() as f64 / 1_000.0
}

fn load_vk(bundle: &Path) -> Result<VerifyingKey<Bls12_381>, String> {
    let bytes = fs::read(bundle.join("verification_key.bin")).map_err(|e| e.to_string())?;
    VerifyingKey::deserialize_compressed(bytes.as_slice()).map_err(|e| e.to_string())
}

fn run_setup(bundle: &Path, samples: usize, warmup: usize) -> Result<(), String> {
    fs::create_dir_all(bundle).map_err(|e| e.to_string())?;
    let public = PublicInputs::from_witness(&common::base_witness(common::E2_QUOTA, common::E2_COST));
    let total = warmup + samples;
    let mut last: Option<(ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>)> = None;
    for index in 0..total {
        let mut rng = thread_rng();
        let start = Instant::now();
        let keys = Groth16::<Bls12_381>::setup(Circuit::setup_shape(public.clone()), &mut rng)
            .map_err(|e| format!("setup failed: {e}"))?;
        let elapsed = micros(start);
        if index >= warmup {
            common::emit("T_setup", elapsed);
            last = Some(keys);
        }
    }
    let (pk, vk) = last.ok_or("setup produced no keys")?;
    let mut pk_bytes = Vec::new();
    pk.serialize_compressed(&mut pk_bytes).map_err(|e| e.to_string())?;
    fs::write(bundle.join("proving_key.bin"), pk_bytes).map_err(|e| e.to_string())?;
    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes).map_err(|e| e.to_string())?;
    fs::write(bundle.join("verification_key.bin"), vk_bytes).map_err(|e| e.to_string())?;
    Ok(())
}

fn run_prove(bundle: &Path, samples: usize, warmup: usize) -> Result<(), String> {
    let pk_bytes = fs::read(bundle.join("proving_key.bin")).map_err(|e| e.to_string())?;
    let pk = ProvingKey::<Bls12_381>::deserialize_compressed(pk_bytes.as_slice())
        .map_err(|e| e.to_string())?;
    let mut last: Option<(Vec<u8>, Vec<String>)> = None;
    let total = warmup + samples;
    for index in 0..total {
        let mut witness = common::base_witness(common::E2_QUOTA, common::E2_COST);
        witness.operation_tag = common::operation_tag(index);
        witness.args = common::args_for(index);
        let public = PublicInputs::from_witness(&witness);

        let mut rng = thread_rng();
        let start = Instant::now();
        let proof = Groth16::<Bls12_381>::prove(&pk, Circuit::new(public.clone(), witness), &mut rng)
            .map_err(|e| format!("prove failed: {e}"))?;
        let elapsed = micros(start);
        if index >= warmup {
            common::emit("T_prove", elapsed);
        }

        let mut proof_bytes = Vec::new();
        proof
            .serialize_compressed(&mut proof_bytes)
            .map_err(|e| e.to_string())?;
        let pi: Vec<String> = public.as_vec().iter().map(common::decimal).collect();
        last = Some((proof_bytes, pi));
    }
    let (proof_bytes, pi) = last.ok_or("prove produced no proof")?;
    fs::write(bundle.join("proof.bin"), &proof_bytes).map_err(|e| e.to_string())?;
    common::write_public_inputs(&bundle.join("public_inputs.json"), &pi)?;
    fs::write(bundle.join("proof_size.txt"), proof_bytes.len().to_string())
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn run_verify(bundle: &Path, samples: usize, warmup: usize) -> Result<(), String> {
    let vk = load_vk(bundle)?;
    let proof_bytes = fs::read(bundle.join("proof.bin")).map_err(|e| e.to_string())?;
    let proof = ark_groth16::Proof::<Bls12_381>::deserialize_compressed(proof_bytes.as_slice())
        .map_err(|e| e.to_string())?;
    let value: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle.join("public_inputs.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let public: Vec<agent_iam_zkp::relation::Scalar> = value["public_inputs"]
        .as_array()
        .ok_or("public_inputs.json missing public_inputs")?
        .iter()
        .map(|item| {
            item.as_str()
                .ok_or_else(|| "public input is not a string".to_string())?
                .parse()
                .map_err(|_| "public input is not a scalar".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;

    let total = warmup + samples;
    for index in 0..total {
        let start = Instant::now();
        let verified = Groth16::<Bls12_381>::verify(&vk, &public, &proof)
            .map_err(|e| format!("verify failed: {e}"))?;
        let elapsed = micros(start);
        if !verified {
            return Err(format!("verification returned false at sample {index}"));
        }
        if index >= warmup {
            common::emit("T_verify_core", elapsed);
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: e1_crypto <setup|prove|verify-core> <bundle_dir> <samples> <warmup>");
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let bundle = PathBuf::from(&args[2]);
    let samples: usize = args[3].parse().unwrap_or(0);
    let warmup: usize = args[4].parse().unwrap_or(0);

    let result = match mode {
        "setup" => run_setup(&bundle, samples, warmup),
        "prove" => run_prove(&bundle, samples, warmup),
        "verify-core" => run_verify(&bundle, samples, warmup),
        _ => Err(format!("unknown mode: {mode}")),
    };
    if let Err(message) = result {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
