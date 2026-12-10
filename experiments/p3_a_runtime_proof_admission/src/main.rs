//! CLI adapter used by the Python Runtime.
//!
//! Commands:
//!   params <out.json>
//!   setup <out_dir>
//!   verify-stdin            (JSON on stdin; JSON on stdout)
//!   poseidon <field>...
//!
//! `setup` is a test-artifact generator. The generated verifying key is not a
//! production trusted setup.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_iam_zkp::relation::{poseidon_hash_native, poseidon_parameters, Scalar};
use ark_bls12_381::Bls12_381;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use base64::Engine;
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::Witness;
use p3_a_runtime_proof_admission::{ADAPTER_VERSION, PI_COUNT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn decimal(s: &Scalar) -> String {
    s.into_bigint().to_string()
}

fn hex_scalar(s: &Scalar) -> String {
    format!("0x{}", hex::encode(s.into_bigint().to_bytes_le()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn parse_scalar(text: &str) -> Result<Scalar, String> {
    let t = text.trim();
    if let Some(rest) = t.strip_prefix("0x") {
        let bytes = hex::decode(rest).map_err(|e| format!("bad hex field element: {e}"))?;
        Ok(Scalar::from_le_bytes_mod_order(&bytes))
    } else {
        t.parse::<Scalar>()
            .map_err(|_| "bad decimal field element".to_string())
    }
}

fn params_command(out: &Path) -> Result<(), String> {
    let cfg = poseidon_parameters();
    let modulus = Scalar::MODULUS.to_string();
    let ark: Vec<Vec<String>> = cfg
        .ark
        .iter()
        .map(|row| row.iter().map(hex_scalar).collect())
        .collect();
    let mds: Vec<Vec<String>> = cfg
        .mds
        .iter()
        .map(|row| row.iter().map(hex_scalar).collect())
        .collect();
    let value = json!({
        "version": "p252-poseidon-v1",
        "field_modulus": modulus,
        "rate": cfg.rate,
        "capacity": cfg.capacity,
        "full_rounds": cfg.full_rounds,
        "partial_rounds": cfg.partial_rounds,
        "alpha": cfg.alpha,
        "ark": ark,
        "mds": mds,
    });
    let text = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    fs::write(out, text.as_bytes()).map_err(|e| e.to_string())?;
    println!("{}", out.display());
    Ok(())
}

fn setup_command(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let witness = Witness::valid();
    let public = PublicInputs::from_witness(&witness);
    let mut rng = rand::thread_rng();
    let (pk, vk) = Groth16::<Bls12_381>::setup(Circuit::setup_shape(public), &mut rng)
        .map_err(|e| format!("setup failed: {e}"))?;
    let proof = Groth16::<Bls12_381>::prove(&pk, Circuit::new(public, witness), &mut rng)
        .map_err(|e| format!("prove failed: {e}"))?;

    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes).map_err(|e| e.to_string())?;
    let mut proof_bytes = Vec::new();
    proof
        .serialize_compressed(&mut proof_bytes)
        .map_err(|e| e.to_string())?;
    let pi: Vec<String> = public.as_vec().iter().map(decimal).collect();
    let pi_json = json!({ "public_inputs": pi });
    let pi_bytes = serde_json::to_vec_pretty(&pi_json).map_err(|e| e.to_string())?;

    let vk_path = out_dir.join("verification_key.bin");
    let proof_path = out_dir.join("valid_proof.bin");
    let pi_path = out_dir.join("public_inputs.json");
    fs::write(&vk_path, &vk_bytes).map_err(|e| e.to_string())?;
    fs::write(&proof_path, &proof_bytes).map_err(|e| e.to_string())?;
    fs::write(&pi_path, &pi_bytes).map_err(|e| e.to_string())?;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let manifest = json!({
        "parent_p2a_commit": "76a27707c56aea7ae63d7d1ee08ce8ac7636c6ec",
        "circuit_version": p2_5_2_private_invocation_proof::RELATION_ID,
        "setup_generation_method": "CSPRNG one-shot test setup; not a production trusted setup",
        "setup_timestamp": timestamp,
        "verification_key_sha256": sha256_hex(&vk_bytes),
        "proof_sha256": sha256_hex(&proof_bytes),
        "public_inputs_sha256": sha256_hex(&pi_bytes),
        "generator_version": ADAPTER_VERSION,
    });
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("{}", out_dir.display());
    Ok(())
}

fn verify_stdin() -> Result<(), String> {
    let mut raw = String::new();
    std::io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| e.to_string())?;
    let req: Value = serde_json::from_str(&raw).map_err(|e| format!("bad request: {e}"))?;
    let b64 = base64::engine::general_purpose::STANDARD;

    let vk_b64 = req
        .get("vk_b64")
        .and_then(Value::as_str)
        .ok_or("vk_b64 missing")?;
    let proof_b64 = req
        .get("proof_b64")
        .and_then(Value::as_str)
        .ok_or("proof_b64 missing")?;
    let pi_values = req
        .get("public_inputs")
        .and_then(Value::as_array)
        .ok_or("public_inputs missing")?;
    if pi_values.len() != PI_COUNT {
        return Err(format!(
            "public_inputs must contain exactly {PI_COUNT} elements"
        ));
    }
    let mut public = Vec::with_capacity(PI_COUNT);
    for value in pi_values {
        let text = value.as_str().ok_or("public input must be a string")?;
        public.push(parse_scalar(text)?);
    }

    let vk_bytes = b64.decode(vk_b64).map_err(|e| e.to_string())?;
    let proof_bytes = b64.decode(proof_b64).map_err(|e| e.to_string())?;
    let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(&vk_bytes[..])
        .map_err(|e| format!("bad verifying key: {e}"))?;
    let proof = Proof::<Bls12_381>::deserialize_compressed(&proof_bytes[..])
        .map_err(|e| format!("bad proof: {e}"))?;
    let pvk = prepare_verifying_key(&vk);
    let verified = Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public, &proof)
        .map_err(|e| format!("verification error: {e}"))?;
    if !verified {
        return Err("groth16 verification failed".to_string());
    }
    println!("{}", json!({"verified": true}));
    Ok(())
}

fn poseidon_command(values: &[String]) -> Result<(), String> {
    let mut fields = Vec::with_capacity(values.len());
    for value in values {
        fields.push(parse_scalar(value)?);
    }
    println!("{}", decimal(&poseidon_hash_native(&fields)));
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: p3_a_adapter <params|setup|verify-stdin|poseidon> ...");
        std::process::exit(2);
    }
    let result = match args[1].as_str() {
        "params" if args.len() == 3 => params_command(Path::new(&args[2])),
        "setup" if args.len() == 3 => setup_command(Path::new(&args[2])),
        "verify-stdin" if args.len() == 2 => verify_stdin(),
        "poseidon" if args.len() >= 3 => poseidon_command(&args[2..]),
        _ => Err("unknown command or arity".to_string()),
    };
    if let Err(message) = result {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
