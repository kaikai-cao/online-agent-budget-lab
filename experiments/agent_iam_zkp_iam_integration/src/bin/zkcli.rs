//! JSON command-line bridge between Python IAM flow and P2.1.1 Groth16.
//!
//! Commands (JSON on stdin, JSON on stdout):
//!   map    {mapping input} -> derived field mapping (no proof)
//!   setup  {} -> writes pk/vk files, returns shape info
//!   prove  {mapping input, pk_path} -> proof_hex + public_inputs
//!   gate   {gate input, vk_path, db_path} -> GateResult
//!   store  {db_path, nullifier} -> persisted nullifier row

use agent_iam_zkp::prover::{prove, setup};
use agent_iam_zkp::relation::{approval_id, valid_witness};
use agent_iam_zkp_iam_integration::authorization::{load_vk, run_gate, GateInput};
use agent_iam_zkp_iam_integration::bridge::{
    build_witness_and_public, MappingInput, PublicInputsView,
};
use agent_iam_zkp_iam_integration::nullifier_store::NullifierStore;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;

fn read_input() -> Result<Value, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    serde_json::from_str(&buf).map_err(|e| format!("parse json: {e}"))
}

fn err_value(msg: &str) -> Value {
    json!({"ok": false, "error": msg})
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("");
    let result = dispatch(command);
    match result {
        Ok(v) => println!("{}", serde_json::to_string(&v).expect("serialize output")),
        Err(e) => println!("{}", err_value(&e)),
    }
}

fn dispatch(command: &str) -> Result<Value, String> {
    let input = read_input()?;
    match command {
        "map" => {
            let mapping: MappingInput = serde_json::from_value(input)
                .map_err(|e| format!("map input: {e}"))?;
            let (_w, _p, m) = build_witness_and_public(&mapping)?;
            Ok(json!({"ok": true, "mapping": m}))
        }
        "setup" => {
            let pk_path = PathBuf::from(
                input["pk_path"]
                    .as_str()
                    .ok_or("setup needs pk_path")?,
            );
            let vk_path = PathBuf::from(
                input["vk_path"]
                    .as_str()
                    .ok_or("setup needs vk_path")?,
            );
            let mut rng = StdRng::seed_from_u64(0x505f3241);
            let witness = valid_witness();
            let public = witness.public_inputs(approval_id());
            let artifacts = setup(&public, 0, &mut rng).map_err(|e| format!("setup: {e}"))?;
            let mut pk_bytes = Vec::new();
            let mut vk_bytes = Vec::new();
            artifacts
                .pk
                .serialize_compressed(&mut pk_bytes)
                .map_err(|e| format!("serialize pk: {e}"))?;
            artifacts
                .vk
                .serialize_compressed(&mut vk_bytes)
                .map_err(|e| format!("serialize vk: {e}"))?;
            std::fs::write(&pk_path, pk_bytes).map_err(|e| format!("write pk: {e}"))?;
            std::fs::write(&vk_path, vk_bytes).map_err(|e| format!("write vk: {e}"))?;
            Ok(json!({
                "ok": true,
                "pk_path": pk_path.to_string_lossy(),
                "vk_path": vk_path.to_string_lossy(),
                "pk_bytes": std::fs::metadata(&pk_path).map_err(|e| e.to_string())?.len(),
                "vk_bytes": std::fs::metadata(&vk_path).map_err(|e| e.to_string())?.len(),
            }))
        }
        "prove" => {
            let mapping: MappingInput = serde_json::from_value(
                json!({
                    "request": input["request"],
                    "approval": input["approval"],
                    "holder_secret_seed": input["holder_secret_seed"],
                }),
            )
            .map_err(|e| format!("prove mapping input: {e}"))?;
            let pk_path = PathBuf::from(input["pk_path"].as_str().ok_or("prove needs pk_path")?);
            let pk_bytes = std::fs::read(&pk_path).map_err(|e| format!("read pk: {e}"))?;
            let pk = ProvingKey::<Bls12_381>::deserialize_compressed(&mut pk_bytes.as_slice())
                .map_err(|e| format!("deserialize pk: {e}"))?;
            let (witness, public, mapping_view) = build_witness_and_public(&mapping)?;
            let mut rng = StdRng::seed_from_u64(0x505f9001);
            let proof: Proof<Bls12_381> =
                prove(&pk, &public, &witness, 0, &mut rng).map_err(|e| format!("prove: {e}"))?;
            let mut proof_bytes = Vec::new();
            proof
                .serialize_compressed(&mut proof_bytes)
                .map_err(|e| format!("serialize proof: {e}"))?;
            Ok(json!({
                "ok": true,
                "proof_hex": hex::encode(&proof_bytes),
                "proof_bytes": proof_bytes.len(),
                "public_inputs": PublicInputsView::from_public(&public),
                "mapping": mapping_view,
            }))
        }
        "init-db" => {
            let db_path = PathBuf::from(input["db_path"].as_str().ok_or("init-db needs db_path")?);
            let _store = NullifierStore::init(&db_path)?;
            Ok(json!({"ok": true, "db_path": db_path.to_string_lossy()}))
        }
        "gate" => {
            let vk_path = PathBuf::from(input["vk_path"].as_str().ok_or("gate needs vk_path")?);
            let db_path = PathBuf::from(input["db_path"].as_str().ok_or("gate needs db_path")?);
            let vk = load_vk(&vk_path)?;
            let store = NullifierStore::open(&db_path)?;
            let gate_value = json!({
                "mapping": {
                    "request": input["request"],
                    "approval": input["approval"],
                    "holder_secret_seed": input["holder_secret_seed"],
                },
                "submitted_public": input["submitted_public"],
                "proof_hex": input["proof_hex"],
                "operation_id": input["operation_id"],
                "binding_digest": input["binding_digest"],
                "created_at": input["created_at"],
                "skip_consume": input["skip_consume"],
            });
            let gate_input: GateInput = serde_json::from_value(gate_value)
                .map_err(|e| format!("gate input: {e}"))?;
            let result = run_gate(&vk, &store, &gate_input)?;
            Ok(json!({"ok": true, "result": result}))
        }
        "store" => {
            let db_path = PathBuf::from(input["db_path"].as_str().ok_or("store needs db_path")?);
            let nullifier = input["nullifier"].as_str().ok_or("store needs nullifier")?;
            let store = NullifierStore::open(&db_path)?;
            let row = store.get(nullifier)?;
            Ok(json!({"ok": true, "row": row, "count": store.count()?}))
        }
        other => Err(format!("unknown command: {other}")),
    }
}
