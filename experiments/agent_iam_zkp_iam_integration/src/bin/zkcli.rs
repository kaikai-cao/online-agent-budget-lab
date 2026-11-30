//! JSON command-line bridge between Python IAM flow and P2.1.1 Groth16.
//!
//! Commands (JSON on stdin, JSON on stdout):
//!   map              {mapping input} -> public field mapping only
//!   setup            {} -> writes pk/vk files with CSPRNG setup randomness
//!   prove            {mapping input, pk_path} -> legacy proof path (no private output)
//!   aa-setup         {aa_secret_path, trust_config_path} -> public trust config
//!   prove-credential {context, issued_at, expires_at, now, aa_secret_path, pk_path}
//!   gate-credential  {trust_config_path, vk_path, db_path, credential, context, ...}
//!   init-db          {db_path} -> persisted nullifier store schema
//!   gate             legacy field-binding gate
//!   store            {db_path, nullifier} -> persisted nullifier row

use agent_iam_zkp::prover::{prove, setup};
use agent_iam_zkp::relation::{approval_id, valid_witness};
use agent_iam_zkp_iam_integration::attribute_authority::AttributeAuthority;
use agent_iam_zkp_iam_integration::attribute_credential::{
    verify_context, verify_signature, CredentialContext,
};
use agent_iam_zkp_iam_integration::authorization::{
    load_vk, run_gate, run_gate_with_credential, CredentialGateInput, GateInput,
};
use agent_iam_zkp_iam_integration::bridge::{
    build_witness_and_public, MappingInput, PublicInputsView,
};
use agent_iam_zkp_iam_integration::credential_prover::prove_with_credential;
use agent_iam_zkp_iam_integration::nullifier_store::NullifierStore;
use agent_iam_zkp_iam_integration::t1_trust_config::T1TrustConfig;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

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

fn load_pk(path: &Path) -> Result<ProvingKey<Bls12_381>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read pk: {e}"))?;
    ProvingKey::<Bls12_381>::deserialize_compressed(&mut bytes.as_slice())
        .map_err(|e| format!("deserialize pk: {e}"))
}

fn write_secret(path: &Path, bytes: &[u8; 32]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("write AA secret: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("set AA secret permissions: {e}"))?;
    }
    Ok(())
}

fn read_secret(path: &Path) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read AA secret: {e}"))?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("AA secret must be 32 bytes, got {}", v.len()))?;
    Ok(array)
}

fn as_i64(input: &Value, field: &str) -> Result<i64, String> {
    input[field]
        .as_i64()
        .ok_or_else(|| format!("{field} must be an integer"))
}

fn dispatch(command: &str) -> Result<Value, String> {
    let input = read_input()?;
    match command {
        "map" => {
            let mapping: MappingInput =
                serde_json::from_value(input).map_err(|e| format!("map input: {e}"))?;
            let (_w, _p, m) = build_witness_and_public(&mapping)?;
            Ok(json!({"ok": true, "mapping": m}))
        }
        "setup" => {
            let pk_path = PathBuf::from(input["pk_path"].as_str().ok_or("setup needs pk_path")?);
            let vk_path = PathBuf::from(input["vk_path"].as_str().ok_or("setup needs vk_path")?);
            let mut rng = OsRng;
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
            let mapping: MappingInput = serde_json::from_value(json!({
                "request": input["request"],
                "approval": input["approval"],
                "holder_secret_seed": input.get("holder_secret_seed").cloned().unwrap_or(json!("")),
            }))
            .map_err(|e| format!("prove mapping input: {e}"))?;
            let pk_path = PathBuf::from(input["pk_path"].as_str().ok_or("prove needs pk_path")?);
            let pk = load_pk(&pk_path)?;
            let (witness, public, mapping_view) = build_witness_and_public(&mapping)?;
            let mut rng = OsRng;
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
        "aa-setup" => {
            let secret_path = PathBuf::from(
                input["aa_secret_path"]
                    .as_str()
                    .ok_or("aa-setup needs aa_secret_path")?,
            );
            let config_path = PathBuf::from(
                input["trust_config_path"]
                    .as_str()
                    .ok_or("aa-setup needs trust_config_path")?,
            );
            let aa = AttributeAuthority::generate(&mut OsRng)
                .map_err(|e| format!("aa generate: {e}"))?;
            write_secret(&secret_path, &aa.signing_key_bytes())?;
            let config = T1TrustConfig::new(
                aa.issuer_id().to_string(),
                aa.key_id().to_string(),
                &aa.verifying_key(),
            );
            let config_bytes = serde_json::to_vec_pretty(&config)
                .map_err(|e| format!("serialize trust config: {e}"))?;
            std::fs::write(&config_path, config_bytes)
                .map_err(|e| format!("write trust config: {e}"))?;
            Ok(json!({
                "ok": true,
                "aa_issuer_id": aa.issuer_id(),
                "aa_key_id": aa.key_id(),
                "trust_config_path": config_path.to_string_lossy(),
            }))
        }
        "prove-credential" => {
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("credential context: {e}"))?;
            let issued_at = as_i64(&input, "issued_at")?;
            let expires_at = as_i64(&input, "expires_at")?;
            let now = as_i64(&input, "now")?;
            let secret_path = PathBuf::from(
                input["aa_secret_path"]
                    .as_str()
                    .ok_or("prove-credential needs aa_secret_path")?,
            );
            let pk_path = PathBuf::from(
                input["pk_path"]
                    .as_str()
                    .ok_or("prove-credential needs pk_path")?,
            );
            let aa = AttributeAuthority::from_secret_bytes(&read_secret(&secret_path)?)
                .map_err(|e| format!("load AA: {e}"))?;
            let (credential, private) = aa
                .issue_credential(&context, issued_at, expires_at, now)
                .map_err(|e| format!("issue credential: {e}"))?;
            verify_context(&credential, &context, now)
                .map_err(|e| format!("credential context: {e}"))?;
            verify_signature(&credential, &aa.verifying_key(), aa.key_id())
                .map_err(|e| format!("credential signature: {e}"))?;
            let pk = load_pk(&pk_path)?;
            let bundle = prove_with_credential(
                &pk,
                &credential,
                &private,
                &context,
                &aa.verifying_key(),
                aa.key_id(),
                now,
                &mut OsRng,
                0,
            )
            .map_err(|e| format!("prove with credential: {e}"))?;
            Ok(json!({
                "ok": true,
                "proof_hex": bundle.proof_hex,
                "proof_bytes": bundle.proof_bytes,
                "public_inputs": bundle.public_inputs,
                "credential": credential,
                "binding_status": bundle.binding_status,
                "prove_ms": bundle.prove_ms,
            }))
        }
        "gate-credential" => {
            let vk_path = PathBuf::from(
                input["vk_path"]
                    .as_str()
                    .ok_or("gate-credential needs vk_path")?,
            );
            let db_path = PathBuf::from(
                input["db_path"]
                    .as_str()
                    .ok_or("gate-credential needs db_path")?,
            );
            let config_path = PathBuf::from(
                input["trust_config_path"]
                    .as_str()
                    .ok_or("gate-credential needs trust_config_path")?,
            );
            let trust_config =
                T1TrustConfig::load(&config_path).map_err(|e| format!("trust config: {e}"))?;
            let vk = load_vk(&vk_path)?;
            let store = NullifierStore::open(&db_path)?;
            let gate_value = json!({
                "credential": input["credential"],
                "context": input["context"],
                "submitted_public": input["submitted_public"],
                "proof_hex": input["proof_hex"],
                "operation_id": input["operation_id"],
                "binding_digest": input["binding_digest"],
                "created_at": input["created_at"],
                "now": input["now"],
                "skip_consume": input["skip_consume"],
            });
            let gate_input: CredentialGateInput = serde_json::from_value(gate_value)
                .map_err(|e| format!("credential gate input: {e}"))?;
            let result = run_gate_with_credential(&vk, &trust_config, &store, &gate_input)?;
            Ok(json!({"ok": true, "result": result}))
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
                    "holder_secret_seed": input.get("holder_secret_seed").cloned().unwrap_or(json!("")),
                },
                "submitted_public": input["submitted_public"],
                "proof_hex": input["proof_hex"],
                "operation_id": input["operation_id"],
                "binding_digest": input["binding_digest"],
                "created_at": input["created_at"],
                "skip_consume": input["skip_consume"],
            });
            let gate_input: GateInput =
                serde_json::from_value(gate_value).map_err(|e| format!("gate input: {e}"))?;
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
