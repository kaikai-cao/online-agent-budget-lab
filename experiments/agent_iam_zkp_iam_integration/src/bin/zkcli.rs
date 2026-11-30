//! JSON command-line bridge between Python IAM flow and P2.1.1 Groth16.
//!
//! Commands (JSON on stdin, JSON on stdout):
//!   map                  {mapping input} -> public field mapping only
//!   setup                {} -> writes pk/vk files with CSPRNG setup randomness
//!   prove                {mapping input, pk_path} -> legacy proof path
//!   aa-setup             {aa_secret_path, trust_config_path} -> public AA trust config
//!   verifier-config-init {aa_trust_config_path, vk_path, output_path}
//!   holder-prepare       {context, holder_witness_path}
//!   aa-issue             {context, holder_commit, nullifier, aa_secret_path,
//!                         attribute_handle_path, issued_at, expires_at, now}
//!   prove-credential     {context, credential, attribute_handle_path,
//!                         holder_witness_path, pk_path} + --verifier-config
//!   gate-credential      {db_path, credential, context, ...} + --verifier-config
//!   init-db              {db_path}
//!   gate                 legacy field-binding gate
//!   store                {db_path, nullifier}
//!
//! T1.1: trust config path and Groth16 VK path are command-line trusted inputs
//! supplied by the harness, never ordinary request fields.
//!
//! T2.1: Anchor Issuer config/trust/secret, Verifier nullifier DB, and the
//! optional harness clock override are also startup parameters. Ordinary
//! stdin requests cannot replace them or skip nullifier consumption.

use agent_iam_zkp::prover::{prove, setup};
use agent_iam_zkp::relation::{approval_id, valid_witness};
use agent_iam_zkp_iam_integration::anchor::{
    issue_anchor, AnchorIssuer, AnchorIssuerConfig, SignedApprovalView,
};
use agent_iam_zkp_iam_integration::attribute_authority::{parse_commitment, AttributeAuthority};
use agent_iam_zkp_iam_integration::attribute_credential::CredentialContext;
use agent_iam_zkp_iam_integration::authorization::{
    load_vk, run_gate, run_gate_with_anchor, run_gate_with_credential, verify_gate_with_anchor,
    AnchorGateInput, CredentialGateInput, GateInput,
};
use agent_iam_zkp_iam_integration::bridge::{
    build_witness_and_public, MappingInput, PublicInputsView,
};
use agent_iam_zkp_iam_integration::canonical;
use agent_iam_zkp_iam_integration::credential_prover::prove_with_credential;
use agent_iam_zkp_iam_integration::nullifier_store::NullifierStore;
use agent_iam_zkp_iam_integration::private_witness::{
    AttributePrivateHandle, HolderPrivateWitness, PrivateWitness,
};
use agent_iam_zkp_iam_integration::t1_trust_config::T1TrustConfig;
use agent_iam_zkp_iam_integration::verifier_config::VerifierConfig;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::OsRng;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn read_input() -> Result<Value, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    canonical::parse_strict(&buf).map_err(|e| format!("parse json: {e}"))
}

fn err_value(msg: &str) -> Value {
    json!({"ok": false, "error": msg})
}

#[derive(Default)]
struct Startup {
    verifier_config: Option<PathBuf>,
    anchor_issuer_config: Option<PathBuf>,
    aa_trust_config: Option<PathBuf>,
    anchor_secret: Option<PathBuf>,
    nullifier_db: Option<PathBuf>,
    now: Option<i64>,
}

fn parse_startup() -> Result<(Startup, Option<String>), String> {
    let mut args = std::env::args().skip(1);
    let mut startup = Startup::default();
    let mut command = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--verifier-config" => {
                let raw = args.next().ok_or("--verifier-config needs a path")?;
                startup.verifier_config = Some(PathBuf::from(raw));
            }
            "--anchor-issuer-config" => {
                let raw = args.next().ok_or("--anchor-issuer-config needs a path")?;
                startup.anchor_issuer_config = Some(PathBuf::from(raw));
            }
            "--aa-trust-config" => {
                let raw = args.next().ok_or("--aa-trust-config needs a path")?;
                startup.aa_trust_config = Some(PathBuf::from(raw));
            }
            "--anchor-secret" => {
                let raw = args.next().ok_or("--anchor-secret needs a path")?;
                startup.anchor_secret = Some(PathBuf::from(raw));
            }
            "--nullifier-db" => {
                let raw = args.next().ok_or("--nullifier-db needs a path")?;
                startup.nullifier_db = Some(PathBuf::from(raw));
            }
            "--now" => {
                let raw = args.next().ok_or("--now needs an integer")?;
                startup.now = Some(
                    raw.parse::<i64>()
                        .map_err(|e| format!("--now must be an integer: {e}"))?,
                );
            }
            _ => {
                command = Some(arg);
                break;
            }
        }
    }
    Ok((startup, command))
}

fn main() {
    let (startup, command) = match parse_startup() {
        Ok(parsed) => parsed,
        Err(e) => {
            println!("{}", err_value(&e));
            return;
        }
    };
    let result = match command.as_deref() {
        Some(cmd) => dispatch(cmd, &startup),
        None => Err("missing command".to_string()),
    };
    match result {
        Ok(v) => println!("{}", serde_json::to_string(&v).expect("serialize output")),
        Err(e) => println!("{}", err_value(&e)),
    }
}

fn restrict_private_file(_path: &Path) {
    #[cfg(unix)]
    {
        let path = _path;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

fn write_bytes(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    if private {
        restrict_private_file(path);
    }
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T, private: bool) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| format!("serialize json: {e}"))?;
    write_bytes(path, &bytes, private)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn load_pk(path: &Path) -> Result<ProvingKey<Bls12_381>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read pk: {e}"))?;
    ProvingKey::<Bls12_381>::deserialize_compressed(&mut bytes.as_slice())
        .map_err(|e| format!("deserialize pk: {e}"))
}

fn write_secret(path: &Path, bytes: &[u8; 32]) -> Result<(), String> {
    write_bytes(path, bytes, true)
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

fn as_path(input: &Value, field: &str) -> Result<PathBuf, String> {
    let s = input[field]
        .as_str()
        .ok_or_else(|| format!("{field} must be a path string"))?;
    Ok(PathBuf::from(s))
}

fn trusted_config_path(path: Option<&Path>) -> Result<&Path, String> {
    path.ok_or_else(|| "verifier config must be supplied via --verifier-config".to_string())
}

fn required_startup_path<'a>(path: Option<&'a Path>, flag: &str) -> Result<&'a Path, String> {
    path.ok_or_else(|| format!("{flag} must be supplied as a trusted startup argument"))
}

fn trusted_now(override_now: Option<i64>) -> Result<i64, String> {
    match override_now {
        Some(now) if now > 0 => Ok(now),
        Some(_) => Err("--now must be positive".to_string()),
        None => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| format!("system clock: {e}"))?
                .as_secs();
            i64::try_from(secs).map_err(|_| "system clock out of range".to_string())
        }
    }
}

fn dispatch(command: &str, startup: &Startup) -> Result<Value, String> {
    let input = read_input()?;
    match command {
        "map" => {
            let mapping: MappingInput =
                serde_json::from_value(input).map_err(|e| format!("map input: {e}"))?;
            let (_w, _p, m) = build_witness_and_public(&mapping)?;
            Ok(json!({"ok": true, "mapping": m}))
        }
        "setup" => {
            let pk_path = as_path(&input, "pk_path")?;
            let vk_path = as_path(&input, "vk_path")?;
            let mut rng = OsRng;
            let public = valid_witness().public_inputs(approval_id());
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
            write_bytes(&pk_path, &pk_bytes, false)?;
            write_bytes(&vk_path, &vk_bytes, false)?;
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
            let pk = load_pk(&as_path(&input, "pk_path")?)?;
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
            let secret_path = as_path(&input, "aa_secret_path")?;
            let config_path = as_path(&input, "trust_config_path")?;
            let aa = AttributeAuthority::generate(&mut OsRng)
                .map_err(|e| format!("aa generate: {e}"))?;
            write_secret(&secret_path, &aa.signing_key_bytes())?;
            let config = T1TrustConfig::new(
                aa.issuer_id().to_string(),
                aa.key_id().to_string(),
                &aa.verifying_key(),
            );
            write_json(&config_path, &config, false)?;
            Ok(json!({
                "ok": true,
                "aa_issuer_id": aa.issuer_id(),
                "aa_key_id": aa.key_id(),
                "trust_config_path": config_path.to_string_lossy(),
            }))
        }
        "verifier-config-init" => {
            let aa_trust_path = as_path(&input, "aa_trust_config_path")?;
            let vk_path = as_path(&input, "vk_path")?;
            let output_path = as_path(&input, "output_path")?;
            let aa_trust =
                T1TrustConfig::load(&aa_trust_path).map_err(|e| format!("aa trust config: {e}"))?;
            let vk_bytes = std::fs::read(&vk_path).map_err(|e| format!("read vk: {e}"))?;
            let config_id = input["config_id"]
                .as_str()
                .unwrap_or("verifier-config-experiment-1")
                .to_string();
            let config_version = input["config_version"].as_u64().unwrap_or(1) as u32;
            let config = VerifierConfig::new(&aa_trust, &vk_bytes, config_id, config_version)
                .map_err(|e| format!("verifier config: {e}"))?;
            write_json(&output_path, &config, false)?;
            Ok(json!({
                "ok": true,
                "output_path": output_path.to_string_lossy(),
                "config_digest": config.config_digest,
                "aa_public_key_sha256": config.aa_public_key_sha256,
                "groth16_vk_sha256": config.groth16_vk_sha256,
            }))
        }
        "anchor-setup" => {
            let secret_path = as_path(&input, "anchor_secret_path")?;
            let config_path = as_path(&input, "anchor_config_path")?;
            let approval_issuer_id = input["approval_issuer_id"]
                .as_str()
                .ok_or("anchor-setup needs approval_issuer_id")?
                .to_string();
            let approval_key_id = input["approval_key_id"]
                .as_str()
                .ok_or("anchor-setup needs approval_key_id")?
                .to_string();
            let approval_public_key_hex = input["approval_public_key_hex"]
                .as_str()
                .ok_or("anchor-setup needs approval_public_key_hex")?;
            let issuer = AnchorIssuer::generate(&mut OsRng);
            write_secret(&secret_path, &issuer.signing_key_bytes())?;
            let config = AnchorIssuerConfig::new(
                issuer.issuer_id().to_string(),
                issuer.key_id().to_string(),
                &issuer.verifying_key(),
                approval_issuer_id,
                approval_key_id,
                approval_public_key_hex,
            )
            .map_err(|e| format!("anchor config: {e}"))?;
            write_json(&config_path, &config, false)?;
            Ok(json!({
                "ok": true,
                "anchor_issuer_id": issuer.issuer_id(),
                "anchor_key_id": issuer.key_id(),
                "anchor_public_key_sha256": config.anchor_public_key_sha256,
                "approval_public_key_sha256": config.approval_public_key_sha256,
            }))
        }
        "t2-verifier-config-init" => {
            let aa_trust_path = as_path(&input, "aa_trust_config_path")?;
            let anchor_config_path = as_path(&input, "anchor_config_path")?;
            let vk_path = as_path(&input, "vk_path")?;
            let output_path = as_path(&input, "output_path")?;
            let aa_trust =
                T1TrustConfig::load(&aa_trust_path).map_err(|e| format!("aa trust config: {e}"))?;
            let anchor_trust = AnchorIssuerConfig::load_from_trusted_location(&anchor_config_path)
                .map_err(|e| format!("anchor config: {e}"))?;
            let vk_bytes = std::fs::read(&vk_path).map_err(|e| format!("read vk: {e}"))?;
            let config_id = input["config_id"]
                .as_str()
                .unwrap_or("verifier-config-experiment-t2")
                .to_string();
            let config_version = input["config_version"].as_u64().unwrap_or(2) as u32;
            let config = VerifierConfig::new_with_anchor(
                &aa_trust,
                &anchor_trust,
                &vk_bytes,
                config_id,
                config_version,
            )
            .map_err(|e| format!("verifier config: {e}"))?;
            write_json(&output_path, &config, false)?;
            Ok(json!({
                "ok": true,
                "output_path": output_path.to_string_lossy(),
                "config_digest": config.config_digest,
                "aa_public_key_sha256": config.aa_public_key_sha256,
                "anchor_public_key_sha256": config.anchor_public_key_sha256,
                "groth16_vk_sha256": config.groth16_vk_sha256,
            }))
        }
        "holder-prepare" => {
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("credential context: {e}"))?;
            let holder_path = as_path(&input, "holder_witness_path")?;
            let holder = HolderPrivateWitness::generate(&mut OsRng);
            let (holder_commit, nullifier) = holder
                .public_commitments(&context)
                .map_err(|e| format!("holder commitments: {e}"))?;
            write_json(&holder_path, &holder, true)?;
            Ok(json!({
                "ok": true,
                "holder_commit": agent_iam_zkp_iam_integration::credential_binding::fr_dec(holder_commit),
                "nullifier": agent_iam_zkp_iam_integration::credential_binding::fr_dec(nullifier),
                "holder_witness_path": holder_path.to_string_lossy(),
            }))
        }
        "aa-issue" => {
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("credential context: {e}"))?;
            let holder_commit = parse_commitment(
                input["holder_commit"]
                    .as_str()
                    .ok_or("aa-issue needs holder_commit")?,
            )
            .map_err(|e| format!("holder_commit: {e}"))?;
            let nullifier = parse_commitment(
                input["nullifier"]
                    .as_str()
                    .ok_or("aa-issue needs nullifier")?,
            )
            .map_err(|e| format!("nullifier: {e}"))?;
            let issued_at = as_i64(&input, "issued_at")?;
            let expires_at = as_i64(&input, "expires_at")?;
            let now = as_i64(&input, "now")?;
            let secret_path = as_path(&input, "aa_secret_path")?;
            let handle_path = as_path(&input, "attribute_handle_path")?;
            let aa = AttributeAuthority::from_secret_bytes(&read_secret(&secret_path)?)
                .map_err(|e| format!("load AA: {e}"))?;
            let (credential, handle) = aa
                .issue_credential(
                    &context,
                    holder_commit,
                    nullifier,
                    issued_at,
                    expires_at,
                    now,
                )
                .map_err(|e| format!("issue credential: {e}"))?;
            write_json(&handle_path, &handle, true)?;
            Ok(json!({"ok": true, "credential": credential}))
        }
        "anchor-issue" => {
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("credential context: {e}"))?;
            let credential = serde_json::from_value(input["credential"].clone())
                .map_err(|e| format!("credential: {e}"))?;
            let approval: SignedApprovalView = serde_json::from_value(input["approval"].clone())
                .map_err(|e| format!("iam approval: {e}"))?;
            // T2.1: all trust roots and the signing key are startup-pinned.
            // Same-named fields in the stdin request are deliberately ignored.
            let anchor_trust_path = required_startup_path(
                startup.anchor_issuer_config.as_deref(),
                "--anchor-issuer-config",
            )?;
            let aa_trust_path =
                required_startup_path(startup.aa_trust_config.as_deref(), "--aa-trust-config")?;
            let secret_path =
                required_startup_path(startup.anchor_secret.as_deref(), "--anchor-secret")?;
            let trust = AnchorIssuerConfig::load_from_trusted_location(anchor_trust_path)
                .map_err(|e| format!("anchor config: {e}"))?;
            let aa_trust =
                T1TrustConfig::load(aa_trust_path).map_err(|e| format!("aa trust config: {e}"))?;
            let secret = read_secret(secret_path)?;
            let issuer = AnchorIssuer::from_secret_bytes(&secret)
                .map_err(|e| format!("anchor issuer secret: {e}"))?;
            issuer
                .matches_config(&trust)
                .map_err(|e| format!("anchor keypair mismatch: {e}"))?;
            let issued_at = as_i64(&input, "issued_at")?;
            let expires_at = as_i64(&input, "expires_at")?;
            let now = trusted_now(startup.now)?;
            let anchor = issue_anchor(
                &issuer,
                &trust,
                &aa_trust,
                &approval,
                &credential,
                &context,
                issued_at,
                expires_at,
                now,
            )
            .map_err(|e| format!("issue anchor: {e}"))?;
            Ok(json!({"ok": true, "anchor": anchor, "trusted_now": now}))
        }
        "prove-credential" => {
            let config_path = trusted_config_path(startup.verifier_config.as_deref())?;
            let config = VerifierConfig::load_from_trusted_location(config_path)
                .map_err(|e| format!("verifier config: {e}"))?;
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("credential context: {e}"))?;
            let credential = serde_json::from_value(input["credential"].clone())
                .map_err(|e| format!("credential: {e}"))?;
            let handle: AttributePrivateHandle =
                read_json(&as_path(&input, "attribute_handle_path")?)?;
            let holder: HolderPrivateWitness = read_json(&as_path(&input, "holder_witness_path")?)?;
            let private = PrivateWitness::from_parts(&handle, &holder)
                .map_err(|e| format!("private witness: {e}"))?;
            let pk = load_pk(&as_path(&input, "pk_path")?)?;
            let aa_vk = config
                .aa_verifying_key()
                .map_err(|e| format!("verifier config AA key: {e}"))?;
            let now = as_i64(&input, "now")?;
            let bundle = prove_with_credential(
                &pk,
                &credential,
                &private,
                &context,
                &aa_vk,
                &config.aa_key_id,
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
                "binding_status": bundle.binding_status,
                "prove_ms": bundle.prove_ms,
            }))
        }
        "gate-credential" => {
            let config_path = trusted_config_path(startup.verifier_config.as_deref())?;
            let config = VerifierConfig::load_from_trusted_location(config_path)
                .map_err(|e| format!("verifier config: {e}"))?;
            let db_path = as_path(&input, "db_path")?;
            let store = NullifierStore::open(&db_path)?;
            // Only these fields are accepted from the request. Any injected
            // trust_config_path / vk_path is ignored by construction.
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
            let result = run_gate_with_credential(&config, &store, &gate_input)?;
            Ok(json!({"ok": true, "result": result}))
        }
        "gate-anchor" => {
            let config_path = trusted_config_path(startup.verifier_config.as_deref())?;
            let config = VerifierConfig::load_from_trusted_location(config_path)
                .map_err(|e| format!("verifier config: {e}"))?;
            let db_path = required_startup_path(startup.nullifier_db.as_deref(), "--nullifier-db")?;
            let store = NullifierStore::open(db_path)?;
            let now = trusted_now(startup.now)?;
            // Request-side db_path / now / skip_consume are deliberately ignored.
            let gate_value = json!({
                "anchor": input["anchor"],
                "credential": input["credential"],
                "context": input["context"],
                "submitted_public": input["submitted_public"],
                "proof_hex": input["proof_hex"],
                "operation_id": input["operation_id"],
                "binding_digest": input["binding_digest"],
                "created_at": input["created_at"],
                "now": now,
                "skip_consume": false,
            });
            let gate_input: AnchorGateInput = serde_json::from_value(gate_value)
                .map_err(|e| format!("anchor gate input: {e}"))?;
            let result = run_gate_with_anchor(&config, &store, &gate_input)?;
            Ok(json!({"ok": true, "result": result, "trusted_now": now}))
        }
        "verify-anchor" => {
            let config_path = trusted_config_path(startup.verifier_config.as_deref())?;
            let config = VerifierConfig::load_from_trusted_location(config_path)
                .map_err(|e| format!("verifier config: {e}"))?;
            let now = trusted_now(startup.now)?;
            let gate_value = json!({
                "anchor": input["anchor"],
                "credential": input["credential"],
                "context": input["context"],
                "submitted_public": input["submitted_public"],
                "proof_hex": input["proof_hex"],
                "operation_id": input["operation_id"],
                "binding_digest": input["binding_digest"],
                "created_at": input["created_at"],
                "now": now,
                "skip_consume": true,
            });
            let gate_input: AnchorGateInput = serde_json::from_value(gate_value)
                .map_err(|e| format!("verify anchor input: {e}"))?;
            let result = verify_gate_with_anchor(&config, &gate_input)?;
            Ok(json!({"ok": true, "result": result, "trusted_now": now}))
        }
        "init-db" => {
            let db_path = as_path(&input, "db_path")?;
            let _store = NullifierStore::init(&db_path)?;
            Ok(json!({"ok": true, "db_path": db_path.to_string_lossy()}))
        }
        "gate" => {
            let vk_path = as_path(&input, "vk_path")?;
            let db_path = as_path(&input, "db_path")?;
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
            let db_path = as_path(&input, "db_path")?;
            let nullifier = input["nullifier"].as_str().ok_or("store needs nullifier")?;
            let store = NullifierStore::open(&db_path)?;
            let row = store.get(nullifier)?;
            Ok(json!({"ok": true, "row": row, "count": store.count()?}))
        }
        other => Err(format!("unknown command: {other}")),
    }
}
