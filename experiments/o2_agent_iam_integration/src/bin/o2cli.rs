//! JSON CLI for the P2.3.2.3 O2 integration adapter.
//!
//! Trust roots, signing keys, nullifier DB and clock are startup arguments.
//! Ordinary stdin requests cannot replace them.

use agent_iam_zkp_ac1_perf::opt_identity_direct as o2;
use agent_iam_zkp_iam_integration::anchor::AnchorIssuerConfig;
use agent_iam_zkp_iam_integration::anchor::SignedApprovalView;
use agent_iam_zkp_iam_integration::attribute_credential::{
    CredentialContext, PublicAttributeCredential,
};
use agent_iam_zkp_iam_integration::canonical;
use agent_iam_zkp_iam_integration::nullifier_store::{ConsumeRequest, NullifierStore};
use agent_iam_zkp_iam_integration::t1_trust_config::T1TrustConfig;
use agent_iam_zkp_o2_integration::ac1_anchor::{
    issue_anchor, verify_anchor, Ac1Anchor, Ac1AnchorIssuer, AC1_ANCHOR_DOMAIN,
};
use agent_iam_zkp_o2_integration::ac1_bridge::{
    build_witness, Ac1PublicInputsView, Ac1RandomMaterial, Ac1WitnessInput,
};
use agent_iam_zkp_o2_integration::verifier_config::O2VerifierConfig;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Default)]
struct Startup {
    verifier_config: Option<PathBuf>,
    anchor_config: Option<PathBuf>,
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
        let mut value = || -> Result<PathBuf, String> {
            args.next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("{arg} needs a path"))
        };
        match arg.as_str() {
            "--verifier-config" => startup.verifier_config = Some(value()?),
            "--anchor-issuer-config" => startup.anchor_config = Some(value()?),
            "--aa-trust-config" => startup.aa_trust_config = Some(value()?),
            "--anchor-secret" => startup.anchor_secret = Some(value()?),
            "--nullifier-db" => startup.nullifier_db = Some(value()?),
            "--now" => {
                let raw = args.next().ok_or("--now needs an integer")?;
                startup.now = Some(
                    raw.parse::<i64>()
                        .map_err(|e| format!("--now must be an integer: {e}"))?,
                );
            }
            other => {
                command = Some(other.to_string());
                break;
            }
        }
    }
    Ok((startup, command))
}

fn read_input() -> Result<Value, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    canonical::parse_strict(&buf).map_err(|e| format!("parse json: {e:?}"))
}

fn err_value(message: &str) -> Value {
    json!({"ok": false, "error": message})
}

fn as_i64(input: &Value, field: &str) -> Result<i64, String> {
    input[field]
        .as_i64()
        .ok_or_else(|| format!("{field} must be an integer"))
}

fn as_path(input: &Value, field: &str) -> Result<PathBuf, String> {
    let value = input[field]
        .as_str()
        .ok_or_else(|| format!("{field} must be a path string"))?;
    Ok(PathBuf::from(value))
}

fn required_startup<'a>(path: Option<&'a Path>, flag: &str) -> Result<&'a Path, String> {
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

fn write_bytes(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    if private {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T, private: bool) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| format!("serialize json: {e}"))?;
    write_bytes(path, &bytes, private)
}

fn load_pk(path: &Path) -> Result<ProvingKey<Bls12_381>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read pk: {e}"))?;
    ProvingKey::<Bls12_381>::deserialize_compressed(&mut bytes.as_slice())
        .map_err(|e| format!("deserialize pk: {e}"))
}

fn read_secret(path: &Path) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read secret: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("secret must be 32 bytes, got {}", v.len()))
}

fn dispatch(command: &str, startup: &Startup) -> Result<Value, String> {
    let input = read_input()?;
    match command {
        "setup" => {
            let pk_path = as_path(&input, "pk_path")?;
            let vk_path = as_path(&input, "vk_path")?;
            let started = Instant::now();
            let artifacts = o2::setup(&mut OsRng).map_err(|e| format!("O2 setup: {e:?}"))?;
            let setup_ms = started.elapsed().as_millis();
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
                "relation_id": o2::RELATION_ID,
                "setup_ms": setup_ms,
                "pk_bytes": pk_bytes.len(),
                "vk_bytes": vk_bytes.len(),
                "pk_path": pk_path.to_string_lossy(),
                "vk_path": vk_path.to_string_lossy(),
            }))
        }
        "anchor-setup" => {
            let secret_path = as_path(&input, "anchor_secret_path")?;
            let config_path = as_path(&input, "anchor_config_path")?;
            let issuer = Ac1AnchorIssuer::generate(&mut OsRng);
            write_bytes(&secret_path, &issuer.signing_key_bytes(), true)?;
            let approval_issuer_id = input["approval_issuer_id"]
                .as_str()
                .ok_or("approval_issuer_id required")?
                .to_string();
            let approval_key_id = input["approval_key_id"]
                .as_str()
                .ok_or("approval_key_id required")?
                .to_string();
            let approval_public_key_hex = input["approval_public_key_hex"]
                .as_str()
                .ok_or("approval_public_key_hex required")?;
            let config = AnchorIssuerConfig::new(
                issuer.issuer_id_for_config(),
                issuer.key_id_for_config(),
                &issuer.verifying_key(),
                approval_issuer_id,
                approval_key_id,
                approval_public_key_hex,
            )
            .map_err(|e| format!("anchor config: {e:?}"))?;
            write_json(&config_path, &config, false)?;
            Ok(json!({
                "ok": true,
                "anchor_issuer_id": config.anchor_issuer_id,
                "anchor_key_id": config.anchor_key_id,
                "anchor_public_key_sha256": config.anchor_public_key_sha256,
            }))
        }
        "holder-random" => {
            let random_path = as_path(&input, "random_path")?;
            let material = Ac1RandomMaterial::generate_with_os_rng();
            write_json(&random_path, &material, true)?;
            Ok(json!({"ok": true, "random_path": random_path.to_string_lossy()}))
        }
        "verifier-config-init" => {
            let anchor_config_path = as_path(&input, "anchor_config_path")?;
            let vk_path = as_path(&input, "vk_path")?;
            let output_path = as_path(&input, "output_path")?;
            let anchor_config = AnchorIssuerConfig::load_from_trusted_location(&anchor_config_path)
                .map_err(|e| format!("anchor config: {e:?}"))?;
            let vk_bytes = std::fs::read(&vk_path).map_err(|e| format!("read vk: {e}"))?;
            let config = O2VerifierConfig::new(&anchor_config, &vk_bytes)?;
            write_json(&output_path, &config, false)?;
            Ok(json!({
                "ok": true,
                "config_digest": config.config_digest,
                "relation_id": config.relation_id,
                "groth16_vk_sha256": config.groth16_vk_sha256,
            }))
        }
        "anchor-issue" => {
            let anchor_config_path =
                required_startup(startup.anchor_config.as_deref(), "--anchor-issuer-config")?;
            let aa_trust_path =
                required_startup(startup.aa_trust_config.as_deref(), "--aa-trust-config")?;
            let secret_path =
                required_startup(startup.anchor_secret.as_deref(), "--anchor-secret")?;
            let now = trusted_now(startup.now)?;
            let config = AnchorIssuerConfig::load_from_trusted_location(anchor_config_path)
                .map_err(|e| format!("anchor config: {e:?}"))?;
            let aa_trust = T1TrustConfig::load(aa_trust_path)
                .map_err(|e| format!("aa trust config: {e:?}"))?;
            let secret_bytes = read_secret(secret_path)?;
            let issuer = Ac1AnchorIssuer::from_secret_bytes(&secret_bytes);
            let approval: SignedApprovalView = serde_json::from_value(input["approval"].clone())
                .map_err(|e| format!("approval: {e}"))?;
            let credential: PublicAttributeCredential =
                serde_json::from_value(input["credential"].clone())
                    .map_err(|e| format!("credential: {e}"))?;
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("context: {e}"))?;
            let witness_input = Ac1WitnessInput {
                context,
                attribute_handle_path: as_path(&input, "attribute_handle_path")?,
                holder_witness_path: as_path(&input, "holder_witness_path")?,
                random_path: as_path(&input, "random_path")?,
            };
            let issued_at = as_i64(&input, "issued_at")?;
            let expires_at = as_i64(&input, "expires_at")?;
            let (anchor, public) = issue_anchor(
                &issuer,
                &config,
                &aa_trust,
                &approval,
                &credential,
                &witness_input.context,
                &witness_input,
                issued_at,
                expires_at,
                now,
            )?;
            Ok(json!({
                "ok": true,
                "anchor": anchor,
                "public_inputs": public,
                "trusted_now": now,
            }))
        }
        "prove" => {
            let context: CredentialContext = serde_json::from_value(input["context"].clone())
                .map_err(|e| format!("context: {e}"))?;
            let witness_input = Ac1WitnessInput {
                context,
                attribute_handle_path: as_path(&input, "attribute_handle_path")?,
                holder_witness_path: as_path(&input, "holder_witness_path")?,
                random_path: as_path(&input, "random_path")?,
            };
            let (witness, _public, public_view) = build_witness(&witness_input)?;
            let pk = load_pk(&as_path(&input, "pk_path")?)?;
            let started = Instant::now();
            let proof = o2::prove(&pk, &public_view.parse()?, &witness, &mut OsRng)
                .map_err(|e| format!("O2 prove: {e:?}"))?;
            let prove_ms = started.elapsed().as_millis();
            let mut proof_bytes = Vec::new();
            proof
                .serialize_compressed(&mut proof_bytes)
                .map_err(|e| format!("serialize proof: {e}"))?;
            Ok(json!({
                "ok": true,
                "relation_id": o2::RELATION_ID,
                "proof_hex": hex::encode(&proof_bytes),
                "proof_bytes": proof_bytes.len(),
                "public_inputs": public_view,
                "prove_ms": prove_ms,
            }))
        }
        "gate" => {
            let config_path =
                required_startup(startup.verifier_config.as_deref(), "--verifier-config")?;
            let db_path = required_startup(startup.nullifier_db.as_deref(), "--nullifier-db")?;
            let now = trusted_now(startup.now)?;
            let config = O2VerifierConfig::load_from_trusted_location(config_path)?;
            let anchor: Ac1Anchor = serde_json::from_value(input["anchor"].clone())
                .map_err(|e| format!("anchor: {e}"))?;
            let submitted_public: Ac1PublicInputsView =
                serde_json::from_value(input["submitted_public"].clone())
                    .map_err(|e| format!("submitted_public: {e}"))?;
            let anchor_config_view = config.anchor_config_view();
            verify_anchor(&anchor, &anchor_config_view, &submitted_public, now)?;

            let expected_operation_id = input["operation_id"]
                .as_str()
                .ok_or("operation_id must be a string")?;
            let expected_binding_digest = input["binding_digest"]
                .as_str()
                .ok_or("binding_digest must be a string")?;
            let expected_link = input["execution_link_tag"]
                .as_str()
                .ok_or("execution_link_tag must be a string")?;
            if expected_operation_id != anchor.operation_id
                || expected_binding_digest != anchor.binding_digest
                || expected_link != anchor.execution_link_tag
            {
                return Err("AC1_EXECUTION_TAG_MISMATCH".to_string());
            }

            let proof_hex = input["proof_hex"]
                .as_str()
                .ok_or("proof_hex must be a string")?;
            let proof_bytes =
                hex::decode(proof_hex).map_err(|_| "proof_hex invalid".to_string())?;
            let proof = Proof::<Bls12_381>::deserialize_compressed(&mut proof_bytes.as_slice())
                .map_err(|e| format!("proof deserialize: {e}"))?;
            let vk = config.groth16_vk()?;
            let started = Instant::now();
            let verified = o2::verify_raw(&vk, &submitted_public.parse()?.as_vec(), &proof);
            let verify_ms = started.elapsed().as_millis();
            if !verified {
                return Err("O2_GROTH16_VERIFY_FAILED".to_string());
            }

            let created_at = as_i64(&input, "created_at")?;
            let store = NullifierStore::open(db_path)?;
            let decision = store.consume(&ConsumeRequest {
                nullifier: &submitted_public.nullifier,
                operation_id: &anchor.operation_id,
                binding_digest: &anchor.binding_digest,
                approval_id: &anchor.public_inputs.approval_tag,
                created_at,
            })?;
            if !decision.accepted() {
                return Err(format!("NULLIFIER_REJECTED: {}", decision.as_str()));
            }
            Ok(json!({
                "ok": true,
                "result": {
                    "decision": decision.as_str(),
                    "relation_id": config.relation_id,
                    "public_inputs": submitted_public,
                    "approval_tag": anchor.public_inputs.approval_tag,
                    "op_digest": anchor.public_inputs.op_digest,
                    "nullifier": anchor.public_inputs.nullifier,
                    "operation_id": anchor.operation_id,
                    "binding_digest": anchor.binding_digest,
                    "execution_link_tag": anchor.execution_link_tag,
                    "anchor_tag": anchor.anchor_tag,
                    "anchor_domain": AC1_ANCHOR_DOMAIN,
                    "proof_bytes": proof_bytes.len(),
                    "verify_ms": verify_ms,
                }
            }))
        }
        "init-db" => {
            let db_path = as_path(&input, "db_path")?;
            let _store = NullifierStore::init(&db_path)?;
            Ok(json!({"ok": true, "db_path": db_path.to_string_lossy()}))
        }
        "store" => {
            let db_path = as_path(&input, "db_path")?;
            let nullifier = input["nullifier"].as_str().ok_or("store needs nullifier")?;
            let store = NullifierStore::open(&db_path)?;
            Ok(json!({
                "ok": true,
                "row": store.get(nullifier)?,
                "count": store.count()?,
            }))
        }
        other => Err(format!("unknown command: {other}")),
    }
}

fn main() {
    let (startup, command) = match parse_startup() {
        Ok(parsed) => parsed,
        Err(error) => {
            println!("{}", err_value(&error));
            return;
        }
    };
    let result = match command.as_deref() {
        Some(command) => dispatch(command, &startup),
        None => Err("missing command".to_string()),
    };
    match result {
        Ok(value) => println!(
            "{}",
            serde_json::to_string(&value).expect("serialize output")
        ),
        Err(error) => println!("{}", err_value(&error)),
    }
}
