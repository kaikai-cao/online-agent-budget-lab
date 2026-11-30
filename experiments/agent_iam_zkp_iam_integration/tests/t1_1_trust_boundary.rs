//! P2.2.1-T1.1 targeted trust-boundary repair tests.
//!
//! A: verifier trust root pinning through real CLI processes.
//! B: AA issuance / holder / prover boundary.
//! C: joint (tenant_id, member_id) registry lookup.
//! D: legacy nonce-derived blinding regression.

use agent_iam_zkp::relation::{poseidon_hash_native, Scalar};
use agent_iam_zkp_iam_integration::attribute_authority::{AttributeAuthority, AttributeError};
use agent_iam_zkp_iam_integration::attribute_credential::{
    verify_context, CredentialContext,
};
use agent_iam_zkp_iam_integration::bridge::DOMAIN_BLINDING;
use agent_iam_zkp_iam_integration::credential_binding::{fr_dec, hash_to_fr, s};
use agent_iam_zkp_iam_integration::private_witness::PrivateWitness;
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const NOW: i64 = 1_800_000_000;
const EXPIRES: i64 = NOW + 3600;

fn ctx_value() -> Value {
    json!({
        "provider_id": "scim-provider-1",
        "tenant_id": "tenant-1",
        "client_id": "iam-client-1",
        "endpoint_scope": "GroupMembership",
        "request_ref": "req-t1",
        "member_id": "member-1",
        "group_id": "team-alpha",
        "operation": "AddMember",
        "if_match": "\"v1\"",
        "request_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "approval_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "approval_nonce": "nonce-t1",
        "policy_version": 1
    })
}

fn credential_context() -> CredentialContext {
    serde_json::from_value(ctx_value()).unwrap()
}

fn run_raw(args: &[&str], payload: &Value) -> Value {
    let out: Output = Command::new(env!("CARGO_BIN_EXE_zkcli"))
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(payload.to_string().as_bytes())?;
            child.wait_with_output()
        })
        .expect("zkcli spawn");
    assert!(out.status.success(), "zkcli exit {:?}", out.status);
    let stdout = String::from_utf8(out.stdout).unwrap();
    serde_json::from_str(stdout.trim()).unwrap_or_else(|_| json!({"ok": false, "raw": stdout}))
}

fn run(args: &[&str], payload: &Value) -> Value {
    let out = run_raw(args, payload);
    assert_eq!(out["ok"], json!(true), "zkcli args={args:?}: {out}");
    out
}

struct Env {
    _dir: TempDir,
    pk_path: PathBuf,
    vk_path: PathBuf,
    aa_secret: PathBuf,
    _aa_trust: PathBuf,
    config: PathBuf,
    holder_path: PathBuf,
    handle_path: PathBuf,
    db_path: PathBuf,
    context: Value,
    credential: Value,
    proof: Option<Value>,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pk_path = root.join("pk.bin");
        let vk_path = root.join("vk.bin");
        let aa_secret = root.join("aa_secret.bin");
        let aa_trust = root.join("aa_trust.json");
        let config = root.join("verifier_config.json");
        let holder_path = root.join("holder.private.json");
        let handle_path = root.join("attribute.private.json");
        let db_path = root.join("nullifier.sqlite3");

        run(
            &["setup"],
            &json!({
                "pk_path": pk_path.to_string_lossy(),
                "vk_path": vk_path.to_string_lossy(),
            }),
        );
        run(
            &["init-db"],
            &json!({"db_path": db_path.to_string_lossy()}),
        );
        run(
            &["aa-setup"],
            &json!({
                "aa_secret_path": aa_secret.to_string_lossy(),
                "trust_config_path": aa_trust.to_string_lossy(),
            }),
        );
        run(
            &["verifier-config-init"],
            &json!({
                "aa_trust_config_path": aa_trust.to_string_lossy(),
                "vk_path": vk_path.to_string_lossy(),
                "output_path": config.to_string_lossy(),
                "config_id": "verifier-config-experiment-1",
                "config_version": 1,
            }),
        );
        let holder = run(
            &["holder-prepare"],
            &json!({
                "context": ctx_value(),
                "holder_witness_path": holder_path.to_string_lossy(),
            }),
        );
        let issued = run(
            &["aa-issue"],
            &json!({
                "context": ctx_value(),
                "aa_secret_path": aa_secret.to_string_lossy(),
                "holder_commit": holder["holder_commit"],
                "nullifier": holder["nullifier"],
                "issued_at": NOW,
                "expires_at": EXPIRES,
                "now": NOW,
                "attribute_handle_path": handle_path.to_string_lossy(),
            }),
        );
        Self {
            _dir: dir,
            pk_path,
            vk_path,
            aa_secret,
            _aa_trust: aa_trust,
            config,
            holder_path,
            handle_path,
            db_path,
            context: ctx_value(),
            credential: issued["credential"].clone(),
            proof: None,
        }
    }

    fn prove_with_pk(&self, pk_path: &Path, extra: &Value) -> Value {
        let mut payload = json!({
            "context": self.context,
            "credential": self.credential,
            "attribute_handle_path": self.handle_path.to_string_lossy(),
            "holder_witness_path": self.holder_path.to_string_lossy(),
            "pk_path": pk_path.to_string_lossy(),
            "now": NOW,
        });
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (key, value) in extra_obj {
                obj.insert(key.clone(), value.clone());
            }
        }
        run_raw(
            &[
                "--verifier-config",
                self.config.to_str().unwrap(),
                "prove-credential",
            ],
            &payload,
        )
    }

    fn prepare_proof(&mut self) {
        let proof = self.prove_with_pk(&self.pk_path.clone(), &json!({}));
        assert_eq!(proof["ok"], json!(true), "{proof}");
        self.proof = Some(proof);
    }

    fn gate_values(
        &self,
        credential: &Value,
        proof: &Value,
        extra: &Value,
        config_override: Option<&Path>,
    ) -> Value {
        let mut payload = json!({
            "db_path": self.db_path.to_string_lossy(),
            "credential": credential,
            "context": self.context,
            "submitted_public": proof["public_inputs"],
            "proof_hex": proof["proof_hex"],
            "operation_id": "op-t1",
            "binding_digest": "bind-t1",
            "created_at": NOW,
            "now": NOW,
            "skip_consume": true,
        });
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (key, value) in extra_obj {
                obj.insert(key.clone(), value.clone());
            }
        }
        let config = config_override.unwrap_or(&self.config);
        run_raw(
            &["--verifier-config", config.to_str().unwrap(), "gate-credential"],
            &payload,
        )
    }

    fn gate(&self, extra: &Value, config_override: Option<&Path>) -> Value {
        let proof = self.proof.as_ref().expect("proof not prepared");
        self.gate_values(&self.credential, proof, extra, config_override)
    }
}

// ---------------- A. Verifier trust root pinning ----------------

#[test]
fn t1_1_a01_fixed_config_accepts_valid_credential_and_proof() {
    let mut env = Env::new();
    env.prepare_proof();
    let result = env.gate(&json!({}), None);
    assert_eq!(result["ok"], json!(true));
    assert_eq!(result["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
}

#[test]
fn t1_1_a02_injected_trust_config_path_is_ignored() {
    let mut env = Env::new();
    env.prepare_proof();

    let attacker_secret = env._dir.path().join("attacker_secret.bin");
    let attacker_trust = env._dir.path().join("attacker_trust.json");
    let attacker_config = env._dir.path().join("attacker_config.json");
    run(
        &["aa-setup"],
        &json!({
            "aa_secret_path": attacker_secret.to_string_lossy(),
            "trust_config_path": attacker_trust.to_string_lossy(),
        }),
    );
    run(
        &["verifier-config-init"],
        &json!({
            "aa_trust_config_path": attacker_trust.to_string_lossy(),
            "vk_path": env.vk_path.to_string_lossy(),
            "output_path": attacker_config.to_string_lossy(),
        }),
    );
    let result = env.gate(
        &json!({"trust_config_path": attacker_config.to_string_lossy()}),
        None,
    );
    assert_eq!(result["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
}

#[test]
fn t1_1_a03_injected_vk_path_is_ignored() {
    let mut env = Env::new();
    env.prepare_proof();
    let attacker_pk = env._dir.path().join("attacker_pk.bin");
    let attacker_vk = env._dir.path().join("attacker_vk.bin");
    run(
        &["setup"],
        &json!({
            "pk_path": attacker_pk.to_string_lossy(),
            "vk_path": attacker_vk.to_string_lossy(),
        }),
    );
    let result = env.gate(
        &json!({"vk_path": attacker_vk.to_string_lossy()}),
        None,
    );
    assert_eq!(result["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
}

#[test]
fn t1_1_a04_attacker_aa_key_cannot_be_used() {
    let mut env = Env::new();
    env.prepare_proof();
    let attacker = Env::new();
    let mut attacker = attacker;
    attacker.prepare_proof();
    let result = env.gate_values(
        &attacker.credential,
        attacker.proof.as_ref().unwrap(),
        &json!({}),
        None,
    );
    assert_eq!(
        result["result"]["decision"],
        json!("REJECT_CREDENTIAL_SIGNATURE")
    );
}

#[test]
fn t1_1_a05_attacker_groth16_vk_cannot_be_used() {
    let env = Env::new();
    let attacker_pk = env._dir.path().join("attacker_pk.bin");
    let attacker_vk = env._dir.path().join("attacker_vk.bin");
    run(
        &["setup"],
        &json!({
            "pk_path": attacker_pk.to_string_lossy(),
            "vk_path": attacker_vk.to_string_lossy(),
        }),
    );
    let proof = env.prove_with_pk(&attacker_pk, &json!({}));
    assert_eq!(proof["ok"], json!(true));
    let result = env.gate_values(&env.credential, &proof, &json!({}), None);
    assert_eq!(result["result"]["decision"], json!("REJECT_INVALID_PROOF"));
    let _ = attacker_vk;
}

#[test]
fn t1_1_a06_missing_verifier_config_rejected() {
    let mut env = Env::new();
    env.prepare_proof();
    let missing = env._dir.path().join("does-not-exist.json");
    let result = env.gate(&json!({}), Some(&missing));
    assert_eq!(result["ok"], json!(false));
}

#[test]
fn t1_1_a07_unknown_issuer_key_id_rejected() {
    let mut env = Env::new();
    env.prepare_proof();
    let mut credential = env.credential.clone();
    credential["key_id"] = json!("unknown-key");
    let result = env.gate_values(
        &credential,
        env.proof.as_ref().unwrap(),
        &json!({}),
        None,
    );
    assert_eq!(
        result["result"]["decision"],
        json!("REJECT_CREDENTIAL_UNKNOWN_KEY")
    );
}

#[test]
fn t1_1_a08_modified_verifier_config_detected() {
    let mut env = Env::new();
    env.prepare_proof();
    let mut config: Value =
        serde_json::from_slice(&fs::read(&env.config).unwrap()).unwrap();
    config["config_id"] = json!("attacker-modified");
    fs::write(&env.config, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let result = env.gate(&json!({}), None);
    assert_eq!(result["ok"], json!(false));
    assert!(result["error"].as_str().unwrap().contains("DigestMismatch"));
}

// ---------------- B. AA / holder / prover boundary ----------------

#[test]
fn t1_1_b01_split_flow_generates_real_proof() {
    let mut env = Env::new();
    env.prepare_proof();
    let proof = env.proof.as_ref().unwrap();
    assert_eq!(proof["ok"], json!(true));
    assert_eq!(proof["public_inputs"], env.credential["public_inputs"]);
    assert!(proof["proof_hex"].as_str().unwrap().len() > 100);
}

#[test]
fn t1_1_b02_prover_ignores_injected_aa_secret_path() {
    let env = Env::new();
    let missing = env._dir.path().join("not-an-aa-secret.bin");
    let out = env.prove_with_pk(&env.pk_path, &json!({"aa_secret_path": missing.to_string_lossy()}));
    assert_eq!(out["ok"], json!(true));
}

#[test]
fn t1_1_b03_credential_proves_after_aa_secret_deleted() {
    let mut env = Env::new();
    fs::remove_file(&env.aa_secret).unwrap();
    env.prepare_proof();
    let result = env.gate(&json!({}), None);
    assert_eq!(result["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
}

#[test]
fn t1_1_b04_modified_credential_rejected() {
    let mut env = Env::new();
    env.prepare_proof();
    let mut credential = env.credential.clone();
    credential["attribute_commit"] = json!("123456789");
    let result = env.gate_values(
        &credential,
        env.proof.as_ref().unwrap(),
        &json!({}),
        None,
    );
    assert_eq!(
        result["result"]["decision"],
        json!("REJECT_CREDENTIAL_SIGNATURE")
    );
}

#[test]
fn t1_1_b05_modified_holder_witness_rejected() {
    let env = Env::new();
    let mut holder: Value =
        serde_json::from_slice(&fs::read(&env.holder_path).unwrap()).unwrap();
    holder["holder_secret"] = json!("1");
    fs::write(
        &env.holder_path,
        serde_json::to_vec_pretty(&holder).unwrap(),
    )
    .unwrap();
    let out = env.prove_with_pk(&env.pk_path, &json!({}));
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t1_1_b06_aa_secret_not_in_prover_output() {
    let env = Env::new();
    let secret_hex = hex::encode(fs::read(&env.aa_secret).unwrap());
    let proof = env.prove_with_pk(&env.pk_path, &json!({}));
    assert_eq!(proof["ok"], json!(true));
    let proof_text = serde_json::to_string(&proof).unwrap();
    assert!(!proof_text.contains(&secret_hex));
    assert!(!proof_text.contains("aa_secret_path"));
}

// ---------------- C. Joint tenant/member registry ----------------

fn registry_json(entries: &str) -> String {
    format!(
        r#"{{"domain":"zk-iam-attribute-registry-experiment-v1","entries":{entries}}}"#
    )
}

fn authority_with_registry(json: &str) -> AttributeAuthority {
    let registry = agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::from_json(json)
        .unwrap();
    AttributeAuthority::new(
        "aa-experiment-1".into(),
        "aa-key-1".into(),
        SigningKey::generate(&mut OsRng),
        registry,
    )
}

fn issue_for(
    authority: &AttributeAuthority,
    context: &CredentialContext,
) -> Result<(Value, PrivateWitness), AttributeError> {
    use agent_iam_zkp_iam_integration::private_witness::HolderPrivateWitness;
    let holder = HolderPrivateWitness::generate(&mut OsRng);
    let (holder_commit, nullifier) = holder
        .public_commitments(context)
        .map_err(|_| AttributeError::Binding("holding commitments".into()))?;
    let (credential, handle) = authority.issue_credential_with_rng(
        context,
        holder_commit,
        nullifier,
        NOW,
        EXPIRES,
        NOW,
        &mut OsRng,
    )?;
    let private = PrivateWitness::from_parts(&handle, &holder)
        .map_err(|_| AttributeError::Binding("witness parts".into()))?;
    Ok((serde_json::to_value(credential).unwrap(), private))
}

#[test]
fn t1_1_c01_tenant1_member1_lookup_ok() {
    let authority = authority_with_registry(agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json());
    let (credential, private) = issue_for(&authority, &credential_context()).unwrap();
    assert_eq!(credential["tenant_id"], json!("tenant-1"));
    assert_eq!(private.clearance(), s(4));
}

#[test]
fn t1_1_c02_tenant2_member1_lookup_ok() {
    let authority = authority_with_registry(
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json(),
    );
    let mut context = credential_context();
    context.tenant_id = "tenant-2".into();
    let (_credential, private) = issue_for(&authority, &context).unwrap();
    assert_eq!(private.clearance(), s(5));
}

#[test]
fn t1_1_c03_absent_tenant1_member2_rejected() {
    let json = registry_json(
        r#"[{"tenant_id":"tenant-1","member_id":"member-1","clearance":4,"attribute_version":1,"valid_from":1800000000,"valid_to":1803600000,"updated_by":"experiment-fixture"},
            {"tenant_id":"tenant-2","member_id":"member-1","clearance":5,"attribute_version":1,"valid_from":1800000000,"valid_to":1803600000,"updated_by":"experiment-fixture"}]"#,
    );
    let authority = authority_with_registry(&json);
    let mut context = credential_context();
    context.member_id = "member-2".into();
    assert_eq!(issue_for(&authority, &context).unwrap_err(), AttributeError::UnknownSubject);
}

#[test]
fn t1_1_c04_tenant3_member1_rejected() {
    let authority = authority_with_registry(
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json(),
    );
    let mut context = credential_context();
    context.tenant_id = "tenant-3".into();
    assert_eq!(issue_for(&authority, &context).unwrap_err(), AttributeError::UnknownSubject);
}

#[test]
fn t1_1_c05_duplicate_joint_key_rejected() {
    let entry = r#"{"tenant_id":"tenant-1","member_id":"member-1","clearance":4,"attribute_version":1,"valid_from":1800000000,"valid_to":1803600000,"updated_by":"experiment-fixture"}"#;
    let json = registry_json(&format!("[{entry},{entry}]"));
    let registry =
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::from_json(&json);
    assert_eq!(registry.unwrap_err(), AttributeError::DuplicateJointKey);
}

#[test]
fn t1_1_c06_modified_credential_tenant_rejected() {
    let mut env = Env::new();
    env.prepare_proof();
    let mut credential = env.credential.clone();
    credential["tenant_id"] = json!("tenant-2");
    let result = env.gate_values(&credential, env.proof.as_ref().unwrap(), &json!({}), None);
    assert_eq!(
        result["result"]["decision"],
        json!("REJECT_CREDENTIAL_SIGNATURE")
    );
}

#[test]
fn t1_1_c07_tenant1_credential_rejected_for_tenant2_request() {
    let mut env = Env::new();
    env.prepare_proof();
    let mut context: CredentialContext =
        serde_json::from_value(env.context.clone()).unwrap();
    context.tenant_id = "tenant-2".into();
    let cred: agent_iam_zkp_iam_integration::attribute_credential::PublicAttributeCredential =
        serde_json::from_value(env.credential.clone()).unwrap();
    assert!(verify_context(&cred, &context, NOW).is_err());
}

// ---------------- D. Legacy blinding regression ----------------

fn legacy_attribute_blinding(nonce: &str) -> Scalar {
    hash_to_fr(DOMAIN_BLINDING, format!("attribute:{nonce}").as_bytes())
}

#[test]
fn t1_1_d01_current_blinding_not_derived_from_nonce() {
    let authority = authority_with_registry(
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json(),
    );
    let (_credential, private) = issue_for(&authority, &credential_context()).unwrap();
    let legacy = legacy_attribute_blinding(&credential_context().approval_nonce);
    assert_ne!(private.attribute_blinding(), legacy);
}

#[test]
fn t1_1_d02_finite_candidate_search_with_legacy_blinding_fails() {
    let authority = authority_with_registry(
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json(),
    );
    let (credential, _private) = issue_for(&authority, &credential_context()).unwrap();
    let target = agent_iam_zkp_iam_integration::credential_binding::fr_parse(
        credential["attribute_commit"].as_str().unwrap(),
    )
    .unwrap();
    let legacy = legacy_attribute_blinding(&credential_context().approval_nonce);
    for clearance in 3u64..=5 {
        assert_ne!(poseidon_hash_native(&[s(clearance), legacy]), target);
    }
}

#[test]
fn t1_1_d03_repeated_issuance_uses_independent_blindings() {
    let authority = authority_with_registry(
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json(),
    );
    let (_c1, p1) = issue_for(&authority, &credential_context()).unwrap();
    let (_c2, p2) = issue_for(&authority, &credential_context()).unwrap();
    assert_ne!(p1.attribute_blinding(), p2.attribute_blinding());
    assert_ne!(p1.holder_secret(), p2.holder_secret());
}

#[test]
fn t1_1_d04_legacy_generator_absent_from_production_source() {
    let source = include_str!("../src/attribute_authority.rs");
    assert!(!source.contains("zk-iam-blinding-v1"));
    assert!(!source.contains("attribute:{}"));
    assert!(!source.contains("format!(\"attribute:"));
    let _ = fr_dec(s(1));
}

#[test]
fn t1_1_d05_sequence_of_distinct_contexts_keeps_independent_blindings() {
    let authority = authority_with_registry(
        agent_iam_zkp_iam_integration::attribute_authority::AttributeRegistry::experiment_default_json(),
    );
    let mut blindings = Vec::new();
    for nonce in ["nonce-a", "nonce-b", "nonce-c"] {
        let mut context = credential_context();
        context.approval_nonce = nonce.into();
        let (_credential, private) = issue_for(&authority, &context).unwrap();
        blindings.push(fr_dec(private.attribute_blinding()));
    }
    let unique: std::collections::BTreeSet<String> = blindings.into_iter().collect();
    assert_eq!(unique.len(), 3);
}
