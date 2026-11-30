//! P2.2.1-T2 tests: independent Anchor Issuer and final Gate binding.
//!
//! All signature tests use real Ed25519. D-group tests invoke the real zkcli
//! and therefore use real P2.1.1 Groth16 setup/prove/verify.

use agent_iam_zkp_iam_integration::anchor::{
    issue_anchor, verify_anchor, AnchorIssuer, AnchorIssuerConfig, AnchorVerifierTrust,
    SignedApprovalView,
};
use agent_iam_zkp_iam_integration::attribute_authority::AttributeAuthority;
use agent_iam_zkp_iam_integration::attribute_credential::{
    verify_context, verify_signature, CredentialContext, PublicAttributeCredential,
};
use agent_iam_zkp_iam_integration::bridge::PublicInputsView;
use agent_iam_zkp_iam_integration::canonical;
use agent_iam_zkp_iam_integration::credential_binding::{fr_dec, s};
use agent_iam_zkp_iam_integration::t1_trust_config::T1TrustConfig;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

const NOW: i64 = 1_800_000_000;
const EXPIRES: i64 = NOW + 3600;

fn payload_value() -> Value {
    json!({
        "issuer": "approval-issuer-1",
        "agent_id": "agent-iam-1",
        "provider_id": "scim-provider-1",
        "tenant_id": "tenant-1",
        "member_id": "member-1",
        "group_id": "team-alpha",
        "operation": "AddMember",
        "request_ref": "req-t2",
        "request_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "approval_nonce": "nonce-t2",
        "policy_version": 1,
        "issued_at": NOW,
        "expires_at": EXPIRES,
        "status": "ACTIVE"
    })
}

fn payload_map() -> BTreeMap<String, Value> {
    let obj = payload_value().as_object().unwrap().clone();
    obj.into_iter().collect()
}

fn sign_approval(key: &SigningKey, payload: BTreeMap<String, Value>) -> SignedApprovalView {
    let bytes = canonical::canonical_bytes(&Value::Object(payload.clone().into_iter().collect()))
        .expect("approval payload canonical");
    let sig = key.sign(&bytes);
    SignedApprovalView {
        payload,
        signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
    }
}

fn context(approval_digest: &str) -> CredentialContext {
    serde_json::from_value(json!({
        "provider_id": "scim-provider-1",
        "tenant_id": "tenant-1",
        "client_id": "iam-client-1",
        "endpoint_scope": "GroupMembership",
        "request_ref": "req-t2",
        "member_id": "member-1",
        "group_id": "team-alpha",
        "operation": "AddMember",
        "if_match": "\"v1\"",
        "request_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "approval_digest": approval_digest,
        "approval_nonce": "nonce-t2",
        "policy_version": 1
    }))
    .unwrap()
}

fn resign_credential(
    aa: &AttributeAuthority,
    mut credential: PublicAttributeCredential,
) -> PublicAttributeCredential {
    let bytes = credential.signing_bytes().unwrap();
    let key = SigningKey::from_bytes(&aa.signing_key_bytes());
    credential.signature = hex::encode(key.sign(&bytes).to_bytes());
    credential
}

struct Env {
    approval_key: SigningKey,
    issuer: AnchorIssuer,
    anchor_trust: AnchorIssuerConfig,
    aa: AttributeAuthority,
    aa_trust: T1TrustConfig,
    approval: SignedApprovalView,
    ctx: CredentialContext,
    credential: PublicAttributeCredential,
    anchor: agent_iam_zkp_iam_integration::anchor::ApprovalAnchor,
}

impl Env {
    fn new() -> Self {
        let approval_key = SigningKey::generate(&mut OsRng);
        let approval = sign_approval(&approval_key, payload_map());
        let digest = approval.approval_digest().unwrap();
        let ctx = context(&digest);
        let issuer = AnchorIssuer::generate(&mut OsRng);
        let approval_pk_hex = hex::encode(approval_key.verifying_key().to_bytes());
        let anchor_trust = AnchorIssuerConfig::new(
            issuer.issuer_id().to_string(),
            issuer.key_id().to_string(),
            &issuer.verifying_key(),
            "approval-issuer-1".to_string(),
            "iaa-key-1".to_string(),
            &approval_pk_hex,
        )
        .unwrap();
        let aa = AttributeAuthority::generate(&mut OsRng).unwrap();
        let aa_trust = T1TrustConfig::new(
            aa.issuer_id().to_string(),
            aa.key_id().to_string(),
            &aa.verifying_key(),
        );
        let (credential, _) = aa
            .issue_credential(&ctx, s(101), s(202), NOW, EXPIRES, NOW)
            .unwrap();
        let anchor = issue_anchor(
            &issuer,
            &anchor_trust,
            &aa_trust,
            &approval,
            &credential,
            &ctx,
            NOW,
            EXPIRES,
            NOW,
        )
        .unwrap();
        Self {
            approval_key,
            issuer,
            anchor_trust,
            aa,
            aa_trust,
            approval,
            ctx,
            credential,
            anchor,
        }
    }

    fn trust(&self) -> AnchorVerifierTrust {
        self.anchor_trust.verifier_trust().unwrap()
    }

    fn verify(&self) -> Result<(), agent_iam_zkp_iam_integration::anchor::AnchorError> {
        verify_anchor(
            &self.anchor,
            &self.trust(),
            &self.credential,
            &self.ctx,
            &self.credential.public_inputs,
            NOW,
        )
    }

    fn mutated_approval(&self, key: &str, value: Value) -> SignedApprovalView {
        let mut payload = self.approval.payload.clone();
        payload.insert(key.to_string(), value);
        sign_approval(&self.approval_key, payload)
    }

    fn other_approval(&self) -> SignedApprovalView {
        self.mutated_approval("approval_nonce", json!("nonce-t2-other"))
    }
}

// ---------------- A. IAM Approval verification (real Ed25519) ----------------

#[test]
fn t2_a01_valid_approval_verifies() {
    let env = Env::new();
    let digest = agent_iam_zkp_iam_integration::anchor::verify_approval(
        &env.approval,
        &env.anchor_trust,
        &env.ctx,
        NOW,
    )
    .unwrap();
    assert_eq!(digest, env.ctx.approval_digest);
}

#[test]
fn t2_a02_invalid_approval_signature_rejected() {
    let mut env = Env::new();
    env.approval = sign_approval(
        &SigningKey::generate(&mut OsRng),
        env.approval.payload.clone(),
    );
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &env.approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a03_unknown_approval_issuer_rejected() {
    let env = Env::new();
    let approval = env.mutated_approval("issuer", json!("attacker-issuer"));
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a04_tampered_request_ref_rejected() {
    let env = Env::new();
    let approval = env.mutated_approval("request_ref", json!("req-attacker"));
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a05_tampered_operation_rejected() {
    let env = Env::new();
    let approval = env.mutated_approval("operation", json!("RemoveMember"));
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a06_tampered_member_rejected() {
    let env = Env::new();
    let approval = env.mutated_approval("member_id", json!("member-2"));
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a07_tampered_tenant_rejected() {
    let env = Env::new();
    let approval = env.mutated_approval("tenant_id", json!("tenant-2"));
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a08_extra_approval_field_rejected() {
    let env = Env::new();
    let mut payload = env.approval.payload.clone();
    payload.insert("clearance".to_string(), json!(5));
    let approval = sign_approval(&env.approval_key, payload);
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a09_expired_approval_rejected() {
    let env = Env::new();
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &env.approval,
        &env.anchor_trust,
        &env.ctx,
        EXPIRES
    )
    .is_err());
}

#[test]
fn t2_a10_non_active_approval_rejected() {
    let env = Env::new();
    let approval = env.mutated_approval("status", json!("REVOKED"));
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

#[test]
fn t2_a11_payload_only_digest_is_not_object_digest() {
    let env = Env::new();
    let object_digest = env.approval.approval_digest().unwrap();
    let payload_digest = format!(
        "sha256:{}",
        canonical::sha256_hex(
            &canonical::canonical_bytes(&Value::Object(
                env.approval.payload.clone().into_iter().collect()
            ))
            .unwrap()
        )
    );
    assert_ne!(object_digest, payload_digest);
}

#[test]
fn t2_a12_non_ascii_approval_value_rejected_by_canonical_profile() {
    let env = Env::new();
    let mut payload = env.approval.payload.clone();
    payload.insert("member_id".to_string(), json!("成员-1"));
    let approval = SignedApprovalView {
        payload,
        signature_b64: env.approval.signature_b64.clone(),
    };
    assert!(agent_iam_zkp_iam_integration::anchor::verify_approval(
        &approval,
        &env.anchor_trust,
        &env.ctx,
        NOW
    )
    .is_err());
}

// ---------------- B. AA Credential validation (real Ed25519) ----------------

#[test]
fn t2_b01_valid_credential_signature_and_context() {
    let env = Env::new();
    let vk = env.aa_trust.verifying_key().unwrap();
    assert!(verify_signature(&env.credential, &vk, &env.aa_trust.aa_key_id).is_ok());
    assert!(verify_context(&env.credential, &env.ctx, NOW).is_ok());
}

#[test]
fn t2_b02_forged_credential_signature_rejected() {
    let env = Env::new();
    let attacker = SigningKey::generate(&mut OsRng);
    let mut credential = env.credential.clone();
    let bytes = credential.signing_bytes().unwrap();
    credential.signature = hex::encode(attacker.sign(&bytes).to_bytes());
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

#[test]
fn t2_b03_unknown_aa_key_id_rejected() {
    let env = Env::new();
    let bad_trust = T1TrustConfig::new(
        env.aa_trust.aa_issuer_id.clone(),
        "attacker-key".to_string(),
        &env.aa.verifying_key(),
    );
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &bad_trust,
        &env.approval,
        &env.credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

#[test]
fn t2_b04_expired_credential_rejected() {
    let env = Env::new();
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &env.credential,
        &env.ctx,
        NOW,
        EXPIRES,
        EXPIRES
    )
    .is_err());
}

#[test]
fn t2_b05_credential_context_mismatch_rejected() {
    let env = Env::new();
    let mut ctx = env.ctx.clone();
    ctx.request_ref = "req-changed".to_string();
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &env.credential,
        &ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

#[test]
fn t2_b06_resigned_attribute_commit_rejected() {
    let env = Env::new();
    let mut credential = env.credential.clone();
    credential.attribute_commit = fr_dec(s(999));
    let credential = resign_credential(&env.aa, credential);
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

#[test]
fn t2_b07_resigned_holder_commit_rejected() {
    let env = Env::new();
    let mut credential = env.credential.clone();
    credential.holder_commit = fr_dec(s(888));
    let credential = resign_credential(&env.aa, credential);
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

#[test]
fn t2_b08_resigned_nullifier_rejected() {
    let env = Env::new();
    let mut credential = env.credential.clone();
    credential.nullifier = fr_dec(s(777));
    let credential = resign_credential(&env.aa, credential);
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

#[test]
fn t2_b09_resigned_subject_binding_rejected() {
    let env = Env::new();
    let mut credential = env.credential.clone();
    credential.subject_binding = fr_dec(s(666));
    let credential = resign_credential(&env.aa, credential);
    assert!(issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW
    )
    .is_err());
}

// ---------------- C. Anchor verification and binding (real Ed25519) ----------------

#[test]
fn t2_c01_valid_anchor_verifies() {
    assert!(Env::new().verify().is_ok());
}

#[test]
fn t2_c02_anchor_signature_forged_rejected() {
    let mut env = Env::new();
    let attacker = SigningKey::generate(&mut OsRng);
    env.anchor.signature = hex::encode(
        attacker
            .sign(&env.anchor.signing_bytes().unwrap())
            .to_bytes(),
    );
    assert!(env.verify().is_err());
}

#[test]
fn t2_c03_unknown_anchor_issuer_rejected() {
    let mut env = Env::new();
    let other = AnchorIssuer::generate(&mut OsRng);
    let other_trust = AnchorIssuerConfig::new(
        other.issuer_id().to_string(),
        other.key_id().to_string(),
        &other.verifying_key(),
        "approval-issuer-1".to_string(),
        "iaa-key-1".to_string(),
        &hex::encode(env.approval_key.verifying_key().to_bytes()),
    )
    .unwrap();
    env.anchor = issue_anchor(
        &other,
        &other_trust,
        &env.aa_trust,
        &env.approval,
        &env.credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW,
    )
    .unwrap();
    assert!(env.verify().is_err());
}

#[test]
fn t2_c04_expired_anchor_rejected() {
    let mut env = Env::new();
    env.anchor.expires_at = NOW;
    let key = SigningKey::from_bytes(&env.issuer.signing_key_bytes());
    env.anchor.signature = hex::encode(key.sign(&env.anchor.signing_bytes().unwrap()).to_bytes());
    assert!(env.verify().is_err());
}

#[test]
fn t2_c05_modified_anchor_field_rejected() {
    let mut env = Env::new();
    env.anchor.approval_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();
    assert!(env.verify().is_err());
}

#[test]
fn t2_c06_anchor_for_other_approval_rejected() {
    let env = Env::new();
    let other = env.other_approval();
    let other_digest = other.approval_digest().unwrap();
    let mut other_ctx = context(&other_digest);
    other_ctx.approval_nonce = "nonce-t2-other".to_string();
    let other_credential = env
        .aa
        .issue_credential(&other_ctx, s(101), s(202), NOW, EXPIRES, NOW)
        .unwrap()
        .0;
    let other_anchor = issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &other,
        &other_credential,
        &other_ctx,
        NOW,
        EXPIRES,
        NOW,
    )
    .unwrap();
    assert!(verify_anchor(
        &other_anchor,
        &env.trust(),
        &env.credential,
        &env.ctx,
        &env.credential.public_inputs,
        NOW
    )
    .is_err());
}

#[test]
fn t2_c07_anchor_for_other_credential_rejected() {
    let env = Env::new();
    let other_credential = env
        .aa
        .issue_credential(&env.ctx, s(333), s(444), NOW, EXPIRES, NOW)
        .unwrap()
        .0;
    assert!(verify_anchor(
        &env.anchor,
        &env.trust(),
        &other_credential,
        &env.ctx,
        &other_credential.public_inputs,
        NOW
    )
    .is_err());
}

#[test]
fn t2_c08_anchor_public_input_mismatch_rejected() {
    let env = Env::new();
    let mut public = env.credential.public_inputs.clone();
    public.op_digest = fr_dec(s(123456789));
    assert!(verify_anchor(
        &env.anchor,
        &env.trust(),
        &env.credential,
        &env.ctx,
        &public,
        NOW
    )
    .is_err());
}

#[test]
fn t2_c09_duplicate_anchor_issuance_is_idempotent() {
    let env = Env::new();
    let again = issue_anchor(
        &env.issuer,
        &env.anchor_trust,
        &env.aa_trust,
        &env.approval,
        &env.credential,
        &env.ctx,
        NOW,
        EXPIRES,
        NOW,
    )
    .unwrap();
    assert_eq!(env.anchor, again);
}

#[test]
fn t2_c10_duplicate_json_key_rejected() {
    assert!(canonical::parse_strict::<Value>("{\"a\":1,\"a\":2}").is_err());
}

#[test]
fn t2_c11_anchor_contains_no_private_fields() {
    let env = Env::new();
    let bytes = serde_json::to_vec(&env.anchor).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    for secret in [
        "clearance",
        "attribute_blinding",
        "holder_secret",
        "holder_blinding",
    ] {
        assert!(!text.contains(secret));
    }
}

#[test]
fn t2_c12_anchor_binds_all_five_public_inputs() {
    let env = Env::new();
    let view: PublicInputsView = env.anchor.public_inputs.clone();
    assert_eq!(view.approval_id, env.credential.public_inputs.approval_id);
    assert_eq!(
        view.approval_commit,
        env.credential.public_inputs.approval_commit
    );
    assert_eq!(
        view.policy_version,
        env.credential.public_inputs.policy_version
    );
    assert_eq!(view.op_digest, env.credential.public_inputs.op_digest);
    assert_eq!(view.nullifier, env.credential.public_inputs.nullifier);
}

// ---------------- D. Real CLI + real Groth16 gate path ----------------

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
    assert_eq!(out["ok"], json!(true), "zkcli {args:?}: {out}");
    out
}

struct CliEnv {
    _dir: TempDir,
    config: PathBuf,
    db: PathBuf,
    context: Value,
    credential: Value,
    anchor: Value,
    proof: Value,
}

impl CliEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let pk = root.join("pk.bin");
        let vk = root.join("vk.bin");
        let db = root.join("nullifier.sqlite3");
        let aa_secret = root.join("aa_secret.bin");
        let aa_trust = root.join("aa_trust.json");
        let anchor_secret = root.join("anchor_secret.bin");
        let anchor_trust = root.join("anchor_trust.json");
        let config = root.join("verifier_config.json");
        let holder = root.join("holder.private.json");
        let handle = root.join("attribute.private.json");

        let seed = Env::new();
        let context = serde_json::to_value(&seed.ctx).unwrap();
        let approval = serde_json::to_value(&seed.approval).unwrap();

        run(
            &["setup"],
            &json!({"pk_path": pk.to_string_lossy(), "vk_path": vk.to_string_lossy()}),
        );
        run(&["init-db"], &json!({"db_path": db.to_string_lossy()}));
        run(
            &["aa-setup"],
            &json!({"aa_secret_path": aa_secret.to_string_lossy(), "trust_config_path": aa_trust.to_string_lossy()}),
        );
        run(
            &["anchor-setup"],
            &json!({
                "anchor_secret_path": anchor_secret.to_string_lossy(),
                "anchor_config_path": anchor_trust.to_string_lossy(),
                "approval_issuer_id": "approval-issuer-1",
                "approval_key_id": "iaa-key-1",
                "approval_public_key_hex": hex::encode(seed.approval_key.verifying_key().to_bytes()),
            }),
        );
        run(
            &["t2-verifier-config-init"],
            &json!({
                "aa_trust_config_path": aa_trust.to_string_lossy(),
                "anchor_config_path": anchor_trust.to_string_lossy(),
                "vk_path": vk.to_string_lossy(),
                "output_path": config.to_string_lossy(),
                "config_id": "verifier-config-t2-test",
                "config_version": 2,
            }),
        );
        let holder_out = run(
            &["holder-prepare"],
            &json!({
                "context": context,
                "holder_witness_path": holder.to_string_lossy(),
            }),
        );
        let credential = run(
            &["aa-issue"],
            &json!({
                "context": context,
                "aa_secret_path": aa_secret.to_string_lossy(),
                "holder_commit": holder_out["holder_commit"],
                "nullifier": holder_out["nullifier"],
                "issued_at": NOW,
                "expires_at": EXPIRES,
                "now": NOW,
                "attribute_handle_path": handle.to_string_lossy(),
            }),
        )["credential"]
            .clone();
        let anchor = run(
            &[
                "--anchor-issuer-config",
                anchor_trust.to_str().unwrap(),
                "--aa-trust-config",
                aa_trust.to_str().unwrap(),
                "--anchor-secret",
                anchor_secret.to_str().unwrap(),
                "--now",
                "1800000000",
                "anchor-issue",
            ],
            &json!({
                "approval": approval,
                "credential": credential,
                "context": context,
                "issued_at": NOW,
                "expires_at": EXPIRES,
            }),
        )["anchor"]
            .clone();
        let proof = run(
            &[
                "--verifier-config",
                config.to_str().unwrap(),
                "prove-credential",
            ],
            &json!({
                "context": context,
                "credential": credential,
                "attribute_handle_path": handle.to_string_lossy(),
                "holder_witness_path": holder.to_string_lossy(),
                "pk_path": pk.to_string_lossy(),
                "now": NOW,
            }),
        );
        Self {
            _dir: dir,
            config,
            db,
            context,
            credential,
            anchor,
            proof,
        }
    }

    fn base_payload(&self) -> Value {
        json!({
            "anchor": self.anchor,
            "credential": self.credential,
            "context": self.context,
            "submitted_public": self.proof["public_inputs"],
            "proof_hex": self.proof["proof_hex"],
            "operation_id": "op-t2",
            "binding_digest": "bind-t2",
            "created_at": NOW,
        })
    }

    fn gate(&self, extra: &Value) -> Value {
        let mut payload = self.base_payload();
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                if k != "db_path" && k != "now" && k != "skip_consume" {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        run_raw(
            &[
                "--verifier-config",
                self.config.to_str().unwrap(),
                "--nullifier-db",
                self.db.to_str().unwrap(),
                "--now",
                "1800000000",
                "gate-anchor",
            ],
            &payload,
        )
    }

    fn verify(&self, extra: &Value) -> Value {
        let mut payload = self.base_payload();
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                if k != "db_path" && k != "now" && k != "skip_consume" {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        run_raw(
            &[
                "--verifier-config",
                self.config.to_str().unwrap(),
                "--now",
                "1800000000",
                "verify-anchor",
            ],
            &payload,
        )
    }
}

#[test]
fn t2_d01_real_groth16_valid_anchor_gate_accepts() {
    let env = CliEnv::new();
    let result = env.verify(&json!({}));
    assert_eq!(result["ok"], json!(true));
    assert_eq!(result["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
}

#[test]
fn t2_d02_invalid_proof_rejected_before_nullifier() {
    let env = CliEnv::new();
    let mut proof_hex = env.proof["proof_hex"].as_str().unwrap().to_string();
    let last = proof_hex.pop().unwrap();
    proof_hex.push(if last == '0' { '1' } else { '0' });
    let result = env.gate(&json!({
        "proof_hex": proof_hex,
        "skip_consume": false,
    }));
    let decision = result["result"]["decision"].as_str().unwrap_or_default();
    assert!(!decision.starts_with("ACCEPT"));
    assert_eq!(result["result"]["nullifier_decision"], Value::Null);
}

#[test]
fn t2_d03_nullifier_replay_rejected() {
    let env = CliEnv::new();
    let first = env.gate(&json!({"skip_consume": false}));
    assert_eq!(first["result"]["decision"], json!("ACCEPT_FIRST"));
    let second = env.gate(&json!({"skip_consume": false}));
    assert_ne!(second["result"]["decision"], json!("ACCEPT_FIRST"));
}

#[test]
fn t2_d04_two_operations_compete_for_one_nullifier() {
    let env = CliEnv::new();
    let a = env
        .gate(&json!({"operation_id": "op-a", "binding_digest": "bind-a", "skip_consume": false}));
    let b = env
        .gate(&json!({"operation_id": "op-b", "binding_digest": "bind-b", "skip_consume": false}));
    let decisions = [
        a["result"]["decision"].as_str().unwrap_or_default(),
        b["result"]["decision"].as_str().unwrap_or_default(),
    ];
    assert_eq!(
        decisions.iter().filter(|d| d.starts_with("ACCEPT")).count(),
        1
    );
}

#[test]
fn t2_d05_injected_trust_config_path_is_ignored() {
    let env = CliEnv::new();
    let result =
        env.verify(&json!({"trust_config_path": "attacker.json", "vk_path": "attacker.bin"}));
    assert_eq!(result["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
}

#[test]
fn t2_d06_anchor_missing_is_rejected() {
    let env = CliEnv::new();
    let payload = env.base_payload();
    let mut payload = payload;
    payload.as_object_mut().unwrap().remove("anchor");
    let out = run_raw(
        &[
            "--verifier-config",
            env.config.to_str().unwrap(),
            "--nullifier-db",
            env.db.to_str().unwrap(),
            "--now",
            "1800000000",
            "gate-anchor",
        ],
        &payload,
    );
    assert_ne!(out["ok"], json!(true));
}
