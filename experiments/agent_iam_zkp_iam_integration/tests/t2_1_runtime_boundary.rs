//! P2.2.1-T2.1 tests: runtime trust-boundary closure.
//!
//! A-group tests cover pinned Anchor Issuer trust roots and validity windows.
//! C-group tests exercise the real zkcli with startup-pinned roots and clock.

use agent_iam_zkp_iam_integration::anchor::{
    issue_anchor, verify_anchor, AnchorError, AnchorIssuer, AnchorIssuerConfig, ApprovalAnchor,
    SignedApprovalView,
};
use agent_iam_zkp_iam_integration::attribute_authority::AttributeAuthority;
use agent_iam_zkp_iam_integration::attribute_credential::{
    CredentialContext, PublicAttributeCredential,
};
use agent_iam_zkp_iam_integration::canonical;
use agent_iam_zkp_iam_integration::credential_binding::s;
use agent_iam_zkp_iam_integration::t1_trust_config::T1TrustConfig;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

const NOW: i64 = 1_800_000_000;
const EXPIRES: i64 = NOW + 3600;

fn approval_value(issued_at: i64, expires_at: i64, nonce: &str) -> Value {
    json!({
        "issuer": "approval-issuer-1",
        "agent_id": "agent-iam-1",
        "provider_id": "scim-provider-1",
        "tenant_id": "tenant-1",
        "member_id": "member-1",
        "group_id": "team-alpha",
        "operation": "AddMember",
        "request_ref": "req-t21",
        "request_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "approval_nonce": nonce,
        "policy_version": 1,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "status": "ACTIVE"
    })
}

fn sign_approval(key: &SigningKey, value: Value) -> SignedApprovalView {
    let payload: BTreeMap<String, Value> = value.as_object().unwrap().clone().into_iter().collect();
    let bytes = canonical::canonical_bytes(&Value::Object(payload.clone().into_iter().collect()))
        .expect("canonical approval");
    SignedApprovalView {
        payload,
        signature_b64: base64::engine::general_purpose::STANDARD
            .encode(key.sign(&bytes).to_bytes()),
    }
}

fn context_for(approval_digest: &str, nonce: &str) -> CredentialContext {
    serde_json::from_value(json!({
        "provider_id": "scim-provider-1",
        "tenant_id": "tenant-1",
        "client_id": "iam-client-1",
        "endpoint_scope": "GroupMembership",
        "request_ref": "req-t21",
        "member_id": "member-1",
        "group_id": "team-alpha",
        "operation": "AddMember",
        "if_match": "\"v1\"",
        "request_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "approval_digest": approval_digest,
        "approval_nonce": nonce,
        "policy_version": 1
    }))
    .unwrap()
}

struct Fixture {
    approval_key: SigningKey,
    issuer: AnchorIssuer,
    anchor_trust: AnchorIssuerConfig,
    aa_trust: T1TrustConfig,
    approval: SignedApprovalView,
    ctx: CredentialContext,
    credential: PublicAttributeCredential,
}

impl Fixture {
    fn new(approval_expiry: i64, credential_expiry: i64, credential_now: i64) -> Self {
        let approval_key = SigningKey::generate(&mut OsRng);
        let approval = sign_approval(
            &approval_key,
            approval_value(NOW, approval_expiry, "nonce-t21"),
        );
        let ctx = context_for(&approval.approval_digest().unwrap(), "nonce-t21");
        let issuer = AnchorIssuer::generate(&mut OsRng);
        let anchor_trust = AnchorIssuerConfig::new(
            issuer.issuer_id().to_string(),
            issuer.key_id().to_string(),
            &issuer.verifying_key(),
            "approval-issuer-1".to_string(),
            "iaa-key-t21".to_string(),
            &hex::encode(approval_key.verifying_key().to_bytes()),
        )
        .unwrap();
        let aa = AttributeAuthority::generate(&mut OsRng).unwrap();
        let aa_trust = T1TrustConfig::new(
            aa.issuer_id().to_string(),
            aa.key_id().to_string(),
            &aa.verifying_key(),
        );
        let (credential, _) = aa
            .issue_credential(
                &ctx,
                s(301),
                s(302),
                credential_now,
                credential_expiry,
                credential_now,
            )
            .unwrap();
        Self {
            approval_key,
            issuer,
            anchor_trust,
            aa_trust,
            approval,
            ctx,
            credential,
        }
    }

    fn issue(
        &self,
        issued_at: i64,
        expires_at: i64,
        now: i64,
    ) -> Result<ApprovalAnchor, AnchorError> {
        issue_anchor(
            &self.issuer,
            &self.anchor_trust,
            &self.aa_trust,
            &self.approval,
            &self.credential,
            &self.ctx,
            issued_at,
            expires_at,
            now,
        )
    }
}

// ---------------- A. Effective validity window and keypair binding ----------------

#[test]
fn t2_1_a01_approval_expiry_bounds_anchor() {
    let f = Fixture::new(NOW + 600, EXPIRES, NOW);
    assert!(f.issue(NOW, NOW + 1200, NOW).is_err());
    assert!(f.issue(NOW, NOW + 600, NOW).is_ok());
}

#[test]
fn t2_1_a02_credential_expiry_bounds_anchor() {
    let f = Fixture::new(EXPIRES, NOW + 600, NOW);
    assert!(f.issue(NOW, NOW + 1200, NOW).is_err());
    assert!(f.issue(NOW, NOW + 600, NOW).is_ok());
}

#[test]
fn t2_1_a03_future_issued_at_rejected() {
    let f = Fixture::new(EXPIRES, EXPIRES, NOW);
    assert!(matches!(
        f.issue(NOW + 1, EXPIRES, NOW),
        Err(AnchorError::AnchorIssueTime)
    ));
}

#[test]
fn t2_1_a04_expired_anchor_range_rejected() {
    let f = Fixture::new(EXPIRES, EXPIRES, NOW);
    assert!(matches!(
        f.issue(NOW, NOW, NOW),
        Err(AnchorError::AnchorIssueTime)
    ));
    assert!(matches!(
        f.issue(NOW, NOW - 1, NOW),
        Err(AnchorError::AnchorIssueTime)
    ));
}

#[test]
fn t2_1_a05_inverted_validity_rejected() {
    let f = Fixture::new(EXPIRES, EXPIRES, NOW);
    assert!(matches!(
        f.issue(NOW + 100, NOW + 50, NOW),
        Err(AnchorError::AnchorIssueTime)
    ));
}

#[test]
fn t2_1_a06_issued_before_validity_start_rejected() {
    let f = Fixture::new(EXPIRES, EXPIRES, NOW + 100);
    assert!(matches!(
        f.issue(NOW, EXPIRES, NOW + 100),
        Err(AnchorError::AnchorIssueTime)
    ));
}

#[test]
fn t2_1_a07_keypair_mismatch_rejected() {
    let f = Fixture::new(EXPIRES, EXPIRES, NOW);
    let attacker = AnchorIssuer::generate(&mut OsRng);
    assert!(matches!(
        issue_anchor(
            &attacker,
            &f.anchor_trust,
            &f.aa_trust,
            &f.approval,
            &f.credential,
            &f.ctx,
            NOW,
            EXPIRES,
            NOW,
        ),
        Err(AnchorError::AnchorIssuer) | Err(AnchorError::AnchorKeypairMismatch)
    ));
}

#[test]
fn t2_1_a08_expired_anchor_cannot_verify_with_trusted_clock() {
    let f = Fixture::new(EXPIRES, EXPIRES, NOW);
    let mut anchor = f.issue(NOW, EXPIRES, NOW).unwrap();
    anchor.expires_at = NOW - 1;
    let key = SigningKey::from_bytes(&f.issuer.signing_key_bytes());
    anchor.signature = hex::encode(key.sign(&anchor.signing_bytes().unwrap()).to_bytes());
    assert!(matches!(
        verify_anchor(
            &anchor,
            &f.anchor_trust.verifier_trust().unwrap(),
            &f.credential,
            &f.ctx,
            &f.credential.public_inputs,
            NOW,
        ),
        Err(AnchorError::AnchorTime)
    ));
}

// ---------------- C. Real CLI startup-pinned trust boundary ----------------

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

fn write_json(path: &std::path::Path, value: &Value) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

struct CliEnv {
    _dir: TempDir,
    config: PathBuf,
    db: PathBuf,
    aa_secret: PathBuf,
    aa_trust: PathBuf,
    anchor_secret: PathBuf,
    anchor_trust: PathBuf,
    approval_key: SigningKey,
    approval: Value,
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

        let seed = Fixture::new(EXPIRES, EXPIRES, NOW);
        let context = serde_json::to_value(&seed.ctx).unwrap();
        let approval = serde_json::to_value(&seed.approval).unwrap();

        run_raw(
            &["setup"],
            &json!({"pk_path": pk.to_string_lossy(), "vk_path": vk.to_string_lossy()}),
        );
        run_raw(&["init-db"], &json!({"db_path": db.to_string_lossy()}));
        run_raw(
            &["aa-setup"],
            &json!({
                "aa_secret_path": aa_secret.to_string_lossy(),
                "trust_config_path": aa_trust.to_string_lossy()
            }),
        );
        run_raw(
            &["anchor-setup"],
            &json!({
                "anchor_secret_path": anchor_secret.to_string_lossy(),
                "anchor_config_path": anchor_trust.to_string_lossy(),
                "approval_issuer_id": "approval-issuer-1",
                "approval_key_id": "iaa-key-t21",
                "approval_public_key_hex": hex::encode(seed.approval_key.verifying_key().to_bytes()),
            }),
        );
        run_raw(
            &["t2-verifier-config-init"],
            &json!({
                "aa_trust_config_path": aa_trust.to_string_lossy(),
                "anchor_config_path": anchor_trust.to_string_lossy(),
                "vk_path": vk.to_string_lossy(),
                "output_path": config.to_string_lossy(),
                "config_id": "verifier-config-t21",
                "config_version": 2,
            }),
        );
        let holder_out = run_raw(
            &["holder-prepare"],
            &json!({
                "context": context,
                "holder_witness_path": holder.to_string_lossy()
            }),
        );
        let credential = run_raw(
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
        let anchor = run_raw(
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
        let proof = run_raw(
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
            aa_secret,
            aa_trust,
            anchor_secret,
            anchor_trust,
            approval_key: seed.approval_key,
            approval,
            context,
            credential,
            anchor,
            proof,
        }
    }

    fn anchor_payload(&self) -> Value {
        json!({
            "approval": self.approval,
            "credential": self.credential,
            "context": self.context,
            "issued_at": NOW,
            "expires_at": EXPIRES,
        })
    }

    fn issue_anchor_with(&self, extra: &Value, now: i64) -> Value {
        let mut payload = self.anchor_payload();
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        run_raw(
            &[
                "--anchor-issuer-config",
                self.anchor_trust.to_str().unwrap(),
                "--aa-trust-config",
                self.aa_trust.to_str().unwrap(),
                "--anchor-secret",
                self.anchor_secret.to_str().unwrap(),
                "--now",
                &now.to_string(),
                "anchor-issue",
            ],
            &payload,
        )
    }

    fn gate_payload(&self) -> Value {
        json!({
            "anchor": self.anchor,
            "credential": self.credential,
            "context": self.context,
            "submitted_public": self.proof["public_inputs"],
            "proof_hex": self.proof["proof_hex"],
            "operation_id": "op-t21",
            "binding_digest": "bind-t21",
            "created_at": NOW,
        })
    }

    fn payload_with_extra(&self, extra: &Value) -> Value {
        let mut payload = self.gate_payload();
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        payload
    }

    fn gate(&self, extra: &Value, now: i64) -> Value {
        let payload = self.payload_with_extra(extra);
        run_raw(
            &[
                "--verifier-config",
                self.config.to_str().unwrap(),
                "--nullifier-db",
                self.db.to_str().unwrap(),
                "--now",
                &now.to_string(),
                "gate-anchor",
            ],
            &payload,
        )
    }

    fn verify(&self, extra: &Value, now: i64) -> Value {
        let payload = self.payload_with_extra(extra);
        run_raw(
            &[
                "--verifier-config",
                self.config.to_str().unwrap(),
                "--now",
                &now.to_string(),
                "verify-anchor",
            ],
            &payload,
        )
    }

    fn nullifier_count(&self) -> i64 {
        run_raw(
            &["store"],
            &json!({
                "db_path": self.db.to_string_lossy(),
                "nullifier": self.proof["public_inputs"]["nullifier"]
            }),
        )["count"]
            .as_i64()
            .unwrap_or(-1)
    }
}

#[test]
fn t2_1_c01_anchor_issue_requires_startup_trust_args() {
    let env = CliEnv::new();
    let out = run_raw(&["anchor-issue"], &env.anchor_payload());
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c02_request_anchor_config_path_is_ignored() {
    let env = CliEnv::new();
    let out = env.issue_anchor_with(
        &json!({
            "anchor_config_path": "attacker-anchor-config.json",
            "aa_trust_config_path": "attacker-aa-trust.json",
            "anchor_secret_path": "attacker-secret.bin"
        }),
        NOW,
    );
    assert_eq!(out["ok"], json!(true));
    assert_eq!(out["trusted_now"], json!(NOW));
}

#[test]
fn t2_1_c03_keypair_mismatch_startup_rejected() {
    let env = CliEnv::new();
    let attacker = AnchorIssuer::generate(&mut OsRng);
    let path = env._dir.path().join("attacker-anchor-secret.bin");
    fs::write(&path, attacker.signing_key_bytes()).unwrap();
    let out = run_raw(
        &[
            "--anchor-issuer-config",
            env.anchor_trust.to_str().unwrap(),
            "--aa-trust-config",
            env.aa_trust.to_str().unwrap(),
            "--anchor-secret",
            path.to_str().unwrap(),
            "--now",
            "1800000000",
            "anchor-issue",
        ],
        &env.anchor_payload(),
    );
    assert_eq!(out["ok"], json!(false));
    assert!(out["error"]
        .as_str()
        .unwrap_or_default()
        .contains("keypair mismatch"));
}

#[test]
fn t2_1_c04_attacker_approval_key_with_self_consistent_config_rejected() {
    let env = CliEnv::new();
    let attacker_key = SigningKey::generate(&mut OsRng);
    let approval = sign_approval(&attacker_key, approval_value(NOW, EXPIRES, "nonce-t21"));
    let attacker_config = AnchorIssuerConfig::new(
        "anchor-issuer-experiment-1".to_string(),
        "anchor-key-1".to_string(),
        &AnchorIssuer::from_secret_bytes(
            &fs::read(&env.anchor_secret).unwrap().try_into().unwrap(),
        )
        .unwrap()
        .verifying_key(),
        "approval-issuer-1".to_string(),
        "iaa-key-t21".to_string(),
        &hex::encode(attacker_key.verifying_key().to_bytes()),
    )
    .unwrap();
    let attacker_config_path = env._dir.path().join("attacker-anchor-config.json");
    write_json(
        &attacker_config_path,
        &serde_json::to_value(&attacker_config).unwrap(),
    );
    let mut payload = env.anchor_payload();
    payload["approval"] = serde_json::to_value(&approval).unwrap();
    payload["anchor_config_path"] = json!(attacker_config_path.to_string_lossy());
    let out = run_raw(
        &[
            "--anchor-issuer-config",
            env.anchor_trust.to_str().unwrap(),
            "--aa-trust-config",
            env.aa_trust.to_str().unwrap(),
            "--anchor-secret",
            env.anchor_secret.to_str().unwrap(),
            "--now",
            "1800000000",
            "anchor-issue",
        ],
        &payload,
    );
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c05_request_aa_trust_path_is_ignored() {
    let env = CliEnv::new();
    let attacker_aa = AttributeAuthority::generate(&mut OsRng).unwrap();
    let attacker_secret = env._dir.path().join("attacker-aa-secret.bin");
    let attacker_trust = env._dir.path().join("attacker-aa-trust.json");
    fs::write(&attacker_secret, attacker_aa.signing_key_bytes()).unwrap();
    write_json(
        &attacker_trust,
        &serde_json::to_value(&T1TrustConfig::new(
            attacker_aa.issuer_id().to_string(),
            attacker_aa.key_id().to_string(),
            &attacker_aa.verifying_key(),
        ))
        .unwrap(),
    );
    let ctx: CredentialContext = serde_json::from_value(env.context.clone()).unwrap();
    let (credential, _) = attacker_aa
        .issue_credential(&ctx, s(401), s(402), NOW, EXPIRES, NOW)
        .unwrap();
    let mut payload = env.anchor_payload();
    payload["credential"] = serde_json::to_value(&credential).unwrap();
    payload["aa_trust_config_path"] = json!(attacker_trust.to_string_lossy());
    let out = run_raw(
        &[
            "--anchor-issuer-config",
            env.anchor_trust.to_str().unwrap(),
            "--aa-trust-config",
            env.aa_trust.to_str().unwrap(),
            "--anchor-secret",
            env.anchor_secret.to_str().unwrap(),
            "--now",
            "1800000000",
            "anchor-issue",
        ],
        &payload,
    );
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c06_trusted_aa_credential_for_attacker_approval_rejected() {
    let env = CliEnv::new();
    let attacker_key = SigningKey::generate(&mut OsRng);
    let approval = sign_approval(
        &attacker_key,
        approval_value(NOW, EXPIRES, "nonce-attacker"),
    );
    let ctx = context_for(&approval.approval_digest().unwrap(), "nonce-attacker");
    let aa = AttributeAuthority::from_secret_bytes(
        &fs::read(&env.aa_secret).unwrap().try_into().unwrap(),
    )
    .unwrap();
    let (credential, _) = aa
        .issue_credential(&ctx, s(501), s(502), NOW, EXPIRES, NOW)
        .unwrap();
    let mut payload = env.anchor_payload();
    payload["approval"] = serde_json::to_value(&approval).unwrap();
    payload["credential"] = serde_json::to_value(&credential).unwrap();
    payload["context"] = serde_json::to_value(&ctx).unwrap();
    let out = run_raw(
        &[
            "--anchor-issuer-config",
            env.anchor_trust.to_str().unwrap(),
            "--aa-trust-config",
            env.aa_trust.to_str().unwrap(),
            "--anchor-secret",
            env.anchor_secret.to_str().unwrap(),
            "--now",
            "1800000000",
            "anchor-issue",
        ],
        &payload,
    );
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c07_backdated_stdin_now_cannot_revive_expired_approval() {
    let env = CliEnv::new();
    let expired = sign_approval(&env.approval_key, approval_value(NOW, NOW - 1, "nonce-t21"));
    let mut payload = env.anchor_payload();
    payload["approval"] = serde_json::to_value(&expired).unwrap();
    payload["now"] = json!(1);
    let out = run_raw(
        &[
            "--anchor-issuer-config",
            env.anchor_trust.to_str().unwrap(),
            "--aa-trust-config",
            env.aa_trust.to_str().unwrap(),
            "--anchor-secret",
            env.anchor_secret.to_str().unwrap(),
            "--now",
            "1800000000",
            "anchor-issue",
        ],
        &payload,
    );
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c08_backdated_stdin_now_cannot_revive_expired_credential() {
    let env = CliEnv::new();
    let aa = AttributeAuthority::from_secret_bytes(
        &fs::read(&env.aa_secret).unwrap().try_into().unwrap(),
    )
    .unwrap();
    let ctx: CredentialContext = serde_json::from_value(env.context.clone()).unwrap();
    let (mut credential, _) = aa
        .issue_credential(&ctx, s(601), s(602), NOW - 7200, EXPIRES, NOW)
        .unwrap();
    credential.expires_at = NOW - 3600;
    let aa_key_bytes: [u8; 32] = fs::read(&env.aa_secret).unwrap().try_into().unwrap();
    let aa_key = SigningKey::from_bytes(&aa_key_bytes);
    credential.signature =
        hex::encode(aa_key.sign(&credential.signing_bytes().unwrap()).to_bytes());
    let mut payload = env.anchor_payload();
    payload["credential"] = serde_json::to_value(&credential).unwrap();
    payload["now"] = json!(1);
    let out = run_raw(
        &[
            "--anchor-issuer-config",
            env.anchor_trust.to_str().unwrap(),
            "--aa-trust-config",
            env.aa_trust.to_str().unwrap(),
            "--anchor-secret",
            env.anchor_secret.to_str().unwrap(),
            "--now",
            "1800000000",
            "anchor-issue",
        ],
        &payload,
    );
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c09_backdated_stdin_now_cannot_revive_expired_anchor() {
    let env = CliEnv::new();
    let mut anchor: ApprovalAnchor = serde_json::from_value(env.anchor.clone()).unwrap();
    anchor.expires_at = NOW - 1;
    let key_bytes: [u8; 32] = fs::read(&env.anchor_secret).unwrap().try_into().unwrap();
    let key = SigningKey::from_bytes(&key_bytes);
    anchor.signature = hex::encode(key.sign(&anchor.signing_bytes().unwrap()).to_bytes());
    let mut payload = env.gate_payload();
    payload["anchor"] = serde_json::to_value(&anchor).unwrap();
    payload["now"] = json!(1);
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
    assert_eq!(out["ok"], json!(true));
    assert_ne!(out["result"]["decision"], json!("ACCEPT_FIRST"));
}

#[test]
fn t2_1_c10_gate_requires_startup_nullifier_db() {
    let env = CliEnv::new();
    let out = run_raw(
        &[
            "--verifier-config",
            env.config.to_str().unwrap(),
            "--now",
            "1800000000",
            "gate-anchor",
        ],
        &env.gate_payload(),
    );
    assert_eq!(out["ok"], json!(false));
}

#[test]
fn t2_1_c11_request_skip_consume_cannot_bypass_execution_gate() {
    let env = CliEnv::new();
    let attack_input = json!({"skip_consume": true});
    let payload = env.payload_with_extra(&attack_input);
    let serialized = payload.to_string();
    assert_eq!(payload["skip_consume"], json!(true));
    assert!(serialized.contains("\"skip_consume\":true"));

    let first = env.gate(&attack_input, NOW);
    assert_eq!(first["ok"], json!(true));
    assert_eq!(first["result"]["decision"], json!("ACCEPT_FIRST"));
    assert_eq!(env.nullifier_count(), 1);

    let second = env.gate(&attack_input, NOW);
    assert_eq!(second["ok"], json!(true));
    assert_eq!(second["result"]["decision"], json!("RECOVERY_ALLOWED"));
    assert_eq!(env.nullifier_count(), 1);
}

#[test]
fn t2_1_c12_request_db_path_is_ignored() {
    let env = CliEnv::new();
    let attacker_db = env._dir.path().join("attacker-nullifier.sqlite3");
    run_raw(
        &["init-db"],
        &json!({"db_path": attacker_db.to_string_lossy()}),
    );
    assert_ne!(env.db, attacker_db);

    let attack_input = json!({"db_path": attacker_db.to_string_lossy()});
    let payload = env.payload_with_extra(&attack_input);
    let serialized = payload.to_string();
    assert_eq!(payload["db_path"], json!(attacker_db.to_string_lossy()));
    assert!(serialized.contains("attacker-nullifier.sqlite3"));

    let out = env.gate(&attack_input, NOW);
    assert_eq!(out["ok"], json!(true));
    assert_eq!(out["result"]["decision"], json!("ACCEPT_FIRST"));
    assert_eq!(env.nullifier_count(), 1);

    let nullifier = env.proof["public_inputs"]["nullifier"].clone();
    let attacker_count = run_raw(
        &["store"],
        &json!({
            "db_path": attacker_db.to_string_lossy(),
            "nullifier": nullifier
        }),
    )["count"]
        .as_i64()
        .unwrap();
    assert_eq!(attacker_count, 0);

    let second = env.gate(&attack_input, NOW);
    assert_eq!(second["ok"], json!(true));
    assert_eq!(second["result"]["decision"], json!("RECOVERY_ALLOWED"));
    assert_eq!(env.nullifier_count(), 1);
    let attacker_count_after = run_raw(
        &["store"],
        &json!({
            "db_path": attacker_db.to_string_lossy(),
            "nullifier": nullifier
        }),
    )["count"]
        .as_i64()
        .unwrap();
    assert_eq!(attacker_count_after, 0);
}

#[test]
fn t2_1_c13_verify_only_never_consumes_and_is_not_accept_first() {
    let env = CliEnv::new();
    let out = env.verify(&json!({}), NOW);
    assert_eq!(out["result"]["decision"], json!("ACCEPT_VERIFY_ONLY"));
    assert_eq!(out["result"]["nullifier_decision"], Value::Null);
    assert_eq!(env.nullifier_count(), 0);
    let gate = env.gate(&json!({}), NOW);
    assert_eq!(gate["result"]["decision"], json!("ACCEPT_FIRST"));
}

#[test]
fn t2_1_c14_competing_operations_still_consume_at_most_once() {
    let env = CliEnv::new();
    let a = env.gate(
        &json!({"operation_id": "op-a", "binding_digest": "bind-a"}),
        NOW,
    );
    let b = env.gate(
        &json!({"operation_id": "op-b", "binding_digest": "bind-b"}),
        NOW,
    );
    let decisions = [
        a["result"]["decision"].as_str().unwrap_or_default(),
        b["result"]["decision"].as_str().unwrap_or_default(),
    ];
    assert_eq!(
        decisions.iter().filter(|d| **d == "ACCEPT_FIRST").count(),
        1
    );
    assert_eq!(env.nullifier_count(), 1);
}
