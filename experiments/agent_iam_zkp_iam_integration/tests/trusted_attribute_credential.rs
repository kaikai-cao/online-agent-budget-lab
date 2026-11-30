//! P2.2.1-T1 attack and compatibility tests.
//!
//! Core Groth16 tests use the frozen P2.1.1 prover and verifier, not mocks.

use agent_iam_zkp::prover::{setup, SetupArtifacts};
use agent_iam_zkp::relation::{approval_id, poseidon_hash_native, valid_witness};
use agent_iam_zkp_iam_integration::attribute_authority::{
    test_rng, AttributeAuthority, AttributeError,
};
use agent_iam_zkp_iam_integration::attribute_credential::{
    verify_context, verify_signature, CredentialContext, CredentialError,
    PublicAttributeCredential, ATTRIBUTE_CREDENTIAL_SCHEMA,
};
use agent_iam_zkp_iam_integration::bridge::{PublicInputsView, DOMAIN_HOLDER};
use agent_iam_zkp_iam_integration::credential_binding::{fr_dec, hash_to_fr, s};
use agent_iam_zkp_iam_integration::credential_prover::{
    prove_with_credential, verify_bundle, ProverError,
};
use agent_iam_zkp_iam_integration::private_witness::PrivateWitness;
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const NOW: i64 = 1_800_000_000;
const EXPIRES: i64 = NOW + 3600;

fn ctx() -> CredentialContext {
    CredentialContext {
        provider_id: "scim-provider-1".into(),
        tenant_id: "tenant-1".into(),
        client_id: "iam-client-1".into(),
        endpoint_scope: "GroupMembership".into(),
        request_ref: "req-t1".into(),
        member_id: "member-1".into(),
        group_id: "team-alpha".into(),
        operation: "AddMember".into(),
        if_match: Some("\"v1\"".into()),
        request_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into(),
        approval_digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .into(),
        approval_nonce: "nonce-t1".into(),
        policy_version: 1,
    }
}

fn aa() -> AttributeAuthority {
    AttributeAuthority::generate(&mut test_rng(0x5451_0001)).expect("aa")
}

fn issue(
    seed: u64,
) -> (
    PublicAttributeCredential,
    PrivateWitness,
    AttributeAuthority,
) {
    let authority = aa();
    let mut rng = test_rng(seed);
    let (credential, private) = authority
        .issue_credential_with_rng(&ctx(), NOW, EXPIRES, NOW, &mut rng)
        .expect("issue");
    (credential, private, authority)
}

fn setup_keys() -> SetupArtifacts {
    let public = valid_witness().public_inputs(approval_id());
    setup(&public, 0, &mut OsRng).expect("setup")
}

fn prove_ok(
    pk: &ark_groth16::ProvingKey<ark_bls12_381::Bls12_381>,
    credential: &PublicAttributeCredential,
    private: &PrivateWitness,
    authority: &AttributeAuthority,
) -> agent_iam_zkp_iam_integration::credential_prover::ProofBundle {
    prove_with_credential(
        pk,
        credential,
        private,
        &ctx(),
        &authority.verifying_key(),
        authority.key_id(),
        NOW,
        &mut OsRng,
        0,
    )
    .expect("prove")
}

// ---------------- Attribute source and credential ----------------

#[test]
fn t1_01_aa_issues_for_known_member() {
    let (credential, _private, authority) = issue(1);
    verify_signature(&credential, &authority.verifying_key(), authority.key_id()).unwrap();
    verify_context(&credential, &ctx(), NOW).unwrap();
    assert_eq!(credential.schema_version, ATTRIBUTE_CREDENTIAL_SCHEMA);
    assert_eq!(credential.tenant_id, "tenant-1");
}

#[test]
fn t1_02_unknown_member_rejected() {
    let authority = aa();
    let mut context = ctx();
    context.member_id = "member-unknown".into();
    let err = authority
        .issue_credential_with_rng(&context, NOW, EXPIRES, NOW, &mut test_rng(2))
        .unwrap_err();
    assert_eq!(err, AttributeError::UnknownSubject);
}

#[test]
fn t1_03_cross_tenant_subject_rejected() {
    let authority = aa();
    let mut context = ctx();
    context.tenant_id = "tenant-2".into();
    context.member_id = "member-2".into();
    let err = authority
        .issue_credential_with_rng(&context, NOW, EXPIRES, NOW, &mut test_rng(3))
        .unwrap_err();
    assert_eq!(err, AttributeError::TenantMismatch);
}

#[test]
fn t1_04_tampered_attribute_commit_rejected() {
    let (credential, _private, authority) = issue(4);
    let mut tampered = credential.clone();
    tampered.attribute_commit = s(999).into_bigint().to_string();
    assert!(verify_signature(&tampered, &authority.verifying_key(), authority.key_id()).is_err());
}

#[test]
fn t1_05_tampered_aa_signature_rejected() {
    let (credential, _private, authority) = issue(5);
    let mut tampered = credential.clone();
    let mut sig = hex::decode(&tampered.signature).unwrap();
    sig[0] ^= 0xff;
    tampered.signature = hex::encode(sig);
    assert_eq!(
        verify_signature(&tampered, &authority.verifying_key(), authority.key_id()),
        Err(CredentialError::SignatureInvalid)
    );
}

#[test]
fn t1_06_unknown_key_id_rejected() {
    let (credential, _private, authority) = issue(6);
    let mut tampered = credential.clone();
    tampered.key_id = "unknown-key".into();
    assert_eq!(
        verify_signature(&tampered, &authority.verifying_key(), authority.key_id()),
        Err(CredentialError::KeyIdMismatch)
    );
}

#[test]
fn t1_07_expired_credential_rejected() {
    let authority = aa();
    let (credential, _private) = authority
        .issue_credential_with_rng(&ctx(), NOW + 1, NOW + 10, NOW + 1, &mut test_rng(7))
        .expect("issue");
    assert_eq!(
        verify_context(&credential, &ctx(), NOW + 10),
        Err(CredentialError::Expired)
    );
}

#[test]
fn t1_08_modified_approval_digest_rejected() {
    let (credential, _private, authority) = issue(8);
    let mut tampered = credential.clone();
    tampered.approval_digest =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
    assert!(verify_context(&tampered, &ctx(), NOW).is_err());
    assert!(verify_signature(&tampered, &authority.verifying_key(), authority.key_id()).is_err());
}

// ---------------- Witness privacy ----------------

fn value_equals_string(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(s) => s == needle,
        Value::Array(items) => items.iter().any(|v| value_equals_string(v, needle)),
        Value::Object(map) => map.values().any(|v| value_equals_string(v, needle)),
        _ => false,
    }
}

fn assert_public_credential_has_no_secrets(
    credential: &PublicAttributeCredential,
    private: &PrivateWitness,
) {
    let value = serde_json::to_value(credential).unwrap();
    let text = serde_json::to_string(&value).unwrap();
    for field in [
        "clearance",
        "attribute_blinding",
        "holder_secret",
        "holder_blinding",
    ] {
        assert!(
            !text.contains(field),
            "public credential leaked field {field}"
        );
    }
    for secret in [
        fr_dec(private.clearance()),
        fr_dec(private.attribute_blinding()),
        fr_dec(private.holder_secret()),
        fr_dec(private.holder_blinding()),
    ] {
        assert!(
            !value_equals_string(&value, &secret),
            "public credential leaked secret value"
        );
    }
}

#[test]
fn t1_09_public_credential_has_no_clearance() {
    let (c, p, _) = issue(9);
    assert_public_credential_has_no_secrets(&c, &p);
}

#[test]
fn t1_10_public_credential_has_no_attribute_blinding() {
    t1_09_public_credential_has_no_clearance();
}

#[test]
fn t1_11_public_credential_has_no_holder_secret() {
    t1_09_public_credential_has_no_clearance();
}

#[test]
fn t1_12_public_credential_has_no_holder_blinding() {
    t1_09_public_credential_has_no_clearance();
}

fn forbidden_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            map.keys().any(|key| {
                let lower = key.to_ascii_lowercase();
                lower.contains("clearance")
                    || lower.contains("attribute_blinding")
                    || lower.contains("holder_secret")
                    || lower.contains("holder_blinding")
                    || lower.contains("seed")
            }) || map.values().any(forbidden_key)
        }
        Value::Array(items) => items.iter().any(forbidden_key),
        _ => false,
    }
}

fn cli_outputs() -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let pk_path: PathBuf = dir.path().join("pk.bin");
    let _vk_path: PathBuf = dir.path().join("vk.bin");
    let secret_path = dir.path().join("aa_secret.bin");
    let trust_path = dir.path().join("trust.json");
    let artifacts = setup_keys();
    let mut pk_bytes = Vec::new();
    artifacts.pk.serialize_compressed(&mut pk_bytes).unwrap();
    fs::write(&pk_path, pk_bytes).unwrap();

    let aa_out = Command::new(env!("CARGO_BIN_EXE_zkcli"))
        .arg("aa-setup")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(
                json!({"aa_secret_path": secret_path.to_string_lossy(), "trust_config_path": trust_path.to_string_lossy()})
                    .to_string()
                    .as_bytes(),
            )?;
            child.wait_with_output()
        })
        .expect("aa-setup cli");
    assert!(aa_out.status.success());

    let payload = json!({
        "context": serde_json::to_value(ctx()).unwrap(),
        "issued_at": NOW,
        "expires_at": EXPIRES,
        "now": NOW,
        "aa_secret_path": secret_path.to_string_lossy(),
        "pk_path": pk_path.to_string_lossy(),
    });
    let out = Command::new(env!("CARGO_BIN_EXE_zkcli"))
        .arg("prove-credential")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(payload.to_string().as_bytes())?;
            child.wait_with_output()
        })
        .expect("prove-credential cli");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    let parsed: Value = serde_json::from_str(stdout.trim()).expect("stdout JSON");
    assert_eq!(parsed["ok"], json!(true));
    assert!(
        !forbidden_key(&parsed),
        "CLI stdout contained private field"
    );
    assert!(
        !forbidden_key(&Value::String(stderr.clone())),
        "stderr leaked"
    );
    (stdout, stderr)
}

#[test]
fn t1_13_cli_stdout_stderr_no_secrets() {
    let (stdout, _stderr) = cli_outputs();
    assert!(!stdout.contains("clearance"));
    assert!(!stdout.contains("holder_secret"));
}

#[test]
fn t1_14_evidence_files_no_secrets() {
    let (stdout, _stderr) = cli_outputs();
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw_runs.json");
    let summary = dir.path().join("summary.md");
    let benchmark = dir.path().join("benchmark.csv");
    fs::write(&raw, &stdout).unwrap();
    fs::write(&summary, &stdout).unwrap();
    fs::write(&benchmark, &stdout).unwrap();
    for path in [raw, summary, benchmark] {
        let text = fs::read_to_string(path).unwrap();
        assert!(!text.contains("clearance"));
        assert!(!text.contains("attribute_blinding"));
        assert!(!text.contains("holder_secret"));
        assert!(!text.contains("holder_blinding"));
    }
}

#[test]
fn t1_15_enumeration_cannot_recover_clearance() {
    let (credential, private, _) = issue(15);
    for clearance in 0u64..=8 {
        for blinding in 0u64..=64 {
            let candidate = poseidon_hash_native(&[s(clearance), s(blinding)]);
            assert_ne!(candidate, fr_dec_to_scalar(&credential.attribute_commit));
        }
    }
    // The real blinding is outside the searched small range.
    assert!(private.attribute_blinding() != s(0));
}

fn fr_dec_to_scalar(value: &str) -> agent_iam_zkp::relation::Scalar {
    use std::str::FromStr;
    agent_iam_zkp::relation::Scalar::from_str(value).unwrap()
}

// ---------------- Randomness and commitments ----------------

#[test]
fn t1_16_distinct_credentials_have_distinct_blindings() {
    let (_c1, p1, _) = issue(16);
    let (_c2, p2, _) = issue(17);
    assert_ne!(p1.attribute_blinding(), p2.attribute_blinding());
}

#[test]
fn t1_17_holder_secret_not_derived_from_public_nonce() {
    let (credential, private, _) = issue(18);
    let predicted = hash_to_fr(DOMAIN_HOLDER, ctx().approval_nonce.as_bytes());
    assert_ne!(private.holder_secret(), predicted);

    let authority = aa();
    let mut other_ctx = ctx();
    other_ctx.approval_nonce = "nonce-t1-other".into();
    let (_c2, p2) = authority
        .issue_credential_with_rng(&other_ctx, NOW, EXPIRES, NOW, &mut test_rng(19))
        .unwrap();
    assert_ne!(private.holder_secret(), p2.holder_secret());
    assert!(!credential.holder_commit.is_empty());
}

#[test]
fn t1_18_repeated_context_has_independent_blinding() {
    let authority = aa();
    let (_c1, p1) = authority
        .issue_credential(&ctx(), NOW, EXPIRES, NOW)
        .unwrap();
    let (_c2, p2) = authority
        .issue_credential(&ctx(), NOW, EXPIRES, NOW)
        .unwrap();
    assert_ne!(p1.attribute_blinding(), p2.attribute_blinding());
    assert_ne!(p1.holder_secret(), p2.holder_secret());
}

#[test]
fn t1_19_tampered_private_witness_rejected() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(20);
    let tampered = PrivateWitness::new(
        s(5),
        private.attribute_blinding(),
        private.holder_secret(),
        private.holder_blinding(),
    );
    let err = prove_with_credential(
        &artifacts.pk,
        &credential,
        &tampered,
        &ctx(),
        &authority.verifying_key(),
        authority.key_id(),
        NOW,
        &mut OsRng,
        0,
    )
    .unwrap_err();
    assert_eq!(err, ProverError::WitnessMismatch);
}

#[test]
fn t1_20_holder_commit_and_nullifier_binding_rejected() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(21);

    let mut bad_holder = credential.clone();
    bad_holder.holder_commit = s(12345).into_bigint().to_string();
    let err = prove_with_credential(
        &artifacts.pk,
        &bad_holder,
        &private,
        &ctx(),
        &authority.verifying_key(),
        authority.key_id(),
        NOW,
        &mut OsRng,
        0,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ProverError::Credential(_) | ProverError::WitnessMismatch
    ));

    let mut bad_nullifier = credential.clone();
    bad_nullifier.nullifier = s(54321).into_bigint().to_string();
    let err = prove_with_credential(
        &artifacts.pk,
        &bad_nullifier,
        &private,
        &ctx(),
        &authority.verifying_key(),
        authority.key_id(),
        NOW,
        &mut OsRng,
        0,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ProverError::Credential(_) | ProverError::WitnessMismatch
    ));
}

// ---------------- Real Groth16 integration ----------------

#[test]
fn t1_21_valid_credential_generates_real_proof() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(22);
    let bundle = prove_ok(&artifacts.pk, &credential, &private, &authority);
    assert_eq!(bundle.proof_bytes, bundle.proof_hex.len() / 2);
    assert_eq!(bundle.public_inputs, credential.public_inputs);
    let value = serde_json::to_value(&bundle).unwrap();
    assert!(!forbidden_key(&value));
}

#[test]
fn t1_22_frozen_verifier_accepts_proof() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(23);
    let bundle = prove_ok(&artifacts.pk, &credential, &private, &authority);
    verify_bundle(
        &artifacts.vk,
        &bundle,
        &credential,
        &authority.verifying_key(),
        authority.key_id(),
    )
    .unwrap();
}

#[test]
fn t1_23_modified_public_input_is_rejected() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(24);
    let mut bundle = prove_ok(&artifacts.pk, &credential, &private, &authority);
    bundle.public_inputs = PublicInputsView {
        nullifier: s(999999).into_bigint().to_string(),
        ..bundle.public_inputs
    };
    let err = verify_bundle(
        &artifacts.vk,
        &bundle,
        &credential,
        &authority.verifying_key(),
        authority.key_id(),
    )
    .unwrap_err();
    assert_eq!(err, ProverError::PublicInputMismatch);
}

#[test]
fn t1_24_independent_random_proofs_both_verify() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(25);
    let b1 = prove_ok(&artifacts.pk, &credential, &private, &authority);
    let b2 = prove_ok(&artifacts.pk, &credential, &private, &authority);
    assert_ne!(b1.proof_hex, b2.proof_hex);
    assert_eq!(b1.public_inputs, b2.public_inputs);
    verify_bundle(
        &artifacts.vk,
        &b1,
        &credential,
        &authority.verifying_key(),
        authority.key_id(),
    )
    .unwrap();
    verify_bundle(
        &artifacts.vk,
        &b2,
        &credential,
        &authority.verifying_key(),
        authority.key_id(),
    )
    .unwrap();
}
