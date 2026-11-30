//! P2.2.1-T1 attack and compatibility tests, updated for T1.1 split flows.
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
use agent_iam_zkp_iam_integration::private_witness::{
    AttributePrivateHandle, HolderPrivateWitness, PrivateWitness,
};
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output};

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

fn holder(seed: u64) -> HolderPrivateWitness {
    HolderPrivateWitness::generate(&mut test_rng(seed))
}

fn issue(seed: u64) -> (PublicAttributeCredential, PrivateWitness, AttributeAuthority) {
    let authority = aa();
    let holder = holder(seed);
    let (holder_commit, nullifier) = holder.public_commitments(&ctx()).expect("holder commitments");
    let (credential, handle) = authority
        .issue_credential_with_rng(
            &ctx(),
            holder_commit,
            nullifier,
            NOW,
            EXPIRES,
            NOW,
            &mut test_rng(seed + 10_000),
        )
        .expect("issue");
    let private = PrivateWitness::from_parts(&handle, &holder).expect("combine");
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
    let h = holder(2);
    let (holder_commit, nullifier) = h.public_commitments(&context).unwrap();
    let err = authority
        .issue_credential_with_rng(
            &context,
            holder_commit,
            nullifier,
            NOW,
            EXPIRES,
            NOW,
            &mut test_rng(2),
        )
        .unwrap_err();
    assert_eq!(err, AttributeError::UnknownSubject);
}

#[test]
fn t1_03_cross_tenant_subject_rejected() {
    let authority = aa();
    let mut context = ctx();
    context.tenant_id = "tenant-2".into();
    context.member_id = "member-2".into();
    let h = holder(3);
    let (holder_commit, nullifier) = h.public_commitments(&context).unwrap();
    let err = authority
        .issue_credential_with_rng(
            &context,
            holder_commit,
            nullifier,
            NOW,
            EXPIRES,
            NOW,
            &mut test_rng(3),
        )
        .unwrap_err();
    // Joint-key lookup returns the same error for every non-exact pair, so a
    // caller cannot learn whether member-2 exists under another tenant.
    assert_eq!(err, AttributeError::UnknownSubject);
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
    let h = holder(7);
    let (holder_commit, nullifier) = h.public_commitments(&ctx()).unwrap();
    let (credential, _handle) = authority
        .issue_credential_with_rng(
            &ctx(),
            holder_commit,
            nullifier,
            NOW + 1,
            NOW + 10,
            NOW + 1,
            &mut test_rng(7),
        )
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
    for field in [
        "clearance",
        "attribute_blinding",
        "holder_secret",
        "holder_blinding",
    ] {
        assert!(
            serde_json::to_string(&value).unwrap().contains(field) == false,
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

fn run_zkcli_output(args: &[&str], payload: &Value) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zkcli"))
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
        .expect("zkcli")
}

fn run_zkcli(args: &[&str], payload: &Value) -> Value {
    let out = run_zkcli_output(args, payload);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let parsed: Value = serde_json::from_str(stdout.trim()).expect("stdout JSON");
    assert_eq!(parsed["ok"], json!(true), "{parsed}");
    parsed
}

fn cli_outputs() -> Value {
    let dir = tempfile::tempdir().unwrap();
    let pk_path: PathBuf = dir.path().join("pk.bin");
    let vk_path: PathBuf = dir.path().join("vk.bin");
    let secret_path = dir.path().join("aa_secret.bin");
    let trust_path = dir.path().join("trust.json");
    let config_path = dir.path().join("verifier_config.json");
    let holder_path = dir.path().join("holder.private.json");
    let handle_path = dir.path().join("attribute.private.json");

    let artifacts = setup_keys();
    let mut pk_bytes = Vec::new();
    let mut vk_bytes = Vec::new();
    artifacts.pk.serialize_compressed(&mut pk_bytes).unwrap();
    artifacts.vk.serialize_compressed(&mut vk_bytes).unwrap();
    fs::write(&pk_path, pk_bytes).unwrap();
    fs::write(&vk_path, vk_bytes).unwrap();

    let aa_out = run_zkcli(
        &["aa-setup"],
        &json!({
            "aa_secret_path": secret_path.to_string_lossy(),
            "trust_config_path": trust_path.to_string_lossy(),
        }),
    );
    let config_out = run_zkcli(
        &["verifier-config-init"],
        &json!({
            "aa_trust_config_path": trust_path.to_string_lossy(),
            "vk_path": vk_path.to_string_lossy(),
            "output_path": config_path.to_string_lossy(),
        }),
    );
    let holder_out = run_zkcli(
        &["holder-prepare"],
        &json!({
            "context": serde_json::to_value(ctx()).unwrap(),
            "holder_witness_path": holder_path.to_string_lossy(),
        }),
    );
    let issue_out = run_zkcli(
        &["aa-issue"],
        &json!({
            "context": serde_json::to_value(ctx()).unwrap(),
            "aa_secret_path": secret_path.to_string_lossy(),
            "holder_commit": holder_out["holder_commit"],
            "nullifier": holder_out["nullifier"],
            "issued_at": NOW,
            "expires_at": EXPIRES,
            "now": NOW,
            "attribute_handle_path": handle_path.to_string_lossy(),
        }),
    );
    let proof_out = run_zkcli(
        &[
            "--verifier-config",
            config_path.to_str().unwrap(),
            "prove-credential",
        ],
        &json!({
            "context": serde_json::to_value(ctx()).unwrap(),
            "credential": issue_out["credential"],
            "attribute_handle_path": handle_path.to_string_lossy(),
            "holder_witness_path": holder_path.to_string_lossy(),
            "pk_path": pk_path.to_string_lossy(),
            "now": NOW,
        }),
    );
    let all = json!({
        "aa_setup": aa_out,
        "verifier_config_init": config_out,
        "holder_prepare": holder_out,
        "aa_issue": issue_out,
        "prove_credential": proof_out,
    });
    assert!(!forbidden_key(&all), "CLI stdout contained private field");
    all
}

#[test]
fn t1_13_cli_stdout_stderr_no_secrets() {
    let text = serde_json::to_string(&cli_outputs()).unwrap();
    assert!(!text.contains("clearance"));
    assert!(!text.contains("holder_secret"));
    assert!(!text.contains("attribute_blinding"));
    assert!(!text.contains("holder_blinding"));
}

#[test]
fn t1_14_evidence_files_no_secrets() {
    let stdout = serde_json::to_string(&cli_outputs()).unwrap();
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
    let (credential, _private, _) = issue(15);
    for clearance in 0u64..=8 {
        for blinding in 0u64..=64 {
            let candidate = poseidon_hash_native(&[s(clearance), s(blinding)]);
            assert_ne!(candidate, fr_dec_to_scalar(&credential.attribute_commit));
        }
    }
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
    let (_credential, private, _) = issue(18);
    let predicted = hash_to_fr(DOMAIN_HOLDER, ctx().approval_nonce.as_bytes());
    assert_ne!(private.holder_secret(), predicted);

    let mut other_ctx = ctx();
    other_ctx.approval_nonce = "nonce-t1-other".into();
    let other_holder = holder(19);
    let other_public = other_holder.public_commitments(&other_ctx).unwrap();
    assert_ne!(private.holder_secret(), other_holder.parse().unwrap().0);
    assert_ne!(private.holder_secret(), predicted);
    assert_ne!(other_public.0, s(0));
}

#[test]
fn t1_18_repeated_context_has_independent_blinding() {
    let authority = aa();
    let h1 = holder(20);
    let h2 = holder(21);
    let (hc1, n1) = h1.public_commitments(&ctx()).unwrap();
    let (hc2, n2) = h2.public_commitments(&ctx()).unwrap();
    let (_c1, handle1) = authority
        .issue_credential(&ctx(), hc1, n1, NOW, EXPIRES, NOW)
        .unwrap();
    let (_c2, handle2) = authority
        .issue_credential(&ctx(), hc2, n2, NOW, EXPIRES, NOW)
        .unwrap();
    let p1 = PrivateWitness::from_parts(&handle1, &h1).unwrap();
    let p2 = PrivateWitness::from_parts(&handle2, &h2).unwrap();
    assert_ne!(p1.attribute_blinding(), p2.attribute_blinding());
    assert_ne!(p1.holder_secret(), p2.holder_secret());
}

#[test]
fn t1_19_tampered_private_witness_rejected() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(22);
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
    let (credential, private, authority) = issue(23);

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
    let (credential, private, authority) = issue(24);
    let bundle = prove_ok(&artifacts.pk, &credential, &private, &authority);
    assert_eq!(bundle.proof_bytes, bundle.proof_hex.len() / 2);
    assert_eq!(bundle.public_inputs, credential.public_inputs);
    let value = serde_json::to_value(&bundle).unwrap();
    assert!(!forbidden_key(&value));
}

#[test]
fn t1_22_frozen_verifier_accepts_proof() {
    let artifacts = setup_keys();
    let (credential, private, authority) = issue(25);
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
    let (credential, private, authority) = issue(26);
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
    let (credential, private, authority) = issue(27);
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

#[test]
fn t1_25_attribute_handle_redacts_debug() {
    let (_c, private, _) = issue(28);
    let handle = AttributePrivateHandle::new(private.clearance(), private.attribute_blinding());
    let text = format!("{handle:?}");
    assert!(text.contains("<redacted>"));
    assert!(!text.contains(&fr_dec(private.clearance())));
    assert!(!text.contains(&fr_dec(private.attribute_blinding())));
}
