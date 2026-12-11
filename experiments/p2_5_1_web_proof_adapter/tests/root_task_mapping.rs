//! P6-C-2-1 tests for the trusted root task mapping.
//!
//! The commitment/Fr vectors and the Ed25519 signature vectors are produced by
//! the Python Authority (`src/online_budget/root_task_mapping_authority.py`) and
//! asserted here byte for byte, so a silent Python/Rust divergence fails CI.

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::native::{PublicInputs as RAuthPublicInputs, Scalar};
use p2_5_1_web_proof_adapter::root_task_mapping::{
    decode_hex_32, root_task_commit_hex, to_hex, PinnedRootTaskMappingKeys, RootTaskDescription,
    RootTaskMappingDirectory, RootTaskMappingError, RootTaskMappingRecord, RootTaskMappingVerifier,
    MAPPING_SCHEMA_VERSION,
};

/// Fixed test seed. Deterministic Ed25519 means Python and Rust produce the
/// same signature for the same message.
const SEED: [u8; 32] = [
    0x7c, 0x1d, 0x5a, 0x93, 0xe0, 0xb8, 0x47, 0xf2, 0x6d, 0x91, 0xc4, 0xa0, 0x5b, 0x83, 0xe7, 0xf2,
    0x14, 0xda, 0x6c, 0x09, 0x85, 0xbe, 0x31, 0xf7, 0x4a, 0x2d, 0x0e, 0x6b, 0x8c, 0x93, 0xf1, 0x50,
];
const ISSUER_KEY_ID: &str = "p6-c-2-1-issuer";
const PUBLIC_KEY_HEX: &str = "631a9b8212f6580e798ca725350639e01c256c4424f5c2dc2977766b9d46c4a2";
const PROVENANCE: &str = "web:create_task";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&SEED)
}

fn public_key_bytes() -> [u8; 32] {
    decode_hex_32(PUBLIC_KEY_HEX, "public_key").expect("vector public key")
}

fn description() -> RootTaskDescription {
    RootTaskDescription::new(
        "3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71",
        "Transfer",
        "ledger://acme/payroll",
        "acct-0001",
        Some("Treasury".to_string()),
        1250,
        "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f",
        "2026-12-11T00:00:00Z",
    )
    .expect("valid description")
}

fn record_for(description: &RootTaskDescription) -> RootTaskMappingRecord {
    let commitment = description.web_root_task_commitment().expect("commitment");
    let record = RootTaskMappingRecord::new(
        description.root_task_ref.clone(),
        commitment,
        description.root_task_commit().expect("fr"),
        PROVENANCE,
        ISSUER_KEY_ID,
        MAPPING_SCHEMA_VERSION,
        0,
        1,
        false,
        "",
        [0u8; 64],
    )
    .expect("valid record");
    let signature = signing_key().sign(&record.signed_bytes());
    RootTaskMappingRecord::new(
        record.root_task_ref.clone(),
        record.web_root_task_commitment,
        record.root_task_commit,
        record.provenance.clone(),
        record.issuer_key_id.clone(),
        record.schema_version,
        record.state_version,
        record.epoch,
        record.revoked,
        record.revoked_reason.clone(),
        signature.to_bytes(),
    )
    .expect("signed record")
}

fn signed_record(
    description: &RootTaskDescription,
    state_version: u64,
    epoch: u64,
    revoked: bool,
    reason: &str,
) -> RootTaskMappingRecord {
    let base = record_for(description);
    let unsigned = RootTaskMappingRecord::new(
        base.root_task_ref.clone(),
        base.web_root_task_commitment,
        base.root_task_commit,
        base.provenance.clone(),
        base.issuer_key_id.clone(),
        base.schema_version,
        state_version,
        epoch,
        revoked,
        reason,
        [0u8; 64],
    )
    .expect("unsigned record");
    let signature = signing_key().sign(&unsigned.signed_bytes());
    RootTaskMappingRecord::new(
        unsigned.root_task_ref.clone(),
        unsigned.web_root_task_commitment,
        unsigned.root_task_commit,
        unsigned.provenance.clone(),
        unsigned.issuer_key_id.clone(),
        unsigned.schema_version,
        unsigned.state_version,
        unsigned.epoch,
        unsigned.revoked,
        unsigned.revoked_reason.clone(),
        signature.to_bytes(),
    )
    .expect("signed record")
}

fn keys() -> PinnedRootTaskMappingKeys {
    PinnedRootTaskMappingKeys::new(vec![(ISSUER_KEY_ID.to_string(), public_key_bytes())])
        .expect("pinned keys")
}

fn pi2_matching(description: &RootTaskDescription) -> RAuthPublicInputs {
    let mut inputs = zero_inputs();
    inputs.root_task_commit = Scalar::from_le_bytes_mod_order(
        &description.root_task_commit().expect("fr"),
    );
    inputs
}

fn zero_inputs() -> RAuthPublicInputs {
    let zero = Scalar::from(0u64);
    RAuthPublicInputs {
        root_authorization_commit: zero,
        terminal_credential_commitment: zero,
        root_task_commit: zero,
        subtask_commit: zero,
        assignment_commit: zero,
        task_commit: zero,
        parent_agent_commit: zero,
        o2_request_commit: zero,
        o2_policy_version: zero,
        o2_op_digest: zero,
        allocation_state_commit: zero,
        o2_edge_binding_commit: zero,
        resource_edge_root_commit: zero,
        terminal_arguments_commit: zero,
        terminal_requested_cost: zero,
        terminal_exec_agent_commit: zero,
        terminal_resource_commit: zero,
    }
}

#[test]
fn cross_language_commitment_vectors() {
    // name, preimage hex, commitment hex, root_task_commit (LE hex)
    let vectors: [(&str, &str, &str, &str); 2] = [
        (
            "treasury",
            "50365f435f325f315f5745425f524f4f545f5441534b5f434f4d4d49545f563100010000002433663262396331342d376435312d346130652d396236322d316338646535663430613731000000085472616e73666572000000156c65646765723a2f2f61636d652f706179726f6c6c00000009616363742d303030310100000008547265617375727900000000000004e20f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f00000014323032362d31322d31315430303a30303a30305a",
            "6774316239e3fa225299936012e21975932c14af0c375647fe15581ba59fadea",
            "79cc7062a400afb56f880abc5e29db27bac40628ea071e507c32c8601c5a7565",
        ),
        (
            "zero_edges",
            "50365f435f325f315f5745425f524f4f545f5441534b5f434f4d4d49545f563100010000002430303030303030302d303030302d303030302d303030302d303030303030303030303030000000044e6f6f700000000174000000017200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000014313937302d30312d30315430303a30303a30305a",
            "c9f3740023a596139b0cf9af545dc0d79974f91a9725f0de39ea55602dda2a55",
            "6d553eff687fe55dab35754f4cfa4e0a264a7e9d8a97d98cda7f531dc2ef5b68",
        ),
    ];
    for (name, preimage_hex, commitment_hex, commit_hex) in vectors {
        let description = match name {
            "treasury" => description(),
            _ => RootTaskDescription::new(
                "00000000-0000-0000-0000-000000000000",
                "Noop",
                "t",
                "r",
                None,
                0,
                "0000000000000000000000000000000000000000000000000000000000000000",
                "1970-01-01T00:00:00Z",
            )
            .expect("valid description"),
        };
        assert_eq!(to_hex(&description.preimage().expect("preimage")), preimage_hex, "{name}");
        let commitment = description.web_root_task_commitment().expect("commitment");
        assert_eq!(to_hex(&commitment), commitment_hex, "{name}");
        assert_eq!(root_task_commit_hex(&commitment), commit_hex, "{name}");
    }
}

#[test]
fn max_cost_vector_matches_python() {
    let description = RootTaskDescription::new(
        "ffffffff-ffff-4fff-8fff-ffffffffffff",
        "MaxCost",
        "t2",
        "r2",
        None,
        u64::MAX,
        "abababababababababababababababababababababababababababababababab",
        "2026-12-31T23:59:59Z",
    )
    .expect("valid description");
    let commitment = description.web_root_task_commitment().expect("commitment");
    assert_eq!(
        to_hex(&commitment),
        "84cc46f7890d23c16a419f3293ae265be8d7a2a2803878a41b32626308dc0434"
    );
    assert_eq!(
        root_task_commit_hex(&commitment),
        "e5d5def4387c3f8d6780f569cbe5d7bb29bce4c2f79696689b8bab6605f2a854"
    );
}

#[test]
fn python_signature_vector_verifies() {
    let description = description();
    let record = record_for(&description);
    // Produced by the Python Authority for the same description and seed.
    assert_eq!(
        to_hex(&record.signature),
        "2c69e62b79f477ac0e229cdb674998d92cee017045f2ed14482778fcbc80a7dd\
         fc3b8e6821bc9b2cc28fe779e0b785398ce991ca224eb2778235cd08863f7407"
            .replace(char::is_whitespace, "")
    );

    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(record).expect("insert");
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    let verified = verifier
        .lookup("3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71")
        .expect("verified mapping");
    assert_eq!(verified.issuer_key_id(), ISSUER_KEY_ID);
    assert_eq!(verified.state_version(), 0);
    assert_eq!(verified.epoch(), 1);
}

#[test]
fn normal_lookup_and_pi2_binding_succeeds() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(record_for(&description)).expect("insert");
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    let verified = verifier
        .lookup(&description.root_task_ref)
        .expect("verified mapping");
    verified
        .require_pi2(&pi2_matching(&description))
        .expect("PI[2] matches");
}

#[test]
fn pi2_mismatch_is_rejected() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(record_for(&description)).expect("insert");
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    let verified = verifier
        .lookup(&description.root_task_ref)
        .expect("verified mapping");

    let mut inputs = pi2_matching(&description);
    inputs.root_task_commit = Scalar::from(7u64);
    assert_eq!(
        verified.require_pi2(&inputs).unwrap_err(),
        RootTaskMappingError::PinMismatch
    );
}

#[test]
fn unknown_ref_is_rejected() {
    let directory = RootTaskMappingDirectory::new();
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    assert_eq!(
        verifier
            .lookup("3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71")
            .unwrap_err(),
        RootTaskMappingError::UnknownRootTaskRef
    );
}

#[test]
fn tampered_commitment_is_rejected() {
    let description = description();
    let record = record_for(&description);
    let mut tampered_commitment = record.web_root_task_commitment;
    tampered_commitment[0] ^= 0xff;
    let tampered = RootTaskMappingRecord::new(
        record.root_task_ref.clone(),
        tampered_commitment,
        record.root_task_commit,
        record.provenance.clone(),
        record.issuer_key_id.clone(),
        record.schema_version,
        record.state_version,
        record.epoch,
        record.revoked,
        record.revoked_reason.clone(),
        record.signature,
    )
    .expect("structurally valid");

    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(tampered).expect("insert");
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    assert_eq!(
        verifier.lookup(&description.root_task_ref).unwrap_err(),
        RootTaskMappingError::SignatureInvalid
    );
}

#[test]
fn fr_mismatch_with_valid_signature_is_rejected() {
    let description = description();
    let base = record_for(&description);
    let inconsistent = RootTaskMappingRecord::new(
        base.root_task_ref.clone(),
        base.web_root_task_commitment,
        [0x11u8; 32],
        base.provenance.clone(),
        base.issuer_key_id.clone(),
        base.schema_version,
        base.state_version,
        base.epoch,
        false,
        "",
        [0u8; 64],
    )
    .expect("structurally valid");
    let signature = signing_key().sign(&inconsistent.signed_bytes());
    let signed = RootTaskMappingRecord::new(
        inconsistent.root_task_ref.clone(),
        inconsistent.web_root_task_commitment,
        inconsistent.root_task_commit,
        inconsistent.provenance.clone(),
        inconsistent.issuer_key_id.clone(),
        inconsistent.schema_version,
        inconsistent.state_version,
        inconsistent.epoch,
        inconsistent.revoked,
        inconsistent.revoked_reason.clone(),
        signature.to_bytes(),
    )
    .expect("signed");

    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(signed).expect("insert");
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    assert_eq!(
        verifier.lookup(&description.root_task_ref).unwrap_err(),
        RootTaskMappingError::FrMismatch
    );
}

#[test]
fn unpinned_issuer_is_rejected() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(record_for(&description)).expect("insert");
    let other = decode_hex_32(
        "8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f",
        "other",
    )
    .expect("hex");
    let pins = PinnedRootTaskMappingKeys::new(vec![("other-issuer".to_string(), other)])
        .expect("pinned");
    let verifier = RootTaskMappingVerifier::new(&directory, &pins);
    assert_eq!(
        verifier.lookup(&description.root_task_ref).unwrap_err(),
        RootTaskMappingError::IssuerNotPinned
    );
}

#[test]
fn revoked_mapping_is_rejected_but_signature_vector_matches_python() {
    let description = description();
    let revoked = signed_record(&description, 1, 2, true, "superseded");
    assert_eq!(
        to_hex(&revoked.signature),
        "10f340a381726fe4f53a078d0e4896f682fa61b55e5a0b6ee1e10294b3732f0f\
         5a5c1ff6c37776c5047da99b43f0b3f8021a75ec208fe7c4380347fd115b0903"
            .replace(char::is_whitespace, "")
    );

    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(revoked).expect("insert");
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    assert_eq!(
        verifier.lookup(&description.root_task_ref).unwrap_err(),
        RootTaskMappingError::Revoked
    );
}

#[test]
fn version_rollback_is_rejected() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory
        .insert(signed_record(&description, 1, 2, false, ""))
        .expect("newer first");
    assert_eq!(
        directory
            .insert(signed_record(&description, 0, 1, false, ""))
            .unwrap_err(),
        RootTaskMappingError::VersionRollback
    );

    let mut epoch_rollback = RootTaskMappingDirectory::new();
    epoch_rollback
        .insert(signed_record(&description, 0, 5, false, ""))
        .expect("higher epoch first");
    // Same version, smaller epoch: a content change that must not be silent.
    assert_eq!(
        epoch_rollback
            .insert(signed_record(&description, 0, 4, false, ""))
            .unwrap_err(),
        RootTaskMappingError::SameVersionContentConflict
    );
}

#[test]
fn identical_reinsert_is_idempotent() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory
        .insert(signed_record(&description, 0, 1, false, ""))
        .expect("first insert");
    directory
        .insert(signed_record(&description, 0, 1, false, ""))
        .expect("identical reinsert is accepted");
    assert_eq!(directory.get(&description.root_task_ref).expect("present").state_version, 0);
}

#[test]
fn same_version_same_epoch_different_content_is_rejected() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory
        .insert(signed_record(&description, 1, 2, false, ""))
        .expect("first");
    // Same state_version and epoch, different revocation reason.
    assert_eq!(
        directory
            .insert(signed_record(&description, 1, 2, false, "changed"))
            .unwrap_err(),
        RootTaskMappingError::SameVersionContentConflict
    );
}

#[test]
fn same_version_with_larger_epoch_is_rejected() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory
        .insert(signed_record(&description, 0, 1, false, ""))
        .expect("first");
    assert_eq!(
        directory
            .insert(signed_record(&description, 0, 9, false, ""))
            .unwrap_err(),
        RootTaskMappingError::SameVersionContentConflict
    );
}

#[test]
fn revoked_record_cannot_be_replaced_at_same_version() {
    let description = description();
    let mut directory = RootTaskMappingDirectory::new();
    directory
        .insert(signed_record(&description, 1, 2, true, "superseded"))
        .expect("revoked record installed");
    // A larger epoch at the same version must not resurrect the mapping.
    assert_eq!(
        directory
            .insert(signed_record(&description, 1, 3, false, ""))
            .unwrap_err(),
        RootTaskMappingError::SameVersionContentConflict
    );
    let pinned = keys();
    let verifier = RootTaskMappingVerifier::new(&directory, &pinned);
    assert_eq!(
        verifier.lookup(&description.root_task_ref).unwrap_err(),
        RootTaskMappingError::Revoked
    );
    // A version advance is the only accepted transition.
    directory
        .insert(signed_record(&description, 2, 3, false, ""))
        .expect("strictly newer version accepted");
}

#[test]
fn same_ref_bound_to_different_commitment_is_rejected() {
    let description = description();
    let base = record_for(&description);
    let other = RootTaskDescription::new(
        description.root_task_ref.clone(),
        "Transfer",
        "ledger://acme/other",
        "acct-0001",
        Some("Treasury".to_string()),
        1250,
        "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f",
        "2026-12-11T00:00:00Z",
    )
    .expect("valid description");
    let conflicting = signed_record(&other, 1, 2, false, "");
    assert_ne!(
        base.web_root_task_commitment,
        conflicting.web_root_task_commitment
    );

    let mut directory = RootTaskMappingDirectory::new();
    directory.insert(base).expect("insert base");
    assert_eq!(
        directory.insert(conflicting).unwrap_err(),
        RootTaskMappingError::CommitmentConflict
    );
}

#[test]
fn unsupported_schema_is_rejected() {
    let description = description();
    let base = record_for(&description);
    let result = RootTaskMappingRecord::new(
        base.root_task_ref.clone(),
        base.web_root_task_commitment,
        base.root_task_commit,
        base.provenance.clone(),
        base.issuer_key_id.clone(),
        2,
        base.state_version,
        base.epoch,
        false,
        "",
        base.signature,
    );
    assert_eq!(
        result.unwrap_err(),
        RootTaskMappingError::SchemaUnsupported
    );
}

#[test]
fn non_canonical_ref_and_field_are_rejected() {
    assert_eq!(
        RootTaskDescription::new(
            "3F2B9C14-7D51-4A0E-9B62-1C8DE5F40A71",
            "Transfer",
            "t",
            "r",
            None,
            0,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "2026-12-11T00:00:00Z",
        )
        .unwrap_err(),
        RootTaskMappingError::InvalidRootTaskRef
    );
    assert_eq!(
        RootTaskDescription::new(
            "3f2b9c14-7d51-4a0e-9b62-1c8de5f40a71",
            "Trans\"fer",
            "t",
            "r",
            None,
            0,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "2026-12-11T00:00:00Z",
        )
        .unwrap_err(),
        RootTaskMappingError::InvalidField("op")
    );
}

#[test]
fn fr_value_is_canonical() {
    let description = description();
    let le = description.root_task_commit().expect("fr");
    let value = Fr::from_le_bytes_mod_order(&le);
    assert_eq!(value.into_bigint().to_bytes_le(), le.to_vec());
}
