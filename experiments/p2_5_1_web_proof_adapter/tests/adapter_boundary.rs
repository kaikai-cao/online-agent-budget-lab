mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use ark_bls12_381::Fr;
use ed25519_dalek::SigningKey;
use p2_5_1_b3_cross_proof_verifier::ThreeProofVerificationError;
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::{
    PublisherKeyRegistry, PublisherKeyStatus,
};
use p2_5_1_c1_resource_edge_root_trust::record::{CanonicalFr, ResourceEdgeRootRecord};
use p2_5_1_c1_resource_edge_root_trust::TrustError;
use p2_5_1_web_proof_adapter::errors::AdapterError;
use p2_5_1_web_proof_adapter::wire::ProofVerifyWireRequest;
use p2_5_1_web_proof_adapter::ProofVerification;

use common::{
    fixture, publisher_registry, record_bytes, record_input, temp_db_path, wire_request,
    wire_request_from_parts, wire_request_with_b318, wire_request_with_o2,
    wire_request_with_r_auth_proof, B318Artifact, O2Artifact, TestRuntime, OTHER_ROOT_ID,
    PUBLISHER_KEY_ID, ROOT_ID, VK_SET_ID,
};

fn proof_failure(
    runtime: &TestRuntime,
    request: &ProofVerifyWireRequest,
) -> ThreeProofVerificationError {
    let result = runtime.verify(request).expect("root trust must succeed");
    match result.proof {
        ProofVerification::Invalid(error) => error,
        ProofVerification::Valid => panic!("expected proof verification failure"),
    }
}

#[test]
fn trusted_root_and_valid_three_proof_are_accepted() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let result = runtime
        .verify(&wire_request(fixture))
        .expect("valid request");
    assert_eq!(result.proof, ProofVerification::Valid);
    assert_eq!(
        result.verified_root.trusted_root_commitment(),
        fixture.r_auth_inputs.resource_edge_root_commit
    );
    assert_eq!(result.failure_code(), None);
}

#[test]
fn invalid_o2_r_auth_and_b318_proofs_are_rejected() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);

    let bad_o2 = O2Artifact {
        proof: fixture.b318.proof.clone(),
        inputs: fixture.o2.inputs,
    };
    assert_eq!(
        proof_failure(&runtime, &wire_request_with_o2(fixture, &bad_o2)),
        ThreeProofVerificationError::InvalidO2Proof
    );
    assert_eq!(
        proof_failure(
            &runtime,
            &wire_request_with_r_auth_proof(fixture, &fixture.b318.proof)
        ),
        ThreeProofVerificationError::InvalidRAuthProof
    );
    let bad_b318 = B318Artifact {
        proof: fixture.r_auth_proof.clone(),
        inputs: fixture.b318.inputs,
    };
    assert_eq!(
        proof_failure(&runtime, &wire_request_with_b318(fixture, &bad_b318)),
        ThreeProofVerificationError::InvalidB318Proof
    );
}

#[test]
fn cross_proof_anchor_and_binding_mismatches_are_rejected() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);

    assert_eq!(
        proof_failure(
            &runtime,
            &wire_request_with_o2(fixture, &fixture.o2_alt_request)
        ),
        ThreeProofVerificationError::O2RequestCommitMismatch
    );
    assert_eq!(
        proof_failure(
            &runtime,
            &wire_request_with_o2(fixture, &fixture.o2_alt_op_digest)
        ),
        ThreeProofVerificationError::O2OpDigestMismatch
    );
    assert_eq!(
        proof_failure(
            &runtime,
            &wire_request_with_b318(fixture, &fixture.b318_alt_allocation)
        ),
        ThreeProofVerificationError::AllocationStateCommitMismatch
    );
    assert_eq!(
        proof_failure(
            &runtime,
            &wire_request_with_b318(fixture, &fixture.b318_alt_request)
        ),
        ThreeProofVerificationError::RAuthB318RequestCommitMismatch
    );
    assert_eq!(
        proof_failure(
            &runtime,
            &wire_request_with_b318(fixture, &fixture.b318_alt_edge_binding)
        ),
        ThreeProofVerificationError::EdgeBindingCommitMismatch
    );
}

#[test]
fn unknown_root_id_is_rejected_by_root_trust() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let request = wire_request_from_parts(
        fixture,
        &fixture.o2,
        &fixture.r_auth_proof,
        &fixture.b318,
        OTHER_ROOT_ID,
        VK_SET_ID,
    );
    let error = runtime.verify(&request).expect_err("unknown root");
    assert_eq!(error, AdapterError::Trust(TrustError::UnknownRootId));
    assert!(error.is_root_trust_failure());
}

#[test]
fn unknown_publisher_and_bad_signature_are_rejected() {
    let fixture = fixture();
    let unknown = TestRuntime::with_registry(fixture, PublisherKeyRegistry::new(vec![]));
    let error = unknown
        .verify(&wire_request(fixture))
        .expect_err("unknown publisher");
    assert_eq!(error, AdapterError::Trust(TrustError::UnknownPublisher));

    let attacker = SigningKey::from_bytes(&[0x22; 32]);
    let bad_signature = TestRuntime::with_record_signer(fixture, &attacker);
    let error = bad_signature
        .verify(&wire_request(fixture))
        .expect_err("attacker signature");
    assert_eq!(error, AdapterError::Trust(TrustError::InvalidSignature));
}

#[test]
fn revoked_and_expired_publisher_keys_are_rejected() {
    let fixture = fixture();
    let default_key = SigningKey::from_bytes(&[0x11; 32]);
    let revoked = TestRuntime::with_registry(
        fixture,
        publisher_registry(
            fixture,
            &default_key,
            PublisherKeyStatus::Revoked,
            0,
            u64::MAX,
            None,
        ),
    );
    let error = revoked
        .verify(&wire_request(fixture))
        .expect_err("revoked key");
    assert_eq!(error, AdapterError::Trust(TrustError::RevokedPublisherKey));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let expired = TestRuntime::with_registry(
        fixture,
        publisher_registry(
            fixture,
            &default_key,
            PublisherKeyStatus::Active,
            0,
            now - 1,
            None,
        ),
    );
    let error = expired
        .verify(&wire_request(fixture))
        .expect_err("expired key");
    assert_eq!(error, AdapterError::Trust(TrustError::PublisherKeyExpired));
}

#[test]
fn publisher_commitment_and_root_commitment_mismatch_are_rejected() {
    let fixture = fixture();
    let default_key = SigningKey::from_bytes(&[0x11; 32]);
    let wrong_commitment = TestRuntime::with_registry(
        fixture,
        publisher_registry(
            fixture,
            &default_key,
            PublisherKeyStatus::Active,
            0,
            u64::MAX,
            Some(Fr::from(1u64)),
        ),
    );
    let error = wrong_commitment
        .verify(&wire_request(fixture))
        .expect_err("publisher commitment mismatch");
    assert_eq!(
        error,
        AdapterError::Trust(TrustError::PublisherCommitmentMismatch)
    );

    let bytes = record_bytes(fixture, fixture.map_epoch);
    let wrong_root_commitment =
        CanonicalFr::from_fr(fixture.r_auth_inputs.resource_edge_root_commit + Fr::from(1u64))
            .to_canonical_le_bytes();
    let input = record_input(
        &bytes,
        ROOT_ID,
        PUBLISHER_KEY_ID,
        &[0u8; 64],
        Some(&wrong_root_commitment),
    );
    assert_eq!(
        ResourceEdgeRootRecord::from_input(&input).unwrap_err(),
        TrustError::RootCommitmentMismatch
    );
}

#[test]
fn freshness_rollback_is_rejected_after_anchor_commit() {
    let fixture = fixture();
    let path = temp_db_path();
    let first = TestRuntime::with_store_path_and_epoch(fixture, path.clone(), fixture.map_epoch);
    first
        .verify(&wire_request(fixture))
        .expect("first root trust succeeds");

    let rollback = TestRuntime::with_store_path_and_epoch(fixture, path, fixture.map_epoch - 1);
    let error = rollback
        .verify(&wire_request(fixture))
        .expect_err("old map epoch must fail");
    assert_eq!(error, AdapterError::Trust(TrustError::StaleMapEpoch));
}

#[test]
fn unknown_vk_set_is_rejected_before_trust_or_proof() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let request = wire_request_from_parts(
        fixture,
        &fixture.o2,
        &fixture.r_auth_proof,
        &fixture.b318,
        ROOT_ID,
        "vk-unknown",
    );
    let error = runtime.verify(&request).expect_err("unknown vk set");
    assert_eq!(error, AdapterError::UnknownVkSet("vk-unknown".to_string()));
}

#[test]
fn trust_failures_and_proof_failures_remain_distinct() {
    let fixture = fixture();
    let trust_runtime = TestRuntime::new(fixture);
    let unknown = wire_request_from_parts(
        fixture,
        &fixture.o2,
        &fixture.r_auth_proof,
        &fixture.b318,
        OTHER_ROOT_ID,
        VK_SET_ID,
    );
    let trust_error = trust_runtime.verify(&unknown).expect_err("trust failure");
    assert!(trust_error.is_root_trust_failure());
    assert!(trust_error.failure_code().starts_with("RootTrust("));

    let proof_runtime = TestRuntime::new(fixture);
    let bad_o2 = O2Artifact {
        proof: fixture.b318.proof.clone(),
        inputs: fixture.o2.inputs,
    };
    let result = proof_runtime
        .verify(&wire_request_with_o2(fixture, &bad_o2))
        .expect("root trust succeeds");
    assert_eq!(
        result.proof,
        ProofVerification::Invalid(ThreeProofVerificationError::InvalidO2Proof)
    );
    assert!(result
        .failure_code()
        .expect("proof failure code")
        .starts_with("ProofVerification("));
}
