mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use p2_5_1_web_proof_adapter::encoding::encode_compressed_base64;
use p2_5_1_web_proof_adapter::errors::{AdapterError, WireError};
use p2_5_1_web_proof_adapter::ProofVerification;

use common::{fixture, wire_request, TestRuntime};

#[test]
fn real_proofs_survive_compressed_base64_roundtrip_and_verify() {
    let fixture = fixture();
    let request = wire_request(fixture);
    let parsed = request.parse().expect("wire request parses");
    assert_eq!(parsed.proof_bundle.o2_proof, fixture.o2.proof);
    assert_eq!(parsed.proof_bundle.r_auth_proof, fixture.r_auth_proof);
    assert_eq!(parsed.proof_bundle.b318_proof, fixture.b318.proof);

    let runtime = TestRuntime::new(fixture);
    let result = runtime.verify(&request).expect("root trust must succeed");
    assert_eq!(result.proof, ProofVerification::Valid);
    assert_eq!(result.failure_code(), None);
}

#[test]
fn truncated_proof_is_rejected() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let mut request = wire_request(fixture);
    let mut bytes = STANDARD
        .decode(request.o2_proof.as_bytes())
        .expect("base64");
    bytes.truncate(bytes.len() - 1);
    request.o2_proof = STANDARD.encode(bytes);
    let error = runtime.verify(&request).expect_err("truncation must fail");
    assert_eq!(error, AdapterError::Wire(WireError::InvalidProofEncoding));
}

#[test]
fn trailing_bytes_are_rejected() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let mut request = wire_request(fixture);
    let mut bytes = STANDARD
        .decode(request.r_auth_proof.as_bytes())
        .expect("base64");
    bytes.push(0u8);
    request.r_auth_proof = STANDARD.encode(bytes);
    let error = runtime
        .verify(&request)
        .expect_err("trailing bytes must fail");
    assert_eq!(error, AdapterError::Wire(WireError::TrailingBytes));
}

#[test]
fn wrong_proof_type_is_rejected() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let mut request = wire_request(fixture);
    request.b318_proof = encode_compressed_base64(&fixture.o2_vk);
    let error = runtime
        .verify(&request)
        .expect_err("VK bytes are not a proof");
    assert_eq!(error, AdapterError::Wire(WireError::InvalidProofEncoding));
}

#[test]
fn invalid_base64_is_rejected() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let mut request = wire_request(fixture);
    request.o2_proof = "not*base64".to_string();
    let error = runtime
        .verify(&request)
        .expect_err("invalid base64 must fail");
    assert_eq!(error, AdapterError::Wire(WireError::InvalidBase64));
}

#[test]
fn tampered_proof_never_yields_success() {
    let fixture = fixture();
    let runtime = TestRuntime::new(fixture);
    let mut request = wire_request(fixture);
    let mut bytes = STANDARD
        .decode(request.b318_proof.as_bytes())
        .expect("base64");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    request.b318_proof = STANDARD.encode(bytes);
    match runtime.verify(&request) {
        Err(error) => assert!(!error.is_root_trust_failure()),
        Ok(result) => assert_ne!(result.proof, ProofVerification::Valid),
    }
}
