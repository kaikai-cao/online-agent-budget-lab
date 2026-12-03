mod common;

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use p2_5_1_web_proof_adapter::encoding::decode_canonical_fr_hex;
use p2_5_1_web_proof_adapter::errors::WireError;
use p2_5_1_web_proof_adapter::wire::{
    parse_b318_public_inputs, parse_o2_public_inputs, parse_r_auth_public_inputs,
    ProofVerifyWireRequest,
};
use serde_json::json;

use common::{fixture, wire_request};

#[test]
fn typed_public_inputs_match_frozen_typed_structures() {
    let fixture = fixture();
    let request = wire_request(fixture);
    let parsed = request.parse().expect("wire parses");
    assert_eq!(
        parsed.proof_bundle.o2_inputs.as_vec(),
        fixture.o2.inputs.as_vec()
    );
    assert_eq!(
        parsed.proof_bundle.r_auth_inputs.as_vec(),
        fixture.r_auth_inputs.as_vec()
    );
    assert_eq!(
        parsed.proof_bundle.b318_inputs.as_vec(),
        fixture.b318.inputs.as_vec()
    );
    assert_eq!(
        parse_o2_public_inputs(&request.o2_public_inputs).unwrap(),
        fixture.o2.inputs
    );
    assert_eq!(
        parse_r_auth_public_inputs(&request.r_auth_public_inputs).unwrap(),
        fixture.r_auth_inputs
    );
    assert_eq!(
        parse_b318_public_inputs(&request.b318_public_inputs).unwrap(),
        fixture.b318.inputs
    );
}

#[test]
fn invalid_hex_and_noncanonical_fr_are_rejected() {
    assert_eq!(decode_canonical_fr_hex("00"), Err(WireError::InvalidFrHex));
    assert_eq!(
        decode_canonical_fr_hex(&"A".repeat(64)),
        Err(WireError::InvalidFrHex)
    );
    assert_eq!(
        decode_canonical_fr_hex(&format!("0x{}", "0".repeat(64))),
        Err(WireError::InvalidFrHex)
    );
    let modulus_hex: String = Fr::MODULUS
        .to_bytes_le()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        decode_canonical_fr_hex(&modulus_hex),
        Err(WireError::NonCanonicalFr)
    );
}

#[test]
fn field_count_and_policy_version_types_are_strict() {
    let fixture = fixture();
    let request = wire_request(fixture);
    let mut value = serde_json::to_value(request).expect("json");

    value["o2_public_inputs"]
        .as_object_mut()
        .expect("object")
        .remove("nullifier");
    assert!(serde_json::from_value::<ProofVerifyWireRequest>(value).is_err());

    let mut value = serde_json::to_value(wire_request(fixture)).expect("json");
    value["o2_public_inputs"]["policy_version"] = json!(1.0);
    assert!(serde_json::from_value::<ProofVerifyWireRequest>(value).is_err());

    let mut value = serde_json::to_value(wire_request(fixture)).expect("json");
    value["r_auth_public_inputs"]["o2_policy_version"] = json!("1e0");
    assert!(serde_json::from_value::<ProofVerifyWireRequest>(value).is_err());
}

#[test]
fn caller_cannot_supply_vk_or_trusted_root_fields() {
    let fixture = fixture();
    let base = serde_json::to_value(wire_request(fixture)).expect("json");
    for forbidden in [
        "vk",
        "vk_bytes",
        "trusted_resource_edge_root_commitment",
        "root_record",
        "publisher_registry",
        "actor",
    ] {
        let mut value = base.clone();
        value
            .as_object_mut()
            .expect("object")
            .insert(forbidden.to_string(), json!("attacker"));
        assert!(
            serde_json::from_value::<ProofVerifyWireRequest>(value).is_err(),
            "{forbidden} must be rejected"
        );
    }
}

#[test]
fn identifier_fields_require_canonical_uuid_strings() {
    let fixture = fixture();
    let mut request = wire_request(fixture);
    request.authorization_request_id = "not-a-uuid".to_string();
    assert_eq!(request.parse().unwrap_err(), WireError::InvalidUuid);

    let mut request = wire_request(fixture);
    request.resource_edge_root_id = format!("0x{}", "0".repeat(32));
    assert_eq!(request.parse().unwrap_err(), WireError::InvalidUuid);
}

#[test]
fn valid_canonical_fr_roundtrips() {
    let value = ark_bls12_381::Fr::from(12345u64);
    let encoded = p2_5_1_web_proof_adapter::encoding::encode_canonical_fr_hex(&value);
    assert_eq!(decode_canonical_fr_hex(&encoded), Ok(value));
}
