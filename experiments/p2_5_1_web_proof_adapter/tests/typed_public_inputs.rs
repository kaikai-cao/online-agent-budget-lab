mod common;

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use p2_5_1_web_proof_adapter::encoding::decode_canonical_fr_hex;
use p2_5_1_web_proof_adapter::errors::{wire_failure_code, WireError};
use p2_5_1_web_proof_adapter::wire::{
    parse_b318_public_inputs, parse_canonical_u64_decimal, parse_o2_public_inputs,
    parse_r_auth_public_inputs, ProofVerifyWireRequest,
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
    let base = serde_json::to_value(wire_request(fixture)).expect("json");
    assert!(
        serde_json::from_value::<ProofVerifyWireRequest>(base.clone()).is_ok(),
        "canonical decimal strings must deserialize"
    );

    let mut missing = base.clone();
    missing["o2_public_inputs"]
        .as_object_mut()
        .expect("object")
        .remove("nullifier");
    assert!(serde_json::from_value::<ProofVerifyWireRequest>(missing).is_err());

    for (object, field) in [
        ("o2_public_inputs", "policy_version"),
        ("r_auth_public_inputs", "o2_policy_version"),
    ] {
        for rejected in [json!(1), json!(1.0), json!(true), json!(null)] {
            let mut value = base.clone();
            value[object][field] = rejected;
            assert!(
                serde_json::from_value::<ProofVerifyWireRequest>(value).is_err(),
                "non-string JSON must be rejected for {field}"
            );
        }

        let mut value = base.clone();
        value[object][field] = json!("1");
        assert!(
            serde_json::from_value::<ProofVerifyWireRequest>(value).is_ok(),
            "canonical decimal string must be accepted for {field}"
        );
    }
}

#[test]
fn canonical_u64_parser_accepts_boundaries() {
    for (text, expected) in [
        ("0", 0u64),
        ("1", 1u64),
        ("42", 42u64),
        ("18446744073709551615", u64::MAX),
    ] {
        assert_eq!(parse_canonical_u64_decimal(text), Ok(expected), "{text}");
    }
}

#[test]
fn canonical_u64_parser_rejects_noncanonical_and_invalid_inputs() {
    for (text, expected) in [
        ("", WireError::InvalidCanonicalU64),
        ("00", WireError::NonCanonicalU64),
        ("01", WireError::NonCanonicalU64),
        ("-1", WireError::InvalidCanonicalU64),
        ("+1", WireError::InvalidCanonicalU64),
        ("1.0", WireError::InvalidCanonicalU64),
        ("1e3", WireError::InvalidCanonicalU64),
        (" 1", WireError::InvalidCanonicalU64),
        ("1 ", WireError::InvalidCanonicalU64),
        ("18446744073709551616", WireError::U64Overflow),
        ("184467440737095516160", WireError::CanonicalU64TooLong),
        ("00000000000000000000", WireError::NonCanonicalU64),
    ] {
        assert_eq!(parse_canonical_u64_decimal(text), Err(expected), "{text}");
    }
}

#[test]
fn wire_request_rejects_noncanonical_u64_strings() {
    let fixture = fixture();
    let mut request = wire_request(fixture);
    request.o2_public_inputs.policy_version = "01".to_string();
    assert_eq!(request.parse().unwrap_err(), WireError::NonCanonicalU64);

    let mut request = wire_request(fixture);
    request.r_auth_public_inputs.o2_policy_version = "18446744073709551616".to_string();
    assert_eq!(request.parse().unwrap_err(), WireError::U64Overflow);
}

#[test]
fn canonical_u64_strings_convert_to_fr_without_changing_other_inputs() {
    let fixture = fixture();
    let mut request = wire_request(fixture);
    request.o2_public_inputs.policy_version = "1".to_string();
    request.r_auth_public_inputs.o2_policy_version = "42".to_string();
    let parsed = request.parse().expect("wire parses");

    let mut expected_o2 = fixture.o2.inputs;
    expected_o2.policy_version = Fr::from(1u64);
    assert_eq!(parsed.proof_bundle.o2_inputs, expected_o2);
    assert_eq!(parsed.proof_bundle.o2_inputs.as_vec()[2], Fr::from(1u64));

    let mut expected_r_auth = fixture.r_auth_inputs.clone();
    expected_r_auth.o2_policy_version = Fr::from(42u64);
    assert_eq!(parsed.proof_bundle.r_auth_inputs, expected_r_auth);
    assert_eq!(
        parsed.proof_bundle.r_auth_inputs.as_vec()[8],
        Fr::from(42u64)
    );
}

#[test]
fn canonical_u64_error_display_and_failure_codes_are_stable() {
    assert_eq!(
        WireError::InvalidCanonicalU64.to_string(),
        "u64 field must be a canonical decimal string"
    );
    assert_eq!(
        WireError::NonCanonicalU64.to_string(),
        "u64 decimal string must not contain leading zeros"
    );
    assert_eq!(
        WireError::CanonicalU64TooLong.to_string(),
        "u64 decimal string exceeds 20 characters"
    );
    assert_eq!(
        WireError::U64Overflow.to_string(),
        "u64 decimal string exceeds u64::MAX"
    );
    assert_eq!(
        wire_failure_code(&WireError::InvalidCanonicalU64),
        "Wire(InvalidCanonicalU64)"
    );
    assert_eq!(
        wire_failure_code(&WireError::NonCanonicalU64),
        "Wire(NonCanonicalU64)"
    );
    assert_eq!(
        wire_failure_code(&WireError::CanonicalU64TooLong),
        "Wire(CanonicalU64TooLong)"
    );
    assert_eq!(
        wire_failure_code(&WireError::U64Overflow),
        "Wire(U64Overflow)"
    );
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

#[test]
fn r_auth_public_inputs_are_seventeen_in_wire_order() {
    let fixture = fixture();
    let request = wire_request(fixture);
    let parsed = request.parse().expect("wire parses");
    let parsed_vec = parsed.proof_bundle.r_auth_inputs.as_vec();
    let fixture_vec = fixture.r_auth_inputs.as_vec();

    assert_eq!(parsed_vec.len(), 17);
    assert_eq!(fixture_vec.len(), 17);
    assert_eq!(parsed_vec, fixture_vec);

    assert_eq!(
        parsed_vec[13],
        fixture.r_auth_inputs.terminal_arguments_commit
    );
    assert_eq!(
        parsed_vec[14],
        fixture.r_auth_inputs.terminal_requested_cost
    );
    assert_eq!(
        parsed_vec[15],
        fixture.r_auth_inputs.terminal_exec_agent_commit
    );
    assert_eq!(
        parsed_vec[16],
        fixture.r_auth_inputs.terminal_resource_commit
    );
    assert_eq!(
        parse_r_auth_public_inputs(&request.r_auth_public_inputs).unwrap(),
        fixture.r_auth_inputs
    );
}

#[test]
fn legacy_r_auth_field_indexes_and_meanings_are_unchanged() {
    let fixture = fixture();
    let parsed = wire_request(fixture).parse().expect("wire parses");
    let parsed_vec = parsed.proof_bundle.r_auth_inputs.as_vec();
    let expected = fixture.r_auth_inputs.as_vec();

    assert_eq!(parsed_vec[0], expected[0]);
    assert_eq!(parsed_vec[7], fixture.r_auth_inputs.o2_request_commit);
    assert_eq!(parsed_vec[8], fixture.r_auth_inputs.o2_policy_version);
    assert_eq!(parsed_vec[9], fixture.r_auth_inputs.o2_op_digest);
    assert_eq!(
        parsed_vec[10],
        fixture.r_auth_inputs.allocation_state_commit
    );
    assert_eq!(parsed_vec[11], fixture.r_auth_inputs.o2_edge_binding_commit);
    assert_eq!(
        parsed_vec[12],
        fixture.r_auth_inputs.resource_edge_root_commit
    );
    for index in 0..13 {
        assert_eq!(parsed_vec[index], expected[index], "legacy index {index}");
    }
}

#[test]
fn r_auth_wire_requires_the_four_appended_fields() {
    let fixture = fixture();
    let base = serde_json::to_value(wire_request(fixture)).expect("json");
    assert_eq!(
        base["r_auth_public_inputs"]
            .as_object()
            .expect("object")
            .len(),
        17
    );

    for field in [
        "terminal_arguments_commit",
        "terminal_requested_cost",
        "terminal_exec_agent_commit",
        "terminal_resource_commit",
    ] {
        let mut value = base.clone();
        value["r_auth_public_inputs"]
            .as_object_mut()
            .expect("object")
            .remove(field);
        assert!(
            serde_json::from_value::<ProofVerifyWireRequest>(value).is_err(),
            "missing {field} must be rejected"
        );
    }

    let mut unknown = base.clone();
    unknown["r_auth_public_inputs"]
        .as_object_mut()
        .expect("object")
        .insert("terminal_unknown_commit".to_string(), json!("00"));
    assert!(
        serde_json::from_value::<ProofVerifyWireRequest>(unknown).is_err(),
        "unknown appended field must be rejected"
    );
}

#[test]
fn appended_r_auth_fields_require_canonical_fr_encoding() {
    let fixture = fixture();
    let modulus_hex: String = Fr::MODULUS
        .to_bytes_le()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let mut request = wire_request(fixture);
    request.r_auth_public_inputs.terminal_arguments_commit = "A".repeat(64);
    assert_eq!(request.parse().unwrap_err(), WireError::InvalidFrHex);

    let mut request = wire_request(fixture);
    request.r_auth_public_inputs.terminal_requested_cost = modulus_hex;
    assert_eq!(request.parse().unwrap_err(), WireError::NonCanonicalFr);

    let mut request = wire_request(fixture);
    request.r_auth_public_inputs.terminal_exec_agent_commit = "0".repeat(63);
    assert_eq!(request.parse().unwrap_err(), WireError::InvalidFrHex);

    let mut request = wire_request(fixture);
    request.r_auth_public_inputs.terminal_resource_commit = format!("0x{}", "0".repeat(64));
    assert_eq!(request.parse().unwrap_err(), WireError::InvalidFrHex);
}
