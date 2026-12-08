//! PAPER-M1.2-F1: export a runtime-aligned three-proof fixture.
//!
//! This ignored test reuses the existing circuits, witnesses, Groth16 setup,
//! verifying keys, manifest, root record, identity binding and publisher
//! registry. It only overrides the four terminal task bindings with the values
//! the Python Runtime computes, then proves again. It never touches production
//! cryptography, PI layouts, TrustAdapter rules or the CLI wire protocol.
//!
//! Run with:
//!   P2_5_1_RUNTIME_FIXTURE_DIR=<empty scratch dir> cargo test \
//!     --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml \
//!     --test runtime_aligned_fixture_export -- --ignored --exact \
//!     export_runtime_aligned_fixture

mod common;
mod common_config;

use std::env;
use std::fs;
use std::path::PathBuf;

use ark_ff::{BigInteger, PrimeField};
use common::{build_fixture_from_witness, runtime_aligned_witness, wire_request};
use common_config::ConfigFixture;
use p2_5_1_b3_3_1_auth_scope_chain::native::Scalar;
use p2_5_1_web_proof_adapter::encoding::encode_canonical_fr_hex;

/// Python `terminal_arguments_commit(arguments_digest({"invoice_id":"INV-M12"}))`.
const ARGUMENTS_COMMIT_HEX: &str =
    "3e6bba7590f47ea32e4a5f4a2223d72940e18e420e1975bae96476c6f54ea8b1";
/// Python `terminal_exec_agent_commit("agent-m12-runtime")`.
const EXEC_AGENT_COMMIT_HEX: &str =
    "3755c48b1dc1edd6725afd6f23b8b4ab095eab9de8dc1b1ddc93e6f4c37bdf29";
/// Python `terminal_resource_commit("resource-m12-runtime")`.
const RESOURCE_COMMIT_HEX: &str =
    "6ce0aa7157a19d6eb91f50a87d853873572b4f003b9db8830cd4c9235b0db1df";
const REQUESTED_COST: u64 = 1;
const REQUESTED_COST_BE_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000001";

/// Runtime canonical Fr encoding: 32-byte big-endian lowercase hex.
///
/// The official Rust CLI wire codec is canonical little-endian hex
/// (`p2_5_1_web_proof_adapter::encoding::encode_canonical_fr_hex`); both encode
/// the same field element. The fixture exports the Runtime form so the Python
/// Runtime commitments can be compared byte for byte.
fn runtime_be_hex(value: Scalar) -> String {
    let bytes = value.into_bigint().to_bytes_be();
    let mut text = String::with_capacity(64);
    for byte in bytes {
        text.push(char::from_digit((byte >> 4) as u32, 16).expect("hex nibble"));
        text.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex nibble"));
    }
    text
}

#[test]
#[ignore = "manual runtime-aligned fixture export for PAPER-M1.2-F1"]
fn export_runtime_aligned_fixture() {
    let raw = env::var("P2_5_1_RUNTIME_FIXTURE_DIR")
        .expect("P2_5_1_RUNTIME_FIXTURE_DIR must name an exclusive scratch directory");
    let root = PathBuf::from(raw);
    let config_dir = root.join("config");
    assert!(
        !config_dir.join("manifest.json").exists(),
        "fixture directory already contains an exported manifest"
    );
    fs::create_dir_all(&config_dir).expect("create fixture config directory");

    let witness = runtime_aligned_witness(
        ARGUMENTS_COMMIT_HEX,
        EXEC_AGENT_COMMIT_HEX,
        RESOURCE_COMMIT_HEX,
        REQUESTED_COST,
    );
    let fixture = build_fixture_from_witness(witness);
    // The signed manifest / root record / identity binding must describe this
    // fixture's own resource edge root, so build the config from it instead of
    // the default fixture.
    let mut cfg = ConfigFixture::new(&fixture, fixture.map_epoch);
    cfg.dir = config_dir.clone();
    let written = cfg.write();
    assert_eq!(written, config_dir.as_path());

    let request = wire_request(&fixture);
    fs::write(
        root.join("request.json"),
        serde_json::to_vec_pretty(&request).expect("serialize wire request"),
    )
    .expect("write request.json");

    // The proven public inputs carry the runtime-aligned field values.
    let inputs = &fixture.r_auth_inputs;
    let arguments_be = runtime_be_hex(inputs.terminal_arguments_commit);
    let exec_agent_be = runtime_be_hex(inputs.terminal_exec_agent_commit);
    let resource_be = runtime_be_hex(inputs.terminal_resource_commit);
    let cost_be = runtime_be_hex(inputs.terminal_requested_cost);
    assert_eq!(arguments_be, ARGUMENTS_COMMIT_HEX);
    assert_eq!(exec_agent_be, EXEC_AGENT_COMMIT_HEX);
    assert_eq!(resource_be, RESOURCE_COMMIT_HEX);
    assert_eq!(cost_be, REQUESTED_COST_BE_HEX);

    // The wire strings are the canonical little-endian form of those same
    // values; no public input was hand-edited.
    assert_eq!(
        request.r_auth_public_inputs.terminal_arguments_commit,
        encode_canonical_fr_hex(&inputs.terminal_arguments_commit)
    );
    assert_eq!(
        request.r_auth_public_inputs.terminal_exec_agent_commit,
        encode_canonical_fr_hex(&inputs.terminal_exec_agent_commit)
    );
    assert_eq!(
        request.r_auth_public_inputs.terminal_resource_commit,
        encode_canonical_fr_hex(&inputs.terminal_resource_commit)
    );
    assert_eq!(
        request.r_auth_public_inputs.terminal_requested_cost,
        encode_canonical_fr_hex(&inputs.terminal_requested_cost)
    );

    let runtime_bindings = serde_json::json!({
        "terminal_arguments_commit": arguments_be,
        "terminal_exec_agent_commit": exec_agent_be,
        "terminal_resource_commit": resource_be,
        "terminal_requested_cost": cost_be,
        "runtime_fr_codec": "big_endian",
        "cli_wire_fr_codec": "little_endian",
        "resource_edge_root_id": common::ROOT_ID,
        "vk_set_id": common::VK_SET_ID,
        "subject_id": "agent-m12-runtime",
        "resource_id": "resource-m12-runtime",
        "arguments": {"invoice_id": "INV-M12"},
        "requested_cost": REQUESTED_COST,
    });
    fs::write(
        root.join("runtime_bindings.json"),
        serde_json::to_vec_pretty(&runtime_bindings).expect("serialize runtime bindings"),
    )
    .expect("write runtime_bindings.json");
    fs::write(
        root.join("signer_public_key_hex.txt"),
        cfg.signer_hex.as_bytes(),
    )
    .expect("write signer public key hex");

    assert!(config_dir.join("manifest.json").is_file());
    for name in ["o2.bin", "r_auth.bin", "b318.bin"] {
        assert!(
            config_dir.join("vk").join(name).is_file(),
            "missing exported verifying key: vk/{name}"
        );
    }
    assert!(!request.o2_proof.is_empty());
    assert!(!request.r_auth_proof.is_empty());
    assert!(!request.b318_proof.is_empty());
    assert_eq!(cfg.signer_hex.len(), 64);
}
