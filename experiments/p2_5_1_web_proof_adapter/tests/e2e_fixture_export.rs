//! Export the existing deterministic Rust test fixture for the Python
//! real-CLI -> Gateway E2E smoke test.
//!
//! This test is ignored by default because it writes files to the directory
//! named by `P2_5_1_E2E_FIXTURE_DIR`. It only serialises material that the
//! existing fixture helpers already construct in memory: signed manifest,
//! verifying keys, one valid request and the signer's public key. No private
//! key, proof, database or production configuration format is created here.

mod common;
mod common_config;

use std::env;
use std::fs;
use std::path::PathBuf;

use common::{fixture, record_bytes, wire_request, ROOT_ID};
use common_config::{default_config, hex};

#[test]
#[ignore = "manual fixture export for the Python real-CLI E2E script"]
fn export_fixture_for_python_e2e() {
    let raw = env::var("P2_5_1_E2E_FIXTURE_DIR")
        .expect("P2_5_1_E2E_FIXTURE_DIR must name an exclusive scratch directory");
    let root = PathBuf::from(raw);
    let config_dir = root.join("config");
    assert!(
        !config_dir.join("manifest.json").exists(),
        "fixture directory already contains an exported manifest"
    );
    fs::create_dir_all(&config_dir).expect("create fixture config directory");

    let mut cfg = default_config();
    cfg.dir = config_dir.clone();
    let written = cfg.write();
    assert_eq!(written, config_dir.as_path());

    let request = wire_request(fixture());
    let request_bytes = serde_json::to_vec_pretty(&request).expect("serialize wire request");
    fs::write(root.join("request.json"), request_bytes).expect("write request.json");
    fs::write(root.join("signer_public_key_hex.txt"), cfg.signer_hex.as_bytes())
        .expect("write signer public key hex");

    assert!(config_dir.join("manifest.json").is_file());
    for name in ["o2.bin", "r_auth.bin", "b318.bin"] {
        assert!(
            config_dir.join("vk").join(name).is_file(),
            "missing exported verifying key: vk/{name}"
        );
    }
    assert!(root.join("request.json").is_file());
    assert_eq!(cfg.signer_hex.len(), 64);
}

/// Export a signed fixture for the Python real-CLI Resource Root projection
/// E2E script. Writes config/, signer key, root id and the expected C1 LE
/// projection (from the real signed root record). Ignored by default because it
/// writes to `P2_5_1_PROJECTION_FIXTURE_DIR`. No private key or production
/// config is created: only material the fixture helpers already construct.
#[test]
#[ignore = "manual fixture export for the Python projection real-CLI E2E script"]
fn export_projection_fixture_for_python_e2e() {
    let raw = env::var("P2_5_1_PROJECTION_FIXTURE_DIR")
        .expect("P2_5_1_PROJECTION_FIXTURE_DIR must name an exclusive scratch directory");
    let root = PathBuf::from(raw);
    let config_dir = root.join("config");
    assert!(
        !config_dir.join("manifest.json").exists(),
        "projection fixture directory already contains a manifest"
    );
    fs::create_dir_all(&config_dir).expect("create fixture config directory");

    let mut cfg = default_config();
    cfg.dir = config_dir.clone();
    let written = cfg.write();
    assert_eq!(written, config_dir.as_path());

    let rb = record_bytes(fixture(), fixture().map_epoch);
    fs::write(root.join("signer_public_key_hex.txt"), cfg.signer_hex.as_bytes())
        .expect("write signer hex");
    fs::write(root.join("root_id.txt"), ROOT_ID.as_bytes()).expect("write root id");
    // Expected C1 projection: canonical 32B LE hex of the signed resource_edge_root.
    fs::write(root.join("expected_le_hex.txt"), hex(&rb.resource_edge_root).as_bytes())
        .expect("write expected LE");
    // Expected Runtime BE (reverse of LE) for cross-language assertion.
    let mut be = rb.resource_edge_root;
    be.reverse();
    fs::write(root.join("expected_be_hex.txt"), hex(&be).as_bytes())
        .expect("write expected BE");

    assert_eq!(cfg.signer_hex.len(), 64);
    assert!(config_dir.join("manifest.json").is_file());
}
