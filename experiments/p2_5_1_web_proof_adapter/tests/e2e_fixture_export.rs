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

use common::{fixture, wire_request};
use common_config::default_config;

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
