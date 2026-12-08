//! End-to-end tests for the O9 root projection CLI (I1.3-C-004-004-A1).
//!
//! These tests spawn the real `p2-5-1-root-projection-cli` binary with a real
//! Ed25519-signed configuration fixture and exercise the full C.1 trust chain
//! through the process boundary. No verification step is mocked: a valid
//! projection can only be produced by the real `TrustAdapter`.

mod common;
mod common_config;

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use common::{fixture, record_bytes, OTHER_ROOT_ID, ROOT_ID};
use common_config::default_config;

fn state_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "p2-5-1-a1-e2e-state-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&path).expect("state dir");
    path
}

fn run_cli(
    config_dir: &Path,
    signer_hex: &str,
    state: &Path,
    request_json: &str,
) -> Output {
    use std::io::Write;
    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_p2-5-1-root-projection-cli"))
        .arg("--config-dir")
        .arg(config_dir)
        .arg("--state-dir")
        .arg(state)
        .env("P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX", signer_hex)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn CLI");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(request_json.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait")
}

fn project_request(root_id: &str) -> String {
    format!(
        "{{\"protocol_version\":\"1\",\"command\":\"project_root\",\"root_id\":\"{root_id}\"}}"
    )
}

#[test]
fn e2e_valid_root_id_returns_real_le_projection() {
    let cfg = default_config();
    let signer_hex = cfg.signer_hex.clone();
    let config_dir = cfg.write().to_path_buf();
    let state = state_dir("valid");
    let rb = record_bytes(fixture(), fixture().map_epoch);

    let output = run_cli(&config_dir, &signer_hex, &state, &project_request(ROOT_ID));
    assert!(
        output.status.success(),
        "CLI should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("utf8 stdout");
    let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json");

    assert_eq!(value["protocol_version"], "1");
    assert_eq!(value["outcome"], "OK");
    assert!(value.get("failure_code").is_none());
    let le_hex = value["resource_edge_root_le"]
        .as_str()
        .expect("le hex string");
    assert_eq!(le_hex.len(), 64);
    let expected_hex = common_config::hex(&rb.resource_edge_root);
    assert_eq!(le_hex, expected_hex, "LE projection must match trusted record");

    fs::remove_dir_all(&state).ok();
}

#[test]
fn e2e_unknown_root_id_is_root_untrusted_no_projection() {
    let cfg = default_config();
    let signer_hex = cfg.signer_hex.clone();
    let config_dir = cfg.write().to_path_buf();
    let state = state_dir("unknown");

    let output = run_cli(&config_dir, &signer_hex, &state, &project_request(OTHER_ROOT_ID));
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8");
    let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    assert_eq!(value["outcome"], "ROOT_UNTRUSTED");
    assert!(
        value["failure_code"]
            .as_str()
            .unwrap()
            .contains("UnknownRoot")
    );
    assert!(
        value.get("resource_edge_root_le").is_none(),
        "no projection on failure"
    );

    fs::remove_dir_all(&state).ok();
}

#[test]
fn e2e_extra_field_in_request_is_process_failure() {
    let cfg = default_config();
    let signer_hex = cfg.signer_hex.clone();
    let config_dir = cfg.write().to_path_buf();
    let state = state_dir("extra-field");

    let request = format!(
        "{{\"protocol_version\":\"1\",\"command\":\"project_root\",\"root_id\":\"{ROOT_ID}\",\"verified\":true}}"
    );
    let output = run_cli(&config_dir, &signer_hex, &state, &request);
    assert!(
        !output.status.success(),
        "untrusted field must fail the process"
    );
    assert!(
        output.stdout.is_empty(),
        "process failure never emits a projection"
    );

    fs::remove_dir_all(&state).ok();
}

#[test]
fn e2e_corrupt_manifest_is_process_failure_not_projection() {
    let mut cfg = default_config();
    cfg.corrupt_signature = true;
    let signer_hex = cfg.signer_hex.clone();
    let config_dir = cfg.write().to_path_buf();
    let state = state_dir("bad-sig");

    let output = run_cli(&config_dir, &signer_hex, &state, &project_request(ROOT_ID));
    assert!(
        !output.status.success(),
        "untrusted config must fail the process"
    );
    assert!(output.stdout.is_empty());

    fs::remove_dir_all(&state).ok();
}

#[test]
fn e2e_wrong_command_is_process_failure() {
    let cfg = default_config();
    let signer_hex = cfg.signer_hex.clone();
    let config_dir = cfg.write().to_path_buf();
    let state = state_dir("wrong-cmd");

    let request = format!(
        "{{\"protocol_version\":\"1\",\"command\":\"verify\",\"root_id\":\"{ROOT_ID}\"}}"
    );
    let output = run_cli(&config_dir, &signer_hex, &state, &request);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    fs::remove_dir_all(&state).ok();
}

#[test]
fn e2e_idempotent_repeat_same_root() {
    let cfg = default_config();
    let signer_hex = cfg.signer_hex.clone();
    let config_dir = cfg.write().to_path_buf();
    let state = state_dir("repeat");
    let rb = record_bytes(fixture(), fixture().map_epoch);

    let first = run_cli(&config_dir, &signer_hex, &state, &project_request(ROOT_ID));
    let second = run_cli(&config_dir, &signer_hex, &state, &project_request(ROOT_ID));
    assert!(first.status.success() && second.status.success());
    let v1: serde_json::Value =
        serde_json::from_str(String::from_utf8(first.stdout).unwrap().trim()).unwrap();
    let v2: serde_json::Value =
        serde_json::from_str(String::from_utf8(second.stdout).unwrap().trim()).unwrap();
    assert_eq!(v1["outcome"], "OK");
    assert_eq!(v2["outcome"], "OK");
    assert_eq!(v1["resource_edge_root_le"], v2["resource_edge_root_le"]);
    assert_eq!(
        v1["resource_edge_root_le"],
        common_config::hex(&rb.resource_edge_root)
    );

    fs::remove_dir_all(&state).ok();
}
