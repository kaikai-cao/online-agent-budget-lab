mod common;
mod common_config;

use std::io::Write;
use std::process::{Command, Stdio};

use p2_5_1_web_proof_adapter::cli::CliResult;
use serde_json::{json, Value};

use common::{fixture, wire_request, wire_request_with_o2};
use common_config::{default_config, ConfigFixture};

const CLI_BIN: &str = env!("CARGO_BIN_EXE_p2-5-1-proof-verify-cli");

struct CliOutput {
    status: i32,
    stdout: String,
    stderr: String,
}

/// Run the CLI with an explicit signer hex (used by all real tests).
fn run_cli_with_signer(
    cfg: &ConfigFixture,
    state_dir: &std::path::Path,
    request: &[u8],
) -> CliOutput {
    let mut command = Command::new(CLI_BIN);
    command
        .arg("--config-dir")
        .arg(cfg.dir.as_path())
        .arg("--state-dir")
        .arg(state_dir)
        .env("P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX", &cfg.signer_hex)
        .env_remove("P2_5_1_REQUEST_ID")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped());
    let mut child = command.spawn().expect("spawn CLI");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(request)
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait CLI");
    CliOutput {
        status: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

fn parse_single_json(stdout: &str) -> CliResult {
    // Exactly one line that parses as one JSON object.
    let trimmed = stdout.trim();
    assert!(
        !trimmed.contains('\n'),
        "stdout must contain only one JSON line"
    );
    let value: Value = serde_json::from_str(trimmed).expect("stdout is one JSON object");
    serde_json::from_value(value).expect("valid CliResult")
}

fn fresh_state(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "p2-5-1-b2-1-cli-state-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).expect("create state dir");
    path
}

#[test]
fn cli_valid_result_uses_exit_zero_and_single_json() {
    let cfg = default_config();
    cfg.write();
    let request = serde_json::to_vec(&wire_request(fixture())).expect("serialize request");
    let out = run_cli_with_signer(&cfg, &fresh_state("valid"), &request);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "VALID");
    assert!(result.failure_code.is_none());
}

#[test]
fn cli_proof_invalid_is_semantic_outcome_with_exit_zero() {
    let cfg = default_config();
    cfg.write();
    // Use an O2 proof whose public inputs do not match the RAuth binding.
    let request = serde_json::to_vec(&wire_request_with_o2(fixture(), &fixture().o2_alt_request))
        .expect("serialize request");
    let out = run_cli_with_signer(&cfg, &fresh_state("proof-invalid"), &request);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "PROOF_INVALID");
    assert!(result.failure_code.is_some());
}

#[test]
fn cli_root_trust_failure_is_semantic_outcome_not_proof_invalid() {
    let mut cfg = default_config();
    // Sign the record with a different key than the pinned publisher key.
    cfg.mutate(|payload| {
        payload["root_records"][0]["signature"] = serde_json::json!("00".repeat(64));
    });
    cfg.write();
    let request = serde_json::to_vec(&wire_request(fixture())).expect("serialize request");
    let out = run_cli_with_signer(&cfg, &fresh_state("root-untrusted"), &request);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "ROOT_UNTRUSTED");
    assert_ne!(result.outcome, "PROOF_INVALID");
}

#[test]
fn cli_wire_error_for_invalid_json_uses_exit_zero() {
    let cfg = default_config();
    cfg.write();
    let out = run_cli_with_signer(&cfg, &fresh_state("wire-json"), b"{not json");
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "WIRE_ERROR");
}

#[test]
fn cli_wire_error_for_unknown_field_uses_exit_zero() {
    let cfg = default_config();
    cfg.write();
    let mut body = serde_json::to_value(wire_request(fixture())).expect("request value");
    body["unexpected"] = json!(1);
    let request = serde_json::to_vec(&body).expect("serialize");
    let out = run_cli_with_signer(&cfg, &fresh_state("wire-field"), &request);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "WIRE_ERROR");
}

#[test]
fn cli_unknown_vk_set_is_semantic_outcome() {
    let cfg = default_config();
    cfg.write();
    let mut request = wire_request(fixture());
    request.vk_set_id = "does-not-exist".to_string();
    let request = serde_json::to_vec(&request).expect("serialize");
    let out = run_cli_with_signer(&cfg, &fresh_state("unknown-vk"), &request);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "UNKNOWN_VK_SET");
}

#[test]
fn cli_multiple_json_objects_are_rejected() {
    let cfg = default_config();
    cfg.write();
    let one = serde_json::to_vec(&wire_request(fixture())).expect("serialize");
    let mut two = one.clone();
    two.push(b'\n');
    two.extend_from_slice(&one);
    let out = run_cli_with_signer(&cfg, &fresh_state("multi-json"), &two);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "WIRE_ERROR");
    assert!(result
        .failure_code
        .as_deref()
        .unwrap()
        .contains("MultipleJsonObjects"));
}

#[test]
fn cli_oversized_stdin_is_rejected() {
    let cfg = default_config();
    cfg.write();
    let oversized = vec![b'x'; 8 * 1024 * 1024 + 1];
    let out = run_cli_with_signer(&cfg, &fresh_state("oversize"), &oversized);
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let result = parse_single_json(&out.stdout);
    assert_eq!(result.outcome, "WIRE_ERROR");
    assert!(result
        .failure_code
        .as_deref()
        .unwrap()
        .contains("RequestTooLarge"));
}

#[test]
fn cli_config_failure_exits_nonzero_with_empty_stdout() {
    let cfg = default_config();
    cfg.write();
    let request = serde_json::to_vec(&wire_request(fixture())).expect("serialize");
    // Wrong pinned signer key -> process-level config failure.
    let mut command = Command::new(CLI_BIN);
    command
        .arg("--config-dir")
        .arg(cfg.dir.as_path())
        .arg("--state-dir")
        .arg(fresh_state("config-fail"))
        .env("P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX", "22".repeat(32))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped());
    let mut child = command.spawn().expect("spawn CLI");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&request)
        .expect("write");
    let output = child.wait_with_output().expect("wait");
    assert_ne!(output.status.code(), Some(0));
    assert!(
        output.stdout.is_empty(),
        "stdout must be empty on process failure"
    );
}

#[test]
fn cli_stderr_never_echoes_request_or_proof_bytes() {
    let cfg = default_config();
    cfg.write();
    let request = serde_json::to_vec(&wire_request(fixture())).expect("serialize");
    let out = run_cli_with_signer(&cfg, &fresh_state("stderr"), &request);
    assert_eq!(out.status, 0);
    // A valid run produces no diagnostics referencing the proof bytes.
    let proof_b64 = serde_json::to_value(wire_request(fixture())).expect("v")["o2_proof"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!out.stderr.contains(&proof_b64));
}
