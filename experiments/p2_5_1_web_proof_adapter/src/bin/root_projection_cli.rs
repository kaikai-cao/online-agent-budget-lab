//! p2-5-1-root-projection-cli — O9 trusted Resource Root projection entry
//! (I1.3-C-004-004-A1).
//!
//! This CLI is a controlled cross-language boundary: Python Runtime supplies
//! only a `root_id`; the Rust side loads the signed server configuration,
//! executes the full C.1 trust chain, and returns the validated
//! `resource_edge_root` as 32 lowercase-hex canonical little-endian bytes.
//!
//! It deliberately does NOT compute a Runtime `resource_root_commit`: no
//! hash-to-field, no DST and no commitment is produced. The Python receiver is
//! responsible for LE->BE conversion and is forbidden from producing a
//! production commitment until `DST_RESOURCE` is frozen in a separate task.
//!
//! Process contract (mirrors `p2-5-1-proof-verify-cli`):
//! * exactly one JSON request object on stdin, with a hard byte cap;
//! * a semantic outcome is one JSON object on stdout with exit code 0;
//! * a process failure (untrusted config, startup, serialization) is a non-zero
//!   exit with empty stdout — it never masquerades as a projection result;
//! * no trusted key material, no record bytes and no raw Debug stacks are
//!   emitted.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use p2_5_1_c1_resource_edge_root_trust::projection::project_resource_root_le;
use p2_5_1_c1_resource_edge_root_trust::record::RootId;
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_web_proof_adapter::config::load_trusted_config;
use p2_5_1_web_proof_adapter::errors::trust_failure_code;
use p2_5_1_web_proof_adapter::limits::{
    ENV_MANIFEST_SIGNER_PUBKEY_HEX, MAX_CLI_STDIN_BYTES, MAX_CLI_STDOUT_BYTES,
};
use serde::{Deserialize, Serialize};

pub const PROJECTION_PROTOCOL_VERSION: &str = "1";

/// Caller-supplied request. Only a root id is accepted; unknown fields are
/// rejected so a caller cannot smuggle a root record, commitment, key or DST.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProjectionRequest {
    protocol_version: String,
    command: String,
    root_id: String,
}

/// Stable semantic result. Contains only the validated LE projection and its
/// three verified versions on success; a trust failure carries only a stable
/// error code.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProjectionResult {
    protocol_version: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_edge_root_le: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mapping_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    map_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ledger_state_version: Option<u64>,
}

struct Args {
    config_dir: PathBuf,
    state_dir: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    let values: Vec<String> = std::env::args().skip(1).collect();
    let mut config_dir = None;
    let mut state_dir = None;
    let mut index = 0;
    while index < values.len() {
        match values[index].as_str() {
            "--config-dir" => {
                index += 1;
                let value = values.get(index).ok_or("--config-dir needs a value")?;
                if config_dir.is_some() {
                    return Err("duplicate --config-dir".to_string());
                }
                config_dir = Some(PathBuf::from(value));
            }
            "--state-dir" => {
                index += 1;
                let value = values.get(index).ok_or("--state-dir needs a value")?;
                if state_dir.is_some() {
                    return Err("duplicate --state-dir".to_string());
                }
                state_dir = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    let config_dir = config_dir.ok_or("missing --config-dir")?;
    let state_dir = state_dir.ok_or("missing --state-dir")?;
    if !config_dir.is_absolute() || !state_dir.is_absolute() {
        return Err("--config-dir and --state-dir must be absolute paths".to_string());
    }
    Ok(Args { config_dir, state_dir })
}

fn read_single_request() -> Result<ProjectionRequest, String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = std::io::stdin()
            .read(&mut chunk)
            .map_err(|_| "stdin read failed".to_string())?;
        if read == 0 {
            break;
        }
        if buffer.len() + read > MAX_CLI_STDIN_BYTES {
            return Err("request too large".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let mut stream = serde_json::Deserializer::from_slice(&buffer)
        .into_iter::<ProjectionRequest>();
    let request = match stream.next() {
        Some(Ok(request)) => request,
        Some(Err(_)) => return Err("invalid json".to_string()),
        None => return Err("missing request".to_string()),
    };
    if stream.next().is_some() {
        return Err("multiple json objects".to_string());
    }
    Ok(request)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from_digit((byte >> 4) as u32, 16).expect("hex"));
        text.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex"));
    }
    text
}

fn process() -> Result<ProjectionResult, String> {
    let args = parse_args()?;
    let signer_hex = std::env::var(ENV_MANIFEST_SIGNER_PUBKEY_HEX)
        .map_err(|_| "pinned signer public key is not configured".to_string())?;

    // Trusted configuration is fully validated (signature, manifest hash,
    // path traversal, duplicate ids) before any request is served.
    let config = load_trusted_config(&args.config_dir, &signer_hex)
        .map_err(|error| format!("trusted configuration rejected: {error:?}"))?;

    let state_path = args.state_dir.join("anchor.sqlite3");
    let anchor_store = SqliteAnchorStore::open_for_manifest(
        &state_path,
        &config.manifest_fingerprint,
        &config.config_generation,
    )
    .map_err(|error| format!("anchor store rejected configuration: {error:?}"))?;

    let request = match read_single_request() {
        Ok(request) => request,
        Err(message) => {
            // A malformed request is a process-level protocol fault, not a
            // semantic trust result: fail closed with no projection.
            return Err(message);
        }
    };

    if request.protocol_version != PROJECTION_PROTOCOL_VERSION {
        return Err("unsupported projection protocol version".to_string());
    }
    if request.command != "project_root" {
        return Err("unsupported command".to_string());
    }

    let root_id = RootId::new(request.root_id.clone())
        .map_err(|_| "invalid root id".to_string())?;

    // The full C.1 trust chain runs inside `project_resource_root_le`. Any
    // TrustError becomes a classified semantic ROOT_UNTRUSTED result and never
    // a projection.
    match project_resource_root_le(
        &root_id,
        &config.root_directory,
        &config.identity_directory,
        &config.publisher_registry,
        &anchor_store,
    ) {
        Ok(projection) => Ok(ProjectionResult {
            protocol_version: PROJECTION_PROTOCOL_VERSION.to_string(),
            outcome: "OK".to_string(),
            failure_code: None,
            resource_edge_root_le: Some(to_hex(&projection.resource_edge_root_le())),
            mapping_version: Some(projection.mapping_version()),
            map_epoch: Some(projection.map_epoch()),
            ledger_state_version: Some(projection.ledger_state_version()),
        }),
        Err(error) => Ok(ProjectionResult {
            protocol_version: PROJECTION_PROTOCOL_VERSION.to_string(),
            outcome: "ROOT_UNTRUSTED".to_string(),
            failure_code: Some(trust_failure_code(&error)),
            resource_edge_root_le: None,
            mapping_version: None,
            map_epoch: None,
            ledger_state_version: None,
        }),
    }
}

fn main() -> ExitCode {
    match process() {
        Ok(result) => {
            let serialized = serde_json::to_string(&result)
                .map_err(|_| ())
                .and_then(|mut text| {
                    text.push('\n');
                    if text.len() > MAX_CLI_STDOUT_BYTES {
                        return Err(());
                    }
                    Ok(text)
                });
            let text = match serialized {
                Ok(text) => text,
                Err(_) => {
                    eprintln!("process failure: response serialization failed");
                    return ExitCode::FAILURE;
                }
            };
            if std::io::stdout().write_all(text.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("process failure: {message}");
            ExitCode::FAILURE
        }
    }
}
