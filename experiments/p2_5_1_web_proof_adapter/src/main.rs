//! p2-5-1-proof-verify-cli
//!
//! One request per process. Paths come only from startup arguments; the signer
//! public key and request id come only from a controlled environment whitelist.
//! stdout is reserved for exactly one JSON object; all diagnostics go to stderr
//! and never echo proof bytes, keys, or the full request.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_web_proof_adapter::cli::CliResult;
use p2_5_1_web_proof_adapter::config::load_trusted_config;
use p2_5_1_web_proof_adapter::errors::WireError;
use p2_5_1_web_proof_adapter::limits::{
    ENV_MANIFEST_SIGNER_PUBKEY_HEX, ENV_REQUEST_ID, MAX_CLI_STDIN_BYTES,
};
use p2_5_1_web_proof_adapter::wire::ProofVerifyWireRequest;
use p2_5_1_web_proof_adapter::TrustedRuntime;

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
    Ok(Args {
        config_dir,
        state_dir,
    })
}

/// Read exactly one JSON object from stdin with a hard byte cap. Extra bytes
/// after the first object are rejected rather than silently ignored.
fn read_single_request() -> Result<ProofVerifyWireRequest, WireError> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = std::io::stdin()
            .read(&mut chunk)
            .map_err(|_| WireError::InvalidJson)?;
        if read == 0 {
            break;
        }
        if buffer.len() + read > MAX_CLI_STDIN_BYTES {
            return Err(WireError::RequestTooLarge);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let mut stream =
        serde_json::Deserializer::from_slice(&buffer).into_iter::<ProofVerifyWireRequest>();
    let request = match stream.next() {
        Some(Ok(request)) => request,
        Some(Err(_)) => return Err(WireError::InvalidJson),
        None => return Err(WireError::InvalidJson),
    };
    if stream.next().is_some() {
        return Err(WireError::MultipleJsonObjects);
    }
    Ok(request)
}

fn process() -> Result<CliResult, String> {
    let args = parse_args()?;

    // Only these two environment variables are consumed.
    let signer_hex = std::env::var(ENV_MANIFEST_SIGNER_PUBKEY_HEX)
        .map_err(|_| "pinned signer public key is not configured".to_string())?;
    let request_id = std::env::var(ENV_REQUEST_ID).ok();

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
        Err(error) => return Ok(CliResult::wire_error(request_id, error)),
    };
    let authorization_request_id = request.authorization_request_id.clone();

    let runtime = TrustedRuntime::new(
        &config.vk_registry,
        &config.root_directory,
        &config.identity_directory,
        &config.publisher_registry,
        &anchor_store,
    );
    let result = runtime.verify(&request);
    Ok(CliResult::from_verification(
        result,
        request_id,
        authorization_request_id,
    ))
}

fn main() -> ExitCode {
    let result = process();
    match result {
        Ok(cli_result) => {
            // Serialize fully in memory before touching stdout, so a
            // serialization failure cannot emit a partial JSON object.
            let serialized =
                serde_json::to_string(&cli_result)
                    .map_err(|_| ())
                    .and_then(|mut text| {
                        text.push('\n');
                        if text.len() > p2_5_1_web_proof_adapter::limits::MAX_CLI_STDOUT_BYTES {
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
            // Diagnostics only: never echo proof bytes, keys or full request.
            eprintln!("process failure: {message}");
            ExitCode::FAILURE
        }
    }
}
