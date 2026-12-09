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
use std::path::{Path, PathBuf};

use ark_ff::{BigInteger, PrimeField};
use common::{build_fixture_from_witness, runtime_aligned_witness, wire_request};
use common_config::ConfigFixture;
use p2_5_1_b3_3_1_auth_scope_chain::native::Scalar;
use p2_5_1_web_proof_adapter::encoding::encode_canonical_fr_hex;
use serde_json::json;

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

/// Reject any pre-existing content before the exporter writes anything.
///
/// * missing directory: create it, then continue;
/// * existing empty directory: continue;
/// * existing non-empty directory: panic, leaving every entry untouched;
/// * existing regular file: panic, leaving the file untouched.
///
/// Nothing is ever deleted or overwritten.
fn prepare_empty_export_dir(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            assert!(
                metadata.is_dir(),
                "fixture export path exists and is not a directory: {}",
                path.display()
            );
            let mut entries = fs::read_dir(path).unwrap_or_else(|err| {
                panic!(
                    "cannot read fixture export directory {}: {err}",
                    path.display()
                )
            });
            assert!(
                entries.next().is_none(),
                "fixture export directory is not empty: {}",
                path.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).unwrap_or_else(|err| {
                panic!(
                    "cannot create fixture export directory {}: {err}",
                    path.display()
                )
            });
        }
        Err(err) => panic!(
            "cannot inspect fixture export directory {}: {err}",
            path.display()
        ),
    }
}

#[test]
#[ignore = "manual runtime-aligned fixture export for PAPER-M1.2-F1"]
fn export_runtime_aligned_fixture() {
    let raw = env::var("P2_5_1_RUNTIME_FIXTURE_DIR")
        .expect("P2_5_1_RUNTIME_FIXTURE_DIR must name an exclusive scratch directory");
    let root = PathBuf::from(raw);
    // The overwrite guard runs before `create_dir_all` and every `fs::write`.
    prepare_empty_export_dir(&root);
    export_into(&root);
}

fn export_into(root: &Path) {
    let config_dir = root.join("config");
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
    export_attack_configs(root, &fixture);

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

/// PAPER-S1.1: export signed attack configurations alongside the baseline.
///
/// A signed record whose declared root commitment differs from the recomputed
/// value is **unrepresentable**: `ResourceEdgeRootRecord::from_input` rejects
/// it with `RootCommitmentMismatch`. A2 therefore has no valid-signature attack
/// input and is recorded as NOT_VERIFIED in the experiment report.
///
/// The two exported variants keep valid record/binding signatures and only move
/// the trusted-configuration fields that the publisher registry and the anchor
/// store are supposed to police:
///
/// * `config_expired_publisher_key`: publisher `valid_until = 1` (time validity);
/// * `config_stale_map_epoch`: one epoch below the baseline (anti-rollback).
fn export_attack_configs(root: &Path, fixture: &common::Fixture) {
    let mut expired = ConfigFixture::new(fixture, fixture.map_epoch);
    expired.mutate(|payload| {
        payload["publisher_keys"][0]["valid_until"] = json!("1");
    });
    write_config(expired, &root.join("config_expired_publisher_key"));

    let stale_epoch = fixture
        .map_epoch
        .checked_sub(1)
        .expect("baseline map_epoch must be > 0");
    let stale = ConfigFixture::new(fixture, stale_epoch);
    write_config(stale, &root.join("config_stale_map_epoch"));
}

fn write_config(mut cfg: ConfigFixture, dir: &Path) {
    fs::create_dir_all(dir).expect("create variant config directory");
    cfg.dir = dir.to_path_buf();
    cfg.write();
}

/// PAPER-M1.2-F1-R1: overwrite-protection tests for `prepare_empty_export_dir`.
///
/// These run in the normal (non-ignored) test pass and do not generate proofs.
#[cfg(test)]
mod guard_tests {
    use std::fs;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "p2-5-1-f1-r1-{label}-{}-{nanos}-{unique}",
            std::process::id()
        ))
    }

    /// Recursively snapshot relative paths, directory markers and file bytes.
    fn snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        fn walk(base: &Path, dir: &Path, out: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
            let mut entries: Vec<PathBuf> = fs::read_dir(dir)
                .expect("read directory")
                .map(|entry| entry.expect("directory entry").path())
                .collect();
            entries.sort();
            for path in entries {
                let relative = path.strip_prefix(base).expect("relative path").to_path_buf();
                if path.is_dir() {
                    out.push((relative, None));
                    walk(base, &path, out);
                } else {
                    out.push((relative, Some(fs::read(&path).expect("read file"))));
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out
    }

    fn assert_guard_rejects(root: &Path) {
        let before = snapshot(root);
        let outcome = catch_unwind(AssertUnwindSafe(|| super::prepare_empty_export_dir(root)));
        assert!(outcome.is_err(), "guard must reject pre-existing content");
        let after = snapshot(root);
        assert_eq!(before, after, "guard must not modify existing content");
    }

    #[test]
    fn missing_directory_is_created() {
        let root = temp_root("missing");
        assert!(!root.exists());
        super::prepare_empty_export_dir(&root);
        assert!(root.is_dir());
        assert_eq!(fs::read_dir(&root).expect("read dir").count(), 0);
    }

    #[test]
    fn empty_directory_is_accepted() {
        let root = temp_root("empty");
        fs::create_dir_all(&root).expect("create empty dir");
        super::prepare_empty_export_dir(&root);
        assert_eq!(snapshot(&root), Vec::new());
    }

    #[test]
    fn regular_file_target_is_rejected() {
        let root = temp_root("file");
        fs::create_dir_all(root.parent().expect("parent")).expect("create parent");
        fs::write(&root, b"keep-me").expect("write file target");
        let outcome = catch_unwind(AssertUnwindSafe(|| super::prepare_empty_export_dir(&root)));
        assert!(outcome.is_err(), "guard must reject a regular file target");
        assert_eq!(fs::read(&root).expect("read file"), b"keep-me");
    }

    #[test]
    fn existing_request_json_is_rejected() {
        let root = temp_root("request");
        fs::create_dir_all(&root).expect("create dir");
        fs::write(root.join("request.json"), b"request-keep").expect("write request");
        assert_guard_rejects(&root);
        assert_eq!(
            fs::read(root.join("request.json")).expect("read request"),
            b"request-keep"
        );
    }

    #[test]
    fn existing_runtime_bindings_json_is_rejected() {
        let root = temp_root("bindings");
        fs::create_dir_all(&root).expect("create dir");
        fs::write(root.join("runtime_bindings.json"), b"bindings-keep")
            .expect("write bindings");
        assert_guard_rejects(&root);
        assert_eq!(
            fs::read(root.join("runtime_bindings.json")).expect("read bindings"),
            b"bindings-keep"
        );
    }

    #[test]
    fn existing_vk_file_is_rejected() {
        let root = temp_root("vk");
        fs::create_dir_all(root.join("config").join("vk")).expect("create vk dir");
        fs::write(root.join("config").join("vk").join("o2.bin"), b"vk-keep")
            .expect("write vk");
        assert_guard_rejects(&root);
        assert_eq!(
            fs::read(root.join("config").join("vk").join("o2.bin")).expect("read vk"),
            b"vk-keep"
        );
    }

    #[test]
    fn existing_manifest_is_rejected() {
        let root = temp_root("manifest");
        fs::create_dir_all(root.join("config")).expect("create config dir");
        fs::write(root.join("config").join("manifest.json"), b"manifest-keep")
            .expect("write manifest");
        assert_guard_rejects(&root);
        assert_eq!(
            fs::read(root.join("config").join("manifest.json")).expect("read manifest"),
            b"manifest-keep"
        );
    }
}
