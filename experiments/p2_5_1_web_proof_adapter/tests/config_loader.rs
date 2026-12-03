mod common;
mod common_config;

use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use p2_5_1_web_proof_adapter::config::load_trusted_config;
use p2_5_1_web_proof_adapter::errors::ConfigError;
use p2_5_1_web_proof_adapter::limits::{
    MAX_CONFIG_FILE_BYTES, MAX_MANIFEST_ENVELOPE_BYTES, MAX_TOTAL_CONFIG_FILES_BYTES,
};
use serde_json::{json, Value};
use sha2::Digest;

use common_config::{default_config, hex, ConfigFixture};

fn load(cfg: &ConfigFixture, signer_hex: &str) -> Result<(), ConfigError> {
    load_trusted_config(cfg.dir.as_path(), signer_hex).map(|_| ())
}

#[test]
fn valid_signed_manifest_loads() {
    let cfg = default_config();
    cfg.write();
    assert!(load(&cfg, &cfg.signer_hex).is_ok());
}

#[test]
fn wrong_signature_is_rejected() {
    let mut cfg = default_config();
    cfg.corrupt_signature = true;
    cfg.write();
    assert_eq!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::SignatureInvalid)
    );
}

#[test]
fn wrong_pinned_signer_pubkey_is_rejected() {
    let cfg = default_config();
    cfg.write();
    let wrong_key = hex(&[0x22u8; 32]);
    assert_eq!(
        load(&cfg, &wrong_key).err(),
        Some(ConfigError::SignatureInvalid)
    );
}

#[test]
fn malformed_signer_pubkey_is_rejected() {
    let cfg = default_config();
    cfg.write();
    assert_eq!(
        load(&cfg, "not-hex").err(),
        Some(ConfigError::SignerPubkeyInvalid)
    );
}

#[test]
fn file_hash_mismatch_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        payload["files"][0]["sha256"] = json!(hex(&[0x00u8; 32]));
    });
    // Re-sign so only the hash check can fail.
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileHashMismatch(_))
    ));
}

#[test]
fn file_size_mismatch_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        payload["files"][0]["size"] = json!("1");
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileSizeMismatch(_))
    ));
}

#[test]
fn oversized_file_is_rejected() {
    let mut cfg = default_config();
    let huge = "18446744073709551615".to_string();
    cfg.mutate(|payload| {
        payload["files"][0]["size"] = json!(huge);
    });
    cfg.write();
    let actual = load(&cfg, &cfg.signer_hex).err();
    assert!(
        matches!(actual, Some(ConfigError::FileTooLarge(_))),
        "unexpected error: {actual:?}"
    );
}

#[test]
fn path_traversal_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        payload["files"][0]["path"] = json!("../outside.bin");
        payload["vk_sets"][0]["o2_vk_file"] = json!("../outside.bin");
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FilePathInvalid(_)) | Some(ConfigError::FileEscapesRoot(_))
    ));
}

#[test]
fn duplicate_publisher_id_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        let dup = payload["publisher_keys"][0].clone();
        payload["publisher_keys"].as_array_mut().unwrap().push(dup);
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::DuplicatePublisherKeyId(_))
    ));
}

#[test]
fn duplicate_vk_set_id_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        let dup = payload["vk_sets"][0].clone();
        payload["vk_sets"].as_array_mut().unwrap().push(dup);
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::DuplicateVkSet(_))
    ));
}

#[test]
fn missing_identity_binding_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        payload["identity_bindings"] = json!([]);
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::MissingBinding(_))
    ));
}

#[test]
fn unexpected_identity_binding_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        let mut binding = payload["identity_bindings"][0].clone();
        binding["root_id"] = json!("11111111-1111-4111-8111-111111111111");
        payload["identity_bindings"]
            .as_array_mut()
            .unwrap()
            .push(binding);
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::UnexpectedBinding(_))
    ));
}

#[test]
fn unknown_field_in_payload_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        payload["unexpected_field"] = json!(1);
    });
    cfg.write();
    assert_eq!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::PayloadParse)
    );
}

#[test]
fn non_canonical_fr_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        // All 0xff is larger than the field modulus -> non-canonical.
        payload["root_records"][0]["resource_edge_root_le"] = json!(hex(&[0xffu8; 32]));
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FrEncoding(_))
    ));
}

#[test]
fn non_canonical_u64_is_rejected() {
    let mut cfg = default_config();
    cfg.mutate(|payload| {
        payload["publisher_keys"][0]["valid_from"] = json!("01");
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::U64Encoding(_))
    ));
}

#[test]
fn vk_trailing_bytes_are_rejected() {
    let mut cfg = default_config();
    // Corrupt file bytes by appending one byte and update hash/size so only
    // the canonical VK decoder can reject it.
    let key = "vk/o2.bin".to_string();
    let bytes = cfg.files.get_mut(&key).expect("o2 vk").clone();
    let mut tampered = bytes.clone();
    tampered.push(0u8);
    cfg.files.insert(key, tampered.clone());
    cfg.mutate(|payload: &mut Value| {
        payload["files"][0]["sha256"] = json!(hex(&sha2::Sha256::digest(&tampered)));
        payload["files"][0]["size"] = json!(tampered.len().to_string());
    });
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::VkTrailingBytes(_))
            | Some(ConfigError::VkDecode(_))
            | Some(ConfigError::VkNonCanonical(_))
    ));
}

#[test]
fn empty_payload_is_rejected() {
    let cfg = default_config();
    let envelope = json!({
        "payload_b64": "",
        "signature_b64": STANDARD.encode([0u8; 64]),
    });
    fs::write(
        cfg.dir.join("manifest.json"),
        serde_json::to_vec(&envelope).expect("envelope"),
    )
    .expect("write");
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::EmptyPayloadBytes)
    ));
}

// --- R1-D: bounded reads ---

#[test]
fn manifest_envelope_exactly_at_limit_loads() {
    let cfg = default_config();
    cfg.write();
    let manifest = cfg.dir.join("manifest.json");
    let mut bytes = fs::read(&manifest).expect("read manifest");
    assert!(bytes.len() < MAX_MANIFEST_ENVELOPE_BYTES);
    bytes.resize(MAX_MANIFEST_ENVELOPE_BYTES, b' '); // trailing JSON whitespace
    fs::write(&manifest, bytes).expect("pad manifest to limit");
    assert!(load(&cfg, &cfg.signer_hex).is_ok());
}

#[test]
fn manifest_envelope_over_limit_by_one_is_rejected() {
    let cfg = default_config();
    cfg.write();
    let manifest = cfg.dir.join("manifest.json");
    let mut bytes = fs::read(&manifest).expect("read manifest");
    bytes.resize(MAX_MANIFEST_ENVELOPE_BYTES + 1, b' ');
    fs::write(&manifest, bytes).expect("write oversized manifest");
    assert_eq!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::EnvelopeTooLarge)
    );
}

#[test]
fn resource_file_over_limit_by_one_is_rejected_before_decode() {
    let mut cfg = default_config();
    let key = "vk/o2.bin".to_string();
    let huge = vec![0u8; MAX_CONFIG_FILE_BYTES + 1];
    cfg.files.insert(key.clone(), huge.clone());
    cfg.mutate(|payload| {
        payload["files"][0]["sha256"] = json!(hex(&sha2::Sha256::digest(&huge)));
        payload["files"][0]["size"] = json!(huge.len().to_string());
    });
    cfg.write();
    let actual = load(&cfg, &cfg.signer_hex).err();
    assert!(
        matches!(actual, Some(ConfigError::FileTooLarge(_))),
        "unexpected error: {actual:?}"
    );
}

#[test]
fn aggregate_resource_limit_is_enforced() {
    let mut cfg = default_config();
    let large = vec![0u8; MAX_CONFIG_FILE_BYTES];
    for index in 0..4 {
        cfg.files
            .insert(format!("vk/large{index}.bin"), large.clone());
    }
    let entry = |path: &str| -> Value {
        json!({
            "path": path,
            "sha256": hex(&sha2::Sha256::digest(&large)),
            "size": large.len().to_string(),
        })
    };
    let o2 = cfg.files.get("vk/o2.bin").expect("o2 file").clone();
    let o2_entry = json!({
        "path": "vk/o2.bin",
        "sha256": hex(&sha2::Sha256::digest(&o2)),
        "size": o2.len().to_string(),
    });
    cfg.mutate(move |payload| {
        payload["files"] = json!([
            entry("vk/large0.bin"),
            entry("vk/large1.bin"),
            entry("vk/large2.bin"),
            entry("vk/large3.bin"),
            o2_entry
        ]);
        payload["vk_sets"][0]["o2_vk_file"] = json!("vk/large0.bin");
        payload["vk_sets"][0]["r_auth_vk_file"] = json!("vk/large1.bin");
        payload["vk_sets"][0]["b318_vk_file"] = json!("vk/large2.bin");
    });
    cfg.write();
    assert_eq!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::TotalFilesTooLarge)
    );
    const { assert!(MAX_TOTAL_CONFIG_FILES_BYTES < 4 * MAX_CONFIG_FILE_BYTES + 1) };
}

#[test]
fn missing_resource_file_is_reported_as_file_missing() {
    let cfg = default_config();
    cfg.write();
    fs::remove_file(cfg.dir.join("vk/o2.bin")).expect("remove resource");
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileMissing(_))
    ));
}

// --- R1-E: per-component path and symlink checks ---

fn make_file_link(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

fn make_dir_link(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
}

fn point_first_file_at(cfg: &mut ConfigFixture, declared: &str) {
    let declared = declared.to_string();
    cfg.mutate(move |payload| {
        payload["files"][0]["path"] = json!(declared);
        payload["vk_sets"][0]["o2_vk_file"] = json!(declared);
    });
}

#[test]
fn final_file_symlink_is_rejected() {
    let mut cfg = default_config();
    let outside = cfg.dir.parent().expect("parent").join("outside-r1.bin");
    fs::write(&outside, b"outside").expect("write outside file");
    let link = cfg.dir.join("link.bin");
    if let Err(error) = make_file_link(&outside, &link) {
        eprintln!("SKIPPED final file symlink: {error}");
        return;
    }
    point_first_file_at(&mut cfg, "link.bin");
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileSymbolicLink(_))
    ));
}

#[test]
fn symlink_to_inside_file_is_rejected() {
    let mut cfg = default_config();
    let inside = cfg.dir.join("vk/o2.bin");
    let link = cfg.dir.join("inside-link.bin");
    if let Err(error) = make_file_link(&inside, &link) {
        eprintln!("SKIPPED inside-file symlink: {error}");
        return;
    }
    point_first_file_at(&mut cfg, "inside-link.bin");
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileSymbolicLink(_))
    ));
}

#[test]
fn intermediate_directory_symlink_is_rejected() {
    let mut cfg = default_config();
    let outside_dir = cfg.dir.parent().expect("parent").join("outside-r1-dir");
    fs::create_dir_all(&outside_dir).expect("create outside dir");
    fs::write(outside_dir.join("o2.bin"), b"outside").expect("write outside vk");
    let link = cfg.dir.join("vk-link");
    if let Err(error) = make_dir_link(&outside_dir, &link) {
        eprintln!("SKIPPED intermediate directory symlink: {error}");
        return;
    }
    point_first_file_at(&mut cfg, "vk-link/o2.bin");
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileSymbolicLink(_))
    ));
}

#[test]
#[cfg(windows)]
fn windows_junction_is_rejected_when_supported() {
    let mut cfg = default_config();
    let outside_dir = cfg.dir.parent().expect("parent").join("r1-junction-target");
    fs::create_dir_all(&outside_dir).expect("create junction target");
    fs::write(outside_dir.join("o2.bin"), b"outside").expect("write target vk");
    let link = cfg.dir.join("r1-junction");
    let link_text = link.to_string_lossy().into_owned();
    let target_text = outside_dir.to_string_lossy().into_owned();
    let output = std::process::Command::new("cmd")
        .args([
            "/c",
            "mklink",
            "/J",
            link_text.as_str(),
            target_text.as_str(),
        ])
        .output()
        .expect("run mklink");
    if !output.status.success() {
        eprintln!(
            "SKIPPED Windows junction test: mklink failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    point_first_file_at(&mut cfg, "r1-junction/o2.bin");
    cfg.write();
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileSymbolicLink(_))
    ));
}

#[test]
fn windows_path_variants_are_rejected() {
    for declared in [
        r"C:\outside.bin",
        r"\\server\share\o2.bin",
        r"vk\o2.bin",
        "./vk/o2.bin",
        "vk//o2.bin",
        "vk/../o2.bin",
    ] {
        let mut cfg = default_config();
        point_first_file_at(&mut cfg, declared);
        cfg.write();
        assert!(
            matches!(
                load(&cfg, &cfg.signer_hex).err(),
                Some(ConfigError::FilePathInvalid(_))
            ),
            "path variant {declared} must be rejected"
        );
    }
}

#[test]
fn windows_case_variant_stays_within_root() {
    let mut cfg = default_config();
    point_first_file_at(&mut cfg, "VK/O2.BIN");
    cfg.write();
    #[cfg(windows)]
    assert!(
        load(&cfg, &cfg.signer_hex).is_ok(),
        "Windows case-insensitive root-local path should resolve"
    );
    #[cfg(not(windows))]
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileMissing(_))
    ));
}
