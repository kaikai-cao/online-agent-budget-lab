mod common;
mod common_config;

use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use p2_5_1_web_proof_adapter::config::load_trusted_config;
use p2_5_1_web_proof_adapter::errors::ConfigError;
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
    assert!(matches!(
        load(&cfg, &cfg.signer_hex).err(),
        Some(ConfigError::FileTooLarge(_))
    ));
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
