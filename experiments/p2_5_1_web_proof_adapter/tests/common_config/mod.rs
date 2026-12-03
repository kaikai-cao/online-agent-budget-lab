#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ark_serialize::CanonicalSerialize;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::Digest;

use crate::common::{
    fixture, record_bytes, signed_binding, signed_record, Fixture, PUBLISHER_KEY_ID, ROOT_ID,
    SCOPE_ID, VK_SET_ID,
};

pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from_digit((byte >> 4) as u32, 16).expect("hex"));
        text.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex"));
    }
    text
}

pub fn bytes_to_hex32(bytes: [u8; 32]) -> String {
    hex(&bytes)
}

pub fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "p2-5-1-b2-1-config-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&path).expect("create dir");
    path
}

fn vk_base64<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value
        .serialize_compressed(&mut bytes)
        .expect("vk serialize");
    bytes
}

/// A mutable signed-configuration builder. Tests can mutate `payload` through
/// [`ConfigFixture::mutate`] and re-sign with [`ConfigFixture::write`].
pub struct ConfigFixture {
    pub dir: PathBuf,
    pub signer: SigningKey,
    pub signer_hex: String,
    pub payload: Value,
    pub files: HashMap<String, Vec<u8>>,
    /// Override signature bytes with garbage to simulate an invalid signature.
    pub corrupt_signature: bool,
    /// Write a wrong signer public key to the env (simulated by caller).
    pub payload_override: Option<Vec<u8>>,
}

impl ConfigFixture {
    pub fn new(f: &Fixture, epoch: u64) -> Self {
        let signer = SigningKey::from_bytes(&[0x11; 32]);
        let signer_hex = hex(signer.verifying_key().as_bytes());

        let o2_vk = vk_base64(&f.o2_vk);
        let r_auth_vk = vk_base64(&f.r_auth_vk);
        let b318_vk = vk_base64(&f.b318_vk);
        let mut files = HashMap::new();
        files.insert("vk/o2.bin".to_string(), o2_vk);
        files.insert("vk/r_auth.bin".to_string(), r_auth_vk);
        files.insert("vk/b318.bin".to_string(), b318_vk);

        let rb = record_bytes(f, epoch);
        let record = signed_record(&rb, ROOT_ID, PUBLISHER_KEY_ID, &signer);
        let binding = signed_binding(&rb, ROOT_ID, SCOPE_ID, PUBLISHER_KEY_ID, &signer);

        let file_entry = |path: &str, bytes: &[u8]| -> Value {
            json!({
                "path": path,
                "sha256": hex(&sha2::Sha256::digest(bytes)),
                "size": bytes.len().to_string(),
            })
        };
        let files_json = json!([
            file_entry("vk/o2.bin", files.get("vk/o2.bin").unwrap()),
            file_entry("vk/r_auth.bin", files.get("vk/r_auth.bin").unwrap()),
            file_entry("vk/b318.bin", files.get("vk/b318.bin").unwrap()),
        ]);

        let payload = json!({
            "schema_version": 1u32,
            "config_generation": "gen-1",
            "files": files_json,
            "vk_sets": [{
                "id": VK_SET_ID,
                "o2_vk_file": "vk/o2.bin",
                "r_auth_vk_file": "vk/r_auth.bin",
                "b318_vk_file": "vk/b318.bin",
            }],
            "root_records": [{
                "id": ROOT_ID,
                "resource_edge_root_le": bytes_to_hex32(rb.resource_edge_root),
                "allocation_state_commit_le": bytes_to_hex32(rb.allocation_state_commit),
                "mapping_version": rb.mapping_version,
                "map_epoch": rb.map_epoch,
                "ledger_state_version": rb.ledger_state_version,
                "publisher_commitment_le": bytes_to_hex32(rb.publisher_commitment),
                "publisher_key_id": PUBLISHER_KEY_ID,
                "root_commitment_le": bytes_to_hex32(rb.root_commitment),
                "signature": hex(&record.signature().to_bytes()),
            }],
            "identity_bindings": [{
                "root_id": ROOT_ID,
                "resource_scope_id": SCOPE_ID,
                "publisher_key_id": PUBLISHER_KEY_ID,
                "publisher_commitment_le": bytes_to_hex32(rb.publisher_commitment),
                "signature": hex(&binding.signature().to_bytes()),
            }],
            "publisher_keys": [{
                "id": PUBLISHER_KEY_ID,
                "publisher_commitment_le": bytes_to_hex32(rb.publisher_commitment),
                "public_key": signer_hex,
                "status": "active",
                "valid_from": "0",
                "valid_until": "18446744073709551615",
            }],
        });

        Self {
            dir: temp_dir("cfg"),
            signer,
            signer_hex,
            payload,
            files,
            corrupt_signature: false,
            payload_override: None,
        }
    }

    pub fn mutate(&mut self, apply: impl FnOnce(&mut Value)) {
        apply(&mut self.payload);
    }

    fn payload_bytes(&self) -> Vec<u8> {
        self.payload_override
            .clone()
            .unwrap_or_else(|| serde_json::to_vec(&self.payload).expect("serialize payload"))
    }

    /// Write all resource files and a signed manifest envelope. Returns the
    /// config dir path.
    pub fn write(&self) -> &Path {
        for (relative, bytes) in &self.files {
            let path = self.dir.join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("create subdir");
            fs::write(&path, bytes).expect("write resource file");
        }
        let payload_bytes = self.payload_bytes();
        let signature = self.signer.sign(&payload_bytes).to_bytes();
        let signature_bytes = if self.corrupt_signature {
            let mut bad = signature;
            bad[0] ^= 0xff;
            bad
        } else {
            signature
        };
        let envelope = json!({
            "payload_b64": STANDARD.encode(&payload_bytes),
            "signature_b64": STANDARD.encode(signature_bytes),
        });
        fs::write(
            self.dir.join("manifest.json"),
            serde_json::to_vec(&envelope).expect("serialize envelope"),
        )
        .expect("write manifest");
        &self.dir
    }
}

/// Build a config fixture with the standard valid fixture and epoch.
pub fn default_config() -> ConfigFixture {
    ConfigFixture::new(fixture(), fixture().map_epoch)
}
