//! Trusted runtime configuration loader.
//!
//! Trust model (frozen in B2-1): an Ed25519-signed manifest envelope whose
//! signer public key is pinned by deployment startup configuration through
//! `P2_5_1_MANIFEST_SIGNER_PUBKEY_HEX`. The manifest cannot declare or rotate
//! its own trust key. The signature covers the raw decoded payload bytes; the
//! payload is parsed only after signature verification succeeds.
//!
//! This module never trusts paths or keys supplied by a request. All files are
//! resolved under a fixed `--config-dir` with strict relative-path checks.

use std::collections::HashSet;
use std::fs;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey as Ed25519VerifyingKey};
use p2_5_1_c1_resource_edge_root_trust::identity::{
    RootIdentityBinding, RootIdentityBindingDirectory, RootIdentityBindingInput,
    D_RESOURCE_IDENTITY_BINDING_SIGNATURE, RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
};
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::{
    PublisherKeyId, PublisherKeyRecord, PublisherKeyRegistry, PublisherKeyStatus,
};
use p2_5_1_c1_resource_edge_root_trust::record::{
    parse_canonical_u64, CanonicalFr, ResourceEdgeRootRecord, ResourceEdgeRootRecordInput,
    RootRecordDirectory,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::errors::ConfigError;
use crate::limits::{
    MAX_CONFIG_FILE_BYTES, MAX_MANIFEST_ENVELOPE_BYTES, MAX_TOTAL_CONFIG_FILES_BYTES,
};
use crate::{PinnedVkSet, TrustedVkRegistry};

/// Manifest schema version understood by this loader.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// I/O helper error kept distinct so `ConfigError` stays Clone + Eq.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigIoError {
    Read(String),
}

/// Signed envelope. The signature is over the exact bytes obtained by decoding
/// `payload_b64` with strict standard base64, before any JSON parsing.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEnvelope {
    pub payload_b64: String,
    pub signature_b64: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryWire {
    pub path: String,
    /// lowercase hex SHA-256 of the file bytes
    pub sha256: String,
    /// exact file byte count as a canonical decimal string
    pub size: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VkSetWire {
    pub id: String,
    pub o2_vk_file: String,
    pub r_auth_vk_file: String,
    pub b318_vk_file: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RootRecordWire {
    pub id: String,
    pub resource_edge_root_le: String,
    pub allocation_state_commit_le: String,
    pub mapping_version: String,
    pub map_epoch: String,
    pub ledger_state_version: String,
    pub publisher_commitment_le: String,
    pub publisher_key_id: String,
    pub root_commitment_le: String,
    /// lowercase hex of the 64-byte Ed25519 signature
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityBindingWire {
    pub root_id: String,
    pub resource_scope_id: String,
    pub publisher_key_id: String,
    pub publisher_commitment_le: String,
    /// lowercase hex of the 64-byte Ed25519 signature
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherKeyWire {
    pub id: String,
    pub publisher_commitment_le: String,
    /// lowercase hex of the 32-byte Ed25519 public key
    pub public_key: String,
    /// "active" or "revoked"
    pub status: String,
    pub valid_from: String,
    pub valid_until: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPayload {
    pub schema_version: u32,
    pub config_generation: String,
    pub files: Vec<FileEntryWire>,
    pub vk_sets: Vec<VkSetWire>,
    pub root_records: Vec<RootRecordWire>,
    pub identity_bindings: Vec<IdentityBindingWire>,
    pub publisher_keys: Vec<PublisherKeyWire>,
}

/// Fully loaded, validated trust configuration. The fingerprint is SHA-256
/// over the exact envelope file bytes (including the signer's signature) and
/// is bound to the Anchor SQLite database by the CLI runtime.
pub struct LoadedTrustedConfig {
    pub manifest_fingerprint: String,
    pub config_generation: String,
    pub vk_registry: TrustedVkRegistry,
    pub root_directory: RootRecordDirectory,
    pub identity_directory: RootIdentityBindingDirectory,
    pub publisher_registry: PublisherKeyRegistry,
}

/// Decode exactly 64 lowercase hex characters into 32 bytes.
fn decode_hex_32(text: &str, field: &'static str) -> Result<[u8; 32], ConfigError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ConfigError::FrEncoding(field.to_string()));
    }
    let mut out = [0u8; 32];
    for index in 0..32 {
        let pair = &text[index * 2..index * 2 + 2];
        out[index] =
            u8::from_str_radix(pair, 16).map_err(|_| ConfigError::FrEncoding(field.to_string()))?;
    }
    Ok(out)
}

/// Decode exactly 128 lowercase hex characters into 64 bytes (Ed25519 sig).
fn decode_hex_64(text: &str, field: &'static str) -> Result<[u8; 64], ConfigError> {
    if text.len() != 128
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ConfigError::SignatureEncoding(field.to_string()));
    }
    let mut out = [0u8; 64];
    for index in 0..64 {
        let pair = &text[index * 2..index * 2 + 2];
        out[index] = u8::from_str_radix(pair, 16)
            .map_err(|_| ConfigError::SignatureEncoding(field.to_string()))?;
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from_digit((byte >> 4) as u32, 16).expect("hex nibble"));
        text.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex nibble"));
    }
    text
}

/// Parse the pinned signer public key from a 64-lowercase-hex environment value.
pub fn parse_signer_pubkey(text: &str) -> Result<Ed25519VerifyingKey, ConfigError> {
    let bytes =
        decode_hex_32(text, "signer_pubkey").map_err(|_| ConfigError::SignerPubkeyInvalid)?;
    Ed25519VerifyingKey::from_bytes(&bytes).map_err(|_| ConfigError::SignerPubkeyInvalid)
}

#[cfg(windows)]
fn has_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn has_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

/// Resolve a manifest-declared relative path safely under `config_dir`.
///
/// Every component is inspected with `symlink_metadata` before canonicalizing,
/// so an intermediate directory or final file symlink/junction is rejected
/// instead of being hidden by canonicalization. TOCTOU between this check and
/// the later open remains; see the R1 report for the residual risk statement.
fn resolve_config_path(config_dir: &Path, declared: &str) -> Result<PathBuf, ConfigError> {
    let invalid = || ConfigError::FilePathInvalid(declared.to_string());
    if declared.is_empty()
        || declared.contains('\0')
        || declared.contains('\\')
        || declared.contains(':')
        || declared.starts_with('/')
    {
        return Err(invalid());
    }
    let parts: Vec<&str> = declared.split('/').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(invalid());
    }
    let path = Path::new(declared);
    if path.is_absolute() {
        return Err(invalid());
    }

    let root = fs::canonicalize(config_dir).map_err(|e| ConfigError::Io(format!("{e:?}")))?;
    let mut current = root.clone();
    for part in parts {
        current.push(part);
        let metadata = fs::symlink_metadata(&current)
            .map_err(|_| ConfigError::FileMissing(declared.to_string()))?;
        if metadata.file_type().is_symlink() || has_reparse_point(&metadata) {
            return Err(ConfigError::FileSymbolicLink(declared.to_string()));
        }
    }
    let canonical =
        fs::canonicalize(&current).map_err(|_| ConfigError::FileMissing(declared.to_string()))?;
    if !canonical.starts_with(&root) {
        return Err(ConfigError::FileEscapesRoot(declared.to_string()));
    }
    Ok(canonical)
}

#[derive(Debug)]
enum BoundedReadError {
    TooLarge,
    Inconsistent,
    Io(io::Error),
}

impl From<io::Error> for BoundedReadError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Read at most `limit` bytes, refusing a file whose metadata length disagrees
/// with the bytes actually read. `Take(limit + 1)` detects growth after the
/// metadata check without ever materializing more than one extra byte.
fn read_bounded_from<R: Read>(
    reader: R,
    declared_len: u64,
    limit: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    if declared_len > limit as u64 {
        return Err(BoundedReadError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(declared_len.min(limit as u64) as usize);
    let _ = reader
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(BoundedReadError::TooLarge);
    }
    if bytes.len() as u64 != declared_len {
        return Err(BoundedReadError::Inconsistent);
    }
    Ok(bytes)
}

fn read_bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>, BoundedReadError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(BoundedReadError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let file = File::open(path)?;
    read_bounded_from(file, metadata.len(), limit)
}

/// Read and verify one file entry against its manifest declaration.
fn read_manifest_file(config_dir: &Path, entry: &FileEntryWire) -> Result<Vec<u8>, ConfigError> {
    let expected_size = parse_canonical_u64(&entry.size, "file_size")
        .map_err(|_| ConfigError::FileSizeMismatch(entry.path.clone()))?;
    if expected_size > MAX_CONFIG_FILE_BYTES as u64 {
        return Err(ConfigError::FileTooLarge(entry.path.clone()));
    }
    if entry.sha256.len() != 64
        || !entry
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ConfigError::FileHashMismatch(entry.path.clone()));
    }
    let path = resolve_config_path(config_dir, &entry.path)?;
    let bytes = match read_bounded_file(&path, MAX_CONFIG_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::TooLarge) => {
            return Err(ConfigError::FileTooLarge(entry.path.clone()))
        }
        Err(BoundedReadError::Inconsistent) => {
            return Err(ConfigError::FileReadInconsistent(entry.path.clone()))
        }
        Err(BoundedReadError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ConfigError::FileMissing(entry.path.clone()))
        }
        Err(BoundedReadError::Io(error)) => return Err(ConfigError::Io(format!("{error:?}"))),
    };
    if bytes.len() as u64 != expected_size {
        return Err(ConfigError::FileSizeMismatch(entry.path.clone()));
    }
    let digest = Sha256::digest(&bytes);
    if to_hex(&digest) != entry.sha256 {
        return Err(ConfigError::FileHashMismatch(entry.path.clone()));
    }
    Ok(bytes)
}

/// Decode an Arkworks canonical compressed verifying key with strict trailing
/// byte check and canonical re-serialization check.
fn decode_vk(bytes: &[u8], id: &str) -> Result<VerifyingKey<Bls12_381>, ConfigError> {
    if bytes.is_empty() {
        return Err(ConfigError::VkDecode(id.to_string()));
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(&mut cursor)
        .map_err(|_| ConfigError::VkDecode(id.to_string()))?;
    if cursor.position() as usize != bytes.len() {
        return Err(ConfigError::VkTrailingBytes(id.to_string()));
    }
    let mut reserialized = Vec::new();
    vk.serialize_compressed(&mut reserialized)
        .map_err(|_| ConfigError::VkDecode(id.to_string()))?;
    if reserialized != bytes {
        return Err(ConfigError::VkNonCanonical(id.to_string()));
    }
    Ok(vk)
}

fn canonical_fr(hex: &str, field: &'static str) -> Result<CanonicalFr, ConfigError> {
    let bytes = decode_hex_32(hex, field)?;
    CanonicalFr::from_canonical_le_bytes(&bytes)
        .map_err(|_| ConfigError::FrEncoding(field.to_string()))
}

fn canonical_u64(value: &str, field: &'static str) -> Result<u64, ConfigError> {
    parse_canonical_u64(value, field).map_err(|_| ConfigError::U64Encoding(field.to_string()))
}

/// Load a full trusted configuration from `config_dir`, verifying the signed
/// manifest envelope and every referenced file. Fails closed on any violation.
pub fn load_trusted_config(
    config_dir: &Path,
    signer_pubkey_hex: &str,
) -> Result<LoadedTrustedConfig, ConfigError> {
    let signer = parse_signer_pubkey(signer_pubkey_hex)?;

    let envelope_path = resolve_config_path(config_dir, "manifest.json")?;
    let envelope_bytes = match read_bounded_file(&envelope_path, MAX_MANIFEST_ENVELOPE_BYTES) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::TooLarge) => return Err(ConfigError::EnvelopeTooLarge),
        Err(BoundedReadError::Inconsistent) => return Err(ConfigError::EnvelopeReadInconsistent),
        Err(BoundedReadError::Io(error)) => return Err(ConfigError::Io(format!("{error:?}"))),
    };
    let manifest_fingerprint = to_hex(&Sha256::digest(&envelope_bytes));

    let envelope: ManifestEnvelope =
        serde_json::from_slice(&envelope_bytes).map_err(|_| ConfigError::PayloadParse)?;
    let payload_bytes = STANDARD
        .decode(envelope.payload_b64.as_bytes())
        .map_err(|_| ConfigError::PayloadInvalidBase64)?;
    if payload_bytes.is_empty() {
        return Err(ConfigError::EmptyPayloadBytes);
    }
    let signature_bytes = STANDARD
        .decode(envelope.signature_b64.as_bytes())
        .map_err(|_| ConfigError::SignatureInvalidBase64)?;
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| ConfigError::SignatureInvalid)?;
    signer
        .verify(&payload_bytes, &signature)
        .map_err(|_| ConfigError::SignatureInvalid)?;

    let payload: ManifestPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| ConfigError::PayloadParse)?;
    if payload.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(ConfigError::SchemaVersionUnsupported(
            payload.schema_version,
        ));
    }
    validate_config_generation(&payload.config_generation)?;

    // File manifest: unique paths only, and every referenced file must exist.
    let mut file_paths = HashSet::new();
    for entry in &payload.files {
        if !file_paths.insert(entry.path.clone()) {
            return Err(ConfigError::FilePathInvalid(entry.path.clone()));
        }
    }

    // Load file bytes once, enforcing the combined-size cap.
    let mut total = 0usize;
    let mut file_bytes = std::collections::HashMap::new();
    for entry in &payload.files {
        if let Ok(declared) = parse_canonical_u64(&entry.size, "file_size") {
            if declared > MAX_CONFIG_FILE_BYTES as u64 {
                // Report the specific per-file violation before the aggregate
                // cap; otherwise load_vk_ref would later observe a missing
                // byte buffer and misreport this as FileMissing.
                return Err(ConfigError::FileTooLarge(entry.path.clone()));
            }
            match (total as u64).checked_add(declared) {
                Some(sum) if sum <= MAX_TOTAL_CONFIG_FILES_BYTES as u64 => {}
                _ => return Err(ConfigError::TotalFilesTooLarge),
            }
        }
        let bytes = read_manifest_file(config_dir, entry)?;
        total = total
            .checked_add(bytes.len())
            .ok_or(ConfigError::TotalFilesTooLarge)?;
        if total > MAX_TOTAL_CONFIG_FILES_BYTES {
            return Err(ConfigError::TotalFilesTooLarge);
        }
        file_bytes.insert(entry.path.clone(), bytes);
    }

    // Verify that each VK file reference is declared in the manifest and load.
    let mut vk_ids = HashSet::new();
    let mut vk_sets = Vec::new();
    for set in &payload.vk_sets {
        if !vk_ids.insert(set.id.clone()) {
            return Err(ConfigError::DuplicateVkSet(set.id.clone()));
        }
        let o2 = load_vk_ref(&set.id, &set.o2_vk_file, &file_bytes, &file_paths)?;
        let r_auth = load_vk_ref(&set.id, &set.r_auth_vk_file, &file_bytes, &file_paths)?;
        let b318 = load_vk_ref(&set.id, &set.b318_vk_file, &file_bytes, &file_paths)?;
        vk_sets.push(PinnedVkSet::new(set.id.clone(), o2, r_auth, b318));
    }
    let vk_registry =
        TrustedVkRegistry::new(vk_sets).map_err(|e| ConfigError::Trust(format!("{e:?}")))?;

    // Publisher keys: explicit duplicate rejection through try_new.
    let mut publisher_keys = Vec::new();
    let mut publisher_ids = HashSet::new();
    for key in &payload.publisher_keys {
        if !publisher_ids.insert(key.id.clone()) {
            return Err(ConfigError::DuplicatePublisherKeyId(key.id.clone()));
        }
        let id = PublisherKeyId::new(key.id.clone())
            .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;
        let commitment = canonical_fr(&key.publisher_commitment_le, "publisher_commitment")?;
        let public_key = decode_hex_32(&key.public_key, "publisher_public_key")?;
        let status = match key.status.as_str() {
            "active" => PublisherKeyStatus::Active,
            "revoked" => PublisherKeyStatus::Revoked,
            _ => return Err(ConfigError::Trust("invalid publisher status".to_string())),
        };
        let valid_from = canonical_u64(&key.valid_from, "valid_from")?;
        let valid_until = canonical_u64(&key.valid_until, "valid_until")?;
        let record =
            PublisherKeyRecord::new(id, commitment, public_key, status, valid_from, valid_until)
                .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;
        publisher_keys.push(record);
    }
    let publisher_registry = PublisherKeyRegistry::try_new(publisher_keys)
        .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;

    // Root records: use the existing frozen constructor.
    let mut root_directory = RootRecordDirectory::new();
    let mut root_ids = HashSet::new();
    for record in &payload.root_records {
        if !root_ids.insert(record.id.clone()) {
            return Err(ConfigError::DuplicateRootId(record.id.clone()));
        }
        let signature = decode_hex_64(&record.signature, "record_signature")?;
        // Re-encode to canonical LE bytes for the existing constructor. The
        // canonical_fr check rejects non-canonical 32-byte encodings.
        let root_bytes = canonical_fr(&record.resource_edge_root_le, "resource_edge_root")?
            .to_canonical_le_bytes();
        let allocation_bytes = canonical_fr(
            &record.allocation_state_commit_le,
            "allocation_state_commit",
        )?
        .to_canonical_le_bytes();
        let publisher_bytes =
            canonical_fr(&record.publisher_commitment_le, "publisher_commitment")?
                .to_canonical_le_bytes();
        let commitment_bytes =
            canonical_fr(&record.root_commitment_le, "root_commitment")?.to_canonical_le_bytes();
        let input = ResourceEdgeRootRecordInput {
            id: &record.id,
            domain: p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
            schema:
                p2_5_1_b3_3_1_auth_scope_chain::host::RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA,
            resource_edge_root_le: &root_bytes,
            allocation_state_commit_le: &allocation_bytes,
            mapping_version: &record.mapping_version,
            map_epoch: &record.map_epoch,
            ledger_state_version: &record.ledger_state_version,
            publisher_commitment_le: &publisher_bytes,
            publisher_key_id: &record.publisher_key_id,
            root_commitment_le: &commitment_bytes,
            signature: &signature,
        };
        let parsed = ResourceEdgeRootRecord::from_input(&input)
            .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;
        root_directory
            .insert(parsed)
            .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;
    }

    // Identity bindings: use the existing frozen constructor and enforce
    // exactly-one binding per RootRecord.
    let mut identity_directory = RootIdentityBindingDirectory::new();
    let mut binding_ids = HashSet::new();
    for binding in &payload.identity_bindings {
        if !binding_ids.insert(binding.root_id.clone()) {
            return Err(ConfigError::DuplicateBindingRootId(binding.root_id.clone()));
        }
        let signature = decode_hex_64(&binding.signature, "binding_signature")?;
        let publisher_bytes =
            canonical_fr(&binding.publisher_commitment_le, "publisher_commitment")?
                .to_canonical_le_bytes();
        let input = RootIdentityBindingInput {
            root_id: &binding.root_id,
            resource_scope_id: &binding.resource_scope_id,
            publisher_key_id: &binding.publisher_key_id,
            publisher_commitment_le: &publisher_bytes,
            domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
            schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
            signature: &signature,
        };
        let parsed = RootIdentityBinding::from_input(&input)
            .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;
        identity_directory
            .insert(parsed)
            .map_err(|e| ConfigError::Trust(format!("{e:?}")))?;
    }
    for root_id in &root_ids {
        if !binding_ids.contains(root_id) {
            return Err(ConfigError::MissingBinding(root_id.clone()));
        }
    }
    for binding_id in &binding_ids {
        if !root_ids.contains(binding_id) {
            return Err(ConfigError::UnexpectedBinding(binding_id.clone()));
        }
    }

    // Detect unreferenced declared files: every declared file must be used by
    // at least one VK set reference.
    let mut referenced = HashSet::new();
    for set in &payload.vk_sets {
        referenced.insert(set.o2_vk_file.clone());
        referenced.insert(set.r_auth_vk_file.clone());
        referenced.insert(set.b318_vk_file.clone());
    }
    for declared in &file_paths {
        if !referenced.contains(declared) {
            return Err(ConfigError::FileUnreferenced(declared.clone()));
        }
    }

    Ok(LoadedTrustedConfig {
        manifest_fingerprint,
        config_generation: payload.config_generation,
        vk_registry,
        root_directory,
        identity_directory,
        publisher_registry,
    })
}

fn validate_config_generation(value: &str) -> Result<(), ConfigError> {
    if value.is_empty() || value.len() > 128 || value.as_bytes().contains(&0) {
        return Err(ConfigError::GenerationInvalid);
    }
    Ok(())
}

fn load_vk_ref(
    set_id: &str,
    file_ref: &str,
    file_bytes: &std::collections::HashMap<String, Vec<u8>>,
    file_paths: &HashSet<String>,
) -> Result<VerifyingKey<Bls12_381>, ConfigError> {
    if !file_paths.contains(file_ref) {
        return Err(ConfigError::FileNotInManifest(file_ref.to_string()));
    }
    let bytes = file_bytes
        .get(file_ref)
        .ok_or_else(|| ConfigError::FileMissing(file_ref.to_string()))?;
    decode_vk(bytes, set_id)
}

#[cfg(test)]
mod bounded_read_tests {
    use super::*;

    #[test]
    fn exact_limit_is_accepted() {
        let data = [0u8; 32];
        assert!(read_bounded_from(&data[..], 32, 32).is_ok());
    }

    #[test]
    fn one_byte_over_limit_is_rejected() {
        let data = [0u8; 33];
        assert!(matches!(
            read_bounded_from(&data[..], 33, 32),
            Err(BoundedReadError::TooLarge)
        ));
    }

    #[test]
    fn metadata_longer_than_actual_read_is_rejected() {
        let data = [0u8; 31];
        assert!(matches!(
            read_bounded_from(&data[..], 32, 32),
            Err(BoundedReadError::Inconsistent)
        ));
    }

    #[test]
    fn actual_read_longer_than_metadata_is_rejected() {
        let data = [0u8; 33];
        assert!(matches!(
            read_bounded_from(&data[..], 32, 32),
            Err(BoundedReadError::TooLarge)
        ));
    }

    #[test]
    fn read_failure_is_reported_as_io_error() {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("simulated read failure"))
            }
        }
        assert!(matches!(
            read_bounded_from(FailingReader, 1, 32),
            Err(BoundedReadError::Io(_))
        ));
    }
}
