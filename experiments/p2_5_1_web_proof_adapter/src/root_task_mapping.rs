//! P6-C-2-1 Trusted Root Task Mapping verification.
//!
//! This module is the Rust side of the frozen three-layer mapping described in
//! `research/p6/P6_C_1_MULTI_AGENT_MODEL.md` section 4.4:
//!
//! 1. a canonical, domain-separated, length-prefixed preimage over the immutable
//!    root-task description and its `SHA-256` record digest
//!    (`web_root_task_commitment`);
//! 2. a deterministic `SHA-256 -> BLS12-381 Fr` mapping built on RFC 9380
//!    `expand_message_xmd` (SHA-256, `L = 48`) followed by a wide modular
//!    reduction;
//! 3. Ed25519-signed mapping records verified against deployment-pinned issuer
//!    keys, with schema, domain, revocation and version-rollback checks.
//!
//! The caller supplies only `root_task_ref`. It never supplies a commitment, an
//! `Fr` value, an issuer key or a provenance claim. Verified mappings are
//! produced as a capability whose constructor is private to this module.
//!
//! This does not modify the R_auth circuit, its public input order, PK or VK.
//! It only checks that a trusted `root_task_commit` equals `R_auth` `PI[2]`.

use std::collections::HashMap;
use std::fmt;

use ark_bls12_381::Fr;
use ark_ff::{BigInteger, PrimeField};
use ed25519_dalek::{Signature, Verifier, VerifyingKey as Ed25519VerifyingKey};
use p2_5_1_b3_3_1_auth_scope_chain::native::PublicInputs as RAuthPublicInputs;
use sha2::{Digest, Sha256};

/// Domain separator for the canonical root-task record commitment preimage.
pub const COMMIT_DOMAIN: &[u8] = b"P6_C_2_1_WEB_ROOT_TASK_COMMIT_V1";
/// Domain separator for the canonical signed mapping record message.
pub const MAPPING_DOMAIN: &[u8] = b"P6_C_2_1_ROOT_TASK_MAPPING_V1";
/// RFC 9380 domain separation tag for the `SHA-256 -> Fr` mapping.
pub const ROOT_TASK_FR_DST: &[u8] = b"P6_C_2_1-ROOT-TASK-FR-v1";
/// Only mapping record schema understood by this module.
pub const MAPPING_SCHEMA_VERSION: u8 = 1;
/// Maximum byte length of a text field in the canonical preimage.
pub const MAX_FIELD_BYTES: usize = 256;
/// RFC 9380 `L` for the 255-bit BLS12-381 scalar field at `k = 128`.
pub const EXPAND_LENGTH: usize = 48;

const FR_LENGTH: usize = 32;
const SIGNATURE_LENGTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootTaskMappingError {
    InvalidRootTaskRef,
    InvalidField(&'static str),
    RequestedCostOutOfRange,
    InvalidHex(&'static str),
    InvalidSignatureLength,
    SignatureInvalid,
    IssuerNotPinned,
    SchemaUnsupported,
    FrMismatch,
    Revoked,
    UnknownRootTaskRef,
    VersionRollback,
    SameVersionContentConflict,
    CommitmentConflict,
    PinMismatch,
}

impl fmt::Display for RootTaskMappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRootTaskRef => {
                write!(f, "root_task_ref must be a canonical lowercase UUID")
            }
            Self::InvalidField(name) => write!(
                f,
                "{name} must be non-empty printable ASCII without quotes or backslashes"
            ),
            Self::RequestedCostOutOfRange => write!(f, "requested_cost must fit in u64"),
            Self::InvalidHex(name) => write!(f, "{name} must be lowercase hex"),
            Self::InvalidSignatureLength => write!(f, "signature must be exactly 64 bytes"),
            Self::SignatureInvalid => write!(f, "mapping record signature did not verify"),
            Self::IssuerNotPinned => write!(f, "issuer_key_id is not a deployment-pinned key"),
            Self::SchemaUnsupported => write!(f, "unsupported mapping record schema_version"),
            Self::FrMismatch => write!(
                f,
                "root_task_commit does not equal the Fr mapping of the commitment"
            ),
            Self::Revoked => write!(f, "mapping record is revoked"),
            Self::UnknownRootTaskRef => {
                write!(f, "root_task_ref is absent from the trusted mapping directory")
            }
            Self::VersionRollback => write!(f, "mapping state_version would roll back"),
            Self::SameVersionContentConflict => write!(
                f,
                "mapping content changed without advancing state_version"
            ),
            Self::CommitmentConflict => {
                write!(f, "root_task_ref is already bound to a different commitment")
            }
            Self::PinMismatch => {
                write!(f, "R_auth PI[2] does not equal the trusted root task mapping")
            }
        }
    }
}

impl std::error::Error for RootTaskMappingError {}

// ---------------------------------------------------------------------------
// Canonical encodings
// ---------------------------------------------------------------------------

fn u32be(value: usize) -> Result<[u8; 4], RootTaskMappingError> {
    let value = u32::try_from(value).map_err(|_| RootTaskMappingError::InvalidField("length"))?;
    Ok(value.to_be_bytes())
}

fn push_lp(out: &mut Vec<u8>, value: &[u8]) -> Result<(), RootTaskMappingError> {
    out.extend_from_slice(&u32be(value.len())?);
    out.extend_from_slice(value);
    Ok(())
}

fn validate_field(name: &'static str, value: &str) -> Result<(), RootTaskMappingError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FIELD_BYTES {
        return Err(RootTaskMappingError::InvalidField(name));
    }
    for byte in bytes {
        if !(0x20..=0x7e).contains(byte) || *byte == b'"' || *byte == b'\\' {
            return Err(RootTaskMappingError::InvalidField(name));
        }
    }
    Ok(())
}

fn validate_root_task_ref(value: &str) -> Result<(), RootTaskMappingError> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return Err(RootTaskMappingError::InvalidRootTaskRef);
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return Err(RootTaskMappingError::InvalidRootTaskRef);
            }
        } else if !(byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)) {
            return Err(RootTaskMappingError::InvalidRootTaskRef);
        }
    }
    Ok(())
}

/// Decode exactly 64 lowercase hex characters into 32 bytes.
pub fn decode_hex_32(text: &str, name: &'static str) -> Result<[u8; 32], RootTaskMappingError> {
    if text.len() != 64 {
        return Err(RootTaskMappingError::InvalidHex(name));
    }
    let mut out = [0u8; 32];
    let raw = text.as_bytes();
    for index in 0..32 {
        let hi = hex_nibble(raw[index * 2]).ok_or(RootTaskMappingError::InvalidHex(name))?;
        let lo = hex_nibble(raw[index * 2 + 1]).ok_or(RootTaskMappingError::InvalidHex(name))?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Lowercase hex over an arbitrary byte slice.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from_digit((byte >> 4) as u32, 16).expect("hex nibble"));
        text.push(char::from_digit((byte & 0x0f) as u32, 16).expect("hex nibble"));
    }
    text
}

// ---------------------------------------------------------------------------
// RFC 9380 expand_message_xmd (SHA-256) and SHA-256 -> Fr
// ---------------------------------------------------------------------------

/// RFC 9380 `expand_message_xmd` instantiated with SHA-256.
pub fn expand_message_xmd(
    message: &[u8],
    dst: &[u8],
    output_length: usize,
) -> Result<Vec<u8>, RootTaskMappingError> {
    if dst.len() > 255 {
        return Err(RootTaskMappingError::InvalidField("dst"));
    }
    if output_length == 0 || output_length > 0xffff {
        return Err(RootTaskMappingError::InvalidField("output_length"));
    }
    let ell = output_length.div_ceil(32);
    if ell > 255 {
        return Err(RootTaskMappingError::InvalidField("output_length"));
    }

    let mut dst_prime = dst.to_vec();
    dst_prime.push(dst.len() as u8);

    let mut msg_prime = vec![0u8; 64];
    msg_prime.extend_from_slice(message);
    msg_prime.extend_from_slice(&(output_length as u16).to_be_bytes());
    msg_prime.push(0);
    msg_prime.extend_from_slice(&dst_prime);

    let b_0 = Sha256::digest(&msg_prime);
    let mut out = Vec::with_capacity(ell * 32);
    let mut prev = {
        let mut input = b_0.to_vec();
        input.push(1);
        input.extend_from_slice(&dst_prime);
        Sha256::digest(&input)
    };
    out.extend_from_slice(&prev);
    for index in 2..=ell {
        let mut input: Vec<u8> = b_0
            .iter()
            .zip(prev.iter())
            .map(|(left, right)| left ^ right)
            .collect();
        input.push(index as u8);
        input.extend_from_slice(&dst_prime);
        prev = Sha256::digest(&input);
        out.extend_from_slice(&prev);
    }
    out.truncate(output_length);
    Ok(out)
}

/// Map a 32-byte record digest to canonical **little-endian** Fr bytes.
///
/// The mapping is `Fr::from_be_bytes_mod_order(expand_message_xmd(digest, DST, 48))`.
/// The expander output is 384 bits wide, so the reduction bias is negligible;
/// this is not a naive "interpret the digest as an integer" step.
pub fn root_task_commit_le(commitment: &[u8; 32]) -> [u8; FR_LENGTH] {
    let uniform = expand_message_xmd(commitment, ROOT_TASK_FR_DST, EXPAND_LENGTH)
        .expect("fixed DST and length are always valid");
    let value = Fr::from_be_bytes_mod_order(&uniform);
    let be = value.into_bigint().to_bytes_be();
    let mut le = [0u8; FR_LENGTH];
    for index in 0..FR_LENGTH {
        le[index] = be[FR_LENGTH - 1 - index];
    }
    le
}

/// Canonical Fr wire value (little-endian hex) for a record digest.
pub fn root_task_commit_hex(commitment: &[u8; 32]) -> String {
    to_hex(&root_task_commit_le(commitment))
}

// ---------------------------------------------------------------------------
// Root task description
// ---------------------------------------------------------------------------

/// Immutable root-task description; the sole input to the commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootTaskDescription {
    pub root_task_ref: String,
    pub op: String,
    pub target: String,
    pub resource: String,
    pub role: Option<String>,
    pub requested_cost: u64,
    pub arguments_digest: [u8; 32],
    pub created_at: String,
}

impl RootTaskDescription {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root_task_ref: impl Into<String>,
        op: impl Into<String>,
        target: impl Into<String>,
        resource: impl Into<String>,
        role: Option<String>,
        requested_cost: u64,
        arguments_digest_hex: &str,
        created_at: impl Into<String>,
    ) -> Result<Self, RootTaskMappingError> {
        let description = Self {
            root_task_ref: root_task_ref.into(),
            op: op.into(),
            target: target.into(),
            resource: resource.into(),
            role,
            requested_cost,
            arguments_digest: decode_hex_32(arguments_digest_hex, "arguments_digest")?,
            created_at: created_at.into(),
        };
        description.validate()?;
        Ok(description)
    }

    pub fn validate(&self) -> Result<(), RootTaskMappingError> {
        validate_root_task_ref(&self.root_task_ref)?;
        validate_field("op", &self.op)?;
        validate_field("target", &self.target)?;
        validate_field("resource", &self.resource)?;
        if let Some(role) = &self.role {
            validate_field("role", role)?;
        }
        validate_field("created_at", &self.created_at)?;
        Ok(())
    }

    /// Canonical, domain-separated, length-prefixed preimage.
    pub fn preimage(&self) -> Result<Vec<u8>, RootTaskMappingError> {
        self.validate()?;
        let role = self.role.as_deref().unwrap_or("");
        let mut out = Vec::new();
        out.extend_from_slice(COMMIT_DOMAIN);
        out.push(0);
        out.push(MAPPING_SCHEMA_VERSION);
        push_lp(&mut out, self.root_task_ref.as_bytes())?;
        push_lp(&mut out, self.op.as_bytes())?;
        push_lp(&mut out, self.target.as_bytes())?;
        push_lp(&mut out, self.resource.as_bytes())?;
        out.push(if self.role.is_some() { 1 } else { 0 });
        push_lp(&mut out, role.as_bytes())?;
        out.extend_from_slice(&self.requested_cost.to_be_bytes());
        out.extend_from_slice(&self.arguments_digest);
        push_lp(&mut out, self.created_at.as_bytes())?;
        Ok(out)
    }

    /// `SHA-256` over the canonical preimage.
    pub fn web_root_task_commitment(&self) -> Result<[u8; 32], RootTaskMappingError> {
        let preimage = self.preimage()?;
        let digest = Sha256::digest(&preimage);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Canonical little-endian Fr wire value derived from the commitment.
    pub fn root_task_commit(&self) -> Result<[u8; FR_LENGTH], RootTaskMappingError> {
        Ok(root_task_commit_le(&self.web_root_task_commitment()?))
    }
}

// ---------------------------------------------------------------------------
// Signed mapping records
// ---------------------------------------------------------------------------

/// Wire projection of a mapping record. Every field is an untrusted string that
/// is validated before a `RootTaskMappingRecord` exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootTaskMappingRecord {
    pub root_task_ref: String,
    pub web_root_task_commitment: [u8; 32],
    pub root_task_commit: [u8; FR_LENGTH],
    pub provenance: String,
    pub issuer_key_id: String,
    pub schema_version: u8,
    pub state_version: u64,
    pub epoch: u64,
    pub revoked: bool,
    pub revoked_reason: String,
    pub signature: [u8; SIGNATURE_LENGTH],
}

impl RootTaskMappingRecord {
    /// Build a record from already-validated typed parts.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        root_task_ref: impl Into<String>,
        web_root_task_commitment: [u8; 32],
        root_task_commit: [u8; FR_LENGTH],
        provenance: impl Into<String>,
        issuer_key_id: impl Into<String>,
        schema_version: u8,
        state_version: u64,
        epoch: u64,
        revoked: bool,
        revoked_reason: impl Into<String>,
        signature: [u8; SIGNATURE_LENGTH],
    ) -> Result<Self, RootTaskMappingError> {
        let record = Self {
            root_task_ref: root_task_ref.into(),
            web_root_task_commitment,
            root_task_commit,
            provenance: provenance.into(),
            issuer_key_id: issuer_key_id.into(),
            schema_version,
            state_version,
            epoch,
            revoked,
            revoked_reason: revoked_reason.into(),
            signature,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), RootTaskMappingError> {
        validate_root_task_ref(&self.root_task_ref)?;
        validate_field("provenance", &self.provenance)?;
        validate_field("issuer_key_id", &self.issuer_key_id)?;
        if self.revoked_reason.len() > 128 {
            return Err(RootTaskMappingError::InvalidField("revoked_reason"));
        }
        if !self.revoked_reason.is_empty() {
            validate_field("revoked_reason", &self.revoked_reason)?;
        }
        if self.schema_version != MAPPING_SCHEMA_VERSION {
            return Err(RootTaskMappingError::SchemaUnsupported);
        }
        Ok(())
    }

    /// Canonical Ed25519 message; the signature field is excluded.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAPPING_DOMAIN);
        out.push(0);
        out.push(self.schema_version);
        push_lp(&mut out, self.root_task_ref.as_bytes()).expect("validated length");
        out.extend_from_slice(&self.web_root_task_commitment);
        out.extend_from_slice(&self.root_task_commit);
        push_lp(&mut out, self.provenance.as_bytes()).expect("validated length");
        push_lp(&mut out, self.issuer_key_id.as_bytes()).expect("validated length");
        out.extend_from_slice(&self.state_version.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(if self.revoked { 1 } else { 0 });
        push_lp(&mut out, self.revoked_reason.as_bytes()).expect("validated length");
        out
    }

    /// Recompute the `Fr` mapping from the stored commitment.
    pub fn recomputed_root_task_commit(&self) -> [u8; FR_LENGTH] {
        root_task_commit_le(&self.web_root_task_commitment)
    }
}

// ---------------------------------------------------------------------------
// Trusted directories
// ---------------------------------------------------------------------------

/// Deployment-pinned issuer keys. A record can never contribute its own key.
#[derive(Default)]
pub struct PinnedRootTaskMappingKeys {
    keys: HashMap<String, Ed25519VerifyingKey>,
}

impl PinnedRootTaskMappingKeys {
    pub fn new(pins: Vec<(String, [u8; 32])>) -> Result<Self, RootTaskMappingError> {
        let mut keys = HashMap::with_capacity(pins.len());
        for (key_id, bytes) in pins {
            if key_id.is_empty() || key_id.len() > 128 {
                return Err(RootTaskMappingError::InvalidField("issuer_key_id"));
            }
            let key = Ed25519VerifyingKey::from_bytes(&bytes)
                .map_err(|_| RootTaskMappingError::IssuerNotPinned)?;
            if keys.insert(key_id, key).is_some() {
                return Err(RootTaskMappingError::IssuerNotPinned);
            }
        }
        Ok(Self { keys })
    }

    pub fn get(&self, key_id: &str) -> Result<&Ed25519VerifyingKey, RootTaskMappingError> {
        self.keys
            .get(key_id)
            .ok_or(RootTaskMappingError::IssuerNotPinned)
    }
}

/// Server-side directory of signed mapping records.
#[derive(Default)]
pub struct RootTaskMappingDirectory {
    records: HashMap<String, RootTaskMappingRecord>,
}

impl RootTaskMappingDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a record with the same monotonic semantics as the Python
    /// Authority.
    ///
    /// For one `root_task_ref`:
    /// - binding a different commitment is rejected;
    /// - a strictly older `state_version` is a rollback and is rejected;
    /// - re-installing the *identical* record is idempotent;
    /// - changing anything at an unchanged `state_version` is rejected, even
    ///   when the `epoch` is larger. A state transition must advance the
    ///   version, so a revoked record can never be swapped back for an
    ///   unrevoked one at the same version.
    pub fn insert(&mut self, record: RootTaskMappingRecord) -> Result<(), RootTaskMappingError> {
        record.validate()?;
        if let Some(existing) = self.records.get(&record.root_task_ref) {
            if existing.web_root_task_commitment != record.web_root_task_commitment {
                return Err(RootTaskMappingError::CommitmentConflict);
            }
            if record.state_version < existing.state_version {
                return Err(RootTaskMappingError::VersionRollback);
            }
            if record.state_version == existing.state_version {
                if existing.signed_bytes() == record.signed_bytes()
                    && existing.signature == record.signature
                {
                    return Ok(());
                }
                return Err(RootTaskMappingError::SameVersionContentConflict);
            }
        }
        self.records.insert(record.root_task_ref.clone(), record);
        Ok(())
    }

    pub fn get(&self, root_task_ref: &str) -> Result<&RootTaskMappingRecord, RootTaskMappingError> {
        self.records
            .get(root_task_ref)
            .ok_or(RootTaskMappingError::UnknownRootTaskRef)
    }
}

// ---------------------------------------------------------------------------
// Verification capability
// ---------------------------------------------------------------------------

/// A mapping that passed every trust stage. Construction is private so callers
/// cannot forge a "trusted" mapping.
#[derive(Clone, Debug)]
pub struct VerifiedRootTaskMapping {
    root_task_ref: String,
    web_root_task_commitment: [u8; 32],
    root_task_commit: [u8; FR_LENGTH],
    issuer_key_id: String,
    state_version: u64,
    epoch: u64,
}

impl VerifiedRootTaskMapping {
    fn new(record: &RootTaskMappingRecord) -> Self {
        Self {
            root_task_ref: record.root_task_ref.clone(),
            web_root_task_commitment: record.web_root_task_commitment,
            root_task_commit: record.root_task_commit,
            issuer_key_id: record.issuer_key_id.clone(),
            state_version: record.state_version,
            epoch: record.epoch,
        }
    }

    pub fn root_task_ref(&self) -> &str {
        &self.root_task_ref
    }

    pub fn web_root_task_commitment(&self) -> [u8; 32] {
        self.web_root_task_commitment
    }

    pub fn root_task_commit(&self) -> [u8; FR_LENGTH] {
        self.root_task_commit
    }

    pub fn root_task_commit_hex(&self) -> String {
        to_hex(&self.root_task_commit)
    }

    pub fn issuer_key_id(&self) -> &str {
        &self.issuer_key_id
    }

    pub fn state_version(&self) -> u64 {
        self.state_version
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Reject unless the trusted mapping equals `R_auth` `PI[2]`.
    ///
    /// `PI[2]` is read from the already typed public inputs; the caller cannot
    /// substitute a claimed value here.
    pub fn require_pi2(&self, inputs: &RAuthPublicInputs) -> Result<(), RootTaskMappingError> {
        let expected = Fr::from_le_bytes_mod_order(&self.root_task_commit);
        if inputs.root_task_commit != expected {
            return Err(RootTaskMappingError::PinMismatch);
        }
        Ok(())
    }
}

/// Trusted lookup: the caller supplies only `root_task_ref`.
pub struct RootTaskMappingVerifier<'a> {
    directory: &'a RootTaskMappingDirectory,
    issuers: &'a PinnedRootTaskMappingKeys,
}

impl<'a> RootTaskMappingVerifier<'a> {
    pub fn new(
        directory: &'a RootTaskMappingDirectory,
        issuers: &'a PinnedRootTaskMappingKeys,
    ) -> Self {
        Self { directory, issuers }
    }

    pub fn lookup(
        &self,
        root_task_ref: &str,
    ) -> Result<VerifiedRootTaskMapping, RootTaskMappingError> {
        validate_root_task_ref(root_task_ref)?;
        let record = self.directory.get(root_task_ref)?;
        record.validate()?;
        if record.revoked {
            return Err(RootTaskMappingError::Revoked);
        }
        let key = self.issuers.get(&record.issuer_key_id)?;
        let signature = Signature::from_bytes(&record.signature);
        key.verify_strict(&record.signed_bytes(), &signature)
            .map_err(|_| RootTaskMappingError::SignatureInvalid)?;
        if record.recomputed_root_task_commit() != record.root_task_commit {
            return Err(RootTaskMappingError::FrMismatch);
        }
        Ok(VerifiedRootTaskMapping::new(record))
    }
}
