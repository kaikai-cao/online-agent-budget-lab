use std::fmt;

use p2_5_1_b3_cross_proof_verifier::ThreeProofVerificationError;
use p2_5_1_c1_resource_edge_root_trust::TrustError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    InvalidJson,
    RequestTooLarge,
    MultipleJsonObjects,
    InvalidBase64,
    InvalidProofEncoding,
    TrailingBytes,
    InvalidFrHex,
    NonCanonicalFr,
    InvalidCanonicalU64,
    NonCanonicalU64,
    CanonicalU64TooLong,
    U64Overflow,
    InvalidUuid,
    ForbiddenField(&'static str),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson => write!(f, "request is not a single valid JSON object"),
            Self::RequestTooLarge => write!(f, "request exceeds the maximum allowed size"),
            Self::MultipleJsonObjects => write!(f, "request contains multiple JSON objects"),
            Self::InvalidBase64 => write!(f, "proof is not valid canonical base64"),
            Self::InvalidProofEncoding => {
                write!(f, "proof bytes are not a canonical Groth16 proof")
            }
            Self::TrailingBytes => write!(f, "proof encoding contains trailing bytes"),
            Self::InvalidFrHex => {
                write!(f, "field value is not canonical 64-character lowercase hex")
            }
            Self::NonCanonicalFr => write!(f, "field value is not a canonical Fr encoding"),
            Self::InvalidCanonicalU64 => {
                write!(f, "u64 field must be a canonical decimal string")
            }
            Self::NonCanonicalU64 => {
                write!(f, "u64 decimal string must not contain leading zeros")
            }
            Self::CanonicalU64TooLong => {
                write!(f, "u64 decimal string exceeds 20 characters")
            }
            Self::U64Overflow => write!(f, "u64 decimal string exceeds u64::MAX"),
            Self::InvalidUuid => write!(f, "identifier is not a canonical UUID string"),
            Self::ForbiddenField(field) => write!(f, "caller-supplied field {field} is forbidden"),
        }
    }
}

impl std::error::Error for WireError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdapterError {
    Wire(WireError),
    Trust(TrustError),
    ProofVerification(ThreeProofVerificationError),
    UnknownVkSet(String),
    DuplicateVkSet(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => write!(f, "wire error: {error}"),
            Self::Trust(error) => write!(f, "root trust failure: {error}"),
            Self::ProofVerification(error) => write!(f, "three-proof failure: {error}"),
            Self::UnknownVkSet(id) => write!(f, "unknown server-pinned VK set: {id}"),
            Self::DuplicateVkSet(id) => write!(f, "duplicate server-pinned VK set: {id}"),
        }
    }
}

impl std::error::Error for AdapterError {}

impl From<WireError> for AdapterError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

impl From<TrustError> for AdapterError {
    fn from(value: TrustError) -> Self {
        Self::Trust(value)
    }
}

/// Stable failure codes. C.0 does not freeze an enum, so this adapter owns the
/// mapping and keeps root-trust failures distinct from proof-verification failures.
pub fn trust_failure_code(error: &TrustError) -> String {
    format!("RootTrust({error:?})")
}

pub fn proof_failure_code(error: &ThreeProofVerificationError) -> String {
    format!("ProofVerification({error:?})")
}

pub fn wire_failure_code(error: &WireError) -> String {
    format!("Wire({error:?})")
}

/// Fail-closed trusted-configuration loading errors. Carried by the CLI as a
/// process-level failure (non-zero exit, empty stdout) and never mapped to a
/// semantic proof outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    SignerPubkeyInvalid,
    EnvelopeTooLarge,
    EnvelopeReadInconsistent,
    EnvelopeInvalidBase64,
    PayloadInvalidBase64,
    SignatureInvalidBase64,
    SignatureInvalid,
    PayloadParse,
    EmptyPayloadBytes,
    SchemaVersionUnsupported(u32),
    GenerationInvalid,
    FilePathInvalid(String),
    FileEscapesRoot(String),
    FileSymbolicLink(String),
    FileMissing(String),
    FileNotInManifest(String),
    FileUnreferenced(String),
    FileHashMismatch(String),
    FileSizeMismatch(String),
    FileTooLarge(String),
    FileReadInconsistent(String),
    TotalFilesTooLarge,
    VkDecode(String),
    VkTrailingBytes(String),
    VkNonCanonical(String),
    FrEncoding(String),
    U64Encoding(String),
    SignatureEncoding(String),
    DuplicateVkSet(String),
    DuplicateRootId(String),
    DuplicateBindingRootId(String),
    DuplicatePublisherKeyId(String),
    MissingBinding(String),
    UnexpectedBinding(String),
    Trust(String),
    Io(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ConfigError {}

impl From<crate::config::ConfigIoError> for ConfigError {
    fn from(value: crate::config::ConfigIoError) -> Self {
        Self::Io(format!("{value:?}"))
    }
}
