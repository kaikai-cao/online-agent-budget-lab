//! Stable CLI result protocol: semantic outcome vs process failure.
//!
//! A semantic outcome means the request was parsed by the runtime and produced
//! a classified result; it is always expressed as one JSON object on stdout
//! with process exit code 0. A process failure (untrusted config, startup,
//! internal runtime fault, response serialization) is a non-zero exit with an
//! empty stdout. Process failures never masquerade as a proof result.

use serde::{Deserialize, Serialize};

use crate::errors::{
    proof_failure_code, trust_failure_code, wire_failure_code, AdapterError, WireError,
};
use crate::RuntimeVerificationResult;

/// Wire protocol version of the CLI result JSON.
pub const CLI_PROTOCOL_VERSION: &str = "1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Valid,
    ProofInvalid,
    RootUntrusted,
    WireError,
    UnknownVkSet,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "VALID",
            Self::ProofInvalid => "PROOF_INVALID",
            Self::RootUntrusted => "ROOT_UNTRUSTED",
            Self::WireError => "WIRE_ERROR",
            Self::UnknownVkSet => "UNKNOWN_VK_SET",
        }
    }
}

/// Stable, single-object CLI response. Contains no trusted root commitment,
/// no proof bytes, no publisher key material and no raw `Debug` stacks.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CliResult {
    pub protocol_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_request_id: Option<String>,
}

impl CliResult {
    /// Map a successfully-processed runtime result into the stable protocol.
    pub fn from_verification(
        result: Result<RuntimeVerificationResult, AdapterError>,
        request_id: Option<String>,
        authorization_request_id: String,
    ) -> Self {
        let (outcome, failure_code) = match &result {
            Ok(verified) => match &verified.proof {
                crate::ProofVerification::Valid => (Outcome::Valid, None),
                crate::ProofVerification::Invalid(error) => {
                    (Outcome::ProofInvalid, Some(proof_failure_code(error)))
                }
            },
            Err(error) => match error {
                AdapterError::Trust(error) => {
                    (Outcome::RootUntrusted, Some(trust_failure_code(error)))
                }
                AdapterError::Wire(error) => (Outcome::WireError, Some(wire_failure_code(error))),
                AdapterError::ProofVerification(error) => {
                    (Outcome::ProofInvalid, Some(proof_failure_code(error)))
                }
                AdapterError::UnknownVkSet(_) => (Outcome::UnknownVkSet, None),
                // DuplicateVkSet is a configuration/startup fault and can never
                // be a per-request semantic outcome. The CLI treats it as a
                // process failure before any request is processed; if it ever
                // reaches here we classify it defensively as a wire error and
                // never as a proof result.
                AdapterError::DuplicateVkSet(_) => (Outcome::WireError, None),
            },
        };
        Self {
            protocol_version: CLI_PROTOCOL_VERSION.to_string(),
            request_id,
            outcome: outcome.as_str().to_string(),
            failure_code,
            authorization_request_id: Some(authorization_request_id),
        }
    }

    /// Build a WIRE_ERROR result for a request that could not be parsed at the
    /// JSON envelope layer. It remains a semantic outcome with exit code 0.
    pub fn wire_error(request_id: Option<String>, error: WireError) -> Self {
        Self {
            protocol_version: CLI_PROTOCOL_VERSION.to_string(),
            request_id,
            outcome: Outcome::WireError.as_str().to_string(),
            failure_code: Some(wire_failure_code(&error)),
            authorization_request_id: None,
        }
    }
}
