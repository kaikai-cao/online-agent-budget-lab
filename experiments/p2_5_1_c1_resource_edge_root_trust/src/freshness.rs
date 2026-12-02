//! u64 freshness comparison for ResourceEdgeRoot anti-rollback.

use crate::record::ResourceEdgeRootRecord;
use crate::TrustError;

/// Protected versions plus a fingerprint of the exact record content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshnessState {
    map_epoch: u64,
    mapping_version: u64,
    ledger_state_version: u64,
    content_fingerprint: Vec<u8>,
}

impl FreshnessState {
    pub fn from_record(record: &ResourceEdgeRootRecord) -> Self {
        Self {
            map_epoch: record.map_epoch(),
            mapping_version: record.mapping_version(),
            ledger_state_version: record.ledger_state_version(),
            content_fingerprint: record.content_fingerprint(),
        }
    }

    pub(crate) fn from_parts(
        map_epoch: u64,
        mapping_version: u64,
        ledger_state_version: u64,
        content_fingerprint: Vec<u8>,
    ) -> Self {
        Self {
            map_epoch,
            mapping_version,
            ledger_state_version,
            content_fingerprint,
        }
    }

    pub fn map_epoch(&self) -> u64 {
        self.map_epoch
    }

    pub fn mapping_version(&self) -> u64 {
        self.mapping_version
    }

    pub fn ledger_state_version(&self) -> u64 {
        self.ledger_state_version
    }

    pub fn content_fingerprint(&self) -> &[u8] {
        &self.content_fingerprint
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessDecision {
    Insert,
    Idempotent,
    Update,
}

/// Strict u64 comparison. Any protected version decreasing is a rollback;
/// identical versions with different content are a conflict, not an update.
pub fn decide_freshness(
    current: Option<&FreshnessState>,
    candidate: &FreshnessState,
) -> Result<FreshnessDecision, TrustError> {
    let Some(current) = current else {
        return Ok(FreshnessDecision::Insert);
    };

    if candidate.map_epoch < current.map_epoch {
        return Err(TrustError::StaleMapEpoch);
    }
    if candidate.mapping_version < current.mapping_version {
        return Err(TrustError::MappingVersionRollback);
    }
    if candidate.ledger_state_version < current.ledger_state_version {
        return Err(TrustError::LedgerStateVersionRollback);
    }

    let equal_versions = candidate.map_epoch == current.map_epoch
        && candidate.mapping_version == current.mapping_version
        && candidate.ledger_state_version == current.ledger_state_version;

    if equal_versions {
        if candidate.content_fingerprint == current.content_fingerprint {
            Ok(FreshnessDecision::Idempotent)
        } else {
            Err(TrustError::SameVersionContentConflict)
        }
    } else {
        Ok(FreshnessDecision::Update)
    }
}
