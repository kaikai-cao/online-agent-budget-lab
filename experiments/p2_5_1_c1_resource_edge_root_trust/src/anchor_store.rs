//! Persistent, transactional anti-rollback anchor for ResourceEdgeRoot.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::freshness::{decide_freshness, FreshnessDecision, FreshnessState};
use crate::record::{parse_canonical_u64, RootId};
use crate::TrustError;

/// Committed anchor state restored from SQLite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorState {
    map_epoch: u64,
    mapping_version: u64,
    ledger_state_version: u64,
    content_fingerprint: Vec<u8>,
}

impl AnchorState {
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

    fn as_freshness_state(&self) -> FreshnessState {
        FreshnessState::from_parts(
            self.map_epoch,
            self.mapping_version,
            self.ledger_state_version,
            self.content_fingerprint.clone(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorCommitment {
    Inserted,
    Idempotent,
    Updated,
}

/// SQLite-backed anchor store. u64 values are stored as canonical decimal TEXT
/// because SQLite INTEGER is signed 64-bit and cannot represent all u64 values.
pub struct SqliteAnchorStore {
    connection: Mutex<Connection>,
}

impl SqliteAnchorStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TrustError> {
        let connection = Connection::open(path).map_err(|_| TrustError::AnchorStoreUnavailable)?;
        connection
            .busy_timeout(Duration::from_millis(5_000))
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS resource_edge_root_anchor (
                    root_id TEXT PRIMARY KEY,
                    map_epoch TEXT NOT NULL,
                    mapping_version TEXT NOT NULL,
                    ledger_state_version TEXT NOT NULL,
                    content_fingerprint BLOB NOT NULL
                 )",
            )
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn current(&self, root_id: &RootId) -> Result<Option<AnchorState>, TrustError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        load_anchor(&connection, root_id)
    }

    /// Atomically compare the current persisted state with the candidate and
    /// commit the new state under IMMEDIATE transaction plus a guarded UPDATE
    /// and a PRIMARY KEY insert. Read-then-write outside a transaction is never
    /// used.
    pub fn commit(
        &self,
        root_id: &RootId,
        candidate: &FreshnessState,
    ) -> Result<AnchorCommitment, TrustError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;

        let current = load_anchor(&transaction, root_id)?;
        let current_freshness = current.as_ref().map(AnchorState::as_freshness_state);
        let decision = decide_freshness(current_freshness.as_ref(), candidate)?;

        let outcome = match decision {
            FreshnessDecision::Insert => {
                let changed = transaction
                    .execute(
                        "INSERT INTO resource_edge_root_anchor
                         (root_id, map_epoch, mapping_version, ledger_state_version,
                          content_fingerprint)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(root_id) DO NOTHING",
                        params![
                            root_id.as_str(),
                            candidate.map_epoch().to_string(),
                            candidate.mapping_version().to_string(),
                            candidate.ledger_state_version().to_string(),
                            candidate.content_fingerprint(),
                        ],
                    )
                    .map_err(|_| TrustError::AnchorStoreUnavailable)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
                AnchorCommitment::Inserted
            }
            FreshnessDecision::Idempotent => {
                let changed = guarded_update(&transaction, root_id, candidate, candidate)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
                AnchorCommitment::Idempotent
            }
            FreshnessDecision::Update => {
                let old = current.expect("Update decision requires a current anchor");
                let old_freshness = old.as_freshness_state();
                let changed = guarded_update(&transaction, root_id, candidate, &old_freshness)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
                AnchorCommitment::Updated
            }
        };

        transaction
            .commit()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        Ok(outcome)
    }
}

fn guarded_update(
    transaction: &rusqlite::Transaction<'_>,
    root_id: &RootId,
    new_state: &FreshnessState,
    expected_old: &FreshnessState,
) -> Result<usize, TrustError> {
    transaction
        .execute(
            "UPDATE resource_edge_root_anchor
             SET map_epoch=?1, mapping_version=?2, ledger_state_version=?3,
                 content_fingerprint=?4
             WHERE root_id=?5
               AND map_epoch=?6
               AND mapping_version=?7
               AND ledger_state_version=?8
               AND content_fingerprint=?9",
            params![
                new_state.map_epoch().to_string(),
                new_state.mapping_version().to_string(),
                new_state.ledger_state_version().to_string(),
                new_state.content_fingerprint(),
                root_id.as_str(),
                expected_old.map_epoch().to_string(),
                expected_old.mapping_version().to_string(),
                expected_old.ledger_state_version().to_string(),
                expected_old.content_fingerprint(),
            ],
        )
        .map_err(|_| TrustError::AnchorStoreUnavailable)
}

fn load_anchor(
    connection: &Connection,
    root_id: &RootId,
) -> Result<Option<AnchorState>, TrustError> {
    let row = connection
        .query_row(
            "SELECT map_epoch, mapping_version, ledger_state_version, content_fingerprint
             FROM resource_edge_root_anchor WHERE root_id=?1",
            params![root_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;

    let Some((map_epoch, mapping_version, ledger_state_version, content_fingerprint)) = row else {
        return Ok(None);
    };
    Ok(Some(AnchorState {
        map_epoch: parse_canonical_u64(&map_epoch, "anchor_map_epoch")?,
        mapping_version: parse_canonical_u64(&mapping_version, "anchor_mapping_version")?,
        ledger_state_version: parse_canonical_u64(
            &ledger_state_version,
            "anchor_ledger_state_version",
        )?,
        content_fingerprint,
    }))
}
