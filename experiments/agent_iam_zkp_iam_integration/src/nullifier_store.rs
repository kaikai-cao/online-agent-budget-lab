//! Persistent nullifier consumption store for P2.2.
//!
//! This is the recovery-critical component. A nullifier is a *proof instance*
//! identity, not a "one-shot token that always rejects the second call".
//! Rules (see task package section B):
//!   - first verification of operation A: ACCEPT_FIRST, row inserted;
//!   - same nullifier + same operation_id + same binding_digest: RECOVERY_ALLOWED;
//!   - same nullifier + different operation_id: REJECT_OPERATION_MISMATCH;
//!   - same nullifier + same operation_id + different binding_digest:
//!       REJECT_BINDING_MISMATCH;
//!   - invalid proof must never reach consume (caller enforces verify-first).
//!
//! All writes use BEGIN IMMEDIATE transactions with a PRIMARY KEY on nullifier
//! and an additional UNIQUE constraint, so two different operations cannot
//! both consume the same nullifier.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ConsumeDecision {
    AcceptFirst,
    RecoveryAllowed,
    RejectOperationMismatch,
    RejectBindingMismatch,
    RejectApprovalMismatch,
}

impl ConsumeDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AcceptFirst => "ACCEPT_FIRST",
            Self::RecoveryAllowed => "RECOVERY_ALLOWED",
            Self::RejectOperationMismatch => "REJECT_OPERATION_MISMATCH",
            Self::RejectBindingMismatch => "REJECT_BINDING_MISMATCH",
            Self::RejectApprovalMismatch => "REJECT_APPROVAL_MISMATCH",
        }
    }

    pub fn accepted(self) -> bool {
        matches!(self, Self::AcceptFirst | Self::RecoveryAllowed)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ConsumeRequest<'a> {
    pub nullifier: &'a str,
    pub operation_id: &'a str,
    pub binding_digest: &'a str,
    pub approval_id: &'a str,
    pub created_at: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NullifierRow {
    pub nullifier: String,
    pub operation_id: String,
    pub binding_digest: String,
    pub approval_id: String,
    pub status: String,
    pub created_at: i64,
    pub consume_count: i64,
}

pub struct NullifierStore {
    path: String,
}

impl NullifierStore {
    /// Initialize schema ONCE, before any concurrent consumers start. Using
    /// the default rollback journal (not WAL) keeps multi-process opens on
    /// Windows stable; correctness comes from BEGIN IMMEDIATE + PRIMARY KEY.
    pub fn init(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create store dir: {e}"))?;
        }
        let con = Connection::open(path).map_err(|e| format!("open nullifier store: {e}"))?;
        con.execute_batch(
            "PRAGMA busy_timeout=30000;
             CREATE TABLE IF NOT EXISTS nullifier_consumption (
                 nullifier TEXT PRIMARY KEY,
                 operation_id TEXT NOT NULL,
                 binding_digest TEXT NOT NULL,
                 approval_id TEXT NOT NULL,
                 status TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 consume_count INTEGER NOT NULL DEFAULT 1,
                 UNIQUE (nullifier, operation_id, binding_digest, approval_id)
             );",
        )
        .map_err(|e| format!("init nullifier store: {e}"))?;
        Ok(Self {
            path: path.to_string_lossy().to_string(),
        })
    }

    /// Open an already-initialized store for DML only. No DDL, no journal_mode
    /// switching -- safe to call from many processes concurrently.
    pub fn open(path: &Path) -> Result<Self, String> {
        let con = Connection::open(path).map_err(|e| format!("open nullifier store: {e}"))?;
        con.execute_batch("PRAGMA busy_timeout=30000;")
            .map_err(|e| format!("busy_timeout: {e}"))?;
        Ok(Self {
            path: path.to_string_lossy().to_string(),
        })
    }

    fn connect(&self) -> Result<Connection, String> {
        let con = Connection::open(&self.path).map_err(|e| format!("open: {e}"))?;
        con.execute_batch("PRAGMA busy_timeout=30000;")
            .map_err(|e| format!("pragma: {e}"))?;
        Ok(con)
    }

    /// Atomically decide and consume. Caller must have verified the proof first.
    pub fn consume(&self, req: &ConsumeRequest<'_>) -> Result<ConsumeDecision, String> {
        let mut con = self.connect()?;
        let tx = con.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("begin immediate: {e}"))?;
        let existing: Option<NullifierRow> = tx
            .query_row(
                "SELECT nullifier, operation_id, binding_digest, approval_id, status, created_at, consume_count
                 FROM nullifier_consumption WHERE nullifier=?1",
                params![req.nullifier],
                |row| {
                    Ok(NullifierRow {
                        nullifier: row.get(0)?,
                        operation_id: row.get(1)?,
                        binding_digest: row.get(2)?,
                        approval_id: row.get(3)?,
                        status: row.get(4)?,
                        created_at: row.get(5)?,
                        consume_count: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("query nullifier: {e}"))?;

        let decision = match existing {
            None => {
                tx.execute(
                    "INSERT INTO nullifier_consumption
                     (nullifier, operation_id, binding_digest, approval_id, status, created_at, consume_count)
                     VALUES (?1, ?2, ?3, ?4, 'CONSUMED', ?5, 1)",
                    params![
                        req.nullifier,
                        req.operation_id,
                        req.binding_digest,
                        req.approval_id,
                        req.created_at
                    ],
                )
                .map_err(|e| format!("insert nullifier: {e}"))?;
                ConsumeDecision::AcceptFirst
            }
            Some(row) => {
                if row.operation_id != req.operation_id {
                    ConsumeDecision::RejectOperationMismatch
                } else if row.binding_digest != req.binding_digest {
                    ConsumeDecision::RejectBindingMismatch
                } else if row.approval_id != req.approval_id {
                    ConsumeDecision::RejectApprovalMismatch
                } else {
                    tx.execute(
                        "UPDATE nullifier_consumption SET consume_count=consume_count+1 WHERE nullifier=?1",
                        params![req.nullifier],
                    )
                    .map_err(|e| format!("bump consume_count: {e}"))?;
                    ConsumeDecision::RecoveryAllowed
                }
            }
        };
        tx.commit().map_err(|e| format!("commit: {e}"))?;
        Ok(decision)
    }

    pub fn get(&self, nullifier: &str) -> Result<Option<NullifierRow>, String> {
        let con = self.connect()?;
        con.query_row(
            "SELECT nullifier, operation_id, binding_digest, approval_id, status, created_at, consume_count
             FROM nullifier_consumption WHERE nullifier=?1",
            params![nullifier],
            |row| {
                Ok(NullifierRow {
                    nullifier: row.get(0)?,
                    operation_id: row.get(1)?,
                    binding_digest: row.get(2)?,
                    approval_id: row.get(3)?,
                    status: row.get(4)?,
                    created_at: row.get(5)?,
                    consume_count: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("get: {e}"))
    }

    pub fn count(&self) -> Result<usize, String> {
        let con = self.connect()?;
        let n: i64 = con
            .query_row(
                "SELECT COUNT(*) FROM nullifier_consumption",
                [],
                |row| row.get(0),
            )
            .map_err(|e| format!("count: {e}"))?;
        Ok(n as usize)
    }
}
