//! B2-1-R1 deterministic test hooks.
//!
//! This module is compiled only when the `b2-1-r1-test-hooks` feature is
//! enabled through the crate's own dev-dependency. Production binaries never
//! enable the feature and therefore contain none of this code. The hooks only
//! pause execution or record a test-visible commitment classification; they do
//! not alter validation, freshness, or transaction semantics.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Transaction;

use crate::anchor_store::AnchorCommitment;
use crate::freshness::FreshnessState;
use crate::identity::RootIdentityBinding;
use crate::record::RootId;
use crate::TrustError;

pub const ENV_STAGE: &str = "B2_1_R1_HOOK_STAGE";
pub const ENV_READY: &str = "B2_1_R1_HOOK_READY";
pub const ENV_GO: &str = "B2_1_R1_HOOK_GO";
pub const ENV_COMMITMENT: &str = "B2_1_R1_HOOK_COMMITMENT";

pub const STAGE_PRE_ANCHOR_TRANSACTION: &str = "pre-anchor-transaction";
pub const STAGE_PRE_ANCHOR_COMMIT: &str = "pre-anchor-commit";
pub const STAGE_IN_TRANSACTION: &str = "in-transaction";

fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    path.exists()
}

/// Pause at a named stage when the worker was configured for it. A stage
/// mismatch is a no-op, so ordinary tests and production paths are unaffected.
pub fn maybe_pause(stage: &str) -> Result<(), TrustError> {
    if std::env::var(ENV_STAGE).ok().as_deref() != Some(stage) {
        return Ok(());
    }
    let ready = std::env::var(ENV_READY).map_err(|_| TrustError::AnchorStoreUnavailable)?;
    fs::write(&ready, b"ready").map_err(|_| TrustError::AnchorStoreUnavailable)?;
    let go = std::env::var(ENV_GO).map_err(|_| TrustError::AnchorStoreUnavailable)?;
    if !wait_for_file(Path::new(&go), Duration::from_secs(30)) {
        return Err(TrustError::AnchorStoreUnavailable);
    }
    Ok(())
}

/// Record the storage-layer commit classification for cross-process assertions.
pub fn record_commitment(outcome: AnchorCommitment) -> Result<(), TrustError> {
    let Ok(path) = std::env::var(ENV_COMMITMENT) else {
        return Ok(());
    };
    let text = match outcome {
        AnchorCommitment::Inserted => "Inserted",
        AnchorCommitment::Idempotent => "Idempotent",
        AnchorCommitment::Updated => "Updated",
    };
    fs::write(path, text).map_err(|_| TrustError::AnchorStoreUnavailable)
}

/// Pause inside an open IMMEDIATE transaction, after identity and anchor writes
/// have been staged but before COMMIT. Used only by the forced-termination test.
pub fn pause_in_transaction(
    transaction: &Transaction<'_>,
    _root_id: &RootId,
    _binding: &RootIdentityBinding,
    _candidate: &FreshnessState,
) -> Result<(), TrustError> {
    // Touch the transaction to make the hook's placement explicit; it does not
    // change the transaction's state.
    let _ = transaction;
    maybe_pause(STAGE_IN_TRANSACTION)
}
