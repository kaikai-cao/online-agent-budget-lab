//! Persistent, transactional anti-rollback anchor for ResourceEdgeRoot.
//!
//! The anchor is keyed by the Publisher-signed stable `resource_scope_id`, not
//! by the replaceable RootId. RootId-to-scope mapping, scope anchor, and the
//! trusted-clock high-water mark are persisted in one SQLite database. Identity
//! mapping and anchor updates share a single IMMEDIATE transaction so a failure
//! cannot leave a half-committed state.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::freshness::{decide_freshness, FreshnessDecision, FreshnessState};
use crate::identity::{ResourceScopeId, RootIdentityBinding};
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

#[derive(Clone, Debug)]
struct IdentityRow {
    resource_scope_id: ResourceScopeId,
    publisher_key_id: String,
    binding_fingerprint: Vec<u8>,
}

/// SQLite-backed anchor store. u64 values are canonical decimal TEXT because
/// SQLite INTEGER is signed 64-bit and cannot represent all u64 values.
pub struct SqliteAnchorStore {
    connection: Mutex<Connection>,
}

/// Metadata bound to an anchor database at first initialization. The
/// fingerprint is SHA-256 over the full signed manifest envelope (including
/// signature and signer pin), and the generation is the manifest's declared
/// `config_generation`. Both are canonical decimal / lowercase hex TEXT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigBinding {
    pub manifest_fingerprint: String,
    pub config_generation: String,
}

/// All schema created in one shot. Keeping this in one batch makes the
/// bootstrap of a brand-new database atomic with its config binding row.
const SCHEMA_SQL: &str = "CREATE TABLE IF NOT EXISTS resource_root_identity (
                    root_id TEXT PRIMARY KEY,
                    resource_scope_id TEXT NOT NULL,
                    publisher_key_id TEXT NOT NULL,
                    binding_fingerprint BLOB NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS resource_scope_anchor (
                    resource_scope_id TEXT PRIMARY KEY,
                    map_epoch TEXT NOT NULL,
                    mapping_version TEXT NOT NULL,
                    ledger_state_version TEXT NOT NULL,
                    content_fingerprint BLOB NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS trust_clock_high_water_mark (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    observed_unix_time TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS runtime_config_binding (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    manifest_fingerprint TEXT NOT NULL,
                    config_generation TEXT NOT NULL
                 );
                 INSERT OR IGNORE INTO trust_clock_high_water_mark
                    (singleton, observed_unix_time) VALUES (1, '0');";

impl SqliteAnchorStore {
    /// Compatibility constructor for existing in-memory tests. It does not
    /// establish a config binding and MUST NOT be used by the production CLI.
    /// Production paths use [`SqliteAnchorStore::open_for_manifest`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TrustError> {
        let connection = Connection::open(path).map_err(|_| TrustError::AnchorStoreUnavailable)?;
        connection
            .busy_timeout(Duration::from_millis(5_000))
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        reject_legacy_anchor_rows(&connection)?;
        connection
            .execute_batch(SCHEMA_SQL)
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Production constructor. A database is immutable to a single manifest
    /// fingerprint + config generation. An empty database is bound atomically
    /// on first initialization; a non-empty database bound to a different
    /// manifest or generation fails closed; a database with legacy anchor rows
    /// but no binding fails closed instead of being silently claimed.
    pub fn open_for_manifest(
        path: impl AsRef<Path>,
        manifest_fingerprint: &str,
        config_generation: &str,
    ) -> Result<Self, TrustError> {
        validate_fingerprint(manifest_fingerprint)?;
        validate_config_generation(config_generation)?;
        let mut connection =
            Connection::open(path).map_err(|_| TrustError::AnchorStoreUnavailable)?;
        connection
            .busy_timeout(Duration::from_millis(5_000))
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        reject_legacy_anchor_rows(&connection)?;
        // The whole bootstrap (schema + binding row) runs in one IMMEDIATE
        // transaction so two processes racing on a fresh DB cannot both claim
        // it with different manifests.
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        transaction
            .execute_batch(SCHEMA_SQL)
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        let bound = load_config_binding(&transaction)?;
        match bound {
            Some(existing) => {
                if existing.manifest_fingerprint != manifest_fingerprint {
                    return Err(TrustError::ConfigBindingMismatch);
                }
                if existing.config_generation != config_generation {
                    return Err(TrustError::ConfigGenerationMismatch);
                }
            }
            None => {
                // If identity/anchor rows exist but no binding row is present,
                // this is an unclaimed pre-binding DB: fail closed.
                if has_anchor_data(&transaction)? {
                    return Err(TrustError::ConfigBindingMismatch);
                }
                let changed = transaction
                    .execute(
                        "INSERT INTO runtime_config_binding
                         (singleton, manifest_fingerprint, config_generation)
                         VALUES (1, ?1, ?2)
                         ON CONFLICT(singleton) DO NOTHING",
                        params![manifest_fingerprint, config_generation],
                    )
                    .map_err(|_| TrustError::AnchorStoreUnavailable)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
            }
        }
        transaction
            .commit()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    /// Read-only projection of the binding this store is pinned to.
    pub fn config_binding(&self) -> Result<Option<ConfigBinding>, TrustError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        load_config_binding(&connection)
    }

    pub fn current_scope(
        &self,
        scope: &ResourceScopeId,
    ) -> Result<Option<AnchorState>, TrustError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        load_anchor(&connection, scope)
    }

    pub fn identity_scope(&self, root_id: &RootId) -> Result<Option<ResourceScopeId>, TrustError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        Ok(load_identity(&connection, root_id)?.map(|row| row.resource_scope_id))
    }

    /// Observe server time. A value below the persisted high-water mark is a
    /// rollback and fails closed. The update is transactional and durable.
    pub(crate) fn observe_time(&self, unix_time: u64) -> Result<(), TrustError> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        let current = load_high_water_mark(&transaction)?;
        if unix_time < current {
            return Err(TrustError::ClockRollback);
        }
        if unix_time > current {
            let changed = transaction
                .execute(
                    "UPDATE trust_clock_high_water_mark
                     SET observed_unix_time=?1
                     WHERE singleton=1 AND observed_unix_time=?2",
                    params![unix_time.to_string(), current.to_string()],
                )
                .map_err(|_| TrustError::AnchorStoreUnavailable)?;
            if changed != 1 {
                return Err(TrustError::ConcurrentAnchorUpdate);
            }
        }
        transaction
            .commit()
            .map_err(|_| TrustError::AnchorStoreUnavailable)
    }

    pub fn observed_time_high_water_mark(&self) -> Result<u64, TrustError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        load_high_water_mark(&connection)
    }

    /// Atomically bind a RootId to a signed scope and commit freshness state
    /// for that scope. A new RootId for an existing scope shares the anchor.
    /// A RootId can never move to another scope.
    ///
    /// Crate-internal only: this is a storage primitive called after
    /// `TrustAdapter` has verified both signatures and bound the candidate to
    /// the exact RootRecord. It is not a business API.
    pub(crate) fn commit_identity(
        &self,
        root_id: &RootId,
        binding: &RootIdentityBinding,
        candidate: &FreshnessState,
    ) -> Result<AnchorCommitment, TrustError> {
        let fingerprint = binding.fingerprint()?;
        let scope = binding.resource_scope_id();
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        #[cfg(any(test, feature = "b2-1-r1-test-hooks"))]
        crate::test_hooks::maybe_pause(crate::test_hooks::STAGE_PRE_ANCHOR_TRANSACTION)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;

        match load_identity(&transaction, root_id)? {
            Some(existing) => {
                if existing.resource_scope_id != *scope
                    || existing.publisher_key_id != binding.publisher_key_id().as_str()
                    || existing.binding_fingerprint != fingerprint
                {
                    return Err(TrustError::RootIdScopeConflict);
                }
            }
            None => {
                let changed = transaction
                    .execute(
                        "INSERT INTO resource_root_identity
                         (root_id, resource_scope_id, publisher_key_id, binding_fingerprint)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(root_id) DO NOTHING",
                        params![
                            root_id.as_str(),
                            scope.as_str(),
                            binding.publisher_key_id().as_str(),
                            fingerprint,
                        ],
                    )
                    .map_err(|_| TrustError::AnchorStoreUnavailable)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
            }
        }

        let current = load_anchor(&transaction, scope)?;
        let current_freshness = current.as_ref().map(AnchorState::as_freshness_state);
        let decision = decide_freshness(current_freshness.as_ref(), candidate)?;

        let outcome = match decision {
            FreshnessDecision::Insert => {
                let changed = transaction
                    .execute(
                        "INSERT INTO resource_scope_anchor
                         (resource_scope_id, map_epoch, mapping_version,
                          ledger_state_version, content_fingerprint)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(resource_scope_id) DO NOTHING",
                        params![
                            scope.as_str(),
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
                let changed = guarded_update(&transaction, scope, candidate, candidate)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
                AnchorCommitment::Idempotent
            }
            FreshnessDecision::Update => {
                let old = current.ok_or(TrustError::AnchorStoreUnavailable)?;
                let old_freshness = old.as_freshness_state();
                let changed = guarded_update(&transaction, scope, candidate, &old_freshness)?;
                if changed != 1 {
                    return Err(TrustError::ConcurrentAnchorUpdate);
                }
                AnchorCommitment::Updated
            }
        };

        #[cfg(any(test, feature = "b2-1-r1-test-hooks"))]
        {
            crate::test_hooks::record_commitment(outcome)?;
            crate::test_hooks::pause_in_transaction(&transaction, root_id, binding, candidate)?;
        }
        transaction
            .commit()
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        Ok(outcome)
    }
}

fn validate_fingerprint(value: &str) -> Result<(), TrustError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(TrustError::ConfigBindingMismatch);
    }
    Ok(())
}

fn validate_config_generation(value: &str) -> Result<(), TrustError> {
    if value.is_empty() || value.len() > 128 || value.as_bytes().contains(&0) {
        return Err(TrustError::InvalidU64Encoding("config_generation"));
    }
    Ok(())
}

fn load_config_binding(connection: &Connection) -> Result<Option<ConfigBinding>, TrustError> {
    let row = connection
        .query_row(
            "SELECT manifest_fingerprint, config_generation
             FROM runtime_config_binding WHERE singleton=1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
    Ok(
        row.map(|(manifest_fingerprint, config_generation)| ConfigBinding {
            manifest_fingerprint,
            config_generation,
        }),
    )
}

fn has_anchor_data(connection: &Connection) -> Result<bool, TrustError> {
    let identity_rows = connection
        .query_row("SELECT COUNT(*) FROM resource_root_identity", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
    let anchor_rows = connection
        .query_row("SELECT COUNT(*) FROM resource_scope_anchor", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
    Ok(identity_rows > 0 || anchor_rows > 0)
}

fn reject_legacy_anchor_rows(connection: &Connection) -> Result<(), TrustError> {
    let exists = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type='table' AND name='resource_edge_root_anchor'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|_| TrustError::AnchorStoreUnavailable)?
        > 0;
    if !exists {
        return Ok(());
    }
    let rows = connection
        .query_row(
            "SELECT COUNT(*) FROM resource_edge_root_anchor",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
    if rows > 0 {
        return Err(TrustError::LegacyAnchorRequiresMigration);
    }
    Ok(())
}

fn guarded_update(
    transaction: &rusqlite::Transaction<'_>,
    scope: &ResourceScopeId,
    new_state: &FreshnessState,
    expected_old: &FreshnessState,
) -> Result<usize, TrustError> {
    transaction
        .execute(
            "UPDATE resource_scope_anchor
             SET map_epoch=?1, mapping_version=?2, ledger_state_version=?3,
                 content_fingerprint=?4
             WHERE resource_scope_id=?5
               AND map_epoch=?6
               AND mapping_version=?7
               AND ledger_state_version=?8
               AND content_fingerprint=?9",
            params![
                new_state.map_epoch().to_string(),
                new_state.mapping_version().to_string(),
                new_state.ledger_state_version().to_string(),
                new_state.content_fingerprint(),
                scope.as_str(),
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
    scope: &ResourceScopeId,
) -> Result<Option<AnchorState>, TrustError> {
    let row = connection
        .query_row(
            "SELECT map_epoch, mapping_version, ledger_state_version, content_fingerprint
             FROM resource_scope_anchor WHERE resource_scope_id=?1",
            params![scope.as_str()],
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

fn load_identity(
    connection: &Connection,
    root_id: &RootId,
) -> Result<Option<IdentityRow>, TrustError> {
    let row = connection
        .query_row(
            "SELECT resource_scope_id, publisher_key_id, binding_fingerprint
             FROM resource_root_identity WHERE root_id=?1",
            params![root_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
    let Some((scope, publisher_key_id, binding_fingerprint)) = row else {
        return Ok(None);
    };
    Ok(Some(IdentityRow {
        resource_scope_id: ResourceScopeId::new(scope)?,
        publisher_key_id,
        binding_fingerprint,
    }))
}

fn load_high_water_mark(connection: &Connection) -> Result<u64, TrustError> {
    let raw = connection
        .query_row(
            "SELECT observed_unix_time FROM trust_clock_high_water_mark WHERE singleton=1",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
    parse_canonical_u64(&raw, "clock_high_water_mark")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_db_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "p2-5-1-c1-r1-anchor-clock-{label}-{}-{nanos}.sqlite",
            std::process::id()
        ))
    }

    #[test]
    fn clock_high_water_mark_advances_and_rejects_rollback() {
        let store = SqliteAnchorStore::open(temp_db_path("advance")).expect("store");
        store.observe_time(100).expect("advance");
        assert_eq!(store.observed_time_high_water_mark().expect("clock"), 100);
        assert_eq!(
            store.observe_time(99).unwrap_err(),
            TrustError::ClockRollback
        );
        assert_eq!(store.observed_time_high_water_mark().expect("clock"), 100);
    }

    #[test]
    fn clock_high_water_mark_survives_reopen() {
        let db = temp_db_path("reopen");
        {
            let store = SqliteAnchorStore::open(&db).expect("initial store");
            store.observe_time(100).expect("advance");
        }
        let reopened = SqliteAnchorStore::open(&db).expect("reopened store");
        assert_eq!(
            reopened.observed_time_high_water_mark().expect("clock"),
            100
        );
        assert_eq!(
            reopened.observe_time(99).unwrap_err(),
            TrustError::ClockRollback
        );
    }

    #[test]
    fn open_for_manifest_binds_empty_db_and_rejects_foreign_manifest() {
        let db = temp_db_path("manifest-bind");
        let fp_a = "a".repeat(64);
        let fp_b = "b".repeat(64);
        {
            let store = SqliteAnchorStore::open_for_manifest(&db, &fp_a, "gen-1").expect("bind A");
            assert_eq!(
                store.config_binding().expect("binding"),
                Some(ConfigBinding {
                    manifest_fingerprint: fp_a.clone(),
                    config_generation: "gen-1".to_string(),
                })
            );
        }
        // Same manifest reopens fine.
        {
            let _ = SqliteAnchorStore::open_for_manifest(&db, &fp_a, "gen-1").expect("reopen A");
        }
        // Different manifest fingerprint fails closed.
        assert_eq!(
            SqliteAnchorStore::open_for_manifest(&db, &fp_b, "gen-1").err(),
            Some(TrustError::ConfigBindingMismatch)
        );
        // Same fingerprint but different generation fails closed.
        assert_eq!(
            SqliteAnchorStore::open_for_manifest(&db, &fp_a, "gen-2").err(),
            Some(TrustError::ConfigGenerationMismatch)
        );
    }

    #[test]
    fn open_for_manifest_rejects_unbound_db_with_anchor_data() {
        let db = temp_db_path("manifest-unbound");
        {
            let store = SqliteAnchorStore::open(&db).expect("legacy open");
            let connection = store.connection.lock().expect("lock");
            connection
                .execute(
                    "INSERT INTO resource_scope_anchor
                     (resource_scope_id, map_epoch, mapping_version,
                      ledger_state_version, content_fingerprint)
                     VALUES ('scope-legacy', '1', '1', '1', X'00')",
                    [],
                )
                .expect("insert legacy anchor row");
        }
        // open() created schema and anchor rows but no binding row: fail closed.
        assert_eq!(
            SqliteAnchorStore::open_for_manifest(&db, &"c".repeat(64), "gen-1").err(),
            Some(TrustError::ConfigBindingMismatch)
        );
    }

    #[test]
    fn open_for_manifest_rejects_malformed_fingerprint() {
        let db = temp_db_path("manifest-bad-fp");
        assert_eq!(
            SqliteAnchorStore::open_for_manifest(&db, "not-a-fingerprint", "gen-1").err(),
            Some(TrustError::ConfigBindingMismatch)
        );
    }

    #[test]
    fn concurrent_clock_observation_never_moves_backwards() {
        let db = temp_db_path("concurrent");
        let low_store = SqliteAnchorStore::open(&db).expect("low store");
        let high_store = SqliteAnchorStore::open(&db).expect("high store");
        let low = std::thread::spawn(move || low_store.observe_time(150));
        let high = std::thread::spawn(move || high_store.observe_time(200));
        let low_result = low.join().expect("low thread");
        let high_result = high.join().expect("high thread");
        assert!(low_result.is_ok() || low_result == Err(TrustError::ClockRollback));
        assert!(high_result.is_ok() || high_result == Err(TrustError::ClockRollback));

        let reopened = SqliteAnchorStore::open(&db).expect("reopened store");
        assert_eq!(
            reopened.observed_time_high_water_mark().expect("clock"),
            200
        );
    }
}
