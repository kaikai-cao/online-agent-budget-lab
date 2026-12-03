//! B2-1-R1 cross-process Anchor Store evidence (nine scenarios).
//!
//! Every scenario runs through real child processes calling the production
//! `TrustAdapter::verify_root_record` path against `SqliteAnchorStore`. The
//! B2-1-R1 hooks are feature-gated test scaffolding; they only pause at
//! production stages or record the storage-layer commit classification.

mod mp_support;

use std::path::Path;

use mp_support::{
    read_commitment, run_one, run_ordered_at_hook, run_pair, run_pair_at_hook, spawn_until_hook,
    temp_dir, wait_for_file, worker_entry, WorkerOutcome, WorkerSpec, STAGE_IN_TRANSACTION,
    STAGE_PRE_ANCHOR_COMMIT, STAGE_PRE_ANCHOR_TRANSACTION,
};
use p2_5_1_c1_resource_edge_root_trust::anchor_store::{AnchorState, SqliteAnchorStore};
use p2_5_1_c1_resource_edge_root_trust::identity::ResourceScopeId;

#[test]
fn mp_worker_entry() {
    worker_entry();
}

#[test]
fn mp_r1_test_hooks_are_enabled() {
    const {
        assert!(
            cfg!(feature = "b2-1-r1-test-hooks"),
            "B2-1-R1 integration tests require the self dev-dependency feature"
        )
    };
}

fn assert_ok(outcome: &WorkerOutcome, context: &str) {
    assert_eq!(outcome, &WorkerOutcome::Ok, "{context}: {outcome:?}");
}

fn assert_error_contains(outcome: &WorkerOutcome, needle: &str, context: &str) {
    match outcome {
        WorkerOutcome::Error(detail) => assert!(
            detail.contains(needle),
            "{context}: expected error containing {needle}, got {detail}"
        ),
        WorkerOutcome::Ok => panic!("{context}: expected error containing {needle}, got OK"),
    }
}

fn assert_no_race_or_store_error(outcome: &WorkerOutcome, context: &str) {
    if let WorkerOutcome::Error(detail) = outcome {
        assert!(
            !detail.contains("ConcurrentAnchorUpdate")
                && !detail.contains("AnchorStoreUnavailable"),
            "{context}: race/store error is not an acceptable success outcome: {detail}"
        );
    }
}

fn db_counts(db: &Path) -> (i64, i64) {
    let connection = rusqlite::Connection::open(db).expect("open DB for count assertions");
    let identities: i64 = connection
        .query_row("SELECT COUNT(*) FROM resource_root_identity", [], |row| {
            row.get(0)
        })
        .expect("count identities");
    let anchors: i64 = connection
        .query_row("SELECT COUNT(*) FROM resource_scope_anchor", [], |row| {
            row.get(0)
        })
        .expect("count anchors");
    (identities, anchors)
}

fn anchor(db: &Path, scope: &str) -> Option<AnchorState> {
    let store = SqliteAnchorStore::open(db).expect("open store for anchor assertion");
    let scope = ResourceScopeId::new(scope).expect("scope");
    store.current_scope(&scope).expect("load anchor")
}

fn assert_versions(state: &AnchorState, epoch: u64, mapping: u64, ledger: u64, context: &str) {
    assert_eq!(state.map_epoch(), epoch, "{context}: map_epoch");
    assert_eq!(
        state.mapping_version(),
        mapping,
        "{context}: mapping_version"
    );
    assert_eq!(
        state.ledger_state_version(),
        ledger,
        "{context}: ledger_state_version"
    );
}

fn common_worker(dir: &Path, db: &Path, label: &str, root: &str, scope: &str) -> WorkerSpec {
    let mut spec = WorkerSpec::new(dir, label, db.to_path_buf());
    spec.root_id = root.to_string();
    spec.scope_id = scope.to_string();
    spec.key_id = format!("key-{label}");
    spec.hook_stage = Some(STAGE_PRE_ANCHOR_TRANSACTION.to_string());
    spec
}

// --- Test 1: same scope, legal increasing versions; both orders plus real race ---
#[test]
fn mp_test1_legal_increasing_versions_order_independent() {
    // Order A: v1 is released first, then v2. Both succeed, final is v2.
    let dir_a = temp_dir("t1a");
    let db_a = dir_a.join("anchor.sqlite3");
    let mut v1 = common_worker(&dir_a, &db_a, "t1a-v1", "root-t1a", "scope-t1a");
    v1.epoch = 1;
    let mut v2 = common_worker(&dir_a, &db_a, "t1a-v2", "root-t1a", "scope-t1a");
    v2.key_id = v1.key_id.clone();
    v2.epoch = 2;
    let (out_v1, out_v2) = run_ordered_at_hook(&v1, &v2);
    assert_ok(&out_v1, "t1 order A v1");
    assert_ok(&out_v2, "t1 order A v2");
    assert_no_race_or_store_error(&out_v1, "t1 order A v1");
    assert_no_race_or_store_error(&out_v2, "t1 order A v2");
    assert_eq!(read_commitment(&v1).as_deref(), Some("Inserted"));
    assert_eq!(read_commitment(&v2).as_deref(), Some("Updated"));
    assert_versions(
        &anchor(&db_a, "scope-t1a").expect("final anchor A"),
        2,
        1,
        1,
        "t1 order A",
    );
    assert_eq!(db_counts(&db_a), (1, 1), "t1 order A final state");

    // Order B: v2 is released first; v1 must be rejected as a rollback.
    let dir_b = temp_dir("t1b");
    let db_b = dir_b.join("anchor.sqlite3");
    let mut v2_b = common_worker(&dir_b, &db_b, "t1b-v2", "root-t1b", "scope-t1b");
    v2_b.epoch = 2;
    let mut v1_b = common_worker(&dir_b, &db_b, "t1b-v1", "root-t1b", "scope-t1b");
    v1_b.key_id = v2_b.key_id.clone();
    v1_b.epoch = 1;
    let (out_v2_b, out_v1_b) = run_ordered_at_hook(&v2_b, &v1_b);
    assert_ok(&out_v2_b, "t1 order B v2");
    assert_error_contains(&out_v1_b, "StaleMapEpoch", "t1 order B v1 rollback");
    assert_eq!(read_commitment(&v2_b).as_deref(), Some("Inserted"));
    assert_eq!(read_commitment(&v1_b), None, "rejected v1 has no commit");
    assert_versions(
        &anchor(&db_b, "scope-t1b").expect("final anchor B"),
        2,
        1,
        1,
        "t1 order B",
    );
    assert_eq!(db_counts(&db_b), (1, 1), "t1 order B final state");

    // Simultaneous: both processes are released from the pre-transaction hook
    // together. Only the two version-monotone outcomes are acceptable.
    let dir_c = temp_dir("t1c");
    let db_c = dir_c.join("anchor.sqlite3");
    let mut v1_c = common_worker(&dir_c, &db_c, "t1c-v1", "root-t1c", "scope-t1c");
    v1_c.epoch = 1;
    let mut v2_c = common_worker(&dir_c, &db_c, "t1c-v2", "root-t1c", "scope-t1c");
    v2_c.key_id = v1_c.key_id.clone();
    v2_c.epoch = 2;
    let (out_v1_c, out_v2_c) = run_pair_at_hook(&v1_c, &v2_c);
    assert_no_race_or_store_error(&out_v1_c, "t1 simultaneous v1");
    assert_no_race_or_store_error(&out_v2_c, "t1 simultaneous v2");
    let c1 = read_commitment(&v1_c);
    let c2 = read_commitment(&v2_c);
    let v1_first = out_v1_c == WorkerOutcome::Ok
        && out_v2_c == WorkerOutcome::Ok
        && c1.as_deref() == Some("Inserted")
        && c2.as_deref() == Some("Updated");
    let v2_first = out_v1_c != WorkerOutcome::Ok
        && out_v2_c == WorkerOutcome::Ok
        && c2.as_deref() == Some("Inserted")
        && matches!(&out_v1_c, WorkerOutcome::Error(detail) if detail.contains("StaleMapEpoch"));
    assert!(
        v1_first || v2_first,
        "t1 simultaneous produced an invalid outcome: {out_v1_c:?}/{c1:?}, {out_v2_c:?}/{c2:?}"
    );
    assert_versions(
        &anchor(&db_c, "scope-t1c").expect("final anchor C"),
        2,
        1,
        1,
        "t1 simultaneous",
    );
    assert_eq!(db_counts(&db_c), (1, 1), "t1 simultaneous final state");
}

// --- Test 2: old vs new competition; rollback is rejected by the actual dimension ---
#[test]
fn mp_test2_old_version_rollback_rejected() {
    let cases = [
        ("epoch", 6u64, 1u64, 1u64, 3u64, 1u64, 1u64, "StaleMapEpoch"),
        ("mapping", 6, 5, 1, 6, 3, 1, "MappingVersionRollback"),
        ("ledger", 6, 5, 5, 6, 5, 3, "LedgerStateVersionRollback"),
    ];
    for (label, new_epoch, new_map, new_ledger, old_epoch, old_map, old_ledger, error) in cases {
        let dir = temp_dir(&format!("t2-{label}"));
        let db = dir.join("anchor.sqlite3");
        let mut new = common_worker(
            &dir,
            &db,
            &format!("t2-{label}-new"),
            &format!("root-t2-{label}"),
            &format!("scope-t2-{label}"),
        );
        new.epoch = new_epoch;
        new.mapping_version = new_map;
        new.ledger_version = new_ledger;
        let mut old = common_worker(
            &dir,
            &db,
            &format!("t2-{label}-old"),
            &new.root_id,
            &new.scope_id,
        );
        old.key_id = new.key_id.clone();
        old.epoch = old_epoch;
        old.mapping_version = old_map;
        old.ledger_version = old_ledger;

        let (out_new, out_old) = run_ordered_at_hook(&new, &old);
        assert_ok(&out_new, &format!("t2 {label} new"));
        assert_error_contains(&out_old, error, &format!("t2 {label} old rollback"));
        assert_eq!(read_commitment(&new).as_deref(), Some("Inserted"));
        assert_eq!(read_commitment(&old), None);
        assert_versions(
            &anchor(&db, &new.scope_id).expect("anchor"),
            new_epoch,
            new_map,
            new_ledger,
            &format!("t2 {label} final"),
        );
        assert_eq!(db_counts(&db), (1, 1), "t2 {label} final state");
    }

    // Old-version-first deterministic order: the old request is legal when it
    // is the first commit; the newer request must then update monotonically.
    let dir_old_first = temp_dir("t2-old-first");
    let db_old_first = dir_old_first.join("anchor.sqlite3");
    let mut old_first = common_worker(
        &dir_old_first,
        &db_old_first,
        "t2-old-first-old",
        "root-t2-old-first",
        "scope-t2-old-first",
    );
    old_first.epoch = 3;
    let mut new_second = common_worker(
        &dir_old_first,
        &db_old_first,
        "t2-old-first-new",
        "root-t2-old-first",
        "scope-t2-old-first",
    );
    new_second.key_id = old_first.key_id.clone();
    new_second.epoch = 6;
    let (out_old_first, out_new_second) = run_ordered_at_hook(&old_first, &new_second);
    assert_ok(&out_old_first, "t2 old-first old");
    assert_ok(&out_new_second, "t2 old-first new");
    assert_eq!(read_commitment(&old_first).as_deref(), Some("Inserted"));
    assert_eq!(read_commitment(&new_second).as_deref(), Some("Updated"));
    assert_versions(
        &anchor(&db_old_first, "scope-t2-old-first").expect("anchor"),
        6,
        1,
        1,
        "t2 old-first final",
    );
    assert_eq!(db_counts(&db_old_first), (1, 1), "t2 old-first state");

    // Simultaneous old/new race: final version must never regress.
    let dir = temp_dir("t2-race");
    let db = dir.join("anchor.sqlite3");
    let mut new = common_worker(&dir, &db, "t2-race-new", "root-t2-race", "scope-t2-race");
    new.epoch = 6;
    let mut old = common_worker(&dir, &db, "t2-race-old", "root-t2-race", "scope-t2-race");
    old.key_id = new.key_id.clone();
    old.epoch = 3;
    let (out_new, out_old) = run_pair_at_hook(&new, &old);
    assert_no_race_or_store_error(&out_new, "t2 race new");
    assert_no_race_or_store_error(&out_old, "t2 race old");
    let c_new = read_commitment(&new);
    let c_old = read_commitment(&old);
    let new_first = out_new == WorkerOutcome::Ok
        && c_new.as_deref() == Some("Inserted")
        && matches!(&out_old, WorkerOutcome::Error(detail) if detail.contains("StaleMapEpoch"));
    let old_first = out_old == WorkerOutcome::Ok
        && c_old.as_deref() == Some("Inserted")
        && out_new == WorkerOutcome::Ok
        && c_new.as_deref() == Some("Updated");
    assert!(
        new_first || old_first,
        "t2 race produced an invalid outcome: {out_new:?}/{c_new:?}, {out_old:?}/{c_old:?}"
    );
    assert_versions(
        &anchor(&db, "scope-t2-race").expect("anchor"),
        6,
        1,
        1,
        "t2 race final",
    );
    assert_eq!(db_counts(&db), (1, 1), "t2 race final state");
}

// --- Test 3: different scopes update independently ---
#[test]
fn mp_test3_different_scopes_independent() {
    let dir = temp_dir("t3");
    let db = dir.join("anchor.sqlite3");
    let mut s1 = WorkerSpec::new(&dir, "t3-s1", db.clone());
    s1.root_id = "root-t3-s1".to_string();
    s1.scope_id = "scope-t3-s1".to_string();
    s1.key_id = "key-t3-s1".to_string();
    let mut s2 = WorkerSpec::new(&dir, "t3-s2", db.clone());
    s2.root_id = "root-t3-s2".to_string();
    s2.scope_id = "scope-t3-s2".to_string();
    s2.key_id = "key-t3-s2".to_string();

    let (a, b) = run_pair(&s1, &s2);
    assert_ok(&a, "t3 s1");
    assert_ok(&b, "t3 s2");
    assert_eq!(db_counts(&db), (2, 2), "t3 independent scopes");
    for scope in ["scope-t3-s1", "scope-t3-s2"] {
        assert_versions(
            &anchor(&db, scope).expect("scope anchor"),
            1,
            1,
            1,
            &format!("t3 {scope}"),
        );
    }
}

// --- Test 4: same root_id, conflicting binding, no partial commit ---
#[test]
fn mp_test4_same_root_id_conflicting_binding() {
    let dir = temp_dir("t4");
    let db = dir.join("anchor.sqlite3");
    let mut first = WorkerSpec::new(&dir, "t4-first", db.clone());
    first.root_id = "root-t4-shared".to_string();
    first.scope_id = "scope-t4-A".to_string();
    first.key_id = "key-t4".to_string();
    let mut conflict = WorkerSpec::new(&dir, "t4-conflict", db.clone());
    conflict.root_id = "root-t4-shared".to_string();
    conflict.scope_id = "scope-t4-B".to_string();
    conflict.key_id = "key-t4".to_string();

    assert_ok(&run_one(&first), "t4 first binding");
    assert_error_contains(
        &run_one(&conflict),
        "RootIdScopeConflict",
        "t4 conflicting binding",
    );
    assert_eq!(db_counts(&db), (1, 1), "t4 no partial state");
    assert!(anchor(&db, "scope-t4-A").is_some());
    assert!(anchor(&db, "scope-t4-B").is_none());
}

// --- Test 5: busy/lock covers the real Anchor commit path ---
#[test]
fn mp_test5_busy_locked_is_clear_store_error() {
    let dir = temp_dir("t5");
    let db = dir.join("anchor.sqlite3");
    {
        let _ = SqliteAnchorStore::open(&db).expect("bootstrap schema");
    }

    let mut waiter = WorkerSpec::new(&dir, "t5-waiter", db.clone());
    waiter.root_id = "root-t5".to_string();
    waiter.scope_id = "scope-t5".to_string();
    waiter.key_id = "key-t5".to_string();
    waiter.epoch = 5;
    waiter.hook_stage = Some(STAGE_PRE_ANCHOR_COMMIT.to_string());

    // Worker has completed clock observation and is paused immediately before
    // the real Anchor Store transaction. The parent now holds a write lock.
    let mut child = spawn_until_hook(&waiter);
    let lock_conn = rusqlite::Connection::open(&db).expect("lock connection");
    lock_conn
        .execute_batch("BEGIN IMMEDIATE")
        .expect("acquire write lock");
    mp_support::signal_hook_go(&[&waiter]);
    let _ = child.wait().expect("wait locked worker");
    drop(lock_conn);

    let outcome = mp_support::read_result(&waiter);
    assert_error_contains(&outcome, "AnchorStoreUnavailable", "t5 locked commit");
    assert_eq!(
        db_counts(&db),
        (0, 0),
        "t5 no partial identity/anchor state"
    );

    // After the lock is released, the same request succeeds.
    let mut retry = waiter.clone();
    retry.hook_stage = None;
    retry.result = dir.join("t5-retry.result");
    assert_ok(&run_one(&retry), "t5 retry after lock release");
    assert_eq!(db_counts(&db), (1, 1), "t5 retry state");
}

// --- Test 6: forced termination inside the real production transaction ---
#[test]
fn mp_test6_forced_termination_rolls_back() {
    let dir = temp_dir("t6");
    let db = dir.join("anchor.sqlite3");
    let mut half = WorkerSpec::new(&dir, "t6-half", db.clone());
    half.root_id = "root-t6".to_string();
    half.scope_id = "scope-t6".to_string();
    half.key_id = "key-t6".to_string();
    half.hook_stage = Some(STAGE_IN_TRANSACTION.to_string());

    let mut child = spawn_until_hook(&half);
    // Windows-compatible forced termination; no POSIX-only signals.
    child.kill().expect("kill child inside transaction");
    let _ = child.wait().expect("wait killed child");

    assert_eq!(
        db_counts(&db),
        (0, 0),
        "t6 uncommitted identity/anchor rollback"
    );
    let store = SqliteAnchorStore::open(&db).expect("reopen after kill");
    let _ = store
        .observed_time_high_water_mark()
        .expect("clock still readable");
    drop(store);

    let mut fresh = WorkerSpec::new(&dir, "t6-fresh", db.clone());
    fresh.root_id = "root-t6-fresh".to_string();
    fresh.scope_id = "scope-t6-fresh".to_string();
    fresh.key_id = "key-t6-fresh".to_string();
    assert_ok(&run_one(&fresh), "t6 fresh write after restart");
    assert_eq!(db_counts(&db), (1, 1), "t6 post-restart state");
}

// --- Test 7: identical concurrent requests are idempotent ---
#[test]
fn mp_test7_identical_concurrent_requests_are_idempotent() {
    let dir = temp_dir("t7");
    let db = dir.join("anchor.sqlite3");
    let mut a = common_worker(&dir, &db, "t7-a", "root-t7", "scope-t7");
    a.epoch = 7;
    let mut b = common_worker(&dir, &db, "t7-b", "root-t7", "scope-t7");
    b.epoch = a.epoch;
    b.key_id = a.key_id.clone();
    b.resource_root = a.resource_root;
    b.seed = a.seed;

    let (out_a, out_b) = run_pair_at_hook(&a, &b);
    assert_ok(&out_a, "t7 worker A");
    assert_ok(&out_b, "t7 worker B");
    assert_no_race_or_store_error(&out_a, "t7 worker A");
    assert_no_race_or_store_error(&out_b, "t7 worker B");
    let mut commitments = [read_commitment(&a), read_commitment(&b)];
    commitments.sort();
    assert_eq!(
        commitments,
        [Some("Idempotent".to_string()), Some("Inserted".to_string())],
        "t7 must show one Insert and one Idempotent"
    );
    assert_eq!(db_counts(&db), (1, 1), "t7 single logical state");
    assert_versions(
        &anchor(&db, "scope-t7").expect("anchor"),
        7,
        1,
        1,
        "t7 final",
    );
    assert!(wait_for_file(&db, std::time::Duration::from_secs(1)));
    let mut replay = a.clone();
    replay.hook_stage = None;
    replay.result = dir.join("t7-replay.result");
    assert_ok(&run_one(&replay), "t7 replay after reopen");
    assert_eq!(db_counts(&db), (1, 1), "t7 replay state");
}

// --- Test 8: different manifest/config generations fail closed ---
#[test]
fn mp_test8_different_config_versions_isolated() {
    let dir = temp_dir("t8");
    let db = dir.join("anchor.sqlite3");

    let mut m1 = WorkerSpec::new(&dir, "t8-m1", db.clone());
    m1.root_id = "root-t8".to_string();
    m1.scope_id = "scope-t8".to_string();
    m1.key_id = "key-t8".to_string();
    m1.open_mode = "manifest".to_string();
    m1.fingerprint = "a".repeat(64);
    m1.generation = "gen-m1".to_string();
    assert_ok(&run_one(&m1), "t8 m1 initializes DB");

    let mut foreign = WorkerSpec::new(&dir, "t8-foreign", db.clone());
    foreign.root_id = m1.root_id.clone();
    foreign.scope_id = m1.scope_id.clone();
    foreign.key_id = m1.key_id.clone();
    foreign.open_mode = "manifest".to_string();
    foreign.fingerprint = "b".repeat(64);
    foreign.generation = "gen-m1".to_string();
    assert_error_contains(
        &run_one(&foreign),
        "ConfigBindingMismatch",
        "t8 foreign manifest",
    );

    let mut generation = WorkerSpec::new(&dir, "t8-generation", db.clone());
    generation.root_id = m1.root_id.clone();
    generation.scope_id = m1.scope_id.clone();
    generation.key_id = m1.key_id.clone();
    generation.open_mode = "manifest".to_string();
    generation.fingerprint = m1.fingerprint.clone();
    generation.generation = "gen-m2".to_string();
    assert_error_contains(
        &run_one(&generation),
        "ConfigGenerationMismatch",
        "t8 different generation",
    );

    let store = SqliteAnchorStore::open(&db).expect("open bound store");
    let binding = store.config_binding().expect("binding").expect("present");
    assert_eq!(binding.manifest_fingerprint, m1.fingerprint);
    assert_eq!(binding.config_generation, m1.generation);
    assert_eq!(db_counts(&db), (1, 1), "t8 rejected workers leave no state");
}

// --- Test 9: same versions, different content fingerprint ---
#[test]
fn mp_test9_same_version_different_content_conflict() {
    let dir = temp_dir("t9");
    let db = dir.join("anchor.sqlite3");
    let mut first = WorkerSpec::new(&dir, "t9-first", db.clone());
    first.root_id = "root-t9".to_string();
    first.scope_id = "scope-t9".to_string();
    first.key_id = "key-t9".to_string();
    first.epoch = 9;
    first.resource_root = 10;

    let mut conflict = WorkerSpec::new(&dir, "t9-conflict", db.clone());
    conflict.root_id = first.root_id.clone();
    conflict.scope_id = first.scope_id.clone();
    conflict.key_id = first.key_id.clone();
    conflict.epoch = 9;
    conflict.resource_root = 20;

    assert_ok(&run_one(&first), "t9 first fingerprint");
    let fingerprint_before = anchor(&db, "scope-t9")
        .expect("anchor")
        .content_fingerprint()
        .to_vec();
    assert_error_contains(
        &run_one(&conflict),
        "SameVersionContentConflict",
        "t9 same version different content",
    );
    let after = anchor(&db, "scope-t9").expect("anchor after conflict");
    assert_eq!(after.content_fingerprint(), fingerprint_before.as_slice());
    assert_versions(&after, 9, 1, 1, "t9 final");
    assert_eq!(db_counts(&db), (1, 1), "t9 no partial state");
}
