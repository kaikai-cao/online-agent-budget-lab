//! B2-1 cross-process Anchor Store tests (design doc §5.3, nine scenarios).
//!
//! Every scenario runs through a real child process calling the production
//! `TrustAdapter::verify_root_record` path against `SqliteAnchorStore`. The
//! child binary is this same test executable in `worker` role, selected by an
//! environment variable; no in-process thread stands in for a process.

mod mp_support;

use std::time::Duration;

use mp_support::{run_one, run_pair, temp_dir, wait_for_file, WorkerOutcome, WorkerSpec};

#[test]
fn mp_worker_entry() {
    mp_support::worker_entry();
}

fn assert_ok(outcome: &WorkerOutcome, context: &str) {
    assert_eq!(outcome, &WorkerOutcome::Ok, "{context}: {outcome:?}");
}

fn assert_error(outcome: &WorkerOutcome, contains: &str, context: &str) {
    match outcome {
        WorkerOutcome::Error(detail) => assert!(
            detail.contains(contains),
            "{context}: expected error containing {contains}, got {detail}"
        ),
        WorkerOutcome::Ok => panic!("{context}: expected error containing {contains}, got OK"),
    }
}

// --- Test 1: same scope, legal increasing versions (both orders => final v2) ---
#[test]
fn mp_test1_legal_increasing_versions_order_independent() {
    let dir = temp_dir("t1");
    let db = dir.join("anchor.sqlite3");

    // Order A: v1 first, then v2. Both succeed; final anchor is v2.
    let mut v1 = WorkerSpec::new(&dir, "t1a-v1", db.clone());
    v1.root_id = "root-t1a".to_string();
    v1.scope_id = "scope-t1a".to_string();
    v1.key_id = "key-t1a".to_string();
    v1.epoch = 1;
    let mut v2 = WorkerSpec::new(&dir, "t1a-v2", db.clone());
    v2.root_id = v1.root_id.clone();
    v2.scope_id = v1.scope_id.clone();
    v2.key_id = v1.key_id.clone();
    v2.epoch = 2;

    assert_ok(&run_one(&v1), "t1 order A v1");
    assert_ok(&run_one(&v2), "t1 order A v2");
    let store = p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore::open(&db)
        .expect("open final");
    let scope = p2_5_1_c1_resource_edge_root_trust::identity::ResourceScopeId::new("scope-t1a")
        .expect("scope");
    let anchor = store
        .current_scope(&scope)
        .expect("load")
        .expect("anchor exists");
    assert_eq!(anchor.map_epoch(), 2, "final anchor must be v2");

    // Order B: v2 first, then v1. v1 is rejected as rollback; final is v2.
    let dir2 = temp_dir("t1b");
    let db2 = dir2.join("anchor.sqlite3");
    let mut v2b = WorkerSpec::new(&dir2, "t1b-v2", db2.clone());
    v2b.root_id = "root-t1b".to_string();
    v2b.scope_id = "scope-t1b".to_string();
    v2b.key_id = "key-t1b".to_string();
    v2b.epoch = 2;
    let mut v1b = WorkerSpec::new(&dir2, "t1b-v1", db2.clone());
    v1b.root_id = v2b.root_id.clone();
    v1b.scope_id = v2b.scope_id.clone();
    v1b.key_id = v2b.key_id.clone();
    v1b.epoch = 1;

    assert_ok(&run_one(&v2b), "t1 order B v2");
    let out_v1 = run_one(&v1b);
    assert_error(&out_v1, "StaleMapEpoch", "t1 order B v1 rollback");
    let store = p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore::open(&db2)
        .expect("open final");
    let scope = p2_5_1_c1_resource_edge_root_trust::identity::ResourceScopeId::new("scope-t1b")
        .expect("scope");
    assert_eq!(
        store
            .current_scope(&scope)
            .expect("load")
            .expect("anchor")
            .map_epoch(),
        2
    );
}

// --- Test 2: old vs new version; rollback rejected by the correct dimension ---
#[test]
fn mp_test2_old_version_rollback_rejected() {
    let dir = temp_dir("t2");
    let db = dir.join("anchor.sqlite3");
    let mut v6 = WorkerSpec::new(&dir, "t2-v6", db.clone());
    v6.root_id = "root-t2".to_string();
    v6.scope_id = "scope-t2".to_string();
    v6.key_id = "key-t2".to_string();
    v6.epoch = 6;
    let mut v3 = WorkerSpec::new(&dir, "t2-v3", db.clone());
    v3.root_id = v6.root_id.clone();
    v3.scope_id = v6.scope_id.clone();
    v3.key_id = v6.key_id.clone();
    v3.epoch = 3;

    assert_ok(&run_one(&v6), "t2 v6 new");
    assert_error(
        &run_one(&v3),
        "StaleMapEpoch",
        "t2 v3 old rejected by map_epoch dimension",
    );
}

// --- Test 3: independent scope updates do not conflict ---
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

    let store = p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore::open(&db)
        .expect("open");
    for scope_name in ["scope-t3-s1", "scope-t3-s2"] {
        let scope = p2_5_1_c1_resource_edge_root_trust::identity::ResourceScopeId::new(scope_name)
            .expect("scope");
        assert!(store.current_scope(&scope).expect("load").is_some());
    }
}

// --- Test 4: same root_id with conflicting binding is rejected ---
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
    assert_error(
        &run_one(&conflict),
        "RootIdScopeConflict",
        "t4 conflicting binding",
    );
}

// --- Test 5: SQLite busy/locked returns a clear Store error, never Valid ---
#[test]
fn mp_test5_busy_locked_is_clear_store_error() {
    let dir = temp_dir("t5");
    let db = dir.join("anchor.sqlite3");
    {
        let _ = SqliteAnchorStore::open(&db).expect("bootstrap");
    }

    let mut waiter = WorkerSpec::new(&dir, "t5-waiter", db.clone());
    waiter.root_id = "root-t5".to_string();
    waiter.scope_id = "scope-t5".to_string();
    waiter.key_id = "key-t5".to_string();
    waiter.epoch = 5;

    // Hold a genuine SQLite write lock from an external connection while the
    // worker runs. The worker must fail closed with a clear Store error and
    // must never report a successful validation.
    let lock_conn = rusqlite::Connection::open(&db).expect("lock conn");
    lock_conn
        .busy_timeout(Duration::from_millis(5_000))
        .expect("timeout");
    lock_conn
        .execute_batch("BEGIN IMMEDIATE")
        .expect("begin immediate");
    let outcome = run_one(&waiter);
    drop(lock_conn);
    match outcome {
        WorkerOutcome::Ok => panic!("t5: busy DB must not yield Valid"),
        WorkerOutcome::Error(detail) => assert!(
            detail.contains("AnchorStoreUnavailable") || detail.contains("ConcurrentAnchorUpdate"),
            "t5: expected clear store error, got {detail}"
        ),
    }
}

// --- Test 6: forced child termination mid-transaction rolls back ---
#[test]
fn mp_test6_forced_termination_rolls_back() {
    let dir = temp_dir("t6");
    let db = dir.join("anchor.sqlite3");

    let mut half = WorkerSpec::new(&dir, "t6-half", db.clone());
    half.root_id = "root-t6".to_string();
    half.scope_id = "scope-t6".to_string();
    half.key_id = "key-t6".to_string();
    half.hold_lock = true;

    let mut child = half.spawn();
    assert!(
        wait_for_file(&half.ready, Duration::from_secs(30)),
        "half ready"
    );
    // Forcefully terminate the child while its uncommitted transaction is open.
    child.kill().expect("kill child");
    let _ = child.wait().expect("wait killed child");

    // Restart: DB opens cleanly and the half-written anchor row is gone.
    let store = SqliteAnchorStore::open(&db).expect("reopen after kill");
    let scope =
        p2_5_1_c1_resource_edge_root_trust::identity::ResourceScopeId::new("scope-half-root-t6")
            .expect("scope");
    assert!(
        store
            .current_scope(&scope)
            .expect("load after kill")
            .is_none(),
        "uncommitted anchor row must not survive forced termination"
    );
    // High-water mark row remains readable and the DB is usable.
    let _ = store
        .observed_time_high_water_mark()
        .expect("clock readable");
    // A fresh valid write still succeeds.
    let mut fresh = WorkerSpec::new(&dir, "t6-fresh", db.clone());
    fresh.root_id = "root-t6-fresh".to_string();
    fresh.scope_id = "scope-t6-fresh".to_string();
    fresh.key_id = "key-t6-fresh".to_string();
    fresh.epoch = 1;
    assert_ok(&run_one(&fresh), "t6 fresh write after restart");
}

// --- Test 7: identical concurrent requests are idempotent, not conflicts ---
#[test]
fn mp_test7_identical_concurrent_requests_are_idempotent() {
    let dir = temp_dir("t7");
    let db = dir.join("anchor.sqlite3");
    let mut a = WorkerSpec::new(&dir, "t7-a", db.clone());
    a.root_id = "root-t7".to_string();
    a.scope_id = "scope-t7".to_string();
    a.key_id = "key-t7".to_string();
    a.epoch = 7;
    let mut b = WorkerSpec::new(&dir, "t7-b", db.clone());
    b.root_id = a.root_id.clone();
    b.scope_id = a.scope_id.clone();
    b.key_id = a.key_id.clone();
    b.epoch = a.epoch;
    b.resource_root = a.resource_root;
    b.seed = a.seed;

    let (out_a, out_b) = run_pair(&a, &b);
    // Both succeed: either both Insert/Idempotent, or one loses the CAS race.
    assert!(
        out_a == WorkerOutcome::Ok
            || matches!(&out_a, WorkerOutcome::Error(d) if d.contains("ConcurrentAnchorUpdate")),
        "t7 worker A: {out_a:?}"
    );
    assert!(
        out_b == WorkerOutcome::Ok
            || matches!(&out_b, WorkerOutcome::Error(d) if d.contains("ConcurrentAnchorUpdate")),
        "t7 worker B: {out_b:?}"
    );
    // At least one committed; the idempotent path never reports a content conflict.
    assert!(!matches!(&out_a, WorkerOutcome::Error(d) if d.contains("SameVersionContentConflict")));
    assert!(!matches!(&out_b, WorkerOutcome::Error(d) if d.contains("SameVersionContentConflict")));
    let store = SqliteAnchorStore::open(&db).expect("open");
    let scope = p2_5_1_c1_resource_edge_root_trust::identity::ResourceScopeId::new("scope-t7")
        .expect("scope");
    assert!(store.current_scope(&scope).expect("load").is_some());
}

// --- Test 8: different config generations must not share Anchor Store state ---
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

    let mut m2 = WorkerSpec::new(&dir, "t8-m2", db.clone());
    m2.root_id = "root-t8".to_string();
    m2.scope_id = "scope-t8".to_string();
    m2.key_id = "key-t8".to_string();
    m2.open_mode = "manifest".to_string();
    m2.fingerprint = "b".repeat(64); // different manifest fingerprint
    m2.generation = "gen-m2".to_string();
    assert_error(
        &run_one(&m2),
        "ConfigBindingMismatch",
        "t8 m2 must fail closed against m1 DB",
    );
}

// --- Test 9: same versions, different content fingerprint is rejected ---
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
    conflict.root_id = "root-t9".to_string();
    conflict.scope_id = "scope-t9".to_string();
    conflict.key_id = "key-t9".to_string();
    conflict.epoch = 9;
    conflict.resource_root = 20; // different content -> different fingerprint

    assert_ok(&run_one(&first), "t9 first fingerprint");
    assert_error(
        &run_one(&conflict),
        "SameVersionContentConflict",
        "t9 same version different content",
    );
}

use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
