use agent_iam_zkp_iam_integration::nullifier_store::{
    ConsumeDecision, ConsumeRequest, NullifierStore,
};
use std::sync::{Arc, Barrier};
use std::thread;

fn temp_db(name: &str) -> (std::path::PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(format!("{name}.sqlite3"));
    (path, dir)
}

#[test]
fn same_nullifier_different_operation_is_rejected() {
    let (db, _dir) = temp_db("replay-op");
    let store = NullifierStore::init(&db).unwrap();
    assert_eq!(store.consume(&ConsumeRequest {
        nullifier: "n", operation_id: "op-A", binding_digest: "bind-A",
        approval_id: "appr-1", created_at: 1,
    }).unwrap(), ConsumeDecision::AcceptFirst);
    assert_eq!(store.consume(&ConsumeRequest {
        nullifier: "n", operation_id: "op-B", binding_digest: "bind-B",
        approval_id: "appr-1", created_at: 2,
    }).unwrap(), ConsumeDecision::RejectOperationMismatch);
}

#[test]
fn concurrent_two_operations_cannot_both_consume_one_nullifier() {
    let (db, _dir) = temp_db("concurrent-diff");
    let store = Arc::new(NullifierStore::init(&db).unwrap());
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for (op, bind) in [("op-A", "bind-A"), ("op-B", "bind-B")] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            store.consume(&ConsumeRequest {
                nullifier: "n-race", operation_id: op, binding_digest: bind,
                approval_id: "appr-1", created_at: 1,
            }).unwrap()
        }));
    }
    let decisions: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let accepted = decisions.iter().filter(|d| d.accepted()).count();
    let rejected = decisions.iter().filter(|d| !d.accepted()).count();
    assert_eq!(accepted, 1, "exactly one operation must consume the nullifier");
    assert_eq!(rejected, 1, "the competing operation must be rejected");
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn same_request_retry_vs_different_request_race_is_serialized() {
    let (db, _dir) = temp_db("retry-race");
    let store = Arc::new(NullifierStore::init(&db).unwrap());
    let barrier = Arc::new(Barrier::new(2));
    let cases = [
        ("retry", "op-A", "bind-A"),
        ("different", "op-B", "bind-B"),
    ];
    let mut handles = Vec::new();
    for (_, op, bind) in cases {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            store.consume(&ConsumeRequest {
                nullifier: "n-race2", operation_id: op, binding_digest: bind,
                approval_id: "appr-1", created_at: 1,
            }).unwrap()
        }));
    }
    let decisions: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(decisions.iter().filter(|d| d.accepted()).count(), 1);
    assert!(decisions.contains(&ConsumeDecision::RejectOperationMismatch));
}
