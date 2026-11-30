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
fn same_instance_recovery_is_allowed() {
    let (db, _dir) = temp_db("recovery");
    let store = NullifierStore::init(&db).unwrap();
    let req = ConsumeRequest {
        nullifier: "0xabc", operation_id: "op-1",
        binding_digest: "bind-1", approval_id: "appr-1", created_at: 1,
    };
    assert_eq!(store.consume(&req).unwrap(), ConsumeDecision::AcceptFirst);
    assert_eq!(store.consume(&req).unwrap(), ConsumeDecision::RecoveryAllowed);
    let row = store.get("0xabc").unwrap().unwrap();
    assert_eq!(row.status, "CONSUMED");
    assert_eq!(row.consume_count, 2);
    assert_eq!(store.count().unwrap(), 1);
}

#[test]
fn same_nullifier_different_binding_is_rejected() {
    let (db, _dir) = temp_db("binding");
    let store = NullifierStore::init(&db).unwrap();
    store.consume(&ConsumeRequest {
        nullifier: "n", operation_id: "op-1", binding_digest: "bind-1",
        approval_id: "appr-1", created_at: 1,
    }).unwrap();
    let decision = store.consume(&ConsumeRequest {
        nullifier: "n", operation_id: "op-1", binding_digest: "bind-2",
        approval_id: "appr-1", created_at: 2,
    }).unwrap();
    assert_eq!(decision, ConsumeDecision::RejectBindingMismatch);
}

#[test]
fn concurrent_same_operation_recovery_all_allowed() {
    let (db, _dir) = temp_db("concurrent-same");
    let store = Arc::new(NullifierStore::init(&db).unwrap());
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            store.consume(&ConsumeRequest {
                nullifier: "n-same", operation_id: "op-1", binding_digest: "bind-1",
                approval_id: "appr-1", created_at: 1,
            }).unwrap()
        }));
    }
    let decisions: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(decisions.iter().all(|d| d.accepted()));
    assert_eq!(store.get("n-same").unwrap().unwrap().consume_count, 8);
}
