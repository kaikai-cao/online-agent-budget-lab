use std::time::{SystemTime, UNIX_EPOCH};

use ark_bls12_381::Fr;
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE;
use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
use p2_5_1_c1_resource_edge_root_trust::anchor_store::{AnchorCommitment, SqliteAnchorStore};
use p2_5_1_c1_resource_edge_root_trust::freshness::FreshnessState;
use p2_5_1_c1_resource_edge_root_trust::identity::{
    ResourceScopeId, RootIdentityBinding, RootIdentityBindingInput,
    D_RESOURCE_IDENTITY_BINDING_SIGNATURE, RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
};
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::{
    PublisherKeyId, PublisherKeyRecord, PublisherKeyRegistry, PublisherKeyStatus,
};
use p2_5_1_c1_resource_edge_root_trust::record::{
    CanonicalFr, ResourceEdgeRootRecord, ResourceEdgeRootRecordInput, RootId,
};
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::TrustAdapter;
use p2_5_1_c1_resource_edge_root_trust::TrustError;

fn fr_bytes(value: u64) -> [u8; 32] {
    CanonicalFr::from_fr(Fr::from(value)).to_canonical_le_bytes()
}

fn fr_from_bytes(bytes: &[u8; 32]) -> Fr {
    CanonicalFr::from_canonical_le_bytes(bytes)
        .expect("canonical fixture")
        .as_fr()
}

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "p2-5-1-c1-persistence-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn signed_record(
    root_id: &str,
    allocation: [u8; 32],
    map_epoch: u64,
    mapping_version: u64,
    ledger_state_version: u64,
    key: &SigningKey,
) -> ResourceEdgeRootRecord {
    let resource_root = fr_bytes(101);
    let publisher = fr_bytes(303);
    let commitment = resource_edge_root_commit_native(
        fr_from_bytes(&resource_root),
        fr_from_bytes(&allocation),
        Fr::from(mapping_version),
        Fr::from(map_epoch),
        Fr::from(ledger_state_version),
        fr_from_bytes(&publisher),
    );
    let mapping_version_text = mapping_version.to_string();
    let map_epoch_text = map_epoch.to_string();
    let ledger_state_version_text = ledger_state_version.to_string();
    let unsigned = ResourceEdgeRootRecordInput {
        id: root_id,
        domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
        schema: 1,
        resource_edge_root_le: &resource_root,
        allocation_state_commit_le: &allocation,
        mapping_version: &mapping_version_text,
        map_epoch: &map_epoch_text,
        ledger_state_version: &ledger_state_version_text,
        publisher_commitment_le: &publisher,
        publisher_key_id: "publisher-key",
        root_commitment_le: &CanonicalFr::from_fr(commitment).to_canonical_le_bytes(),
        signature: &[0u8; 64],
    };
    let message = unsigned
        .canonical_signature_message()
        .expect("canonical message");
    let signature = key.sign(&message).to_bytes();
    let signed = ResourceEdgeRootRecordInput {
        signature: &signature,
        ..unsigned
    };
    ResourceEdgeRootRecord::from_input(&signed).expect("signed record")
}

fn registry(key: &SigningKey) -> PublisherKeyRegistry {
    let record = PublisherKeyRecord::new(
        PublisherKeyId::new("publisher-key").expect("valid key id"),
        CanonicalFr::from_fr(Fr::from(303u64)),
        *key.verifying_key().as_bytes(),
        PublisherKeyStatus::Active,
        0,
        u64::MAX,
    )
    .expect("registry record");
    PublisherKeyRegistry::new(vec![record])
}

fn signed_binding(root_id: &str, resource_scope_id: &str, key: &SigningKey) -> RootIdentityBinding {
    let publisher = fr_bytes(303);
    let unsigned = RootIdentityBindingInput {
        root_id,
        resource_scope_id,
        publisher_key_id: "publisher-key",
        publisher_commitment_le: &publisher,
        domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
        signature: &[0u8; 64],
    };
    let message = unsigned
        .canonical_signature_message()
        .expect("binding canonical message");
    let signature = key.sign(&message).to_bytes();
    let signed = RootIdentityBindingInput {
        signature: &signature,
        ..unsigned
    };
    RootIdentityBinding::from_input(&signed).expect("signed binding")
}

#[test]
fn restart_preserves_anchor_and_rejects_old_version() {
    let key = SigningKey::from_bytes(&[0x21; 32]);
    let registry = registry(&key);
    let root_id = RootId::new("persistent-root").expect("valid root id");
    let scope = "persistent-scope";
    let db = temp_db_path("restart");

    let older = signed_record(root_id.as_str(), fr_bytes(202), 8, 1, 7, &key);
    let newer = signed_record(root_id.as_str(), fr_bytes(202), 9, 1, 7, &key);
    let binding = signed_binding(root_id.as_str(), scope, &key);

    {
        let store = SqliteAnchorStore::open(&db).expect("initial store");
        let adapter = TrustAdapter::new(&registry, &store);
        assert_eq!(
            adapter
                .verify_root_record(&older, &binding)
                .unwrap()
                .map_epoch(),
            8
        );
        assert_eq!(
            adapter
                .verify_root_record(&newer, &binding)
                .unwrap()
                .map_epoch(),
            9
        );
    }

    let reopened = SqliteAnchorStore::open(&db).expect("reopened store");
    let current = reopened
        .current_scope(&ResourceScopeId::new(scope).expect("scope"))
        .expect("current anchor")
        .expect("exists");
    assert_eq!(current.map_epoch(), 9);
    let adapter = TrustAdapter::new(&registry, &reopened);
    assert_eq!(
        adapter.verify_root_record(&older, &binding).unwrap_err(),
        TrustError::StaleMapEpoch
    );
}

#[test]
fn concurrent_same_version_updates_do_not_both_succeed() {
    let key = SigningKey::from_bytes(&[0x22; 32]);
    let root_id = RootId::new("concurrent-root").expect("valid root id");
    let scope = ResourceScopeId::new("concurrent-scope").expect("scope");
    let db = temp_db_path("concurrency");
    let initial = signed_record(root_id.as_str(), fr_bytes(202), 10, 1, 7, &key);
    let binding = signed_binding(root_id.as_str(), scope.as_str(), &key);

    {
        let store = SqliteAnchorStore::open(&db).expect("initial store");
        assert_eq!(
            store
                .commit_identity(&root_id, &binding, &FreshnessState::from_record(&initial))
                .expect("initial commit"),
            AnchorCommitment::Inserted
        );
    }

    let first = signed_record(root_id.as_str(), fr_bytes(303), 11, 1, 7, &key);
    let second = signed_record(root_id.as_str(), fr_bytes(404), 11, 1, 7, &key);

    let db_one = db.clone();
    let root_one = root_id.clone();
    let binding_one = binding.clone();
    let candidate_one = FreshnessState::from_record(&first);
    let handle_one = std::thread::spawn(move || {
        let store = SqliteAnchorStore::open(&db_one).expect("store one");
        store.commit_identity(&root_one, &binding_one, &candidate_one)
    });

    let db_two = db.clone();
    let root_two = root_id.clone();
    let binding_two = binding.clone();
    let candidate_two = FreshnessState::from_record(&second);
    let handle_two = std::thread::spawn(move || {
        let store = SqliteAnchorStore::open(&db_two).expect("store two");
        store.commit_identity(&root_two, &binding_two, &candidate_two)
    });

    let result_one = handle_one.join().expect("thread one joined");
    let result_two = handle_two.join().expect("thread two joined");
    let successes = usize::from(result_one.is_ok()) + usize::from(result_two.is_ok());
    assert_eq!(
        successes, 1,
        "two conflicting updates must not both succeed"
    );

    let store = SqliteAnchorStore::open(&db).expect("final store");
    let current = store
        .current_scope(&scope)
        .expect("current")
        .expect("exists");
    assert_eq!(current.map_epoch(), 11);
    assert!(
        current.content_fingerprint() == first.content_fingerprint()
            || current.content_fingerprint() == second.content_fingerprint()
    );
}
