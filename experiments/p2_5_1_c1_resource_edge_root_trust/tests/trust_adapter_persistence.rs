use std::time::{SystemTime, UNIX_EPOCH};

use ark_bls12_381::Fr;
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE;
use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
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
    let trust_registry = registry(&key);
    let root_id = RootId::new("concurrent-root").expect("valid root id");
    let scope = ResourceScopeId::new("concurrent-scope").expect("scope");
    let db = temp_db_path("concurrency");
    let initial = signed_record(root_id.as_str(), fr_bytes(202), 10, 1, 7, &key);
    let binding = signed_binding(root_id.as_str(), scope.as_str(), &key);

    // Initial state is committed through the real trust adapter, never through
    // a public storage writer.
    {
        let store = SqliteAnchorStore::open(&db).expect("initial store");
        TrustAdapter::new(&trust_registry, &store)
            .verify_root_record(&initial, &binding)
            .expect("initial commit through TrustAdapter");
    }

    let first = signed_record(root_id.as_str(), fr_bytes(303), 11, 1, 7, &key);
    let second = signed_record(root_id.as_str(), fr_bytes(404), 11, 1, 7, &key);
    let first_fingerprint = first.content_fingerprint().to_vec();
    let second_fingerprint = second.content_fingerprint().to_vec();

    // Open connections before spawning so the test targets concurrent
    // verification/anchor commits, not concurrent schema initialization.
    let store_one = SqliteAnchorStore::open(&db).expect("store one");
    let store_two = SqliteAnchorStore::open(&db).expect("store two");
    let key_one = key.clone();
    let key_two = key.clone();
    let binding_one = binding.clone();
    let binding_two = binding.clone();
    let handle_one = std::thread::spawn(move || {
        let registry = registry(&key_one);
        TrustAdapter::new(&registry, &store_one)
            .verify_root_record(&first, &binding_one)
            .map(|_| ())
    });
    let handle_two = std::thread::spawn(move || {
        let registry = registry(&key_two);
        TrustAdapter::new(&registry, &store_two)
            .verify_root_record(&second, &binding_two)
            .map(|_| ())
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
        current.content_fingerprint() == first_fingerprint
            || current.content_fingerprint() == second_fingerprint
    );
}

#[test]
fn unverified_binding_cannot_mutate_persistent_anchor() {
    let key = SigningKey::from_bytes(&[0x23; 32]);
    let wrong_key = SigningKey::from_bytes(&[0x24; 32]);
    let registry = registry(&key);
    let root_id = RootId::new("unverified-root").expect("valid root id");
    let scope = "unverified-scope";
    let db = temp_db_path("unverified-binding");
    let record = signed_record(root_id.as_str(), fr_bytes(202), 10, 1, 7, &key);
    // from_input parses and encodes the object but does not authenticate it.
    let binding = signed_binding(root_id.as_str(), scope, &wrong_key);

    let store = SqliteAnchorStore::open(&db).expect("store");
    let error = TrustAdapter::new(&registry, &store)
        .verify_root_record(&record, &binding)
        .expect_err("unverified binding must not produce a VerifiedRootRecord");
    assert_eq!(error, TrustError::InvalidSignature);

    assert_eq!(
        store.identity_scope(&root_id).expect("identity lookup"),
        None,
        "failed verification must not write the identity map"
    );
    assert_eq!(
        store
            .current_scope(&ResourceScopeId::new(scope).expect("scope"))
            .expect("anchor lookup"),
        None,
        "failed verification must not write the freshness anchor"
    );
}

#[test]
fn root_id_binding_mismatch_cannot_mutate_persistent_anchor() {
    let key = SigningKey::from_bytes(&[0x25; 32]);
    let registry = registry(&key);
    let root_id = RootId::new("target-root").expect("valid root id");
    let other_root = RootId::new("other-root").expect("valid other root id");
    let target_scope = "target-scope";
    let other_scope = "other-scope";
    let db = temp_db_path("root-id-mismatch");
    let record = signed_record(root_id.as_str(), fr_bytes(202), 10, 1, 7, &key);
    // The binding is correctly signed, but for a different RootId.
    let binding = signed_binding(other_root.as_str(), other_scope, &key);

    let store = SqliteAnchorStore::open(&db).expect("store");
    let error = TrustAdapter::new(&registry, &store)
        .verify_root_record(&record, &binding)
        .expect_err("mismatched RootId must not produce a VerifiedRootRecord");
    assert_eq!(error, TrustError::RootIdentityBindingMismatch);

    for root in [&root_id, &other_root] {
        assert_eq!(
            store.identity_scope(root).expect("identity lookup"),
            None,
            "failed verification must not write any identity mapping"
        );
    }
    for scope in [target_scope, other_scope] {
        assert_eq!(
            store
                .current_scope(&ResourceScopeId::new(scope).expect("scope"))
                .expect("anchor lookup"),
            None,
            "failed verification must not write any freshness anchor"
        );
    }
}
