use std::time::{SystemTime, UNIX_EPOCH};

use ark_bls12_381::Fr;
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE;
use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_c1_resource_edge_root_trust::freshness::FreshnessState;
use p2_5_1_c1_resource_edge_root_trust::identity::{
    ResourceScopeId, RootIdentityBinding, RootIdentityBindingDirectory, RootIdentityBindingInput,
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

#[derive(Clone)]
struct Spec {
    id: String,
    scope: String,
    resource_root: [u8; 32],
    allocation: [u8; 32],
    publisher: [u8; 32],
    mapping_version: u64,
    map_epoch: u64,
    ledger_state_version: u64,
    key_id: String,
}

fn fr_bytes(value: u64) -> [u8; 32] {
    CanonicalFr::from_fr(Fr::from(value)).to_canonical_le_bytes()
}

fn fr_from_bytes(bytes: &[u8; 32]) -> Fr {
    CanonicalFr::from_canonical_le_bytes(bytes)
        .expect("canonical fixture")
        .as_fr()
}

fn valid_spec() -> Spec {
    Spec {
        id: "root-a".to_string(),
        scope: "scope-a".to_string(),
        resource_root: fr_bytes(101),
        allocation: fr_bytes(202),
        publisher: fr_bytes(303),
        mapping_version: 1,
        map_epoch: 10,
        ledger_state_version: 7,
        key_id: "publisher-key".to_string(),
    }
}

fn commitment(spec: &Spec) -> [u8; 32] {
    let value = resource_edge_root_commit_native(
        fr_from_bytes(&spec.resource_root),
        fr_from_bytes(&spec.allocation),
        Fr::from(spec.mapping_version),
        Fr::from(spec.map_epoch),
        Fr::from(spec.ledger_state_version),
        fr_from_bytes(&spec.publisher),
    );
    CanonicalFr::from_fr(value).to_canonical_le_bytes()
}

fn signed_record(spec: &Spec, key: &SigningKey) -> ResourceEdgeRootRecord {
    let mapping_version = spec.mapping_version.to_string();
    let map_epoch = spec.map_epoch.to_string();
    let ledger_state_version = spec.ledger_state_version.to_string();
    let commitment = commitment(spec);
    let unsigned = ResourceEdgeRootRecordInput {
        id: &spec.id,
        domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
        schema: 1,
        resource_edge_root_le: &spec.resource_root,
        allocation_state_commit_le: &spec.allocation,
        mapping_version: &mapping_version,
        map_epoch: &map_epoch,
        ledger_state_version: &ledger_state_version,
        publisher_commitment_le: &spec.publisher,
        publisher_key_id: &spec.key_id,
        root_commitment_le: &commitment,
        signature: &[0u8; 64],
    };
    let message = unsigned
        .canonical_signature_message()
        .expect("record canonical message");
    let signature = key.sign(&message).to_bytes();
    let signed = ResourceEdgeRootRecordInput {
        signature: &signature,
        ..unsigned
    };
    ResourceEdgeRootRecord::from_input(&signed).expect("signed record")
}

fn binding_input<'a>(
    root_id: &'a str,
    scope: &'a str,
    key_id: &'a str,
    publisher: &'a [u8; 32],
    signature: &'a [u8],
) -> RootIdentityBindingInput<'a> {
    RootIdentityBindingInput {
        root_id,
        resource_scope_id: scope,
        publisher_key_id: key_id,
        publisher_commitment_le: publisher,
        domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
        signature,
    }
}

fn signed_binding(spec: &Spec, key: &SigningKey) -> RootIdentityBinding {
    let unsigned = binding_input(
        &spec.id,
        &spec.scope,
        &spec.key_id,
        &spec.publisher,
        &[0u8; 64],
    );
    let message = unsigned
        .canonical_signature_message()
        .expect("binding canonical message");
    let signature = key.sign(&message).to_bytes();
    let signed = binding_input(
        &spec.id,
        &spec.scope,
        &spec.key_id,
        &spec.publisher,
        &signature,
    );
    RootIdentityBinding::from_input(&signed).expect("signed binding")
}

fn rebinding_with_original_signature(
    original: &RootIdentityBinding,
    root_id: &str,
    scope: &str,
    key_id: &str,
    publisher: &[u8; 32],
) -> RootIdentityBinding {
    let signature = original.signature().to_bytes();
    let input = binding_input(root_id, scope, key_id, publisher, &signature);
    RootIdentityBinding::from_input(&input).expect("mutated canonical binding")
}

fn registry(spec: &Spec, key: &SigningKey, status: PublisherKeyStatus) -> PublisherKeyRegistry {
    let record = PublisherKeyRecord::new(
        PublisherKeyId::new(spec.key_id.clone()).expect("key id"),
        CanonicalFr::from_fr(fr_from_bytes(&spec.publisher)),
        *key.verifying_key().as_bytes(),
        status,
        0,
        u64::MAX,
    )
    .expect("registry record");
    PublisherKeyRegistry::new(vec![record])
}

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "p2-5-1-c1-r1-identity-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn verify(
    record: &ResourceEdgeRootRecord,
    binding: &RootIdentityBinding,
    registry: &PublisherKeyRegistry,
    store: &SqliteAnchorStore,
) -> Result<(), TrustError> {
    TrustAdapter::new(registry, store)
        .verify_root_record(record, binding)
        .map(|_| ())
}

#[test]
fn correct_root_identity_binding_is_accepted() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x41; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("correct")).expect("store");

    let verified = TrustAdapter::new(&registry, &store)
        .verify_root_record(&record, &binding)
        .expect("valid binding");
    assert_eq!(verified.resource_scope_id().as_str(), spec.scope);
    assert_eq!(verified.id().as_str(), spec.id);
}

#[test]
fn root_id_mutation_without_resignature_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let record = signed_record(&spec, &key);
    let original = signed_binding(&spec, &key);
    let mutated = rebinding_with_original_signature(
        &original,
        "root-mutated",
        &spec.scope,
        &spec.key_id,
        &spec.publisher,
    );
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("root-id-mutation")).expect("store");
    assert_eq!(
        verify(&record, &mutated, &registry, &store).unwrap_err(),
        TrustError::InvalidSignature
    );
}

#[test]
fn resource_scope_id_mutation_without_resignature_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x43; 32]);
    let record = signed_record(&spec, &key);
    let original = signed_binding(&spec, &key);
    let mutated = rebinding_with_original_signature(
        &original,
        &spec.id,
        "scope-mutated",
        &spec.key_id,
        &spec.publisher,
    );
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("scope-mutation")).expect("store");
    assert_eq!(
        verify(&record, &mutated, &registry, &store).unwrap_err(),
        TrustError::InvalidSignature
    );
}

#[test]
fn publisher_key_id_mutation_without_resignature_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x44; 32]);
    let record = signed_record(&spec, &key);
    let original = signed_binding(&spec, &key);
    let mutated = rebinding_with_original_signature(
        &original,
        &spec.id,
        &spec.scope,
        "other-key",
        &spec.publisher,
    );
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("key-id-mutation")).expect("store");
    assert_eq!(
        verify(&record, &mutated, &registry, &store).unwrap_err(),
        TrustError::RootIdentityBindingMismatch
    );
}

#[test]
fn publisher_commitment_mutation_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x45; 32]);
    let record = signed_record(&spec, &key);
    let original = signed_binding(&spec, &key);
    let mutated_publisher = fr_bytes(999);
    let mutated = rebinding_with_original_signature(
        &original,
        &spec.id,
        &spec.scope,
        &spec.key_id,
        &mutated_publisher,
    );
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("publisher-mutation")).expect("store");
    assert_eq!(
        verify(&record, &mutated, &registry, &store).unwrap_err(),
        TrustError::RootIdentityBindingMismatch
    );
}

#[test]
fn unknown_binding_publisher_key_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x46; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, &key);
    let mut registry_spec = spec.clone();
    registry_spec.key_id = "not-registered".to_string();
    let registry = registry(&registry_spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("unknown-binding-key")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::UnknownPublisher
    );
}

#[test]
fn revoked_binding_publisher_key_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x47; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Revoked);
    let store = SqliteAnchorStore::open(temp_db_path("revoked-binding-key")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::RevokedPublisherKey
    );
}

#[test]
fn record_and_binding_publisher_mismatch_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x48; 32]);
    let record = signed_record(&spec, &key);
    let mut binding_spec = spec.clone();
    binding_spec.key_id = "other-publisher".to_string();
    let binding = signed_binding(&binding_spec, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("publisher-mismatch")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::RootIdentityBindingMismatch
    );
}

#[test]
fn record_and_binding_root_id_mismatch_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x49; 32]);
    let record = signed_record(&spec, &key);
    let mut binding_spec = spec.clone();
    binding_spec.id = "root-b".to_string();
    let binding = signed_binding(&binding_spec, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("root-id-mismatch")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::RootIdentityBindingMismatch
    );
}

#[test]
fn same_root_id_cannot_rebind_to_another_scope() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x4a; 32]);
    let record = signed_record(&spec, &key);
    let first = signed_binding(&spec, &key);
    let mut other_spec = spec.clone();
    other_spec.scope = "scope-b".to_string();
    let rebind = signed_binding(&other_spec, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("rebind")).expect("store");

    verify(&record, &first, &registry, &store).expect("first binding");
    assert_eq!(
        verify(&record, &rebind, &registry, &store).unwrap_err(),
        TrustError::RootIdScopeConflict
    );
    assert_eq!(
        store
            .identity_scope(&RootId::new(spec.id).expect("root"))
            .expect("identity lookup")
            .expect("exists")
            .as_str(),
        spec.scope
    );
}

#[test]
fn same_scope_new_root_id_shares_anchor() {
    let key = SigningKey::from_bytes(&[0x4b; 32]);
    let old_spec = valid_spec();
    let old_record = signed_record(&old_spec, &key);
    let old_binding = signed_binding(&old_spec, &key);

    let mut new_spec = old_spec.clone();
    new_spec.id = "root-b".to_string();
    new_spec.map_epoch = 11;
    let new_record = signed_record(&new_spec, &key);
    let new_binding = signed_binding(&new_spec, &key);

    let registry = registry(&old_spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("shared-anchor")).expect("store");
    verify(&old_record, &old_binding, &registry, &store).expect("old root");
    verify(&new_record, &new_binding, &registry, &store).expect("new root under same scope");

    let scope = ResourceScopeId::new(old_spec.scope).expect("scope");
    let anchor = store
        .current_scope(&scope)
        .expect("anchor")
        .expect("exists");
    assert_eq!(anchor.map_epoch(), 11);
    assert_eq!(
        verify(&old_record, &old_binding, &registry, &store).unwrap_err(),
        TrustError::StaleMapEpoch
    );
}

#[test]
fn old_record_with_new_root_id_cannot_bypass_rollback() {
    let key = SigningKey::from_bytes(&[0x4c; 32]);
    let old_spec = valid_spec();
    let old_record = signed_record(&old_spec, &key);
    let old_binding = signed_binding(&old_spec, &key);

    let mut replay_spec = old_spec.clone();
    replay_spec.id = "replay-new-id".to_string();
    replay_spec.map_epoch = 8;
    let replay_record = signed_record(&replay_spec, &key);
    let replay_binding = signed_binding(&replay_spec, &key);

    let mut same_version_spec = replay_spec.clone();
    same_version_spec.id = "same-version-new-id".to_string();
    same_version_spec.map_epoch = old_spec.map_epoch;
    let same_version_record = signed_record(&same_version_spec, &key);
    let same_version_binding = signed_binding(&same_version_spec, &key);

    let registry = registry(&old_spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("replay-new-id")).expect("store");
    verify(&old_record, &old_binding, &registry, &store).expect("committed anchor");

    assert_eq!(
        verify(&replay_record, &replay_binding, &registry, &store).unwrap_err(),
        TrustError::StaleMapEpoch
    );
    assert_eq!(
        verify(
            &same_version_record,
            &same_version_binding,
            &registry,
            &store
        )
        .unwrap_err(),
        TrustError::SameVersionContentConflict
    );
}

#[test]
fn same_scope_same_version_different_content_is_rejected() {
    let key = SigningKey::from_bytes(&[0x4d; 32]);
    let spec = valid_spec();
    let first_record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, &key);
    let mut changed = spec.clone();
    changed.allocation = fr_bytes(404);
    let changed_record = signed_record(&changed, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("same-version-scope")).expect("store");

    verify(&first_record, &binding, &registry, &store).expect("first content");
    assert_eq!(
        verify(&changed_record, &binding, &registry, &store).unwrap_err(),
        TrustError::SameVersionContentConflict
    );
}

#[test]
fn identity_and_anchor_update_are_atomic_on_failure() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x4e; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, &key);
    let mut conflicting = spec.clone();
    conflicting.scope = "scope-b".to_string();
    let conflicting_binding = signed_binding(&conflicting, &key);
    let registry = registry(&spec, &key, PublisherKeyStatus::Active);
    let store = SqliteAnchorStore::open(temp_db_path("atomic")).expect("store");

    verify(&record, &binding, &registry, &store).expect("first binding");
    assert_eq!(
        verify(&record, &conflicting_binding, &registry, &store).unwrap_err(),
        TrustError::RootIdScopeConflict
    );
    let scope = ResourceScopeId::new("scope-b").expect("scope b");
    assert_eq!(store.current_scope(&scope).expect("scope b anchor"), None);
}

#[test]
fn concurrent_identity_and_anchor_updates_stay_consistent() {
    let key = SigningKey::from_bytes(&[0x4f; 32]);
    let mut initial_spec = valid_spec();
    initial_spec.map_epoch = 10;
    let initial_record = signed_record(&initial_spec, &key);
    let initial_binding = signed_binding(&initial_spec, &key);

    let mut first_spec = initial_spec.clone();
    first_spec.id = "concurrent-a".to_string();
    first_spec.map_epoch = 11;
    first_spec.allocation = fr_bytes(501);
    let first_record = signed_record(&first_spec, &key);
    let first_binding = signed_binding(&first_spec, &key);

    let mut second_spec = first_spec.clone();
    second_spec.id = "concurrent-b".to_string();
    second_spec.allocation = fr_bytes(502);
    let second_record = signed_record(&second_spec, &key);
    let second_binding = signed_binding(&second_spec, &key);

    let registry = registry(&initial_spec, &key, PublisherKeyStatus::Active);
    let db = temp_db_path("concurrent-identity");
    {
        let store = SqliteAnchorStore::open(&db).expect("initial store");
        verify(&initial_record, &initial_binding, &registry, &store).expect("initial");
    }

    let first_fingerprint = FreshnessState::from_record(&first_record)
        .content_fingerprint()
        .to_vec();
    let second_fingerprint = FreshnessState::from_record(&second_record)
        .content_fingerprint()
        .to_vec();

    let db_one = db.clone();
    let registry_one = registry.clone();
    let handle_one = std::thread::spawn(move || {
        let store = SqliteAnchorStore::open(&db_one).expect("store one");
        verify(&first_record, &first_binding, &registry_one, &store)
    });
    let db_two = db.clone();
    let registry_two = registry.clone();
    let handle_two = std::thread::spawn(move || {
        let store = SqliteAnchorStore::open(&db_two).expect("store two");
        verify(&second_record, &second_binding, &registry_two, &store)
    });
    let first_result = handle_one.join().expect("thread one");
    let second_result = handle_two.join().expect("thread two");
    assert_eq!(
        usize::from(first_result.is_ok()) + usize::from(second_result.is_ok()),
        1
    );

    let store = SqliteAnchorStore::open(&db).expect("final store");
    let scope = ResourceScopeId::new(initial_spec.scope).expect("scope");
    let anchor = store
        .current_scope(&scope)
        .expect("anchor")
        .expect("exists");
    assert_eq!(anchor.map_epoch(), 11);
    let winner_fingerprint = if first_result.is_ok() {
        first_fingerprint
    } else {
        second_fingerprint
    };
    assert_eq!(anchor.content_fingerprint(), winner_fingerprint.as_slice());
}

#[test]
fn missing_identity_binding_is_rejected() {
    let directory = RootIdentityBindingDirectory::new();
    let root = RootId::new("missing-binding").expect("root id");
    assert_eq!(
        directory.get(&root).unwrap_err(),
        TrustError::UnknownRootIdentityBinding
    );
}
