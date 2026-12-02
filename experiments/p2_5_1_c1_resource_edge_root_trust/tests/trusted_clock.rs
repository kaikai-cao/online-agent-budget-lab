use std::time::{SystemTime, UNIX_EPOCH};

use ark_bls12_381::Fr;
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE;
use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_c1_resource_edge_root_trust::identity::{
    RootIdentityBinding, RootIdentityBindingInput, D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
    RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
};
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::{
    PublisherKeyId, PublisherKeyRecord, PublisherKeyRegistry, PublisherKeyStatus,
};
use p2_5_1_c1_resource_edge_root_trust::record::{
    CanonicalFr, ResourceEdgeRootRecord, ResourceEdgeRootRecordInput,
};
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::TrustAdapter;
use p2_5_1_c1_resource_edge_root_trust::TrustError;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn fr_bytes(value: u64) -> [u8; 32] {
    CanonicalFr::from_fr(Fr::from(value)).to_canonical_le_bytes()
}

fn fr_from_bytes(bytes: &[u8; 32]) -> Fr {
    CanonicalFr::from_canonical_le_bytes(bytes)
        .expect("canonical fixture")
        .as_fr()
}

fn commitment() -> [u8; 32] {
    let value = resource_edge_root_commit_native(
        Fr::from(101u64),
        Fr::from(202u64),
        Fr::from(1u64),
        Fr::from(10u64),
        Fr::from(7u64),
        Fr::from(303u64),
    );
    CanonicalFr::from_fr(value).to_canonical_le_bytes()
}

fn signed_record(key: &SigningKey) -> ResourceEdgeRootRecord {
    let resource = fr_bytes(101);
    let allocation = fr_bytes(202);
    let publisher = fr_bytes(303);
    let commit = commitment();
    let unsigned = ResourceEdgeRootRecordInput {
        id: "clock-root",
        domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
        schema: 1,
        resource_edge_root_le: &resource,
        allocation_state_commit_le: &allocation,
        mapping_version: "1",
        map_epoch: "10",
        ledger_state_version: "7",
        publisher_commitment_le: &publisher,
        publisher_key_id: "publisher-key",
        root_commitment_le: &commit,
        signature: &[0u8; 64],
    };
    let message = unsigned
        .canonical_signature_message()
        .expect("record message");
    let signature = key.sign(&message).to_bytes();
    let signed = ResourceEdgeRootRecordInput {
        signature: &signature,
        ..unsigned
    };
    ResourceEdgeRootRecord::from_input(&signed).expect("signed record")
}

fn signed_binding(key: &SigningKey) -> RootIdentityBinding {
    let publisher = fr_bytes(303);
    let unsigned = RootIdentityBindingInput {
        root_id: "clock-root",
        resource_scope_id: "clock-scope",
        publisher_key_id: "publisher-key",
        publisher_commitment_le: &publisher,
        domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
        signature: &[0u8; 64],
    };
    let message = unsigned
        .canonical_signature_message()
        .expect("binding message");
    let signature = key.sign(&message).to_bytes();
    let signed = RootIdentityBindingInput {
        signature: &signature,
        ..unsigned
    };
    RootIdentityBinding::from_input(&signed).expect("signed binding")
}

fn registry(
    key: &SigningKey,
    status: PublisherKeyStatus,
    valid_from: u64,
    valid_until: u64,
) -> PublisherKeyRegistry {
    let record = PublisherKeyRecord::new(
        PublisherKeyId::new("publisher-key").expect("key id"),
        CanonicalFr::from_fr(fr_from_bytes(&fr_bytes(303))),
        *key.verifying_key().as_bytes(),
        status,
        valid_from,
        valid_until,
    )
    .expect("registry key");
    PublisherKeyRegistry::new(vec![record])
}

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = now_unix() as u128 * 1_000_000_000
        + SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos() as u128;
    std::env::temp_dir().join(format!(
        "p2-5-1-c1-r1-clock-{label}-{}-{nanos}.sqlite",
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
fn not_yet_valid_key_is_rejected_by_service_clock() {
    let key = SigningKey::from_bytes(&[0x51; 32]);
    let record = signed_record(&key);
    let binding = signed_binding(&key);
    let now = now_unix();
    let registry = registry(&key, PublisherKeyStatus::Active, now + 3_600, now + 7_200);
    let store = SqliteAnchorStore::open(temp_db_path("not-yet-valid")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::PublisherKeyNotYetValid
    );
}

#[test]
fn expired_key_is_rejected_by_service_clock() {
    let key = SigningKey::from_bytes(&[0x52; 32]);
    let record = signed_record(&key);
    let binding = signed_binding(&key);
    let now = now_unix();
    let registry = registry(&key, PublisherKeyStatus::Active, now - 7_200, now - 3_600);
    let store = SqliteAnchorStore::open(temp_db_path("expired")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::PublisherKeyExpired
    );
}

#[test]
fn legacy_root_id_anchor_rows_fail_closed() {
    let db = temp_db_path("legacy-anchor");
    {
        let connection = rusqlite::Connection::open(&db).expect("legacy db");
        connection
            .execute_batch(
                "CREATE TABLE resource_edge_root_anchor (
                    root_id TEXT PRIMARY KEY,
                    map_epoch TEXT NOT NULL,
                    mapping_version TEXT NOT NULL,
                    ledger_state_version TEXT NOT NULL,
                    content_fingerprint BLOB NOT NULL
                 );
                 INSERT INTO resource_edge_root_anchor VALUES
                    ('old-root', '1', '1', '1', X'00');",
            )
            .expect("legacy row");
    }
    let error = match SqliteAnchorStore::open(&db) {
        Ok(_) => panic!("legacy RootId-keyed rows must fail closed"),
        Err(error) => error,
    };
    assert_eq!(error, TrustError::LegacyAnchorRequiresMigration);
}
