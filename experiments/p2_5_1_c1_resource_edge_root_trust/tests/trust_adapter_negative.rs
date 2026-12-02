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
    parse_canonical_u64, CanonicalFr, ResourceEdgeRootRecord, ResourceEdgeRootRecordInput, RootId,
    RootRecordDirectory,
};
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::{TrustAdapter, VerifiedRootRecord};
use p2_5_1_c1_resource_edge_root_trust::TrustError;

#[derive(Clone)]
struct RecordSpec {
    id: String,
    resource_root: [u8; 32],
    allocation: [u8; 32],
    publisher: [u8; 32],
    mapping_version: u64,
    map_epoch: u64,
    ledger_state_version: u64,
    key_id: String,
    domain: Vec<u8>,
    schema: u32,
    root_commitment: [u8; 32],
}

fn fr_bytes(value: u64) -> [u8; 32] {
    CanonicalFr::from_fr(Fr::from(value)).to_canonical_le_bytes()
}

fn valid_spec() -> RecordSpec {
    with_commitment(RecordSpec {
        id: "root-negative".to_string(),
        resource_root: fr_bytes(101),
        allocation: fr_bytes(202),
        publisher: fr_bytes(303),
        mapping_version: 1,
        map_epoch: 10,
        ledger_state_version: 7,
        key_id: "publisher-key".to_string(),
        domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE.to_vec(),
        schema: 1,
        root_commitment: [0u8; 32],
    })
}

fn fr_from_bytes(bytes: &[u8; 32]) -> Fr {
    CanonicalFr::from_canonical_le_bytes(bytes)
        .expect("fixture bytes must be canonical")
        .as_fr()
}

fn root_commitment(spec: &RecordSpec) -> [u8; 32] {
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

fn with_commitment(mut spec: RecordSpec) -> RecordSpec {
    spec.root_commitment = root_commitment(&spec);
    spec
}

fn input_from_spec<'a>(
    spec: &'a RecordSpec,
    signature: &'a [u8],
    mapping_version: &'a str,
    map_epoch: &'a str,
    ledger_state_version: &'a str,
) -> ResourceEdgeRootRecordInput<'a> {
    ResourceEdgeRootRecordInput {
        id: &spec.id,
        domain: &spec.domain,
        schema: spec.schema,
        resource_edge_root_le: &spec.resource_root,
        allocation_state_commit_le: &spec.allocation,
        mapping_version,
        map_epoch,
        ledger_state_version,
        publisher_commitment_le: &spec.publisher,
        publisher_key_id: &spec.key_id,
        root_commitment_le: &spec.root_commitment,
        signature,
    }
}

fn record_with_signature(
    spec: &RecordSpec,
    signature: &[u8],
) -> Result<ResourceEdgeRootRecord, TrustError> {
    let mapping_version = spec.mapping_version.to_string();
    let map_epoch = spec.map_epoch.to_string();
    let ledger_state_version = spec.ledger_state_version.to_string();
    let input = input_from_spec(
        spec,
        signature,
        &mapping_version,
        &map_epoch,
        &ledger_state_version,
    );
    ResourceEdgeRootRecord::from_input(&input)
}

fn signed_record(spec: &RecordSpec, key: &SigningKey) -> ResourceEdgeRootRecord {
    let mapping_version = spec.mapping_version.to_string();
    let map_epoch = spec.map_epoch.to_string();
    let ledger_state_version = spec.ledger_state_version.to_string();
    let unsigned = input_from_spec(
        spec,
        &[0u8; 64],
        &mapping_version,
        &map_epoch,
        &ledger_state_version,
    );
    let message = unsigned
        .canonical_signature_message()
        .expect("canonical message");
    let signature = key.sign(&message).to_bytes();
    record_with_signature(spec, &signature).expect("signed record")
}

fn registry_with(
    spec: &RecordSpec,
    key: &SigningKey,
    status: PublisherKeyStatus,
    valid_from: u64,
    valid_until: u64,
) -> PublisherKeyRegistry {
    let record = PublisherKeyRecord::new(
        PublisherKeyId::new(spec.key_id.clone()).expect("valid key id"),
        CanonicalFr::from_fr(fr_from_bytes(&spec.publisher)),
        *key.verifying_key().as_bytes(),
        status,
        valid_from,
        valid_until,
    )
    .expect("registry record");
    PublisherKeyRegistry::new(vec![record])
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn signed_binding(
    spec: &RecordSpec,
    resource_scope_id: &str,
    key: &SigningKey,
) -> RootIdentityBinding {
    let unsigned = RootIdentityBindingInput {
        root_id: &spec.id,
        resource_scope_id,
        publisher_key_id: &spec.key_id,
        publisher_commitment_le: &spec.publisher,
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

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "p2-5-1-c1-negative-{label}-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn verify(
    record: &ResourceEdgeRootRecord,
    binding: &RootIdentityBinding,
    registry: &PublisherKeyRegistry,
    store: &SqliteAnchorStore,
) -> Result<VerifiedRootRecord, TrustError> {
    TrustAdapter::new(registry, store).verify_root_record(record, binding)
}

#[test]
fn wrong_signature_is_rejected() {
    let spec = valid_spec();
    let honest = SigningKey::from_bytes(&[0x01; 32]);
    let attacker = SigningKey::from_bytes(&[0x02; 32]);
    let record = signed_record(&spec, &attacker);
    let binding = signed_binding(&spec, "scope-negative", &honest);
    let registry = registry_with(&spec, &honest, PublisherKeyStatus::Active, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("wrong-signature")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::InvalidSignature
    );
}

#[test]
fn modifying_signed_field_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x03; 32]);
    let record = signed_record(&spec, &key);
    let signature = record.signature().to_bytes();
    let mut mutated = spec.clone();
    mutated.allocation = fr_bytes(999);
    mutated = with_commitment(mutated);
    let mutated_record = record_with_signature(&mutated, &signature).expect("canonical mutated");
    let binding = signed_binding(&spec, "scope-negative", &key);
    let registry = registry_with(&spec, &key, PublisherKeyStatus::Active, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("modified-field")).expect("store");
    assert_eq!(
        verify(&mutated_record, &binding, &registry, &store).unwrap_err(),
        TrustError::InvalidSignature
    );
}

#[test]
fn unknown_publisher_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x04; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, "scope-negative", &key);
    let mut registry_spec = spec.clone();
    registry_spec.key_id = "untrusted-key".to_string();
    let registry = registry_with(
        &registry_spec,
        &key,
        PublisherKeyStatus::Active,
        0,
        u64::MAX,
    );
    let store = SqliteAnchorStore::open(temp_db_path("unknown-publisher")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::UnknownPublisher
    );
}

#[test]
fn revoked_key_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x05; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, "scope-negative", &key);
    let registry = registry_with(&spec, &key, PublisherKeyStatus::Revoked, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("revoked")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::RevokedPublisherKey
    );
}

#[test]
fn not_yet_valid_key_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x06; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, "scope-negative", &key);
    let now = now_unix();
    let registry = registry_with(
        &spec,
        &key,
        PublisherKeyStatus::Active,
        now + 3_600,
        now + 7_200,
    );
    let store = SqliteAnchorStore::open(temp_db_path("not-yet-valid")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::PublisherKeyNotYetValid
    );
}

#[test]
fn expired_key_is_rejected() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x07; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, "scope-negative", &key);
    let now = now_unix();
    let registry = registry_with(
        &spec,
        &key,
        PublisherKeyStatus::Active,
        now - 7_200,
        now - 3_600,
    );
    let store = SqliteAnchorStore::open(temp_db_path("expired")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::PublisherKeyExpired
    );
}

#[test]
fn wrong_domain_is_rejected_before_verification() {
    let spec = valid_spec();
    let mut bad = spec.clone();
    bad.domain = b"WRONG_DOMAIN".to_vec();
    bad = with_commitment(bad);
    assert_eq!(
        record_with_signature(&bad, &[0u8; 64]).unwrap_err(),
        TrustError::InvalidDomain
    );
}

#[test]
fn wrong_schema_is_rejected_before_verification() {
    let spec = valid_spec();
    let mut bad = spec.clone();
    bad.schema = 2;
    bad = with_commitment(bad);
    assert_eq!(
        record_with_signature(&bad, &[0u8; 64]).unwrap_err(),
        TrustError::InvalidSchema
    );
}

#[test]
fn non_canonical_fr_encoding_is_rejected() {
    let error = CanonicalFr::from_canonical_le_bytes(&[0xff; 32]).unwrap_err();
    assert_eq!(error, TrustError::InvalidFrEncoding("field"));
}

#[test]
fn u64_overflow_and_noncanonical_decimal_are_rejected() {
    assert_eq!(
        parse_canonical_u64("18446744073709551616", "map_epoch").unwrap_err(),
        TrustError::InvalidU64Encoding("map_epoch")
    );
    assert_eq!(
        parse_canonical_u64("01", "map_epoch").unwrap_err(),
        TrustError::InvalidU64Encoding("map_epoch")
    );
    assert_eq!(
        parse_canonical_u64("18446744073709551615", "map_epoch"),
        Ok(u64::MAX)
    );
}

#[test]
fn stale_map_epoch_is_rejected_after_reopen() {
    let key = SigningKey::from_bytes(&[0x0a; 32]);
    let mut old = valid_spec();
    old.map_epoch = 8;
    old = with_commitment(old);
    let mut new = old.clone();
    new.map_epoch = 9;
    new = with_commitment(new);
    let old_record = signed_record(&old, &key);
    let new_record = signed_record(&new, &key);
    let binding = signed_binding(&new, "scope-negative", &key);
    let registry = registry_with(&new, &key, PublisherKeyStatus::Active, 0, u64::MAX);
    let db = temp_db_path("stale-epoch");
    {
        let store = SqliteAnchorStore::open(&db).expect("store");
        assert_eq!(
            verify(&new_record, &binding, &registry, &store)
                .unwrap()
                .map_epoch(),
            9
        );
    }
    let store = SqliteAnchorStore::open(&db).expect("reopened store");
    assert_eq!(
        verify(&old_record, &binding, &registry, &store).unwrap_err(),
        TrustError::StaleMapEpoch
    );
}

#[test]
fn mapping_version_rollback_is_rejected() {
    let key = SigningKey::from_bytes(&[0x0b; 32]);
    let mut old = valid_spec();
    old.mapping_version = 2;
    old = with_commitment(old);
    let mut new = old.clone();
    new.mapping_version = 3;
    new = with_commitment(new);
    let old_record = signed_record(&old, &key);
    let new_record = signed_record(&new, &key);
    let binding = signed_binding(&new, "scope-negative", &key);
    let registry = registry_with(&new, &key, PublisherKeyStatus::Active, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("mapping-rollback")).expect("store");
    verify(&new_record, &binding, &registry, &store).expect("new version first");
    assert_eq!(
        verify(&old_record, &binding, &registry, &store).unwrap_err(),
        TrustError::MappingVersionRollback
    );
}

#[test]
fn ledger_state_version_rollback_is_rejected() {
    let key = SigningKey::from_bytes(&[0x0c; 32]);
    let mut old = valid_spec();
    old.ledger_state_version = 6;
    old = with_commitment(old);
    let mut new = old.clone();
    new.ledger_state_version = 7;
    new = with_commitment(new);
    let old_record = signed_record(&old, &key);
    let new_record = signed_record(&new, &key);
    let binding = signed_binding(&new, "scope-negative", &key);
    let registry = registry_with(&new, &key, PublisherKeyStatus::Active, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("ledger-rollback")).expect("store");
    verify(&new_record, &binding, &registry, &store).expect("new version first");
    assert_eq!(
        verify(&old_record, &binding, &registry, &store).unwrap_err(),
        TrustError::LedgerStateVersionRollback
    );
}

#[test]
fn same_version_different_content_is_rejected() {
    let key = SigningKey::from_bytes(&[0x0d; 32]);
    let spec = valid_spec();
    let first_record = signed_record(&spec, &key);
    let mut changed = spec.clone();
    changed.allocation = fr_bytes(404);
    changed = with_commitment(changed);
    let changed_record = signed_record(&changed, &key);
    let binding = signed_binding(&spec, "scope-negative", &key);
    let registry = registry_with(&spec, &key, PublisherKeyStatus::Active, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("same-version-conflict")).expect("store");
    verify(&first_record, &binding, &registry, &store).expect("first content");
    assert_eq!(
        verify(&changed_record, &binding, &registry, &store).unwrap_err(),
        TrustError::SameVersionContentConflict
    );
}

#[test]
fn unknown_root_id_is_rejected() {
    let directory = RootRecordDirectory::new();
    let missing = RootId::new("missing-root").expect("valid id");
    assert_eq!(
        directory.get(&missing).unwrap_err(),
        TrustError::UnknownRootId
    );
}

#[test]
fn registry_unavailable_fails_closed() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x0e; 32]);
    let record = signed_record(&spec, &key);
    let binding = signed_binding(&spec, "scope-negative", &key);
    let registry = PublisherKeyRegistry::unavailable();
    let store = SqliteAnchorStore::open(temp_db_path("registry-unavailable")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::RegistryUnavailable
    );
}

#[test]
fn persistence_failure_fails_closed() {
    let spec = valid_spec();
    let key = SigningKey::from_bytes(&[0x0f; 32]);
    let record = signed_record(&spec, &key);
    let registry = registry_with(&spec, &key, PublisherKeyStatus::Active, 0, u64::MAX);
    let missing_parent = std::env::temp_dir().join(format!(
        "p2-5-1-c1-missing-dir-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let db_path = missing_parent.join("anchor.sqlite");
    let open_error = match SqliteAnchorStore::open(&db_path) {
        Ok(_) => panic!("missing parent directory must fail closed"),
        Err(error) => error,
    };
    assert_eq!(open_error, TrustError::AnchorStoreUnavailable);
    // A registry lookup succeeds independently; the failures are not conflated.
    assert!(registry
        .lookup(
            &PublisherKeyId::new(spec.key_id).expect("key id"),
            now_unix()
        )
        .is_ok());
    let _ = record;
}

#[test]
fn record_supplied_public_key_cannot_establish_trust() {
    // The record type intentionally has no public-key field. An out-of-band
    // claimed key signed by an attacker is ignored; only the registry key is
    // used, so verification still fails.
    let spec = valid_spec();
    let honest = SigningKey::from_bytes(&[0x10; 32]);
    let attacker = SigningKey::from_bytes(&[0x11; 32]);
    let record = signed_record(&spec, &attacker);
    let binding = signed_binding(&spec, "scope-negative", &honest);
    let claimed_public_key = attacker.verifying_key().to_bytes();
    assert_ne!(claimed_public_key, honest.verifying_key().to_bytes());
    let registry = registry_with(&spec, &honest, PublisherKeyStatus::Active, 0, u64::MAX);
    let store = SqliteAnchorStore::open(temp_db_path("claimed-key")).expect("store");
    assert_eq!(
        verify(&record, &binding, &registry, &store).unwrap_err(),
        TrustError::InvalidSignature
    );
}
