//! O9 trusted Resource Root projection (I1.3-C-004-004-A1).
//!
//! This module adds the smallest controlled read-only projection on top of the
//! frozen C.1 Root Trust boundary. It deliberately does **not** implement a
//! Runtime `resource_root_commit`: there is no hash-to-field, no DST and no
//! commitment here. It only exposes the already-validated
//! `resource_edge_root` as 32 canonical little-endian bytes.
//!
//! Trust boundary (unchanged from C.1):
//! * the caller supplies only a `RootId` — never a root record, commitment,
//!   publisher key, trusted time or scope id;
//! * the record and identity binding are looked up from server-owned
//!   directories;
//! * the full `TrustAdapter` validation (registry/key status/validity,
//!   publisher commitment, identity binding, record signature, Poseidon root
//!   commitment recomputation, freshness and persistent anti-rollback) is
//!   executed by calling the existing `TrustAdapter::verify_root_record()`;
//! * only after that succeeds is the projection returned; any `TrustError`
//!   fails closed with no projection.
//!
//! This module changes no signature, freshness, identity-binding or
//! anti-rollback semantics. It exposes no constructor and no internal state.

use crate::anchor_store::SqliteAnchorStore;
use crate::identity::RootIdentityBindingDirectory;
use crate::publisher_registry::PublisherKeyRegistry;
use crate::record::{RootId, RootRecordDirectory};
use crate::verifier_adapter::TrustAdapter;
use crate::TrustError;

/// A verified Resource Root projection.
///
/// The value is the canonical 32-byte little-endian encoding of the validated
/// `resource_edge_root` field element, plus the three C.1 freshness versions
/// (`mapping_version`, `map_epoch`, `ledger_state_version`) read from the same
/// verified record. It is obtained only through [`project_resource_root_le`]
/// after the full C.1 trust chain succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedResourceRootProjection {
    root_id: RootId,
    resource_edge_root_le: [u8; 32],
    mapping_version: u64,
    map_epoch: u64,
    ledger_state_version: u64,
}

impl VerifiedResourceRootProjection {
    fn new(
        root_id: RootId,
        resource_edge_root_le: [u8; 32],
        mapping_version: u64,
        map_epoch: u64,
        ledger_state_version: u64,
    ) -> Self {
        Self {
            root_id,
            resource_edge_root_le,
            mapping_version,
            map_epoch,
            ledger_state_version,
        }
    }

    /// The server-side root identifier that was validated.
    pub fn root_id(&self) -> &RootId {
        &self.root_id
    }

    /// 32-byte canonical little-endian `CanonicalFr` encoding of the validated
    /// `resource_edge_root`.
    pub fn resource_edge_root_le(&self) -> [u8; 32] {
        self.resource_edge_root_le
    }

    /// Verified `mapping_version` from the same C.1 record.
    pub fn mapping_version(&self) -> u64 {
        self.mapping_version
    }

    /// Verified `map_epoch` from the same C.1 record.
    pub fn map_epoch(&self) -> u64 {
        self.map_epoch
    }

    /// Verified `ledger_state_version` from the same C.1 record.
    pub fn ledger_state_version(&self) -> u64 {
        self.ledger_state_version
    }
}

/// Project the verified Resource Root for `root_id` into its canonical 32-byte
/// little-endian `resource_edge_root` encoding.
///
/// All trusted components are supplied by the server (never by a caller
/// request). The full C.1 trust chain is executed; only a successful
/// verification yields a projection. This is a pure read of
/// `VerifiedRootRecord::resource_edge_root()` — no hashing, no DST and no
/// commitment is computed.
pub fn project_resource_root_le(
    root_id: &RootId,
    root_directory: &RootRecordDirectory,
    identity_directory: &RootIdentityBindingDirectory,
    publisher_registry: &PublisherKeyRegistry,
    anchor_store: &SqliteAnchorStore,
) -> Result<VerifiedResourceRootProjection, TrustError> {
    // Server-owned directories are the only source of record/binding material.
    // A caller cannot inject a root record through this entry point.
    let record = root_directory.get(root_id)?;
    let binding = identity_directory.get(root_id)?;

    // Production trust adapter: time always comes from the system clock, never
    // from a caller. `TrustAdapter::new` is the only construction path here.
    let trust_adapter = TrustAdapter::new(publisher_registry, anchor_store);
    let verified = trust_adapter.verify_root_record(record, binding)?;

    // Canonical LE bytes are produced by the frozen CanonicalFr codec, which
    // rejects non-canonical field encodings at construction time. The runtime
    // XMD/hash-to-field projection is intentionally NOT performed here.
    Ok(VerifiedResourceRootProjection::new(
        root_id.clone(),
        verified.resource_edge_root().to_canonical_le_bytes(),
        verified.mapping_version(),
        verified.map_epoch(),
        verified.ledger_state_version(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publisher_registry::{PublisherKeyId, PublisherKeyRecord, PublisherKeyStatus};
    use crate::record::{CanonicalFr, ResourceEdgeRootRecord, ResourceEdgeRootRecordInput};
    use crate::identity::{ResourceScopeId, RootIdentityBinding, RootIdentityBindingInput};
    use ark_bls12_381::Fr;
    use ed25519_dalek::{Signer, SigningKey};
    use p2_5_1_b3_3_1_auth_scope_chain::host::{
        D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE, RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA,
    };
    use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
    use crate::identity::{
        D_RESOURCE_IDENTITY_BINDING_SIGNATURE, RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Fixture {
        root_id: RootId,
        root_directory: RootRecordDirectory,
        identity_directory: RootIdentityBindingDirectory,
        registry: PublisherKeyRegistry,
        store: SqliteAnchorStore,
        db_path: std::path::PathBuf,
        expected_le: [u8; 32],
    }

    fn make_record_and_binding(
        resource_root: Fr,
        epoch: u64,
        root_id_str: &str,
    ) -> (ResourceEdgeRootRecord, RootIdentityBinding, [u8; 32]) {
        let signing_key = SigningKey::from_bytes(&[0x41; 32]);
        let key_id = "projection-key";
        let scope = "projection-scope";

        let allocation = Fr::from(2u64);
        let publisher = Fr::from(3u64);
        let commitment = resource_edge_root_commit_native(
            resource_root,
            allocation,
            Fr::from(1u64),
            Fr::from(epoch),
            Fr::from(0u64),
            publisher,
        );
        let resource_le = CanonicalFr::from_fr(resource_root).to_canonical_le_bytes();
        let allocation_le = CanonicalFr::from_fr(allocation).to_canonical_le_bytes();
        let publisher_le = CanonicalFr::from_fr(publisher).to_canonical_le_bytes();
        let commitment_le = CanonicalFr::from_fr(commitment).to_canonical_le_bytes();

        let unsigned = ResourceEdgeRootRecordInput {
            id: root_id_str,
            domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
            schema: RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA,
            resource_edge_root_le: &resource_le,
            allocation_state_commit_le: &allocation_le,
            mapping_version: "1",
            map_epoch: &epoch.to_string(),
            ledger_state_version: "0",
            publisher_commitment_le: &publisher_le,
            publisher_key_id: key_id,
            root_commitment_le: &commitment_le,
            signature: &[0u8; 64],
        };
        let msg = unsigned.canonical_signature_message().expect("record message");
        let sig = signing_key.sign(&msg).to_bytes();
        let signed = ResourceEdgeRootRecordInput { signature: &sig, ..unsigned };
        let record = ResourceEdgeRootRecord::from_input(&signed).expect("record");

        let unsigned_binding = RootIdentityBindingInput {
            root_id: root_id_str,
            resource_scope_id: scope,
            publisher_key_id: key_id,
            publisher_commitment_le: &publisher_le,
            domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
            schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
            signature: &[0u8; 64],
        };
        let bmsg = unsigned_binding.canonical_signature_message().expect("binding message");
        let bsig = signing_key.sign(&bmsg).to_bytes();
        let signed_binding = RootIdentityBindingInput { signature: &bsig, ..unsigned_binding };
        let binding = RootIdentityBinding::from_input(&signed_binding).expect("binding");

        (record, binding, resource_le)
    }

    fn make_fixture(resource_root: Fr, epoch: u64) -> Fixture {
        let root_id_str = "projection-root";
        let signing_key = SigningKey::from_bytes(&[0x41; 32]);
        let signer_hex = signing_key.verifying_key().as_bytes().to_vec();
        let key_id = "projection-key";
        let publisher = Fr::from(3u64);
        let (record, binding, resource_le) =
            make_record_and_binding(resource_root, epoch, root_id_str);

        let key = PublisherKeyRecord::new(
            PublisherKeyId::new(key_id).expect("key id"),
            CanonicalFr::from_fr(publisher),
            signer_hex.as_slice().try_into().expect("pubkey 32"),
            PublisherKeyStatus::Active,
            0,
            u64::MAX,
        )
        .expect("registry key");

        let mut root_directory = RootRecordDirectory::new();
        root_directory.insert(record).expect("insert record");
        let mut identity_directory = RootIdentityBindingDirectory::new();
        identity_directory.insert(binding).expect("insert binding");
        let registry = PublisherKeyRegistry::try_new(vec![key]).expect("registry");

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
        let db_path = std::env::temp_dir().join(format!(
            "p2-5-1-a1-projection-{}-{nanos}.sqlite",
            std::process::id()
        ));
        let store = SqliteAnchorStore::open(&db_path).expect("anchor store");

        Fixture {
            root_id: RootId::new(root_id_str).expect("root id"),
            root_directory,
            identity_directory,
            registry,
            store,
            db_path,
            expected_le: resource_le,
        }
    }

    #[test]
    fn project_success_returns_canonical_le_bytes() {
        let f = make_fixture(Fr::from(12345u64), 1);
        let out = project_resource_root_le(
            &f.root_id,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .expect("projection");
        assert_eq!(out.resource_edge_root_le(), f.expected_le);
        assert_eq!(out.root_id(), &f.root_id);
        std::fs::remove_file(&f.db_path).ok();
    }

    #[test]
    fn project_zero_and_modulus_minus_one_are_canonical() {
        for value in [Fr::from(0u64), Fr::from(1u64), -Fr::from(1u64)] {
            let f = make_fixture(value, 2);
            let out = project_resource_root_le(
                &f.root_id,
                &f.root_directory,
                &f.identity_directory,
                &f.registry,
                &f.store,
            )
            .expect("projection");
            assert_eq!(out.resource_edge_root_le(), f.expected_le);
            std::fs::remove_file(&f.db_path).ok();
        }
    }

    #[test]
    fn project_unknown_root_id_fails_closed() {
        let f = make_fixture(Fr::from(7u64), 1);
        let unknown = RootId::new("does-not-exist").expect("unknown id");
        let err = project_resource_root_le(
            &unknown,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .unwrap_err();
        assert_eq!(err, TrustError::UnknownRootId);
        std::fs::remove_file(&f.db_path).ok();
    }

    #[test]
    fn project_revoked_publisher_fails_closed() {
        let mut f = make_fixture(Fr::from(9u64), 1);
        // Revoked key: registry returns RevokedPublisherKey at verify time.
        let signing_key = SigningKey::from_bytes(&[0x41; 32]);
        let key = PublisherKeyRecord::new(
            PublisherKeyId::new("projection-key").expect("key id"),
            CanonicalFr::from_fr(Fr::from(3u64)),
            signing_key.verifying_key().as_bytes().to_vec().as_slice().try_into().expect("pubkey"),
            PublisherKeyStatus::Revoked,
            0,
            u64::MAX,
        )
        .expect("registry key");
        f.registry = PublisherKeyRegistry::try_new(vec![key]).expect("registry");
        let err = project_resource_root_le(
            &f.root_id,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .unwrap_err();
        assert_eq!(err, TrustError::RevokedPublisherKey);
        std::fs::remove_file(&f.db_path).ok();
    }

    #[test]
    fn project_same_version_repeat_is_idempotent() {
        // Re-verifying the same record at identical versions is idempotent and
        // is intentionally kept separate from the rollback test.
        let f = make_fixture(Fr::from(11u64), 5);
        project_resource_root_le(
            &f.root_id,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .expect("first projection");
        let out = project_resource_root_le(
            &f.root_id,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .expect("idempotent projection");
        assert_eq!(out.resource_edge_root_le(), f.expected_le);
        std::fs::remove_file(&f.db_path).ok();
    }

    #[test]
    fn project_freshness_rollback_fails_closed() {
        // Root A: legitimate record at map_epoch 5 commits the scope anchor.
        let mut f = make_fixture(Fr::from(11u64), 5);
        let out_a = project_resource_root_le(
            &f.root_id,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .expect("root A projection");
        assert_eq!(out_a.resource_edge_root_le(), f.expected_le);

        let scope = ResourceScopeId::new("projection-scope").expect("scope");
        let anchor_before = f
            .store
            .current_scope(&scope)
            .expect("anchor read")
            .expect("anchor row");
        assert_eq!(anchor_before.map_epoch(), 5);

        // Root B: independent RootId under the same resource_scope_id S, with
        // its own valid record signature and valid identity binding, but a
        // lower map_epoch (4). Everything except freshness is valid.
        let (record_b, binding_b, _) =
            make_record_and_binding(Fr::from(99u64), 4, "projection-root-b");
        f.root_directory.insert(record_b).expect("insert root B record");
        f.identity_directory.insert(binding_b).expect("insert root B binding");
        let root_b = RootId::new("projection-root-b").expect("root B id");

        let err = project_resource_root_le(
            &root_b,
            &f.root_directory,
            &f.identity_directory,
            &f.registry,
            &f.store,
        )
        .unwrap_err();
        assert_eq!(err, TrustError::StaleMapEpoch);

        // No projection result exists (the error carries none) and the
        // committed anchor plus identity mapping are unchanged.
        let anchor_after = f
            .store
            .current_scope(&scope)
            .expect("anchor read")
            .expect("anchor row");
        assert_eq!(anchor_after.map_epoch(), 5);
        assert_eq!(
            anchor_after.content_fingerprint(),
            anchor_before.content_fingerprint()
        );
        assert!(f
            .store
            .identity_scope(&root_b)
            .expect("identity lookup")
            .is_none());
        std::fs::remove_file(&f.db_path).ok();
    }
}
