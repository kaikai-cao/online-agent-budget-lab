#![allow(dead_code)]

//! Shared helpers for the B2-1 cross-process Anchor Store tests.
//!
//! A single test binary runs in two roles selected by `B2_1_MP_ROLE`:
//!   - parent: spawns worker children via `current_exe()` with `--exact`.
//!   - worker: reads parameters from environment, performs a real call through
//!     `TrustAdapter::verify_root_record` + `SqliteAnchorStore`, and writes a
//!     text result file.
//!
//! All signing uses a test-only fixed seed. Test private keys never enter
//! production code or production configuration.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ark_bls12_381::Fr;
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::{
    D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE, RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA,
};
use p2_5_1_b3_3_1_auth_scope_chain::native::resource_edge_root_commit_native;
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_c1_resource_edge_root_trust::identity::{
    RootIdentityBinding, RootIdentityBindingInput, D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
    RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
};
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::{
    PublisherKeyId, PublisherKeyRecord, PublisherKeyRegistry, PublisherKeyStatus,
};
use p2_5_1_c1_resource_edge_root_trust::record::{CanonicalFr, ResourceEdgeRootRecordInput};
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::TrustAdapter;
use p2_5_1_c1_resource_edge_root_trust::TrustError;

pub const ENV_ROLE: &str = "B2_1_MP_ROLE";
pub const ENV_DB: &str = "B2_1_MP_DB";
pub const ENV_ROOT_ID: &str = "B2_1_MP_ROOT_ID";
pub const ENV_SCOPE_ID: &str = "B2_1_MP_SCOPE_ID";
pub const ENV_KEY_ID: &str = "B2_1_MP_KEY_ID";
pub const ENV_EPOCH: &str = "B2_1_MP_EPOCH";
pub const ENV_MAPPING_VERSION: &str = "B2_1_MP_MAPPING_VERSION";
pub const ENV_LEDGER_VERSION: &str = "B2_1_MP_LEDGER_VERSION";
pub const ENV_RESOURCE_ROOT: &str = "B2_1_MP_RESOURCE_ROOT";
pub const ENV_SEED: &str = "B2_1_MP_SEED";
pub const ENV_FP: &str = "B2_1_MP_FP";
pub const ENV_GEN: &str = "B2_1_MP_GEN";
pub const ENV_OPEN_MODE: &str = "B2_1_MP_OPEN_MODE";
pub const ENV_RESULT: &str = "B2_1_MP_RESULT";
pub const ENV_READY: &str = "B2_1_MP_READY";
pub const ENV_GO: &str = "B2_1_MP_GO";
pub const ENV_HOLD_LOCK: &str = "B2_1_MP_HOLD_LOCK";

pub const TEST_SIGNER_SEED: u8 = 0x11;

pub fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "p2-5-1-b2-1-mp-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

pub fn read_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing env {name}"))
}

pub fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    path.exists()
}

fn fr_le(value: Fr) -> [u8; 32] {
    CanonicalFr::from_fr(value).to_canonical_le_bytes()
}

/// Perform one real trust-adapter verification for a configurable candidate.
/// Returns `Ok(())` when the record was fully verified and its anchor committed,
/// otherwise the concrete `TrustError`.
pub fn run_worker_verify() -> Result<(), TrustError> {
    let db_path = PathBuf::from(read_env(ENV_DB));
    let root_id = read_env(ENV_ROOT_ID);
    let scope_id = read_env(ENV_SCOPE_ID);
    let key_id = read_env(ENV_KEY_ID);
    let epoch: u64 = read_env(ENV_EPOCH).parse().expect("epoch");
    let mapping_version: u64 = read_env(ENV_MAPPING_VERSION)
        .parse()
        .expect("mapping version");
    let ledger_version: u64 = read_env(ENV_LEDGER_VERSION)
        .parse()
        .expect("ledger version");
    let resource_root_value: u64 = read_env(ENV_RESOURCE_ROOT).parse().expect("resource root");
    let seed: u8 = read_env(ENV_SEED).parse().expect("seed");

    // Half-transaction mode: open an IMMEDIATE transaction, write an anchor
    // row, signal READY while the transaction is still uncommitted, then wait.
    // The parent forcibly terminates this child to verify SQLite rolls back the
    // uncommitted row on restart. No COMMIT is ever executed here.
    if read_env(ENV_HOLD_LOCK) == "1" {
        // Bootstrap schema first (committed), then start the uncommitted txn.
        {
            let bootstrap = SqliteAnchorStore::open(&db_path)?;
            drop(bootstrap);
        }
        let conn =
            rusqlite::Connection::open(&db_path).map_err(|_| TrustError::AnchorStoreUnavailable)?;
        conn.busy_timeout(Duration::from_millis(5_000))
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        conn.execute(
            "INSERT OR REPLACE INTO resource_scope_anchor
             (resource_scope_id, map_epoch, mapping_version,
              ledger_state_version, content_fingerprint)
             VALUES (?1, '99', '99', '99', X'AA')",
            rusqlite::params![format!("scope-half-{}", root_id)],
        )
        .map_err(|_| TrustError::AnchorStoreUnavailable)?;
        fs::write(read_env(ENV_READY), b"ready").map_err(|_| TrustError::AnchorStoreUnavailable)?;
        let go = read_env(ENV_GO);
        let _ = wait_for_file(Path::new(&go), Duration::from_secs(30));
        // Deliberately return without commit: connection drop rolls back.
        return Ok(());
    }

    let open_mode = read_env(ENV_OPEN_MODE);
    let store = if open_mode == "manifest" {
        SqliteAnchorStore::open_for_manifest(&db_path, &read_env(ENV_FP), &read_env(ENV_GEN))
    } else {
        SqliteAnchorStore::open(&db_path)
    }?;

    // Barrier: announce readiness, then wait for the parent's GO signal.
    let ready = read_env(ENV_READY);
    fs::write(&ready, b"ready").map_err(|_| TrustError::AnchorStoreUnavailable)?;
    let go = read_env(ENV_GO);
    if !wait_for_file(Path::new(&go), Duration::from_secs(30)) {
        return Err(TrustError::AnchorStoreUnavailable);
    }

    let signer = SigningKey::from_bytes(&[seed; 32]);
    let resource_root = Fr::from(resource_root_value);
    let allocation = Fr::from(2u64);
    let publisher = Fr::from(3u64);
    let epoch_fr = Fr::from(epoch);
    let mapping_fr = Fr::from(mapping_version);
    let ledger_fr = Fr::from(ledger_version);

    let root_commitment = resource_edge_root_commit_native(
        resource_root,
        allocation,
        mapping_fr,
        epoch_fr,
        ledger_fr,
        publisher,
    );

    let rr_le = fr_le(resource_root);
    let alloc_le = fr_le(allocation);
    let pub_le = fr_le(publisher);
    let commit_le = fr_le(root_commitment);
    let epoch_text = epoch.to_string();
    let mapping_text = mapping_version.to_string();
    let ledger_text = ledger_version.to_string();

    let unsigned_record = ResourceEdgeRootRecordInput {
        id: &root_id,
        domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
        schema: RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA,
        resource_edge_root_le: &rr_le,
        allocation_state_commit_le: &alloc_le,
        mapping_version: &mapping_text,
        map_epoch: &epoch_text,
        ledger_state_version: &ledger_text,
        publisher_commitment_le: &pub_le,
        publisher_key_id: &key_id,
        root_commitment_le: &commit_le,
        signature: &[0u8; 64],
    };
    let record_message = unsigned_record.canonical_signature_message()?;
    let record_signature = signer.sign(&record_message).to_bytes();
    let signed_record = ResourceEdgeRootRecordInput {
        signature: &record_signature,
        ..unsigned_record
    };
    let record = p2_5_1_c1_resource_edge_root_trust::record::ResourceEdgeRootRecord::from_input(
        &signed_record,
    )?;

    let unsigned_binding = RootIdentityBindingInput {
        root_id: &root_id,
        resource_scope_id: &scope_id,
        publisher_key_id: &key_id,
        publisher_commitment_le: &pub_le,
        domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
        signature: &[0u8; 64],
    };
    let binding_message = unsigned_binding.canonical_signature_message()?;
    let binding_signature = signer.sign(&binding_message).to_bytes();
    let signed_binding = RootIdentityBindingInput {
        signature: &binding_signature,
        ..unsigned_binding
    };
    let binding = RootIdentityBinding::from_input(&signed_binding)?;

    let publisher_key = PublisherKeyRecord::new(
        PublisherKeyId::new(key_id)?,
        CanonicalFr::from_fr(publisher),
        *signer.verifying_key().as_bytes(),
        PublisherKeyStatus::Active,
        0,
        u64::MAX,
    )?;
    let registry = PublisherKeyRegistry::try_new(vec![publisher_key])?;

    let adapter = TrustAdapter::new(&registry, &store);
    adapter.verify_root_record(&record, &binding).map(|_| ())
}

/// Worker entry point. In parent mode it is a no-op so the normal test run is clean.
pub fn worker_entry() {
    if std::env::var(ENV_ROLE).ok().as_deref() != Some("worker") {
        return;
    }
    let result_path = PathBuf::from(read_env(ENV_RESULT));
    let outcome = match run_worker_verify() {
        Ok(()) => "OK".to_string(),
        Err(error) => format!("ERR:{error:?}"),
    };
    fs::write(&result_path, outcome).expect("write worker result");
}

#[derive(Clone, Debug)]
pub struct WorkerSpec {
    pub db: PathBuf,
    pub root_id: String,
    pub scope_id: String,
    pub key_id: String,
    pub epoch: u64,
    pub mapping_version: u64,
    pub ledger_version: u64,
    pub resource_root: u64,
    pub seed: u8,
    pub fingerprint: String,
    pub generation: String,
    pub open_mode: String,
    pub hold_lock: bool,
    pub result: PathBuf,
    pub ready: PathBuf,
    pub go: PathBuf,
}

impl WorkerSpec {
    pub fn new(dir: &Path, label: &str, db: PathBuf) -> Self {
        Self {
            db,
            root_id: format!("root-{label}"),
            scope_id: format!("scope-{label}"),
            key_id: format!("key-{label}"),
            epoch: 1,
            mapping_version: 1,
            ledger_version: 1,
            resource_root: 10,
            seed: TEST_SIGNER_SEED,
            fingerprint: "a".repeat(64),
            generation: format!("gen-{label}"),
            open_mode: "legacy".to_string(),
            hold_lock: false,
            result: dir.join(format!("{label}.result")),
            ready: dir.join(format!("{label}.ready")),
            go: dir.join(format!("{label}.go")),
        }
    }

    pub fn spawn(&self) -> std::process::Child {
        let exe = std::env::current_exe().expect("current exe");
        let mut command = std::process::Command::new(exe);
        command
            .arg("--exact")
            .arg("mp_worker_entry")
            .arg("--nocapture")
            .env(ENV_ROLE, "worker")
            .env(ENV_DB, &self.db)
            .env(ENV_ROOT_ID, &self.root_id)
            .env(ENV_SCOPE_ID, &self.scope_id)
            .env(ENV_KEY_ID, &self.key_id)
            .env(ENV_EPOCH, self.epoch.to_string())
            .env(ENV_MAPPING_VERSION, self.mapping_version.to_string())
            .env(ENV_LEDGER_VERSION, self.ledger_version.to_string())
            .env(ENV_RESOURCE_ROOT, self.resource_root.to_string())
            .env(ENV_SEED, self.seed.to_string())
            .env(ENV_FP, &self.fingerprint)
            .env(ENV_GEN, &self.generation)
            .env(ENV_OPEN_MODE, &self.open_mode)
            .env(ENV_HOLD_LOCK, if self.hold_lock { "1" } else { "0" })
            .env(ENV_RESULT, &self.result)
            .env(ENV_READY, &self.ready)
            .env(ENV_GO, &self.go)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        command.spawn().expect("spawn worker")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerOutcome {
    Ok,
    Error(String),
}

pub fn read_result(spec: &WorkerSpec) -> WorkerOutcome {
    let text = fs::read_to_string(&spec.result).expect("worker result file exists");
    if text.trim() == "OK" {
        WorkerOutcome::Ok
    } else {
        WorkerOutcome::Error(text.trim().to_string())
    }
}

pub fn signal_go(specs: &[&WorkerSpec]) {
    for spec in specs {
        fs::write(&spec.go, b"go").expect("write go signal");
    }
}

pub fn wait_ready(specs: &[&WorkerSpec]) {
    for spec in specs {
        assert!(
            wait_for_file(&spec.ready, Duration::from_secs(30)),
            "worker {} did not become ready",
            spec.ready.display()
        );
    }
}

/// Wait for a worker result file to appear (worker may fail closed before it
/// ever signals READY, which is a legitimate outcome).
fn wait_result(spec: &WorkerSpec, timeout: Duration) {
    assert!(
        wait_for_file(&spec.result, timeout),
        "worker {} did not write a result",
        spec.result.display()
    );
}

/// Spawn two workers, wait for both READY, release GO together, wait for exit.
pub fn run_pair(a: &WorkerSpec, b: &WorkerSpec) -> (WorkerOutcome, WorkerOutcome) {
    let mut child_a = a.spawn();
    let mut child_b = b.spawn();
    wait_ready(&[a, b]);
    signal_go(&[a, b]);
    let _ = child_a.wait().expect("wait worker A");
    let _ = child_b.wait().expect("wait worker B");
    (read_result(a), read_result(b))
}

/// Spawn a worker and wait for its result. If the worker reached the barrier we
/// release GO; otherwise it failed closed early and already wrote its result.
pub fn run_one(spec: &WorkerSpec) -> WorkerOutcome {
    let mut child = spec.spawn();
    let ready = wait_for_file(&spec.ready, Duration::from_secs(10));
    if ready {
        signal_go(&[spec]);
    }
    let _ = child.wait().expect("wait worker");
    wait_result(spec, Duration::from_secs(10));
    read_result(spec)
}
