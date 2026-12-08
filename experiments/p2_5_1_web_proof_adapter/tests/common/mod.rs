#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, Ac1Witness};
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use ed25519_dalek::{Signer, SigningKey};
use p2_5_1_b3_3_1_auth_scope_chain::host::D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE;
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    public_inputs_native, refresh_request_bindings_native, request_ref_native,
    resource_edge_root_commit_native, valid_chain_with_depth, AuthScopeChainWitness, PublicInputs,
    MAX_DEPTH,
};
use p2_5_1_b3_3_1_auth_scope_chain::AuthScopeChainCircuit;
use p2_5_1_b3_cross_proof_verifier::{B318PublicInputs, O2PublicInputs};
use p2_5_1_b3_groth16_spike::circuit::O2RequestBoundMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, hash_to_fr, tv1_account, tv1_edge_set, Edge, EdgeSet, DOMAIN_ID,
    EDGE_STATUS_ACTIVE,
};
use p2_5_1_c1_resource_edge_root_trust::anchor_store::SqliteAnchorStore;
use p2_5_1_c1_resource_edge_root_trust::identity::{
    RootIdentityBinding, RootIdentityBindingDirectory, RootIdentityBindingInput,
    D_RESOURCE_IDENTITY_BINDING_SIGNATURE, RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
};
use p2_5_1_c1_resource_edge_root_trust::publisher_registry::{
    PublisherKeyId, PublisherKeyRecord, PublisherKeyRegistry, PublisherKeyStatus,
};
use p2_5_1_c1_resource_edge_root_trust::record::{
    CanonicalFr, ResourceEdgeRootRecord, ResourceEdgeRootRecordInput, RootId, RootRecordDirectory,
};
use p2_5_1_web_proof_adapter::encoding::{encode_canonical_fr_hex, encode_proof_compressed_base64};
use p2_5_1_web_proof_adapter::errors::AdapterError;
use p2_5_1_web_proof_adapter::wire::{
    B318PublicInputsWire, O2PublicInputsWire, ProofVerifyWireRequest, RAuthPublicInputsWire,
};
use p2_5_1_web_proof_adapter::{
    PinnedVkSet, RuntimeVerificationResult, TrustedRuntime, TrustedVkRegistry,
};

const SLOTS: usize = 2;
const COUNT: usize = 1;
const B318_NONCE: u64 = 20_261_202;

pub const REQUEST_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
pub const ROOT_ID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
pub const OTHER_ROOT_ID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
pub const VK_SET_ID: &str = "vk-main-rauth17-v1";
pub const SCOPE_ID: &str = "scope-web-1b1";
pub const PUBLISHER_KEY_ID: &str = "publisher-key-1";

#[derive(Clone, Debug)]
pub struct O2Artifact {
    pub proof: Proof<Bls12_381>,
    pub inputs: O2PublicInputs,
}

#[derive(Clone, Debug)]
pub struct B318Artifact {
    pub proof: Proof<Bls12_381>,
    pub inputs: B318PublicInputs,
}

#[derive(Clone, Debug)]
pub struct Fixture {
    pub o2_vk: VerifyingKey<Bls12_381>,
    pub o2: O2Artifact,
    pub o2_alt_request: O2Artifact,
    pub o2_alt_op_digest: O2Artifact,
    pub r_auth_vk: VerifyingKey<Bls12_381>,
    pub r_auth_proof: Proof<Bls12_381>,
    pub r_auth_inputs: PublicInputs,
    pub b318_vk: VerifyingKey<Bls12_381>,
    pub b318: B318Artifact,
    pub b318_alt_allocation: B318Artifact,
    pub b318_alt_request: B318Artifact,
    pub b318_alt_edge_binding: B318Artifact,
    pub resource_edge_root: Fr,
    pub allocation_state_commit: Fr,
    pub mapping_version: u64,
    pub map_epoch: u64,
    pub ledger_state_version: u64,
    pub publisher_commitment: Fr,
}

fn le_bytes(value: Fr) -> [u8; 32] {
    CanonicalFr::from_fr(value).to_canonical_le_bytes()
}

fn fr_to_u64(value: Fr) -> u64 {
    let bytes = le_bytes(value);
    assert!(bytes[8..].iter().all(|byte| *byte == 0));
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(out)
}

fn r_auth_witness() -> AuthScopeChainWitness {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let target = edge_set.edges.first().expect("TV1 edge set is non-empty");
    let allocation =
        allocation_state_commit(&account.allocation_id, account.commit(), edge_set.commit());
    let selected_edge_id = hash_to_fr(DOMAIN_ID, &target.edge_id);
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    witness.request.allocation_state_commit = allocation;
    witness.request.selected_edge_id = selected_edge_id;
    witness.target_edge_binding_nonce = Fr::from(B318_NONCE);
    refresh_request_bindings_native(&mut witness);
    witness
}

fn o2_public_inputs(public: &Ac1PublicInputs) -> O2PublicInputs {
    O2PublicInputs::from_slice(&public.as_vec()).expect("O2 PI layout is five fields")
}

fn r_auth_bound_o2_witness(r_auth: &AuthScopeChainWitness) -> Ac1Witness {
    let mut witness = valid_witness();
    witness.request_ref = request_ref_native(&r_auth.request);
    witness.rho_req = r_auth.request.rho_req;
    witness.op = r_auth.request.op;
    witness.target = r_auth.request.target;
    witness.anchor_tag = r_auth.request.anchor_tag;
    witness.authorized_op = witness.op;
    witness.authorized_target = witness.target;
    witness
}

fn prove_o2(
    pk: &ark_groth16::ProvingKey<Bls12_381>,
    vk: &VerifyingKey<Bls12_381>,
    public: &Ac1PublicInputs,
    witness: &Ac1Witness,
    seed: u64,
) -> O2Artifact {
    let mut rng = StdRng::seed_from_u64(seed);
    let proof = opt_identity_direct::prove(pk, public, witness, &mut rng).expect("O2 proof");
    assert!(opt_identity_direct::verify_raw(
        vk,
        &public.as_vec(),
        &proof
    ));
    O2Artifact {
        proof,
        inputs: o2_public_inputs(public),
    }
}

fn b318_inputs(circuit: &O2RequestBoundMembershipCircuit<SLOTS, COUNT>) -> B318PublicInputs {
    B318PublicInputs {
        expected_allocation_state_commit: circuit.expected_allocation_state_commit,
        expected_o2_request_commit: circuit.expected_o2_request_commit,
        expected_o2_edge_binding_commit: circuit.expected_o2_edge_binding_commit,
    }
}

fn b318_circuit(
    request_commit: Fr,
    nonce: Fr,
    edge_set: &EdgeSet,
) -> O2RequestBoundMembershipCircuit<SLOTS, COUNT> {
    O2RequestBoundMembershipCircuit::<SLOTS, COUNT>::from_account_and_edge_set_with_o2_request(
        &tv1_account(),
        edge_set,
        0,
        request_commit,
        nonce,
    )
}

fn prove_b318(
    pk: &ark_groth16::ProvingKey<Bls12_381>,
    vk: &VerifyingKey<Bls12_381>,
    circuit: O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
    seed: u64,
) -> B318Artifact {
    let inputs = b318_inputs(&circuit);
    let mut rng = StdRng::seed_from_u64(seed);
    let proof =
        Groth16::<Bls12_381>::prove(pk, circuit, &mut rng).expect("B318 proof must succeed");
    assert!(Groth16::<Bls12_381>::verify(vk, &inputs.as_vec(), &proof).unwrap());
    B318Artifact { proof, inputs }
}

fn alternate_allocation_edge_set() -> EdgeSet {
    let account = tv1_account();
    EdgeSet {
        parent_id: account.allocation_id.clone(),
        edges: vec![Edge {
            edge_id: "edge-a-z".to_string(),
            child_id: account.allocation_id.clone(),
            status: EDGE_STATUS_ACTIVE,
            version: 7,
            closed_present: false,
            closed_version: 0,
        }],
    }
}

fn build_fixture() -> Fixture {
    build_fixture_from_witness(r_auth_witness())
}

/// Build the full three-proof fixture from an explicit R_auth witness.
///
/// PAPER-M1.2-F1 uses this to export a fixture whose terminal public inputs
/// match the Python Runtime commitments. All proving keys, verifying keys,
/// manifests and root records remain the existing ones.
pub fn build_fixture_from_witness(witness: AuthScopeChainWitness) -> Fixture {
    let r_auth_inputs = public_inputs_native(&witness);
    let o2_witness = r_auth_bound_o2_witness(&witness);
    let o2_public = opt_identity_direct::public_inputs_from_witness(&o2_witness);

    let mut o2_setup_rng = StdRng::seed_from_u64(0x4f32_5f73_6574_7031);
    let o2_artifacts = opt_identity_direct::setup(&mut o2_setup_rng).expect("O2 setup");
    let o2 = prove_o2(
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        &o2_public,
        &o2_witness,
        0x4f32_5f70_3031,
    );

    let mut o2_request_alt_witness = o2_witness.clone();
    o2_request_alt_witness.request_ref += Fr::from(1u64);
    let o2_request_alt_public =
        opt_identity_direct::public_inputs_from_witness(&o2_request_alt_witness);
    let o2_alt_request = prove_o2(
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        &o2_request_alt_public,
        &o2_request_alt_witness,
        0x4f32_5f70_3032,
    );
    let mut o2_op_alt_witness = o2_witness;
    o2_op_alt_witness.anchor_tag += Fr::from(1u64);
    let o2_op_alt_public = opt_identity_direct::public_inputs_from_witness(&o2_op_alt_witness);
    let o2_alt_op_digest = prove_o2(
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        &o2_op_alt_public,
        &o2_op_alt_witness,
        0x4f32_5f70_3033,
    );

    let mut r_auth_setup_rng = StdRng::seed_from_u64(0x5231_5f33_3138_5f31);
    let (r_auth_pk, r_auth_vk) = Groth16::<Bls12_381>::setup(
        AuthScopeChainCircuit::new(witness.clone()),
        &mut r_auth_setup_rng,
    )
    .expect("R_auth setup");
    let mut r_auth_prove_rng = StdRng::seed_from_u64(0x5231_5f33_3138_5f70);
    let r_auth_proof = Groth16::<Bls12_381>::prove(
        &r_auth_pk,
        AuthScopeChainCircuit::new(witness.clone()),
        &mut r_auth_prove_rng,
    )
    .expect("R_auth proof");

    let nonce = Fr::from(B318_NONCE);
    let edge_set = tv1_edge_set();
    let main_b318_circuit = b318_circuit(r_auth_inputs.o2_request_commit, nonce, &edge_set);
    let mut b318_setup_rng = StdRng::seed_from_u64(0x6233_3138_5f73_3031);
    let (b318_pk, b318_vk) =
        Groth16::<Bls12_381>::setup(main_b318_circuit, &mut b318_setup_rng).expect("B318 setup");
    let b318 = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(r_auth_inputs.o2_request_commit, nonce, &edge_set),
        0x6233_3138_5f70_3031,
    );
    let b318_alt_allocation = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(
            r_auth_inputs.o2_request_commit,
            nonce,
            &alternate_allocation_edge_set(),
        ),
        0x6233_3138_5f70_3032,
    );
    let b318_alt_request = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(
            r_auth_inputs.o2_request_commit + Fr::from(1u64),
            nonce,
            &edge_set,
        ),
        0x6233_3138_5f70_3033,
    );
    let b318_alt_edge_binding = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(
            r_auth_inputs.o2_request_commit,
            nonce + Fr::from(1u64),
            &edge_set,
        ),
        0x6233_3138_5f70_3034,
    );

    let root_commitment = resource_edge_root_commit_native(
        witness.resource_edge_map.resource_edge_root,
        witness.request.allocation_state_commit,
        Fr::from(witness.resource_edge_map.mapping_version),
        Fr::from(witness.resource_edge_map.map_epoch),
        Fr::from(witness.resource_edge_map.ledger_state_version),
        witness.resource_edge_map.publisher_commitment,
    );
    assert_eq!(r_auth_inputs.resource_edge_root_commit, root_commitment);
    assert_eq!(o2.inputs.request_commit, r_auth_inputs.o2_request_commit);
    assert_eq!(
        r_auth_inputs.allocation_state_commit,
        b318.inputs.expected_allocation_state_commit
    );

    Fixture {
        o2_vk: o2_artifacts.vk,
        o2,
        o2_alt_request,
        o2_alt_op_digest,
        r_auth_vk,
        r_auth_proof,
        r_auth_inputs,
        b318_vk,
        b318,
        b318_alt_allocation,
        b318_alt_request,
        b318_alt_edge_binding,
        resource_edge_root: witness.resource_edge_map.resource_edge_root,
        allocation_state_commit: witness.request.allocation_state_commit,
        mapping_version: fr_to_u64(witness.resource_edge_map.mapping_version),
        map_epoch: fr_to_u64(witness.resource_edge_map.map_epoch),
        ledger_state_version: fr_to_u64(witness.resource_edge_map.ledger_state_version),
        publisher_commitment: witness.resource_edge_map.publisher_commitment,
    }
}

pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(build_fixture)
}

pub fn temp_db_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "p2-5-1-b1-adapter-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

fn fr_from_be_hex(value: &str) -> Fr {
    assert_eq!(value.len(), 64, "Fr hex must be 32 bytes");
    let mut bytes = [0u8; 32];
    for (index, chunk) in value.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk).expect("hex is ascii");
        bytes[index] = u8::from_str_radix(text, 16).expect("valid hex");
    }
    Fr::from_be_bytes_mod_order(&bytes)
}

/// Build an R_auth witness whose terminal bindings equal the Python Runtime
/// commitments supplied as canonical 32-byte big-endian Fr hex strings.
///
/// The terminal task resource must be a member of the terminal Scope, and every
/// child Scope must remain a subset of its parent Scope. Replacing resource
/// slot 0 at every active depth preserves that inclusion chain, so the witness
/// stays satisfiable without changing any circuit or public-input layout. The
/// credential chain and delegation edges are then re-committed to the mutated
/// Scope / terminal-agent fields.
pub fn runtime_aligned_witness(
    arguments_commit_hex: &str,
    exec_agent_commit_hex: &str,
    resource_commit_hex: &str,
    requested_cost: u64,
) -> AuthScopeChainWitness {
    use p2_5_1_b3_3_1_auth_scope_chain::native::{
        credential_commit_native, delegation_state_commit_native, root_authorization_commit_native,
        scope_commit_native, terminal_index,
    };

    let mut witness = r_auth_witness();
    let terminal = terminal_index(&witness);
    let resource_commit = fr_from_be_hex(resource_commit_hex);

    for credential in witness.credentials.iter_mut().take(terminal + 1) {
        credential.scope.resource_ids[0] = resource_commit;
    }
    witness.root_scope = witness.credentials[0].scope.clone();
    witness.credentials[terminal].subject_agent_commit = fr_from_be_hex(exec_agent_commit_hex);

    witness.credentials[0].parent_credential_commit = root_authorization_commit_native(&witness);
    let mut credential_commits = vec![Fr::from(0u64); terminal + 1];
    for i in 0..=terminal {
        credential_commits[i] = credential_commit_native(
            &witness.credentials[i],
            scope_commit_native(&witness.credentials[i].scope),
            delegation_state_commit_native(&witness.credentials[i].delegation_state),
        );
        if i < terminal {
            witness.credentials[i + 1].parent_credential_commit = credential_commits[i];
        }
    }
    for i in 1..=terminal {
        let parent = &witness.credentials[i - 1];
        let child = &witness.credentials[i];
        let edge = &mut witness.delegations[i - 1];
        edge.parent_credential_commit = credential_commits[i - 1];
        edge.parent_agent_commit = parent.subject_agent_commit;
        edge.child_agent_commit = child.subject_agent_commit;
        edge.parent_scope_commit = scope_commit_native(&parent.scope);
        edge.child_scope_commit = scope_commit_native(&child.scope);
    }

    witness.task.arguments_commit = fr_from_be_hex(arguments_commit_hex);
    witness.task.resource_commit = resource_commit;
    witness.task.requested_cost = Fr::from(requested_cost);
    refresh_request_bindings_native(&mut witness);
    witness
}

#[derive(Clone, Debug)]
pub struct RecordBytes {
    pub resource_edge_root: [u8; 32],
    pub allocation_state_commit: [u8; 32],
    pub publisher_commitment: [u8; 32],
    pub root_commitment: [u8; 32],
    pub mapping_version: String,
    pub map_epoch: String,
    pub ledger_state_version: String,
}

pub fn record_bytes(fixture: &Fixture, map_epoch: u64) -> RecordBytes {
    let root_commitment = resource_edge_root_commit_native(
        fixture.resource_edge_root,
        fixture.allocation_state_commit,
        Fr::from(fixture.mapping_version),
        Fr::from(map_epoch),
        Fr::from(fixture.ledger_state_version),
        fixture.publisher_commitment,
    );
    RecordBytes {
        resource_edge_root: le_bytes(fixture.resource_edge_root),
        allocation_state_commit: le_bytes(fixture.allocation_state_commit),
        publisher_commitment: le_bytes(fixture.publisher_commitment),
        root_commitment: le_bytes(root_commitment),
        mapping_version: fixture.mapping_version.to_string(),
        map_epoch: map_epoch.to_string(),
        ledger_state_version: fixture.ledger_state_version.to_string(),
    }
}

pub fn record_input<'a>(
    bytes: &'a RecordBytes,
    root_id: &'a str,
    key_id: &'a str,
    signature: &'a [u8],
    root_commitment_override: Option<&'a [u8; 32]>,
) -> ResourceEdgeRootRecordInput<'a> {
    ResourceEdgeRootRecordInput {
        id: root_id,
        domain: D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE,
        schema: 1,
        resource_edge_root_le: &bytes.resource_edge_root,
        allocation_state_commit_le: &bytes.allocation_state_commit,
        mapping_version: &bytes.mapping_version,
        map_epoch: &bytes.map_epoch,
        ledger_state_version: &bytes.ledger_state_version,
        publisher_commitment_le: &bytes.publisher_commitment,
        publisher_key_id: key_id,
        root_commitment_le: root_commitment_override.unwrap_or(&bytes.root_commitment),
        signature,
    }
}

pub fn binding_input<'a>(
    bytes: &'a RecordBytes,
    root_id: &'a str,
    scope_id: &'a str,
    key_id: &'a str,
    signature: &'a [u8],
) -> RootIdentityBindingInput<'a> {
    RootIdentityBindingInput {
        root_id,
        resource_scope_id: scope_id,
        publisher_key_id: key_id,
        publisher_commitment_le: &bytes.publisher_commitment,
        domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
        signature,
    }
}

pub fn signed_record(
    bytes: &RecordBytes,
    root_id: &str,
    key_id: &str,
    key: &SigningKey,
) -> ResourceEdgeRootRecord {
    let unsigned = record_input(bytes, root_id, key_id, &[0u8; 64], None);
    let message = unsigned
        .canonical_signature_message()
        .expect("record message");
    let signature = key.sign(&message).to_bytes();
    let signed = record_input(bytes, root_id, key_id, &signature, None);
    ResourceEdgeRootRecord::from_input(&signed).expect("signed record")
}

pub fn signed_binding(
    bytes: &RecordBytes,
    root_id: &str,
    scope_id: &str,
    key_id: &str,
    key: &SigningKey,
) -> RootIdentityBinding {
    let unsigned = binding_input(bytes, root_id, scope_id, key_id, &[0u8; 64]);
    let message = unsigned
        .canonical_signature_message()
        .expect("binding message");
    let signature = key.sign(&message).to_bytes();
    let signed = binding_input(bytes, root_id, scope_id, key_id, &signature);
    RootIdentityBinding::from_input(&signed).expect("signed binding")
}

pub fn publisher_registry(
    fixture: &Fixture,
    key: &SigningKey,
    status: PublisherKeyStatus,
    valid_from: u64,
    valid_until: u64,
    commitment_override: Option<Fr>,
) -> PublisherKeyRegistry {
    let commitment = commitment_override.unwrap_or(fixture.publisher_commitment);
    let record = PublisherKeyRecord::new(
        PublisherKeyId::new(PUBLISHER_KEY_ID).expect("publisher key id"),
        CanonicalFr::from_fr(commitment),
        *key.verifying_key().as_bytes(),
        status,
        valid_from,
        valid_until,
    )
    .expect("publisher key record");
    PublisherKeyRegistry::new(vec![record])
}

pub struct TestRuntime {
    pub vk_registry: TrustedVkRegistry,
    pub root_directory: RootRecordDirectory,
    pub identity_directory: RootIdentityBindingDirectory,
    pub publisher_registry: PublisherKeyRegistry,
    pub anchor_store: SqliteAnchorStore,
    pub root_id: RootId,
}

impl TestRuntime {
    pub fn new(fixture: &Fixture) -> Self {
        Self::with_epoch(fixture, fixture.map_epoch)
    }

    pub fn with_epoch(fixture: &Fixture, map_epoch: u64) -> Self {
        let key = SigningKey::from_bytes(&[0x11; 32]);
        let registry =
            publisher_registry(fixture, &key, PublisherKeyStatus::Active, 0, u64::MAX, None);
        Self::with_parts(fixture, map_epoch, temp_db_path(), registry, &key)
    }

    pub fn with_store_path_and_epoch(fixture: &Fixture, path: PathBuf, map_epoch: u64) -> Self {
        let key = SigningKey::from_bytes(&[0x11; 32]);
        let registry =
            publisher_registry(fixture, &key, PublisherKeyStatus::Active, 0, u64::MAX, None);
        Self::with_parts(fixture, map_epoch, path, registry, &key)
    }

    pub fn with_registry(fixture: &Fixture, registry: PublisherKeyRegistry) -> Self {
        let key = SigningKey::from_bytes(&[0x11; 32]);
        Self::with_parts(fixture, fixture.map_epoch, temp_db_path(), registry, &key)
    }

    pub fn with_record_signer(fixture: &Fixture, signer: &SigningKey) -> Self {
        let registry = publisher_registry(
            fixture,
            &SigningKey::from_bytes(&[0x11; 32]),
            PublisherKeyStatus::Active,
            0,
            u64::MAX,
            None,
        );
        Self::with_parts(fixture, fixture.map_epoch, temp_db_path(), registry, signer)
    }

    fn with_parts(
        fixture: &Fixture,
        map_epoch: u64,
        store_path: PathBuf,
        registry: PublisherKeyRegistry,
        record_signer: &SigningKey,
    ) -> Self {
        let vk_registry = TrustedVkRegistry::new(vec![PinnedVkSet::new(
            VK_SET_ID,
            fixture.o2_vk.clone(),
            fixture.r_auth_vk.clone(),
            fixture.b318_vk.clone(),
        )])
        .expect("VK registry");
        let bytes = record_bytes(fixture, map_epoch);
        let root_id = RootId::new(ROOT_ID).expect("root id");
        let record = signed_record(&bytes, ROOT_ID, PUBLISHER_KEY_ID, record_signer);
        let binding = signed_binding(&bytes, ROOT_ID, SCOPE_ID, PUBLISHER_KEY_ID, record_signer);
        let mut root_directory = RootRecordDirectory::new();
        root_directory.insert(record).expect("root insert");
        let mut identity_directory = RootIdentityBindingDirectory::new();
        identity_directory.insert(binding).expect("binding insert");
        let anchor_store = SqliteAnchorStore::open(store_path).expect("anchor store");
        Self {
            vk_registry,
            root_directory,
            identity_directory,
            publisher_registry: registry,
            anchor_store,
            root_id,
        }
    }

    pub fn verify(
        &self,
        request: &ProofVerifyWireRequest,
    ) -> Result<RuntimeVerificationResult, AdapterError> {
        TrustedRuntime::new(
            &self.vk_registry,
            &self.root_directory,
            &self.identity_directory,
            &self.publisher_registry,
            &self.anchor_store,
        )
        .verify(request)
    }
}

fn o2_wire(artifact: &O2Artifact) -> O2PublicInputsWire {
    O2PublicInputsWire {
        approval_tag: encode_canonical_fr_hex(&artifact.inputs.approval_tag),
        request_commit: encode_canonical_fr_hex(&artifact.inputs.request_commit),
        policy_version: fr_to_u64(artifact.inputs.policy_version).to_string(),
        op_digest: encode_canonical_fr_hex(&artifact.inputs.op_digest),
        nullifier: encode_canonical_fr_hex(&artifact.inputs.nullifier),
    }
}

fn r_auth_wire(fixture: &Fixture) -> RAuthPublicInputsWire {
    let inputs = &fixture.r_auth_inputs;
    RAuthPublicInputsWire {
        root_authorization_commit: encode_canonical_fr_hex(&inputs.root_authorization_commit),
        terminal_credential_commitment: encode_canonical_fr_hex(
            &inputs.terminal_credential_commitment,
        ),
        root_task_commit: encode_canonical_fr_hex(&inputs.root_task_commit),
        subtask_commit: encode_canonical_fr_hex(&inputs.subtask_commit),
        assignment_commit: encode_canonical_fr_hex(&inputs.assignment_commit),
        task_commit: encode_canonical_fr_hex(&inputs.task_commit),
        parent_agent_commit: encode_canonical_fr_hex(&inputs.parent_agent_commit),
        o2_request_commit: encode_canonical_fr_hex(&inputs.o2_request_commit),
        o2_policy_version: fr_to_u64(inputs.o2_policy_version).to_string(),
        o2_op_digest: encode_canonical_fr_hex(&inputs.o2_op_digest),
        allocation_state_commit: encode_canonical_fr_hex(&inputs.allocation_state_commit),
        o2_edge_binding_commit: encode_canonical_fr_hex(&inputs.o2_edge_binding_commit),
        resource_edge_root_commit: encode_canonical_fr_hex(&inputs.resource_edge_root_commit),
        terminal_arguments_commit: encode_canonical_fr_hex(&inputs.terminal_arguments_commit),
        terminal_requested_cost: encode_canonical_fr_hex(&inputs.terminal_requested_cost),
        terminal_exec_agent_commit: encode_canonical_fr_hex(&inputs.terminal_exec_agent_commit),
        terminal_resource_commit: encode_canonical_fr_hex(&inputs.terminal_resource_commit),
    }
}

fn b318_wire(artifact: &B318Artifact) -> B318PublicInputsWire {
    B318PublicInputsWire {
        expected_allocation_state_commit: encode_canonical_fr_hex(
            &artifact.inputs.expected_allocation_state_commit,
        ),
        expected_o2_request_commit: encode_canonical_fr_hex(
            &artifact.inputs.expected_o2_request_commit,
        ),
        expected_o2_edge_binding_commit: encode_canonical_fr_hex(
            &artifact.inputs.expected_o2_edge_binding_commit,
        ),
    }
}

pub fn wire_request(fixture: &Fixture) -> ProofVerifyWireRequest {
    wire_request_from_parts(
        fixture,
        &fixture.o2,
        &fixture.r_auth_proof,
        &fixture.b318,
        ROOT_ID,
        VK_SET_ID,
    )
}

pub fn wire_request_with_o2(fixture: &Fixture, o2: &O2Artifact) -> ProofVerifyWireRequest {
    wire_request_from_parts(
        fixture,
        o2,
        &fixture.r_auth_proof,
        &fixture.b318,
        ROOT_ID,
        VK_SET_ID,
    )
}

pub fn wire_request_with_b318(fixture: &Fixture, b318: &B318Artifact) -> ProofVerifyWireRequest {
    wire_request_from_parts(
        fixture,
        &fixture.o2,
        &fixture.r_auth_proof,
        b318,
        ROOT_ID,
        VK_SET_ID,
    )
}

pub fn wire_request_with_r_auth_proof(
    fixture: &Fixture,
    r_auth_proof: &Proof<Bls12_381>,
) -> ProofVerifyWireRequest {
    wire_request_from_parts(
        fixture,
        &fixture.o2,
        r_auth_proof,
        &fixture.b318,
        ROOT_ID,
        VK_SET_ID,
    )
}

pub fn wire_request_from_parts(
    fixture: &Fixture,
    o2: &O2Artifact,
    r_auth_proof: &Proof<Bls12_381>,
    b318: &B318Artifact,
    root_id: &str,
    vk_set_id: &str,
) -> ProofVerifyWireRequest {
    ProofVerifyWireRequest {
        authorization_request_id: REQUEST_ID.to_string(),
        vk_set_id: vk_set_id.to_string(),
        resource_edge_root_id: root_id.to_string(),
        o2_proof: encode_proof_compressed_base64(&o2.proof),
        r_auth_proof: encode_proof_compressed_base64(r_auth_proof),
        b318_proof: encode_proof_compressed_base64(&b318.proof),
        o2_public_inputs: o2_wire(o2),
        r_auth_public_inputs: r_auth_wire(fixture),
        b318_public_inputs: b318_wire(b318),
    }
}
