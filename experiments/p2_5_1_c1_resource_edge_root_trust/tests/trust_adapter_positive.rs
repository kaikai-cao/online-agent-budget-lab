use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, Ac1Witness};
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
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
use p2_5_1_b3_cross_proof_verifier::{
    B318PublicInputs, O2PublicInputs, O2RAuthB318ThreeProofVerifier,
};
use p2_5_1_b3_groth16_spike::circuit::O2RequestBoundMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, hash_to_fr, tv1_account, tv1_edge_set, DOMAIN_ID,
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
use p2_5_1_c1_resource_edge_root_trust::verifier_adapter::{
    ThreeProofRootAdapter, TrustAdapter, UntrustedThreeProofBundle,
};

const SLOTS: usize = 2;
const COUNT: usize = 1;
const B318_NONCE: u64 = 20_261_202;

struct Fixture {
    o2_vk: VerifyingKey<Bls12_381>,
    o2_proof: Proof<Bls12_381>,
    o2_inputs: O2PublicInputs,
    r_auth_vk: VerifyingKey<Bls12_381>,
    r_auth_proof: Proof<Bls12_381>,
    r_auth_inputs: PublicInputs,
    b318_vk: VerifyingKey<Bls12_381>,
    b318_proof: Proof<Bls12_381>,
    b318_inputs: B318PublicInputs,
    resource_edge_root: Fr,
    allocation_state_commit: Fr,
    mapping_version: u64,
    map_epoch: u64,
    ledger_state_version: u64,
    publisher_commitment: Fr,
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
    let target = edge_set
        .edges
        .first()
        .expect("TV1 edge set must contain one target edge");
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
    O2PublicInputs::from_slice(&public.as_vec()).expect("O2 public input layout must be 5 fields")
}

fn r_auth_bound_o2_witness(r_auth: &AuthScopeChainWitness) -> Ac1Witness {
    let mut o2_witness = valid_witness();
    o2_witness.request_ref = request_ref_native(&r_auth.request);
    o2_witness.rho_req = r_auth.request.rho_req;
    o2_witness.op = r_auth.request.op;
    o2_witness.target = r_auth.request.target;
    o2_witness.anchor_tag = r_auth.request.anchor_tag;
    o2_witness.authorized_op = o2_witness.op;
    o2_witness.authorized_target = o2_witness.target;
    o2_witness
}

fn prove_o2(
    pk: &ark_groth16::ProvingKey<Bls12_381>,
    vk: &VerifyingKey<Bls12_381>,
    public: &Ac1PublicInputs,
    witness: &Ac1Witness,
    seed: u64,
) -> Proof<Bls12_381> {
    let mut rng = StdRng::seed_from_u64(seed);
    let proof =
        opt_identity_direct::prove(pk, public, witness, &mut rng).expect("O2 proof must succeed");
    assert!(opt_identity_direct::verify_raw(
        vk,
        &public.as_vec(),
        &proof
    ));
    proof
}

fn b318_circuit(request_commit: Fr, nonce: Fr) -> O2RequestBoundMembershipCircuit<SLOTS, COUNT> {
    O2RequestBoundMembershipCircuit::<SLOTS, COUNT>::from_account_and_edge_set_with_o2_request(
        &tv1_account(),
        &tv1_edge_set(),
        0,
        request_commit,
        nonce,
    )
}

fn b318_inputs(circuit: &O2RequestBoundMembershipCircuit<SLOTS, COUNT>) -> B318PublicInputs {
    B318PublicInputs {
        expected_allocation_state_commit: circuit.expected_allocation_state_commit,
        expected_o2_request_commit: circuit.expected_o2_request_commit,
        expected_o2_edge_binding_commit: circuit.expected_o2_edge_binding_commit,
    }
}

fn prove_b318(
    pk: &ark_groth16::ProvingKey<Bls12_381>,
    vk: &VerifyingKey<Bls12_381>,
    circuit: O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
    seed: u64,
) -> (Proof<Bls12_381>, B318PublicInputs) {
    let inputs = b318_inputs(&circuit);
    let mut rng = StdRng::seed_from_u64(seed);
    let proof =
        Groth16::<Bls12_381>::prove(pk, circuit, &mut rng).expect("B318 proof must succeed");
    assert!(Groth16::<Bls12_381>::verify(vk, &inputs.as_vec(), &proof).unwrap());
    (proof, inputs)
}

fn build_fixture() -> Fixture {
    let witness = r_auth_witness();
    let r_auth_inputs = public_inputs_native(&witness);
    let o2_witness = r_auth_bound_o2_witness(&witness);
    let o2_public = opt_identity_direct::public_inputs_from_witness(&o2_witness);
    let o2_inputs = o2_public_inputs(&o2_public);

    let mut o2_setup_rng = StdRng::seed_from_u64(0x4f32_5f73_6574_7031);
    let o2_artifacts = opt_identity_direct::setup(&mut o2_setup_rng).expect("O2 setup");
    let o2_proof = prove_o2(
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        &o2_public,
        &o2_witness,
        0x4f32_5f70_3031,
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
    let main_b318 = b318_circuit(r_auth_inputs.o2_request_commit, nonce);
    let mut b318_setup_rng = StdRng::seed_from_u64(0x6233_3138_5f73_3031);
    let (b318_pk, b318_vk) =
        Groth16::<Bls12_381>::setup(main_b318, &mut b318_setup_rng).expect("B318 setup");
    let (b318_proof, b318_inputs) = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(r_auth_inputs.o2_request_commit, nonce),
        0x6233_3138_5f70_3031,
    );

    assert_eq!(o2_inputs.request_commit, r_auth_inputs.o2_request_commit);
    assert_eq!(
        r_auth_inputs.allocation_state_commit,
        b318_inputs.expected_allocation_state_commit
    );
    assert_eq!(
        r_auth_inputs.resource_edge_root_commit,
        resource_edge_root_commit_native(
            witness.resource_edge_map.resource_edge_root,
            witness.request.allocation_state_commit,
            Fr::from(witness.resource_edge_map.mapping_version),
            Fr::from(witness.resource_edge_map.map_epoch),
            Fr::from(witness.resource_edge_map.ledger_state_version),
            witness.resource_edge_map.publisher_commitment,
        )
    );

    Fixture {
        o2_vk: o2_artifacts.vk,
        o2_proof,
        o2_inputs,
        r_auth_vk,
        r_auth_proof,
        r_auth_inputs,
        b318_vk,
        b318_proof,
        b318_inputs,
        resource_edge_root: witness.resource_edge_map.resource_edge_root,
        allocation_state_commit: witness.request.allocation_state_commit,
        mapping_version: fr_to_u64(witness.resource_edge_map.mapping_version),
        map_epoch: fr_to_u64(witness.resource_edge_map.map_epoch),
        ledger_state_version: fr_to_u64(witness.resource_edge_map.ledger_state_version),
        publisher_commitment: witness.resource_edge_map.publisher_commitment,
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(build_fixture)
}

fn temp_db_path() -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock must be after epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "p2-5-1-c1-positive-{}-{nanos}.sqlite",
        std::process::id()
    ))
}

struct RecordBytes {
    resource_edge_root: [u8; 32],
    allocation_state_commit: [u8; 32],
    publisher_commitment: [u8; 32],
    root_commitment: [u8; 32],
    mapping_version: String,
    map_epoch: String,
    ledger_state_version: String,
}

fn record_bytes(fixture: &Fixture) -> RecordBytes {
    let root_commitment = resource_edge_root_commit_native(
        fixture.resource_edge_root,
        fixture.allocation_state_commit,
        Fr::from(fixture.mapping_version),
        Fr::from(fixture.map_epoch),
        Fr::from(fixture.ledger_state_version),
        fixture.publisher_commitment,
    );
    RecordBytes {
        resource_edge_root: le_bytes(fixture.resource_edge_root),
        allocation_state_commit: le_bytes(fixture.allocation_state_commit),
        publisher_commitment: le_bytes(fixture.publisher_commitment),
        root_commitment: le_bytes(root_commitment),
        mapping_version: fixture.mapping_version.to_string(),
        map_epoch: fixture.map_epoch.to_string(),
        ledger_state_version: fixture.ledger_state_version.to_string(),
    }
}

fn record_input<'a>(
    bytes: &'a RecordBytes,
    root_id: &'a str,
    signature: &'a [u8],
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
        publisher_key_id: "publisher-key-1",
        root_commitment_le: &bytes.root_commitment,
        signature,
    }
}

fn binding_input<'a>(
    bytes: &'a RecordBytes,
    root_id: &'a str,
    resource_scope_id: &'a str,
    signature: &'a [u8],
) -> RootIdentityBindingInput<'a> {
    RootIdentityBindingInput {
        root_id,
        resource_scope_id,
        publisher_key_id: "publisher-key-1",
        publisher_commitment_le: &bytes.publisher_commitment,
        domain: D_RESOURCE_IDENTITY_BINDING_SIGNATURE,
        schema: RESOURCE_IDENTITY_BINDING_SIGNATURE_SCHEMA,
        signature,
    }
}

fn signed_binding(
    bytes: &RecordBytes,
    root_id: &str,
    resource_scope_id: &str,
    key: &SigningKey,
) -> RootIdentityBinding {
    let unsigned = binding_input(bytes, root_id, resource_scope_id, &[0u8; 64]);
    let message = unsigned
        .canonical_signature_message()
        .expect("binding canonical message");
    let signature = key.sign(&message).to_bytes();
    let signed = binding_input(bytes, root_id, resource_scope_id, &signature);
    RootIdentityBinding::from_input(&signed).expect("signed binding")
}

#[test]
fn verified_root_commitment_is_passed_to_three_proof_verifier() {
    let fixture = fixture();
    let signing_key = SigningKey::from_bytes(&[0x11; 32]);
    let verifying_key = signing_key.verifying_key();
    let publisher_commitment = CanonicalFr::from_fr(fixture.publisher_commitment);
    let key = PublisherKeyRecord::new(
        PublisherKeyId::new("publisher-key-1").expect("valid key id"),
        publisher_commitment,
        *verifying_key.as_bytes(),
        PublisherKeyStatus::Active,
        0,
        u64::MAX,
    )
    .expect("valid registry key");
    let registry = PublisherKeyRegistry::new(vec![key]);
    let store = SqliteAnchorStore::open(temp_db_path()).expect("anchor store opens");
    let root_id = RootId::new("root-1").expect("valid root id");
    let resource_scope_id = "scope-1";

    let bytes = record_bytes(fixture);
    let unsigned_input = record_input(&bytes, root_id.as_str(), &[0u8; 64]);
    let message = unsigned_input
        .canonical_signature_message()
        .expect("canonical message");
    let signature = signing_key.sign(&message).to_bytes();
    let signed_input = record_input(&bytes, root_id.as_str(), &signature);
    let record = ResourceEdgeRootRecord::from_input(&signed_input).expect("canonical record");
    let binding = signed_binding(&bytes, root_id.as_str(), resource_scope_id, &signing_key);

    let mut directory = RootRecordDirectory::new();
    directory.insert(record).expect("directory insert");
    let mut identity_directory = RootIdentityBindingDirectory::new();
    identity_directory
        .insert(binding)
        .expect("identity directory insert");
    let trust_adapter = TrustAdapter::new(&registry, &store);
    let verifier =
        O2RAuthB318ThreeProofVerifier::new(&fixture.o2_vk, &fixture.r_auth_vk, &fixture.b318_vk);
    let adapter =
        ThreeProofRootAdapter::new(&directory, &identity_directory, &trust_adapter, &verifier);
    let bundle = UntrustedThreeProofBundle {
        o2_proof: &fixture.o2_proof,
        o2_inputs: &fixture.o2_inputs,
        r_auth_proof: &fixture.r_auth_proof,
        r_auth_inputs: &fixture.r_auth_inputs,
        b318_proof: &fixture.b318_proof,
        b318_inputs: &fixture.b318_inputs,
    };

    let first = adapter
        .verify_three_proof_with_root_id(&bundle, &root_id)
        .expect("root trust validation must succeed");
    assert_eq!(first.proof_result, Ok(()));
    assert_eq!(
        first.verified_root.trusted_root_commitment(),
        fixture.r_auth_inputs.resource_edge_root_commit
    );
    assert_eq!(first.verified_root.map_epoch(), fixture.map_epoch);
    assert_eq!(
        first.verified_root.resource_scope_id().as_str(),
        resource_scope_id
    );

    // Identical record replay is idempotent at the persistent anchor and still
    // yields the same trust capability.
    let second = adapter
        .verify_three_proof_with_root_id(&bundle, &root_id)
        .expect("idempotent replay must succeed");
    assert_eq!(second.proof_result, Ok(()));
    assert_eq!(
        second.verified_root.trusted_root_commitment(),
        fixture.r_auth_inputs.resource_edge_root_commit
    );
}
