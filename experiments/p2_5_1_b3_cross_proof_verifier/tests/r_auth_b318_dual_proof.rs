use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    public_inputs_native, refresh_request_bindings_native, valid_chain_with_depth,
    AuthScopeChainWitness, PublicInputs, MAX_DEPTH,
};
use p2_5_1_b3_3_1_auth_scope_chain::AuthScopeChainCircuit;
use p2_5_1_b3_cross_proof_verifier::{
    B318PublicInputs, RAuthB318DualProofVerifier, RAuthB318VerificationError,
    R_AUTH_PUBLIC_INPUT_COUNT,
};
use p2_5_1_b3_groth16_spike::circuit::O2RequestBoundMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, hash_to_fr, tv1_account, tv1_edge_set, Edge, EdgeSet, DOMAIN_ID,
    EDGE_STATUS_ACTIVE,
};
use std::sync::OnceLock;
use std::time::Instant;

const SLOTS: usize = 2;
const COUNT: usize = 1;
const B318_NONCE: u64 = 20_261_202;

struct B318Artifact {
    proof: Proof<Bls12_381>,
    inputs: B318PublicInputs,
}

struct Fixture {
    r_auth_vk: VerifyingKey<Bls12_381>,
    r_auth_proof: Proof<Bls12_381>,
    r_auth_inputs: PublicInputs,

    b318_vk: VerifyingKey<Bls12_381>,
    b318: B318Artifact,
    b318_alt_allocation: B318Artifact,
    b318_alt_request: B318Artifact,
    b318_alt_edge_binding: B318Artifact,

    trusted_resource_edge_root_commit: Fr,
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

    assert_eq!(
        witness.request.selected_edge_id,
        hash_to_fr(DOMAIN_ID, "edge-a-b")
    );
    assert_eq!(
        witness.request.resource_commit,
        witness.task.resource_commit
    );
    witness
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
        Groth16::<Bls12_381>::prove(pk, circuit, &mut rng).expect("B3.1.8 proof must succeed");
    assert!(
        Groth16::<Bls12_381>::verify(vk, &inputs.as_vec(), &proof)
            .expect("B3.1.8 verification must not error"),
        "B3.1.8 fixture proof must verify under its own VK"
    );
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
    // Fixed seeds are test-only reproducibility material, not production keys.
    let witness = r_auth_witness();
    let r_auth_pi = public_inputs_native(&witness);
    let r_auth_inputs_vec = r_auth_pi.as_vec();
    assert_eq!(r_auth_inputs_vec.len(), R_AUTH_PUBLIC_INPUT_COUNT);

    let mut r_auth_setup_rng = StdRng::seed_from_u64(0x5231_5f33_3138_5f31);
    let r_auth_setup_start = Instant::now();
    let (r_auth_pk, r_auth_vk) = Groth16::<Bls12_381>::setup(
        AuthScopeChainCircuit::new(witness.clone()),
        &mut r_auth_setup_rng,
    )
    .expect("R_auth setup must succeed");
    let r_auth_setup_ms = r_auth_setup_start.elapsed().as_millis();

    let mut r_auth_prove_rng = StdRng::seed_from_u64(0x5231_5f33_3138_5f70);
    let r_auth_prove_start = Instant::now();
    let r_auth_proof = Groth16::<Bls12_381>::prove(
        &r_auth_pk,
        AuthScopeChainCircuit::new(witness),
        &mut r_auth_prove_rng,
    )
    .expect("R_auth proof must succeed");
    let r_auth_prove_ms = r_auth_prove_start.elapsed().as_millis();

    let r_auth_verify_start = Instant::now();
    let r_auth_verify_ok =
        Groth16::<Bls12_381>::verify(&r_auth_vk, &r_auth_inputs_vec, &r_auth_proof)
            .expect("R_auth verification must not error");
    let r_auth_verify_ms = r_auth_verify_start.elapsed().as_millis();
    assert!(r_auth_verify_ok, "R_auth fixture proof must verify");

    let nonce = Fr::from(B318_NONCE);
    let edge_set = tv1_edge_set();
    let main_b318_circuit = b318_circuit(r_auth_pi.o2_request_commit, nonce, &edge_set);
    let main_b318_inputs = b318_inputs(&main_b318_circuit);

    assert_eq!(
        r_auth_pi.allocation_state_commit,
        main_b318_inputs.expected_allocation_state_commit
    );
    assert_eq!(
        r_auth_pi.o2_request_commit,
        main_b318_inputs.expected_o2_request_commit
    );
    assert_eq!(
        r_auth_pi.o2_edge_binding_commit,
        main_b318_inputs.expected_o2_edge_binding_commit
    );

    let mut b318_setup_rng = StdRng::seed_from_u64(0x6233_3138_5f73_3031);
    let b318_setup_start = Instant::now();
    let (b318_pk, b318_vk) = Groth16::<Bls12_381>::setup(main_b318_circuit, &mut b318_setup_rng)
        .expect("B3.1.8 setup must succeed");
    let b318_setup_ms = b318_setup_start.elapsed().as_millis();

    let b318_prove_start = Instant::now();
    let b318 = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(r_auth_pi.o2_request_commit, nonce, &edge_set),
        0x6233_3138_5f70_3031,
    );
    let b318_prove_ms = b318_prove_start.elapsed().as_millis();

    let b318_verify_start = Instant::now();
    assert!(
        Groth16::<Bls12_381>::verify(&b318_vk, &b318.inputs.as_vec(), &b318.proof)
            .expect("B3.1.8 verification must not error"),
        "main B3.1.8 fixture proof must verify"
    );
    let b318_verify_ms = b318_verify_start.elapsed().as_millis();

    let alt_allocation = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(
            r_auth_pi.o2_request_commit,
            nonce,
            &alternate_allocation_edge_set(),
        ),
        0x6233_3138_5f70_3032,
    );
    assert_ne!(
        b318.inputs.expected_allocation_state_commit,
        alt_allocation.inputs.expected_allocation_state_commit
    );

    let alt_request = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(
            r_auth_pi.o2_request_commit + Fr::from(1u64),
            nonce,
            &edge_set,
        ),
        0x6233_3138_5f70_3033,
    );
    assert_ne!(
        b318.inputs.expected_o2_request_commit,
        alt_request.inputs.expected_o2_request_commit
    );

    let alt_edge_binding = prove_b318(
        &b318_pk,
        &b318_vk,
        b318_circuit(
            r_auth_pi.o2_request_commit,
            nonce + Fr::from(1u64),
            &edge_set,
        ),
        0x6233_3138_5f70_3034,
    );
    assert_eq!(
        b318.inputs.expected_allocation_state_commit,
        alt_edge_binding.inputs.expected_allocation_state_commit
    );
    assert_eq!(
        b318.inputs.expected_o2_request_commit,
        alt_edge_binding.inputs.expected_o2_request_commit
    );
    assert_ne!(
        b318.inputs.expected_o2_edge_binding_commit,
        alt_edge_binding.inputs.expected_o2_edge_binding_commit
    );

    eprintln!(
        "R_AUTH_SETUP_MS={r_auth_setup_ms} R_AUTH_PROVE_MS={r_auth_prove_ms} R_AUTH_VERIFY_MS={r_auth_verify_ms}"
    );
    eprintln!(
        "B318_SETUP_MS={b318_setup_ms} B318_PROVE_MS={b318_prove_ms} B318_VERIFY_MS={b318_verify_ms}"
    );

    let trusted_resource_edge_root_commit = r_auth_pi.resource_edge_root_commit;
    Fixture {
        r_auth_vk,
        r_auth_proof,
        r_auth_inputs: r_auth_pi,
        b318_vk,
        b318,
        b318_alt_allocation: alt_allocation,
        b318_alt_request: alt_request,
        b318_alt_edge_binding: alt_edge_binding,
        trusted_resource_edge_root_commit,
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(build_fixture)
}

fn verifier() -> RAuthB318DualProofVerifier {
    let f = fixture();
    RAuthB318DualProofVerifier::new(&f.r_auth_vk, &f.b318_vk)
}

#[test]
fn public_input_counts_and_shared_anchor_order_are_frozen() {
    assert_eq!(R_AUTH_PUBLIC_INPUT_COUNT, 13);
    assert!(B318PublicInputs::from_slice(&fixture().b318.inputs.as_vec()).is_ok());

    let f = fixture();
    let r_auth_vec = f.r_auth_inputs.as_vec();
    assert_eq!(r_auth_vec.len(), 13);
    assert_eq!(r_auth_vec[7], f.r_auth_inputs.o2_request_commit);
    assert_eq!(r_auth_vec[10], f.r_auth_inputs.allocation_state_commit);
    assert_eq!(r_auth_vec[11], f.r_auth_inputs.o2_edge_binding_commit);
    assert_eq!(r_auth_vec[12], f.r_auth_inputs.resource_edge_root_commit);
}

#[test]
fn r_auth_b318_shared_anchors_and_proofs_are_accepted() {
    let f = fixture();
    let start = Instant::now();
    let result = verifier().verify_dual_proof(
        &f.r_auth_proof,
        &f.r_auth_inputs,
        &f.b318.proof,
        &f.b318.inputs,
        f.trusted_resource_edge_root_commit,
    );
    let combined_verify_ms = start.elapsed().as_millis();
    assert_eq!(result, Ok(()));
    eprintln!("R_AUTH_B318_COMBINED_VERIFY_MS={combined_verify_ms}");
}

#[test]
fn invalid_r_auth_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(
            &f.b318.proof,
            &f.r_auth_inputs,
            &f.b318.proof,
            &f.b318.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::InvalidRAuthProof)
    );
}

#[test]
fn invalid_b318_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.r_auth_proof,
            &f.b318.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::InvalidB318Proof)
    );
}

#[test]
fn valid_proofs_but_allocation_state_mismatch_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.b318_alt_allocation.proof,
            &f.b318_alt_allocation.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::AllocationStateCommitMismatch)
    );
}

#[test]
fn valid_proofs_but_request_commit_mismatch_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.b318_alt_request.proof,
            &f.b318_alt_request.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::RequestCommitMismatch)
    );
}

#[test]
fn valid_proofs_but_edge_binding_mismatch_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.b318_alt_edge_binding.proof,
            &f.b318_alt_edge_binding.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::EdgeBindingCommitMismatch)
    );
}

#[test]
fn valid_proofs_but_untrusted_resource_root_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.b318.proof,
            &f.b318.inputs,
            f.trusted_resource_edge_root_commit + Fr::from(1u64),
        ),
        Err(RAuthB318VerificationError::UntrustedResourceEdgeRootCommitment)
    );
}

#[test]
fn swapped_verifying_keys_are_rejected() {
    let f = fixture();
    let swapped = RAuthB318DualProofVerifier::new(&f.b318_vk, &f.r_auth_vk);
    assert_eq!(
        swapped.verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.b318.proof,
            &f.b318.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::InvalidRAuthProof)
    );
}

#[test]
fn wrong_r_auth_public_input_is_rejected() {
    let f = fixture();
    let mut wrong_inputs = f.r_auth_inputs.clone();
    wrong_inputs.root_authorization_commit += Fr::from(1u64);
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &wrong_inputs,
            &f.b318.proof,
            &f.b318.inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::InvalidRAuthProof)
    );
}

#[test]
fn wrong_b318_public_input_is_rejected() {
    let f = fixture();
    let mut wrong_inputs = f.b318.inputs;
    wrong_inputs.expected_allocation_state_commit += Fr::from(1u64);
    assert_eq!(
        verifier().verify_dual_proof(
            &f.r_auth_proof,
            &f.r_auth_inputs,
            &f.b318.proof,
            &wrong_inputs,
            f.trusted_resource_edge_root_commit,
        ),
        Err(RAuthB318VerificationError::InvalidB318Proof)
    );
}
