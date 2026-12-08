use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, Ac1Witness};
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    public_inputs_native, refresh_request_bindings_native, request_ref_native,
    valid_chain_with_depth, AuthScopeChainWitness, PublicInputs, MAX_DEPTH,
};
use p2_5_1_b3_3_1_auth_scope_chain::AuthScopeChainCircuit;
use p2_5_1_b3_cross_proof_verifier::{
    B318PublicInputs, O2PublicInputs, O2RAuthB318ThreeProofVerifier, RAuthB318DualProofVerifier,
    RAuthB318VerificationError, ThreeProofBundle, ThreeProofVerificationError,
    O2_PUBLIC_INPUT_COUNT, R_AUTH_PUBLIC_INPUT_COUNT,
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

struct O2Artifact {
    proof: Proof<Bls12_381>,
    inputs: O2PublicInputs,
}

struct Fixture {
    o2_vk: VerifyingKey<Bls12_381>,
    o2: O2Artifact,
    o2_alt_request: O2Artifact,
    o2_alt_op_digest: O2Artifact,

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
    // The AC-1 circuit equality-constrains authorized_op/target to concrete
    // op/target. Keep them aligned with the R_auth-bound operation values.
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
) -> O2Artifact {
    let mut rng = StdRng::seed_from_u64(seed);
    let proof =
        opt_identity_direct::prove(pk, public, witness, &mut rng).expect("O2 proof must succeed");
    assert!(
        opt_identity_direct::verify_raw(vk, &public.as_vec(), &proof),
        "O2 fixture proof must verify under its own VK"
    );
    O2Artifact {
        proof,
        inputs: o2_public_inputs(public),
    }
}

fn build_fixture() -> Fixture {
    // Fixed seeds are test-only reproducibility material, not production keys.
    let witness = r_auth_witness();
    let r_auth_pi = public_inputs_native(&witness);
    let r_auth_inputs_vec = r_auth_pi.as_vec();
    assert_eq!(r_auth_inputs_vec.len(), R_AUTH_PUBLIC_INPUT_COUNT);

    // O2 AC-1 witness is derived from the R_auth witness, not from a separate
    // hand-written set of equal public inputs.
    let o2_witness = r_auth_bound_o2_witness(&witness);
    let o2_public = opt_identity_direct::public_inputs_from_witness(&o2_witness);
    let o2_inputs = o2_public_inputs(&o2_public);
    let o2_inputs_vec = o2_public.as_vec();
    assert_eq!(o2_inputs_vec.len(), O2_PUBLIC_INPUT_COUNT);
    assert_eq!(o2_inputs.request_commit, r_auth_pi.o2_request_commit);
    assert_eq!(o2_inputs.policy_version, r_auth_pi.o2_policy_version);
    assert_eq!(o2_inputs.op_digest, r_auth_pi.o2_op_digest);

    let mut o2_setup_rng = StdRng::seed_from_u64(0x4f32_5f73_6574_7031);
    let o2_setup_start = Instant::now();
    let o2_artifacts =
        opt_identity_direct::setup(&mut o2_setup_rng).expect("O2 setup must succeed");
    let o2_setup_ms = o2_setup_start.elapsed().as_millis();

    let o2_prove_start = Instant::now();
    let o2 = prove_o2(
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        &o2_public,
        &o2_witness,
        0x4f32_5f70_3031,
    );
    let o2_prove_ms = o2_prove_start.elapsed().as_millis();
    let o2_verify_start = Instant::now();
    assert!(
        opt_identity_direct::verify_raw(&o2_artifacts.vk, &o2_inputs_vec, &o2.proof),
        "main O2 fixture proof must verify under its own VK"
    );
    let o2_verify_ms = o2_verify_start.elapsed().as_millis();

    // Valid O2 proof with a different request_commit. Changing request_ref
    // also changes op_digest, but the verifier checks request_commit first.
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
    assert_ne!(
        o2.inputs.request_commit,
        o2_alt_request.inputs.request_commit
    );

    // Valid O2 proof with the same request_commit and policy_version but a
    // different op_digest. anchor_tag is part of the AC-1 operation digest and
    // is not part of the request_commit preimage.
    let mut o2_op_alt_witness = o2_witness.clone();
    o2_op_alt_witness.anchor_tag += Fr::from(1u64);
    let o2_op_alt_public = opt_identity_direct::public_inputs_from_witness(&o2_op_alt_witness);
    let o2_alt_op_digest = prove_o2(
        &o2_artifacts.pk,
        &o2_artifacts.vk,
        &o2_op_alt_public,
        &o2_op_alt_witness,
        0x4f32_5f70_3033,
    );
    assert_eq!(
        o2.inputs.request_commit,
        o2_alt_op_digest.inputs.request_commit
    );
    assert_eq!(
        o2.inputs.policy_version,
        o2_alt_op_digest.inputs.policy_version
    );
    assert_ne!(o2.inputs.op_digest, o2_alt_op_digest.inputs.op_digest);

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

    eprintln!("O2_SETUP_MS={o2_setup_ms} O2_PROVE_MS={o2_prove_ms} O2_VERIFY_MS={o2_verify_ms}");
    eprintln!(
        "R_AUTH_SETUP_MS={r_auth_setup_ms} R_AUTH_PROVE_MS={r_auth_prove_ms} R_AUTH_VERIFY_MS={r_auth_verify_ms}"
    );
    eprintln!(
        "B318_SETUP_MS={b318_setup_ms} B318_PROVE_MS={b318_prove_ms} B318_VERIFY_MS={b318_verify_ms}"
    );

    let trusted_resource_edge_root_commit = r_auth_pi.resource_edge_root_commit;
    Fixture {
        o2_vk: o2_artifacts.vk,
        o2,
        o2_alt_request,
        o2_alt_op_digest,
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

fn three_verifier() -> O2RAuthB318ThreeProofVerifier {
    let f = fixture();
    O2RAuthB318ThreeProofVerifier::new(&f.o2_vk, &f.r_auth_vk, &f.b318_vk)
}

#[test]
fn public_input_counts_and_shared_anchor_order_are_frozen() {
    assert_eq!(R_AUTH_PUBLIC_INPUT_COUNT, 17);
    assert!(B318PublicInputs::from_slice(&fixture().b318.inputs.as_vec()).is_ok());

    let f = fixture();
    let r_auth_vec = f.r_auth_inputs.as_vec();
    assert_eq!(r_auth_vec.len(), 17);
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

// ---- P2.5.1-B.3.3.5.3 three-proof integration -----------------------------

#[test]
fn three_valid_proofs_with_all_shared_anchors_are_accepted() {
    let f = fixture();
    assert_eq!(O2_PUBLIC_INPUT_COUNT, 5);
    assert_eq!(R_AUTH_PUBLIC_INPUT_COUNT, 17);
    assert_eq!(
        f.o2.inputs.request_commit,
        f.r_auth_inputs.o2_request_commit
    );
    assert_eq!(
        f.o2.inputs.policy_version,
        f.r_auth_inputs.o2_policy_version
    );
    assert_eq!(f.o2.inputs.op_digest, f.r_auth_inputs.o2_op_digest);
    assert_eq!(
        f.r_auth_inputs.allocation_state_commit,
        f.b318.inputs.expected_allocation_state_commit
    );
    assert_eq!(
        f.r_auth_inputs.o2_request_commit,
        f.b318.inputs.expected_o2_request_commit
    );
    assert_eq!(
        f.r_auth_inputs.o2_edge_binding_commit,
        f.b318.inputs.expected_o2_edge_binding_commit
    );

    let start = Instant::now();
    let bundle = ThreeProofBundle {
        o2_proof: &f.o2.proof,
        o2_inputs: &f.o2.inputs,
        r_auth_proof: &f.r_auth_proof,
        r_auth_inputs: &f.r_auth_inputs,
        b318_proof: &f.b318.proof,
        b318_inputs: &f.b318.inputs,
        trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
    };
    let result = three_verifier().verify_three_proof(&bundle);
    let combined_verify_ms = start.elapsed().as_millis();
    assert_eq!(result, Ok(()));
    eprintln!("THREE_PROOF_COMBINED_VERIFY_MS={combined_verify_ms}");
}

#[test]
fn invalid_o2_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.b318.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::InvalidO2Proof)
    );
}

#[test]
fn three_proof_invalid_r_auth_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.b318.proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::InvalidRAuthProof)
    );
}

#[test]
fn three_proof_invalid_b318_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.r_auth_proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::InvalidB318Proof)
    );
}

#[test]
fn valid_o2_proof_but_request_mismatch_is_rejected() {
    let f = fixture();
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2_alt_request.proof,
            o2_inputs: &f.o2_alt_request.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::O2RequestCommitMismatch)
    );
}

#[test]
fn valid_o2_proof_but_op_digest_mismatch_is_rejected() {
    let f = fixture();
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2_alt_op_digest.proof,
            o2_inputs: &f.o2_alt_op_digest.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::O2OpDigestMismatch)
    );
}

// P2.5.1-B.3.3.5.3-R1: R_auth -> B318 anchor mismatches through the three-proof path.

#[test]
fn three_proof_valid_proofs_but_allocation_state_mismatch_is_rejected() {
    let f = fixture();
    assert_ne!(
        f.r_auth_inputs.allocation_state_commit,
        f.b318_alt_allocation
            .inputs
            .expected_allocation_state_commit
    );
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318_alt_allocation.proof,
            b318_inputs: &f.b318_alt_allocation.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::AllocationStateCommitMismatch)
    );
}

#[test]
fn three_proof_valid_proofs_but_b318_request_commit_mismatch_is_rejected() {
    let f = fixture();
    assert_ne!(
        f.r_auth_inputs.o2_request_commit,
        f.b318_alt_request.inputs.expected_o2_request_commit
    );
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318_alt_request.proof,
            b318_inputs: &f.b318_alt_request.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::RAuthB318RequestCommitMismatch)
    );
}

#[test]
fn three_proof_valid_proofs_but_edge_binding_mismatch_is_rejected() {
    let f = fixture();
    assert_ne!(
        f.r_auth_inputs.o2_edge_binding_commit,
        f.b318_alt_edge_binding
            .inputs
            .expected_o2_edge_binding_commit
    );
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318_alt_edge_binding.proof,
            b318_inputs: &f.b318_alt_edge_binding.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::EdgeBindingCommitMismatch)
    );
}

#[test]
fn wrong_o2_policy_version_is_rejected() {
    let f = fixture();
    let mut wrong_inputs = f.o2.inputs;
    wrong_inputs.policy_version = Fr::from(0u64);
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &wrong_inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::InvalidO2Proof)
    );
}

#[test]
fn swapped_o2_verifying_key_is_rejected() {
    let f = fixture();
    let swapped = O2RAuthB318ThreeProofVerifier::new(&f.r_auth_vk, &f.o2_vk, &f.b318_vk);
    assert_eq!(
        swapped.verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::InvalidO2Proof)
    );
}

#[test]
fn wrong_o2_public_input_is_rejected() {
    let f = fixture();
    let mut wrong_inputs = f.o2.inputs;
    wrong_inputs.approval_tag += Fr::from(1u64);
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &wrong_inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit,
        }),
        Err(ThreeProofVerificationError::InvalidO2Proof)
    );
}

#[test]
fn untrusted_resource_root_is_rejected() {
    let f = fixture();
    assert_eq!(
        three_verifier().verify_three_proof(&ThreeProofBundle {
            o2_proof: &f.o2.proof,
            o2_inputs: &f.o2.inputs,
            r_auth_proof: &f.r_auth_proof,
            r_auth_inputs: &f.r_auth_inputs,
            b318_proof: &f.b318.proof,
            b318_inputs: &f.b318.inputs,
            trusted_resource_edge_root_commit: f.trusted_resource_edge_root_commit + Fr::from(1u64),
        }),
        Err(ThreeProofVerificationError::UntrustedResourceEdgeRootCommitment)
    );
}
