use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_1_b3_cross_proof_verifier::{
    DualProofVerifier, O2PublicInputs, VerificationError, B318_PUBLIC_INPUT_COUNT,
    O2_PUBLIC_INPUT_COUNT,
};
use p2_5_1_b3_e2e_composition::{normalize_and_prepare_b318, PreparationError};
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, tv1_account, tv1_edge_set_two, Edge,
};
use p2_5_1_b3_host_boundary::NormalizeError;
use std::sync::OnceLock;

const SLOTS: usize = 2;
const COUNT: usize = 2;

struct E2eFixture {
    o2_vk: VerifyingKey<Bls12_381>,
    o2_inputs: Vec<Fr>,
    o2_proof: Proof<Bls12_381>,
    b318_vk: VerifyingKey<Bls12_381>,
    b318_inputs: Vec<Fr>,
    b318_proof: Proof<Bls12_381>,
    b318_alt_inputs: Vec<Fr>,
    b318_alt_proof: Proof<Bls12_381>,
}

fn nonce() -> Fr {
    Fr::from(20_261_202u64)
}

fn raw_edges() -> Vec<Edge> {
    tv1_edge_set_two().edges
}

fn reversed_raw_edges() -> Vec<Edge> {
    let mut edges = raw_edges();
    edges.reverse();
    edges
}

fn canonical_edge_ids(edges: &[Edge]) -> Vec<String> {
    edges.iter().map(|edge| edge.edge_id.clone()).collect()
}

fn build_fixture() -> E2eFixture {
    // Fixed seeds are test-only reproducibility material, not production keys.
    let mut o2_setup_rng = StdRng::seed_from_u64(0x6532_5f30_3031);
    let o2_artifacts =
        opt_identity_direct::setup(&mut o2_setup_rng).expect("O2 setup must succeed");

    let o2_witness = valid_witness();
    let o2_public = opt_identity_direct::public_inputs_from_witness(&o2_witness);
    let o2_inputs = o2_public.as_vec();
    let mut o2_prove_rng = StdRng::seed_from_u64(0x6532_5f70_3031);
    let o2_proof =
        opt_identity_direct::prove(&o2_artifacts.pk, &o2_public, &o2_witness, &mut o2_prove_rng)
            .expect("O2 proof must succeed");
    assert!(
        opt_identity_direct::verify_raw(&o2_artifacts.vk, &o2_inputs, &o2_proof),
        "O2 fixture proof must verify under its own VK"
    );

    let o2_typed = O2PublicInputs::from_slice(&o2_inputs).expect("O2 public input order");
    assert_eq!(o2_typed.request_commit, o2_public.request_commit);

    let account = tv1_account();
    let prepared = normalize_and_prepare_b318::<SLOTS, COUNT>(
        &account,
        reversed_raw_edges(),
        0,
        o2_typed.request_commit,
        nonce(),
    )
    .expect("valid reversed edges must prepare");
    assert_eq!(
        canonical_edge_ids(prepared.canonical_edges().edge_set().edges.as_slice()),
        vec!["edge-a-b", "edge-a-c"]
    );
    assert_eq!(
        prepared.public_inputs().expected_o2_request_commit,
        o2_typed.request_commit
    );
    assert_eq!(
        prepared.public_inputs().expected_allocation_state_commit,
        allocation_state_commit(
            &account.allocation_id,
            account.commit(),
            prepared.canonical_edges().edge_set_commit()
        )
    );
    let b318_inputs = prepared.public_inputs().as_vec();

    let mut b318_setup_rng = StdRng::seed_from_u64(0x6532_5f73_3031);
    let (b318_pk, b318_vk) =
        Groth16::<Bls12_381>::setup(prepared.circuit().clone(), &mut b318_setup_rng)
            .expect("B3.1.8 setup must succeed");
    let mut b318_prove_rng = StdRng::seed_from_u64(0x6532_5f70_3031);
    let b318_proof =
        Groth16::<Bls12_381>::prove(&b318_pk, prepared.circuit().clone(), &mut b318_prove_rng)
            .expect("B3.1.8 proof must succeed");
    assert!(
        Groth16::<Bls12_381>::verify(&b318_vk, &b318_inputs, &b318_proof)
            .expect("B3.1.8 verification must not error"),
        "B3.1.8 fixture proof must verify under its own VK"
    );

    // The alternate B3.1.8 proof is generated from the same circuit shape and
    // the same PK, so it is genuinely valid for a different request_commit.
    let alternate_request_commit = o2_typed.request_commit + Fr::from(1u64);
    let alt_prepared = normalize_and_prepare_b318::<SLOTS, COUNT>(
        &account,
        reversed_raw_edges(),
        0,
        alternate_request_commit,
        nonce(),
    )
    .expect("alternate request must prepare");
    let b318_alt_inputs = alt_prepared.public_inputs().as_vec();
    let mut b318_alt_prove_rng = StdRng::seed_from_u64(0x6532_5f70_3032);
    let b318_alt_proof = Groth16::<Bls12_381>::prove(
        &b318_pk,
        alt_prepared.circuit().clone(),
        &mut b318_alt_prove_rng,
    )
    .expect("alternate B3.1.8 proof must succeed");
    assert!(
        Groth16::<Bls12_381>::verify(&b318_vk, &b318_alt_inputs, &b318_alt_proof)
            .expect("alternate B3.1.8 verification must not error"),
        "alternate B3.1.8 proof must verify under its own VK and public inputs"
    );
    assert_ne!(b318_inputs[1], b318_alt_inputs[1]);

    E2eFixture {
        o2_vk: o2_artifacts.vk,
        o2_inputs,
        o2_proof,
        b318_vk,
        b318_inputs,
        b318_proof,
        b318_alt_inputs,
        b318_alt_proof,
    }
}

fn fixture() -> &'static E2eFixture {
    static FIXTURE: OnceLock<E2eFixture> = OnceLock::new();
    FIXTURE.get_or_init(build_fixture)
}

fn verifier() -> DualProofVerifier {
    let f = fixture();
    DualProofVerifier::new(&f.o2_vk, &f.b318_vk)
}

#[test]
fn canonical_edges_drive_prepared_public_inputs() {
    let account = tv1_account();
    let request_commit = Fr::from(123_456u64);
    let prepared = normalize_and_prepare_b318::<SLOTS, COUNT>(
        &account,
        reversed_raw_edges(),
        0,
        request_commit,
        nonce(),
    )
    .expect("valid input must prepare");

    assert_eq!(
        canonical_edge_ids(prepared.canonical_edges().edge_set().edges.as_slice()),
        vec!["edge-a-b", "edge-a-c"]
    );
    assert_eq!(
        prepared.canonical_edges().edge_set_commit(),
        prepared.canonical_edges().edge_set().commit()
    );
    assert_eq!(
        prepared.public_inputs().expected_o2_request_commit,
        request_commit
    );
    assert_eq!(
        prepared.circuit().expected_o2_request_commit,
        request_commit
    );
    assert_eq!(
        prepared.public_inputs().expected_allocation_state_commit,
        allocation_state_commit(
            &account.allocation_id,
            account.commit(),
            prepared.canonical_edges().edge_set_commit()
        )
    );
    assert_eq!(
        prepared.public_inputs().as_vec().len(),
        B318_PUBLIC_INPUT_COUNT
    );
}

#[test]
fn end_to_end_dual_proof_succeeds() {
    let f = fixture();
    assert_eq!(f.o2_inputs.len(), O2_PUBLIC_INPUT_COUNT);
    assert_eq!(f.b318_inputs.len(), B318_PUBLIC_INPUT_COUNT);
    assert_eq!(f.o2_inputs[1], f.b318_inputs[1]);

    assert_eq!(
        verifier().verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &f.b318_inputs),
        Ok(())
    );
}

#[test]
fn valid_alternate_request_b318_proof_is_rejected_by_request_linkage() {
    let f = fixture();
    assert!(
        opt_identity_direct::verify_raw(&f.o2_vk, &f.o2_inputs, &f.o2_proof),
        "original O2 proof must verify individually"
    );
    assert!(
        Groth16::<Bls12_381>::verify(&f.b318_vk, &f.b318_alt_inputs, &f.b318_alt_proof)
            .expect("alternate B3.1.8 verification must not error"),
        "alternate B3.1.8 proof must verify individually"
    );
    assert_ne!(f.o2_inputs[1], f.b318_alt_inputs[1]);

    assert_eq!(
        verifier().verify_dual_proof(
            &f.o2_proof,
            &f.o2_inputs,
            &f.b318_alt_proof,
            &f.b318_alt_inputs
        ),
        Err(VerificationError::RequestCommitMismatch)
    );
}

#[test]
fn host_normalization_fail_closed_precedes_proof_preparation() {
    let account = tv1_account();
    let request_commit = Fr::from(99u64);

    let mut duplicate = raw_edges();
    duplicate[1].edge_id = duplicate[0].edge_id.clone();
    assert_eq!(
        normalize_and_prepare_b318::<SLOTS, COUNT>(&account, duplicate, 0, request_commit, nonce())
            .unwrap_err(),
        PreparationError::Normalize(NormalizeError::DuplicateRawEdgeId)
    );

    let mut illegal_status = raw_edges();
    illegal_status[0].status = 7;
    illegal_status[0].closed_present = false;
    illegal_status[0].closed_version = 0;
    assert_eq!(
        normalize_and_prepare_b318::<SLOTS, COUNT>(
            &account,
            illegal_status,
            0,
            request_commit,
            nonce()
        )
        .unwrap_err(),
        PreparationError::Normalize(NormalizeError::InvalidEdgeStatus)
    );

    let mut missing_closed_present = raw_edges();
    missing_closed_present[0].status = 6;
    missing_closed_present[0].closed_present = false;
    missing_closed_present[0].closed_version = 0;
    assert_eq!(
        normalize_and_prepare_b318::<SLOTS, COUNT>(
            &account,
            missing_closed_present,
            0,
            request_commit,
            nonce()
        )
        .unwrap_err(),
        PreparationError::Normalize(NormalizeError::ClosedPresentMismatch)
    );
}

#[test]
fn preparation_rejects_invalid_shapes_counts_and_index_without_panicking() {
    let account = tv1_account();
    let request_commit = Fr::from(9u64);

    assert_eq!(
        normalize_and_prepare_b318::<2, 0>(&account, Vec::new(), 0, request_commit, nonce())
            .unwrap_err(),
        PreparationError::InvalidCircuitShape
    );
    assert_eq!(
        normalize_and_prepare_b318::<1, 2>(&account, raw_edges(), 0, request_commit, nonce())
            .unwrap_err(),
        PreparationError::InvalidCircuitShape
    );
    assert_eq!(
        normalize_and_prepare_b318::<2, 2>(
            &account,
            vec![raw_edges()[0].clone()],
            0,
            request_commit,
            nonce()
        )
        .unwrap_err(),
        PreparationError::EdgeCountMismatch
    );
    assert_eq!(
        normalize_and_prepare_b318::<2, 2>(&account, raw_edges(), 2, request_commit, nonce())
            .unwrap_err(),
        PreparationError::TargetIndexOutOfRange
    );
}
