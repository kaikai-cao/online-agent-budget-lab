use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_1_b3_cross_proof_verifier::{
    B318PublicInputs, DualProofVerifier, O2PublicInputs, VerificationError,
    B318_PUBLIC_INPUT_COUNT, O2_PUBLIC_INPUT_COUNT,
};
use p2_5_1_b3_groth16_spike::circuit::O2RequestBoundMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{tv1_account, tv1_edge_set};
use std::sync::OnceLock;

const SLOTS: usize = 2;
const COUNT: usize = 1;

struct DualFixture {
    o2_vk: VerifyingKey<Bls12_381>,
    o2_inputs: Vec<Fr>,
    o2_proof: Proof<Bls12_381>,
    o2_alt_proof: Proof<Bls12_381>,

    b318_vk: VerifyingKey<Bls12_381>,
    b318_inputs: Vec<Fr>,
    b318_proof: Proof<Bls12_381>,
    b318_alt_inputs: Vec<Fr>,
    b318_alt_proof: Proof<Bls12_381>,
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

fn b318_public_inputs(circuit: &O2RequestBoundMembershipCircuit<SLOTS, COUNT>) -> Vec<Fr> {
    vec![
        circuit.expected_allocation_state_commit,
        circuit.expected_o2_request_commit,
        circuit.expected_o2_edge_binding_commit,
    ]
}

fn build_fixture() -> DualFixture {
    // Fixed seeds are test-only reproducibility material, not production keys.
    let mut o2_setup_rng = StdRng::seed_from_u64(0x625f_3131_5f30_3031);
    let o2_artifacts =
        opt_identity_direct::setup(&mut o2_setup_rng).expect("O2 setup must succeed");

    let o2_witness = valid_witness();
    let o2_public = opt_identity_direct::public_inputs_from_witness(&o2_witness);
    let o2_inputs = o2_public.as_vec();
    let mut o2_prove_rng = StdRng::seed_from_u64(0x625f_3131_5f70_3031);
    let o2_proof =
        opt_identity_direct::prove(&o2_artifacts.pk, &o2_public, &o2_witness, &mut o2_prove_rng)
            .expect("O2 proof must succeed");
    assert!(
        opt_identity_direct::verify_raw(&o2_artifacts.vk, &o2_inputs, &o2_proof),
        "O2 fixture proof must verify under its own VK"
    );

    // A second O2 proof for a different statement. It shares the O2 request_commit
    // but is invalid under the main O2 public inputs because approval_tag changes.
    let mut o2_alt_witness = o2_witness.clone();
    o2_alt_witness.rho_tag += Fr::from(1u64);
    let o2_alt_public = opt_identity_direct::public_inputs_from_witness(&o2_alt_witness);
    let o2_alt_inputs = o2_alt_public.as_vec();
    let mut o2_alt_prove_rng = StdRng::seed_from_u64(0x625f_3131_5f70_3032);
    let o2_alt_proof = opt_identity_direct::prove(
        &o2_artifacts.pk,
        &o2_alt_public,
        &o2_alt_witness,
        &mut o2_alt_prove_rng,
    )
    .expect("alternate O2 proof must succeed");
    assert!(
        opt_identity_direct::verify_raw(&o2_artifacts.vk, &o2_alt_inputs, &o2_alt_proof),
        "alternate O2 fixture proof must verify under its own inputs"
    );
    assert_ne!(o2_inputs[0], o2_alt_inputs[0], "approval_tag must change");
    assert_eq!(
        o2_inputs[1], o2_alt_inputs[1],
        "O2 request_commit must stay fixed in this invalid-proof fixture"
    );

    let nonce = Fr::from(20_261_202u64);
    let circuit = b318_circuit(o2_public.request_commit, nonce);
    let b318_inputs = b318_public_inputs(&circuit);
    let mut b318_setup_rng = StdRng::seed_from_u64(0x6233_3138_5f73_3031);
    let (b318_pk, b318_vk) = Groth16::<Bls12_381>::setup(circuit.clone(), &mut b318_setup_rng)
        .expect("B3.1.8 setup must succeed");
    let mut b318_prove_rng = StdRng::seed_from_u64(0x6233_3138_5f70_3031);
    let b318_proof = Groth16::<Bls12_381>::prove(&b318_pk, circuit, &mut b318_prove_rng)
        .expect("B3.1.8 proof must succeed");
    assert!(
        Groth16::<Bls12_381>::verify(&b318_vk, &b318_inputs, &b318_proof)
            .expect("B3.1.8 verification must not error"),
        "B3.1.8 fixture proof must verify under its own VK"
    );

    // A second B3.1.8 proof for a different request_commit, using the same
    // independently generated B3.1.8 PK/VK. This isolates request mismatch.
    let alternate_request_commit = o2_public.request_commit + Fr::from(1u64);
    let alt_circuit = b318_circuit(alternate_request_commit, nonce);
    let b318_alt_inputs = b318_public_inputs(&alt_circuit);
    let mut b318_alt_prove_rng = StdRng::seed_from_u64(0x6233_3138_5f70_3032);
    let b318_alt_proof =
        Groth16::<Bls12_381>::prove(&b318_pk, alt_circuit, &mut b318_alt_prove_rng)
            .expect("alternate B3.1.8 proof must succeed");
    assert!(
        Groth16::<Bls12_381>::verify(&b318_vk, &b318_alt_inputs, &b318_alt_proof)
            .expect("alternate B3.1.8 verification must not error"),
        "alternate B3.1.8 fixture proof must verify under its own inputs"
    );
    assert_ne!(
        b318_inputs[1], b318_alt_inputs[1],
        "alternate request_commit must differ"
    );

    DualFixture {
        o2_vk: o2_artifacts.vk,
        o2_inputs,
        o2_proof,
        o2_alt_proof,
        b318_vk,
        b318_inputs,
        b318_proof,
        b318_alt_inputs,
        b318_alt_proof,
    }
}

fn fixture() -> &'static DualFixture {
    static FIXTURE: OnceLock<DualFixture> = OnceLock::new();
    FIXTURE.get_or_init(build_fixture)
}

fn verifier() -> DualProofVerifier {
    let f = fixture();
    DualProofVerifier::new(&f.o2_vk, &f.b318_vk)
}

#[test]
fn typed_public_inputs_follow_frozen_orders() {
    assert_eq!(O2_PUBLIC_INPUT_COUNT, 5);
    assert_eq!(B318_PUBLIC_INPUT_COUNT, 3);

    let f = fixture();
    let o2 = O2PublicInputs::from_slice(&f.o2_inputs).expect("O2 input count must be 5");
    assert_eq!(o2.request_commit, f.o2_inputs[1]);

    let b318 = B318PublicInputs::from_slice(&f.b318_inputs).expect("B3.1.8 input count must be 3");
    assert_eq!(b318.expected_o2_request_commit, f.b318_inputs[1]);

    let verifier = verifier();
    assert_eq!(
        verifier.verify_dual_typed(&f.o2_proof, &o2, &f.b318_proof, &b318),
        Ok(())
    );
}

#[test]
fn matching_request_commit_with_two_valid_proofs_is_accepted() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &f.b318_inputs),
        Ok(())
    );
}

#[test]
fn both_proofs_valid_but_request_commit_mismatch_is_rejected() {
    let f = fixture();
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
fn valid_o2_with_invalid_b318_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_alt_proof, &f.b318_inputs),
        Err(VerificationError::InvalidB318Proof)
    );
}

#[test]
fn invalid_o2_with_valid_b318_proof_is_rejected() {
    let f = fixture();
    assert_eq!(
        verifier().verify_dual_proof(&f.o2_alt_proof, &f.o2_inputs, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidO2Proof)
    );
}

#[test]
fn swapped_verifying_keys_are_rejected() {
    let f = fixture();
    let swapped = DualProofVerifier::new(&f.b318_vk, &f.o2_vk);
    assert_eq!(
        swapped.verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidO2Proof)
    );
}

#[test]
fn invalid_o2_public_input_count_is_rejected() {
    let f = fixture();
    let v = verifier();

    let mut too_few = f.o2_inputs.clone();
    too_few.pop();
    assert_eq!(
        v.verify_dual_proof(&f.o2_proof, &too_few, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidO2PublicInputCount)
    );

    let mut too_many = f.o2_inputs.clone();
    too_many.push(Fr::from(99u64));
    assert_eq!(
        v.verify_dual_proof(&f.o2_proof, &too_many, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidO2PublicInputCount)
    );
}

#[test]
fn invalid_b318_public_input_count_is_rejected() {
    let f = fixture();
    let v = verifier();

    let mut too_few = f.b318_inputs.clone();
    too_few.pop();
    assert_eq!(
        v.verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &too_few),
        Err(VerificationError::InvalidB318PublicInputCount)
    );

    let mut too_many = f.b318_inputs.clone();
    too_many.push(Fr::from(99u64));
    assert_eq!(
        v.verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &too_many),
        Err(VerificationError::InvalidB318PublicInputCount)
    );
}

#[test]
fn o2_public_input_order_swap_is_rejected() {
    let f = fixture();
    let mut swapped = f.o2_inputs.clone();
    swapped.swap(0, 1);
    assert_eq!(
        verifier().verify_dual_proof(&f.o2_proof, &swapped, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidO2Proof)
    );
}

#[test]
fn b318_public_input_order_swap_is_rejected() {
    let f = fixture();
    let mut swapped = f.b318_inputs.clone();
    swapped.swap(0, 1);
    assert_eq!(
        verifier().verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &swapped),
        Err(VerificationError::InvalidB318Proof)
    );
}
