use agent_iam_zkp_ac1::ac1_witness::valid_witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::{CanonicalSerialize, Compress};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use p2_5_1_b3_cross_proof_verifier::{DualProofVerifier, VerificationError};
use p2_5_1_b3_groth16_spike::circuit::O2RequestBoundMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{tv1_account, tv1_edge_set};
use std::sync::OnceLock;

struct SameShapeFixture {
    o2_vk: VerifyingKey<Bls12_381>,
    o2_inputs: Vec<Fr>,
    o2_proof: Proof<Bls12_381>,
    alternate_o2_vk: VerifyingKey<Bls12_381>,

    b318_vk: VerifyingKey<Bls12_381>,
    b318_inputs: Vec<Fr>,
    b318_proof: Proof<Bls12_381>,
    alternate_b318_vk: VerifyingKey<Bls12_381>,
}

fn b318_circuit() -> O2RequestBoundMembershipCircuit<2, 1> {
    O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
        &tv1_account(),
        &tv1_edge_set(),
        0,
        Fr::from(0x5_1234u64),
        Fr::from(20_261_202u64),
    )
}

fn b318_inputs(circuit: &O2RequestBoundMembershipCircuit<2, 1>) -> Vec<Fr> {
    vec![
        circuit.expected_allocation_state_commit,
        circuit.expected_o2_request_commit,
        circuit.expected_o2_edge_binding_commit,
    ]
}

fn vk_bytes(vk: &VerifyingKey<Bls12_381>) -> Vec<u8> {
    let mut bytes = Vec::new();
    vk.serialize_with_mode(&mut bytes, Compress::Yes)
        .expect("VK serialization must succeed");
    bytes
}

fn build_fixture() -> SameShapeFixture {
    // Fixed seeds are reproducible test material only, not production keys.
    let o2_artifacts =
        opt_identity_direct::setup(&mut StdRng::seed_from_u64(0x625f_3131_5f30_3031))
            .expect("original O2 setup must succeed");
    let alternate_o2_artifacts =
        opt_identity_direct::setup(&mut StdRng::seed_from_u64(0xa2f0_3131_5f30_3031))
            .expect("alternate O2 setup must succeed");

    let o2_witness = valid_witness();
    let o2_public = opt_identity_direct::public_inputs_from_witness(&o2_witness);
    let o2_inputs = o2_public.as_vec();
    let o2_proof = opt_identity_direct::prove(
        &o2_artifacts.pk,
        &o2_public,
        &o2_witness,
        &mut StdRng::seed_from_u64(0x625f_3131_5f70_3031),
    )
    .expect("original O2 proof must succeed");

    let circuit = b318_circuit();
    let b318_inputs = b318_inputs(&circuit);
    let (b318_pk, b318_vk) = Groth16::<Bls12_381>::setup(
        circuit.clone(),
        &mut StdRng::seed_from_u64(0x6233_3138_5f73_3031),
    )
    .expect("original B3.1.8 setup must succeed");
    let b318_proof = Groth16::<Bls12_381>::prove(
        &b318_pk,
        circuit,
        &mut StdRng::seed_from_u64(0x6233_3138_5f70_3031),
    )
    .expect("original B3.1.8 proof must succeed");

    let alternate_circuit = b318_circuit();
    let (_, alternate_b318_vk) = Groth16::<Bls12_381>::setup(
        alternate_circuit,
        &mut StdRng::seed_from_u64(0xa2b3_3138_5f73_3031),
    )
    .expect("alternate B3.1.8 setup must succeed");

    assert_ne!(
        vk_bytes(&o2_artifacts.vk),
        vk_bytes(&alternate_o2_artifacts.vk),
        "alternate O2 VK must come from an independent setup"
    );
    assert_ne!(
        vk_bytes(&b318_vk),
        vk_bytes(&alternate_b318_vk),
        "alternate B3.1.8 VK must come from an independent setup"
    );

    SameShapeFixture {
        o2_vk: o2_artifacts.vk,
        o2_inputs,
        o2_proof,
        alternate_o2_vk: alternate_o2_artifacts.vk,
        b318_vk,
        b318_inputs,
        b318_proof,
        alternate_b318_vk,
    }
}

fn fixture() -> &'static SameShapeFixture {
    static FIXTURE: OnceLock<SameShapeFixture> = OnceLock::new();
    FIXTURE.get_or_init(build_fixture)
}

#[test]
fn alternate_o2_vk_with_same_relation_shape_is_rejected() {
    let f = fixture();

    assert!(
        opt_identity_direct::verify_raw(&f.o2_vk, &f.o2_inputs, &f.o2_proof),
        "original O2 proof must verify under original O2 VK"
    );
    assert!(
        Groth16::<Bls12_381>::verify(&f.b318_vk, &f.b318_inputs, &f.b318_proof)
            .expect("original B3.1.8 verification must not error"),
        "original B3.1.8 proof must verify under original B3.1.8 VK"
    );

    let verifier = DualProofVerifier::new(&f.alternate_o2_vk, &f.b318_vk);
    assert_eq!(
        verifier.verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidO2Proof)
    );
}

#[test]
fn alternate_b318_vk_with_same_relation_shape_is_rejected() {
    let f = fixture();

    assert!(
        opt_identity_direct::verify_raw(&f.o2_vk, &f.o2_inputs, &f.o2_proof),
        "original O2 proof must verify under original O2 VK"
    );
    assert!(
        Groth16::<Bls12_381>::verify(&f.b318_vk, &f.b318_inputs, &f.b318_proof)
            .expect("original B3.1.8 verification must not error"),
        "original B3.1.8 proof must verify under original B3.1.8 VK"
    );

    let verifier = DualProofVerifier::new(&f.o2_vk, &f.alternate_b318_vk);
    assert_eq!(
        verifier.verify_dual_proof(&f.o2_proof, &f.o2_inputs, &f.b318_proof, &f.b318_inputs),
        Err(VerificationError::InvalidB318Proof)
    );
}
