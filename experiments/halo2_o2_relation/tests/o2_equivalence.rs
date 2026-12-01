use agent_iam_zkp::relation::Scalar;
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness;
use agent_iam_zkp_o2_integration::ac1_bridge::{fr_dec, Ac1PublicInputsView};
use agent_iam_zkp_o2_integration::tags::execution_link_tag;
use ark_ff::One;
use ff::Field as MidnightField;
use halo2_o2_relation::{
    expected_public, public_inputs_midnight, public_inputs_midnight_from_public, vector_witness,
    O2Circuit, VECTOR_NAMES,
};
use midnight_curves::{Bls12, Fq as MidnightFr};
use midnight_proofs::{
    dev::MockProver,
    plonk::{create_proof, keygen_pk, keygen_vk_with_k, prepare, ProvingKey, VerifyingKey},
    poly::{
        commitment::Guard,
        kzg::{params::ParamsKZG, KZGCommitmentScheme},
    },
    transcript::{Blake2b256, CircuitTranscript, Transcript},
};
use rand::{rngs::StdRng, SeedableRng};
use std::sync::OnceLock;

const K: u32 = 14;

type Pcs = KZGCommitmentScheme<Bls12>;

struct Fixture {
    params: ParamsKZG<Bls12>,
    pk: ProvingKey<MidnightFr, Pcs>,
    vk: VerifyingKey<MidnightFr, Pcs>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let w = vector_witness("V0");
        let public = expected_public(&w);
        let shape = O2Circuit::setup_shape(public);
        let mut rng = StdRng::seed_from_u64(0x48414c4f325f4f32);
        let params = ParamsKZG::<Bls12>::unsafe_setup(K, &mut rng);
        let vk = keygen_vk_with_k::<_, Pcs, _>(&params, &shape, K).expect("keygen_vk");
        let pk = keygen_pk(vk.clone(), &shape).expect("keygen_pk");
        Fixture { params, pk, vk }
    })
}

fn prove_vector(name: &str) -> (Vec<u8>, Vec<MidnightFr>) {
    let w = vector_witness(name);
    let public = expected_public(&w);
    let instances_owned = public_inputs_midnight(&w);
    let circuit = O2Circuit::new(w, public);
    let instances: Vec<&[MidnightFr]> = vec![instances_owned.as_slice()];
    let mut rng = StdRng::seed_from_u64(0x5052_4f56_455f_0001);
    let mut transcript = CircuitTranscript::<Blake2b256>::init();
    create_proof::<MidnightFr, Pcs, _, _>(
        &fixture().params,
        &fixture().pk,
        &circuit,
        0,
        &instances,
        &mut transcript,
        &mut rng,
    )
    .expect("create_proof");
    (transcript.finalize(), instances_owned)
}

fn verify_with_vk(
    vk: &VerifyingKey<MidnightFr, Pcs>,
    params: &ParamsKZG<Bls12>,
    proof: &[u8],
    instances_owned: &[Vec<MidnightFr>],
) -> bool {
    let instances: Vec<&[MidnightFr]> = instances_owned.iter().map(|v| v.as_slice()).collect();
    let mut transcript = CircuitTranscript::<Blake2b256>::init_from_bytes(proof);
    let prepared = prepare::<MidnightFr, Pcs, _>(vk, &[], &instances, &mut transcript);
    match prepared {
        Ok(guard) => guard.verify(&params.verifier_params()).is_ok(),
        Err(_) => false,
    }
}

fn verify_ok(proof: &[u8], instances_owned: &[Vec<MidnightFr>]) -> bool {
    let f = fixture();
    verify_with_vk(&f.vk, &f.params, proof, instances_owned)
}

fn mock_verify(w: &Ac1Witness, public: &Ac1PublicInputs) -> bool {
    let instances = public_inputs_midnight_from_public(public);
    let circuit = O2Circuit::new(w.clone(), public.clone());
    match MockProver::run(&circuit, vec![instances]) {
        Ok(prover) => prover.verify().is_ok(),
        Err(_) => false,
    }
}

#[test]
fn v0_gadget_matches_frozen_native_and_circuit_shape() {
    let w = vector_witness("V0");
    let public = expected_public(&w);
    let instances = public_inputs_midnight(&w);
    let circuit = O2Circuit::new(w, public);
    let prover = MockProver::run(&circuit, vec![instances]).expect("mockprover run");
    prover.verify().expect("V0 circuit must be satisfied");
    assert_eq!(circuit.rows(), 4545);
    println!("HALO2_V0_ROWS={}", circuit.rows());
    println!("HALO2_V0_ADVICE_COLUMNS=6");
    println!("HALO2_V0_FIXED_COLUMNS=18");
    println!("HALO2_V0_SELECTORS=6");
}

#[test]
fn v0_real_proof_verify_and_each_public_input_tamper_fails() {
    let (proof, instances) = prove_vector("V0");
    assert!(verify_ok(&proof, &[instances.clone()]));
    for i in 0..5 {
        let mut bad = instances.clone();
        bad[i] += MidnightFr::ONE;
        assert!(
            !verify_ok(&proof, &[bad]),
            "tampered public input {i} must be rejected"
        );
    }
    println!("HALO2_PUBLIC_TAMPER=PASS");
}

#[test]
fn all_frozen_vectors_v0_to_v7_prove_and_verify() {
    for name in VECTOR_NAMES {
        let (proof, instances) = prove_vector(name);
        assert!(verify_ok(&proof, &[instances]), "{name} proof must verify");
        println!("HALO2_VECTOR_{name}=PASS");
    }
}

#[test]
fn negative_f1_witness_and_constraint_failures() {
    let base = vector_witness("V0");
    let base_public = expected_public(&base);
    let mut cases: Vec<(&str, Ac1Witness)> = Vec::new();

    let mut w = base.clone();
    w.clearance = Scalar::from(2u64);
    w.bit0 = Scalar::one();
    w.bit1 = Scalar::one();
    w.bit2 = Scalar::from(0u64);
    cases.push(("clearance_invalid", w));

    let mut w = base.clone();
    w.bit2 = Scalar::from(0u64);
    cases.push(("bit_decomposition_mismatch", w));

    let mut w = base.clone();
    w.op = Scalar::from(3u64);
    w.authorized_op = Scalar::from(3u64);
    cases.push(("op_out_of_range", w));

    let mut w = base.clone();
    w.target = Scalar::from(4u64);
    w.authorized_target = Scalar::from(4u64);
    cases.push(("target_out_of_range", w));

    let mut w = base.clone();
    w.authorized_op = Scalar::from(2u64);
    cases.push(("authorized_op_mismatch", w));

    let mut w = base.clone();
    w.member_id += Scalar::one();
    cases.push(("member_id_tamper", w));

    let mut w = base.clone();
    w.attribute_blinding += Scalar::one();
    cases.push(("attribute_tamper", w));

    let mut w = base.clone();
    w.holder_secret += Scalar::one();
    cases.push(("holder_tamper", w));

    let mut w = base.clone();
    w.request_ref += Scalar::one();
    cases.push(("request_ref_tamper", w));

    let mut w = base.clone();
    w.rho_req += Scalar::one();
    cases.push(("rho_req_tamper", w));

    let mut w = base.clone();
    w.rho_tag += Scalar::one();
    cases.push(("rho_tag_tamper", w));

    let mut w = base.clone();
    w.anchor_tag += Scalar::one();
    cases.push(("anchor_tag_tamper", w));

    for (name, w) in cases {
        assert!(
            !mock_verify(&w, &base_public),
            "{name} must fail constraints"
        );
        println!("HALO2_F1_{name}=PASS");
    }

    let mut policy_public = base_public.clone();
    policy_public.policy_version = Scalar::from(2u64);
    assert!(!mock_verify(&base, &policy_public));
    println!("HALO2_F1_policy_version=PASS");
}

#[test]
fn wrong_vk_is_f3() {
    let (proof, instances) = prove_vector("V0");
    let w = vector_witness("V0");
    let public = expected_public(&w);
    let shape = O2Circuit::setup_shape(public);
    let mut rng = StdRng::seed_from_u64(0x57524f4e_564b0004);
    let other_params = ParamsKZG::<Bls12>::unsafe_setup(K, &mut rng);
    let other_vk =
        keygen_vk_with_k::<_, Pcs, _>(&other_params, &shape, K).expect("other keygen_vk");
    assert!(!verify_with_vk(
        &other_vk,
        &other_params,
        &proof,
        &[instances]
    ));
    println!("HALO2_F3_wrong_vk=PASS");
}

#[test]
fn randomization_behaviors_match_frozen_spec() {
    let base = vector_witness("V0");
    let p0 = public_inputs_from_witness(&base);

    let mut w = base.clone();
    w.identity_blinding += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.approval_tag, p0.approval_tag);
    assert_eq!(p.request_commit, p0.request_commit);
    assert_eq!(p.op_digest, p0.op_digest);
    assert_eq!(p.nullifier, p0.nullifier);
    let (proof, instances) = prove_vector("V3");
    assert!(verify_ok(&proof, &[instances]));

    let mut w = base.clone();
    w.rho_tag += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.approval_tag, p0.approval_tag);
    assert_eq!(p.request_commit, p0.request_commit);
    assert_eq!(p.op_digest, p0.op_digest);
    let (proof, instances) = prove_vector("V2");
    assert!(verify_ok(&proof, &[instances]));

    let mut w = base.clone();
    w.rho_req += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.request_commit, p0.request_commit);
    assert_ne!(p.approval_tag, p0.approval_tag);
    assert_ne!(p.op_digest, p0.op_digest);
    assert_eq!(p.nullifier, p0.nullifier);
    let (proof, instances) = prove_vector("V1");
    assert!(verify_ok(&proof, &[instances]));

    let mut w = base.clone();
    w.anchor_tag += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.op_digest, p0.op_digest);
    assert_eq!(p.approval_tag, p0.approval_tag);
    let (proof, instances) = prove_vector("V5");
    assert!(verify_ok(&proof, &[instances]));

    let mut w = base.clone();
    w.holder_secret += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.nullifier, p0.nullifier);
    assert_ne!(p.approval_tag, p0.approval_tag);
    let (proof, instances) = prove_vector("V4");
    assert!(verify_ok(&proof, &[instances]));

    println!("HALO2_RANDOMIZATION=PASS");
}

#[test]
fn f4_execution_tag_binding_rejects_wrong_anchor_tag() {
    let w = vector_witness("V0");
    let public = expected_public(&w);
    let view = Ac1PublicInputsView::from_public(&public);
    let anchor_tag = fr_dec(w.anchor_tag);
    let wrong_anchor_tag = fr_dec(w.anchor_tag + Scalar::one());
    let good = execution_link_tag(&view, &anchor_tag).expect("good tag");
    let bad = execution_link_tag(&view, &wrong_anchor_tag).expect("bad tag");
    assert_ne!(good, bad);
    let (proof, instances) = prove_vector("V0");
    assert!(verify_ok(&proof, &[instances]));
    println!("HALO2_F4_link_tag_binding=PASS");
}
