use agent_iam_zkp::relation::Scalar;
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_witness::Ac1Witness;
use agent_iam_zkp_ac1_perf::opt_identity_direct::public_inputs_from_witness;
use agent_iam_zkp_o2_integration::ac1_bridge::{fr_dec, Ac1PublicInputsView};
use agent_iam_zkp_o2_integration::tags::execution_link_tag;
use ark_bls12_381::Bls12_381;
use ark_ff::One;
use plonk::{preprocess, prove, verify, Proof, ProverKey, Srs, VerifierKey};
use plonk_o2_relation::{build_o2_circuit, expected_public, vector_witness, VECTOR_NAMES};
use rand::{rngs::StdRng, SeedableRng};
use std::sync::OnceLock;

type Circuit = plonk::Circuit<Scalar>;

struct Fixture {
    srs: Srs<Bls12_381>,
    pk: ProverKey<Bls12_381>,
    vk: VerifierKey<Bls12_381>,
    circuit: Circuit,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let w = vector_witness("V0");
        let public = expected_public(&w);
        let circuit = build_o2_circuit(&w, &public);
        assert!(circuit.is_satisfied(), "V0 circuit must be satisfied");
        let mut rng = StdRng::seed_from_u64(0x504c_4f4e_4b32_7631);
        let srs = Srs::<Bls12_381>::setup(plonk::required_srs_degree(circuit.num_gates()), &mut rng);
        let pk = preprocess(&circuit, &srs).expect("preprocess");
        let vk = pk.vk.clone();
        Fixture { srs, pk, vk, circuit }
    })
}

fn prove_vector(name: &str) -> (Proof<Bls12_381>, Ac1PublicInputs) {
    let w = vector_witness(name);
    let public = expected_public(&w);
    let circuit = build_o2_circuit(&w, &public);
    assert!(circuit.is_satisfied(), "{name} circuit must be satisfied");
    let f = fixture();
    let mut rng = StdRng::seed_from_u64(0x5052_4f56_455f_0001);
    let proof = prove(&f.srs, &f.pk, &circuit, &mut rng).expect("prove");
    (proof, public)
}

fn verify_ok(public: &Ac1PublicInputs, proof: &Proof<Bls12_381>) -> bool {
    verify(&fixture().vk, &public.as_vec(), proof).is_ok()
}

fn tampered(public: &Ac1PublicInputs, index: usize) -> Vec<Scalar> {
    let mut values = public.as_vec();
    values[index] += Scalar::one();
    values
}

#[test]
fn v0_gadget_matches_frozen_native_and_circuit_shape() {
    let w = vector_witness("V0");
    let public = expected_public(&w);
    let circuit = build_o2_circuit(&w, &public);
    assert!(circuit.is_satisfied());
    assert_eq!(circuit.num_public_inputs(), 5);
    assert_eq!(witness_names().len(), 23);
    println!("PLONK_V0_GATES={}", circuit.num_gates());
    println!("PLONK_V0_VARIABLES={}", circuit.num_variables());
}

fn witness_names() -> Vec<&'static str> {
    agent_iam_zkp_ac1::ac1_witness::WITNESS_FIELD_NAMES.to_vec()
}

#[test]
fn v0_real_proof_verify_and_each_public_input_tamper_fails() {
    let (proof, public) = prove_vector("V0");
    assert!(verify_ok(&public, &proof));
    for i in 0..5 {
        assert!(
            verify(&fixture().vk, &tampered(&public, i), &proof).is_err(),
            "tampered public input {i} must be rejected"
        );
    }
    println!("PLONK_PUBLIC_TAMPER=PASS");
}

#[test]
fn all_frozen_vectors_v0_to_v7_prove_and_verify() {
    for name in VECTOR_NAMES {
        let (proof, public) = prove_vector(name);
        assert!(verify_ok(&public, &proof), "{name} proof must verify");
        println!("PLONK_VECTOR_{name}=PASS");
    }
}

#[test]
fn negative_f1_witness_and_constraint_failures() {
    let f = fixture();
    let base = vector_witness("V0");
    let base_public = expected_public(&base);
    let mut cases: Vec<(&str, Ac1Witness)> = Vec::new();

    let mut w = base.clone();
    w.clearance = Scalar::from(2u64);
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

    let mut rng = StdRng::seed_from_u64(0x4e454741_54495645);
    for (name, w) in cases {
        let circuit = build_o2_circuit(&w, &base_public);
        assert!(!circuit.is_satisfied(), "{name} must fail constraint satisfaction");
        assert!(
            prove(&f.srs, &f.pk, &circuit, &mut rng).is_err(),
            "{name} must not produce a proof"
        );
        println!("PLONK_F1_{name}=PASS");
    }
}

#[test]
fn policy_version_negative_is_f1() {
    let f = fixture();
    let w = vector_witness("V0");
    let mut public = expected_public(&w);
    public.policy_version = Scalar::from(2u64);
    let circuit = build_o2_circuit(&w, &public);
    assert!(!circuit.is_satisfied());
    let mut rng = StdRng::seed_from_u64(0x504f_4c49_4359_0002);
    assert!(prove(&f.srs, &f.pk, &circuit, &mut rng).is_err());
    println!("PLONK_F1_policy_version=PASS");
}

#[test]
fn wrong_vk_is_f3() {
    let (proof, public) = prove_vector("V0");
    let mut rng = StdRng::seed_from_u64(0x57524f4e_564b0003);
    let other = Srs::<Bls12_381>::setup(plonk::required_srs_degree(fixture().circuit.num_gates()), &mut rng);
    let other_pk = preprocess(&fixture().circuit, &other).expect("other preprocess");
    assert!(verify(&other_pk.vk, &public.as_vec(), &proof).is_err());
    println!("PLONK_F3_wrong_vk=PASS");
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
    let (proof, public) = prove_vector("V3");
    assert!(verify_ok(&public, &proof));

    let mut w = base.clone();
    w.rho_tag += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.approval_tag, p0.approval_tag);
    assert_eq!(p.request_commit, p0.request_commit);
    assert_eq!(p.op_digest, p0.op_digest);
    assert_eq!(p.nullifier, p0.nullifier);
    let (proof, public) = prove_vector("V2");
    assert!(verify_ok(&public, &proof));

    let mut w = base.clone();
    w.rho_req += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.request_commit, p0.request_commit);
    assert_ne!(p.approval_tag, p0.approval_tag);
    assert_ne!(p.op_digest, p0.op_digest);
    assert_eq!(p.nullifier, p0.nullifier);
    let (proof, public) = prove_vector("V1");
    assert!(verify_ok(&public, &proof));

    let mut w = base.clone();
    w.anchor_tag += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.op_digest, p0.op_digest);
    assert_eq!(p.approval_tag, p0.approval_tag);
    assert_eq!(p.request_commit, p0.request_commit);
    assert_eq!(p.nullifier, p0.nullifier);
    let (proof, public) = prove_vector("V5");
    assert!(verify_ok(&public, &proof));

    let mut w = base.clone();
    w.holder_secret += Scalar::one();
    let p = public_inputs_from_witness(&w);
    assert_ne!(p.nullifier, p0.nullifier);
    assert_ne!(p.approval_tag, p0.approval_tag);
    assert_eq!(p.request_commit, p0.request_commit);
    assert_eq!(p.op_digest, p0.op_digest);
    let (proof, public) = prove_vector("V4");
    assert!(verify_ok(&public, &proof));

    println!("PLONK_RANDOMIZATION=PASS");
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
    let (proof, public) = prove_vector("V0");
    assert!(verify_ok(&public, &proof));
    println!("PLONK_F4_link_tag_binding=PASS");
}
