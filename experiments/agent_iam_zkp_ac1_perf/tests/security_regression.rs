use agent_iam_zkp_ac1::ac1_io::verify_raw as ac1_verify_raw;
use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::Scalar;
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, Ac1Witness};
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use agent_iam_zkp_ac1_perf::opt_policy_poly;
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::SynthesisError;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn s(v: u64) -> Scalar {
    Scalar::from(v)
}

fn assert_rejected<IS, PR, VF>(
    label: &str,
    pk: &ProvingKey<Bls12_381>,
    vk: &VerifyingKey<Bls12_381>,
    public: &Ac1PublicInputs,
    witness: &Ac1Witness,
    is_satisfied: IS,
    prove: PR,
    verify: VF,
) where
    IS: Fn(&Ac1PublicInputs, &Ac1Witness) -> bool,
    PR: Fn(
        &ProvingKey<Bls12_381>,
        &Ac1PublicInputs,
        &Ac1Witness,
    ) -> Result<Proof<Bls12_381>, SynthesisError>,
    VF: Fn(&VerifyingKey<Bls12_381>, &[Scalar], &Proof<Bls12_381>) -> bool,
{
    let constraint_ok = is_satisfied(public, witness);
    let attempt = catch_unwind(AssertUnwindSafe(|| prove(pk, public, witness)));
    let (prove_ok, verify_ok) = match attempt {
        Ok(Ok(proof)) => (true, verify(vk, &public.as_vec(), &proof)),
        Ok(Err(_)) | Err(_) => (false, false),
    };
    println!(
        "REGRESSION {label}: constraint={constraint_ok} prove={prove_ok} verify_accept={verify_ok}"
    );
    assert!(!constraint_ok, "{label}: R1CS must be unsatisfied");
    assert!(!verify_ok, "{label}: verifier must not accept");
}

fn old_baseline() -> (
    agent_iam_zkp::prover::SetupArtifacts,
    agent_iam_zkp::relation::Witness,
    agent_iam_zkp::relation::PublicInputs,
    Proof<Bls12_381>,
) {
    let mut rng = StdRng::seed_from_u64(0x505f3241);
    let witness = agent_iam_zkp::relation::valid_witness();
    let public = witness.public_inputs(agent_iam_zkp::relation::approval_id());
    let artifacts = agent_iam_zkp::prover::setup(&public, 0, &mut rng).unwrap();
    let mut prove_rng = StdRng::seed_from_u64(0x505f9000);
    let proof =
        agent_iam_zkp::prover::prove(&artifacts.pk, &public, &witness, 0, &mut prove_rng).unwrap();
    (artifacts, witness, public, proof)
}

#[test]
fn o1_policy_poly_security_regression() {
    let mut rng = StdRng::seed_from_u64(0x4f313100);
    let artifacts = opt_policy_poly::setup(&mut rng).unwrap();
    let base = valid_witness();
    let base_public = Ac1PublicInputs::from_witness(&base);

    assert!(opt_policy_poly::is_satisfied(&base_public, &base));
    let prove = |pk: &ProvingKey<Bls12_381>, p: &Ac1PublicInputs, w: &Ac1Witness| {
        let mut r = StdRng::seed_from_u64(0x4f319000);
        opt_policy_poly::prove(pk, p, w, &mut r)
    };

    let mut w = base.clone();
    w.member_id += s(1);
    assert_rejected(
        "o1_member_id",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut w = base.clone();
    w.clearance = s(2);
    assert_rejected(
        "o1_clearance",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut w = base.clone();
    w.authorized_op = s(2);
    assert_rejected(
        "o1_scope",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut w = base.clone();
    w.request_ref += s(1);
    assert_rejected(
        "o1_request_binding",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut p = base_public;
    p.approval_tag += s(1);
    assert_rejected(
        "o1_approval_tag",
        &artifacts.pk,
        &artifacts.vk,
        &p,
        &base,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut w = base.clone();
    w.anchor_tag += s(1);
    assert_rejected(
        "o1_operation_binding",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut w = base.clone();
    w.holder_secret += s(1);
    assert_rejected(
        "o1_nullifier",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_policy_poly::is_satisfied,
        prove,
        opt_policy_poly::verify_raw,
    );

    let mut prove_rng = StdRng::seed_from_u64(0x4f319001);
    let proof = opt_policy_poly::prove(&artifacts.pk, &base_public, &base, &mut prove_rng).unwrap();
    let mut tampered = base_public;
    tampered.nullifier += s(1);
    assert!(!opt_policy_poly::verify_raw(
        &artifacts.vk,
        &tampered.as_vec(),
        &proof
    ));

    let (old, _, old_public, old_proof) = old_baseline();
    assert!(!ac1_verify_raw(&old.vk, &base_public.as_vec(), &proof));
    assert!(!opt_policy_poly::verify_raw(
        &artifacts.vk,
        &old_public.as_vec(),
        &old_proof
    ));
    println!("REGRESSION o1_cross_key=true");
}

#[test]
fn o2_identity_direct_security_regression() {
    let mut rng = StdRng::seed_from_u64(0x4f323100);
    let artifacts = opt_identity_direct::setup(&mut rng).unwrap();
    let base = valid_witness();
    let base_public = opt_identity_direct::public_inputs_from_witness(&base);

    assert!(opt_identity_direct::is_satisfied(&base_public, &base));
    let prove = |pk: &ProvingKey<Bls12_381>, p: &Ac1PublicInputs, w: &Ac1Witness| {
        let mut r = StdRng::seed_from_u64(0x4f329000);
        opt_identity_direct::prove(pk, p, w, &mut r)
    };

    let mut w = base.clone();
    w.member_id += s(1);
    assert_rejected(
        "o2_member_id",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut w = base.clone();
    w.clearance = s(2);
    assert_rejected(
        "o2_clearance",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut w = base.clone();
    w.authorized_op = s(2);
    assert_rejected(
        "o2_scope",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut w = base.clone();
    w.request_ref += s(1);
    assert_rejected(
        "o2_request_binding",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut p = base_public;
    p.approval_tag += s(1);
    assert_rejected(
        "o2_approval_tag",
        &artifacts.pk,
        &artifacts.vk,
        &p,
        &base,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut w = base.clone();
    w.anchor_tag += s(1);
    assert_rejected(
        "o2_operation_binding",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut w = base.clone();
    w.holder_secret += s(1);
    assert_rejected(
        "o2_nullifier",
        &artifacts.pk,
        &artifacts.vk,
        &base_public,
        &w,
        opt_identity_direct::is_satisfied,
        prove,
        opt_identity_direct::verify_raw,
    );

    let mut prove_rng = StdRng::seed_from_u64(0x4f329001);
    let proof =
        opt_identity_direct::prove(&artifacts.pk, &base_public, &base, &mut prove_rng).unwrap();
    let mut tampered = base_public;
    tampered.nullifier += s(1);
    assert!(!opt_identity_direct::verify_raw(
        &artifacts.vk,
        &tampered.as_vec(),
        &proof
    ));

    let (old, _, old_public, old_proof) = old_baseline();
    assert!(!ac1_verify_raw(&old.vk, &base_public.as_vec(), &proof));
    assert!(!opt_identity_direct::verify_raw(
        &artifacts.vk,
        &old_public.as_vec(),
        &old_proof
    ));
    println!("REGRESSION o2_cross_key=true");
}
