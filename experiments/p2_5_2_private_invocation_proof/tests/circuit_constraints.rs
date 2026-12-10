use agent_iam_zkp::relation::Scalar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::Witness;

fn satisfied(w: &Witness, public: &PublicInputs) -> bool {
    let cs = ConstraintSystem::<Scalar>::new_ref();
    Circuit::new(*public, w.clone())
        .generate_constraints(cs.clone())
        .expect("synthesis");
    cs.is_satisfied().expect("satisfaction")
}

#[test]
fn valid_witness_satisfies_constraints() {
    let w = Witness::valid();
    let public = PublicInputs::from_witness(&w);
    assert!(satisfied(&w, &public));
}

#[test]
fn structural_counts_are_recorded() {
    let w = Witness::valid();
    let public = PublicInputs::from_witness(&w);
    let cs = ConstraintSystem::<Scalar>::new_ref();
    Circuit::new(public, w)
        .generate_constraints(cs.clone())
        .expect("synthesis");
    println!(
        "constraints={} instance={} witness={}",
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables()
    );
    assert!(cs.num_constraints() > 0);
}

#[test]
fn tampered_witness_violates_constraints() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);

    let mut w = base.clone();
    w.parent_quota = 999;
    assert!(!satisfied(&w, &public));

    let mut w = base.clone();
    w.delegation.tool_id = 8;
    assert!(!satisfied(&w, &public));

    let mut w = base.clone();
    w.child_member += 1;
    assert!(!satisfied(&w, &public));

    let mut w = base.clone();
    w.credential.clearance = 6;
    assert!(!satisfied(&w, &public));

    let mut w = base.clone();
    w.cost = 501;
    assert!(!satisfied(&w, &public));

    let mut w = base.clone();
    w.args[0] += 1;
    assert!(!satisfied(&w, &public));

    let mut w = base.clone();
    w.operation_tag += 1;
    assert!(!satisfied(&w, &public));

    let mut public_now = public;
    public_now.now = Scalar::from(1_950_000_000u64);
    assert!(!satisfied(&base, &public_now));
}
