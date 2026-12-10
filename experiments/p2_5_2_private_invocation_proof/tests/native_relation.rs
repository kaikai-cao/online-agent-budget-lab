use p2_5_2_private_invocation_proof::native::{validate_against, PublicInputs};
use p2_5_2_private_invocation_proof::witness::Witness;

fn rejected(w: &Witness, baseline: &PublicInputs) -> bool {
    validate_against(w, baseline).is_err()
}

#[test]
fn valid_witness_passes() {
    let w = Witness::valid();
    let public = PublicInputs::from_witness(&w);
    validate_against(&w, &public).expect("valid witness");
}

#[test]
fn parent_scope_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.parent_quota = 999;
    assert!(rejected(&w, &public));
}

#[test]
fn delegation_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.delegation.quota = 501;
    assert!(rejected(&w, &public));
}

#[test]
fn child_identity_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.child_member += 1;
    assert!(rejected(&w, &public));
}

#[test]
fn credential_attribute_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.credential.clearance = 6;
    assert!(rejected(&w, &public));
}

#[test]
fn holder_secret_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.credential.holder_secret = agent_iam_zkp::relation::Scalar::from(405u64);
    assert!(rejected(&w, &public));
}

#[test]
fn tool_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.delegation.tool_id = 8;
    assert!(rejected(&w, &public));
}

#[test]
fn schema_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.delegation.schema_id = 10;
    assert!(rejected(&w, &public));
}

#[test]
fn cost_over_quota_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.cost = 501;
    assert!(rejected(&w, &public));
}

#[test]
fn argument_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.args[2] += 1;
    assert!(rejected(&w, &public));
}

#[test]
fn operation_tag_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.operation_tag += 1;
    assert!(rejected(&w, &public));
}

#[test]
fn policy_version_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.policy_version = 2;
    assert!(rejected(&w, &public));
}

#[test]
fn delegation_validity_tamper_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.delegation.valid_until = w.delegation.valid_from;
    assert!(rejected(&w, &public));
}

#[test]
fn disabled_slot_nonzero_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.slots[1].tool_id = 1;
    assert!(rejected(&w, &public));
}

#[test]
fn duplicate_slot_rejected() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);
    let mut w = base.clone();
    w.slots[1] = w.slots[0];
    assert!(rejected(&w, &public));
}

#[test]
fn nullifier_public_input_tamper_rejected() {
    let base = Witness::valid();
    let mut public = PublicInputs::from_witness(&base);
    public.nullifier += agent_iam_zkp::relation::Scalar::from(1u64);
    assert!(validate_against(&base, &public).is_err());
}
