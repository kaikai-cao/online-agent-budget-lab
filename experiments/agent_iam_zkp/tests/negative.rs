mod common;

use agent_iam_zkp::verifier::cryptographic_verify;
use common::{new_rig, prove_valid, prove_with, s};

#[test]
fn attribute_policy_failure_is_rejected() {
    let rig = new_rig();
    let mut witness = rig.witness.clone();
    witness.clearance = s(2);
    witness.bit0 = s(0);
    witness.bit1 = s(1);
    witness.bit2 = s(0);
    let public = witness.public_inputs(rig.public.approval_id);
    let proof = prove_with(&rig, &public, &witness);

    assert!(cryptographic_verify(&rig.artifacts.vk, &public, &proof).is_err());
}

#[test]
fn scope_violation_is_rejected() {
    let rig = new_rig();
    let mut witness = rig.witness.clone();
    witness.op = s(2); // authorized_op remains 1
    let public = witness.public_inputs(rig.public.approval_id);
    let proof = prove_with(&rig, &public, &witness);

    assert!(cryptographic_verify(&rig.artifacts.vk, &public, &proof).is_err());
}

#[test]
fn operation_digest_replacement_is_rejected() {
    let rig = new_rig();
    let proof = prove_valid(&rig);
    let mut public = rig.public.clone();
    public.op_digest = s(999);

    assert!(cryptographic_verify(&rig.artifacts.vk, &public, &proof).is_err());
}

#[test]
fn nonce_replacement_is_rejected() {
    let rig = new_rig();
    let mut witness = rig.witness.clone();
    witness.nonce = s(6);
    // Public inputs deliberately remain from the original approval instance.
    let proof = prove_with(&rig, &rig.public, &witness);

    assert!(cryptographic_verify(&rig.artifacts.vk, &rig.public, &proof).is_err());
}

#[test]
fn witness_modification_is_rejected() {
    let rig = new_rig();
    let mut witness = rig.witness.clone();
    witness.holder_secret = s(8);
    let proof = prove_with(&rig, &rig.public, &witness);

    assert!(cryptographic_verify(&rig.artifacts.vk, &rig.public, &proof).is_err());
}

#[test]
fn public_input_modification_is_rejected() {
    let rig = new_rig();
    let proof = prove_valid(&rig);
    let mut public = rig.public.clone();
    public.policy_version = s(2);

    assert!(cryptographic_verify(&rig.artifacts.vk, &public, &proof).is_err());
}
