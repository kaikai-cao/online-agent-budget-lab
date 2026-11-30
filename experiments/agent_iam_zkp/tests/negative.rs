mod common;

use agent_iam_zkp::relation::{poseidon_hash_native, Scalar, Witness};
use agent_iam_zkp::verifier::{cryptographic_verify, verify, NullifierLedger, VerifyError};
use common::{new_rig, prove_valid, prove_with, s};

/// Counterfactual helper: the P2.1 approval_commit formula, which did not
/// include the blinded attribute commitment or request_ref. Used only to show
/// the P2.1.1 regressions specifically target the two corrected gaps.
fn legacy_approval_commit(w: &Witness) -> Scalar {
    let holder_commit = poseidon_hash_native(&[w.holder_secret, w.holder_blinding]);
    poseidon_hash_native(&[
        w.authorized_op,
        w.authorized_target,
        w.nonce,
        s(1),
        holder_commit,
    ])
}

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

/// P2.1.1 regression: the authority anchored an approval that commits to
/// clearance=4. The agent tries to self-select clearance=5 (still policy-valid)
/// while reusing the anchored approval_commit. This must fail because the
/// blinded attribute_commit opened in-circuit differs from the anchored one.
#[test]
fn self_selected_clearance_is_rejected() {
    let rig = new_rig();
    let mut witness = rig.witness.clone();
    witness.clearance = s(5);
    witness.bit0 = s(1);
    witness.bit1 = s(0);
    witness.bit2 = s(1);

    // Counterfactual: the old P2.1 formula did not change at all.
    assert_eq!(
        legacy_approval_commit(&rig.witness),
        legacy_approval_commit(&witness)
    );
    // P2.1.1: the blinded attribute opening does change.
    assert_ne!(
        rig.witness.commitments().attribute_commit,
        witness.commitments().attribute_commit
    );

    let proof = prove_with(&rig, &rig.public, &witness);
    let mut ledger = NullifierLedger::new();
    let result = verify(
        &rig.artifacts.vk,
        &rig.public,
        &proof,
        &rig.registry,
        &mut ledger,
    );

    assert_eq!(result, Err(VerifyError::ProofInvalid));
    assert_eq!(ledger.len(), 0);
}

/// P2.1.1 regression: the agent substitutes request_ref and recomputes
/// op_digest, so the operation-level binding still matches. The approval
/// authority, however, anchored the original request. This must fail because
/// request_ref is now folded into approval_commit.
#[test]
fn unapproved_request_ref_is_rejected() {
    let rig = new_rig();
    let mut witness = rig.witness.clone();
    witness.request_ref = s(14);

    // Counterfactual: the old P2.1 formula did not change at all.
    assert_eq!(
        legacy_approval_commit(&rig.witness),
        legacy_approval_commit(&witness)
    );
    // P2.1.1: the authority-anchored approval_commit does change.
    assert_ne!(
        rig.witness.commitments().approval_commit,
        witness.commitments().approval_commit
    );

    let mut public = witness.public_inputs(rig.public.approval_id);
    assert_ne!(public.approval_commit, rig.public.approval_commit);
    assert_ne!(public.op_digest, rig.public.op_digest);

    // Keep the authority-anchored approval_commit and let op_digest reflect the
    // substituted witness, isolating the request_ref binding in approval_commit.
    public.approval_commit = rig.public.approval_commit;

    let proof = prove_with(&rig, &public, &witness);
    let mut ledger = NullifierLedger::new();
    let result = verify(
        &rig.artifacts.vk,
        &public,
        &proof,
        &rig.registry,
        &mut ledger,
    );

    assert_eq!(result, Err(VerifyError::ProofInvalid));
    assert_eq!(ledger.len(), 0);
}
