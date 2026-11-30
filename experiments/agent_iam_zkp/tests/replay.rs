mod common;

use agent_iam_zkp::verifier::{verify, InMemoryApprovalRegistry, NullifierLedger, VerifyError};
use common::{new_rig, prove_valid, prove_with, s};

#[test]
fn nullifier_replay_is_rejected() {
    let rig = new_rig();
    let proof = prove_valid(&rig);
    let mut ledger = NullifierLedger::new();

    verify(
        &rig.artifacts.vk,
        &rig.public,
        &proof,
        &rig.registry,
        &mut ledger,
    )
    .expect("first use must succeed");

    let second = verify(
        &rig.artifacts.vk,
        &rig.public,
        &proof,
        &rig.registry,
        &mut ledger,
    );
    assert_eq!(second, Err(VerifyError::NullifierReplayed));
    assert_eq!(ledger.len(), 1);
}

/// P2.1.1 scope note: this test now models TWO INDEPENDENT APPROVAL INSTANCES
/// (different approval_id and approved nonce), not a repeated consumption of
/// the same approval. Repeated consumption of one approval is characterized
/// separately by `nullifier_replay_is_rejected`.
#[test]
fn distinct_nonce_is_a_distinct_instance() {
    let rig = new_rig();
    let mut ledger = NullifierLedger::new();
    let first_proof = prove_valid(&rig);
    verify(
        &rig.artifacts.vk,
        &rig.public,
        &first_proof,
        &rig.registry,
        &mut ledger,
    )
    .expect("first approval instance must succeed");

    // Second approval: distinct id, authority-anchored nonce and request_ref.
    let second_approval_id = s(102);
    let mut second_witness = rig.witness.clone();
    second_witness.nonce = s(6);
    second_witness.request_ref = s(14);
    let second_public = second_witness.public_inputs(second_approval_id);

    assert_ne!(second_public.approval_id, rig.public.approval_id);
    assert_ne!(second_public.approval_commit, rig.public.approval_commit);
    assert_ne!(second_public.nullifier, rig.public.nullifier);

    let mut registry: InMemoryApprovalRegistry = rig.registry.clone();
    registry.insert(second_approval_id, second_public.approval_commit);
    let second_proof = prove_with(&rig, &second_public, &second_witness);

    verify(
        &rig.artifacts.vk,
        &second_public,
        &second_proof,
        &registry,
        &mut ledger,
    )
    .expect("a distinct approval instance must verify independently");
    assert_eq!(ledger.len(), 2);
    assert!(ledger.contains(&rig.public.nullifier));
    assert!(ledger.contains(&second_public.nullifier));
}
