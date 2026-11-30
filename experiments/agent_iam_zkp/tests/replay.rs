mod common;

use agent_iam_zkp::verifier::{verify, NullifierLedger, VerifyError};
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
    .expect("first instance must succeed");

    let mut witness = rig.witness.clone();
    witness.nonce = s(6);
    let public = witness.public_inputs(rig.public.approval_id);
    assert_ne!(public.nullifier, rig.public.nullifier);

    let mut registry = rig.registry.clone();
    registry.insert(public.approval_id, public.approval_commit);
    let proof = prove_with(&rig, &public, &witness);

    verify(&rig.artifacts.vk, &public, &proof, &registry, &mut ledger)
        .expect("a different approval nonce must be a different authorized instance");
    assert_eq!(ledger.len(), 2);
}
