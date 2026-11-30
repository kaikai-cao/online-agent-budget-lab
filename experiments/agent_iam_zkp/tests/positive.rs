mod common;

use agent_iam_zkp::verifier::{cryptographic_verify, verify, NullifierLedger};
use common::{new_rig, prove_valid};

#[test]
fn valid_authorization_proof_verifies() {
    let rig = new_rig();
    let proof = prove_valid(&rig);

    cryptographic_verify(&rig.artifacts.vk, &rig.public, &proof)
        .expect("cryptographic verification must pass");

    let mut ledger = NullifierLedger::new();
    verify(
        &rig.artifacts.vk,
        &rig.public,
        &proof,
        &rig.registry,
        &mut ledger,
    )
    .expect("full verification must pass");

    assert_eq!(ledger.len(), 1);
    assert!(ledger.contains(&rig.public.nullifier));
}

#[test]
fn public_private_boundary_is_fixed() {
    use agent_iam_zkp::relation::{PUBLIC_INPUT_NAMES, WITNESS_FIELD_NAMES};

    let rig = new_rig();
    assert_eq!(rig.public.as_vec().len(), 5);
    for hidden in [
        "holder_secret",
        "nonce",
        "op",
        "target",
        "request_ref",
        "clearance",
        "attribute_blinding",
    ] {
        assert!(WITNESS_FIELD_NAMES.contains(&hidden));
        assert!(!PUBLIC_INPUT_NAMES.contains(&hidden));
    }
}
