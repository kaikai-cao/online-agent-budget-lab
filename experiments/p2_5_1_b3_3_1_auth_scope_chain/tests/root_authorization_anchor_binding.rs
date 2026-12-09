//! Root Authorization Anchor ceremony binding (PAPER-PC-1A-T2B).
//!
//! This test is the independent Rust-side evidence for the T2B ceremony:
//! `valid_chain_with_depth(MAX_DEPTH)` is the deterministic experimental Root
//! Credential opening (path_depth = 0, remaining_depth = max_depth,
//! policy_version = 1).  The Native Poseidon helper computes the commitment and
//! the existing R1CS gadget re-computes it against PI1.

use ark_ff::{BigInteger, PrimeField};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    root_authorization_commit_native, AuthScopeChainWitness, Scalar, MAX_DEPTH,
};
use p2_5_1_b3_3_1_auth_scope_chain::{
    public_inputs_native, valid_chain_with_depth, AuthScopeChainCircuit, PublicInputs,
};

/// Commitment of the deterministic experimental Root opening.
///
/// This constant is produced by `root_authorization_commit_native()` over
/// `valid_chain_with_depth(MAX_DEPTH)` and independently constrained by the
/// R1CS gadget below.  The Python anchor tests reuse the same value and never
/// re-implement Poseidon.
const EXPECTED_ROOT_AUTHORIZATION_COMMIT_HEX: &str =
    "5337d5d0144594f55f9fe649103b638656e697ec9b959a477504031bf46bcec9";

fn hex32(value: Scalar) -> String {
    value
        .into_bigint()
        .to_bytes_be()
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect()
}

fn satisfied(witness: AuthScopeChainWitness, public_inputs: PublicInputs) -> bool {
    let circuit = AuthScopeChainCircuit::with_public_inputs_struct(witness, public_inputs);
    let cs = ConstraintSystem::<Scalar>::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    cs.is_satisfied().unwrap()
}

#[test]
fn root_authorization_commit_native_and_r1cs_agree() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let native_commit = root_authorization_commit_native(&witness);
    let public_inputs = public_inputs_native(&witness);
    println!(
        "ROOT_AUTHORIZATION_COMMIT_HEX={}",
        hex32(native_commit)
    );

    assert_eq!(public_inputs.root_authorization_commit, native_commit);
    assert!(
        satisfied(witness.clone(), public_inputs.clone()),
        "the canonical Root opening must satisfy the R1CS gadget"
    );

    let mut tampered_commitment = public_inputs.clone();
    tampered_commitment.root_authorization_commit += Scalar::from(1u64);
    assert!(
        !satisfied(witness.clone(), tampered_commitment),
        "a tampered expected Root commitment must be unsatisfied"
    );

    let mut tampered_scope = witness.clone();
    tampered_scope.root_scope.blinding += Scalar::from(1u64);
    assert!(
        !satisfied(tampered_scope, public_inputs.clone()),
        "a tampered Root Scope must not match the expected commitment"
    );

    let mut tampered_state = witness.clone();
    tampered_state.root_delegation_state.single_op_cost_cap += Scalar::from(1u64);
    assert!(
        !satisfied(tampered_state, public_inputs.clone()),
        "a tampered Root Delegation State must not match the expected commitment"
    );

    let mut tampered_issuer = witness.clone();
    tampered_issuer.root_issuer_commitment += Scalar::from(1u64);
    assert!(
        !satisfied(tampered_issuer, public_inputs.clone()),
        "a tampered Root issuer commitment must not match the expected commitment"
    );

    let mut tampered_epoch = witness.clone();
    tampered_epoch.root_epoch += 1;
    assert!(
        !satisfied(tampered_epoch, public_inputs.clone()),
        "a tampered Root epoch must not match the expected commitment"
    );

    let mut tampered_nonce = witness.clone();
    tampered_nonce.root_nonce += Scalar::from(1u64);
    assert!(
        !satisfied(tampered_nonce, public_inputs.clone()),
        "a tampered Root nonce must not match the expected commitment"
    );
}

#[test]
fn experimental_root_opening_matches_frozen_vector() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let native_commit = root_authorization_commit_native(&witness);
    assert_eq!(
        hex32(native_commit),
        EXPECTED_ROOT_AUTHORIZATION_COMMIT_HEX,
        "the experimental Root opening vector must remain stable"
    );
}
