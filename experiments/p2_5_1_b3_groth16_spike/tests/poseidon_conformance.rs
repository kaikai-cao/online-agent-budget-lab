use ark_bls12_381::Fr;
use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{
    allocation_state_commitment_circuit, edge_set_commitment_circuit, state_commitment_circuit,
    tv1_allocation_state_commit, tv1_edge_expected, tv1_state_expected, CommitmentCircuit,
};
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account, tv1_edge_set,
    DOMAIN_ID, DOMAIN_STATE_ACCOUNT, TV1_ALLOCATION_STATE_COMMIT_DEC,
};
use std::str::FromStr;

fn satisfied(circuit: impl ConstraintSynthesizer<Fr>) -> (bool, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    let constraints = cs.num_constraints();
    (ok, constraints)
}

#[test]
fn tv1_state_inputs_match_frozen_decimal_sequence() {
    let expected = vec![
        "4725583337906922613853419973578657112260787569183109712",
        "1",
        "43411356022710210749285789164571751746041947344696403274556519386082981825506",
        "1",
        "42488948654130743451576971014361568608972683869449913977187138953367968264379",
        "100",
        "30",
        "10",
        "50",
        "20",
        "15",
        "5",
        "12",
        "1000",
        "1",
    ];
    let actual = tv1_account()
        .poseidon_inputs()
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
    assert_eq!(
        hash_to_fr(DOMAIN_ID, "root/agent-A/child-B").to_string(),
        expected[2]
    );
    assert_eq!(
        Fr::from_le_bytes_mod_order(DOMAIN_STATE_ACCOUNT.as_bytes()).to_string(),
        expected[0]
    );
}

#[test]
fn tv1_native_commitments_match_b1_report() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let state = account.commit();
    let edge = edge_set.commit();
    let allocation = allocation_state_commit(&account.allocation_id, state, edge);

    assert_eq!(state, tv1_state_expected());
    assert_eq!(edge, tv1_edge_expected());
    assert_eq!(allocation, fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC));
    assert_eq!(allocation, tv1_allocation_state_commit());
    assert_eq!(
        Fr::from_str(
            "18912840317538739577424479416131682824097310760032223732903286481774386327848"
        )
        .unwrap(),
        state
    );
}

#[test]
fn tv1_state_commit_gadget_matches_native_and_rejects_wrong_public_value() {
    let account = tv1_account();
    let expected = account.commit();
    assert_eq!(expected, tv1_state_expected());

    let (ok, constraints) = satisfied(state_commitment_circuit(&account, expected));
    assert!(ok, "TV1 state_commit R1CS must be satisfied");
    println!("TV1_STATE_COMMIT_CONSTRAINTS={}", constraints);
    assert!(constraints > 0);

    let wrong = expected + Fr::from(1u64);
    let (ok_wrong, _) = satisfied(state_commitment_circuit(&account, wrong));
    assert!(
        !ok_wrong,
        "wrong public state_commit must make is_satisfied() false"
    );
}

#[test]
fn tv1_edge_set_commit_gadget_matches_native_and_rejects_wrong_public_value() {
    let edge_set = tv1_edge_set();
    let expected = edge_set.commit();
    assert_eq!(expected, tv1_edge_expected());

    let (ok, constraints) = satisfied(edge_set_commitment_circuit(&edge_set, expected));
    assert!(ok, "TV1 edge_set_commit R1CS must be satisfied");
    println!("TV1_EDGE_SET_COMMIT_CONSTRAINTS={}", constraints);
    assert!(constraints > 0);

    let wrong = expected + Fr::from(1u64);
    let (ok_wrong, _) = satisfied(edge_set_commitment_circuit(&edge_set, wrong));
    assert!(
        !ok_wrong,
        "wrong public edge_set_commit must make is_satisfied() false"
    );
}

#[test]
fn tv1_allocation_state_commit_gadget_is_consistent() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let expected =
        allocation_state_commit(&account.allocation_id, account.commit(), edge_set.commit());
    let (ok, constraints) = satisfied(allocation_state_commitment_circuit(
        &account.allocation_id,
        &account,
        &edge_set,
        expected,
    ));
    assert!(
        ok,
        "derived allocation-state commitment should be satisfied"
    );
    println!("TV1_ALLOCATION_STATE_COMMIT_CONSTRAINTS={}", constraints);

    let wrong = expected + Fr::from(1u64);
    let (ok_wrong, _) = satisfied(allocation_state_commitment_circuit(
        &account.allocation_id,
        &account,
        &edge_set,
        wrong,
    ));
    assert!(!ok_wrong);
}

#[test]
fn native_poseidon_is_deterministic_and_domain_sensitive() {
    let account = tv1_account();
    assert_eq!(
        account.commit(),
        poseidon_hash_native(&account.poseidon_inputs())
    );

    let mut changed = tv1_account();
    changed.q = 21;
    changed.f = 14;
    assert_ne!(changed.commit(), account.commit());

    let mut changed_status = tv1_account();
    changed_status.status = 2;
    assert_ne!(changed_status.commit(), account.commit());

    let mut changed_edge = tv1_edge_set();
    changed_edge.edges[0].closed_present = true;
    changed_edge.edges[0].closed_version = 0;
    assert_ne!(changed_edge.commit(), tv1_edge_set().commit());
}

#[test]
fn poseidon_constraint_counts_by_input_length() {
    for len in [2usize, 4usize, 7usize, 10usize, 15usize] {
        let inputs = vec![Fr::from(7u64); len];
        let expected = poseidon_hash_native(&inputs);
        let (ok, constraints) = satisfied(CommitmentCircuit { inputs, expected });
        assert!(ok, "Poseidon with {len} inputs must be satisfiable");
        println!("POSEIDON_INPUTS_{len}_CONSTRAINTS={constraints}");
    }
}
