use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{AllocationStateCommitmentCircuit, EdgeSetCircuitEdge};
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account,
    tv1_edge_set, AccountState, Edge, EdgeSet, Scalar, DOMAIN_ALLOCATION_STATE, DOMAIN_EDGE_SET,
    DOMAIN_ID, DOMAIN_STATE_ACCOUNT, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    TV1_ALLOCATION_STATE_COMMIT_DEC, TV1_EDGE_SET_COMMIT_DEC, TV1_STATE_COMMIT_DEC,
};

fn satisfied<const SLOTS: usize, const COUNT: usize>(
    circuit: AllocationStateCommitmentCircuit<SLOTS, COUNT>,
) -> (bool, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints(), cs.num_instance_variables())
}

fn account_for(id: &str) -> AccountState {
    AccountState {
        allocation_id: id.to_string(),
        parent_id: None,
        a: 100,
        c: 30,
        d: 10,
        l: 50,
        q: 20,
        f: 15,
        r: 5,
        version: 12,
        epoch: 1000,
        status: 1,
    }
}

fn edge(child_id: &str, status: u64, version: u64) -> Edge {
    Edge {
        edge_id: format!("edge-{child_id}"),
        child_id: child_id.to_string(),
        status,
        version,
        closed_present: false,
        closed_version: 0,
    }
}

fn edge_set_for(parent_id: &str, count: usize) -> EdgeSet {
    let edges = (0..count)
        .map(|i| {
            edge(
                &format!("child-{i:02}"),
                EDGE_STATUS_ACTIVE,
                7u64 + i as u64,
            )
        })
        .collect();
    EdgeSet {
        parent_id: parent_id.to_string(),
        edges,
    }
}

/// Recompute the three B.1 commitments from the exact scalar fields in a
/// circuit instance. Negative tests use this to keep the public commitment
/// consistent with the modified witness, so failure comes from a semantic
/// constraint rather than a stale commitment.
fn native_intermediates_from_circuit<const SLOTS: usize, const COUNT: usize>(
    circuit: &AllocationStateCommitmentCircuit<SLOTS, COUNT>,
) -> (Scalar, Scalar, Scalar) {
    let state_inputs = vec![
        domain_fr(DOMAIN_STATE_ACCOUNT),
        Scalar::from(1u64),
        circuit.allocation_id_fr,
        Scalar::from(if circuit.parent_present { 1u64 } else { 0u64 }),
        circuit.parent_allocation_id_fr,
        circuit.a,
        circuit.c,
        circuit.d,
        circuit.l,
        circuit.q,
        circuit.f,
        circuit.r,
        circuit.version,
        circuit.epoch,
        circuit.status,
    ];
    let state_commit = poseidon_hash_native(&state_inputs);

    let mut edge_inputs = vec![
        domain_fr(DOMAIN_EDGE_SET),
        Scalar::from(1u64),
        circuit.allocation_id_fr,
        Scalar::from(COUNT as u64),
    ];
    for j in 0..COUNT {
        let row = circuit.edges[j]
            .as_ref()
            .expect("real edge row must be present");
        edge_inputs.push(row.edge_id);
        edge_inputs.push(row.child_id);
        edge_inputs.push(row.status);
        edge_inputs.push(row.version);
        edge_inputs.push(Scalar::from(if row.closed_present { 1u64 } else { 0u64 }));
        edge_inputs.push(row.closed_version);
    }
    let edge_set_commit = poseidon_hash_native(&edge_inputs);

    let allocation_inputs = vec![
        domain_fr(DOMAIN_ALLOCATION_STATE),
        Scalar::from(1u64),
        circuit.allocation_id_fr,
        state_commit,
        edge_set_commit,
    ];
    let allocation_commit = poseidon_hash_native(&allocation_inputs);
    (state_commit, edge_set_commit, allocation_commit)
}

fn native_commit_from_circuit<const SLOTS: usize, const COUNT: usize>(
    circuit: &AllocationStateCommitmentCircuit<SLOTS, COUNT>,
) -> Scalar {
    native_intermediates_from_circuit(circuit).2
}

fn mutate_account_field<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut AllocationStateCommitmentCircuit<SLOTS, COUNT>,
    field: &str,
    value: Scalar,
) {
    match field {
        "a" => circuit.a = value,
        "c" => circuit.c = value,
        "d" => circuit.d = value,
        "l" => circuit.l = value,
        "q" => circuit.q = value,
        "f" => circuit.f = value,
        "r" => circuit.r = value,
        "version" => circuit.version = value,
        "epoch" => circuit.epoch = value,
        "status" => circuit.status = value,
        "parent_allocation_id" => circuit.parent_allocation_id_fr = value,
        _ => panic!("unknown account field {field}"),
    }
}

fn mutate_edge_field<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut AllocationStateCommitmentCircuit<SLOTS, COUNT>,
    field: &str,
    value: Scalar,
) {
    let row = circuit.edges[0]
        .as_mut()
        .expect("real edge row must be present");
    match field {
        "edge_id" => row.edge_id = value,
        "child_id" => row.child_id = value,
        "status" => row.status = value,
        "version" => row.version = value,
        "closed_present" => row.closed_present = true,
        "closed_version" => row.closed_version = value,
        _ => panic!("unknown edge field {field}"),
    }
}

#[test]
fn tv1_allocation_state_commit_matches_b1_and_has_unique_public_input() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let circuit =
        AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(&account, &edge_set);

    assert_eq!(account.commit(), fr_dec(TV1_STATE_COMMIT_DEC));
    assert_eq!(edge_set.commit(), fr_dec(TV1_EDGE_SET_COMMIT_DEC));
    assert_eq!(
        allocation_state_commit(&account.allocation_id, account.commit(), edge_set.commit()),
        fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC)
    );
    assert_eq!(
        circuit.expected_commit,
        fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC)
    );

    let (ok, constraints, instances) = satisfied(circuit);
    assert!(ok, "B.1 TV1 combined relation must satisfy the circuit");
    assert_eq!(
        instances, 2,
        "only expected_allocation_state_commit may be a public input"
    );
    println!("ALLOCATION_STATE_TV1_CONSTRAINTS={constraints}");
}

#[test]
fn intermediate_commitments_match_native_reference_values() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let circuit =
        AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(&account, &edge_set);
    let (state_commit, edge_set_commit, allocation_commit) =
        native_intermediates_from_circuit(&circuit);

    assert_eq!(state_commit, account.commit());
    assert_eq!(edge_set_commit, edge_set.commit());
    assert_eq!(allocation_commit, circuit.expected_commit);
    assert_eq!(allocation_commit, tv1_allocation_reference());
}

fn tv1_allocation_reference() -> Scalar {
    fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC)
}

#[test]
fn allocation_state_constraints_scale_with_count() {
    let id = "root/agent-P";
    let account = account_for(id);

    let zero = edge_set_for(id, 0);
    let (ok0, c0, _) = satisfied(
        AllocationStateCommitmentCircuit::<0, 0>::from_account_and_edge_set(&account, &zero),
    );
    assert!(ok0, "count=0 edge set must satisfy");

    let one = edge_set_for(id, 1);
    let (ok1, c1, _) = satisfied(
        AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(&account, &one),
    );
    assert!(ok1, "count=1 edge set must satisfy");

    let two = edge_set_for(id, 2);
    let (ok2, c2, _) = satisfied(
        AllocationStateCommitmentCircuit::<2, 2>::from_account_and_edge_set(&account, &two),
    );
    assert!(ok2, "count=2 edge set must satisfy");

    let three = edge_set_for(id, 3);
    let (ok3, c3, _) = satisfied(
        AllocationStateCommitmentCircuit::<3, 3>::from_account_and_edge_set(&account, &three),
    );
    assert!(ok3, "count=3 edge set must satisfy");

    println!("ALLOCATION_STATE_COUNT_0_CONSTRAINTS={c0}");
    println!("ALLOCATION_STATE_COUNT_1_CONSTRAINTS={c1}");
    println!("ALLOCATION_STATE_COUNT_2_CONSTRAINTS={c2}");
    println!("ALLOCATION_STATE_COUNT_3_CONSTRAINTS={c3}");
    assert!(c0 < c1 && c1 < c2 && c2 < c3);
}

#[test]
fn padding_rows_are_not_absorbed_into_edge_commitment() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let mut circuit =
        AllocationStateCommitmentCircuit::<2, 1>::from_account_and_edge_set(&account, &edge_set);

    let mut illegal_padding = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    illegal_padding.status = Scalar::from(7u64);
    illegal_padding.version = Scalar::from(u64::MAX) + Scalar::from(1u64);
    illegal_padding.closed_present = true;
    illegal_padding.closed_version = Scalar::from(123u64);
    circuit.edges[1] = Some(illegal_padding);

    assert!(
        satisfied(circuit).0,
        "padding rows must not affect the edge-set or final commitment"
    );
}

#[test]
fn closed_reclaimed_edge_is_admitted() {
    let id = "root/agent-C";
    let account = account_for(id);
    let mut row = edge("child-closed", EDGE_STATUS_CLOSED_RECLAIMED, 9);
    row.closed_present = true;
    row.closed_version = row.version;
    let edge_set = EdgeSet {
        parent_id: id.to_string(),
        edges: vec![row],
    };
    let circuit =
        AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(&account, &edge_set);
    assert!(satisfied(circuit).0);
}

#[test]
fn all_account_statuses_are_admitted() {
    let id = "root/agent-status";
    let edge_set = edge_set_for(id, 0);
    for status in [1u64, 2u64, 3u64] {
        let mut account = account_for(id);
        account.status = status;
        let circuit = AllocationStateCommitmentCircuit::<0, 0>::from_account_and_edge_set(
            &account, &edge_set,
        );
        assert!(
            satisfied(circuit).0,
            "account status {status} must be legal"
        );
    }
}

#[test]
fn wrong_expected_commitment_is_rejected() {
    let mut circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    circuit.expected_commit = Scalar::from(7u64);
    assert!(!satisfied(circuit).0);
}

#[test]
fn account_field_tampering_breaks_commitment_binding() {
    for field in [
        "a",
        "c",
        "d",
        "l",
        "q",
        "f",
        "r",
        "version",
        "epoch",
        "status",
        "parent_allocation_id",
    ] {
        let mut circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
            &tv1_account(),
            &tv1_edge_set(),
        );
        let value = if field == "status" {
            Scalar::from(2u64)
        } else {
            Scalar::from(4242u64)
        };
        mutate_account_field(&mut circuit, field, value);
        // Public commitment intentionally stays at the original value.
        assert!(
            !satisfied(circuit).0,
            "tampering with account field {field} must break the public commitment binding"
        );
    }
}

#[test]
fn edge_field_tampering_breaks_commitment_binding() {
    for (field, value) in [
        ("edge_id", hash_to_fr(DOMAIN_ID, "edge-other")),
        ("child_id", hash_to_fr(DOMAIN_ID, "child-other")),
        ("status", Scalar::from(2u64)),
        ("version", Scalar::from(4242u64)),
        ("closed_present", Scalar::from(1u64)),
        ("closed_version", Scalar::from(4242u64)),
    ] {
        let mut circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
            &tv1_account(),
            &tv1_edge_set(),
        );
        mutate_edge_field(&mut circuit, field, value);
        assert!(
            !satisfied(circuit).0,
            "tampering with edge field {field} must break the public commitment binding"
        );
    }
}

#[test]
fn edge_set_parent_mismatch_is_rejected() {
    let account = account_for("root/agent-P");
    let mismatched_edges = edge_set_for("root/agent-X", 1);
    let circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &account,
        &mismatched_edges,
    );
    assert!(
        !satisfied(circuit).0,
        "edge-set parent ID differing from the shared allocation ID must fail"
    );
}

#[test]
fn final_allocation_id_mismatch_is_rejected() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let mut circuit =
        AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(&account, &edge_set);
    circuit.expected_commit =
        allocation_state_commit("root/agent-ATTACKER", account.commit(), edge_set.commit());
    assert!(
        !satisfied(circuit).0,
        "final commitment built with a different allocation ID must fail"
    );
}

#[test]
fn illegal_account_status_is_rejected_with_recomputed_commitment() {
    for illegal in [0u64, 4u64] {
        let mut circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
            &tv1_account(),
            &tv1_edge_set(),
        );
        circuit.status = Scalar::from(illegal);
        circuit.expected_commit = native_commit_from_circuit(&circuit);
        assert!(
            !satisfied(circuit).0,
            "account status {illegal} must be rejected even with a matching commitment"
        );
    }
}

#[test]
fn illegal_edge_status_is_rejected_with_recomputed_commitment() {
    for illegal in [0u64, 7u64] {
        let mut circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
            &tv1_account(),
            &tv1_edge_set(),
        );
        mutate_edge_field(&mut circuit, "status", Scalar::from(illegal));
        circuit.expected_commit = native_commit_from_circuit(&circuit);
        assert!(
            !satisfied(circuit).0,
            "edge status {illegal} must be rejected even with a matching commitment"
        );
    }
}

#[test]
fn noncanonical_u64_witnesses_are_rejected_with_recomputed_commitment() {
    let mut bad_account = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    bad_account.a = Scalar::from(u64::MAX) + Scalar::from(1u64);
    bad_account.expected_commit = native_commit_from_circuit(&bad_account);
    assert!(
        !satisfied(bad_account).0,
        "account u64 overflow must be rejected by range constraint"
    );

    let mut bad_edge = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    mutate_edge_field(
        &mut bad_edge,
        "version",
        Scalar::from(u64::MAX) + Scalar::from(1u64),
    );
    bad_edge.expected_commit = native_commit_from_circuit(&bad_edge);
    assert!(
        !satisfied(bad_edge).0,
        "edge u64 overflow must be rejected by range constraint"
    );
}

#[test]
fn parent_optional_field_is_rejected_with_recomputed_commitment() {
    let mut circuit = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    circuit.parent_present = false;
    circuit.parent_allocation_id_fr = hash_to_fr(DOMAIN_ID, "nonzero-parent");
    circuit.expected_commit = native_commit_from_circuit(&circuit);
    assert!(
        !satisfied(circuit).0,
        "parent_present=false with a nonzero parent ID must be rejected"
    );
}

#[test]
fn closed_field_inconsistencies_are_rejected_with_recomputed_commitment() {
    let mut missing_flag = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    mutate_edge_field(
        &mut missing_flag,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    missing_flag.edges[0].as_mut().unwrap().closed_present = false;
    missing_flag.expected_commit = native_commit_from_circuit(&missing_flag);
    assert!(!satisfied(missing_flag).0);

    let mut bad_version = AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    mutate_edge_field(
        &mut bad_version,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    bad_version.edges[0].as_mut().unwrap().closed_present = true;
    bad_version.edges[0].as_mut().unwrap().closed_version = Scalar::from(123u64);
    bad_version.expected_commit = native_commit_from_circuit(&bad_version);
    assert!(!satisfied(bad_version).0);

    let mut non_closed_with_closed_fields =
        AllocationStateCommitmentCircuit::<1, 1>::from_account_and_edge_set(
            &tv1_account(),
            &tv1_edge_set(),
        );
    non_closed_with_closed_fields.edges[0]
        .as_mut()
        .unwrap()
        .closed_present = true;
    non_closed_with_closed_fields.edges[0]
        .as_mut()
        .unwrap()
        .closed_version = Scalar::from(7u64);
    non_closed_with_closed_fields.expected_commit =
        native_commit_from_circuit(&non_closed_with_closed_fields);
    assert!(!satisfied(non_closed_with_closed_fields).0);
}

#[test]
fn allocation_id_is_allocated_once_in_source() {
    let source = include_str!("../src/circuit.rs");
    let start = source
        .find("pub struct AllocationStateCommitmentCircuit")
        .expect("combined circuit struct must exist");
    let end = source
        .find("/// Native helper used by tests and the report")
        .expect("combined circuit section end must exist");
    let section = &source[start..end];

    assert_eq!(
        section.matches("Ok(self.allocation_id_fr)").count(),
        1,
        "allocation ID must be allocated as exactly one private witness"
    );
    assert!(
        !section.contains("edge_parent_id_fr"),
        "no independent edge-parent ID witness may exist"
    );
    assert!(
        !section.contains("final_allocation_id_fr"),
        "no independent final-allocation ID witness may exist"
    );
}
