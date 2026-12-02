use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{
    o2_request_edge_binding_commit_native, EdgeSetCircuitEdge, O2RequestBoundMembershipCircuit,
    RequestBoundMembershipCircuit, DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_REQUEST_EDGE_BINDING,
    O2_REQUEST_EDGE_BINDING_SCHEMA,
};
use p2_5_1_b3_groth16_spike::native::{
    domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account, tv1_edge_set, AccountState,
    Edge, EdgeSet, Scalar, DOMAIN_ALLOCATION_STATE, DOMAIN_EDGE_SET, DOMAIN_ID,
    DOMAIN_STATE_ACCOUNT, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    TV1_ALLOCATION_STATE_COMMIT_DEC,
};

/// Deterministic request_commit from the frozen O2 valid_witness() fixture.
/// This recomputes the public value; it does not verify an O2 proof.
fn o2_request_commit() -> Scalar {
    let request_ref = hash_to_fr("AC1_FIELD/request_ref", "request-ac1-ref-001");
    let rho_req = Scalar::from(13u64);
    poseidon_hash_native(&[domain_fr("AC1_REQUEST_COMMIT_V1"), request_ref, rho_req])
}

fn alternate_request_commit() -> Scalar {
    o2_request_commit() + Scalar::from(1u64)
}

fn nonce() -> Scalar {
    Scalar::from(20261202u64)
}

fn alternate_nonce() -> Scalar {
    Scalar::from(777u64)
}

fn satisfied<const SLOTS: usize, const COUNT: usize>(
    circuit: O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
) -> (bool, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints(), cs.num_instance_variables())
}

fn satisfied_b317<const SLOTS: usize, const COUNT: usize>(
    circuit: RequestBoundMembershipCircuit<SLOTS, COUNT>,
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

fn native_allocation_commit_from_circuit<const SLOTS: usize, const COUNT: usize>(
    circuit: &O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
) -> Scalar {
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

    poseidon_hash_native(&[
        domain_fr(DOMAIN_ALLOCATION_STATE),
        Scalar::from(1u64),
        circuit.allocation_id_fr,
        state_commit,
        edge_set_commit,
    ])
}

fn native_binding_from_circuit<const SLOTS: usize, const COUNT: usize>(
    circuit: &O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
) -> Scalar {
    o2_request_edge_binding_commit_native(
        circuit.expected_o2_request_commit,
        circuit.target.edge_id,
        circuit.target_edge_binding_nonce,
    )
}

fn make_circuit<const SLOTS: usize, const COUNT: usize>(
    account: &AccountState,
    edge_set: &EdgeSet,
    target: EdgeSetCircuitEdge,
    index: usize,
    selectors: Vec<bool>,
    request_commit: Scalar,
    binding_nonce: Scalar,
    expected_allocation_state_commit: Scalar,
    expected_o2_edge_binding_commit: Scalar,
) -> O2RequestBoundMembershipCircuit<SLOTS, COUNT> {
    assert_eq!(edge_set.edges.len(), COUNT);
    assert_eq!(selectors.len(), SLOTS);
    let edges = (0..SLOTS)
        .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
        .collect();
    O2RequestBoundMembershipCircuit {
        allocation_id_fr: hash_to_fr(DOMAIN_ID, &account.allocation_id),
        parent_present: account.parent_id.is_some(),
        parent_allocation_id_fr: account
            .parent_id
            .as_ref()
            .map(|id| hash_to_fr(DOMAIN_ID, id))
            .unwrap_or_else(|| Scalar::from(0u64)),
        a: Scalar::from(account.a),
        c: Scalar::from(account.c),
        d: Scalar::from(account.d),
        l: Scalar::from(account.l),
        q: Scalar::from(account.q),
        f: Scalar::from(account.f),
        r: Scalar::from(account.r),
        version: Scalar::from(account.version),
        epoch: Scalar::from(account.epoch),
        status: Scalar::from(account.status),
        edges,
        target,
        index,
        selectors,
        real_flags: (0..SLOTS).map(|j| j < COUNT).collect(),
        target_edge_binding_nonce: binding_nonce,
        expected_allocation_state_commit,
        expected_o2_request_commit: request_commit,
        expected_o2_edge_binding_commit,
    }
}

fn mutate_target_field<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
    field: &str,
    value: Scalar,
) {
    match field {
        "edge_id" => circuit.target.edge_id = value,
        "child_id" => circuit.target.child_id = value,
        "status" => circuit.target.status = value,
        "version" => circuit.target.version = value,
        "closed_version" => circuit.target.closed_version = value,
        "closed_present" => circuit.target.closed_present = true,
        _ => panic!("unknown target field {field}"),
    }
}

fn mutate_edge_field<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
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
        "closed_version" => row.closed_version = value,
        "closed_present" => row.closed_present = true,
        _ => panic!("unknown edge field {field}"),
    }
}

fn sync_target_with_row0<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
) {
    let row = circuit.edges[0]
        .as_ref()
        .expect("real edge row must be present")
        .clone();
    circuit.target = row;
}

#[test]
fn o2_valid_witness_request_commit_is_used_as_public_input() {
    let request_commit = o2_request_commit();
    let circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            &tv1_edge_set(),
            0,
            request_commit,
            nonce(),
        );

    assert_eq!(
        circuit.expected_allocation_state_commit,
        fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC)
    );
    assert_eq!(circuit.expected_o2_request_commit, request_commit);
    assert_eq!(
        circuit.expected_o2_edge_binding_commit,
        o2_request_edge_binding_commit_native(
            request_commit,
            EdgeSetCircuitEdge::from(&tv1_edge_set().edges[0]).edge_id,
            nonce()
        )
    );
    assert_eq!(
        native_binding_from_circuit(&circuit),
        circuit.expected_o2_edge_binding_commit
    );

    let (ok, constraints, instances) = satisfied(circuit);
    assert!(ok);
    assert_eq!(
        instances, 4,
        "three explicit public inputs plus the constant item"
    );
    println!("O2_BOUND_TV1_CONSTRAINTS={constraints}");
    println!("O2_BOUND_TV1_INSTANCES={instances}");
}

#[test]
fn o2_domain_and_schema_are_frozen_and_distinct() {
    assert_eq!(
        DOMAIN_O2_REQUEST_EDGE_BINDING,
        "P2_5_1_O2_REQUEST_EDGE_BINDING_V1"
    );
    assert_eq!(O2_REQUEST_EDGE_BINDING_SCHEMA, 1);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_REQUEST_EDGE_BINDING);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_STATE_ACCOUNT);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_EDGE_SET);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_ALLOCATION_STATE);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_ID);
}

#[test]
fn constraint_counts_cover_three_shapes_and_public_input_count() {
    let id = "root/agent-P";
    let account = account_for(id);

    let one = edge_set_for(id, 1);
    let b317_1 = satisfied_b317(
        RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
            &account,
            &one,
            0,
            nonce(),
        ),
    );
    let b318_1 = satisfied(
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &account,
            &one,
            0,
            o2_request_commit(),
            nonce(),
        ),
    );

    let two = edge_set_for(id, 2);
    let b317_2 = satisfied_b317(
        RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
            &account,
            &two,
            0,
            nonce(),
        ),
    );
    let b318_2 = satisfied(
        O2RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_o2_request(
            &account,
            &two,
            0,
            o2_request_commit(),
            nonce(),
        ),
    );

    let three = edge_set_for(id, 3);
    let b317_3 = satisfied_b317(
        RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_request(
            &account,
            &three,
            0,
            nonce(),
        ),
    );
    let b318_3 = satisfied(
        O2RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_o2_request(
            &account,
            &three,
            0,
            o2_request_commit(),
            nonce(),
        ),
    );

    for (label, b317, b318) in [
        ("1", b317_1, b318_1),
        ("2", b317_2, b318_2),
        ("3", b317_3, b318_3),
    ] {
        assert!(b317.0 && b318.0);
        assert_eq!(b317.2, 3);
        assert_eq!(b318.2, 4);
        println!("O2_BOUND_B317_{label}_CONSTRAINTS={}", b317.1);
        println!("O2_BOUND_B318_{label}_CONSTRAINTS={}", b318.1);
        println!("O2_BOUND_DELTA_{label}={}", b318.1 - b317.1);
        println!("O2_BOUND_INSTANCES_{label}={}", b318.2);
        assert!(b318.1 > b317.1);
    }
}

#[test]
fn first_and_last_edges_are_admissible_under_o2_binding() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 3);
    for index in [0usize, 2usize] {
        let circuit =
            O2RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_o2_request(
                &account,
                &edge_set,
                index,
                o2_request_commit(),
                nonce(),
            );
        assert!(satisfied(circuit).0, "row {index} must be selectable");
    }
}

#[test]
fn binding_is_distinct_across_request_edge_and_nonce() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);
    let edge0 = EdgeSetCircuitEdge::from(&edge_set.edges[0]).edge_id;
    let edge1 = EdgeSetCircuitEdge::from(&edge_set.edges[1]).edge_id;
    let req = o2_request_commit();

    let different_request =
        o2_request_edge_binding_commit_native(alternate_request_commit(), edge0, nonce());
    let different_edge = o2_request_edge_binding_commit_native(req, edge1, nonce());
    let different_nonce = o2_request_edge_binding_commit_native(req, edge0, alternate_nonce());
    let baseline = o2_request_edge_binding_commit_native(req, edge0, nonce());

    assert_ne!(baseline, different_request);
    assert_ne!(baseline, different_edge);
    assert_ne!(baseline, different_nonce);

    for (request, edge_id, binding_nonce) in [
        (req, edge0, nonce()),
        (alternate_request_commit(), edge0, nonce()),
        (req, edge1, nonce()),
        (req, edge0, alternate_nonce()),
    ] {
        let mut circuit =
            O2RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_o2_request(
                &account,
                &edge_set,
                0,
                request,
                binding_nonce,
            );
        circuit.expected_o2_edge_binding_commit =
            o2_request_edge_binding_commit_native(request, edge_id, binding_nonce);
        assert_eq!(
            circuit.expected_o2_edge_binding_commit,
            o2_request_edge_binding_commit_native(request, edge_id, binding_nonce)
        );
    }
}

#[test]
fn closed_reclaimed_target_edge_is_admitted() {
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
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            o2_request_commit(),
            nonce(),
        );
    assert!(satisfied(circuit).0);
}

#[test]
fn wrong_allocation_commitment_is_rejected() {
    let mut circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            &tv1_edge_set(),
            0,
            o2_request_commit(),
            nonce(),
        );
    circuit.expected_allocation_state_commit = Scalar::from(7u64);
    assert!(!satisfied(circuit).0);
}

#[test]
fn wrong_request_commit_public_input_is_rejected() {
    let mut circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            &tv1_edge_set(),
            0,
            o2_request_commit(),
            nonce(),
        );
    // Association commitment is intentionally left at the original request.
    circuit.expected_o2_request_commit = alternate_request_commit();
    assert!(
        !satisfied(circuit).0,
        "changing the O2 request context must break request binding"
    );
}

#[test]
fn wrong_o2_edge_binding_commitment_is_rejected() {
    let mut circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            &tv1_edge_set(),
            0,
            o2_request_commit(),
            nonce(),
        );
    circuit.expected_o2_edge_binding_commit = Scalar::from(7u64);
    assert!(!satisfied(circuit).0);
}

#[test]
fn nonce_tampering_is_rejected_as_request_binding_failure() {
    let mut circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            &tv1_edge_set(),
            0,
            o2_request_commit(),
            nonce(),
        );
    circuit.target_edge_binding_nonce = alternate_nonce();
    assert!(!satisfied(circuit).0);
}

#[test]
fn target_edge_id_tamper_with_recomputed_binding_fails_membership() {
    let mut circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            &tv1_edge_set(),
            0,
            o2_request_commit(),
            nonce(),
        );
    mutate_target_field(
        &mut circuit,
        "edge_id",
        hash_to_fr(DOMAIN_ID, "edge-forged"),
    );
    circuit.expected_o2_edge_binding_commit = native_binding_from_circuit(&circuit);
    assert!(
        !satisfied(circuit).0,
        "forged target edge ID must fail membership even when O2 binding is self-consistent"
    );
}

#[test]
fn selector_selecting_another_edge_fails_membership_with_original_request() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);
    let original = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    let a = {
        let probe =
            O2RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_o2_request(
                &account,
                &edge_set,
                0,
                o2_request_commit(),
                nonce(),
            );
        probe.expected_allocation_state_commit
    };
    let request_commit = o2_request_commit();
    let binding = o2_request_edge_binding_commit_native(request_commit, original.edge_id, nonce());

    let mut circuit = make_circuit::<3, 2>(
        &account,
        &edge_set,
        original,
        0,
        vec![true, false, false],
        request_commit,
        nonce(),
        a,
        binding,
    );
    circuit.selectors = vec![false, true, false];
    circuit.index = 1;
    assert!(
        !satisfied(circuit).0,
        "selecting another row must fail while request commitment still names the original edge"
    );
}

#[test]
fn target_other_fields_tampering_fails_membership() {
    for (field, value) in [
        ("child_id", hash_to_fr(DOMAIN_ID, "child-forged")),
        ("status", Scalar::from(2u64)),
        ("version", Scalar::from(4242u64)),
        ("closed_version", Scalar::from(4242u64)),
        ("closed_present", Scalar::from(1u64)),
    ] {
        let mut circuit =
            O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
                &tv1_account(),
                &tv1_edge_set(),
                0,
                o2_request_commit(),
                nonce(),
            );
        mutate_target_field(&mut circuit, field, value);
        assert_eq!(
            circuit.expected_o2_edge_binding_commit,
            native_binding_from_circuit(&circuit)
        );
        assert!(
            !satisfied(circuit).0,
            "target field {field} must fail membership"
        );
    }
}

#[test]
fn membership_selector_attacks_are_rejected() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);
    let target = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    let request_commit = o2_request_commit();
    let a = {
        let probe =
            O2RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_o2_request(
                &account,
                &edge_set,
                0,
                request_commit,
                nonce(),
            );
        probe.expected_allocation_state_commit
    };
    let binding = o2_request_edge_binding_commit_native(request_commit, target.edge_id, nonce());

    let zero = make_circuit::<3, 2>(
        &account,
        &edge_set,
        target.clone(),
        0,
        vec![false, false, false],
        request_commit,
        nonce(),
        a,
        binding,
    );
    assert!(!satisfied(zero).0);

    let mut many =
        O2RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            request_commit,
            nonce(),
        );
    many.selectors = vec![true, true, false];
    assert!(!satisfied(many).0);

    let mut padding =
        O2RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            request_commit,
            nonce(),
        );
    padding.selectors = vec![false, false, true];
    padding.index = 2;
    assert!(!satisfied(padding).0);
}

#[test]
fn index_mismatch_and_u64_overflow_are_rejected() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 3);

    let mut wrong =
        O2RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            1,
            o2_request_commit(),
            nonce(),
        );
    wrong.selectors = vec![true, false, false, false];
    assert!(!satisfied(wrong).0);

    let mut huge =
        O2RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            o2_request_commit(),
            nonce(),
        );
    huge.index = 1usize << 40;
    assert!(!satisfied(huge).0);
}

#[test]
fn empty_edge_set_has_no_admissible_member() {
    let account = account_for("root/agent-empty");
    let edge_set = edge_set_for("root/agent-empty", 0);
    let target = EdgeSetCircuitEdge::from(&edge("child-empty", EDGE_STATUS_ACTIVE, 1));
    let request_commit = o2_request_commit();
    let mut circuit = make_circuit::<1, 0>(
        &account,
        &edge_set,
        target,
        0,
        vec![true],
        request_commit,
        nonce(),
        Scalar::from(0u64),
        Scalar::from(0u64),
    );
    circuit.expected_allocation_state_commit = native_allocation_commit_from_circuit(&circuit);
    circuit.expected_o2_edge_binding_commit = native_binding_from_circuit(&circuit);
    assert!(!satisfied(circuit).0);
}

#[test]
fn illegal_real_edge_semantics_regress_with_recomputed_commitments() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 1);
    let overflow = Scalar::from(u64::MAX) + Scalar::from(1u64);
    let request_commit = o2_request_commit();

    for illegal in [0u64, 7u64] {
        let mut circuit =
            O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
                &account,
                &edge_set,
                0,
                request_commit,
                nonce(),
            );
        mutate_edge_field(&mut circuit, "status", Scalar::from(illegal));
        sync_target_with_row0(&mut circuit);
        circuit.expected_allocation_state_commit = native_allocation_commit_from_circuit(&circuit);
        circuit.expected_o2_edge_binding_commit = native_binding_from_circuit(&circuit);
        assert!(!satisfied(circuit).0);
    }

    let mut bad_version =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            request_commit,
            nonce(),
        );
    mutate_edge_field(&mut bad_version, "version", overflow);
    sync_target_with_row0(&mut bad_version);
    bad_version.expected_allocation_state_commit =
        native_allocation_commit_from_circuit(&bad_version);
    bad_version.expected_o2_edge_binding_commit = native_binding_from_circuit(&bad_version);
    assert!(!satisfied(bad_version).0);

    let mut bad_closed =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            request_commit,
            nonce(),
        );
    mutate_edge_field(
        &mut bad_closed,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    mutate_edge_field(&mut bad_closed, "closed_present", Scalar::from(1u64));
    mutate_edge_field(&mut bad_closed, "closed_version", overflow);
    sync_target_with_row0(&mut bad_closed);
    bad_closed.expected_allocation_state_commit =
        native_allocation_commit_from_circuit(&bad_closed);
    bad_closed.expected_o2_edge_binding_commit = native_binding_from_circuit(&bad_closed);
    assert!(!satisfied(bad_closed).0);

    let mut non_closed_with_closed =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &account,
            &edge_set,
            0,
            request_commit,
            nonce(),
        );
    mutate_edge_field(
        &mut non_closed_with_closed,
        "closed_present",
        Scalar::from(1u64),
    );
    mutate_edge_field(
        &mut non_closed_with_closed,
        "closed_version",
        Scalar::from(7u64),
    );
    sync_target_with_row0(&mut non_closed_with_closed);
    non_closed_with_closed.expected_allocation_state_commit =
        native_allocation_commit_from_circuit(&non_closed_with_closed);
    non_closed_with_closed.expected_o2_edge_binding_commit =
        native_binding_from_circuit(&non_closed_with_closed);
    assert!(!satisfied(non_closed_with_closed).0);
}

#[test]
fn edge_set_parent_mismatch_with_allocation_id_is_rejected() {
    let account = account_for("root/agent-P");
    let mismatched = edge_set_for("root/agent-X", 1);
    let circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &account,
            &mismatched,
            0,
            o2_request_commit(),
            nonce(),
        );
    assert!(!satisfied(circuit).0);
}

#[test]
fn source_structure_appends_after_b317_and_reuses_helpers() {
    let source = include_str!("../src/circuit.rs");
    let b317_domain = source
        .find("pub const DOMAIN_REQUEST_EDGE_BINDING")
        .expect("B.3.1.7 domain must exist");
    let b317_struct = source
        .find("pub struct RequestBoundMembershipCircuit")
        .expect("B.3.1.7 circuit must exist");
    let shared_core = source
        .find("/// Shared B.1 §3.4 commitment core.")
        .expect("shared commitment core must exist");
    let o2_start = source
        .find("pub const DOMAIN_O2_REQUEST_EDGE_BINDING")
        .expect("B.3.1.8 domain must exist");
    let o2_end = source
        .find("/// B.3.1.6: B.3.1.5 allocation-state composition")
        .expect("B.3.1.6 section start must exist");

    assert!(o2_start > b317_domain);
    assert!(o2_start > b317_struct);
    assert!(o2_start > shared_core);
    assert!(o2_end > o2_start);

    let section = &source[o2_start..o2_end];
    assert_eq!(
        section.matches("Ok(self.allocation_id_fr)").count(),
        1,
        "allocation ID must remain a single private witness"
    );
    assert_eq!(
        section
            .matches("FpVar::new_witness(cs.clone(), || Ok(self.target.edge_id))")
            .count(),
        1,
        "target edge_id must be allocated exactly once"
    );
    assert_eq!(
        section.matches("FpVar::new_input(").count(),
        3,
        "three explicit public inputs are expected"
    );
    assert_eq!(
        section
            .matches("enforce_allocation_commitments_from_vars::<COUNT>")
            .count(),
        1,
        "S/E/A must reuse the shared commitment core"
    );
    assert_eq!(
        section
            .matches("enforce_request_bound_membership_from_vars::<COUNT>")
            .count(),
        1,
        "membership must reuse the B.3.1.7 helper"
    );
    assert_eq!(
        section
            .matches("enforce_o2_request_edge_binding_from_vars(")
            .count(),
        2,
        "O2 binding gadget must have one definition and one call"
    );
    assert_eq!(
        section.matches("poseidon_hash_var(").count(),
        1,
        "B.3.1.8 adds exactly one new Poseidon call"
    );
    assert!(
        !section.contains("target_parent_id"),
        "no second identity witness may be introduced"
    );
    assert!(
        !section.contains("expected_target_edge_id"),
        "raw edge ID must not be a public input"
    );
    assert!(
        section.contains("expected_o2_request_commit"),
        "O2 request_commit public binding field must exist"
    );
}
