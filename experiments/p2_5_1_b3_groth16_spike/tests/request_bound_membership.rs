use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{
    request_binding_commit_native, AllocationMembershipCompositionCircuit,
    AllocationStateCommitmentCircuit, EdgeSetCircuitEdge, RequestBoundMembershipCircuit,
    DOMAIN_REQUEST_EDGE_BINDING, REQUEST_EDGE_BINDING_SCHEMA,
};
use p2_5_1_b3_groth16_spike::native::{
    domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account, tv1_edge_set, AccountState,
    Edge, EdgeSet, Scalar, DOMAIN_ALLOCATION_STATE, DOMAIN_EDGE_SET, DOMAIN_ID,
    DOMAIN_STATE_ACCOUNT, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    TV1_ALLOCATION_STATE_COMMIT_DEC,
};

fn satisfied<const SLOTS: usize, const COUNT: usize>(
    circuit: RequestBoundMembershipCircuit<SLOTS, COUNT>,
) -> (bool, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints(), cs.num_instance_variables())
}

fn satisfied_b316<const SLOTS: usize, const COUNT: usize>(
    circuit: AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
) -> (bool, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints(), cs.num_instance_variables())
}

fn satisfied_b315<const SLOTS: usize, const COUNT: usize>(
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

fn nonce() -> Scalar {
    Scalar::from(20261202u64)
}

fn foreign_nonce() -> Scalar {
    Scalar::from(777u64)
}

fn native_allocation_commit_from_circuit<const SLOTS: usize, const COUNT: usize>(
    circuit: &RequestBoundMembershipCircuit<SLOTS, COUNT>,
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
    circuit: &RequestBoundMembershipCircuit<SLOTS, COUNT>,
) -> Scalar {
    request_binding_commit_native(circuit.target.edge_id, circuit.target_edge_binding_nonce)
}

fn make_circuit<const SLOTS: usize, const COUNT: usize>(
    account: &AccountState,
    edge_set: &EdgeSet,
    target: EdgeSetCircuitEdge,
    index: usize,
    selectors: Vec<bool>,
    binding_nonce: Scalar,
    expected_allocation_state_commit: Scalar,
    expected_target_edge_binding_commit: Scalar,
) -> RequestBoundMembershipCircuit<SLOTS, COUNT> {
    assert_eq!(edge_set.edges.len(), COUNT);
    assert_eq!(selectors.len(), SLOTS);
    let edges = (0..SLOTS)
        .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
        .collect();
    RequestBoundMembershipCircuit {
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
        expected_target_edge_binding_commit,
    }
}

fn mutate_target_field<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut RequestBoundMembershipCircuit<SLOTS, COUNT>,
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
    circuit: &mut RequestBoundMembershipCircuit<SLOTS, COUNT>,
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
    circuit: &mut RequestBoundMembershipCircuit<SLOTS, COUNT>,
) {
    let row = circuit.edges[0]
        .as_ref()
        .expect("real edge row must be present")
        .clone();
    circuit.target = row;
}

#[test]
fn tv1_request_binding_matches_native_and_has_two_public_inputs() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let binding_nonce = nonce();
    let circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        binding_nonce,
    );

    let target_edge_id = EdgeSetCircuitEdge::from(&edge_set.edges[0]).edge_id;
    assert_eq!(
        circuit.expected_allocation_state_commit,
        fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC)
    );
    assert_eq!(
        circuit.expected_target_edge_binding_commit,
        request_binding_commit_native(target_edge_id, binding_nonce)
    );
    assert_eq!(
        native_binding_from_circuit(&circuit),
        circuit.expected_target_edge_binding_commit
    );

    let (ok, constraints, instances) = satisfied(circuit);
    assert!(ok, "B.1 TV1 plus a correct request binding must satisfy");
    assert_eq!(
        instances, 3,
        "two explicit public inputs plus the Arkworks constant item are expected"
    );
    println!("REQUEST_BOUND_TV1_CONSTRAINTS={constraints}");
}

#[test]
fn request_domain_and_schema_are_independent_from_b1_domains() {
    assert_ne!(DOMAIN_REQUEST_EDGE_BINDING, DOMAIN_STATE_ACCOUNT);
    assert_ne!(DOMAIN_REQUEST_EDGE_BINDING, DOMAIN_EDGE_SET);
    assert_ne!(DOMAIN_REQUEST_EDGE_BINDING, DOMAIN_ALLOCATION_STATE);
    assert_ne!(DOMAIN_REQUEST_EDGE_BINDING, DOMAIN_ID);
    assert_eq!(REQUEST_EDGE_BINDING_SCHEMA, 1);
}

#[test]
fn constraint_counts_cover_b315_b316_b317_and_both_increments() {
    let id = "root/agent-P";
    let account = account_for(id);
    let one = edge_set_for(id, 1);
    let two = edge_set_for(id, 2);
    let three = edge_set_for(id, 3);

    let b315_1 = satisfied_b315(
        AllocationStateCommitmentCircuit::<2, 1>::from_account_and_edge_set(&account, &one),
    );
    let b316_1 = satisfied_b316(
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &one, 0,
        ),
    );
    let b317_1 = satisfied(
        RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
            &account,
            &one,
            0,
            nonce(),
        ),
    );

    let b315_2 = satisfied_b315(
        AllocationStateCommitmentCircuit::<3, 2>::from_account_and_edge_set(&account, &two),
    );
    let b316_2 = satisfied_b316(
        AllocationMembershipCompositionCircuit::<3, 2>::from_account_and_edge_set_with_member(
            &account, &two, 0,
        ),
    );
    let b317_2 = satisfied(
        RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
            &account,
            &two,
            0,
            nonce(),
        ),
    );

    let b315_3 = satisfied_b315(
        AllocationStateCommitmentCircuit::<4, 3>::from_account_and_edge_set(&account, &three),
    );
    let b316_3 = satisfied_b316(
        AllocationMembershipCompositionCircuit::<4, 3>::from_account_and_edge_set_with_member(
            &account, &three, 0,
        ),
    );
    let b317_3 = satisfied(
        RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_request(
            &account,
            &three,
            0,
            nonce(),
        ),
    );

    for (label, b315, b316, b317) in [
        ("1", b315_1, b316_1, b317_1),
        ("2", b315_2, b316_2, b317_2),
        ("3", b315_3, b316_3, b317_3),
    ] {
        assert!(b315.0 && b316.0 && b317.0);
        println!("REQUEST_BOUND_B315_{label}_CONSTRAINTS={}", b315.1);
        println!("REQUEST_BOUND_B316_{label}_CONSTRAINTS={}", b316.1);
        println!("REQUEST_BOUND_B317_{label}_CONSTRAINTS={}", b317.1);
        println!("REQUEST_BOUND_MEMBERSHIP_DELTA_{label}={}", b316.1 - b315.1);
        println!("REQUEST_BOUND_REQUEST_DELTA_{label}={}", b317.1 - b316.1);
        assert!(b317.1 > b316.1 && b316.1 > b315.1);
    }
}

#[test]
fn full_shapes_scale_and_first_last_targets_are_admitted() {
    let id = "root/agent-P";
    let account = account_for(id);

    let one = edge_set_for(id, 1);
    let (ok1, c1, i1) = satisfied(
        RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
            &account,
            &one,
            0,
            nonce(),
        ),
    );
    assert!(ok1);
    assert_eq!(i1, 3);

    let two = edge_set_for(id, 2);
    let (ok2, c2, _) = satisfied(
        RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
            &account,
            &two,
            0,
            nonce(),
        ),
    );
    assert!(ok2);

    let three = edge_set_for(id, 3);
    let (ok_first, _, _) = satisfied(
        RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_request(
            &account,
            &three,
            0,
            nonce(),
        ),
    );
    let (ok_last, c3, _) = satisfied(
        RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_request(
            &account,
            &three,
            2,
            nonce(),
        ),
    );
    assert!(ok_first);
    assert!(ok_last);

    println!("REQUEST_BOUND_COUNT_1_CONSTRAINTS={c1}");
    println!("REQUEST_BOUND_COUNT_2_CONSTRAINTS={c2}");
    println!("REQUEST_BOUND_COUNT_3_CONSTRAINTS={c3}");
    assert!(c1 < c2 && c2 < c3);
}

#[test]
fn two_edges_produce_distinct_request_commitments() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);
    let first = RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        nonce(),
    );
    let second = RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        1,
        nonce(),
    );

    assert_ne!(
        first.expected_target_edge_binding_commit,
        second.expected_target_edge_binding_commit
    );
    assert!(satisfied(first).0);
    assert!(satisfied(second).0);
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
    let circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        nonce(),
    );
    assert!(satisfied(circuit).0);
}

#[test]
fn wrong_allocation_commitment_is_rejected_with_request_binding_still_valid() {
    let mut circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &tv1_account(),
        &tv1_edge_set(),
        0,
        nonce(),
    );
    let binding_before = circuit.expected_target_edge_binding_commit;
    circuit.expected_allocation_state_commit = Scalar::from(7u64);
    assert_eq!(circuit.expected_target_edge_binding_commit, binding_before);
    assert!(!satisfied(circuit).0);
}

#[test]
fn wrong_request_binding_commitment_is_rejected_with_membership_still_valid() {
    let mut circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &tv1_account(),
        &tv1_edge_set(),
        0,
        nonce(),
    );
    let allocation_before = circuit.expected_allocation_state_commit;
    circuit.expected_target_edge_binding_commit = Scalar::from(7u64);
    assert_eq!(circuit.expected_allocation_state_commit, allocation_before);
    assert!(!satisfied(circuit).0);
}

#[test]
fn nonce_tampering_is_rejected_as_request_binding_failure() {
    let mut circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &tv1_account(),
        &tv1_edge_set(),
        0,
        nonce(),
    );
    circuit.target_edge_binding_nonce = foreign_nonce();
    assert!(
        !satisfied(circuit).0,
        "changing only the private nonce must break request binding"
    );
}

#[test]
fn target_edge_id_tampering_with_recomputed_binding_fails_membership() {
    let mut circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &tv1_account(),
        &tv1_edge_set(),
        0,
        nonce(),
    );
    mutate_target_field(
        &mut circuit,
        "edge_id",
        hash_to_fr(DOMAIN_ID, "edge-forged"),
    );
    // Request binding is recomputed from the forged ID so it remains internally
    // consistent; failure isolates the membership relation.
    circuit.expected_target_edge_binding_commit = native_binding_from_circuit(&circuit);
    assert!(
        !satisfied(circuit).0,
        "target edge ID outside the committed row must fail membership"
    );
}

#[test]
fn request_binding_to_foreign_edge_id_fails_request_binding() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let mut circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        nonce(),
    );
    let foreign_id = hash_to_fr(DOMAIN_ID, "edge-not-in-set");
    circuit.expected_target_edge_binding_commit =
        request_binding_commit_native(foreign_id, circuit.target_edge_binding_nonce);
    assert!(
        !satisfied(circuit).0,
        "a binding to an edge ID absent from the committed set must fail"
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
            RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
                &tv1_account(),
                &tv1_edge_set(),
                0,
                nonce(),
            );
        mutate_target_field(&mut circuit, field, value);
        assert_eq!(
            circuit.expected_target_edge_binding_commit,
            native_binding_from_circuit(&circuit),
            "request binding must stay valid when only a non-ID target field changes"
        );
        assert!(
            !satisfied(circuit).0,
            "tampering with target field {field} must fail membership"
        );
    }
}

#[test]
fn membership_selector_attacks_are_rejected() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);
    let correct = RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        nonce(),
    );
    let a = correct.expected_allocation_state_commit;
    let target = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    let binding = request_binding_commit_native(target.edge_id, nonce());

    let zero = make_circuit::<3, 2>(
        &account,
        &edge_set,
        target.clone(),
        0,
        vec![false, false, false],
        nonce(),
        a,
        binding,
    );
    assert!(!satisfied(zero).0, "zero selectors must be rejected");

    let mut many = RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        nonce(),
    );
    many.selectors = vec![true, true, false];
    assert!(!satisfied(many).0, "multiple selectors must be rejected");

    let mut padding = RequestBoundMembershipCircuit::<3, 2>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
        nonce(),
    );
    padding.selectors = vec![false, false, true];
    padding.index = 2;
    assert!(!satisfied(padding).0, "selecting padding must be rejected");
}

#[test]
fn membership_selecting_another_edge_keeps_original_request_binding() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);
    let original = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    let other = EdgeSetCircuitEdge::from(&edge_set.edges[1]);
    let a = native_allocation_commit_from_circuit(&make_circuit::<3, 2>(
        &account,
        &edge_set,
        original.clone(),
        0,
        vec![true, false, false],
        nonce(),
        Scalar::from(0u64),
        Scalar::from(0u64),
    ));
    let binding = request_binding_commit_native(original.edge_id, nonce());

    let mut circuit = make_circuit::<3, 2>(
        &account,
        &edge_set,
        original,
        0,
        vec![true, false, false],
        nonce(),
        a,
        binding,
    );
    // Selector points to row 1 while the private target and its request
    // binding still describe row 0. Membership must fail.
    circuit.selectors = vec![false, true, false];
    circuit.index = 1;
    let _ = other;
    assert!(
        !satisfied(circuit).0,
        "membership must fail when a different row is selected"
    );
}

#[test]
fn index_must_match_one_hot_selector_position() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 3);

    let mut small = RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        1,
        nonce(),
    );
    small.selectors = vec![true, false, false, false];
    assert!(!satisfied(small).0);

    let mut huge = RequestBoundMembershipCircuit::<4, 3>::from_account_and_edge_set_with_request(
        &account,
        &edge_set,
        0,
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
    let mut circuit = make_circuit::<1, 0>(
        &account,
        &edge_set,
        target,
        0,
        vec![true],
        nonce(),
        Scalar::from(0u64),
        Scalar::from(0u64),
    );
    circuit.expected_allocation_state_commit = native_allocation_commit_from_circuit(&circuit);
    circuit.expected_target_edge_binding_commit = native_binding_from_circuit(&circuit);
    assert!(
        !satisfied(circuit).0,
        "an empty committed edge set has no selectable member"
    );
}

#[test]
fn illegal_real_edge_semantics_regress_with_recomputed_allocation_commitment() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 1);
    let overflow = Scalar::from(u64::MAX) + Scalar::from(1u64);

    for illegal in [0u64, 7u64] {
        let mut circuit =
            RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
                &account,
                &edge_set,
                0,
                nonce(),
            );
        mutate_edge_field(&mut circuit, "status", Scalar::from(illegal));
        sync_target_with_row0(&mut circuit);
        circuit.expected_allocation_state_commit = native_allocation_commit_from_circuit(&circuit);
        circuit.expected_target_edge_binding_commit = native_binding_from_circuit(&circuit);
        assert!(!satisfied(circuit).0);
    }

    let mut bad_version =
        RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
            &account,
            &edge_set,
            0,
            nonce(),
        );
    mutate_edge_field(&mut bad_version, "version", overflow);
    sync_target_with_row0(&mut bad_version);
    bad_version.expected_allocation_state_commit =
        native_allocation_commit_from_circuit(&bad_version);
    bad_version.expected_target_edge_binding_commit = native_binding_from_circuit(&bad_version);
    assert!(!satisfied(bad_version).0);

    let mut bad_closed =
        RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
            &account,
            &edge_set,
            0,
            nonce(),
        );
    mutate_edge_field(
        &mut bad_closed,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    mutate_edge_field(&mut bad_closed, "closed_present", Scalar::from(1u64));
    mutate_edge_field(&mut bad_closed, "closed_version", Scalar::from(123u64));
    sync_target_with_row0(&mut bad_closed);
    bad_closed.expected_allocation_state_commit =
        native_allocation_commit_from_circuit(&bad_closed);
    bad_closed.expected_target_edge_binding_commit = native_binding_from_circuit(&bad_closed);
    assert!(!satisfied(bad_closed).0);

    let mut non_closed_with_closed =
        RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
            &account,
            &edge_set,
            0,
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
    non_closed_with_closed.expected_target_edge_binding_commit =
        native_binding_from_circuit(&non_closed_with_closed);
    assert!(!satisfied(non_closed_with_closed).0);
}

#[test]
fn edge_set_parent_mismatch_with_allocation_id_is_rejected() {
    let account = account_for("root/agent-P");
    let mismatched = edge_set_for("root/agent-X", 1);
    let circuit = RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_request(
        &account,
        &mismatched,
        0,
        nonce(),
    );
    assert!(
        !satisfied(circuit).0,
        "edge-set parent differing from the shared allocation ID must fail"
    );
}

#[test]
fn source_structure_uses_one_target_id_witness_and_two_public_inputs() {
    let source = include_str!("../src/circuit.rs");
    let start = source
        .find("pub const DOMAIN_REQUEST_EDGE_BINDING")
        .expect("request domain must exist");
    let end = source
        .find("/// Shared B.1 §3.4 commitment core.")
        .expect("B.3.1.7 section end must exist");
    let section = &source[start..end];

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
        "target edge_id must be allocated exactly once and reused"
    );
    assert_eq!(
        section.matches("FpVar::new_input(").count(),
        2,
        "allocation commitment and request binding commitment are the only public inputs"
    );
    assert_eq!(
        section
            .matches("enforce_allocation_commitments_from_vars::<COUNT>")
            .count(),
        1,
        "S/E/A must use the shared commitment core"
    );
    assert_eq!(
        section
            .matches("enforce_request_binding_from_vars(")
            .count(),
        2,
        "request binding gadget must have exactly one definition and one call"
    );
    assert!(
        section.contains("enforce_request_binding_from_vars(\n            cs,"),
        "request binding gadget call must use the current constraint system"
    );
    assert_eq!(
        section.matches("poseidon_hash_var(").count(),
        1,
        "B.3.1.7 adds exactly one new Poseidon call for request binding"
    );
    assert!(
        !section.contains("target_parent_id"),
        "no second identity witness may be introduced"
    );
    assert!(
        !section.contains("edge_parent_id_fr"),
        "edge parent must be the shared allocation ID witness"
    );
    assert!(
        !section.contains("final_allocation_id_fr"),
        "final allocation must be the shared allocation ID witness"
    );
    assert!(
        section.contains("target_edge_id.clone()"),
        "the same target edge_id variable must feed membership and request binding"
    );
    assert!(
        !section.contains("expected_target_edge_id"),
        "raw edge ID must not become a public input"
    );
}
