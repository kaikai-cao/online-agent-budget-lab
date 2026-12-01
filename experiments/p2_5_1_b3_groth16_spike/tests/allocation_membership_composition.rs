use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{
    AllocationMembershipCompositionCircuit, AllocationStateCommitmentCircuit, EdgeSetCircuitEdge,
};
use p2_5_1_b3_groth16_spike::native::{
    allocation_state_commit, domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account,
    tv1_edge_set, AccountState, Edge, EdgeSet, Scalar, DOMAIN_ALLOCATION_STATE, DOMAIN_EDGE_SET,
    DOMAIN_ID, DOMAIN_STATE_ACCOUNT, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    TV1_ALLOCATION_STATE_COMMIT_DEC,
};

fn satisfied<const SLOTS: usize, const COUNT: usize>(
    circuit: AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
) -> (bool, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints(), cs.num_instance_variables())
}

fn satisfied_base<const SLOTS: usize, const COUNT: usize>(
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
/// circuit instance. Semantic negative tests use this so the public
/// commitment matches the modified witness and failure comes from a semantic
/// constraint, not a stale commitment.
fn native_intermediates_from_circuit<const SLOTS: usize, const COUNT: usize>(
    circuit: &AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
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
    circuit: &AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
) -> Scalar {
    native_intermediates_from_circuit(circuit).2
}

fn make_circuit<const SLOTS: usize, const COUNT: usize>(
    account: &AccountState,
    edge_set: &EdgeSet,
    target: EdgeSetCircuitEdge,
    index: usize,
    selectors: Vec<bool>,
    expected_commit: Scalar,
) -> AllocationMembershipCompositionCircuit<SLOTS, COUNT> {
    assert_eq!(edge_set.edges.len(), COUNT);
    assert_eq!(selectors.len(), SLOTS);
    let edges = (0..SLOTS)
        .map(|j| edge_set.edges.get(j).map(EdgeSetCircuitEdge::from))
        .collect();
    AllocationMembershipCompositionCircuit {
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
        expected_commit,
    }
}

fn mutate_target_field<const SLOTS: usize, const COUNT: usize>(
    circuit: &mut AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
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
    circuit: &mut AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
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
    circuit: &mut AllocationMembershipCompositionCircuit<SLOTS, COUNT>,
) {
    let row = circuit.edges[0]
        .as_ref()
        .expect("real edge row must be present")
        .clone();
    circuit.target = row;
}

#[test]
fn tv1_allocation_membership_matches_b1_and_has_unique_public_input() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let circuit =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    let (state_commit, edge_commit, allocation_commit) =
        native_intermediates_from_circuit(&circuit);

    assert_eq!(state_commit, account.commit());
    assert_eq!(edge_commit, edge_set.commit());
    assert_eq!(allocation_commit, fr_dec(TV1_ALLOCATION_STATE_COMMIT_DEC));
    assert_eq!(circuit.expected_commit, allocation_commit);

    let (ok, constraints, instances) = satisfied(circuit);
    assert!(ok, "B.1 TV1 plus a legal private target edge must satisfy");
    assert_eq!(
        instances, 2,
        "only expected_allocation_state_commit may be a public input"
    );

    let base = AllocationStateCommitmentCircuit::<2, 1>::from_account_and_edge_set(
        &tv1_account(),
        &tv1_edge_set(),
    );
    let (base_ok, base_constraints, _) = satisfied_base(base);
    assert!(base_ok);
    println!("ALLOCATION_MEMBERSHIP_BASE_TV1_CONSTRAINTS={base_constraints}");
    println!("ALLOCATION_MEMBERSHIP_TV1_CONSTRAINTS={constraints}");
    assert!(
        constraints > base_constraints,
        "membership relation must add R1CS constraints over the B.3.1.5 base"
    );
}

#[test]
fn allocation_membership_constraints_scale_with_count() {
    let id = "root/agent-P";
    let account = account_for(id);

    let one = edge_set_for(id, 1);
    let (ok1, c1, _) = satisfied(
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &one, 0,
        ),
    );
    assert!(ok1);

    let two = edge_set_for(id, 2);
    let (ok2, c2, _) = satisfied(
        AllocationMembershipCompositionCircuit::<3, 2>::from_account_and_edge_set_with_member(
            &account, &two, 0,
        ),
    );
    assert!(ok2);

    let three = edge_set_for(id, 3);
    let (ok3, c3, _) = satisfied(
        AllocationMembershipCompositionCircuit::<4, 3>::from_account_and_edge_set_with_member(
            &account, &three, 0,
        ),
    );
    assert!(ok3);

    let base1 = satisfied_base(
        AllocationStateCommitmentCircuit::<2, 1>::from_account_and_edge_set(&account, &one),
    );
    let base2 = satisfied_base(
        AllocationStateCommitmentCircuit::<3, 2>::from_account_and_edge_set(&account, &two),
    );
    let base3 = satisfied_base(
        AllocationStateCommitmentCircuit::<4, 3>::from_account_and_edge_set(&account, &three),
    );
    assert!(base1.0 && base2.0 && base3.0);

    println!("ALLOCATION_MEMBERSHIP_BASE_COUNT_1_CONSTRAINTS={}", base1.1);
    println!("ALLOCATION_MEMBERSHIP_BASE_COUNT_2_CONSTRAINTS={}", base2.1);
    println!("ALLOCATION_MEMBERSHIP_BASE_COUNT_3_CONSTRAINTS={}", base3.1);
    println!("ALLOCATION_MEMBERSHIP_COUNT_1_CONSTRAINTS={c1}");
    println!("ALLOCATION_MEMBERSHIP_COUNT_2_CONSTRAINTS={c2}");
    println!("ALLOCATION_MEMBERSHIP_COUNT_3_CONSTRAINTS={c3}");
    println!("ALLOCATION_MEMBERSHIP_DELTA_1={}", c1 - base1.1);
    println!("ALLOCATION_MEMBERSHIP_DELTA_2={}", c2 - base2.1);
    println!("ALLOCATION_MEMBERSHIP_DELTA_3={}", c3 - base3.1);

    assert!(c1 < c2 && c2 < c3);
}

#[test]
fn first_and_last_committed_edge_are_admissible_targets() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 3);
    for index in [0usize, 2usize] {
        let circuit =
            AllocationMembershipCompositionCircuit::<4, 3>::from_account_and_edge_set_with_member(
                &account, &edge_set, index,
            );
        assert!(satisfied(circuit).0, "row {index} must be selectable");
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
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    assert!(satisfied(circuit).0);
}

#[test]
fn unselected_padding_fields_do_not_affect_membership_or_commitment() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let mut circuit =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );

    let mut illegal_padding = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    illegal_padding.status = Scalar::from(7u64);
    illegal_padding.version = Scalar::from(u64::MAX) + Scalar::from(1u64);
    illegal_padding.closed_present = true;
    illegal_padding.closed_version = Scalar::from(123u64);
    circuit.edges[1] = Some(illegal_padding);

    assert!(
        satisfied(circuit).0,
        "padding is neither committed nor selectable"
    );
}

#[test]
fn wrong_final_commitment_is_rejected() {
    let mut circuit =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &tv1_account(),
            &tv1_edge_set(),
            0,
        );
    circuit.expected_commit = Scalar::from(7u64);
    assert!(!satisfied(circuit).0);
}

#[test]
fn target_edge_six_fields_are_bound_to_committed_row() {
    for (field, value) in [
        ("edge_id", hash_to_fr(DOMAIN_ID, "edge-forged")),
        ("child_id", hash_to_fr(DOMAIN_ID, "child-forged")),
        ("status", Scalar::from(2u64)),
        ("version", Scalar::from(4242u64)),
        ("closed_version", Scalar::from(4242u64)),
        ("closed_present", Scalar::from(1u64)),
    ] {
        let mut circuit =
            AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
                &tv1_account(),
                &tv1_edge_set(),
                0,
            );
        mutate_target_field(&mut circuit, field, value);
        assert!(
            !satisfied(circuit).0,
            "forging target field {field} must break membership binding"
        );
    }
}

#[test]
fn zero_and_multiple_selectors_are_rejected() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 2);

    let zero = make_circuit::<3, 2>(
        &account,
        &edge_set,
        EdgeSetCircuitEdge::from(&edge_set.edges[0]),
        0,
        vec![false, false, false],
        allocation_state_commit(&account.allocation_id, account.commit(), edge_set.commit()),
    );
    assert!(!satisfied(zero).0, "zero selectors must be rejected");

    let mut many =
        AllocationMembershipCompositionCircuit::<3, 2>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    many.selectors = vec![true, true, false];
    assert!(!satisfied(many).0, "multiple selectors must be rejected");
}

#[test]
fn selecting_padding_is_rejected() {
    let account = tv1_account();
    let edge_set = tv1_edge_set();
    let mut circuit =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    circuit.selectors = vec![false, true];
    circuit.index = 1;
    assert!(
        !satisfied(circuit).0,
        "a target outside the committed real rows must be rejected"
    );
}

#[test]
fn index_must_match_one_hot_selector_position() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 3);

    let mut small =
        AllocationMembershipCompositionCircuit::<4, 3>::from_account_and_edge_set_with_member(
            &account, &edge_set, 1,
        );
    small.selectors = vec![true, false, false, false];
    assert!(
        !satisfied(small).0,
        "index must equal the weighted selector position"
    );

    let mut large =
        AllocationMembershipCompositionCircuit::<4, 3>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    large.index = 1usize << 40;
    assert!(
        !satisfied(large).0,
        "a huge index must not escape the one-hot binding"
    );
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
        Scalar::from(0u64),
    );
    circuit.expected_commit = native_commit_from_circuit(&circuit);
    assert!(
        !satisfied(circuit).0,
        "an empty committed edge set contains no selectable member"
    );
}

#[test]
fn illegal_real_edge_status_is_rejected_with_recomputed_commitment() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 1);
    for illegal in [0u64, 7u64] {
        let mut circuit =
            AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
                &account, &edge_set, 0,
            );
        mutate_edge_field(&mut circuit, "status", Scalar::from(illegal));
        sync_target_with_row0(&mut circuit);
        circuit.expected_commit = native_commit_from_circuit(&circuit);
        assert!(
            !satisfied(circuit).0,
            "edge status {illegal} must be rejected even with matching commitment and membership"
        );
    }
}

#[test]
fn noncanonical_real_edge_u64_is_rejected_with_recomputed_commitment() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 1);
    let overflow = Scalar::from(u64::MAX) + Scalar::from(1u64);

    let mut bad_version =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    mutate_edge_field(&mut bad_version, "version", overflow);
    sync_target_with_row0(&mut bad_version);
    bad_version.expected_commit = native_commit_from_circuit(&bad_version);
    assert!(!satisfied(bad_version).0);

    let mut bad_closed =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    mutate_edge_field(
        &mut bad_closed,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    mutate_edge_field(&mut bad_closed, "closed_present", Scalar::from(1u64));
    mutate_edge_field(&mut bad_closed, "closed_version", overflow);
    sync_target_with_row0(&mut bad_closed);
    bad_closed.expected_commit = native_commit_from_circuit(&bad_closed);
    assert!(!satisfied(bad_closed).0);
}

#[test]
fn closed_field_inconsistencies_are_rejected_with_recomputed_commitment() {
    let account = account_for("root/agent-P");
    let edge_set = edge_set_for("root/agent-P", 1);

    let mut missing_flag =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    mutate_edge_field(
        &mut missing_flag,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    sync_target_with_row0(&mut missing_flag);
    missing_flag.expected_commit = native_commit_from_circuit(&missing_flag);
    assert!(!satisfied(missing_flag).0);

    let mut bad_version =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
        );
    mutate_edge_field(
        &mut bad_version,
        "status",
        Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED),
    );
    mutate_edge_field(&mut bad_version, "closed_present", Scalar::from(1u64));
    mutate_edge_field(&mut bad_version, "closed_version", Scalar::from(123u64));
    sync_target_with_row0(&mut bad_version);
    bad_version.expected_commit = native_commit_from_circuit(&bad_version);
    assert!(!satisfied(bad_version).0);

    let mut non_closed_with_closed =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account, &edge_set, 0,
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
    non_closed_with_closed.expected_commit = native_commit_from_circuit(&non_closed_with_closed);
    assert!(!satisfied(non_closed_with_closed).0);
}

#[test]
fn edge_set_parent_mismatch_with_allocation_id_is_rejected() {
    let account = account_for("root/agent-P");
    let mismatched_edges = edge_set_for("root/agent-X", 1);
    let circuit =
        AllocationMembershipCompositionCircuit::<2, 1>::from_account_and_edge_set_with_member(
            &account,
            &mismatched_edges,
            0,
        );
    assert!(
        !satisfied(circuit).0,
        "edge-set parent differing from the shared allocation ID must fail"
    );
}

#[test]
fn source_structure_binds_membership_to_shared_commitment_core() {
    let source = include_str!("../src/circuit.rs");
    let start = source
        .find("pub struct AllocationMembershipCompositionCircuit")
        .expect("B.3.1.6 circuit struct must exist");
    let section = &source[start..];

    assert_eq!(
        section.matches("Ok(self.allocation_id_fr)").count(),
        1,
        "allocation ID must remain a single private witness"
    );
    assert!(
        !section.contains("target_parent_id"),
        "target parent must not become a second identity witness"
    );
    assert!(
        !section.contains("edge_parent_id_fr"),
        "edge parent must be the shared allocation ID witness"
    );
    assert!(
        !section.contains("final_allocation_id_fr"),
        "final allocation must be the shared allocation ID witness"
    );
    assert_eq!(
        section
            .matches("enforce_allocation_commitments_from_vars::<COUNT>")
            .count(),
        1,
        "B.3.1.6 must call the shared S/E/A commitment core exactly once"
    );
    assert!(
        !section.contains("poseidon_hash_var("),
        "B.3.1.6 must not reimplement the three Poseidon commitments"
    );

    let helper_start = source
        .find("fn enforce_allocation_commitments_from_vars")
        .expect("shared commitment core must exist");
    let helper_end = source
        .find("/// Combined B.1 §3.4 relation")
        .expect("shared commitment core end must exist");
    let helper = &source[helper_start..helper_end];
    assert_eq!(
        helper.matches("poseidon_hash_var(").count(),
        3,
        "S/E/A must be computed by exactly three Poseidon gadget calls"
    );

    assert!(
        section.contains("&edge_id_vars"),
        "the shared commitment core must receive the committed row arrays"
    );
    assert!(
        section.contains("target_edge_id.clone() - edge_id_vars[j].clone()"),
        "target edge_id must bind directly to a committed row variable"
    );
    assert!(
        section.contains("target_closed_version.clone() - closed_version_vars[j].clone()"),
        "target closed_version must bind directly to a committed row variable"
    );
}
