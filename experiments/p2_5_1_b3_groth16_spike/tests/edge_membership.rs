use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::EdgeMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{
    hash_to_fr, tv1_edge_set, tv1_edge_set_two, EdgeSet, DOMAIN_ID, EDGE_STATUS_ACTIVE,
    EDGE_STATUS_EXPIRED, EDGE_STATUS_PENDING, EDGE_STATUS_REVOKED, EDGE_STATUS_SUSPENDED,
};

fn satisfied<const SLOTS: usize, const COUNT: usize>(
    circuit: EdgeMembershipCircuit<SLOTS, COUNT>,
) -> (bool, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints())
}

#[test]
fn membership_accepts_legal_count_one_edge() {
    let edge_set = tv1_edge_set();
    let circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&edge_set, 0, "root/agent-A/child-B");
    let (ok, constraints) = satisfied(circuit);
    assert!(
        ok,
        "legal count=1 path edge must satisfy membership circuit"
    );
    println!("MEMBERSHIP_COUNT_1_CONSTRAINTS={constraints}");
}

#[test]
fn membership_accepts_legal_count_two_edge() {
    let edge_set = tv1_edge_set_two();
    let circuit =
        EdgeMembershipCircuit::<2, 2>::from_edge_set(&edge_set, 1, "root/agent-A/child-C");
    let (ok, constraints) = satisfied(circuit);
    assert!(
        ok,
        "legal count=2 path edge must satisfy membership circuit"
    );
    println!("MEMBERSHIP_COUNT_2_CONSTRAINTS={constraints}");
}

#[test]
fn membership_rejects_out_of_range_index() {
    let mut circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0, "root/agent-A/child-B");
    circuit.index = 2;
    circuit.selectors = vec![false, true];
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "index outside 0..count must be rejected");
}

#[test]
fn membership_rejects_multiple_selectors() {
    let mut circuit = EdgeMembershipCircuit::<2, 2>::from_edge_set(
        &tv1_edge_set_two(),
        0,
        "root/agent-A/child-B",
    );
    circuit.selectors = vec![true, true];
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "two one-hot selectors must be rejected");
}

#[test]
fn membership_rejects_no_selector() {
    let mut circuit = EdgeMembershipCircuit::<2, 2>::from_edge_set(
        &tv1_edge_set_two(),
        0,
        "root/agent-A/child-B",
    );
    circuit.selectors = vec![false, false];
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "zero selectors must be rejected");
}

#[test]
fn membership_rejects_padding_row_selection() {
    let mut circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0, "root/agent-A/child-B");
    circuit.index = 1;
    circuit.selectors = vec![false, true];
    let (ok, _) = satisfied(circuit);
    assert!(
        !ok,
        "selecting a padding-only selector slot must be rejected"
    );
}

#[test]
fn membership_rejects_replaced_edge_field() {
    let mut circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0, "root/agent-A/child-B");
    circuit.edges[0].as_mut().unwrap().version = 8;
    // Public commitment intentionally remains the one for the original array.
    let (ok, _) = satisfied(circuit);
    assert!(
        !ok,
        "changed edge version must break the B.1 commitment binding"
    );
}

#[test]
fn membership_rejects_unselected_edge_with_illegal_status() {
    let mut edge_set = tv1_edge_set_two();
    // edge 0 is selected and stays legal. edge 1 is not selected, but it is
    // still committed by B.1 edge_set_commit and must satisfy Cmt-2 enum rules.
    // Closed fields remain legal so this test isolates the illegal status.
    edge_set.edges[1].status = 7;
    edge_set.edges[1].closed_present = false;
    edge_set.edges[1].closed_version = 0;

    // The expected commitment is recomputed from the modified array, so this
    // negative case cannot be explained by a stale commitment.
    let circuit =
        EdgeMembershipCircuit::<2, 2>::from_edge_set(&edge_set, 0, "root/agent-A/child-B");
    assert_eq!(circuit.expected_commit, edge_set.commit());
    let (ok, _) = satisfied(circuit);
    assert!(
        !ok,
        "illegal status on an unselected but committed edge must be rejected"
    );
}

#[test]
fn membership_rejects_unselected_real_edge_with_invalid_closed_fields() {
    let mut edge_set = tv1_edge_set_two();
    // edge 0 is selected and legal. edge 1 is an unselected real edge whose
    // CLOSED_RECLAIMED status requires closed_present=1 and
    // closed_version=version. Break the version binding while keeping the
    // native commitment consistent with the modified fields.
    edge_set.edges[1].status = 6;
    edge_set.edges[1].closed_present = true;
    edge_set.edges[1].closed_version = edge_set.edges[1].version + 1;

    let circuit =
        EdgeMembershipCircuit::<2, 2>::from_edge_set(&edge_set, 0, "root/agent-A/child-B");
    assert_eq!(circuit.expected_commit, edge_set.commit());
    let (ok, _) = satisfied(circuit);
    assert!(
        !ok,
        "invalid optional-field semantics on an unselected real edge must be rejected"
    );
}

#[test]
fn membership_rejects_non_closed_status_carrying_closed_fields() {
    for status in [
        EDGE_STATUS_ACTIVE,
        EDGE_STATUS_PENDING,
        EDGE_STATUS_SUSPENDED,
        EDGE_STATUS_EXPIRED,
        EDGE_STATUS_REVOKED,
    ] {
        // Control: the same non-closed status without closed fields is legal.
        let mut legal_edge_set = tv1_edge_set_two();
        legal_edge_set.edges[1].status = status;
        legal_edge_set.edges[1].closed_present = false;
        legal_edge_set.edges[1].closed_version = 0;
        let legal_circuit = EdgeMembershipCircuit::<2, 2>::from_edge_set(
            &legal_edge_set,
            0,
            "root/agent-A/child-B",
        );
        assert_eq!(legal_circuit.expected_commit, legal_edge_set.commit());
        let (legal_ok, _) = satisfied(legal_circuit);
        assert!(
            legal_ok,
            "non-closed status {status} without closed fields must remain legal"
        );

        // The only change is the illegal closed field on the unselected real
        // edge. The commitment is recomputed, so failure is attributable to
        // the closed-status binding rather than a stale commitment.
        let mut edge_set = tv1_edge_set_two();
        edge_set.edges[1].status = status;
        edge_set.edges[1].closed_present = true;
        edge_set.edges[1].closed_version = edge_set.edges[1].version;
        let circuit =
            EdgeMembershipCircuit::<2, 2>::from_edge_set(&edge_set, 0, "root/agent-A/child-B");
        assert_eq!(circuit.expected_commit, edge_set.commit());
        let (ok, _) = satisfied(circuit);
        assert!(
            !ok,
            "non-closed status {status} must not carry closed fields"
        );
    }
}

#[test]
fn membership_rejects_parent_id_mismatch() {
    let changed_parent = "root/agent-X".to_string();
    let edge_set = EdgeSet {
        parent_id: changed_parent.clone(),
        edges: tv1_edge_set().edges,
    };
    let mut circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&edge_set, 0, "root/agent-A/child-B");
    // Keep the commitment consistent with the changed array so the failure is
    // attributable to the parent-ID binding, not merely to a stale commitment.
    circuit.expected_parent_id = hash_to_fr(DOMAIN_ID, "root/agent-A/child-B");
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "array-level parent ID mismatch must be rejected");
}

#[test]
fn membership_rejects_child_id_mismatch() {
    let circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0, "root/agent-A/child-C");
    let (ok, _) = satisfied(circuit);
    assert!(!ok, "selected child ID mismatch must be rejected");
}

#[test]
fn membership_rejects_commitment_from_a_different_edge_array() {
    let mut circuit =
        EdgeMembershipCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0, "root/agent-A/child-B");
    circuit.expected_commit = tv1_edge_set_two().commit();
    let (ok, _) = satisfied(circuit);
    assert!(
        !ok,
        "commitment computed from a second array must not satisfy the circuit"
    );
}
