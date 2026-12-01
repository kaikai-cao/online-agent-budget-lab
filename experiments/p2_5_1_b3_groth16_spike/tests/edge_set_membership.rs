use std::collections::HashSet;

use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::{EdgeSetCircuitEdge, EdgeSetCommitmentCircuit};
use p2_5_1_b3_groth16_spike::native::{
    domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_edge_set, tv1_edge_set_two, Edge,
    EdgeSet, Scalar, DOMAIN_EDGE_SET, DOMAIN_ID, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    TV1_EDGE_SET_COMMIT_DEC,
};

fn satisfied<const SLOTS: usize, const COUNT: usize>(
    circuit: EdgeSetCommitmentCircuit<SLOTS, COUNT>,
) -> (bool, usize, usize) {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    let ok = cs.is_satisfied().unwrap();
    (ok, cs.num_constraints(), cs.num_instance_variables())
}

fn parent_fr(id: &str) -> Scalar {
    hash_to_fr(DOMAIN_ID, id)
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

fn edge_set_with_count(count: usize) -> EdgeSet {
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
        parent_id: "root/agent-P".to_string(),
        edges,
    }
}

/// Native commitment over the exact scalar row fields used by the circuit.
/// This lets negative tests recompute a consistent public commitment so that
/// failure is attributable to a semantic constraint, not a stale commitment.
fn native_commit_from_fields(parent: Scalar, rows: &[EdgeSetCircuitEdge]) -> Scalar {
    let mut inputs = vec![
        domain_fr(DOMAIN_EDGE_SET),
        Scalar::from(1u64),
        parent,
        Scalar::from(rows.len() as u64),
    ];
    for row in rows {
        inputs.push(row.edge_id);
        inputs.push(row.child_id);
        inputs.push(row.status);
        inputs.push(row.version);
        inputs.push(Scalar::from(if row.closed_present { 1u64 } else { 0u64 }));
        inputs.push(row.closed_version);
    }
    poseidon_hash_native(&inputs)
}

fn make_circuit<const SLOTS: usize, const COUNT: usize>(
    parent: Scalar,
    real_rows: Vec<EdgeSetCircuitEdge>,
    padding_rows: Vec<Option<EdgeSetCircuitEdge>>,
    target: EdgeSetCircuitEdge,
    index: usize,
    expected_commit: Scalar,
) -> EdgeSetCommitmentCircuit<SLOTS, COUNT> {
    assert_eq!(real_rows.len(), COUNT);
    let mut edges: Vec<Option<EdgeSetCircuitEdge>> = real_rows.into_iter().map(Some).collect();
    edges.extend(padding_rows);
    assert_eq!(edges.len(), SLOTS);
    let mut selectors = vec![false; SLOTS];
    if index < SLOTS {
        selectors[index] = true;
    }
    EdgeSetCommitmentCircuit {
        parent_id: parent,
        edges,
        target_parent_id: parent,
        target,
        expected_commit,
        index,
        selectors,
        real_flags: (0..SLOTS).map(|j| j < COUNT).collect(),
    }
}

fn host_has_duplicate_edge_id(edge_set: &EdgeSet) -> bool {
    let mut seen = HashSet::new();
    edge_set
        .edges
        .iter()
        .any(|e| !seen.insert(e.edge_id.clone()))
}

#[test]
fn edge_set_tv1_commit_and_unique_public_input() {
    let edge_set = tv1_edge_set();
    let circuit = EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&edge_set, 0);
    assert_eq!(circuit.expected_commit, fr_dec(TV1_EDGE_SET_COMMIT_DEC));

    let (ok, constraints, instances) = satisfied(circuit);
    assert!(
        ok,
        "B.1 TV1 edge set with a legal selected member must satisfy the circuit"
    );
    assert_eq!(
        instances, 2,
        "only expected_edge_set_commit may be a Groth16 public input"
    );
    println!("EDGE_SET_TV1_CONSTRAINTS={constraints}");
}

#[test]
fn edge_set_constraints_scale_with_edge_count() {
    let one = edge_set_with_count(1);
    let (ok1, c1, _) = satisfied(EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&one, 0));
    assert!(ok1, "count=1 edge set must satisfy");

    let two = edge_set_with_count(2);
    let (ok2, c2, _) = satisfied(EdgeSetCommitmentCircuit::<3, 2>::from_edge_set(&two, 0));
    assert!(ok2, "count=2 edge set must satisfy");

    let three = edge_set_with_count(3);
    let (ok3, c3, _) = satisfied(EdgeSetCommitmentCircuit::<4, 3>::from_edge_set(&three, 0));
    assert!(ok3, "count=3 edge set must satisfy");

    println!("EDGE_SET_COUNT_1_CONSTRAINTS={c1}");
    println!("EDGE_SET_COUNT_2_CONSTRAINTS={c2}");
    println!("EDGE_SET_COUNT_3_CONSTRAINTS={c3}");
    assert!(
        c1 < c2 && c2 < c3,
        "edge-set circuit shape must grow with committed edge count"
    );
}

#[test]
fn edge_set_accepts_first_and_last_member_in_three_edge_set() {
    let edge_set = edge_set_with_count(3);
    for index in [0, 2] {
        let circuit = EdgeSetCommitmentCircuit::<4, 3>::from_edge_set(&edge_set, index);
        let (ok, _, _) = satisfied(circuit);
        assert!(ok, "selecting real row {index} must be admissible");
    }
}

#[test]
fn edge_set_accepts_all_legal_edge_statuses() {
    for status in 1u64..=6u64 {
        let mut row = edge("child-status", status, 9);
        if status == EDGE_STATUS_CLOSED_RECLAIMED {
            row.closed_present = true;
            row.closed_version = row.version;
        }
        let edge_set = EdgeSet {
            parent_id: "root/agent-P".to_string(),
            edges: vec![row],
        };
        let circuit = EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&edge_set, 0);
        let (ok, _, _) = satisfied(circuit);
        assert!(ok, "legal edge status {status} must satisfy");
    }
}

#[test]
fn edge_set_rejects_wrong_commitment() {
    let mut circuit = EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0);
    circuit.expected_commit = edge_set_with_count(2).commit();
    let (ok, _, _) = satisfied(circuit);
    assert!(
        !ok,
        "a commitment computed from another edge array must be rejected"
    );
}

#[test]
fn edge_set_rejects_tampered_committed_row() {
    let mut circuit = EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0);
    circuit.edges[0].as_mut().unwrap().version = Scalar::from(8u64);
    let (ok, _, _) = satisfied(circuit);
    assert!(
        !ok,
        "changing a committed row without updating the public commitment must fail"
    );
}

#[test]
fn edge_set_rejects_forged_target_edge() {
    let mut circuit = EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&tv1_edge_set(), 0);
    circuit.target.child_id = hash_to_fr(DOMAIN_ID, "child-not-in-array");
    let (ok, _, _) = satisfied(circuit);
    assert!(
        !ok,
        "a target edge outside the committed array must not be accepted"
    );
}

#[test]
fn edge_set_rejects_zero_and_multiple_selectors() {
    let mut zero = EdgeSetCommitmentCircuit::<3, 2>::from_edge_set(&tv1_edge_set_two(), 0);
    zero.selectors = vec![false, false, false];
    assert!(!satisfied(zero).0, "zero selectors must be rejected");

    let mut many = EdgeSetCommitmentCircuit::<3, 2>::from_edge_set(&tv1_edge_set_two(), 0);
    many.selectors = vec![true, true, false];
    assert!(!satisfied(many).0, "multiple selectors must be rejected");
}

#[test]
fn edge_set_rejects_padding_selection_but_ignores_unselected_padding_fields() {
    let edge_set = tv1_edge_set();
    let mut selected_padding = EdgeSetCommitmentCircuit::<2, 1>::from_edge_set(&edge_set, 0);
    selected_padding.index = 1;
    selected_padding.selectors = vec![false, true];
    assert!(
        !satisfied(selected_padding).0,
        "a selector pointing to padding must be rejected"
    );

    let parent = parent_fr(&edge_set.parent_id);
    let real_row = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    let mut illegal_padding = real_row.clone();
    illegal_padding.status = Scalar::from(7u64);
    illegal_padding.version = Scalar::from(u64::MAX) + Scalar::from(1u64);
    illegal_padding.closed_present = true;
    illegal_padding.closed_version = Scalar::from(123u64);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![real_row.clone()],
        vec![Some(illegal_padding)],
        real_row,
        0,
        edge_set.commit(),
    );
    assert!(
        satisfied(circuit).0,
        "unselected padding fields must not enter semantics or Poseidon"
    );
}

#[test]
fn edge_set_rejects_illegal_status_with_recomputed_commitment() {
    let parent = parent_fr("root/agent-P");
    for illegal in [0u64, 7u64] {
        let mut row = EdgeSetCircuitEdge::from(&edge("child-illegal", 1, 5));
        row.status = Scalar::from(illegal);
        let expected = native_commit_from_fields(parent, &[row.clone()]);
        let circuit = make_circuit::<2, 1>(parent, vec![row.clone()], vec![None], row, 0, expected);
        assert!(
            !satisfied(circuit).0,
            "edge status {illegal} must be rejected even when the commitment matches"
        );
    }
}

#[test]
fn edge_set_enforces_closed_reclaimed_binding_in_both_directions() {
    let parent = parent_fr("root/agent-P");

    let mut closed_missing_flag = EdgeSetCircuitEdge::from(&edge("child-c", 1, 5));
    closed_missing_flag.status = Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED);
    closed_missing_flag.closed_present = false;
    let expected = native_commit_from_fields(parent, &[closed_missing_flag.clone()]);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![closed_missing_flag.clone()],
        vec![None],
        closed_missing_flag,
        0,
        expected,
    );
    assert!(
        !satisfied(circuit).0,
        "CLOSED_RECLAIMED without closed_present=1 must fail"
    );

    let mut mismatched_closed_version = EdgeSetCircuitEdge::from(&edge("child-c", 1, 5));
    mismatched_closed_version.status = Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED);
    mismatched_closed_version.closed_present = true;
    mismatched_closed_version.closed_version = Scalar::from(6u64);
    let expected = native_commit_from_fields(parent, &[mismatched_closed_version.clone()]);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![mismatched_closed_version.clone()],
        vec![None],
        mismatched_closed_version,
        0,
        expected,
    );
    assert!(
        !satisfied(circuit).0,
        "CLOSED_RECLAIMED with closed_version != version must fail"
    );

    let mut non_closed_with_closed_flag = EdgeSetCircuitEdge::from(&edge("child-c", 1, 5));
    non_closed_with_closed_flag.closed_present = true;
    non_closed_with_closed_flag.closed_version = Scalar::from(5u64);
    let expected = native_commit_from_fields(parent, &[non_closed_with_closed_flag.clone()]);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![non_closed_with_closed_flag.clone()],
        vec![None],
        non_closed_with_closed_flag,
        0,
        expected,
    );
    assert!(
        !satisfied(circuit).0,
        "non-closed status must not carry closed fields"
    );

    let mut non_closed_with_closed_version = EdgeSetCircuitEdge::from(&edge("child-c", 1, 5));
    non_closed_with_closed_version.closed_present = false;
    non_closed_with_closed_version.closed_version = Scalar::from(5u64);
    let expected = native_commit_from_fields(parent, &[non_closed_with_closed_version.clone()]);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![non_closed_with_closed_version.clone()],
        vec![None],
        non_closed_with_closed_version,
        0,
        expected,
    );
    assert!(
        !satisfied(circuit).0,
        "closed_present=0 still requires closed_version=0"
    );
}

#[test]
fn edge_set_rejects_noncanonical_u64_witnesses() {
    let parent = parent_fr("root/agent-P");

    let mut bad_version = EdgeSetCircuitEdge::from(&edge("child-u64", 1, 5));
    bad_version.version = Scalar::from(u64::MAX) + Scalar::from(1u64);
    let expected = native_commit_from_fields(parent, &[bad_version.clone()]);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![bad_version.clone()],
        vec![None],
        bad_version,
        0,
        expected,
    );
    assert!(
        !satisfied(circuit).0,
        "version above u64::MAX must be rejected by range constraint"
    );

    let mut bad_closed_version = EdgeSetCircuitEdge::from(&edge("child-u64", 1, 5));
    bad_closed_version.status = Scalar::from(EDGE_STATUS_CLOSED_RECLAIMED);
    bad_closed_version.closed_present = true;
    bad_closed_version.closed_version = Scalar::from(u64::MAX) + Scalar::from(1u64);
    let expected = native_commit_from_fields(parent, &[bad_closed_version.clone()]);
    let circuit = make_circuit::<2, 1>(
        parent,
        vec![bad_closed_version.clone()],
        vec![None],
        bad_closed_version,
        0,
        expected,
    );
    assert!(
        !satisfied(circuit).0,
        "closed_version above u64::MAX must be rejected by range constraint"
    );
}

#[test]
fn edge_set_rejects_count_mismatch() {
    let edge_set = edge_set_with_count(2);
    let parent = parent_fr(&edge_set.parent_id);
    let first = EdgeSetCircuitEdge::from(&edge_set.edges[0]);
    let circuit = make_circuit::<3, 1>(
        parent,
        vec![first.clone()],
        vec![None, None],
        first,
        0,
        edge_set.commit(),
    );
    assert!(
        !satisfied(circuit).0,
        "a public commitment over two edges must not satisfy a count=1 circuit"
    );
}

#[test]
fn empty_edge_set_has_no_admissible_member() {
    let parent = parent_fr("root/agent-empty");
    let expected = native_commit_from_fields(parent, &[]);
    let target = EdgeSetCircuitEdge::from(&edge("child-empty", EDGE_STATUS_ACTIVE, 1));
    let circuit = make_circuit::<1, 0>(parent, vec![], vec![None], target, 0, expected);
    assert!(
        !satisfied(circuit).0,
        "an empty committed edge set has no selectable real member"
    );
}

#[test]
fn duplicate_edge_ids_remain_a_host_normalization_boundary() {
    let mut edge_set = EdgeSet {
        parent_id: "root/agent-P".to_string(),
        edges: vec![
            edge("child-a", EDGE_STATUS_ACTIVE, 3),
            edge("child-b", EDGE_STATUS_ACTIVE, 4),
        ],
    };
    // Both rows intentionally share the same raw edge_id.
    edge_set.edges[1].edge_id = edge_set.edges[0].edge_id.clone();
    assert!(
        host_has_duplicate_edge_id(&edge_set),
        "host helper must detect duplicate raw edge IDs"
    );

    let parent = parent_fr(&edge_set.parent_id);
    let rows: Vec<EdgeSetCircuitEdge> = edge_set.edges.iter().map(Into::into).collect();
    let circuit = make_circuit::<2, 2>(
        parent,
        rows.clone(),
        vec![],
        rows[0].clone(),
        0,
        edge_set.commit(),
    );
    assert!(
        satisfied(circuit).0,
        "the circuit deliberately does not implement pairwise-distinct; host must reject before proof generation"
    );
}
