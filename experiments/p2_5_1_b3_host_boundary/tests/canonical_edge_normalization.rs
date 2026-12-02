use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_1_b3_groth16_spike::circuit::O2RequestBoundMembershipCircuit;
use p2_5_1_b3_groth16_spike::native::{
    domain_fr, fr_dec, hash_to_fr, poseidon_hash_native, tv1_account, tv1_edge_set,
    tv1_edge_set_two, Edge, Scalar, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    EDGE_STATUS_EXPIRED, EDGE_STATUS_PENDING, EDGE_STATUS_REVOKED, EDGE_STATUS_SUSPENDED,
    TV1_EDGE_SET_COMMIT_DEC,
};
use p2_5_1_b3_host_boundary::{normalize_edge_set, CanonicalEdgeSet, NormalizeError};

fn edge(
    edge_id: &str,
    status: u64,
    version: u64,
    closed_present: bool,
    closed_version: u64,
) -> Edge {
    Edge {
        edge_id: edge_id.to_string(),
        child_id: "root/agent-A/child-B".to_string(),
        status,
        version,
        closed_present,
        closed_version,
    }
}

fn edge_ids(canonical: &CanonicalEdgeSet) -> Vec<String> {
    canonical
        .edge_set()
        .edges
        .iter()
        .map(|e| e.edge_id.clone())
        .collect()
}

fn o2_request_commit() -> Scalar {
    let request_ref = hash_to_fr("AC1_FIELD/request_ref", "request-ac1-ref-001");
    let rho_req = Scalar::from(13u64);
    poseidon_hash_native(&[domain_fr("AC1_REQUEST_COMMIT_V1"), request_ref, rho_req])
}

#[test]
fn unsorted_input_is_sorted_by_raw_utf8_bytes() {
    let mut source = tv1_edge_set_two();
    source.edges.reverse();

    let canonical = normalize_edge_set(&source.parent_id, source.edges)
        .expect("legal edge array must normalize");

    assert_eq!(edge_ids(&canonical), vec!["edge-a-b", "edge-a-c"]);
    assert_eq!(canonical.edge_set().parent_id, "root/agent-A/child-B");
    assert_eq!(
        canonical.edge_set_commit(),
        canonical.edge_set().commit(),
        "the returned array and its commitment must come from one dataset"
    );
}

#[test]
fn different_permutations_share_canonical_set_and_commit() {
    let source = tv1_edge_set_two();
    let forward = source.edges.clone();
    let mut reversed = forward.clone();
    reversed.reverse();

    let a = normalize_edge_set(&source.parent_id, forward).expect("forward normalization");
    let b = normalize_edge_set(&source.parent_id, reversed).expect("reverse normalization");

    assert_eq!(edge_ids(&a), edge_ids(&b));
    assert_eq!(a.edge_set_commit(), b.edge_set_commit());
    assert_eq!(a.edge_set().commit(), b.edge_set().commit());
}

#[test]
fn duplicate_raw_edge_id_is_rejected() {
    let edges = vec![
        edge("edge-a-b", EDGE_STATUS_ACTIVE, 7, false, 0),
        edge("edge-a-b", EDGE_STATUS_ACTIVE, 3, false, 0),
    ];
    let err = normalize_edge_set("root/agent-A/child-B", edges)
        .expect_err("exact duplicate raw edge_id must be rejected");
    assert_eq!(err, NormalizeError::DuplicateRawEdgeId);
}

#[test]
fn all_legal_edge_statuses_are_accepted() {
    let statuses = [
        EDGE_STATUS_ACTIVE,
        EDGE_STATUS_PENDING,
        EDGE_STATUS_SUSPENDED,
        EDGE_STATUS_EXPIRED,
        EDGE_STATUS_REVOKED,
        EDGE_STATUS_CLOSED_RECLAIMED,
    ];

    for status in statuses {
        let is_closed = status == EDGE_STATUS_CLOSED_RECLAIMED;
        let edge = edge(
            &format!("edge-{status}"),
            status,
            9,
            is_closed,
            if is_closed { 9 } else { 0 },
        );
        let result = normalize_edge_set("root", vec![edge]);
        assert!(result.is_ok(), "status {status} must be accepted");
    }
}

#[test]
fn status_zero_and_seven_are_rejected() {
    for status in [0u64, 7u64] {
        let edge = edge("edge-x", status, 1, false, 0);
        let err = normalize_edge_set("root", vec![edge])
            .expect_err("out-of-range status must be rejected");
        assert_eq!(err, NormalizeError::InvalidEdgeStatus);
    }
}

#[test]
fn closed_reclaimed_requires_closed_present() {
    let edge = edge("edge-x", EDGE_STATUS_CLOSED_RECLAIMED, 4, false, 0);
    let err = normalize_edge_set("root", vec![edge])
        .expect_err("CLOSED_RECLAIMED without closed_present must be rejected");
    assert_eq!(err, NormalizeError::ClosedPresentMismatch);
}

#[test]
fn closed_reclaimed_requires_closed_version_equal_version() {
    let edge = edge("edge-x", EDGE_STATUS_CLOSED_RECLAIMED, 4, true, 5);
    let err = normalize_edge_set("root", vec![edge])
        .expect_err("closed_version != version must be rejected");
    assert_eq!(err, NormalizeError::ClosedVersionMismatch);
}

#[test]
fn non_closed_edge_with_closed_fields_is_rejected() {
    let edge = edge("edge-x", EDGE_STATUS_ACTIVE, 4, true, 4);
    let err = normalize_edge_set("root", vec![edge])
        .expect_err("non-CLOSED_RECLAIMED with closed_present must be rejected");
    assert_eq!(err, NormalizeError::ClosedPresentMismatch);
}

#[test]
fn zero_closed_present_with_nonzero_closed_version_is_rejected() {
    let edge = edge("edge-x", EDGE_STATUS_ACTIVE, 4, false, 123);
    let err = normalize_edge_set("root", vec![edge])
        .expect_err("closed_version must be zero when closed_present is false");
    assert_eq!(err, NormalizeError::NonZeroClosedVersionWhenAbsent);
}

#[test]
fn tv1_produces_frozen_edge_set_commitment() {
    let source = tv1_edge_set();
    let canonical = normalize_edge_set(&source.parent_id, source.edges.clone())
        .expect("TV1 edge array must normalize");

    assert_eq!(canonical.edge_set_commit(), fr_dec(TV1_EDGE_SET_COMMIT_DEC));
    assert_eq!(
        canonical.edge_set_commit(),
        canonical.edge_set().commit(),
        "frozen commitment must belong to the returned canonical EdgeSet"
    );
}

#[test]
fn canonical_edge_set_can_seed_b318_r1cs() {
    let source = tv1_edge_set();
    let canonical =
        normalize_edge_set(&source.parent_id, source.edges).expect("TV1 edge array must normalize");

    let circuit =
        O2RequestBoundMembershipCircuit::<2, 1>::from_account_and_edge_set_with_o2_request(
            &tv1_account(),
            canonical.edge_set(),
            0,
            o2_request_commit(),
            Scalar::from(20_261_202u64),
        );

    let cs = ConstraintSystem::new_ref();
    circuit
        .generate_constraints(cs.clone())
        .expect("R1CS synthesis");
    assert!(
        cs.is_satisfied().expect("satisfiability query"),
        "the canonical EdgeSet must be usable as B.3.1.8 circuit input"
    );
    assert_eq!(cs.num_instance_variables(), 4);
}
