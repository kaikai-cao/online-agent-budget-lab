//! Host-side canonical edge-set normalization for P2.5.1-B.3.1.10.
//!
//! The frozen B.1 native reference implementation assumes that callers already
//! supply a canonical edge array. This module owns the missing host boundary:
//! raw UTF-8 ordering, duplicate raw-ID rejection, ID-to-Fr collision
//! rejection, and per-edge field validation. The commitment is computed from
//! the exact `EdgeSet` returned by `CanonicalEdgeSet::edge_set()`, using the
//! frozen B.1 native Poseidon implementation.

use std::fmt;

use ark_bls12_381::Fr;
use p2_5_1_b3_groth16_spike::native::{
    hash_to_fr, Edge, EdgeSet, Scalar, DOMAIN_ID, EDGE_STATUS_ACTIVE, EDGE_STATUS_CLOSED_RECLAIMED,
    EDGE_STATUS_EXPIRED, EDGE_STATUS_PENDING, EDGE_STATUS_REVOKED, EDGE_STATUS_SUSPENDED,
};

/// Fail-closed host normalization errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NormalizeError {
    DuplicateRawEdgeId,
    EdgeIdFrCollision,
    InvalidEdgeStatus,
    ClosedPresentMismatch,
    NonZeroClosedVersionWhenAbsent,
    ClosedVersionMismatch,
}

impl fmt::Display for NormalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::DuplicateRawEdgeId => "duplicate raw edge_id under exact UTF-8 bytes",
            Self::EdgeIdFrCollision => "distinct raw edge_id values map to the same Fr",
            Self::InvalidEdgeStatus => "edge status is outside the frozen 1..=6 range",
            Self::ClosedPresentMismatch => {
                "closed_present is not equivalent to status == CLOSED_RECLAIMED"
            }
            Self::NonZeroClosedVersionWhenAbsent => {
                "closed_present is false but closed_version is non-zero"
            }
            Self::ClosedVersionMismatch => "CLOSED_RECLAIMED requires closed_version == version",
        };
        f.write_str(message)
    }
}

impl std::error::Error for NormalizeError {}

/// A single canonical edge array and the commitment computed from that array.
///
/// The `EdgeSet` and its commitment are produced together. Callers must obtain
/// the proving input through `edge_set()`; they are not asked to supply a
/// separate array for commitment and another one for proof generation.
#[derive(Clone, Debug)]
pub struct CanonicalEdgeSet {
    edge_set: EdgeSet,
    edge_set_commit: Scalar,
}

impl CanonicalEdgeSet {
    pub fn edge_set(&self) -> &EdgeSet {
        &self.edge_set
    }

    pub fn edge_set_commit(&self) -> Fr {
        self.edge_set_commit
    }
}

/// Public normalization entry point. The mapper is always frozen B.1
/// `hash_to_fr(DOMAIN_ID, edge_id)`; callers cannot substitute an algorithm.
pub fn normalize_edge_set(
    parent_id: &str,
    edges: Vec<Edge>,
) -> Result<CanonicalEdgeSet, NormalizeError> {
    normalize_edge_set_with_mapper(parent_id, edges, |id| hash_to_fr(DOMAIN_ID, id))
}

/// Internal helper used by the public entry point and by unit tests that need
/// to inject a deterministic collision without finding a real SHA-256 collision.
fn normalize_edge_set_with_mapper<F>(
    parent_id: &str,
    mut edges: Vec<Edge>,
    mapper: F,
) -> Result<CanonicalEdgeSet, NormalizeError>
where
    F: Fn(&str) -> Scalar,
{
    // Raw UTF-8 byte ordering. No Unicode normalization, case folding or trim.
    edges.sort_by(|a, b| a.edge_id.as_bytes().cmp(b.edge_id.as_bytes()));

    for pair in edges.windows(2) {
        if pair[0].edge_id.as_bytes() == pair[1].edge_id.as_bytes() {
            return Err(NormalizeError::DuplicateRawEdgeId);
        }
    }

    let mut mapped_ids: Vec<Scalar> = Vec::with_capacity(edges.len());
    for edge in &edges {
        let mapped = mapper(&edge.edge_id);
        if mapped_ids.contains(&mapped) {
            return Err(NormalizeError::EdgeIdFrCollision);
        }
        mapped_ids.push(mapped);
    }

    for edge in &edges {
        validate_edge(edge)?;
    }

    let edge_set = EdgeSet {
        parent_id: parent_id.to_string(),
        edges,
    };
    let edge_set_commit = edge_set.commit();

    Ok(CanonicalEdgeSet {
        edge_set,
        edge_set_commit,
    })
}

fn validate_edge(edge: &Edge) -> Result<(), NormalizeError> {
    let is_legal_status = matches!(
        edge.status,
        EDGE_STATUS_ACTIVE
            | EDGE_STATUS_PENDING
            | EDGE_STATUS_SUSPENDED
            | EDGE_STATUS_EXPIRED
            | EDGE_STATUS_REVOKED
            | EDGE_STATUS_CLOSED_RECLAIMED
    );
    if !is_legal_status {
        return Err(NormalizeError::InvalidEdgeStatus);
    }

    let is_closed = edge.status == EDGE_STATUS_CLOSED_RECLAIMED;
    if edge.closed_present != is_closed {
        return Err(NormalizeError::ClosedPresentMismatch);
    }
    if !edge.closed_present && edge.closed_version != 0 {
        return Err(NormalizeError::NonZeroClosedVersionWhenAbsent);
    }
    if edge.closed_present && edge.closed_version != edge.version {
        return Err(NormalizeError::ClosedVersionMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(edge_id: &str) -> Edge {
        Edge {
            edge_id: edge_id.to_string(),
            child_id: "child".to_string(),
            status: EDGE_STATUS_ACTIVE,
            version: 1,
            closed_present: false,
            closed_version: 0,
        }
    }

    #[test]
    fn injected_mapper_collision_is_rejected_by_private_helper() {
        let edges = vec![edge("id-a"), edge("id-b")];
        let result = normalize_edge_set_with_mapper("parent", edges, |_| Scalar::from(7u64));
        assert_eq!(result.unwrap_err(), NormalizeError::EdgeIdFrCollision);
    }

    #[test]
    fn production_entry_point_uses_frozen_hash_to_fr() {
        let edges = vec![edge("id-a"), edge("id-b")];
        let result = normalize_edge_set("parent", edges).expect("distinct IDs must normalize");
        assert_eq!(result.edge_set().edges.len(), 2);
        assert_eq!(
            result.edge_set_commit(),
            result.edge_set().commit(),
            "commitment must come from the returned EdgeSet"
        );
    }
}
