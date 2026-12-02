//! P2.5.1-B.3.2 — type-safe preparation of the frozen B.3.1.8 relation from a
//! single host-normalized edge set.
//!
//! This crate does not reimplement host normalization, the B.3.1.8 circuit,
//! O2, or the dual-proof verifier. It binds the existing components through
//! one preparation entry point so that commitment input, proving input and
//! logical B.3.1.8 public inputs all come from the same canonical dataset.

use std::fmt;

use ark_bls12_381::Fr;
use p2_5_1_b3_cross_proof_verifier::B318PublicInputs;
use p2_5_1_b3_groth16_spike::{
    circuit::O2RequestBoundMembershipCircuit,
    native::{AccountState, Edge},
};
use p2_5_1_b3_host_boundary::{normalize_edge_set, CanonicalEdgeSet, NormalizeError};

/// Fail-closed preparation errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreparationError {
    InvalidCircuitShape,
    EdgeCountMismatch,
    TargetIndexOutOfRange,
    Normalize(NormalizeError),
}

impl fmt::Display for PreparationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCircuitShape => {
                f.write_str("B3.1.8 shape requires SLOTS > 0 and 0 < COUNT <= SLOTS")
            }
            Self::EdgeCountMismatch => f.write_str("raw edge count must equal the declared COUNT"),
            Self::TargetIndexOutOfRange => f.write_str("target_index must be less than COUNT"),
            Self::Normalize(error) => write!(f, "canonical edge normalization failed: {error}"),
        }
    }
}

impl std::error::Error for PreparationError {}

/// One canonical edge array, the B.3.1.8 circuit built from it, and the three
/// logical public inputs read from that circuit.
///
/// The fields are private on purpose: a caller cannot substitute a separate
/// commitment array or a separately calculated public-input tuple.
#[derive(Clone, Debug)]
pub struct PreparedB318<const SLOTS: usize, const COUNT: usize> {
    canonical_edges: CanonicalEdgeSet,
    circuit: O2RequestBoundMembershipCircuit<SLOTS, COUNT>,
    public_inputs: B318PublicInputs,
}

impl<const SLOTS: usize, const COUNT: usize> PreparedB318<SLOTS, COUNT> {
    pub fn canonical_edges(&self) -> &CanonicalEdgeSet {
        &self.canonical_edges
    }

    pub fn circuit(&self) -> &O2RequestBoundMembershipCircuit<SLOTS, COUNT> {
        &self.circuit
    }

    pub fn public_inputs(&self) -> B318PublicInputs {
        self.public_inputs
    }
}

/// Normalize raw edges once, then build the frozen B.3.1.8 circuit and its
/// logical public inputs from that single canonical result.
pub fn normalize_and_prepare_b318<const SLOTS: usize, const COUNT: usize>(
    account: &AccountState,
    edges: Vec<Edge>,
    target_index: usize,
    o2_request_commit: Fr,
    edge_binding_nonce: Fr,
) -> Result<PreparedB318<SLOTS, COUNT>, PreparationError> {
    if SLOTS == 0 || COUNT == 0 || COUNT > SLOTS {
        return Err(PreparationError::InvalidCircuitShape);
    }
    if edges.len() != COUNT {
        return Err(PreparationError::EdgeCountMismatch);
    }
    if target_index >= COUNT {
        return Err(PreparationError::TargetIndexOutOfRange);
    }

    let canonical_edges =
        normalize_edge_set(&account.allocation_id, edges).map_err(PreparationError::Normalize)?;

    let circuit =
        O2RequestBoundMembershipCircuit::<SLOTS, COUNT>::from_account_and_edge_set_with_o2_request(
            account,
            canonical_edges.edge_set(),
            target_index,
            o2_request_commit,
            edge_binding_nonce,
        );

    let public_inputs = B318PublicInputs {
        expected_allocation_state_commit: circuit.expected_allocation_state_commit,
        expected_o2_request_commit: circuit.expected_o2_request_commit,
        expected_o2_edge_binding_commit: circuit.expected_o2_edge_binding_commit,
    };

    Ok(PreparedB318 {
        canonical_edges,
        circuit,
        public_inputs,
    })
}
