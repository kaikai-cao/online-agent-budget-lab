//! P2.5.1-B.3.3.3 — O2 Request Body / Task Binding.
//!
//! This crate extends `R_auth_core_v1` with fixed-shape Arkworks R1CS gadgets
//! for Root Task pinning, Subtask / Assignment / Task commitments, terminal
//! Scope membership, direct-parent Agent derivation, requested-cost bounds,
//! structured Request Body opening and frozen O2 request/op digest recomputation.
//! It is still not the full `R_auth` relation.

pub mod circuit;
pub mod host;
pub mod native;

pub use circuit::AuthScopeChainCircuit;
pub use native::{
    o2_op_digest_native, o2_request_commit_native, public_inputs_native,
    refresh_request_bindings_native, request_ref_native, valid_chain_with_depth,
    AuthScopeChainWitness, Credential, DelegationEdge, DelegationState, PublicInputs,
    RequestOpeningWitness, Scalar, Scope, TaskAssignmentWitness, MAX_CREDENTIALS, MAX_DEPTH,
    MAX_RESOURCE_SET_CAPACITY,
};
