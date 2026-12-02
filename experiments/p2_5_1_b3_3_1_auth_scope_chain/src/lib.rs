//! P2.5.1-B.3.3.2 — Task / Subtask / Assignment Binding.
//!
//! This crate extends `R_auth_core_v1` with a fixed-shape Arkworks R1CS gadget
//! for Root Task pinning, Subtask / Assignment / Task commitments, terminal
//! Scope membership, direct-parent Agent derivation and requested-cost bounds.
//! It is still not the full `R_auth` relation.

pub mod circuit;
pub mod host;
pub mod native;

pub use circuit::AuthScopeChainCircuit;
pub use native::{
    public_inputs_native, valid_chain_with_depth, AuthScopeChainWitness, Credential,
    DelegationEdge, DelegationState, PublicInputs, Scalar, Scope, TaskAssignmentWitness,
    MAX_CREDENTIALS, MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY,
};
