//! P2.5.1-B.3.3.1 — Root-Anchored Authorization Scope Chain.
//!
//! This crate implements `R_auth_core_v1`: a fixed-shape Arkworks R1CS gadget
//! for Root Authorization Anchor, credential chain continuity, four-dimensional
//! Scope non-expansion and DelegationState transition. It is not the full
//! `R_auth` relation.

pub mod circuit;
pub mod native;

pub use circuit::AuthScopeChainCircuit;
pub use native::{
    public_inputs_native, valid_chain_with_depth, AuthScopeChainWitness, Credential,
    DelegationEdge, DelegationState, Scalar, Scope, MAX_CREDENTIALS, MAX_DEPTH,
    MAX_RESOURCE_SET_CAPACITY,
};
