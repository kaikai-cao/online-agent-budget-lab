//! P2.5.1-B.3.3.4 — O2 Request-Edge / Allocation State Binding.
//!
//! This crate extends `R_auth_core_v1` with fixed-shape Arkworks R1CS gadgets
//! for Root Task pinning, Subtask / Assignment / Task commitments, terminal
//! Scope membership, direct-parent Agent derivation, requested-cost bounds,
//! structured Request Body opening, frozen O2 request/op digest recomputation,
//! and B.3.1.8 allocation-state / O2 edge-binding public anchors. It is still
//! not the full `R_auth` relation.

pub mod circuit;
pub mod host;
pub mod native;

pub use circuit::AuthScopeChainCircuit;
pub use native::{
    build_resource_edge_map, o2_edge_binding_commit_native, o2_op_digest_native,
    o2_request_commit_native, public_inputs_native, refresh_request_bindings_native,
    refresh_request_bindings_without_resource_map_native, request_ref_native,
    resource_edge_empty_leaf_native, resource_edge_leaf_native, resource_edge_node_hash_native,
    resource_edge_root_commit_native, valid_chain_with_depth, AuthScopeChainWitness, Credential,
    DelegationEdge, DelegationState, PublicInputs, RequestOpeningWitness,
    ResourceEdgeMapBuildError, ResourceEdgeMapTree, ResourceEdgeMapWitness, Scalar, Scope,
    TaskAssignmentWitness, DOMAIN_O2_REQUEST_EDGE_BINDING, D_RESOURCE_EDGE_EMPTY,
    D_RESOURCE_EDGE_LEAF, D_RESOURCE_EDGE_MERKLE_NODE, D_RESOURCE_EDGE_ROOT_COMMIT,
    MAX_CREDENTIALS, MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY, O2_REQUEST_EDGE_BINDING_SCHEMA,
    RESOURCE_EDGE_EMPTY_SCHEMA, RESOURCE_EDGE_LEAF_SCHEMA, RESOURCE_EDGE_MERKLE_SCHEMA,
    RESOURCE_EDGE_ROOT_SCHEMA, RESOURCE_EDGE_TREE_CAPACITY, RESOURCE_EDGE_TREE_DEPTH,
};
