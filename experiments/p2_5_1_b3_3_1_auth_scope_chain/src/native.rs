//! Native reference encoding for `R_auth_core_v1`.
//!
//! This module mirrors the exact field order used by the R1CS gadget in
//! `circuit.rs`. It is used only to derive public commitments and to test
//! native/gadget conformance; it is not a proof system.

pub use agent_iam_zkp_ac1::ac1_relation::{DOMAIN_OPERATION, DOMAIN_REQUEST};
use ark_ff::{BigInteger, PrimeField};
pub use p2_5_1_b3_groth16_spike::circuit::{
    o2_request_edge_binding_commit_native, DOMAIN_O2_REQUEST_EDGE_BINDING,
    O2_REQUEST_EDGE_BINDING_SCHEMA,
};
pub use p2_5_1_b3_groth16_spike::native::Scalar;
use p2_5_1_b3_groth16_spike::native::{domain_fr, hash_to_fr, poseidon_hash_native};

pub const SCHEMA: u64 = 1;
pub const MAX_DEPTH: usize = 4;
pub const MAX_CREDENTIALS: usize = MAX_DEPTH + 1;
pub const MAX_RESOURCE_SET_CAPACITY: usize = 8;
pub const OP_UNIVERSE: usize = 2;
pub const TARGET_UNIVERSE: usize = 3;
pub const ROLE_UNIVERSE: usize = 2;

pub const ROLE_ANALYZE_BIT: usize = 0;
pub const ROLE_EXECUTE_BIT: usize = 1;

pub const DOMAIN_ROOT_AUTHORIZATION_COMMIT: &str = "P2_5_1_ROOT_AUTHORIZATION_COMMIT_V1";
pub const DOMAIN_AGENT_CREDENTIAL: &str = "P2_5_1_AGENT_CREDENTIAL_V1";
pub const DOMAIN_DELEGATION_STATE: &str = "P2_5_1_DELEGATION_STATE_V1";
pub const DOMAIN_SCOPE: &str = "P2_5_1_SCOPE_V1";
pub const DOMAIN_OP_SET: &str = "P2_5_1_OP_SET_V1";
pub const DOMAIN_TARGET_SET: &str = "P2_5_1_TARGET_SET_V1";
pub const DOMAIN_ROLE_SET: &str = "P2_5_1_ROLE_SET_V1";
pub const DOMAIN_SET_INIT: &str = "P2_5_1_SET_INIT_V1";
pub const DOMAIN_SET_STEP: &str = "P2_5_1_SET_STEP_V1";
pub const DOMAIN_SET_FINAL: &str = "P2_5_1_SET_FINAL_V1";
pub const DOMAIN_SUBTASK: &str = "P2_5_1_SUBTASK_V1";
pub const DOMAIN_ASSIGNMENT: &str = "P2_5_1_ASSIGNMENT_V1";
pub const DOMAIN_TASK: &str = "P2_5_1_TASK_V1";
pub const DOMAIN_REQUEST_BODY: &str = "P2_5_1_REQUEST_BODY_V1";
pub const REQUEST_BODY_SCHEMA: u64 = 1;

pub const D_RESOURCE_EDGE_LEAF: &str = "P2_5_1_RESOURCE_EDGE_LEAF_V1";
pub const RESOURCE_EDGE_LEAF_SCHEMA: u64 = 1;
pub const D_RESOURCE_EDGE_MERKLE_NODE: &str = "P2_5_1_RESOURCE_EDGE_MERKLE_NODE_V1";
pub const RESOURCE_EDGE_MERKLE_SCHEMA: u64 = 1;
pub const D_RESOURCE_EDGE_EMPTY: &str = "P2_5_1_RESOURCE_EDGE_EMPTY_V1";
pub const RESOURCE_EDGE_EMPTY_SCHEMA: u64 = 1;
pub const D_RESOURCE_EDGE_ROOT_COMMIT: &str = "P2_5_1_RESOURCE_EDGE_ROOT_COMMIT_V1";
pub const RESOURCE_EDGE_ROOT_SCHEMA: u64 = 1;
pub const RESOURCE_EDGE_TREE_DEPTH: usize = 8;
pub const RESOURCE_EDGE_TREE_CAPACITY: usize = 1 << RESOURCE_EDGE_TREE_DEPTH;

const DOMAIN_AGENT_COMMIT: &str = "P2_5_1_AGENT_COMMIT_V1";
const DOMAIN_ISSUER_COMMIT: &str = "P2_5_1_ISSUER_COMMIT_V1";
const DOMAIN_NONCE: &str = "P2_5_1_NONCE_V1";

/// Runtime Resource Commitment domain (I1.3-C-004-001).
pub const DOMAIN_RESOURCE_COMMIT: &str = "OA-RT-RESOURCE-v1";

pub fn agent_commit(label: &str) -> Scalar {
    hash_to_fr(DOMAIN_AGENT_COMMIT, label)
}

pub fn issuer_commit(label: &str) -> Scalar {
    hash_to_fr(DOMAIN_ISSUER_COMMIT, label)
}

pub fn nonce(label: &str) -> Scalar {
    hash_to_fr(DOMAIN_NONCE, label)
}

/// Runtime Resource Commitment: B.1 ``SHA256(domain || 0x00 || label_utf8)``.
pub fn resource_commit(label: &str) -> Scalar {
    hash_to_fr(DOMAIN_RESOURCE_COMMIT, label)
}

#[derive(Clone, Debug)]
pub struct Scope {
    pub op_bits: [bool; OP_UNIVERSE],
    pub target_bits: [bool; TARGET_UNIVERSE],
    pub role_bits: [bool; ROLE_UNIVERSE],
    pub resource_active: [bool; MAX_RESOURCE_SET_CAPACITY],
    pub resource_ids: [Scalar; MAX_RESOURCE_SET_CAPACITY],
    pub blinding: Scalar,
}

impl Scope {
    pub fn zero() -> Self {
        Self {
            op_bits: [false; OP_UNIVERSE],
            target_bits: [false; TARGET_UNIVERSE],
            role_bits: [false; ROLE_UNIVERSE],
            resource_active: [false; MAX_RESOURCE_SET_CAPACITY],
            resource_ids: [Scalar::from(0u64); MAX_RESOURCE_SET_CAPACITY],
            blinding: Scalar::from(0u64),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationState {
    pub path_depth: Scalar,
    pub remaining_depth: Scalar,
    pub max_depth: Scalar,
    pub expiry: Scalar,
    pub policy_version: Scalar,
    pub single_op_cost_cap: Scalar,
}

impl DelegationState {
    pub fn zero() -> Self {
        Self {
            path_depth: Scalar::from(0u64),
            remaining_depth: Scalar::from(0u64),
            max_depth: Scalar::from(0u64),
            expiry: Scalar::from(0u64),
            policy_version: Scalar::from(0u64),
            single_op_cost_cap: Scalar::from(0u64),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Credential {
    pub subject_agent_commit: Scalar,
    pub parent_credential_commit: Scalar,
    pub scope: Scope,
    pub delegation_state: DelegationState,
    pub issuer_commitment: Scalar,
    pub issuer_epoch: u64,
    pub credential_nonce: Scalar,
    pub active: bool,
}

impl Credential {
    pub fn zero() -> Self {
        Self {
            subject_agent_commit: Scalar::from(0u64),
            parent_credential_commit: Scalar::from(0u64),
            scope: Scope::zero(),
            delegation_state: DelegationState::zero(),
            issuer_commitment: Scalar::from(0u64),
            issuer_epoch: 0,
            credential_nonce: Scalar::from(0u64),
            active: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DelegationEdge {
    pub parent_credential_commit: Scalar,
    pub parent_agent_commit: Scalar,
    pub child_agent_commit: Scalar,
    pub parent_scope_commit: Scalar,
    pub child_scope_commit: Scalar,
}

impl DelegationEdge {
    pub fn zero() -> Self {
        Self {
            parent_credential_commit: Scalar::from(0u64),
            parent_agent_commit: Scalar::from(0u64),
            child_agent_commit: Scalar::from(0u64),
            parent_scope_commit: Scalar::from(0u64),
            child_scope_commit: Scalar::from(0u64),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TaskAssignmentWitness {
    pub root_task_commit: Scalar,
    pub subtask_index: Scalar,
    pub op: Scalar,
    pub target: Scalar,
    pub resource_commit: Scalar,
    pub role_id: Scalar,
    pub arguments_commit: Scalar,
    pub requested_cost: Scalar,
    pub assignment_nonce: Scalar,
    pub task_nonce: Scalar,
}

#[derive(Clone, Debug)]
pub struct RequestOpeningWitness {
    /// Expected value only. The R1CS relation recomputes `request_ref` from the
    /// structured fields below and enforces equality with this field.
    pub expected_request_ref: Scalar,
    pub rho_req: Scalar,
    pub anchor_tag: Scalar,
    pub task_commit: Scalar,
    pub assignment_commit: Scalar,
    pub child_credential_commit: Scalar,
    pub exec_agent_commit: Scalar,
    pub op: Scalar,
    pub target: Scalar,
    pub resource_commit: Scalar,
    pub selected_edge_id: Scalar,
    pub arguments_commit: Scalar,
    pub requested_cost: Scalar,
    pub exec_nonce: Scalar,
    pub allocation_state_commit: Scalar,
}

impl RequestOpeningWitness {
    pub fn zero() -> Self {
        Self {
            expected_request_ref: Scalar::from(0u64),
            rho_req: Scalar::from(0u64),
            anchor_tag: Scalar::from(0u64),
            task_commit: Scalar::from(0u64),
            assignment_commit: Scalar::from(0u64),
            child_credential_commit: Scalar::from(0u64),
            exec_agent_commit: Scalar::from(0u64),
            op: Scalar::from(0u64),
            target: Scalar::from(0u64),
            resource_commit: Scalar::from(0u64),
            selected_edge_id: Scalar::from(0u64),
            arguments_commit: Scalar::from(0u64),
            requested_cost: Scalar::from(0u64),
            exec_nonce: Scalar::from(0u64),
            allocation_state_commit: Scalar::from(0u64),
        }
    }
}

/// ResourceEdgeMap opening witness. The R1CS relation treats the three scalar
/// version fields as private witnesses and separately enforces u64 range.
#[derive(Clone, Debug)]
pub struct ResourceEdgeMapWitness {
    pub mapping_version: Scalar,
    pub map_epoch: Scalar,
    pub ledger_state_version: Scalar,
    pub publisher_commitment: Scalar,
    pub resource_edge_root: Scalar,
    pub path_siblings: [Scalar; RESOURCE_EDGE_TREE_DEPTH],
    pub direction_bits: [bool; RESOURCE_EDGE_TREE_DEPTH],
}

impl Default for ResourceEdgeMapWitness {
    fn default() -> Self {
        Self {
            mapping_version: Scalar::from(0u64),
            map_epoch: Scalar::from(0u64),
            ledger_state_version: Scalar::from(0u64),
            publisher_commitment: Scalar::from(0u64),
            resource_edge_root: Scalar::from(0u64),
            path_siblings: [Scalar::from(0u64); RESOURCE_EDGE_TREE_DEPTH],
            direction_bits: [false; RESOURCE_EDGE_TREE_DEPTH],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceEdgeMapBuildError {
    CapacityExceeded,
    LeafEqualsEmpty,
    DuplicateLeaf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEdgeMapTree {
    pub root: Scalar,
    levels: Vec<Vec<Scalar>>,
}

impl ResourceEdgeMapTree {
    /// Path order is leaf-to-root; bit i is the low bit of the leaf index.
    pub fn path_for(
        &self,
        leaf_index: usize,
    ) -> (
        [Scalar; RESOURCE_EDGE_TREE_DEPTH],
        [bool; RESOURCE_EDGE_TREE_DEPTH],
    ) {
        assert!(leaf_index < RESOURCE_EDGE_TREE_CAPACITY);
        let mut siblings = [Scalar::from(0u64); RESOURCE_EDGE_TREE_DEPTH];
        let mut bits = [false; RESOURCE_EDGE_TREE_DEPTH];
        let mut index = leaf_index;
        for level in 0..RESOURCE_EDGE_TREE_DEPTH {
            let sibling_index = index ^ 1;
            siblings[level] = self.levels[level][sibling_index];
            bits[level] = (index & 1) == 1;
            index /= 2;
        }
        (siblings, bits)
    }
}

#[derive(Clone, Debug)]
pub struct AuthScopeChainWitness {
    pub root_subject_agent_commit: Scalar,
    pub root_scope: Scope,
    pub root_delegation_state: DelegationState,
    pub root_issuer_commitment: Scalar,
    pub root_epoch: u64,
    pub root_nonce: Scalar,
    pub credentials: Vec<Credential>,
    pub delegations: Vec<DelegationEdge>,
    pub task: TaskAssignmentWitness,
    pub request: RequestOpeningWitness,
    /// B.3.1.8 edge-binding blinding witness. It is deliberately outside the
    /// B.3.3.3 Request Body: it does not enter `request_ref`.
    pub target_edge_binding_nonce: Scalar,
    /// B.3.3.5.1 ResourceEdgeMap opening; rebuilt from the request-side fields
    /// by `refresh_request_bindings_native`.
    pub resource_edge_map: ResourceEdgeMapWitness,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    pub root_authorization_commit: Scalar,
    pub terminal_credential_commitment: Scalar,
    pub root_task_commit: Scalar,
    pub subtask_commit: Scalar,
    pub assignment_commit: Scalar,
    pub task_commit: Scalar,
    pub parent_agent_commit: Scalar,
    pub o2_request_commit: Scalar,
    pub o2_policy_version: Scalar,
    pub o2_op_digest: Scalar,
    pub allocation_state_commit: Scalar,
    pub o2_edge_binding_commit: Scalar,
    pub resource_edge_root_commit: Scalar,
    /// A-min exposure of `request.arguments_commit` (logical input 14).
    pub terminal_arguments_commit: Scalar,
    /// A-min exposure of `request.requested_cost` (logical input 15).
    pub terminal_requested_cost: Scalar,
    /// A-min exposure of `request.exec_agent_commit` (logical input 16).
    pub terminal_exec_agent_commit: Scalar,
    /// A-min exposure of `request.resource_commit` (logical input 17).
    pub terminal_resource_commit: Scalar,
}

impl PublicInputs {
    pub fn as_vec(&self) -> Vec<Scalar> {
        vec![
            self.root_authorization_commit,
            self.terminal_credential_commitment,
            self.root_task_commit,
            self.subtask_commit,
            self.assignment_commit,
            self.task_commit,
            self.parent_agent_commit,
            self.o2_request_commit,
            self.o2_policy_version,
            self.o2_op_digest,
            self.allocation_state_commit,
            self.o2_edge_binding_commit,
            self.resource_edge_root_commit,
            self.terminal_arguments_commit,
            self.terminal_requested_cost,
            self.terminal_exec_agent_commit,
            self.terminal_resource_commit,
        ]
    }
}

pub fn bool_mask(bits: &[bool]) -> Scalar {
    let mut value = Scalar::from(0u64);
    for (i, bit) in bits.iter().enumerate() {
        if *bit {
            value += Scalar::from(1u64 << i);
        }
    }
    value
}

pub fn resource_count(scope: &Scope) -> usize {
    scope
        .resource_active
        .iter()
        .filter(|active| **active)
        .count()
}

pub fn resource_set_commit_native(scope: &Scope) -> Scalar {
    let mut acc = poseidon_hash_native(&[
        domain_fr(DOMAIN_SET_INIT),
        Scalar::from(SCHEMA),
        Scalar::from(MAX_RESOURCE_SET_CAPACITY as u64),
    ]);
    for i in 0..MAX_RESOURCE_SET_CAPACITY {
        acc = poseidon_hash_native(&[
            domain_fr(DOMAIN_SET_STEP),
            acc,
            Scalar::from(scope.resource_active[i] as u64),
            scope.resource_ids[i],
        ]);
    }
    poseidon_hash_native(&[
        domain_fr(DOMAIN_SET_FINAL),
        acc,
        Scalar::from(resource_count(scope) as u64),
        Scalar::from(MAX_RESOURCE_SET_CAPACITY as u64),
    ])
}

pub fn scope_commit_native(scope: &Scope) -> Scalar {
    let op_set_commit = poseidon_hash_native(&[
        domain_fr(DOMAIN_OP_SET),
        Scalar::from(SCHEMA),
        bool_mask(&scope.op_bits),
    ]);
    let target_set_commit = poseidon_hash_native(&[
        domain_fr(DOMAIN_TARGET_SET),
        Scalar::from(SCHEMA),
        bool_mask(&scope.target_bits),
    ]);
    let role_set_commit = poseidon_hash_native(&[
        domain_fr(DOMAIN_ROLE_SET),
        Scalar::from(SCHEMA),
        bool_mask(&scope.role_bits),
    ]);
    let resource_set_commit = resource_set_commit_native(scope);
    poseidon_hash_native(&[
        domain_fr(DOMAIN_SCOPE),
        Scalar::from(SCHEMA),
        op_set_commit,
        target_set_commit,
        resource_set_commit,
        role_set_commit,
        scope.blinding,
    ])
}

pub fn delegation_state_commit_native(state: &DelegationState) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_DELEGATION_STATE),
        Scalar::from(SCHEMA),
        state.path_depth,
        state.remaining_depth,
        state.max_depth,
        state.expiry,
        state.policy_version,
        state.single_op_cost_cap,
    ])
}

pub fn credential_commit_native(
    credential: &Credential,
    scope_commit: Scalar,
    delegation_state_commit: Scalar,
) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_AGENT_CREDENTIAL),
        Scalar::from(SCHEMA),
        credential.subject_agent_commit,
        credential.parent_credential_commit,
        scope_commit,
        delegation_state_commit,
        credential.issuer_commitment,
        Scalar::from(credential.issuer_epoch),
        credential.credential_nonce,
    ])
}

pub fn root_authorization_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_ROOT_AUTHORIZATION_COMMIT),
        Scalar::from(SCHEMA),
        witness.root_subject_agent_commit,
        scope_commit_native(&witness.root_scope),
        delegation_state_commit_native(&witness.root_delegation_state),
        witness.root_issuer_commitment,
        Scalar::from(witness.root_epoch),
        witness.root_nonce,
    ])
}

pub fn credential_commit_for_native(witness: &AuthScopeChainWitness, index: usize) -> Scalar {
    let credential = &witness.credentials[index];
    credential_commit_native(
        credential,
        scope_commit_native(&credential.scope),
        delegation_state_commit_native(&credential.delegation_state),
    )
}

pub fn terminal_credential_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    let mut result = Scalar::from(0u64);
    for i in 0..MAX_CREDENTIALS {
        if !witness.credentials[i].active {
            continue;
        }
        let is_terminal = i == MAX_CREDENTIALS - 1 || !witness.credentials[i + 1].active;
        if is_terminal {
            result = credential_commit_for_native(witness, i);
        }
    }
    result
}

pub fn terminal_index(witness: &AuthScopeChainWitness) -> usize {
    (0..MAX_CREDENTIALS)
        .rev()
        .find(|i| witness.credentials[*i].active)
        .expect("valid chain must have an active terminal credential")
}

pub fn terminal_agent_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    witness.credentials[terminal_index(witness)].subject_agent_commit
}

pub fn parent_agent_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    let terminal = terminal_index(witness);
    assert!(terminal >= 1, "terminal credential must have a parent");
    witness.credentials[terminal - 1].subject_agent_commit
}

pub fn subtask_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    let task = &witness.task;
    poseidon_hash_native(&[
        domain_fr(DOMAIN_SUBTASK),
        Scalar::from(SCHEMA),
        task.root_task_commit,
        task.subtask_index,
        task.op,
        task.target,
        task.resource_commit,
        task.role_id,
        task.arguments_commit,
        task.requested_cost,
    ])
}

pub fn assignment_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_ASSIGNMENT),
        Scalar::from(SCHEMA),
        subtask_commit_native(witness),
        terminal_credential_commit_native(witness),
        terminal_agent_commit_native(witness),
        witness.task.assignment_nonce,
    ])
}

pub fn task_commit_native(witness: &AuthScopeChainWitness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_TASK),
        Scalar::from(SCHEMA),
        witness.task.root_task_commit,
        subtask_commit_native(witness),
        assignment_commit_native(witness),
        witness.task.task_nonce,
    ])
}

pub fn request_ref_native(request: &RequestOpeningWitness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_REQUEST_BODY),
        Scalar::from(REQUEST_BODY_SCHEMA),
        request.task_commit,
        request.assignment_commit,
        request.child_credential_commit,
        request.exec_agent_commit,
        request.allocation_state_commit,
        request.op,
        request.target,
        request.resource_commit,
        request.selected_edge_id,
        request.arguments_commit,
        request.requested_cost,
        request.exec_nonce,
        request.anchor_tag,
    ])
}

pub fn o2_request_commit_native(request: &RequestOpeningWitness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_REQUEST),
        request_ref_native(request),
        request.rho_req,
    ])
}

pub fn o2_op_digest_native(request: &RequestOpeningWitness) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_OPERATION),
        request.op,
        request.target,
        o2_request_commit_native(request),
        request.anchor_tag,
    ])
}

/// B.3.1.8 O2 edge binding recomputed from the R_auth-side request body.
/// The nonce is a separate private blinding witness and is not part of the
/// B.3.3.3 Request Body commitment.
pub fn o2_edge_binding_commit_native(
    request: &RequestOpeningWitness,
    target_edge_binding_nonce: Scalar,
) -> Scalar {
    o2_request_edge_binding_commit_native(
        o2_request_commit_native(request),
        request.selected_edge_id,
        target_edge_binding_nonce,
    )
}

// ---- B.3.3.5.1 ResourceEdgeMap native encoding -----------------------------

pub fn resource_edge_leaf_native(
    allocation_state_commit: Scalar,
    selected_edge_id: Scalar,
    resource_commit: Scalar,
    mapping_version: Scalar,
) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(D_RESOURCE_EDGE_LEAF),
        Scalar::from(RESOURCE_EDGE_LEAF_SCHEMA),
        allocation_state_commit,
        selected_edge_id,
        resource_commit,
        mapping_version,
    ])
}

pub fn resource_edge_node_hash_native(left: Scalar, right: Scalar) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(D_RESOURCE_EDGE_MERKLE_NODE),
        Scalar::from(RESOURCE_EDGE_MERKLE_SCHEMA),
        left,
        right,
    ])
}

pub fn resource_edge_empty_leaf_native() -> Scalar {
    poseidon_hash_native(&[
        domain_fr(D_RESOURCE_EDGE_EMPTY),
        Scalar::from(RESOURCE_EDGE_EMPTY_SCHEMA),
        Scalar::from(0u64),
    ])
}

pub fn resource_edge_root_commit_native(
    resource_edge_root: Scalar,
    allocation_state_commit: Scalar,
    mapping_version: Scalar,
    map_epoch: Scalar,
    ledger_state_version: Scalar,
    publisher_commitment: Scalar,
) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(D_RESOURCE_EDGE_ROOT_COMMIT),
        Scalar::from(RESOURCE_EDGE_ROOT_SCHEMA),
        resource_edge_root,
        allocation_state_commit,
        mapping_version,
        map_epoch,
        ledger_state_version,
        publisher_commitment,
    ])
}

/// Canonical builder: entries are sorted by the 32-byte little-endian leaf
/// encoding and padded with EMPTY_LEAF. Sorting/deduplication is a Host/Registry
/// responsibility; R1CS only verifies the resulting path.
pub fn build_resource_edge_map(
    entries: &[Scalar],
) -> Result<ResourceEdgeMapTree, ResourceEdgeMapBuildError> {
    if entries.len() > RESOURCE_EDGE_TREE_CAPACITY {
        return Err(ResourceEdgeMapBuildError::CapacityExceeded);
    }
    let empty = resource_edge_empty_leaf_native();
    if entries.contains(&empty) {
        return Err(ResourceEdgeMapBuildError::LeafEqualsEmpty);
    }
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.into_bigint()
            .to_bytes_le()
            .cmp(&b.into_bigint().to_bytes_le())
    });
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return Err(ResourceEdgeMapBuildError::DuplicateLeaf);
        }
    }

    let mut leaves = vec![empty; RESOURCE_EDGE_TREE_CAPACITY];
    for (slot, leaf) in leaves.iter_mut().zip(sorted.iter()) {
        *slot = *leaf;
    }

    let mut levels = Vec::with_capacity(RESOURCE_EDGE_TREE_DEPTH + 1);
    levels.push(leaves);
    for _ in 0..RESOURCE_EDGE_TREE_DEPTH {
        let previous = levels.last().expect("levels is never empty");
        let mut next = Vec::with_capacity(previous.len() / 2);
        for pair in previous.as_chunks::<2>().0 {
            next.push(resource_edge_node_hash_native(pair[0], pair[1]));
        }
        levels.push(next);
    }
    let root = levels[RESOURCE_EDGE_TREE_DEPTH][0];
    Ok(ResourceEdgeMapTree { root, levels })
}

pub fn refresh_resource_edge_map_native(
    witness: &mut AuthScopeChainWitness,
) -> Result<(), ResourceEdgeMapBuildError> {
    let leaf = resource_edge_leaf_native(
        witness.request.allocation_state_commit,
        witness.request.selected_edge_id,
        witness.request.resource_commit,
        witness.resource_edge_map.mapping_version,
    );
    let tree = build_resource_edge_map(&[leaf])?;
    let (siblings, bits) = tree.path_for(0);
    witness.resource_edge_map.resource_edge_root = tree.root;
    witness.resource_edge_map.path_siblings = siblings;
    witness.resource_edge_map.direction_bits = bits;
    Ok(())
}

pub fn refresh_request_bindings_without_resource_map_native(witness: &mut AuthScopeChainWitness) {
    let rho_req = witness.request.rho_req;
    let anchor_tag = witness.request.anchor_tag;
    let allocation_state_commit = witness.request.allocation_state_commit;
    let selected_edge_id = witness.request.selected_edge_id;
    let exec_nonce = witness.request.exec_nonce;

    let task_commit = task_commit_native(witness);
    let assignment_commit = assignment_commit_native(witness);
    let child_credential_commit = terminal_credential_commit_native(witness);
    let exec_agent_commit = terminal_agent_commit_native(witness);
    let op = witness.task.op;
    let target = witness.task.target;
    let resource_commit = witness.task.resource_commit;
    let arguments_commit = witness.task.arguments_commit;
    let requested_cost = witness.task.requested_cost;

    witness.request.task_commit = task_commit;
    witness.request.assignment_commit = assignment_commit;
    witness.request.child_credential_commit = child_credential_commit;
    witness.request.exec_agent_commit = exec_agent_commit;
    witness.request.op = op;
    witness.request.target = target;
    witness.request.resource_commit = resource_commit;
    witness.request.arguments_commit = arguments_commit;
    witness.request.requested_cost = requested_cost;
    witness.request.rho_req = rho_req;
    witness.request.anchor_tag = anchor_tag;
    witness.request.allocation_state_commit = allocation_state_commit;
    witness.request.selected_edge_id = selected_edge_id;
    witness.request.exec_nonce = exec_nonce;
    witness.request.expected_request_ref = request_ref_native(&witness.request);
}

pub fn refresh_request_bindings_native(witness: &mut AuthScopeChainWitness) {
    refresh_request_bindings_without_resource_map_native(witness);
    refresh_resource_edge_map_native(witness).expect("valid resource edge map fixture must build");
}

pub fn public_inputs_native(witness: &AuthScopeChainWitness) -> PublicInputs {
    PublicInputs {
        root_authorization_commit: root_authorization_commit_native(witness),
        terminal_credential_commitment: terminal_credential_commit_native(witness),
        root_task_commit: witness.task.root_task_commit,
        subtask_commit: subtask_commit_native(witness),
        assignment_commit: assignment_commit_native(witness),
        task_commit: task_commit_native(witness),
        parent_agent_commit: parent_agent_commit_native(witness),
        o2_request_commit: o2_request_commit_native(&witness.request),
        o2_policy_version: Scalar::from(1u64),
        o2_op_digest: o2_op_digest_native(&witness.request),
        allocation_state_commit: witness.request.allocation_state_commit,
        o2_edge_binding_commit: o2_edge_binding_commit_native(
            &witness.request,
            witness.target_edge_binding_nonce,
        ),
        resource_edge_root_commit: resource_edge_root_commit_native(
            witness.resource_edge_map.resource_edge_root,
            witness.request.allocation_state_commit,
            witness.resource_edge_map.mapping_version,
            witness.resource_edge_map.map_epoch,
            witness.resource_edge_map.ledger_state_version,
            witness.resource_edge_map.publisher_commitment,
        ),
        terminal_arguments_commit: witness.request.arguments_commit,
        terminal_requested_cost: witness.request.requested_cost,
        terminal_exec_agent_commit: witness.request.exec_agent_commit,
        terminal_resource_commit: witness.request.resource_commit,
    }
}

fn scope_for_depth(depth: usize, resource_ids: &[Scalar; MAX_RESOURCE_SET_CAPACITY]) -> Scope {
    let mut scope = Scope::zero();
    scope.op_bits = if depth < 2 {
        [true, true]
    } else {
        [true, false]
    };
    scope.target_bits = match depth {
        0 => [true, true, true],
        1 => [true, true, false],
        _ => [true, false, false],
    };
    scope.role_bits = if depth < 2 {
        [true, true]
    } else {
        [true, false]
    };
    let resource_count = match depth {
        0 => 3,
        1 => 2,
        _ => 1,
    };
    for (i, resource_id) in resource_ids.iter().enumerate().take(resource_count) {
        scope.resource_active[i] = true;
        scope.resource_ids[i] = *resource_id;
    }
    scope.blinding = nonce(&format!("scope-blinding-{depth}"));
    scope
}

fn default_task_for_depth(
    resource_ids: &[Scalar; MAX_RESOURCE_SET_CAPACITY],
) -> TaskAssignmentWitness {
    TaskAssignmentWitness {
        root_task_commit: hash_to_fr(p2_5_1_b3_groth16_spike::native::DOMAIN_ID, "root-task-001"),
        subtask_index: Scalar::from(1u64),
        op: Scalar::from(1u64),
        target: Scalar::from(1u64),
        resource_commit: resource_ids[0],
        role_id: Scalar::from(0u64),
        arguments_commit: hash_to_fr(p2_5_1_b3_groth16_spike::native::DOMAIN_ID, "arguments-001"),
        requested_cost: Scalar::from(50u64),
        assignment_nonce: nonce("assignment-nonce-001"),
        task_nonce: nonce("task-nonce-001"),
    }
}

pub fn valid_chain_with_depth(depth: usize) -> AuthScopeChainWitness {
    assert!((1..=MAX_DEPTH).contains(&depth), "depth must be 1..=4");
    let resource_ids = [
        hash_to_fr(p2_5_1_b3_groth16_spike::native::DOMAIN_ID, "resource-r1"),
        hash_to_fr(p2_5_1_b3_groth16_spike::native::DOMAIN_ID, "resource-r2"),
        hash_to_fr(p2_5_1_b3_groth16_spike::native::DOMAIN_ID, "resource-r3"),
        Scalar::from(0u64),
        Scalar::from(0u64),
        Scalar::from(0u64),
        Scalar::from(0u64),
        Scalar::from(0u64),
    ];
    let task = default_task_for_depth(&resource_ids);
    let mut request = RequestOpeningWitness::zero();
    request.rho_req = nonce("o2-rho-req-001");
    request.anchor_tag = nonce("o2-anchor-tag-001");
    request.exec_nonce = nonce("request-exec-nonce-001");
    request.allocation_state_commit = hash_to_fr(
        p2_5_1_b3_groth16_spike::native::DOMAIN_ID,
        "allocation-state-001",
    );
    request.selected_edge_id = hash_to_fr(
        p2_5_1_b3_groth16_spike::native::DOMAIN_ID,
        "selected-edge-001",
    );
    let target_edge_binding_nonce = nonce("target-edge-binding-nonce-001");

    let mut credentials = Vec::with_capacity(MAX_CREDENTIALS);
    let issuer = issuer_commit("root-issuer");
    for i in 0..MAX_CREDENTIALS {
        if i > depth {
            credentials.push(Credential::zero());
            continue;
        }
        let delegation_state = DelegationState {
            path_depth: Scalar::from(i as u64),
            remaining_depth: Scalar::from((MAX_DEPTH - i) as u64),
            max_depth: Scalar::from(MAX_DEPTH as u64),
            expiry: Scalar::from(1_000u64 - 10u64 * i as u64),
            policy_version: Scalar::from(1u64),
            single_op_cost_cap: Scalar::from(100u64 - 10u64 * i as u64),
        };
        credentials.push(Credential {
            subject_agent_commit: agent_commit(&format!("agent-{i}")),
            parent_credential_commit: Scalar::from(0u64),
            scope: scope_for_depth(i, &resource_ids),
            delegation_state,
            issuer_commitment: issuer,
            issuer_epoch: 10,
            credential_nonce: nonce(&format!("credential-nonce-{i}")),
            active: true,
        });
    }

    let root_commit = root_authorization_commit_native(&AuthScopeChainWitness {
        root_subject_agent_commit: credentials[0].subject_agent_commit,
        root_scope: credentials[0].scope.clone(),
        root_delegation_state: credentials[0].delegation_state.clone(),
        root_issuer_commitment: credentials[0].issuer_commitment,
        root_epoch: credentials[0].issuer_epoch,
        root_nonce: credentials[0].credential_nonce,
        credentials: credentials.clone(),
        delegations: vec![DelegationEdge::zero(); MAX_DEPTH],
        task: task.clone(),
        request: request.clone(),
        target_edge_binding_nonce,
        resource_edge_map: ResourceEdgeMapWitness::default(),
    });

    credentials[0].parent_credential_commit = root_commit;
    for i in 1..MAX_CREDENTIALS {
        if credentials[i].active {
            credentials[i].parent_credential_commit =
                credential_commit_for_native_from_fields(&credentials[i - 1]);
        }
    }

    let mut delegations = Vec::with_capacity(MAX_DEPTH);
    for i in 1..MAX_CREDENTIALS {
        if !credentials[i].active {
            delegations.push(DelegationEdge::zero());
            continue;
        }
        delegations.push(DelegationEdge {
            parent_credential_commit: credential_commit_for_native_from_fields(&credentials[i - 1]),
            parent_agent_commit: credentials[i - 1].subject_agent_commit,
            child_agent_commit: credentials[i].subject_agent_commit,
            parent_scope_commit: scope_commit_native(&credentials[i - 1].scope),
            child_scope_commit: scope_commit_native(&credentials[i].scope),
        });
    }

    let mut witness = AuthScopeChainWitness {
        root_subject_agent_commit: credentials[0].subject_agent_commit,
        root_scope: credentials[0].scope.clone(),
        root_delegation_state: credentials[0].delegation_state.clone(),
        root_issuer_commitment: credentials[0].issuer_commitment,
        root_epoch: credentials[0].issuer_epoch,
        root_nonce: credentials[0].credential_nonce,
        credentials,
        delegations,
        task,
        request,
        target_edge_binding_nonce,
        resource_edge_map: ResourceEdgeMapWitness {
            mapping_version: Scalar::from(1u64),
            map_epoch: Scalar::from(10u64),
            ledger_state_version: Scalar::from(7u64),
            publisher_commitment: hash_to_fr(
                p2_5_1_b3_groth16_spike::native::DOMAIN_ID,
                "resource-edge-publisher-001",
            ),
            ..ResourceEdgeMapWitness::default()
        },
    };
    refresh_request_bindings_native(&mut witness);
    witness
}

fn credential_commit_for_native_from_fields(credential: &Credential) -> Scalar {
    credential_commit_native(
        credential,
        scope_commit_native(&credential.scope),
        delegation_state_commit_native(&credential.delegation_state),
    )
}
