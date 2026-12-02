use std::time::Instant;

use agent_iam_zkp_ac1::ac1_relation::{DOMAIN_NULLIFIER, DOMAIN_OPERATION, DOMAIN_REQUEST};
use ark_bls12_381::Bls12_381;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use p2_5_1_b3_3_1_auth_scope_chain::host::{
    b318_verifier_slice_from_public_inputs, check_o2_policy_version, check_root_task_pin,
    o2_verifier_slice_from_public_inputs, parent_task_assignment_message, B318VerifierSlice,
    O2PolicyVersionError, RootTaskPinError, PARENT_TASK_ASSIGNMENT_DOMAIN,
    PARENT_TASK_ASSIGNMENT_SCHEMA,
};
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    agent_commit, assignment_commit_native, credential_commit_for_native, nonce,
    o2_edge_binding_commit_native, o2_op_digest_native, o2_request_commit_native,
    parent_agent_commit_native, refresh_request_bindings_native, request_ref_native,
    root_authorization_commit_native, scope_commit_native, subtask_commit_native,
    task_commit_native, terminal_agent_commit_native, terminal_credential_commit_native,
    terminal_index, DOMAIN_ASSIGNMENT, DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_REQUEST_BODY,
    MAX_CREDENTIALS, MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY, O2_REQUEST_EDGE_BINDING_SCHEMA,
    OP_UNIVERSE, REQUEST_BODY_SCHEMA, ROLE_UNIVERSE, SCHEMA, TARGET_UNIVERSE,
};
use p2_5_1_b3_3_1_auth_scope_chain::{
    public_inputs_native, valid_chain_with_depth, AuthScopeChainCircuit, AuthScopeChainWitness,
    Credential, DelegationEdge, DelegationState, PublicInputs, Scalar, Scope,
};
use p2_5_1_b3_groth16_spike::circuit::o2_request_edge_binding_commit_native as b318_edge_binding_native;
use p2_5_1_b3_groth16_spike::native::{domain_fr, poseidon_hash_native};

type Report = (bool, usize, usize, usize);

fn r1cs_report(circuit: AuthScopeChainCircuit) -> Report {
    let cs = ConstraintSystem::new_ref();
    circuit.generate_constraints(cs.clone()).unwrap();
    (
        cs.is_satisfied().unwrap(),
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    )
}

fn satisfied(circuit: AuthScopeChainCircuit) -> bool {
    r1cs_report(circuit).0
}

fn circuit_public_inputs(circuit: &AuthScopeChainCircuit) -> PublicInputs {
    PublicInputs {
        root_authorization_commit: circuit.expected_root_authorization_commit,
        terminal_credential_commitment: circuit.expected_terminal_credential_commitment,
        root_task_commit: circuit.expected_root_task_commit,
        subtask_commit: circuit.expected_subtask_commit,
        assignment_commit: circuit.expected_assignment_commit,
        task_commit: circuit.expected_task_commit,
        parent_agent_commit: circuit.expected_parent_agent_commit,
        o2_request_commit: circuit.expected_o2_request_commit,
        o2_policy_version: circuit.expected_o2_policy_version,
        o2_op_digest: circuit.expected_o2_op_digest,
        allocation_state_commit: circuit.expected_allocation_state_commit,
        o2_edge_binding_commit: circuit.expected_o2_edge_binding_commit,
    }
}

// Fixed-PI negatives prove commitment-binding failures: the witness is mutated
// while the original statement is left unchanged.
fn assert_fixed_pi_unsat<F>(name: &str, mutate: F)
where
    F: FnOnce(&mut AuthScopeChainWitness),
{
    assert_fixed_pi_unsat_at_depth(name, MAX_DEPTH, mutate);
}

fn assert_fixed_pi_unsat_at_depth<F>(name: &str, depth: usize, mutate: F)
where
    F: FnOnce(&mut AuthScopeChainWitness),
{
    let witness = valid_chain_with_depth(depth);
    let pi = public_inputs_native(&witness);
    let mut mutated = witness;
    mutate(&mut mutated);
    let (ok, constraints, _, _) = r1cs_report(AuthScopeChainCircuit::with_public_inputs_struct(
        mutated, pi,
    ));
    assert!(
        !ok,
        "{name} unexpectedly satisfied with fixed PI (constraints={constraints})"
    );
}

// Rebuild every derived credential-chain binding in the test fixture. This is
// deliberately test-only: it must not mask tampered credential parent links,
// which are applied after this helper in the relevant tests.
fn refresh_chain_bindings(witness: &mut AuthScopeChainWitness) {
    let root_commit = root_authorization_commit_native(witness);
    witness.credentials[0].parent_credential_commit = root_commit;

    for i in 1..MAX_CREDENTIALS {
        if witness.credentials[i].active {
            let parent_commit = credential_commit_for_native(witness, i - 1);
            witness.credentials[i].parent_credential_commit = parent_commit;
        } else {
            witness.credentials[i].parent_credential_commit = Scalar::from(0u64);
        }
    }

    for i in 1..MAX_CREDENTIALS {
        if !witness.credentials[i].active {
            witness.delegations[i - 1] = DelegationEdge::zero();
            continue;
        }
        let parent_credential = credential_commit_for_native(witness, i - 1);
        let parent_agent = witness.credentials[i - 1].subject_agent_commit;
        let child_agent = witness.credentials[i].subject_agent_commit;
        let parent_scope = scope_commit_native(&witness.credentials[i - 1].scope);
        let child_scope = scope_commit_native(&witness.credentials[i].scope);
        let edge = &mut witness.delegations[i - 1];
        edge.parent_credential_commit = parent_credential;
        edge.parent_agent_commit = parent_agent;
        edge.child_agent_commit = child_agent;
        edge.parent_scope_commit = parent_scope;
        edge.child_scope_commit = child_scope;
    }
    refresh_request_bindings_native(witness);
}

fn assert_recomputed_pi_unsat(name: &str, witness: AuthScopeChainWitness) {
    let pi = public_inputs_native(&witness);
    let circuit = AuthScopeChainCircuit::with_public_inputs_struct(witness, pi.clone());
    assert_eq!(
        circuit_public_inputs(&circuit),
        pi,
        "{name}: recomputed public inputs must match mutated witness"
    );
    let (ok, constraints, _, _) = r1cs_report(circuit);
    assert!(
        !ok,
        "{name} unexpectedly satisfied with recomputed PI (constraints={constraints})"
    );
}

// Semantic negatives mutate a witness field, then refresh derived bindings and
// recompute public inputs from the mutated witness.
fn assert_semantic_unsat<F>(name: &str, mutate: F)
where
    F: FnOnce(&mut AuthScopeChainWitness),
{
    assert_semantic_unsat_at_depth(name, MAX_DEPTH, mutate);
}

fn assert_semantic_unsat_at_depth<F>(name: &str, depth: usize, mutate: F)
where
    F: FnOnce(&mut AuthScopeChainWitness),
{
    let mut mutated = valid_chain_with_depth(depth);
    mutate(&mut mutated);
    refresh_chain_bindings(&mut mutated);
    assert_recomputed_pi_unsat(name, mutated);
}

// For adversarial parent-link tests the tampering must be applied after
// refresh_chain_bindings; otherwise the helper would repair the target field.
fn assert_semantic_unsat_after_refresh<F>(name: &str, depth: usize, mutate_after_refresh: F)
where
    F: FnOnce(&mut AuthScopeChainWitness),
{
    let mut mutated = valid_chain_with_depth(depth);
    refresh_chain_bindings(&mut mutated);
    mutate_after_refresh(&mut mutated);
    assert_recomputed_pi_unsat(name, mutated);
}

// Public-input override negatives keep the witness consistent and tamper only
// the statement. These prove that a field is pinned by the public input.
fn assert_pi_override_unsat<F>(name: &str, depth: usize, override_pi: F)
where
    F: FnOnce(&AuthScopeChainWitness, &mut PublicInputs),
{
    let mut witness = valid_chain_with_depth(depth);
    refresh_chain_bindings(&mut witness);
    let mut pi = public_inputs_native(&witness);
    override_pi(&witness, &mut pi);
    let (ok, constraints, _, _) = r1cs_report(AuthScopeChainCircuit::with_public_inputs_struct(
        witness, pi,
    ));
    assert!(
        !ok,
        "{name} unexpectedly satisfied with tampered PI (constraints={constraints})"
    );
}

fn assignment_commit_with(
    witness: &AuthScopeChainWitness,
    terminal_credential: Scalar,
    exec_agent: Scalar,
) -> Scalar {
    poseidon_hash_native(&[
        domain_fr(DOMAIN_ASSIGNMENT),
        Scalar::from(SCHEMA),
        subtask_commit_native(witness),
        terminal_credential,
        exec_agent,
        witness.task.assignment_nonce,
    ])
}

fn canonical_le_bytes(value: Scalar) -> Vec<u8> {
    value.into_bigint().to_bytes_le()
}

fn zero_credential(credential: &mut Credential) {
    credential.subject_agent_commit = Scalar::from(0u64);
    credential.parent_credential_commit = Scalar::from(0u64);
    credential.scope = Scope::zero();
    credential.delegation_state = DelegationState::zero();
    credential.issuer_commitment = Scalar::from(0u64);
    credential.issuer_epoch = 0;
    credential.credential_nonce = Scalar::from(0u64);
}

fn over_u64() -> Scalar {
    Scalar::from(u64::MAX) + Scalar::from(1u64)
}

fn terminal_cost_cap(witness: &AuthScopeChainWitness) -> Scalar {
    witness.credentials[terminal_index(witness)]
        .delegation_state
        .single_op_cost_cap
}

// ---- Positive paths --------------------------------------------------------

#[test]
fn positive_chain_is_satisfied_for_every_allowed_depth() {
    for depth in 1..=MAX_DEPTH {
        let mut witness = valid_chain_with_depth(depth);
        refresh_chain_bindings(&mut witness);
        let pi = public_inputs_native(&witness);
        let (ok, constraints, instance_vars, witness_vars) = r1cs_report(
            AuthScopeChainCircuit::with_public_inputs_struct(witness, pi),
        );
        assert!(ok, "depth={depth} was unexpectedly unsatisfied");
        assert!(constraints > 0);
        assert_eq!(instance_vars, 13); // one constant one + twelve logical public inputs
        assert!(witness_vars > 0);
    }
}

#[test]
fn native_and_gadget_public_inputs_agree() {
    for depth in 1..=MAX_DEPTH {
        let mut witness = valid_chain_with_depth(depth);
        refresh_chain_bindings(&mut witness);
        let pi = public_inputs_native(&witness);
        let circuit = AuthScopeChainCircuit::new(witness);
        assert_eq!(circuit_public_inputs(&circuit), pi);
        assert!(satisfied(circuit));
    }
}

#[test]
fn task_public_input_order_is_stable() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let pi = public_inputs_native(&witness);
    let values = pi.as_vec();
    assert_eq!(values.len(), 12);
    assert_eq!(values[0], root_authorization_commit_native(&witness));
    assert_eq!(values[1], terminal_credential_commit_native(&witness));
    assert_eq!(values[2], witness.task.root_task_commit);
    assert_eq!(values[3], subtask_commit_native(&witness));
    assert_eq!(values[4], assignment_commit_native(&witness));
    assert_eq!(values[5], task_commit_native(&witness));
    assert_eq!(values[6], parent_agent_commit_native(&witness));
    assert_eq!(values[7], o2_request_commit_native(&witness.request));
    assert_eq!(values[8], Scalar::from(1u64));
    assert_eq!(values[9], o2_op_digest_native(&witness.request));
    assert_eq!(values[10], witness.request.allocation_state_commit);
    assert_eq!(
        values[11],
        o2_edge_binding_commit_native(&witness.request, witness.target_edge_binding_nonce)
    );

    let circuit = AuthScopeChainCircuit::new(witness);
    assert_eq!(circuit_public_inputs(&circuit), pi);
    assert!(satisfied(circuit));
}

#[test]
fn circuit_shape_is_fixed_across_depth() {
    let shallow = r1cs_report(AuthScopeChainCircuit::new(valid_chain_with_depth(1)));
    let deep = r1cs_report(AuthScopeChainCircuit::new(valid_chain_with_depth(
        MAX_DEPTH,
    )));
    assert!(shallow.0 && deep.0);
    assert_eq!(shallow.1, deep.1);
    assert_eq!(shallow.2, deep.2);
    assert_eq!(shallow.3, deep.3);
    eprintln!(
        "R_AUTH_TASK_BINDING_CONSTRAINTS={} INSTANCE_VARS={} WITNESS_VARS={}",
        deep.1, deep.2, deep.3
    );
}

#[test]
fn enumeration_universes_are_closed() {
    assert_eq!(OP_UNIVERSE, 2);
    assert_eq!(TARGET_UNIVERSE, 3);
    assert_eq!(ROLE_UNIVERSE, 2);
    assert_eq!(MAX_RESOURCE_SET_CAPACITY, 8);
    assert_eq!(MAX_CREDENTIALS, MAX_DEPTH + 1);
}

#[test]
fn task_positive_requested_cost_equal_to_cap() {
    for depth in [1usize, MAX_DEPTH] {
        let mut witness = valid_chain_with_depth(depth);
        refresh_chain_bindings(&mut witness);
        let cap = terminal_cost_cap(&witness);
        witness.task.requested_cost = cap;
        refresh_request_bindings_native(&mut witness);
        assert!(
            satisfied(AuthScopeChainCircuit::new(witness)),
            "depth={depth} with requested_cost == cap was unexpectedly unsatisfied"
        );
    }
}

// ---- Host trust-boundary tests ---------------------------------------------

#[test]
fn host_root_task_pin_accepts_and_rejects() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let pi = public_inputs_native(&witness);
    assert!(check_root_task_pin(pi.root_task_commit, pi.root_task_commit).is_ok());
    assert_eq!(
        check_root_task_pin(
            pi.root_task_commit + Scalar::from(1u64),
            pi.root_task_commit
        ),
        Err(RootTaskPinError::TrustedRootTaskMismatch)
    );
}

#[test]
fn host_parent_task_assignment_message_is_canonical() {
    let parent = Scalar::from(101u64);
    let subtask = Scalar::from(202u64);
    let assignment = Scalar::from(303u64);
    let message = parent_task_assignment_message(parent, subtask, assignment);

    let mut expected = Vec::new();
    expected.extend_from_slice(PARENT_TASK_ASSIGNMENT_DOMAIN);
    expected.push(0x00);
    expected.extend_from_slice(&PARENT_TASK_ASSIGNMENT_SCHEMA.to_le_bytes());
    expected.extend_from_slice(&canonical_le_bytes(parent));
    expected.extend_from_slice(&canonical_le_bytes(subtask));
    expected.extend_from_slice(&canonical_le_bytes(assignment));

    assert_eq!(message, expected);
    assert_eq!(
        message.len(),
        PARENT_TASK_ASSIGNMENT_DOMAIN.len() + 1 + 4 + 32 * 3
    );
    assert_eq!(
        message,
        parent_task_assignment_message(parent, subtask, assignment),
        "message encoding must be deterministic"
    );
    assert_ne!(
        message,
        parent_task_assignment_message(subtask, parent, assignment),
        "message encoding must preserve field order"
    );
}

// ---- B.3.3.1 commitment-binding negatives with fixed original public inputs -

#[test]
fn neg_root_opening_field_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("root opening field changed", |w| {
        w.root_subject_agent_commit = agent_commit("attacker-root");
    });
}

#[test]
fn neg_root_credential_parent_commitment_mismatch_with_old_public_commit() {
    assert_fixed_pi_unsat("root credential parent commitment mismatch", |w| {
        w.credentials[0].parent_credential_commit = Scalar::from(9001u64);
    });
}

#[test]
fn neg_root_credential_scope_differs_from_root_scope() {
    assert_fixed_pi_unsat("root credential scope differs from root scope", |w| {
        w.credentials[0].scope.blinding = nonce("root-scope-mutated");
    });
}

#[test]
fn neg_final_credential_commitment_mismatch_with_old_public_commit() {
    assert_fixed_pi_unsat("final credential commitment mismatch", |w| {
        w.credentials[4].credential_nonce = nonce("terminal-mutated");
    });
}

#[test]
fn neg_terminal_public_input_is_tampered() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let mut pi = public_inputs_native(&witness);
    pi.terminal_credential_commitment += Scalar::from(1u64);
    let circuit = AuthScopeChainCircuit::with_public_inputs_struct(witness, pi);
    assert!(!satisfied(circuit));
}

// ---- B.3.3.2 commitment-binding negatives with fixed original public inputs -

#[test]
fn neg_root_task_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("root task commitment changed with old PI", |w| {
        w.task.root_task_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_subtask_index_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("subtask index changed with old PI", |w| {
        w.task.subtask_index += Scalar::from(1u64);
    });
}

#[test]
fn neg_assignment_nonce_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("assignment nonce changed with old PI", |w| {
        w.task.assignment_nonce = nonce("attacker-assignment-nonce");
    });
}

#[test]
fn neg_task_nonce_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("task nonce changed with old PI", |w| {
        w.task.task_nonce = nonce("attacker-task-nonce");
    });
}

#[test]
fn neg_assignment_commit_rejects_wrong_exec_agent() {
    assert_pi_override_unsat(
        "assignment commitment rejects substituted exec agent",
        MAX_DEPTH,
        |witness, pi| {
            pi.assignment_commit = assignment_commit_with(
                witness,
                terminal_credential_commit_native(witness),
                agent_commit("wrong-exec-agent"),
            );
        },
    );
}

#[test]
fn neg_assignment_commit_rejects_nonterminal_credential() {
    assert_pi_override_unsat(
        "assignment commitment rejects nonterminal credential",
        MAX_DEPTH,
        |witness, pi| {
            pi.assignment_commit = assignment_commit_with(
                witness,
                credential_commit_for_native(witness, MAX_DEPTH - 1),
                terminal_agent_commit_native(witness),
            );
        },
    );
}

#[test]
fn neg_parent_agent_public_input_is_tampered() {
    assert_pi_override_unsat("parent agent public input tampered", MAX_DEPTH, |_, pi| {
        pi.parent_agent_commit = agent_commit("wrong-parent-agent");
    });
}

#[test]
fn neg_root_agent_cannot_impersonate_direct_parent_at_depth_gt_one() {
    assert_pi_override_unsat(
        "root agent cannot impersonate direct parent at depth > 1",
        MAX_DEPTH,
        |witness, pi| {
            pi.parent_agent_commit = witness.credentials[0].subject_agent_commit;
        },
    );
}

// ---- Credential Parent-Link and Root active closure ------------------------

#[test]
fn neg_child_credential_parent_link_depth1() {
    assert_semantic_unsat_after_refresh(
        "child credential parent-link mismatch at depth 1",
        1,
        |w| {
            w.credentials[1].parent_credential_commit = nonce("wrong-own-parent-depth1");
        },
    );
}

#[test]
fn neg_child_credential_parent_link_intermediate() {
    assert_semantic_unsat_after_refresh(
        "intermediate credential parent-link mismatch",
        MAX_DEPTH,
        |w| {
            w.credentials[3].parent_credential_commit = nonce("wrong-own-parent-intermediate");
        },
    );
}

#[test]
fn neg_delegation_edge_parent_link_with_credential_link_correct() {
    assert_semantic_unsat_after_refresh(
        "delegation edge parent mismatch with correct credential parent-link",
        MAX_DEPTH,
        |w| {
            w.delegations[2].parent_credential_commit = nonce("wrong-edge-parent");
        },
    );
}

#[test]
fn neg_two_parent_commitments_point_to_different_parents() {
    assert_semantic_unsat_after_refresh(
        "credential parent and delegation edge parent point to different credentials",
        MAX_DEPTH,
        |w| {
            // Credential[3].parent remains commit(Credential[2]); the edge is
            // redirected to commit(Credential[1]).
            w.delegations[2].parent_credential_commit = credential_commit_for_native(w, 1);
        },
    );
}

#[test]
fn neg_root_credential_active_is_false() {
    assert_semantic_unsat("root credential active is false", |w| {
        w.credentials[0].active = false;
    });
}

// ---- Credential-chain semantic negatives -----------------------------------

#[test]
fn neg_first_delegation_parent_agent_mismatch() {
    assert_semantic_unsat_after_refresh("first delegation parent agent mismatch", MAX_DEPTH, |w| {
        w.delegations[0].parent_agent_commit = agent_commit("wrong-parent-agent");
    });
}

#[test]
fn neg_first_delegation_parent_scope_mismatch() {
    assert_semantic_unsat_after_refresh("first delegation parent scope mismatch", MAX_DEPTH, |w| {
        w.delegations[0].parent_scope_commit = nonce("wrong-parent-scope");
    });
}

#[test]
fn neg_intermediate_parent_commitment_mismatch() {
    assert_semantic_unsat_after_refresh(
        "intermediate delegation parent commitment mismatch",
        MAX_DEPTH,
        |w| {
            w.delegations[2].parent_credential_commit = nonce("wrong-parent-credential");
        },
    );
}

#[test]
fn neg_bypass_one_delegation_edge() {
    assert_semantic_unsat_after_refresh("bypass one delegation edge", MAX_DEPTH, |w| {
        w.delegations[2].parent_credential_commit = credential_commit_for_native(w, 1);
    });
}

#[test]
fn neg_intermediate_child_agent_mismatch() {
    assert_semantic_unsat_after_refresh("intermediate child agent mismatch", MAX_DEPTH, |w| {
        w.delegations[2].child_agent_commit = agent_commit("wrong-child-agent");
    });
}

#[test]
fn neg_active_flags_are_not_contiguous() {
    assert_semantic_unsat("active flags are not contiguous", |w| {
        w.credentials[2].active = false;
        zero_credential(&mut w.credentials[2]);
    });
}

#[test]
fn neg_inactive_padding_has_nonzero_field() {
    assert_semantic_unsat_at_depth("inactive padding has nonzero field", 3, |w| {
        w.credentials[4].subject_agent_commit = Scalar::from(1u64);
    });
}

// ---- Four-dimensional Scope semantic negatives -----------------------------

#[test]
fn neg_child_adds_unauthorized_operation() {
    assert_semantic_unsat("child adds unauthorized operation", |w| {
        w.credentials[3].scope.op_bits[1] = true;
    });
}

#[test]
fn neg_child_adds_unauthorized_target() {
    assert_semantic_unsat("child adds unauthorized target", |w| {
        w.credentials[3].scope.target_bits[1] = true;
    });
}

#[test]
fn neg_child_adds_unauthorized_resource() {
    assert_semantic_unsat("child adds unauthorized resource", |w| {
        w.credentials[3].scope.resource_active[1] = true;
        w.credentials[3].scope.resource_ids[1] = nonce("unauthorized-resource");
    });
}

#[test]
fn neg_child_adds_unauthorized_role() {
    assert_semantic_unsat("child adds unauthorized role", |w| {
        w.credentials[3].scope.role_bits[1] = true;
    });
}

#[test]
fn neg_duplicate_active_resource_id() {
    assert_semantic_unsat("duplicate active resource id", |w| {
        w.credentials[3].scope.resource_active[1] = true;
        w.credentials[3].scope.resource_ids[1] = w.credentials[3].scope.resource_ids[0];
    });
}

// ---- Task enum, Scope membership and cost negatives -------------------------

#[test]
fn neg_task_op_zero_is_out_of_range() {
    assert_semantic_unsat("task op=0 is out of range", |w| {
        w.task.op = Scalar::from(0u64);
    });
}

#[test]
fn neg_task_op_three_is_out_of_range() {
    assert_semantic_unsat("task op=3 is out of range", |w| {
        w.task.op = Scalar::from(3u64);
    });
}

#[test]
fn neg_task_target_zero_is_out_of_range() {
    assert_semantic_unsat("task target=0 is out of range", |w| {
        w.task.target = Scalar::from(0u64);
    });
}

#[test]
fn neg_task_target_four_is_out_of_range() {
    assert_semantic_unsat("task target=4 is out of range", |w| {
        w.task.target = Scalar::from(4u64);
    });
}

#[test]
fn neg_task_role_two_is_out_of_range() {
    assert_semantic_unsat("task role_id=2 is out of range", |w| {
        w.task.role_id = Scalar::from(2u64);
    });
}

#[test]
fn neg_task_subtask_index_exceeds_u64() {
    assert_semantic_unsat("task subtask_index exceeds u64", |w| {
        w.task.subtask_index = over_u64();
    });
}

#[test]
fn neg_task_operation_not_in_terminal_scope() {
    assert_semantic_unsat("task op not authorized by terminal scope", |w| {
        w.task.op = Scalar::from(2u64);
    });
}

#[test]
fn neg_task_target_not_in_terminal_scope() {
    assert_semantic_unsat("task target not authorized by terminal scope", |w| {
        w.task.target = Scalar::from(2u64);
    });
}

#[test]
fn neg_task_role_not_in_terminal_scope() {
    assert_semantic_unsat("task role not authorized by terminal scope", |w| {
        w.task.role_id = Scalar::from(1u64);
    });
}

#[test]
fn neg_task_resource_not_in_terminal_scope() {
    assert_semantic_unsat("task resource not authorized by terminal scope", |w| {
        w.task.resource_commit = nonce("unauthorized-task-resource");
    });
}

#[test]
fn neg_task_resource_commit_zero_is_rejected() {
    assert_semantic_unsat("task resource_commit=0 is rejected", |w| {
        w.task.resource_commit = Scalar::from(0u64);
    });
}

#[test]
fn neg_task_requested_cost_exceeds_terminal_cap() {
    assert_semantic_unsat("task requested cost exceeds terminal cap", |w| {
        w.task.requested_cost = terminal_cost_cap(w) + Scalar::from(1u64);
    });
}

#[test]
fn neg_task_requested_cost_exceeds_u64() {
    assert_semantic_unsat("task requested cost exceeds u64", |w| {
        w.task.requested_cost = over_u64();
    });
}

#[test]
fn neg_terminal_cost_cap_exceeds_u64() {
    assert_semantic_unsat("terminal cost cap exceeds u64", |w| {
        w.credentials[MAX_DEPTH].delegation_state.single_op_cost_cap = over_u64();
    });
}

// ---- DelegationState semantic negatives ------------------------------------

#[test]
fn neg_path_depth_does_not_increment() {
    assert_semantic_unsat("path depth does not increment", |w| {
        w.credentials[3].delegation_state.path_depth = Scalar::from(2u64);
    });
}

#[test]
fn neg_child_expands_max_depth() {
    assert_semantic_unsat("child expands max depth", |w| {
        w.credentials[3].delegation_state.max_depth = Scalar::from(5u64);
    });
}

#[test]
fn neg_remaining_depth_does_not_decrement() {
    assert_semantic_unsat("remaining depth does not decrement", |w| {
        w.credentials[3].delegation_state.remaining_depth = Scalar::from(0u64);
    });
}

#[test]
fn neg_remaining_depth_underflows_u64() {
    assert_semantic_unsat("remaining depth underflows u64", |w| {
        w.credentials[3].delegation_state.remaining_depth = over_u64();
    });
}

#[test]
fn neg_path_depth_exceeds_max_depth() {
    assert_semantic_unsat("path depth exceeds max depth", |w| {
        w.credentials[3].delegation_state.path_depth = Scalar::from(5u64);
    });
}

#[test]
fn neg_child_expiry_exceeds_parent_expiry() {
    assert_semantic_unsat("child expiry exceeds parent expiry", |w| {
        w.credentials[3].delegation_state.expiry = Scalar::from(990u64);
    });
}

#[test]
fn neg_policy_version_is_changed() {
    assert_semantic_unsat("policy version is changed", |w| {
        w.credentials[3].delegation_state.policy_version = Scalar::from(2u64);
    });
}

#[test]
fn neg_child_cost_cap_increases() {
    assert_semantic_unsat("child cost cap increases", |w| {
        w.credentials[3].delegation_state.single_op_cost_cap = Scalar::from(81u64);
    });
}

#[test]
fn neg_delegation_state_field_exceeds_u64() {
    assert_semantic_unsat("delegation state field exceeds u64", |w| {
        w.credentials[3].delegation_state.expiry = over_u64();
    });
}

// ---- B.3.3.3 Request Body / O2 positives -----------------------------------

#[test]
fn frozen_o2_domains_and_request_body_domain_are_distinct() {
    assert_eq!(DOMAIN_REQUEST, "AC1_REQUEST_COMMIT_V1");
    assert_eq!(DOMAIN_OPERATION, "AC1_OP_DIGEST_V1");
    assert_eq!(DOMAIN_NULLIFIER, "AC1_NULLIFIER_V1");
    assert_eq!(DOMAIN_REQUEST_BODY, "P2_5_1_REQUEST_BODY_V1");
    assert_eq!(REQUEST_BODY_SCHEMA, 1);
    assert_ne!(DOMAIN_REQUEST_BODY, DOMAIN_REQUEST);
    assert_ne!(DOMAIN_REQUEST_BODY, DOMAIN_OPERATION);
    assert_ne!(DOMAIN_REQUEST_BODY, DOMAIN_NULLIFIER);
}

#[test]
fn request_native_and_gadget_commitments_agree() {
    for depth in [1usize, MAX_DEPTH] {
        let mut witness = valid_chain_with_depth(depth);
        refresh_chain_bindings(&mut witness);
        let request_ref = request_ref_native(&witness.request);
        let request_commit = o2_request_commit_native(&witness.request);
        let op_digest = o2_op_digest_native(&witness.request);
        let edge_binding =
            o2_edge_binding_commit_native(&witness.request, witness.target_edge_binding_nonce);
        let allocation_state_commit = witness.request.allocation_state_commit;
        assert_eq!(request_ref, witness.request.expected_request_ref);

        let pi = public_inputs_native(&witness);
        assert_eq!(pi.o2_request_commit, request_commit);
        assert_eq!(pi.o2_policy_version, Scalar::from(1u64));
        assert_eq!(pi.o2_op_digest, op_digest);
        assert_eq!(pi.allocation_state_commit, allocation_state_commit);
        assert_eq!(pi.o2_edge_binding_commit, edge_binding);

        let circuit = AuthScopeChainCircuit::new(witness);
        assert_eq!(circuit.expected_o2_request_commit, request_commit);
        assert_eq!(circuit.expected_o2_policy_version, Scalar::from(1u64));
        assert_eq!(circuit.expected_o2_op_digest, op_digest);
        assert_eq!(
            circuit.expected_allocation_state_commit,
            allocation_state_commit
        );
        assert_eq!(circuit.expected_o2_edge_binding_commit, edge_binding);
        assert!(satisfied(circuit));
    }
}

#[test]
fn host_o2_policy_version_and_slice_projection() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let pi = public_inputs_native(&witness);
    check_o2_policy_version(pi.o2_policy_version).unwrap();
    assert_eq!(
        check_o2_policy_version(Scalar::from(2u64)),
        Err(O2PolicyVersionError::UnsupportedPolicyVersion)
    );
    let slice = o2_verifier_slice_from_public_inputs(&pi);
    assert_eq!(slice.request_commit, pi.o2_request_commit);
    assert_eq!(slice.policy_version, pi.o2_policy_version);
    assert_eq!(slice.op_digest, pi.o2_op_digest);

    let b318_slice = b318_verifier_slice_from_public_inputs(&pi);
    let values = pi.as_vec();
    assert_eq!(b318_slice.allocation_state_commit, values[10]);
    assert_eq!(b318_slice.o2_request_commit, values[7]);
    assert_eq!(b318_slice.o2_edge_binding_commit, values[11]);
}

// ---- B.3.3.4 frozen B318 constants and Host projection ---------------------

#[test]
fn b318_domain_and_schema_match_frozen_contract() {
    assert_eq!(
        DOMAIN_O2_REQUEST_EDGE_BINDING,
        "P2_5_1_O2_REQUEST_EDGE_BINDING_V1"
    );
    assert_eq!(O2_REQUEST_EDGE_BINDING_SCHEMA, 1);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_REQUEST_BODY);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_REQUEST);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_OPERATION);
    assert_ne!(DOMAIN_O2_REQUEST_EDGE_BINDING, DOMAIN_NULLIFIER);
}

#[test]
fn host_b318_projection_maps_three_shared_anchors() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let pi = public_inputs_native(&witness);
    let values = pi.as_vec();
    let slice: B318VerifierSlice = b318_verifier_slice_from_public_inputs(&pi);

    assert_eq!(slice.allocation_state_commit, pi.allocation_state_commit);
    assert_eq!(slice.o2_request_commit, pi.o2_request_commit);
    assert_eq!(slice.o2_edge_binding_commit, pi.o2_edge_binding_commit);

    // Explicit index mapping: B318 PI[0]/[1]/[2] <- R_auth PI[10]/[7]/[11].
    assert_eq!(slice.allocation_state_commit, values[10]);
    assert_eq!(slice.o2_request_commit, values[7]);
    assert_eq!(slice.o2_edge_binding_commit, values[11]);
}

// ---- B.3.3.4 allocation-state and edge-binding fixed/recomputed PI negatives -

#[test]
fn neg_allocation_state_public_input_is_tampered() {
    assert_pi_override_unsat("allocation_state_commit PI tampered", MAX_DEPTH, |_, pi| {
        pi.allocation_state_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_o2_edge_binding_public_input_is_tampered() {
    assert_pi_override_unsat("o2_edge_binding_commit PI tampered", MAX_DEPTH, |_, pi| {
        pi.o2_edge_binding_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_target_edge_binding_nonce_changed_with_old_edge_binding_commit() {
    assert_fixed_pi_unsat("target_edge_binding_nonce changed with old PI", |w| {
        w.target_edge_binding_nonce += Scalar::from(1u64);
    });
}

#[test]
fn neg_o2_request_commit_public_input_changed_with_old_edge_binding_commit() {
    assert_pi_override_unsat(
        "o2_request_commit PI changed with old edge binding PI",
        MAX_DEPTH,
        |_, pi| {
            pi.o2_request_commit += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_edge_binding_stale_after_request_refresh() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let old_pi = public_inputs_native(&witness);

    witness.request.exec_nonce += Scalar::from(1u64);
    refresh_request_bindings_native(&mut witness);

    let mut pi = public_inputs_native(&witness);
    assert_ne!(pi.o2_request_commit, old_pi.o2_request_commit);
    pi.o2_edge_binding_commit = old_pi.o2_edge_binding_commit;

    let circuit = AuthScopeChainCircuit::with_public_inputs_struct(witness, pi);
    assert!(!satisfied(circuit));
}

#[test]
fn neg_edge_binding_uses_wrong_request_commit() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
    let mut pi = public_inputs_native(&witness);
    let wrong_request_commit = o2_request_commit_native(&witness.request) + Scalar::from(1u64);
    pi.o2_edge_binding_commit = b318_edge_binding_native(
        wrong_request_commit,
        witness.request.selected_edge_id,
        witness.target_edge_binding_nonce,
    );

    let circuit = AuthScopeChainCircuit::with_public_inputs_struct(witness, pi);
    assert!(!satisfied(circuit));
}

// ---- B.3.3.4 semantic boundaries ------------------------------------------
// These are deliberately NOT R1CS negatives. After all derived commitments
// and public inputs are refreshed, R_auth remains satisfied because these
// fields are opaque commitments here. The tests only show that the B318 verifier
// slice changes, so a later cross-proof verifier must compare it.

#[test]
fn semantic_selected_edge_id_change_changes_b318_slice_but_not_r_auth() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let original = b318_verifier_slice_from_public_inputs(&public_inputs_native(&witness));

    witness.request.selected_edge_id += Scalar::from(1u64);
    refresh_chain_bindings(&mut witness);
    let pi = public_inputs_native(&witness);
    let changed = b318_verifier_slice_from_public_inputs(&pi);

    assert!(satisfied(AuthScopeChainCircuit::new(witness)));
    assert_ne!(
        changed.o2_edge_binding_commit,
        original.o2_edge_binding_commit
    );
    assert_ne!(changed.o2_request_commit, original.o2_request_commit);
    assert_eq!(
        changed.allocation_state_commit,
        original.allocation_state_commit
    );
}

#[test]
fn semantic_allocation_state_commit_change_changes_b318_slice_but_not_r_auth() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let original = b318_verifier_slice_from_public_inputs(&public_inputs_native(&witness));

    witness.request.allocation_state_commit += Scalar::from(1u64);
    refresh_chain_bindings(&mut witness);
    let pi = public_inputs_native(&witness);
    let changed = b318_verifier_slice_from_public_inputs(&pi);

    assert!(satisfied(AuthScopeChainCircuit::new(witness)));
    assert_ne!(
        changed.allocation_state_commit,
        original.allocation_state_commit
    );
    assert_ne!(changed.o2_request_commit, original.o2_request_commit);
    assert_ne!(
        changed.o2_edge_binding_commit,
        original.o2_edge_binding_commit
    );
}

#[test]
fn semantic_request_body_field_change_refreshes_all_and_changes_slice() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let original = b318_verifier_slice_from_public_inputs(&public_inputs_native(&witness));

    witness.request.exec_nonce += Scalar::from(1u64);
    refresh_chain_bindings(&mut witness);
    let pi = public_inputs_native(&witness);
    let changed = b318_verifier_slice_from_public_inputs(&pi);

    assert!(satisfied(AuthScopeChainCircuit::new(witness)));
    assert_ne!(changed.o2_request_commit, original.o2_request_commit);
    assert_ne!(
        changed.o2_edge_binding_commit,
        original.o2_edge_binding_commit
    );
}

// ---- B.3.3.3 fixed-PI Request Body field replacement negatives -------------

#[test]
fn neg_request_task_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request task_commit changed with old PI", |w| {
        w.request.task_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_assignment_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request assignment_commit changed with old PI", |w| {
        w.request.assignment_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_child_credential_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request child_credential_commit changed with old PI", |w| {
        w.request.child_credential_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_exec_agent_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request exec_agent_commit changed with old PI", |w| {
        w.request.exec_agent_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_allocation_state_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request allocation_state_commit changed with old PI", |w| {
        w.request.allocation_state_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_op_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request op changed with old PI", |w| {
        w.request.op += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_target_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request target changed with old PI", |w| {
        w.request.target += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_resource_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request resource_commit changed with old PI", |w| {
        w.request.resource_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_selected_edge_id_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request selected_edge_id changed with old PI", |w| {
        w.request.selected_edge_id += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_arguments_commit_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request arguments_commit changed with old PI", |w| {
        w.request.arguments_commit += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_requested_cost_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request requested_cost changed with old PI", |w| {
        w.request.requested_cost += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_exec_nonce_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request exec_nonce changed with old PI", |w| {
        w.request.exec_nonce += Scalar::from(1u64);
    });
}

#[test]
fn neg_request_anchor_tag_changed_with_old_public_commit() {
    assert_fixed_pi_unsat("request anchor_tag changed with old PI", |w| {
        w.request.anchor_tag += Scalar::from(1u64);
    });
}

#[test]
fn neg_rho_req_changed_with_old_request_commit() {
    assert_fixed_pi_unsat("rho_req changed with old request_commit", |w| {
        w.request.rho_req += Scalar::from(1u64);
    });
}

// ---- B.3.3.3 Task / Request inconsistency negatives with recomputed PI -----

#[test]
fn neg_request_task_commit_differs_from_calculated_task_commit() {
    assert_semantic_unsat_after_refresh(
        "request task_commit differs from calculated task_commit",
        MAX_DEPTH,
        |w| {
            w.request.task_commit += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_request_assignment_commit_differs_from_calculated_assignment_commit() {
    assert_semantic_unsat_after_refresh(
        "request assignment_commit differs from calculated assignment_commit",
        MAX_DEPTH,
        |w| {
            w.request.assignment_commit += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_request_child_credential_differs_from_terminal_credential() {
    assert_semantic_unsat_after_refresh(
        "request child credential differs from terminal credential",
        MAX_DEPTH,
        |w| {
            w.request.child_credential_commit += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_request_exec_agent_differs_from_terminal_agent() {
    assert_semantic_unsat_after_refresh(
        "request exec agent differs from terminal agent",
        MAX_DEPTH,
        |w| {
            w.request.exec_agent_commit += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_request_op_differs_from_subtask_op() {
    assert_semantic_unsat_after_refresh("request op differs from subtask op", MAX_DEPTH, |w| {
        let wrong = w.task.op + Scalar::from(1u64);
        w.request.op = wrong;
    });
}

#[test]
fn neg_request_target_differs_from_subtask_target() {
    assert_semantic_unsat_after_refresh(
        "request target differs from subtask target",
        MAX_DEPTH,
        |w| {
            let wrong = w.task.target + Scalar::from(1u64);
            w.request.target = wrong;
        },
    );
}

#[test]
fn neg_request_resource_differs_from_subtask_resource() {
    assert_semantic_unsat_after_refresh(
        "request resource differs from subtask resource",
        MAX_DEPTH,
        |w| {
            let wrong = w.task.resource_commit + Scalar::from(1u64);
            w.request.resource_commit = wrong;
        },
    );
}

#[test]
fn neg_request_arguments_differs_from_subtask_arguments() {
    assert_semantic_unsat_after_refresh(
        "request arguments differs from subtask arguments",
        MAX_DEPTH,
        |w| {
            let wrong = w.task.arguments_commit + Scalar::from(1u64);
            w.request.arguments_commit = wrong;
        },
    );
}

#[test]
fn neg_request_cost_differs_from_subtask_cost() {
    assert_semantic_unsat_after_refresh("request cost differs from subtask cost", MAX_DEPTH, |w| {
        let wrong = w.task.requested_cost + Scalar::from(1u64);
        w.request.requested_cost = wrong;
    });
}

// ---- B.3.3.3 O2 commitment negatives --------------------------------------

#[test]
fn neg_expected_request_ref_differs_from_recomputed_request_ref() {
    assert_semantic_unsat_after_refresh(
        "expected_request_ref differs from recomputed request_ref",
        MAX_DEPTH,
        |w| {
            w.request.expected_request_ref += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_o2_request_commit_public_input_is_tampered() {
    assert_pi_override_unsat(
        "o2 request_commit public input tampered",
        MAX_DEPTH,
        |_, pi| {
            pi.o2_request_commit += Scalar::from(1u64);
        },
    );
}

#[test]
fn neg_o2_op_digest_public_input_is_tampered() {
    assert_pi_override_unsat("o2 op_digest public input tampered", MAX_DEPTH, |_, pi| {
        pi.o2_op_digest += Scalar::from(1u64);
    });
}

#[test]
fn neg_o2_policy_version_not_equal_one() {
    assert_pi_override_unsat("o2 policy_version != 1", MAX_DEPTH, |_, pi| {
        pi.o2_policy_version = Scalar::from(2u64);
    });
}

#[test]
fn neg_anchor_tag_changed_with_old_op_digest() {
    assert_fixed_pi_unsat("anchor_tag changed with old op_digest", |w| {
        w.request.anchor_tag += Scalar::from(1u64);
    });
}

// ---- Real Groth16 setup/prove/verify and public-input binding ---------------

#[test]
fn groth16_setup_prove_verify_and_public_input_binding() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let pi = public_inputs_native(&witness);
    let inputs = pi.as_vec();
    check_root_task_pin(pi.root_task_commit, pi.root_task_commit).unwrap();
    check_o2_policy_version(pi.o2_policy_version).unwrap();
    let slice = o2_verifier_slice_from_public_inputs(&pi);
    assert_eq!(slice.request_commit, pi.o2_request_commit);
    assert_eq!(slice.policy_version, pi.o2_policy_version);
    assert_eq!(slice.op_digest, pi.o2_op_digest);
    let b318_slice = b318_verifier_slice_from_public_inputs(&pi);
    assert_eq!(
        b318_slice.allocation_state_commit,
        pi.allocation_state_commit
    );
    assert_eq!(b318_slice.o2_request_commit, pi.o2_request_commit);
    assert_eq!(b318_slice.o2_edge_binding_commit, pi.o2_edge_binding_commit);

    let setup_start = Instant::now();
    let (pk, vk) = Groth16::<Bls12_381>::setup(
        AuthScopeChainCircuit::new(witness.clone()),
        &mut StdRng::seed_from_u64(0xB331),
    )
    .unwrap();
    let setup_ms = setup_start.elapsed().as_millis();

    let prove_start = Instant::now();
    let proof = Groth16::<Bls12_381>::prove(
        &pk,
        AuthScopeChainCircuit::new(witness),
        &mut StdRng::seed_from_u64(0xB331_F00D),
    )
    .unwrap();
    let prove_ms = prove_start.elapsed().as_millis();

    let verify_start = Instant::now();
    let valid = Groth16::<Bls12_381>::verify(&vk, &inputs, &proof).unwrap();
    let verify_ms = verify_start.elapsed().as_millis();
    assert!(valid, "valid proof was rejected");

    for (index, _) in inputs.iter().enumerate() {
        let mut tampered = inputs.clone();
        tampered[index] += Scalar::from(1u64);
        let accepted = Groth16::<Bls12_381>::verify(&vk, &tampered, &proof).unwrap();
        assert!(
            !accepted,
            "proof verified with public input {index} changed"
        );
    }

    eprintln!(
        "GROTH16_SETUP_MS={setup_ms} PROVE_MS={prove_ms} VERIFY_MS={verify_ms} PUBLIC_INPUTS={}",
        inputs.len()
    );
}
