use std::time::Instant;

use ark_bls12_381::Bls12_381;
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    agent_commit, credential_commit_for_native, nonce, root_authorization_commit_native,
    scope_commit_native, MAX_CREDENTIALS, MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY, OP_UNIVERSE,
    ROLE_UNIVERSE, TARGET_UNIVERSE,
};
use p2_5_1_b3_3_1_auth_scope_chain::{
    public_inputs_native, valid_chain_with_depth, AuthScopeChainCircuit, AuthScopeChainWitness,
    Credential, DelegationEdge, DelegationState, Scalar, Scope,
};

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
    let (root, terminal) = public_inputs_native(&witness);
    let mut mutated = witness;
    mutate(&mut mutated);
    let (ok, constraints, _, _) = r1cs_report(AuthScopeChainCircuit::with_public_inputs(
        mutated, root, terminal,
    ));
    assert!(
        !ok,
        "{name} unexpectedly satisfied with fixed PI (constraints={constraints})"
    );
}

// Rebuild every derived commitment and delegation-edge binding in the test
// fixture. This is deliberately test-only: it must not mask tampered credential
// parent links, which are applied *after* this helper in the relevant tests.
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
}

fn assert_recomputed_pi_unsat(name: &str, witness: AuthScopeChainWitness) {
    let native = public_inputs_native(&witness);
    let circuit = AuthScopeChainCircuit::new(witness);
    assert_eq!(
        circuit.expected_root_authorization_commit, native.0,
        "{name}: recomputed root PI must match mutated witness"
    );
    assert_eq!(
        circuit.expected_terminal_credential_commitment, native.1,
        "{name}: recomputed terminal PI must match mutated witness"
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

// For adversarial parent-link tests the tampering must be applied *after*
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

#[test]
fn positive_chain_is_satisfied_for_every_allowed_depth() {
    for depth in 1..=MAX_DEPTH {
        let mut witness = valid_chain_with_depth(depth);
        refresh_chain_bindings(&mut witness);
        let (ok, constraints, instance_vars, witness_vars) =
            r1cs_report(AuthScopeChainCircuit::with_public_inputs(
                witness.clone(),
                public_inputs_native(&witness).0,
                public_inputs_native(&witness).1,
            ));
        assert!(ok, "depth={depth} was unexpectedly unsatisfied");
        assert!(constraints > 0);
        assert_eq!(instance_vars, 3); // one constant one + two logical public inputs
        assert!(witness_vars > 0);
    }
}

#[test]
fn native_and_gadget_public_inputs_agree() {
    for depth in 1..=MAX_DEPTH {
        let mut witness = valid_chain_with_depth(depth);
        refresh_chain_bindings(&mut witness);
        let native = public_inputs_native(&witness);
        let circuit = AuthScopeChainCircuit::new(witness);
        assert_eq!(circuit.expected_root_authorization_commit, native.0);
        assert_eq!(circuit.expected_terminal_credential_commitment, native.1);
        assert!(satisfied(circuit));
    }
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
        "R_AUTH_CORE_V1_CONSTRAINTS={} INSTANCE_VARS={} WITNESS_VARS={}",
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

// ---- Commitment-binding negatives with fixed original public inputs -------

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
    let (root, terminal) = public_inputs_native(&witness);
    let circuit =
        AuthScopeChainCircuit::with_public_inputs(witness, root, terminal + Scalar::from(1u64));
    assert!(!satisfied(circuit));
}

// ---- Credential Parent-Link and Root active closure -----------------------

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

// ---- Credential-chain semantic negatives ----------------------------------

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

// ---- Four-dimensional Scope semantic negatives ----------------------------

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

// ---- DelegationState semantic negatives -----------------------------------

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

// ---- Real Groth16 setup/prove/verify and public-input binding -------------

#[test]
fn groth16_setup_prove_verify_and_public_input_binding() {
    let mut witness = valid_chain_with_depth(MAX_DEPTH);
    refresh_chain_bindings(&mut witness);
    let (root, terminal) = public_inputs_native(&witness);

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
    let valid = Groth16::<Bls12_381>::verify(&vk, &[root, terminal], &proof).unwrap();
    let verify_ms = verify_start.elapsed().as_millis();
    assert!(valid, "valid proof was rejected");

    let bad_root =
        Groth16::<Bls12_381>::verify(&vk, &[root + Scalar::from(1u64), terminal], &proof).unwrap();
    assert!(!bad_root, "proof verified under a changed root commitment");

    let bad_terminal =
        Groth16::<Bls12_381>::verify(&vk, &[root, terminal + Scalar::from(1u64)], &proof).unwrap();
    assert!(
        !bad_terminal,
        "proof verified under a changed terminal commitment"
    );

    eprintln!("GROTH16_SETUP_MS={setup_ms} PROVE_MS={prove_ms} VERIFY_MS={verify_ms}");
}
