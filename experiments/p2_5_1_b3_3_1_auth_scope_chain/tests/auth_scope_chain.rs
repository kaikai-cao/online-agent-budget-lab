use std::time::Instant;

use ark_bls12_381::Bls12_381;
use ark_groth16::Groth16;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use p2_5_1_b3_3_1_auth_scope_chain::native::{
    agent_commit, credential_commit_for_native, nonce, scope_commit_native, MAX_CREDENTIALS,
    MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY, OP_UNIVERSE, ROLE_UNIVERSE, TARGET_UNIVERSE,
};
use p2_5_1_b3_3_1_auth_scope_chain::{
    public_inputs_native, valid_chain_with_depth, AuthScopeChainCircuit, AuthScopeChainWitness,
    Credential, DelegationState, Scalar, Scope,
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

fn assert_unsat<F>(name: &str, mutate: F)
where
    F: FnOnce(&mut AuthScopeChainWitness),
{
    assert_unsat_at_depth(name, MAX_DEPTH, mutate);
}

fn assert_unsat_at_depth<F>(name: &str, depth: usize, mutate: F)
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
        "{name} unexpectedly satisfied (constraints={constraints})"
    );
}

fn refresh_edge(witness: &mut AuthScopeChainWitness, parent_index: usize) {
    let parent_credential = credential_commit_for_native(witness, parent_index);
    let parent_agent = witness.credentials[parent_index].subject_agent_commit;
    let child_agent = witness.credentials[parent_index + 1].subject_agent_commit;
    let parent_scope = scope_commit_native(&witness.credentials[parent_index].scope);
    let child_scope = scope_commit_native(&witness.credentials[parent_index + 1].scope);
    let edge = &mut witness.delegations[parent_index];
    edge.parent_credential_commit = parent_credential;
    edge.parent_agent_commit = parent_agent;
    edge.child_agent_commit = child_agent;
    edge.parent_scope_commit = parent_scope;
    edge.child_scope_commit = child_scope;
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
        let witness = valid_chain_with_depth(depth);
        let (root, terminal) = public_inputs_native(&witness);
        let (ok, constraints, instance_vars, witness_vars) = r1cs_report(
            AuthScopeChainCircuit::with_public_inputs(witness.clone(), root, terminal),
        );
        assert!(ok, "depth={depth} was unexpectedly unsatisfied");
        assert!(constraints > 0);
        assert_eq!(instance_vars, 3); // one constant one + two logical public inputs
        assert!(witness_vars > 0);
    }
}

#[test]
fn native_and_gadget_public_inputs_agree() {
    for depth in 1..=MAX_DEPTH {
        let witness = valid_chain_with_depth(depth);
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

// ---- Root Authorization Anchor and credential-chain failures -------------

#[test]
fn neg_root_opening_field_changed_with_old_public_commit() {
    assert_unsat("root opening field changed", |w| {
        w.root_subject_agent_commit = agent_commit("attacker-root");
    });
}

#[test]
fn neg_root_credential_parent_commitment_mismatch() {
    assert_unsat("root credential parent commitment mismatch", |w| {
        w.credentials[0].parent_credential_commit = Scalar::from(9001u64);
    });
}

#[test]
fn neg_root_credential_scope_differs_from_root_scope() {
    assert_unsat("root credential scope differs from root scope", |w| {
        w.credentials[0].scope.blinding = nonce("root-scope-mutated");
    });
}

#[test]
fn neg_first_delegation_parent_agent_mismatch() {
    assert_unsat("first delegation parent agent mismatch", |w| {
        w.delegations[0].parent_agent_commit = agent_commit("wrong-parent-agent");
    });
}

#[test]
fn neg_first_delegation_parent_scope_mismatch() {
    assert_unsat("first delegation parent scope mismatch", |w| {
        w.delegations[0].parent_scope_commit = nonce("wrong-parent-scope");
    });
}

#[test]
fn neg_intermediate_parent_commitment_mismatch() {
    assert_unsat("intermediate parent commitment mismatch", |w| {
        w.delegations[2].parent_credential_commit = nonce("wrong-parent-credential");
    });
}

#[test]
fn neg_bypass_one_delegation_edge() {
    assert_unsat("bypass one delegation edge", |w| {
        w.delegations[2].parent_credential_commit = credential_commit_for_native(w, 1);
    });
}

#[test]
fn neg_intermediate_child_agent_mismatch() {
    assert_unsat("intermediate child agent mismatch", |w| {
        w.delegations[2].child_agent_commit = agent_commit("wrong-child-agent");
    });
}

#[test]
fn neg_final_credential_commitment_mismatch() {
    assert_unsat("final credential commitment mismatch", |w| {
        w.credentials[4].credential_nonce = nonce("terminal-mutated");
    });
}

#[test]
fn neg_active_flags_are_not_contiguous() {
    assert_unsat("active flags are not contiguous", |w| {
        w.credentials[2].active = false;
        zero_credential(&mut w.credentials[2]);
    });
}

#[test]
fn neg_inactive_padding_has_nonzero_field() {
    assert_unsat_at_depth("inactive padding has nonzero field", 3, |w| {
        w.credentials[4].subject_agent_commit = Scalar::from(1u64);
    });
}

// ---- Four-dimensional Scope non-expansion failures -----------------------

#[test]
fn neg_child_adds_unauthorized_operation() {
    assert_unsat("child adds unauthorized operation", |w| {
        w.credentials[3].scope.op_bits[1] = true;
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_child_adds_unauthorized_target() {
    assert_unsat("child adds unauthorized target", |w| {
        w.credentials[3].scope.target_bits[1] = true;
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_child_adds_unauthorized_resource() {
    assert_unsat("child adds unauthorized resource", |w| {
        w.credentials[3].scope.resource_active[1] = true;
        w.credentials[3].scope.resource_ids[1] = nonce("unauthorized-resource");
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_child_adds_unauthorized_role() {
    assert_unsat("child adds unauthorized role", |w| {
        w.credentials[3].scope.role_bits[1] = true;
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_duplicate_active_resource_id() {
    assert_unsat("duplicate active resource id", |w| {
        w.credentials[3].scope.resource_active[1] = true;
        w.credentials[3].scope.resource_ids[1] = w.credentials[3].scope.resource_ids[0];
        refresh_edge(w, 3);
    });
}

// ---- DelegationState transition failures ---------------------------------

#[test]
fn neg_path_depth_does_not_increment() {
    assert_unsat("path depth does not increment", |w| {
        w.credentials[3].delegation_state.path_depth = Scalar::from(2u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_child_expands_max_depth() {
    assert_unsat("child expands max depth", |w| {
        w.credentials[3].delegation_state.max_depth = Scalar::from(5u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_remaining_depth_does_not_decrement() {
    assert_unsat("remaining depth does not decrement", |w| {
        w.credentials[3].delegation_state.remaining_depth = Scalar::from(0u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_remaining_depth_underflows_u64() {
    assert_unsat("remaining depth underflows u64", |w| {
        w.credentials[3].delegation_state.remaining_depth = over_u64();
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_path_depth_exceeds_max_depth() {
    assert_unsat("path depth exceeds max depth", |w| {
        w.credentials[3].delegation_state.path_depth = Scalar::from(5u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_child_expiry_exceeds_parent_expiry() {
    assert_unsat("child expiry exceeds parent expiry", |w| {
        w.credentials[3].delegation_state.expiry = Scalar::from(990u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_policy_version_is_changed() {
    assert_unsat("policy version is changed", |w| {
        w.credentials[3].delegation_state.policy_version = Scalar::from(2u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_child_cost_cap_increases() {
    assert_unsat("child cost cap increases", |w| {
        w.credentials[3].delegation_state.single_op_cost_cap = Scalar::from(81u64);
        refresh_edge(w, 3);
    });
}

#[test]
fn neg_delegation_state_field_exceeds_u64() {
    assert_unsat("delegation state field exceeds u64", |w| {
        w.credentials[3].delegation_state.expiry = over_u64();
        refresh_edge(w, 3);
    });
}

// ---- Real Groth16 setup/prove/verify and public-input binding -------------

#[test]
fn groth16_setup_prove_verify_and_public_input_binding() {
    let witness = valid_chain_with_depth(MAX_DEPTH);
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
