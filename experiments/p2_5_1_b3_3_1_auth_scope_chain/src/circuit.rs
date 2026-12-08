//! Arkworks R1CS gadget for `R_auth_core_v1` extended with B.3.3.3 O2 Request Binding.
//!
//! Scope: Root Authorization Anchor, fixed credential chain, four-dimensional
//! Scope non-expansion, DelegationState transition, Subtask / Assignment / Task
//! commitments, terminal Scope membership, requested-cost bounds, structured
//! Request Body opening, frozen O2 request/op digest recomputation, and
//! B.3.1.8 allocation-state / O2 edge-binding public anchors, and fixed-depth
//! ResourceEdgeMap leaf / Merkle / root-commitment binding. The circuit has
//! exactly seventeen logical public inputs.

use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_ff::Field;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::R1CSVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use agent_iam_zkp_ac1::ac1_relation::{DOMAIN_OPERATION, DOMAIN_REQUEST};
use p2_5_1_b3_groth16_spike::circuit::{
    add_u64_var, enforce_positive_u64_var, enforce_u64_range_for_var, poseidon_hash_var,
    sub_u64_var, DOMAIN_O2_REQUEST_EDGE_BINDING, O2_REQUEST_EDGE_BINDING_SCHEMA,
};
use p2_5_1_b3_groth16_spike::native::{domain_fr, poseidon_parameters};

use crate::native::{
    public_inputs_native, AuthScopeChainWitness, Credential, DelegationState, PublicInputs, Scalar,
    Scope, DOMAIN_AGENT_CREDENTIAL, DOMAIN_ASSIGNMENT, DOMAIN_DELEGATION_STATE, DOMAIN_OP_SET,
    DOMAIN_REQUEST_BODY, DOMAIN_ROLE_SET, DOMAIN_ROOT_AUTHORIZATION_COMMIT, DOMAIN_SCOPE,
    DOMAIN_SET_FINAL, DOMAIN_SET_INIT, DOMAIN_SET_STEP, DOMAIN_SUBTASK, DOMAIN_TARGET_SET,
    DOMAIN_TASK, D_RESOURCE_EDGE_LEAF, D_RESOURCE_EDGE_MERKLE_NODE, D_RESOURCE_EDGE_ROOT_COMMIT,
    MAX_CREDENTIALS, MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY, OP_UNIVERSE, REQUEST_BODY_SCHEMA,
    RESOURCE_EDGE_LEAF_SCHEMA, RESOURCE_EDGE_MERKLE_SCHEMA, RESOURCE_EDGE_ROOT_SCHEMA,
    RESOURCE_EDGE_TREE_DEPTH, ROLE_UNIVERSE, SCHEMA, TARGET_UNIVERSE,
};

struct ScopeVar {
    op_bits: Vec<Boolean<Scalar>>,
    target_bits: Vec<Boolean<Scalar>>,
    role_bits: Vec<Boolean<Scalar>>,
    resource_active: Vec<Boolean<Scalar>>,
    resource_ids: Vec<FpVar<Scalar>>,
    blinding: FpVar<Scalar>,
}

impl ScopeVar {
    fn alloc(cs: ConstraintSystemRef<Scalar>, scope: &Scope) -> Result<Self, SynthesisError> {
        let mut op_bits = Vec::with_capacity(OP_UNIVERSE);
        for bit in scope.op_bits {
            op_bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
        }
        let mut target_bits = Vec::with_capacity(TARGET_UNIVERSE);
        for bit in scope.target_bits {
            target_bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
        }
        let mut role_bits = Vec::with_capacity(ROLE_UNIVERSE);
        for bit in scope.role_bits {
            role_bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
        }
        let mut resource_active = Vec::with_capacity(MAX_RESOURCE_SET_CAPACITY);
        for active in scope.resource_active {
            resource_active.push(Boolean::new_witness(cs.clone(), || Ok(active))?);
        }
        let mut resource_ids = Vec::with_capacity(MAX_RESOURCE_SET_CAPACITY);
        for value in scope.resource_ids {
            resource_ids.push(FpVar::new_witness(cs.clone(), || Ok(value))?);
        }
        let blinding = FpVar::new_witness(cs.clone(), || Ok(scope.blinding))?;
        Ok(Self {
            op_bits,
            target_bits,
            role_bits,
            resource_active,
            resource_ids,
            blinding,
        })
    }

    fn mask_var(bits: &[Boolean<Scalar>]) -> FpVar<Scalar> {
        let mut mask = FpVar::constant(Scalar::from(0u64));
        for (i, bit) in bits.iter().enumerate() {
            mask += FpVar::from(bit.clone()) * FpVar::constant(Scalar::from(1u64 << i));
        }
        mask
    }

    fn commit(
        &self,
        cs: ConstraintSystemRef<Scalar>,
        params: &PoseidonConfig<Scalar>,
    ) -> Result<FpVar<Scalar>, SynthesisError> {
        let op_set_commit = poseidon_hash_var(
            cs.clone(),
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_OP_SET)),
                FpVar::constant(Scalar::from(SCHEMA)),
                Self::mask_var(&self.op_bits),
            ],
        )?;
        let target_set_commit = poseidon_hash_var(
            cs.clone(),
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_TARGET_SET)),
                FpVar::constant(Scalar::from(SCHEMA)),
                Self::mask_var(&self.target_bits),
            ],
        )?;
        let role_set_commit = poseidon_hash_var(
            cs.clone(),
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_ROLE_SET)),
                FpVar::constant(Scalar::from(SCHEMA)),
                Self::mask_var(&self.role_bits),
            ],
        )?;

        let mut acc = poseidon_hash_var(
            cs.clone(),
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_SET_INIT)),
                FpVar::constant(Scalar::from(SCHEMA)),
                FpVar::constant(Scalar::from(MAX_RESOURCE_SET_CAPACITY as u64)),
            ],
        )?;
        let mut count = FpVar::constant(Scalar::from(0u64));
        for i in 0..MAX_RESOURCE_SET_CAPACITY {
            let active = FpVar::from(self.resource_active[i].clone());
            count += active.clone();
            acc = poseidon_hash_var(
                cs.clone(),
                params,
                &[
                    FpVar::constant(domain_fr(DOMAIN_SET_STEP)),
                    acc,
                    active,
                    self.resource_ids[i].clone(),
                ],
            )?;
        }
        let resource_set_commit = poseidon_hash_var(
            cs.clone(),
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_SET_FINAL)),
                acc,
                count,
                FpVar::constant(Scalar::from(MAX_RESOURCE_SET_CAPACITY as u64)),
            ],
        )?;

        poseidon_hash_var(
            cs,
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_SCOPE)),
                FpVar::constant(Scalar::from(SCHEMA)),
                op_set_commit,
                target_set_commit,
                resource_set_commit,
                role_set_commit,
                self.blinding.clone(),
            ],
        )
    }

    fn enforce_well_formed(&self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let one = FpVar::constant(Scalar::from(1u64));
        let zero = FpVar::constant(Scalar::from(0u64));
        for i in 0..MAX_RESOURCE_SET_CAPACITY {
            let active = FpVar::from(self.resource_active[i].clone());
            let value = self.resource_ids[i].clone();

            // Inactive padding must have value zero.
            ((one.clone() - active.clone()) * value.clone()).enforce_equal(&zero)?;

            // Active resource must be a nonzero Fr and must bind that non-zero
            // check to the same value witness used by the commitment.
            let inverse = FpVar::new_witness(cs.clone(), || {
                Ok(value
                    .value()
                    .unwrap_or_else(|_| Scalar::from(0u64))
                    .inverse()
                    .unwrap_or_else(|| Scalar::from(0u64)))
            })?;
            let is_nonzero = value.clone() * inverse;
            (is_nonzero.clone() * (one.clone() - is_nonzero.clone())).enforce_equal(&zero)?;
            (active.clone() * (one.clone() - is_nonzero)).enforce_equal(&zero)?;
        }

        // Active resource IDs must be unique inside one Scope.
        for i in 0..MAX_RESOURCE_SET_CAPACITY {
            for j in (i + 1)..MAX_RESOURCE_SET_CAPACITY {
                let eq = field_eq_var(
                    cs.clone(),
                    self.resource_ids[i].clone(),
                    self.resource_ids[j].clone(),
                )?;
                let both = FpVar::from(self.resource_active[i].clone())
                    * FpVar::from(self.resource_active[j].clone());
                (both * eq).enforce_equal(&zero)?;
            }
        }
        Ok(())
    }

    fn enforce_subset_gated(
        &self,
        parent: &ScopeVar,
        active: &Boolean<Scalar>,
        cs: ConstraintSystemRef<Scalar>,
    ) -> Result<(), SynthesisError> {
        let one = FpVar::constant(Scalar::from(1u64));
        let zero = FpVar::constant(Scalar::from(0u64));
        let active_var = FpVar::from(active.clone());

        for i in 0..self.op_bits.len() {
            (active_var.clone()
                * FpVar::from(self.op_bits[i].clone())
                * (one.clone() - FpVar::from(parent.op_bits[i].clone())))
            .enforce_equal(&zero)?;
        }
        for i in 0..self.target_bits.len() {
            (active_var.clone()
                * FpVar::from(self.target_bits[i].clone())
                * (one.clone() - FpVar::from(parent.target_bits[i].clone())))
            .enforce_equal(&zero)?;
        }
        for i in 0..self.role_bits.len() {
            (active_var.clone()
                * FpVar::from(self.role_bits[i].clone())
                * (one.clone() - FpVar::from(parent.role_bits[i].clone())))
            .enforce_equal(&zero)?;
        }

        for j in 0..MAX_RESOURCE_SET_CAPACITY {
            let child_present = active_var.clone() * FpVar::from(self.resource_active[j].clone());
            let mut sum = FpVar::constant(Scalar::from(0u64));
            for k in 0..MAX_RESOURCE_SET_CAPACITY {
                let eq = field_eq_var(
                    cs.clone(),
                    self.resource_ids[j].clone(),
                    parent.resource_ids[k].clone(),
                )?;
                sum += FpVar::from(parent.resource_active[k].clone()) * eq;
            }
            let sum_inverse = FpVar::new_witness(cs.clone(), || {
                Ok(sum
                    .value()
                    .unwrap_or_else(|_| Scalar::from(0u64))
                    .inverse()
                    .unwrap_or_else(|| Scalar::from(0u64)))
            })?;
            let sum_nonzero = sum.clone() * sum_inverse;
            (sum.clone() * (one.clone() - sum_nonzero.clone())).enforce_equal(&zero)?;
            (child_present * (one.clone() - sum_nonzero)).enforce_equal(&zero)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct StateVar {
    path_depth: FpVar<Scalar>,
    remaining_depth: FpVar<Scalar>,
    max_depth: FpVar<Scalar>,
    expiry: FpVar<Scalar>,
    policy_version: FpVar<Scalar>,
    single_op_cost_cap: FpVar<Scalar>,
}

impl StateVar {
    fn alloc(
        cs: ConstraintSystemRef<Scalar>,
        state: &DelegationState,
    ) -> Result<Self, SynthesisError> {
        let path_depth = FpVar::new_witness(cs.clone(), || Ok(state.path_depth))?;
        let remaining_depth = FpVar::new_witness(cs.clone(), || Ok(state.remaining_depth))?;
        let max_depth = FpVar::new_witness(cs.clone(), || Ok(state.max_depth))?;
        let expiry = FpVar::new_witness(cs.clone(), || Ok(state.expiry))?;
        let policy_version = FpVar::new_witness(cs.clone(), || Ok(state.policy_version))?;
        let single_op_cost_cap = FpVar::new_witness(cs.clone(), || Ok(state.single_op_cost_cap))?;

        for value in [
            &path_depth,
            &remaining_depth,
            &max_depth,
            &expiry,
            &policy_version,
            &single_op_cost_cap,
        ] {
            let _ = enforce_u64_range_for_var(cs.clone(), value.clone(), None)?;
        }

        Ok(Self {
            path_depth,
            remaining_depth,
            max_depth,
            expiry,
            policy_version,
            single_op_cost_cap,
        })
    }

    fn commit(
        &self,
        cs: ConstraintSystemRef<Scalar>,
        params: &PoseidonConfig<Scalar>,
    ) -> Result<FpVar<Scalar>, SynthesisError> {
        poseidon_hash_var(
            cs,
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_DELEGATION_STATE)),
                FpVar::constant(Scalar::from(SCHEMA)),
                self.path_depth.clone(),
                self.remaining_depth.clone(),
                self.max_depth.clone(),
                self.expiry.clone(),
                self.policy_version.clone(),
                self.single_op_cost_cap.clone(),
            ],
        )
    }
}

struct CredentialVar {
    subject_agent_commit: FpVar<Scalar>,
    parent_credential_commit: FpVar<Scalar>,
    scope: ScopeVar,
    state: StateVar,
    issuer_commitment: FpVar<Scalar>,
    issuer_epoch: FpVar<Scalar>,
    credential_nonce: FpVar<Scalar>,
    active: Boolean<Scalar>,
}

impl CredentialVar {
    fn alloc(
        cs: ConstraintSystemRef<Scalar>,
        credential: &Credential,
    ) -> Result<Self, SynthesisError> {
        let subject_agent_commit =
            FpVar::new_witness(cs.clone(), || Ok(credential.subject_agent_commit))?;
        let parent_credential_commit =
            FpVar::new_witness(cs.clone(), || Ok(credential.parent_credential_commit))?;
        let scope = ScopeVar::alloc(cs.clone(), &credential.scope)?;
        let state = StateVar::alloc(cs.clone(), &credential.delegation_state)?;
        let issuer_commitment =
            FpVar::new_witness(cs.clone(), || Ok(credential.issuer_commitment))?;
        let issuer_epoch =
            FpVar::new_witness(cs.clone(), || Ok(Scalar::from(credential.issuer_epoch)))?;
        let credential_nonce = FpVar::new_witness(cs.clone(), || Ok(credential.credential_nonce))?;
        let active = Boolean::new_witness(cs.clone(), || Ok(credential.active))?;
        let _ = enforce_u64_range_for_var(cs.clone(), issuer_epoch.clone(), None)?;
        Ok(Self {
            subject_agent_commit,
            parent_credential_commit,
            scope,
            state,
            issuer_commitment,
            issuer_epoch,
            credential_nonce,
            active,
        })
    }

    fn commit(
        &self,
        cs: ConstraintSystemRef<Scalar>,
        params: &PoseidonConfig<Scalar>,
        scope_commit: &FpVar<Scalar>,
        state_commit: &FpVar<Scalar>,
    ) -> Result<FpVar<Scalar>, SynthesisError> {
        poseidon_hash_var(
            cs,
            params,
            &[
                FpVar::constant(domain_fr(DOMAIN_AGENT_CREDENTIAL)),
                FpVar::constant(Scalar::from(SCHEMA)),
                self.subject_agent_commit.clone(),
                self.parent_credential_commit.clone(),
                scope_commit.clone(),
                state_commit.clone(),
                self.issuer_commitment.clone(),
                self.issuer_epoch.clone(),
                self.credential_nonce.clone(),
            ],
        )
    }
}

#[derive(Clone, Debug)]
pub struct AuthScopeChainCircuit {
    pub witness: AuthScopeChainWitness,
    pub expected_root_authorization_commit: Scalar,
    pub expected_terminal_credential_commitment: Scalar,
    pub expected_root_task_commit: Scalar,
    pub expected_subtask_commit: Scalar,
    pub expected_assignment_commit: Scalar,
    pub expected_task_commit: Scalar,
    pub expected_parent_agent_commit: Scalar,
    pub expected_o2_request_commit: Scalar,
    pub expected_o2_policy_version: Scalar,
    pub expected_o2_op_digest: Scalar,
    pub expected_allocation_state_commit: Scalar,
    pub expected_o2_edge_binding_commit: Scalar,
    pub expected_resource_edge_root_commit: Scalar,
    // A-min exposures (logical public inputs 14..17), appended after the
    // original thirteen inputs without reordering any of them.
    pub expected_terminal_arguments_commit: Scalar,
    pub expected_terminal_requested_cost: Scalar,
    pub expected_terminal_exec_agent_commit: Scalar,
    pub expected_terminal_resource_commit: Scalar,
}

impl AuthScopeChainCircuit {
    pub fn new(witness: AuthScopeChainWitness) -> Self {
        let pi = public_inputs_native(&witness);
        Self::with_public_inputs_struct(witness, pi)
    }

    pub fn with_public_inputs_struct(witness: AuthScopeChainWitness, pi: PublicInputs) -> Self {
        Self {
            witness,
            expected_root_authorization_commit: pi.root_authorization_commit,
            expected_terminal_credential_commitment: pi.terminal_credential_commitment,
            expected_root_task_commit: pi.root_task_commit,
            expected_subtask_commit: pi.subtask_commit,
            expected_assignment_commit: pi.assignment_commit,
            expected_task_commit: pi.task_commit,
            expected_parent_agent_commit: pi.parent_agent_commit,
            expected_o2_request_commit: pi.o2_request_commit,
            expected_o2_policy_version: pi.o2_policy_version,
            expected_o2_op_digest: pi.o2_op_digest,
            expected_allocation_state_commit: pi.allocation_state_commit,
            expected_o2_edge_binding_commit: pi.o2_edge_binding_commit,
            expected_resource_edge_root_commit: pi.resource_edge_root_commit,
            expected_terminal_arguments_commit: pi.terminal_arguments_commit,
            expected_terminal_requested_cost: pi.terminal_requested_cost,
            expected_terminal_exec_agent_commit: pi.terminal_exec_agent_commit,
            expected_terminal_resource_commit: pi.terminal_resource_commit,
        }
    }

    // Positional constructor kept explicit for interop with existing harnesses;
    // prefer `with_public_inputs_struct` in new code.
    #[allow(clippy::too_many_arguments)]
    pub fn with_public_inputs(
        witness: AuthScopeChainWitness,
        expected_root_authorization_commit: Scalar,
        expected_terminal_credential_commitment: Scalar,
        expected_root_task_commit: Scalar,
        expected_subtask_commit: Scalar,
        expected_assignment_commit: Scalar,
        expected_task_commit: Scalar,
        expected_parent_agent_commit: Scalar,
        expected_o2_request_commit: Scalar,
        expected_o2_policy_version: Scalar,
        expected_o2_op_digest: Scalar,
        expected_allocation_state_commit: Scalar,
        expected_o2_edge_binding_commit: Scalar,
        expected_resource_edge_root_commit: Scalar,
    ) -> Self {
        // A-min: public values equal the frozen Request Body fields, so the
        // positional constructor derives them from the same witness.
        let terminal_arguments_commit = witness.request.arguments_commit;
        let terminal_requested_cost = witness.request.requested_cost;
        let terminal_exec_agent_commit = witness.request.exec_agent_commit;
        let terminal_resource_commit = witness.request.resource_commit;
        Self {
            witness,
            expected_root_authorization_commit,
            expected_terminal_credential_commitment,
            expected_root_task_commit,
            expected_subtask_commit,
            expected_assignment_commit,
            expected_task_commit,
            expected_parent_agent_commit,
            expected_o2_request_commit,
            expected_o2_policy_version,
            expected_o2_op_digest,
            expected_allocation_state_commit,
            expected_o2_edge_binding_commit,
            expected_resource_edge_root_commit,
            expected_terminal_arguments_commit: terminal_arguments_commit,
            expected_terminal_requested_cost: terminal_requested_cost,
            expected_terminal_exec_agent_commit: terminal_exec_agent_commit,
            expected_terminal_resource_commit: terminal_resource_commit,
        }
    }
}

fn field_eq_var(
    cs: ConstraintSystemRef<Scalar>,
    a: FpVar<Scalar>,
    b: FpVar<Scalar>,
) -> Result<FpVar<Scalar>, SynthesisError> {
    let one = FpVar::constant(Scalar::from(1u64));
    let zero = FpVar::constant(Scalar::from(0u64));
    let diff = a - b;
    let inverse = FpVar::new_witness(cs.clone(), || {
        Ok(diff
            .value()
            .unwrap_or_else(|_| Scalar::from(0u64))
            .inverse()
            .unwrap_or_else(|| Scalar::from(0u64)))
    })?;
    let eq = one - diff.clone() * inverse;
    (diff * eq.clone()).enforce_equal(&zero)?;
    Ok(eq)
}

fn enforce_equal_gated(
    _cs: ConstraintSystemRef<Scalar>,
    active: &Boolean<Scalar>,
    a: FpVar<Scalar>,
    b: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    let zero = FpVar::constant(Scalar::from(0u64));
    (FpVar::from(active.clone()) * (a - b)).enforce_equal(&zero)?;
    Ok(())
}

fn enforce_zero_when_inactive(
    _cs: ConstraintSystemRef<Scalar>,
    active: &Boolean<Scalar>,
    value: FpVar<Scalar>,
) -> Result<(), SynthesisError> {
    let one = FpVar::constant(Scalar::from(1u64));
    let zero = FpVar::constant(Scalar::from(0u64));
    ((one - FpVar::from(active.clone())) * value).enforce_equal(&zero)?;
    Ok(())
}

fn enforce_state_transition(
    cs: ConstraintSystemRef<Scalar>,
    active: &Boolean<Scalar>,
    parent: &StateVar,
    child: &StateVar,
) -> Result<(), SynthesisError> {
    let one = FpVar::constant(Scalar::from(1u64));
    let zero = FpVar::constant(Scalar::from(0u64));

    let path_child_calc = add_u64_var(
        cs.clone(),
        parent.path_depth.clone(),
        one.clone(),
        None,
        None,
    )?;
    enforce_equal_gated(
        cs.clone(),
        active,
        path_child_calc,
        child.path_depth.clone(),
    )?;

    let remaining_parent_calc = add_u64_var(
        cs.clone(),
        child.remaining_depth.clone(),
        one.clone(),
        None,
        None,
    )?;
    enforce_equal_gated(
        cs.clone(),
        active,
        remaining_parent_calc,
        parent.remaining_depth.clone(),
    )?;

    enforce_equal_gated(
        cs.clone(),
        active,
        parent.max_depth.clone(),
        child.max_depth.clone(),
    )?;

    let _ = sub_u64_var(
        cs.clone(),
        child.max_depth.clone(),
        child.path_depth.clone(),
        None,
        None,
    )?;
    let _ = sub_u64_var(
        cs.clone(),
        parent.expiry.clone(),
        child.expiry.clone(),
        None,
        None,
    )?;
    let _ = sub_u64_var(
        cs.clone(),
        parent.single_op_cost_cap.clone(),
        child.single_op_cost_cap.clone(),
        None,
        None,
    )?;

    enforce_equal_gated(
        cs.clone(),
        active,
        parent.policy_version.clone(),
        child.policy_version.clone(),
    )?;
    (FpVar::from(active.clone()) * (child.policy_version.clone() - one)).enforce_equal(&zero)?;
    Ok(())
}

impl ConstraintSynthesizer<Scalar> for AuthScopeChainCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();
        let one = FpVar::constant(Scalar::from(1u64));
        let zero = FpVar::constant(Scalar::from(0u64));

        let expected_root =
            FpVar::new_input(cs.clone(), || Ok(self.expected_root_authorization_commit))?;
        let expected_terminal = FpVar::new_input(cs.clone(), || {
            Ok(self.expected_terminal_credential_commitment)
        })?;
        let expected_root_task =
            FpVar::new_input(cs.clone(), || Ok(self.expected_root_task_commit))?;
        let expected_subtask = FpVar::new_input(cs.clone(), || Ok(self.expected_subtask_commit))?;
        let expected_assignment =
            FpVar::new_input(cs.clone(), || Ok(self.expected_assignment_commit))?;
        let expected_task = FpVar::new_input(cs.clone(), || Ok(self.expected_task_commit))?;
        let expected_parent_agent =
            FpVar::new_input(cs.clone(), || Ok(self.expected_parent_agent_commit))?;
        let expected_o2_request_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_o2_request_commit))?;
        let expected_o2_policy_version =
            FpVar::new_input(cs.clone(), || Ok(self.expected_o2_policy_version))?;
        let expected_o2_op_digest =
            FpVar::new_input(cs.clone(), || Ok(self.expected_o2_op_digest))?;
        let expected_allocation_state_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_allocation_state_commit))?;
        let expected_o2_edge_binding_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_o2_edge_binding_commit))?;
        let expected_resource_edge_root_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_resource_edge_root_commit))?;

        // ---- Root Authorization Anchor opening -----------------------------
        let root_subject =
            FpVar::new_witness(cs.clone(), || Ok(self.witness.root_subject_agent_commit))?;
        let root_scope = ScopeVar::alloc(cs.clone(), &self.witness.root_scope)?;
        root_scope.enforce_well_formed(cs.clone())?;
        let root_state = StateVar::alloc(cs.clone(), &self.witness.root_delegation_state)?;
        let root_issuer =
            FpVar::new_witness(cs.clone(), || Ok(self.witness.root_issuer_commitment))?;
        let root_epoch =
            FpVar::new_witness(cs.clone(), || Ok(Scalar::from(self.witness.root_epoch)))?;
        let root_nonce = FpVar::new_witness(cs.clone(), || Ok(self.witness.root_nonce))?;
        let _ = enforce_u64_range_for_var(cs.clone(), root_epoch.clone(), None)?;

        let root_scope_commit = root_scope.commit(cs.clone(), &params)?;
        let root_state_commit = root_state.commit(cs.clone(), &params)?;
        let root_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_ROOT_AUTHORIZATION_COMMIT)),
                FpVar::constant(Scalar::from(SCHEMA)),
                root_subject.clone(),
                root_scope_commit.clone(),
                root_state_commit.clone(),
                root_issuer.clone(),
                root_epoch.clone(),
                root_nonce.clone(),
            ],
        )?;
        root_commit_calc.enforce_equal(&expected_root)?;

        // Root state numeric constraints.
        root_state.path_depth.enforce_equal(&zero)?;
        root_state.policy_version.enforce_equal(&one)?;
        enforce_positive_u64_var(cs.clone(), root_state.max_depth.clone())?;
        let _ = sub_u64_var(
            cs.clone(),
            FpVar::constant(Scalar::from(MAX_DEPTH as u64)),
            root_state.max_depth.clone(),
            None,
            None,
        )?;
        root_state
            .remaining_depth
            .enforce_equal(&root_state.max_depth)?;

        // ---- Credential chain ----------------------------------------------
        let mut cred_vars = Vec::with_capacity(MAX_CREDENTIALS);
        let mut scope_commits = Vec::with_capacity(MAX_CREDENTIALS);
        let mut state_commits = Vec::with_capacity(MAX_CREDENTIALS);
        let mut cred_commits = Vec::with_capacity(MAX_CREDENTIALS);

        for credential in &self.witness.credentials {
            let var = CredentialVar::alloc(cs.clone(), credential)?;
            var.scope.enforce_well_formed(cs.clone())?;
            let scope_commit = var.scope.commit(cs.clone(), &params)?;
            let state_commit = var.state.commit(cs.clone(), &params)?;
            let credential_commit =
                var.commit(cs.clone(), &params, &scope_commit, &state_commit)?;
            cred_vars.push(var);
            scope_commits.push(scope_commit);
            state_commits.push(state_commit);
            cred_commits.push(credential_commit);
        }

        // Root credential must use the same root opening and the same root scope.
        let root_cred = &cred_vars[0];
        root_cred
            .subject_agent_commit
            .enforce_equal(&root_subject)?;
        root_cred.issuer_commitment.enforce_equal(&root_issuer)?;
        root_cred.issuer_epoch.enforce_equal(&root_epoch)?;
        root_cred.credential_nonce.enforce_equal(&root_nonce)?;
        root_cred
            .parent_credential_commit
            .enforce_equal(&root_commit_calc)?;
        scope_commits[0].enforce_equal(&root_scope_commit)?;
        state_commits[0].enforce_equal(&root_state_commit)?;
        root_cred.scope.op_bits[0].enforce_equal(&root_scope.op_bits[0])?;
        root_cred.scope.op_bits[1].enforce_equal(&root_scope.op_bits[1])?;
        for i in 0..TARGET_UNIVERSE {
            root_cred.scope.target_bits[i].enforce_equal(&root_scope.target_bits[i])?;
        }
        for i in 0..ROLE_UNIVERSE {
            root_cred.scope.role_bits[i].enforce_equal(&root_scope.role_bits[i])?;
        }
        for i in 0..MAX_RESOURCE_SET_CAPACITY {
            root_cred.scope.resource_active[i].enforce_equal(&root_scope.resource_active[i])?;
            root_cred.scope.resource_ids[i].enforce_equal(&root_scope.resource_ids[i])?;
        }
        root_cred
            .scope
            .blinding
            .enforce_equal(&root_scope.blinding)?;
        root_cred
            .state
            .path_depth
            .enforce_equal(&root_state.path_depth)?;
        root_cred
            .state
            .remaining_depth
            .enforce_equal(&root_state.remaining_depth)?;
        root_cred
            .state
            .max_depth
            .enforce_equal(&root_state.max_depth)?;
        root_cred.state.expiry.enforce_equal(&root_state.expiry)?;
        root_cred
            .state
            .policy_version
            .enforce_equal(&root_state.policy_version)?;
        root_cred
            .state
            .single_op_cost_cap
            .enforce_equal(&root_state.single_op_cost_cap)?;

        // Root credential is the fixed chain start, followed by at least one
        // delegation and a contiguous active prefix.
        cred_vars[0]
            .active
            .enforce_equal(&Boolean::constant(true))?;
        cred_vars[1]
            .active
            .enforce_equal(&Boolean::constant(true))?;
        for i in 2..MAX_CREDENTIALS {
            let prev_active = FpVar::from(cred_vars[i - 1].active.clone());
            (FpVar::from(cred_vars[i].active.clone()) * (one.clone() - prev_active))
                .enforce_equal(&zero)?;
        }

        for cred in cred_vars.iter().skip(2) {
            let active = &cred.active;
            enforce_zero_when_inactive(cs.clone(), active, cred.subject_agent_commit.clone())?;
            enforce_zero_when_inactive(cs.clone(), active, cred.parent_credential_commit.clone())?;
            enforce_zero_when_inactive(cs.clone(), active, cred.issuer_commitment.clone())?;
            enforce_zero_when_inactive(cs.clone(), active, cred.issuer_epoch.clone())?;
            enforce_zero_when_inactive(cs.clone(), active, cred.credential_nonce.clone())?;
            enforce_zero_when_inactive(cs.clone(), active, cred.scope.blinding.clone())?;
            for bit in &cred.scope.op_bits {
                enforce_zero_when_inactive(cs.clone(), active, FpVar::from(bit.clone()))?;
            }
            for bit in &cred.scope.target_bits {
                enforce_zero_when_inactive(cs.clone(), active, FpVar::from(bit.clone()))?;
            }
            for bit in &cred.scope.role_bits {
                enforce_zero_when_inactive(cs.clone(), active, FpVar::from(bit.clone()))?;
            }
            for j in 0..MAX_RESOURCE_SET_CAPACITY {
                enforce_zero_when_inactive(
                    cs.clone(),
                    active,
                    FpVar::from(cred.scope.resource_active[j].clone()),
                )?;
                enforce_zero_when_inactive(cs.clone(), active, cred.scope.resource_ids[j].clone())?;
            }
            for value in [
                &cred.state.path_depth,
                &cred.state.remaining_depth,
                &cred.state.max_depth,
                &cred.state.expiry,
                &cred.state.policy_version,
                &cred.state.single_op_cost_cap,
            ] {
                enforce_zero_when_inactive(cs.clone(), active, value.clone())?;
            }
        }

        // Per-edge chain, scope and DelegationState constraints.
        for i in 1..MAX_CREDENTIALS {
            let active = &cred_vars[i].active;
            let edge = &self.witness.delegations[i - 1];

            let parent_credential_commit =
                FpVar::new_witness(cs.clone(), || Ok(edge.parent_credential_commit))?;
            let parent_agent_commit =
                FpVar::new_witness(cs.clone(), || Ok(edge.parent_agent_commit))?;
            let child_agent_commit =
                FpVar::new_witness(cs.clone(), || Ok(edge.child_agent_commit))?;
            let parent_scope_commit =
                FpVar::new_witness(cs.clone(), || Ok(edge.parent_scope_commit))?;
            let child_scope_commit =
                FpVar::new_witness(cs.clone(), || Ok(edge.child_scope_commit))?;

            // Independent check 1: the parent field absorbed into the child
            // Credential commitment must name the previous Credential.
            enforce_equal_gated(
                cs.clone(),
                active,
                cred_vars[i].parent_credential_commit.clone(),
                cred_commits[i - 1].clone(),
            )?;
            // Independent check 2: the DelegationEdge parent commitment must
            // also name the previous Credential. This is not the same witness.
            enforce_equal_gated(
                cs.clone(),
                active,
                parent_credential_commit,
                cred_commits[i - 1].clone(),
            )?;
            enforce_equal_gated(
                cs.clone(),
                active,
                parent_agent_commit,
                cred_vars[i - 1].subject_agent_commit.clone(),
            )?;
            enforce_equal_gated(
                cs.clone(),
                active,
                child_agent_commit,
                cred_vars[i].subject_agent_commit.clone(),
            )?;
            enforce_equal_gated(
                cs.clone(),
                active,
                parent_scope_commit,
                scope_commits[i - 1].clone(),
            )?;
            enforce_equal_gated(
                cs.clone(),
                active,
                child_scope_commit,
                scope_commits[i].clone(),
            )?;

            cred_vars[i]
                .scope
                .enforce_subset_gated(&cred_vars[i - 1].scope, active, cs.clone())?;
            enforce_state_transition(
                cs.clone(),
                active,
                &cred_vars[i - 1].state,
                &cred_vars[i].state,
            )?;
        }

        // ---- Terminal credential selection --------------------------------
        // The terminal Credential is the last active credential. The same
        // selector derives child commit, exec agent, direct parent agent,
        // cost cap and the Scope variables used by Task checks.
        let mut selected = FpVar::constant(Scalar::from(0u64));
        let mut selected_exec_agent = FpVar::constant(Scalar::from(0u64));
        let mut selected_parent_agent = FpVar::constant(Scalar::from(0u64));
        let mut selected_cap = FpVar::constant(Scalar::from(0u64));
        let mut selected_op_bits = vec![FpVar::constant(Scalar::from(0u64)); OP_UNIVERSE];
        let mut selected_target_bits = vec![FpVar::constant(Scalar::from(0u64)); TARGET_UNIVERSE];
        let mut selected_role_bits = vec![FpVar::constant(Scalar::from(0u64)); ROLE_UNIVERSE];
        let mut selected_resource_active =
            vec![FpVar::constant(Scalar::from(0u64)); MAX_RESOURCE_SET_CAPACITY];
        let mut selected_resource_ids =
            vec![FpVar::constant(Scalar::from(0u64)); MAX_RESOURCE_SET_CAPACITY];

        for i in 0..MAX_CREDENTIALS {
            let selector = if i + 1 < MAX_CREDENTIALS {
                FpVar::from(cred_vars[i].active.clone())
                    * (one.clone() - FpVar::from(cred_vars[i + 1].active.clone()))
            } else {
                FpVar::from(cred_vars[i].active.clone())
            };
            selected += selector.clone() * cred_commits[i].clone();
            selected_exec_agent += selector.clone() * cred_vars[i].subject_agent_commit.clone();
            let parent_agent_term = if i == 0 {
                FpVar::constant(Scalar::from(0u64))
            } else {
                cred_vars[i - 1].subject_agent_commit.clone()
            };
            selected_parent_agent += selector.clone() * parent_agent_term;
            selected_cap += selector.clone() * cred_vars[i].state.single_op_cost_cap.clone();
            for (j, selected) in selected_op_bits.iter_mut().enumerate() {
                *selected += selector.clone() * FpVar::from(cred_vars[i].scope.op_bits[j].clone());
            }
            for (j, selected) in selected_target_bits.iter_mut().enumerate() {
                *selected +=
                    selector.clone() * FpVar::from(cred_vars[i].scope.target_bits[j].clone());
            }
            for (j, selected) in selected_role_bits.iter_mut().enumerate() {
                *selected +=
                    selector.clone() * FpVar::from(cred_vars[i].scope.role_bits[j].clone());
            }
            for j in 0..MAX_RESOURCE_SET_CAPACITY {
                selected_resource_active[j] +=
                    selector.clone() * FpVar::from(cred_vars[i].scope.resource_active[j].clone());
                selected_resource_ids[j] +=
                    selector.clone() * cred_vars[i].scope.resource_ids[j].clone();
            }
        }
        selected.enforce_equal(&expected_terminal)?;
        selected_parent_agent.enforce_equal(&expected_parent_agent)?;

        // ---- Task / Assignment witness fields ------------------------------
        let task = &self.witness.task;
        let root_task = FpVar::new_witness(cs.clone(), || Ok(task.root_task_commit))?;
        root_task.enforce_equal(&expected_root_task)?;
        let subtask_index = FpVar::new_witness(cs.clone(), || Ok(task.subtask_index))?;
        let _ = enforce_u64_range_for_var(cs.clone(), subtask_index.clone(), None)?;
        let op = FpVar::new_witness(cs.clone(), || Ok(task.op))?;
        let target = FpVar::new_witness(cs.clone(), || Ok(task.target))?;
        let resource_commit = FpVar::new_witness(cs.clone(), || Ok(task.resource_commit))?;
        let role_id = FpVar::new_witness(cs.clone(), || Ok(task.role_id))?;
        let arguments_commit = FpVar::new_witness(cs.clone(), || Ok(task.arguments_commit))?;
        let requested_cost = FpVar::new_witness(cs.clone(), || Ok(task.requested_cost))?;
        let _ = enforce_u64_range_for_var(cs.clone(), requested_cost.clone(), None)?;
        let assignment_nonce = FpVar::new_witness(cs.clone(), || Ok(task.assignment_nonce))?;
        let task_nonce = FpVar::new_witness(cs.clone(), || Ok(task.task_nonce))?;

        // op ∈ {1,2}: op = 1 + op_bit.
        let op_bit = Boolean::new_witness(cs.clone(), || Ok(task.op == Scalar::from(2u64)))?;
        (op.clone() - (one.clone() + FpVar::from(op_bit.clone()))).enforce_equal(&zero)?;

        // target ∈ {1,2,3}: target = 1 + b0 + 2*b1 and b0*b1 = 0.
        let target_bit0 =
            Boolean::new_witness(cs.clone(), || Ok(task.target == Scalar::from(2u64)))?;
        let target_bit1 =
            Boolean::new_witness(cs.clone(), || Ok(task.target == Scalar::from(3u64)))?;
        let target_expr = one.clone()
            + FpVar::from(target_bit0.clone())
            + FpVar::constant(Scalar::from(2u64)) * FpVar::from(target_bit1.clone());
        target.enforce_equal(&target_expr)?;
        (FpVar::from(target_bit0.clone()) * FpVar::from(target_bit1.clone()))
            .enforce_equal(&zero)?;

        // role_id ∈ {0,1}.
        let role_bit = Boolean::new_witness(cs.clone(), || Ok(task.role_id == Scalar::from(1u64)))?;
        role_id.enforce_equal(&FpVar::from(role_bit.clone()))?;

        // ---- Terminal Scope membership -------------------------------------
        let op_is_1 = one.clone() - FpVar::from(op_bit.clone());
        let op_is_2 = FpVar::from(op_bit.clone());
        (op_is_1 * (one.clone() - selected_op_bits[0].clone())).enforce_equal(&zero)?;
        (op_is_2 * (one.clone() - selected_op_bits[1].clone())).enforce_equal(&zero)?;

        let t0 = FpVar::from(target_bit0.clone());
        let t1 = FpVar::from(target_bit1.clone());
        let target_is_1 = (one.clone() - t0.clone()) * (one.clone() - t1.clone());
        let target_is_2 = t0.clone() * (one.clone() - t1.clone());
        let target_is_3 = (one.clone() - t0.clone()) * t1.clone();
        (target_is_1 * (one.clone() - selected_target_bits[0].clone())).enforce_equal(&zero)?;
        (target_is_2 * (one.clone() - selected_target_bits[1].clone())).enforce_equal(&zero)?;
        (target_is_3 * (one.clone() - selected_target_bits[2].clone())).enforce_equal(&zero)?;

        let role_is_0 = one.clone() - FpVar::from(role_bit.clone());
        let role_is_1 = FpVar::from(role_bit.clone());
        (role_is_0 * (one.clone() - selected_role_bits[0].clone())).enforce_equal(&zero)?;
        (role_is_1 * (one.clone() - selected_role_bits[1].clone())).enforce_equal(&zero)?;

        let mut resource_sum = FpVar::constant(Scalar::from(0u64));
        for j in 0..MAX_RESOURCE_SET_CAPACITY {
            let eq = field_eq_var(
                cs.clone(),
                resource_commit.clone(),
                selected_resource_ids[j].clone(),
            )?;
            resource_sum += selected_resource_active[j].clone() * eq;
        }
        let resource_inverse = FpVar::new_witness(cs.clone(), || {
            Ok(resource_sum
                .value()
                .unwrap_or_else(|_| Scalar::from(0u64))
                .inverse()
                .unwrap_or_else(|| Scalar::from(0u64)))
        })?;
        let resource_nonzero = resource_sum.clone() * resource_inverse;
        (resource_sum.clone() * (one.clone() - resource_nonzero.clone())).enforce_equal(&zero)?;
        resource_nonzero.enforce_equal(&one)?;

        // requested_cost <= terminal single_op_cost_cap, checked over u64.
        let _ = sub_u64_var(
            cs.clone(),
            selected_cap.clone(),
            requested_cost.clone(),
            None,
            None,
        )?;

        // ---- Task commitment chain ----------------------------------------
        let subtask_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_SUBTASK)),
                FpVar::constant(Scalar::from(SCHEMA)),
                root_task.clone(),
                subtask_index,
                op.clone(),
                target.clone(),
                resource_commit.clone(),
                role_id,
                arguments_commit.clone(),
                requested_cost.clone(),
            ],
        )?;
        subtask_commit_calc.enforce_equal(&expected_subtask)?;

        let assignment_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_ASSIGNMENT)),
                FpVar::constant(Scalar::from(SCHEMA)),
                subtask_commit_calc.clone(),
                selected.clone(),
                selected_exec_agent.clone(),
                assignment_nonce,
            ],
        )?;
        assignment_commit_calc.enforce_equal(&expected_assignment)?;

        let task_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_TASK)),
                FpVar::constant(Scalar::from(SCHEMA)),
                root_task,
                subtask_commit_calc,
                assignment_commit_calc.clone(),
                task_nonce,
            ],
        )?;
        task_commit_calc.enforce_equal(&expected_task)?;

        // ---- Structured Request Body opening -------------------------------
        // The `expected_request_ref` field is an expected-value witness only:
        // the relation recomputes request_ref from the structured fields below
        // and enforces equality. It is never used as an input to the hash.
        let request = &self.witness.request;
        let req_expected_request_ref =
            FpVar::new_witness(cs.clone(), || Ok(request.expected_request_ref))?;
        let req_rho_req = FpVar::new_witness(cs.clone(), || Ok(request.rho_req))?;
        let req_anchor_tag = FpVar::new_witness(cs.clone(), || Ok(request.anchor_tag))?;
        let req_task_commit = FpVar::new_witness(cs.clone(), || Ok(request.task_commit))?;
        let req_assignment_commit =
            FpVar::new_witness(cs.clone(), || Ok(request.assignment_commit))?;
        let req_child_credential_commit =
            FpVar::new_witness(cs.clone(), || Ok(request.child_credential_commit))?;
        // A-min: the four frozen Request Body fields are exposed directly as
        // public inputs 14..17 (no duplicate witness, no new equality). The
        // existing equality constraints below bind them to the task witness and
        // they keep feeding the unchanged Request Body Poseidon chain.
        let req_arguments_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_terminal_arguments_commit))?;
        let req_requested_cost =
            FpVar::new_input(cs.clone(), || Ok(self.expected_terminal_requested_cost))?;
        let req_exec_agent_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_terminal_exec_agent_commit))?;
        let req_resource_commit =
            FpVar::new_input(cs.clone(), || Ok(self.expected_terminal_resource_commit))?;
        let req_op = FpVar::new_witness(cs.clone(), || Ok(request.op))?;
        let req_target = FpVar::new_witness(cs.clone(), || Ok(request.target))?;
        let req_selected_edge_id = FpVar::new_witness(cs.clone(), || Ok(request.selected_edge_id))?;
        let req_exec_nonce = FpVar::new_witness(cs.clone(), || Ok(request.exec_nonce))?;
        let req_allocation_state_commit =
            FpVar::new_witness(cs.clone(), || Ok(request.allocation_state_commit))?;
        let req_target_edge_binding_nonce =
            FpVar::new_witness(cs.clone(), || Ok(self.witness.target_edge_binding_nonce))?;

        // Task/Request consistency: no independent semantic copy may drift.
        req_allocation_state_commit.enforce_equal(&expected_allocation_state_commit)?;
        req_task_commit.enforce_equal(&task_commit_calc)?;
        req_assignment_commit.enforce_equal(&assignment_commit_calc)?;
        req_child_credential_commit.enforce_equal(&selected)?;
        req_exec_agent_commit.enforce_equal(&selected_exec_agent)?;
        req_op.enforce_equal(&op)?;
        req_target.enforce_equal(&target)?;
        req_resource_commit.enforce_equal(&resource_commit)?;
        req_arguments_commit.enforce_equal(&arguments_commit)?;
        req_requested_cost.enforce_equal(&requested_cost)?;

        let request_ref_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_REQUEST_BODY)),
                FpVar::constant(Scalar::from(REQUEST_BODY_SCHEMA)),
                req_task_commit,
                req_assignment_commit,
                req_child_credential_commit,
                req_exec_agent_commit,
                req_allocation_state_commit.clone(),
                req_op.clone(),
                req_target.clone(),
                req_resource_commit.clone(),
                req_selected_edge_id.clone(),
                req_arguments_commit,
                req_requested_cost,
                req_exec_nonce,
                req_anchor_tag.clone(),
            ],
        )?;
        request_ref_calc.enforce_equal(&req_expected_request_ref)?;

        // Frozen O2 request commitment: Poseidon(DOMAIN_REQUEST, request_ref, rho_req).
        let o2_request_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_REQUEST)),
                request_ref_calc,
                req_rho_req,
            ],
        )?;
        o2_request_commit_calc.enforce_equal(&expected_o2_request_commit)?;
        expected_o2_policy_version.enforce_equal(&one)?;

        // Frozen O2 operation digest:
        // Poseidon(DOMAIN_OPERATION, op, target, request_commit, anchor_tag).
        let op_digest_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_OPERATION)),
                req_op,
                req_target,
                o2_request_commit_calc.clone(),
                req_anchor_tag,
            ],
        )?;
        op_digest_calc.enforce_equal(&expected_o2_op_digest)?;

        // Frozen B.3.1.8 O2 edge binding:
        // Poseidon(D_o2_edge, schema, request_commit, edge_id, nonce).
        // The request_commit and edge_id are the same circuit variables used
        // above; only the blinding nonce is a separate private witness.
        let o2_edge_binding_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_O2_REQUEST_EDGE_BINDING)),
                FpVar::constant(Scalar::from(O2_REQUEST_EDGE_BINDING_SCHEMA)),
                o2_request_commit_calc,
                req_selected_edge_id.clone(),
                req_target_edge_binding_nonce,
            ],
        )?;
        o2_edge_binding_commit_calc.enforce_equal(&expected_o2_edge_binding_commit)?;

        // ---- B.3.3.5.1 ResourceEdgeMap ------------------------------------
        // Alloc/edge/resource are the existing Request-side FpVar handles.
        // `req_resource_commit` is equality-bound to the Subtask witness above;
        // it is not merged into that variable and no third resource witness is
        // allocated here.
        let map = &self.witness.resource_edge_map;
        let mapping_version = FpVar::new_witness(cs.clone(), || Ok(map.mapping_version))?;
        let map_epoch = FpVar::new_witness(cs.clone(), || Ok(map.map_epoch))?;
        let ledger_state_version = FpVar::new_witness(cs.clone(), || Ok(map.ledger_state_version))?;
        let publisher_commitment = FpVar::new_witness(cs.clone(), || Ok(map.publisher_commitment))?;
        let resource_edge_root = FpVar::new_witness(cs.clone(), || Ok(map.resource_edge_root))?;

        for value in [&mapping_version, &map_epoch, &ledger_state_version] {
            let _ = enforce_u64_range_for_var(cs.clone(), value.clone(), None)?;
        }

        let mut path_siblings = Vec::with_capacity(RESOURCE_EDGE_TREE_DEPTH);
        let mut direction_bits = Vec::with_capacity(RESOURCE_EDGE_TREE_DEPTH);
        for i in 0..RESOURCE_EDGE_TREE_DEPTH {
            path_siblings.push(FpVar::new_witness(cs.clone(), || Ok(map.path_siblings[i]))?);
            direction_bits.push(Boolean::new_witness(cs.clone(), || {
                Ok(map.direction_bits[i])
            })?);
        }

        let resource_edge_leaf_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(D_RESOURCE_EDGE_LEAF)),
                FpVar::constant(Scalar::from(RESOURCE_EDGE_LEAF_SCHEMA)),
                req_allocation_state_commit.clone(),
                req_selected_edge_id,
                req_resource_commit,
                mapping_version.clone(),
            ],
        )?;

        let mut cur = resource_edge_leaf_calc;
        for i in 0..RESOURCE_EDGE_TREE_DEPTH {
            let bit = FpVar::from(direction_bits[i].clone());
            let not_bit = one.clone() - bit.clone();
            let left = cur.clone() * not_bit.clone() + path_siblings[i].clone() * bit.clone();
            let right = path_siblings[i].clone() * not_bit + cur * bit;
            cur = poseidon_hash_var(
                cs.clone(),
                &params,
                &[
                    FpVar::constant(domain_fr(D_RESOURCE_EDGE_MERKLE_NODE)),
                    FpVar::constant(Scalar::from(RESOURCE_EDGE_MERKLE_SCHEMA)),
                    left,
                    right,
                ],
            )?;
        }
        cur.enforce_equal(&resource_edge_root)?;

        let resource_edge_root_commit_calc = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(D_RESOURCE_EDGE_ROOT_COMMIT)),
                FpVar::constant(Scalar::from(RESOURCE_EDGE_ROOT_SCHEMA)),
                resource_edge_root.clone(),
                req_allocation_state_commit,
                mapping_version,
                map_epoch,
                ledger_state_version,
                publisher_commitment,
            ],
        )?;
        resource_edge_root_commit_calc.enforce_equal(&expected_resource_edge_root_commit)?;

        Ok(())
    }
}
