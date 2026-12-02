//! Arkworks R1CS gadget for `R_auth_core_v1`.
//!
//! Scope: Root Authorization Anchor, fixed credential chain, four-dimensional
//! Scope non-expansion and DelegationState transition. The circuit has exactly
//! two logical public inputs.

use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_ff::Field;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::R1CSVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use p2_5_1_b3_groth16_spike::circuit::{
    add_u64_var, enforce_positive_u64_var, enforce_u64_range_for_var, poseidon_hash_var,
    sub_u64_var,
};
use p2_5_1_b3_groth16_spike::native::{domain_fr, poseidon_parameters};

use crate::native::{
    public_inputs_native, AuthScopeChainWitness, Credential, DelegationState, Scalar, Scope,
    DOMAIN_AGENT_CREDENTIAL, DOMAIN_DELEGATION_STATE, DOMAIN_OP_SET, DOMAIN_ROLE_SET,
    DOMAIN_ROOT_AUTHORIZATION_COMMIT, DOMAIN_SCOPE, DOMAIN_SET_FINAL, DOMAIN_SET_INIT,
    DOMAIN_SET_STEP, DOMAIN_TARGET_SET, MAX_CREDENTIALS, MAX_DEPTH, MAX_RESOURCE_SET_CAPACITY,
    OP_UNIVERSE, ROLE_UNIVERSE, SCHEMA, TARGET_UNIVERSE,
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
}

impl AuthScopeChainCircuit {
    pub fn new(witness: AuthScopeChainWitness) -> Self {
        let (root, terminal) = public_inputs_native(&witness);
        Self {
            witness,
            expected_root_authorization_commit: root,
            expected_terminal_credential_commitment: terminal,
        }
    }

    pub fn with_public_inputs(
        witness: AuthScopeChainWitness,
        expected_root_authorization_commit: Scalar,
        expected_terminal_credential_commitment: Scalar,
    ) -> Self {
        Self {
            witness,
            expected_root_authorization_commit,
            expected_terminal_credential_commitment,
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

        // Terminal credential is the last active credential.
        let mut selected = FpVar::constant(Scalar::from(0u64));
        for i in 0..MAX_CREDENTIALS {
            let selector = if i + 1 < MAX_CREDENTIALS {
                FpVar::from(cred_vars[i].active.clone())
                    * (one.clone() - FpVar::from(cred_vars[i + 1].active.clone()))
            } else {
                FpVar::from(cred_vars[i].active.clone())
            };
            selected += selector * cred_commits[i].clone();
        }
        selected.enforce_equal(&expected_terminal)?;

        Ok(())
    }
}
