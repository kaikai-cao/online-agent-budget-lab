use crate::commitments::*;
use crate::gadgets::integer::{alloc_u64, enforce_u64_range_for_var, u64_le_var, u64_lt_var};
use crate::gadgets::membership::{enforce_pair_membership, enforce_slot_structure, SlotVars};
use crate::gadgets::poseidon::poseidon_hash_var;
use crate::public_inputs::PublicInputs;
use crate::witness::Witness;
use agent_iam_zkp::relation::{poseidon_parameters, Scalar};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

#[derive(Clone)]
pub struct Circuit {
    pub public: PublicInputs,
    pub witness: Option<Witness>,
}

impl Circuit {
    pub fn new(public: PublicInputs, witness: Witness) -> Self {
        Self { public, witness: Some(witness) }
    }

    pub fn setup_shape(public: PublicInputs) -> Self {
        Self { public, witness: None }
    }
}

fn one() -> FpVar<Scalar> {
    FpVar::one()
}

impl ConstraintSynthesizer<Scalar> for Circuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Scalar>) -> Result<(), SynthesisError> {
        let params = poseidon_parameters();
        let w = self.witness.as_ref();

        // Public inputs, frozen order.
        let parent_commit_pi = FpVar::new_input(cs.clone(), || Ok(self.public.parent_commit))?;
        let child_commit_pi = FpVar::new_input(cs.clone(), || Ok(self.public.child_commit))?;
        let scope_commit_pi = FpVar::new_input(cs.clone(), || Ok(self.public.parent_scope_commit))?;
        let delegation_commit_pi = FpVar::new_input(cs.clone(), || Ok(self.public.delegation_commit))?;
        let credential_commit_pi =
            FpVar::new_input(cs.clone(), || Ok(self.public.attribute_credential_commit))?;
        let invocation_commit_pi =
            FpVar::new_input(cs.clone(), || Ok(self.public.invocation_commit))?;
        let policy_version_pi =
            FpVar::new_input(cs.clone(), || Ok(self.public.policy_version))?;
        let now_pi = FpVar::new_input(cs.clone(), || Ok(self.public.now))?;
        let nullifier_pi = FpVar::new_input(cs.clone(), || Ok(self.public.nullifier))?;
        enforce_u64_range_for_var(cs.clone(), now_pi.clone(), None)?;
        enforce_u64_range_for_var(cs.clone(), policy_version_pi.clone(), None)?;

        let val = |f: fn(&Witness) -> u64| -> u64 { w.map(f).unwrap_or(0) };
        let sc = |f: fn(&Witness) -> Scalar| -> Scalar { w.map(f).unwrap_or_else(|| Scalar::from(0u64)) };

        // R1-C1 parent identity.
        let p_member = alloc_u64(cs.clone(), val(|x| x.parent_member))?;
        let p_group = alloc_u64(cs.clone(), val(|x| x.parent_group))?;
        let p_tenant = alloc_u64(cs.clone(), val(|x| x.parent_tenant))?;
        let p_provider = alloc_u64(cs.clone(), val(|x| x.parent_provider))?;
        let p_client = alloc_u64(cs.clone(), val(|x| x.parent_client))?;
        let p_blinding = FpVar::new_witness(cs.clone(), || Ok(sc(|x| x.parent_blinding)))?;
        let parent_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_PARENT_ID)),
                p_member,
                p_group,
                p_tenant,
                p_provider,
                p_client,
                p_blinding,
            ],
        )?;
        parent_commit.enforce_equal(&parent_commit_pi)?;

        // Child identity (also the credential holder subject).
        let c_member = alloc_u64(cs.clone(), val(|x| x.child_member))?;
        let c_group = alloc_u64(cs.clone(), val(|x| x.child_group))?;
        let c_tenant = alloc_u64(cs.clone(), val(|x| x.child_tenant))?;
        let c_provider = alloc_u64(cs.clone(), val(|x| x.child_provider))?;
        let c_client = alloc_u64(cs.clone(), val(|x| x.child_client))?;
        let identity_blinding =
            FpVar::new_witness(cs.clone(), || Ok(sc(|x| x.identity_blinding)))?;
        let child_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_IDENTITY)),
                c_member,
                c_group,
                c_tenant,
                c_provider,
                c_client,
                identity_blinding,
            ],
        )?;
        child_commit.enforce_equal(&child_commit_pi)?;

        // R1-C2 parent scope, 20 elements.
        let mut slot_vars = Vec::with_capacity(4);
        for i in 0..4 {
            let slot = w.map(|x| x.slots[i]).unwrap_or(crate::witness::Slot::DISABLED);
            let tool = alloc_u64(cs.clone(), slot.tool_id)?;
            let schema = alloc_u64(cs.clone(), slot.schema_id)?;
            let enabled = Boolean::new_witness(cs.clone(), || Ok(slot.enabled))?;
            slot_vars.push(SlotVars { tool, schema, enabled });
        }
        let slot_vars: [SlotVars; 4] = slot_vars.try_into().expect("4 slots");
        enforce_slot_structure(cs.clone(), &slot_vars)?;

        let parent_quota = alloc_u64(cs.clone(), val(|x| x.parent_quota))?;
        let parent_from = alloc_u64(cs.clone(), val(|x| x.parent_valid_from))?;
        let parent_until = alloc_u64(cs.clone(), val(|x| x.parent_valid_until))?;
        let parent_policy = alloc_u64(cs.clone(), val(|x| x.parent_policy_version))?;
        let (scope_lo_v, scope_hi_v) = (val(|x| x.scope_nonce as u64), val(|x| (x.scope_nonce >> 64) as u64));
        let scope_lo = alloc_u64(cs.clone(), scope_lo_v)?;
        let scope_hi = alloc_u64(cs.clone(), scope_hi_v)?;

        let mut scope_values = Vec::with_capacity(20);
        scope_values.push(FpVar::constant(domain_fr(DOMAIN_SCOPE)));
        scope_values.push(parent_commit.clone());
        for slot in slot_vars.iter() {
            scope_values.push(slot.tool.clone());
            scope_values.push(slot.schema.clone());
            scope_values.push(FpVar::from(slot.enabled.clone()));
        }
        scope_values.push(parent_quota.clone());
        scope_values.push(parent_from.clone());
        scope_values.push(parent_until.clone());
        scope_values.push(parent_policy.clone());
        scope_values.push(scope_lo);
        scope_values.push(scope_hi);
        let scope_commit = poseidon_hash_var(cs.clone(), &params, &scope_values)?;
        scope_commit.enforce_equal(&scope_commit_pi)?;

        // R1-C3 delegation.
        let d_tool = alloc_u64(cs.clone(), val(|x| x.delegation.tool_id))?;
        let d_schema = alloc_u64(cs.clone(), val(|x| x.delegation.schema_id))?;
        let d_quota = alloc_u64(cs.clone(), val(|x| x.delegation.quota))?;
        let d_from = alloc_u64(cs.clone(), val(|x| x.delegation.valid_from))?;
        let d_until = alloc_u64(cs.clone(), val(|x| x.delegation.valid_until))?;
        let d_policy = alloc_u64(cs.clone(), val(|x| x.delegation.policy_version))?;
        let d_nonce_lo = alloc_u64(cs.clone(), val(|x| x.delegation.nonce as u64))?;
        let d_nonce_hi = alloc_u64(cs.clone(), val(|x| (x.delegation.nonce >> 64) as u64))?;
        let delegation_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_DELEGATION)),
                parent_commit.clone(),
                child_commit.clone(),
                d_tool.clone(),
                d_schema.clone(),
                d_quota.clone(),
                d_from.clone(),
                d_until.clone(),
                d_policy.clone(),
                d_nonce_lo.clone(),
                d_nonce_hi.clone(),
            ],
        )?;
        delegation_commit.enforce_equal(&delegation_commit_pi)?;

        // R2-C1 credential.
        let clearance = alloc_u64(cs.clone(), val(|x| x.credential.clearance))?;
        let mut clear_bits = Vec::with_capacity(3);
        for i in 0..3 {
            let bit = w
                .map(|x| ((x.credential.clearance >> i) & 1) == 1)
                .unwrap_or(false);
            clear_bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
        }
        let clear_recomposed = FpVar::from(clear_bits[0].clone())
            + FpVar::from(clear_bits[1].clone()) * FpVar::constant(Scalar::from(2u64))
            + FpVar::from(clear_bits[2].clone()) * FpVar::constant(Scalar::from(4u64));
        clear_recomposed.enforce_equal(&clearance)?;
        let c_minus_3 = clearance.clone() - FpVar::constant(Scalar::from(3u64));
        let c_minus_4 = clearance.clone() - FpVar::constant(Scalar::from(4u64));
        let c_minus_5 = clearance.clone() - FpVar::constant(Scalar::from(5u64));
        (c_minus_3 * c_minus_4 * c_minus_5).enforce_equal(&FpVar::zero())?;

        let attribute_blinding =
            FpVar::new_witness(cs.clone(), || Ok(sc(|x| x.credential.attribute_blinding)))?;
        let holder_secret =
            FpVar::new_witness(cs.clone(), || Ok(sc(|x| x.credential.holder_secret)))?;
        let holder_blinding =
            FpVar::new_witness(cs.clone(), || Ok(sc(|x| x.credential.holder_blinding)))?;
        let attribute_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_ATTRIBUTE)),
                clearance,
                attribute_blinding,
            ],
        )?;
        let holder_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_HOLDER)),
                holder_secret.clone(),
                holder_blinding,
            ],
        )?;
        let cred_from = alloc_u64(cs.clone(), val(|x| x.credential.valid_from))?;
        let cred_until = alloc_u64(cs.clone(), val(|x| x.credential.valid_until))?;
        let cred_policy = alloc_u64(cs.clone(), val(|x| x.credential.policy_version))?;
        let cred_nonce_lo = alloc_u64(cs.clone(), val(|x| x.credential.nonce as u64))?;
        let cred_nonce_hi = alloc_u64(cs.clone(), val(|x| (x.credential.nonce >> 64) as u64))?;
        let credential_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_CREDENTIAL)),
                child_commit.clone(),
                attribute_commit,
                holder_commit,
                cred_policy.clone(),
                cred_from.clone(),
                cred_until.clone(),
                cred_nonce_lo,
                cred_nonce_hi,
            ],
        )?;
        credential_commit.enforce_equal(&credential_commit_pi)?;

        // Policy version consistency.
        let top_policy = alloc_u64(cs.clone(), val(|x| x.policy_version))?;
        top_policy.enforce_equal(&policy_version_pi)?;
        for policy in [parent_policy, d_policy, cred_policy] {
            policy.enforce_equal(&policy_version_pi)?;
        }

        // R1-C5 tool/schema pair membership.
        let selected_index = w
            .and_then(|x| {
                x.slots
                    .iter()
                    .position(|s| {
                        s.enabled
                            && s.tool_id == x.delegation.tool_id
                            && s.schema_id == x.delegation.schema_id
                    })
            })
            .unwrap_or(0);
        enforce_pair_membership(
            cs.clone(),
            &slot_vars,
            &d_tool,
            &d_schema,
            selected_index,
        )?;

        // R1-C6 quota.
        u64_le_var(cs.clone(), &d_quota, &parent_quota)?
            .enforce_equal(&Boolean::constant(true))?;

        // R1-C7 validity.
        u64_le_var(cs.clone(), &parent_from, &d_from)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_le_var(cs.clone(), &d_until, &parent_until)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_lt_var(cs.clone(), &d_from, &d_until)?
            .enforce_equal(&Boolean::constant(true))?;

        // Absolute-time windows.
        u64_le_var(cs.clone(), &parent_from, &now_pi)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_lt_var(cs.clone(), &now_pi, &parent_until)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_le_var(cs.clone(), &d_from, &now_pi)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_lt_var(cs.clone(), &now_pi, &d_until)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_le_var(cs.clone(), &cred_from, &now_pi)?
            .enforce_equal(&Boolean::constant(true))?;
        u64_lt_var(cs.clone(), &now_pi, &cred_until)?
            .enforce_equal(&Boolean::constant(true))?;

        // R2-C3 invocation.
        let mut arg_vars = Vec::with_capacity(5);
        for i in 0..5 {
            arg_vars.push(alloc_u64(cs.clone(), w.map(|x| x.args[i]).unwrap_or(0))?);
        }
        let cost = alloc_u64(cs.clone(), val(|x| x.cost))?;
        let tag_lo = alloc_u64(cs.clone(), val(|x| x.operation_tag as u64))?;
        let tag_hi = alloc_u64(cs.clone(), val(|x| (x.operation_tag >> 64) as u64))?;
        let tag = tag_lo + tag_hi * FpVar::constant(Scalar::from(1u128 << 64));
        let invocation_commit = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_INVOCATION)),
                d_tool,
                d_schema,
                arg_vars[0].clone(),
                arg_vars[1].clone(),
                arg_vars[2].clone(),
                arg_vars[3].clone(),
                arg_vars[4].clone(),
                cost.clone(),
                tag.clone(),
                delegation_commit,
            ],
        )?;
        invocation_commit.enforce_equal(&invocation_commit_pi)?;

        // R2-C4 cost.
        u64_le_var(cs.clone(), &cost, &d_quota)?
            .enforce_equal(&Boolean::constant(true))?;

        // R2-C5 nullifier.
        let nullifier = poseidon_hash_var(
            cs.clone(),
            &params,
            &[
                FpVar::constant(domain_fr(DOMAIN_NULLIFIER)),
                d_nonce_lo,
                d_nonce_hi,
                holder_secret,
                tag,
            ],
        )?;
        nullifier.enforce_equal(&nullifier_pi)?;

        Ok(())
    }
}
