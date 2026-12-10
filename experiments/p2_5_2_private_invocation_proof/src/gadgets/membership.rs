use super::integer::u64_lt_var;
use agent_iam_zkp::relation::Scalar;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::fields::FieldVar;
use ark_relations::r1cs::{ConstraintSystemRef, SynthesisError};

#[derive(Clone, Debug)]
pub struct SlotVars {
    pub tool: FpVar<Scalar>,
    pub schema: FpVar<Scalar>,
    pub enabled: Boolean<Scalar>,
}

fn f(v: &Boolean<Scalar>) -> FpVar<Scalar> {
    FpVar::from(v.clone())
}

/// Enforce: enabled prefix, disabled slots are (0,0), and strict lexicographic
/// ordering of the enabled (tool_id, schema_id) pairs.
pub fn enforce_slot_structure(
    cs: ConstraintSystemRef<Scalar>,
    slots: &[SlotVars; 4],
) -> Result<(), SynthesisError> {
    // Disabled slots must be zero.
    for slot in slots.iter() {
        let not_enabled = FpVar::one() - f(&slot.enabled);
        (not_enabled.clone() * slot.tool.clone()).enforce_equal(&FpVar::zero())?;
        (not_enabled * slot.schema.clone()).enforce_equal(&FpVar::zero())?;
    }

    for i in 0..3 {
        // No enabled slot after a disabled one.
        let bad = f(&slots[i + 1].enabled) * (FpVar::one() - f(&slots[i].enabled));
        bad.enforce_equal(&FpVar::zero())?;

        // Strict ordering only when both slots are enabled.
        let both = f(&slots[i].enabled) * f(&slots[i + 1].enabled);
        let tool_lt = u64_lt_var(cs.clone(), &slots[i].tool, &slots[i + 1].tool)?;
        let tool_eq = slots[i].tool.is_eq(&slots[i + 1].tool)?;
        let schema_lt = u64_lt_var(cs.clone(), &slots[i].schema, &slots[i + 1].schema)?;
        let ordered = f(&tool_lt) + f(&tool_eq) * f(&schema_lt);
        (both.clone() * (ordered - FpVar::one())).enforce_equal(&FpVar::zero())?;
    }

    Ok(())
}

/// Enforce that exactly one enabled slot matches `(tool_id, schema_id)`.
pub fn enforce_pair_membership(
    cs: ConstraintSystemRef<Scalar>,
    slots: &[SlotVars; 4],
    tool_id: &FpVar<Scalar>,
    schema_id: &FpVar<Scalar>,
    selected_index: usize,
) -> Result<(), SynthesisError> {
    let mut selectors = Vec::with_capacity(4);
    for i in 0..4 {
        selectors.push(Boolean::new_witness(cs.clone(), || Ok(i == selected_index))?);
    }

    let mut sum = FpVar::zero();
    for selector in selectors.iter() {
        sum = sum + f(selector);
    }
    sum.enforce_equal(&FpVar::one())?;

    for (i, slot) in slots.iter().enumerate() {
        let sel = f(&selectors[i]);
        (sel.clone() * (FpVar::one() - f(&slot.enabled))).enforce_equal(&FpVar::zero())?;
        (sel.clone() * (slot.tool.clone() - tool_id.clone())).enforce_equal(&FpVar::zero())?;
        (sel * (slot.schema.clone() - schema_id.clone())).enforce_equal(&FpVar::zero())?;
    }

    Ok(())
}
