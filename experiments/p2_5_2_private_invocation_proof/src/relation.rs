use crate::commitments;
use crate::public_inputs::PublicInputs;
use crate::witness::Witness;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationError {
    DisabledSlotNotZero,
    EnabledSlotAfterDisabled,
    SlotOrder,
    ToolNotInScope,
    QuotaExceedsParent,
    CostExceedsQuota,
    DelegationValidityOutsideScope,
    EmptyDelegationValidity,
    DelegationNotActive,
    CredentialNotActive,
    ScopeNotActive,
    PolicyMismatch,
    ClearanceNotAllowed,
    PublicCommitmentMismatch,
}

impl fmt::Display for RelationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RelationError {}

/// Native R1 + R2 relation. This is deliberately independent of R1CS.
pub fn validate(w: &Witness) -> Result<(), RelationError> {
    // Slot structure.
    let mut seen_disabled = false;
    let mut prev: Option<(u64, u64)> = None;
    for slot in w.slots.iter() {
        if slot.enabled {
            if seen_disabled {
                return Err(RelationError::EnabledSlotAfterDisabled);
            }
            if let Some(p) = prev {
                if (slot.tool_id, slot.schema_id) <= p {
                    return Err(RelationError::SlotOrder);
                }
            }
            prev = Some((slot.tool_id, slot.schema_id));
        } else {
            if slot.tool_id != 0 || slot.schema_id != 0 {
                return Err(RelationError::DisabledSlotNotZero);
            }
            seen_disabled = true;
        }
    }

    // Tool/schema pair must be in the enabled set.
    if !w
        .slots
        .iter()
        .any(|s| s.enabled && s.tool_id == w.delegation.tool_id && s.schema_id == w.delegation.schema_id)
    {
        return Err(RelationError::ToolNotInScope);
    }

    if w.delegation.quota > w.parent_quota {
        return Err(RelationError::QuotaExceedsParent);
    }
    if w.cost > w.delegation.quota {
        return Err(RelationError::CostExceedsQuota);
    }

    if w.delegation.valid_from < w.parent_valid_from
        || w.delegation.valid_until > w.parent_valid_until
    {
        return Err(RelationError::DelegationValidityOutsideScope);
    }
    if w.delegation.valid_from >= w.delegation.valid_until {
        return Err(RelationError::EmptyDelegationValidity);
    }

    if w.now < w.parent_valid_from || w.now >= w.parent_valid_until {
        return Err(RelationError::ScopeNotActive);
    }
    if w.now < w.delegation.valid_from || w.now >= w.delegation.valid_until {
        return Err(RelationError::DelegationNotActive);
    }
    if w.now < w.credential.valid_from || w.now >= w.credential.valid_until {
        return Err(RelationError::CredentialNotActive);
    }

    if w.policy_version != w.parent_policy_version
        || w.policy_version != w.delegation.policy_version
        || w.policy_version != w.credential.policy_version
    {
        return Err(RelationError::PolicyMismatch);
    }

    if !(3..=5).contains(&w.credential.clearance) {
        return Err(RelationError::ClearanceNotAllowed);
    }

    Ok(())
}

/// Native relation plus commitment equality against claimed public inputs.
pub fn validate_against(w: &Witness, public: &PublicInputs) -> Result<(), RelationError> {
    validate(w)?;
    let expected = PublicInputs::from_witness(w);
    if expected != *public {
        return Err(RelationError::PublicCommitmentMismatch);
    }
    Ok(())
}
