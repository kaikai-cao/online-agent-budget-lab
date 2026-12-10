use agent_iam_zkp::relation::Scalar;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use p2_5_2_private_invocation_proof::circuit::Circuit;
use p2_5_2_private_invocation_proof::native::validate_against;
use p2_5_2_private_invocation_proof::public_inputs::PublicInputs;
use p2_5_2_private_invocation_proof::witness::{Slot, Witness};

fn satisfied(w: &Witness, public: &PublicInputs) -> bool {
    let cs = ConstraintSystem::<Scalar>::new_ref();
    Circuit::new(*public, w.clone())
        .generate_constraints(cs.clone())
        .expect("synthesis");
    cs.is_satisfied().expect("satisfaction")
}

fn assert_rejected(name: &str, w: &Witness, public: &PublicInputs) {
    assert!(
        !satisfied(w, public),
        "case {name}: circuit accepted a tampered witness"
    );
    assert!(validate_against(w, public).is_err(), "case {name}: native accepted");
}

#[test]
fn adversarial_matrix() {
    let base = Witness::valid();
    let public = PublicInputs::from_witness(&base);

    // 1. Valid baseline.
    assert!(satisfied(&base, &public));
    assert!(validate_against(&base, &public).is_ok());

    // 2. Parent scope commitment tamper (public input).
    let mut p = public;
    p.parent_scope_commit += Scalar::from(1u64);
    assert!(!satisfied(&base, &p));

    // 3. Delegation commitment tamper.
    let mut p = public;
    p.delegation_commit += Scalar::from(1u64);
    assert!(!satisfied(&base, &p));

    // 4. Parent identity replacement.
    let mut w = base.clone();
    w.parent_member += 1;
    assert_rejected("parent_identity", &w, &public);

    // 5. Child identity replacement.
    let mut w = base.clone();
    w.child_member += 1;
    assert_rejected("child_identity", &w, &public);

    // 6. Tool replacement.
    let mut w = base.clone();
    w.delegation.tool_id = 8;
    assert_rejected("tool", &w, &public);

    // 7. Schema replacement.
    let mut w = base.clone();
    w.delegation.schema_id = 10;
    assert_rejected("schema", &w, &public);

    // 8. Disabled slot used (no enabled slot matches).
    let mut w = base.clone();
    w.slots = [Slot::DISABLED; 4];
    assert_rejected("disabled_slot", &w, &public);

    // 9. Duplicate scope slot.
    let mut w = base.clone();
    w.slots[1] = w.slots[0];
    assert_rejected("duplicate_slot", &w, &public);

    // 10. Delegation quota over parent.
    let mut w = base.clone();
    w.delegation.quota = w.parent_quota + 1;
    assert_rejected("quota", &w, &public);

    // 11. Invocation cost over quota.
    let mut w = base.clone();
    w.cost = w.delegation.quota + 1;
    assert_rejected("cost", &w, &public);

    // 12. Credential attribute forgery.
    let mut w = base.clone();
    w.credential.clearance = 6;
    assert_rejected("credential_attribute", &w, &public);

    // 13. Holder secret replacement.
    let mut w = base.clone();
    w.credential.holder_secret = Scalar::from(999u64);
    assert_rejected("holder_secret", &w, &public);

    // 14. Credential expired (tampered public time).
    let mut p = public;
    p.now = Scalar::from(base.credential.valid_until);
    assert!(!satisfied(&base, &p));

    // 15. Delegation expired (tampered public time).
    let mut p = public;
    p.now = Scalar::from(base.delegation.valid_until);
    assert!(!satisfied(&base, &p));

    // 16. Policy version replacement.
    let mut w = base.clone();
    w.policy_version = 2;
    assert_rejected("policy_version", &w, &public);

    // 17. Invocation argument replacement.
    let mut w = base.clone();
    w.args[3] += 1;
    assert_rejected("arguments", &w, &public);

    // 18. Operation tag replacement.
    let mut w = base.clone();
    w.operation_tag += 1;
    assert_rejected("operation_tag", &w, &public);

    // 19. Nullifier public input replacement.
    let mut p = public;
    p.nullifier += Scalar::from(1u64);
    assert!(!satisfied(&base, &p));

    // 20. Any single public input replacement.
    for index in 0..public.as_vec().len() {
        let mut p = public;
        let tampered = match index {
            0 => &mut p.parent_commit,
            1 => &mut p.child_commit,
            2 => &mut p.parent_scope_commit,
            3 => &mut p.delegation_commit,
            4 => &mut p.attribute_credential_commit,
            5 => &mut p.invocation_commit,
            6 => &mut p.policy_version,
            7 => &mut p.now,
            _ => &mut p.nullifier,
        };
        *tampered += if index == 7 {
            // `now` is only constrained to the validity window; move it outside.
            Scalar::from(base.parent_valid_until)
        } else {
            Scalar::from(1u64)
        };
        assert!(!satisfied(&base, &p), "PI {index} tamper accepted");
    }
}
