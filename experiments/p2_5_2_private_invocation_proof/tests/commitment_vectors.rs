use agent_iam_zkp::relation::Scalar;
use p2_5_2_private_invocation_proof::commitments::domain_fr;
use p2_5_2_private_invocation_proof::public_inputs::{PublicInputs, PUBLIC_INPUT_NAMES};
use p2_5_2_private_invocation_proof::witness::Witness;

fn snap(w: &Witness) -> [Scalar; 9] {
    let p = PublicInputs::from_witness(w);
    [
        p.parent_commit,
        p.child_commit,
        p.parent_scope_commit,
        p.delegation_commit,
        p.attribute_credential_commit,
        p.invocation_commit,
        p.policy_version,
        p.now,
        p.nullifier,
    ]
}

#[test]
fn public_input_order_is_frozen() {
    assert_eq!(PUBLIC_INPUT_NAMES.len(), 9);
    assert_eq!(PUBLIC_INPUT_NAMES[0], "parent_commit");
    assert_eq!(PUBLIC_INPUT_NAMES[8], "nullifier");
}

#[test]
fn domain_tags_are_distinct() {
    let labels = [
        "P252_PARENT_ID_V1",
        "P252_SCOPE_V1",
        "P252_DELEGATION_V1",
        "P252_CREDENTIAL_V1",
        "P252_INVOCATION_V1",
        "P252_NULLIFIER_V1",
        "AC1_IDENTITY_COMMIT_V1",
        "AC1_ATTRIBUTE_COMMIT_V1",
        "AC1_HOLDER_COMMIT_V1",
    ];
    for i in 0..labels.len() {
        for j in (i + 1)..labels.len() {
            assert_ne!(domain_fr(labels[i]), domain_fr(labels[j]));
        }
    }
}

#[test]
fn ten_commitment_vectors_are_deterministic_and_sensitive() {
    let base = Witness::valid();
    let base_snap = snap(&base);
    assert_eq!(base_snap, snap(&base), "native commitments must be deterministic");

    // 1. Parent identity changes parent, scope, delegation only.
    let mut w = base.clone();
    w.parent_member += 1;
    let s = snap(&w);
    assert_ne!(s[0], base_snap[0]);
    assert_eq!(s[1], base_snap[1]);
    assert_ne!(s[2], base_snap[2]);
    assert_ne!(s[3], base_snap[3]);
    assert_eq!(s[4], base_snap[4]);

    // 2. Parent blinding.
    let mut w = base.clone();
    w.parent_blinding += Scalar::from(1u64);
    assert_ne!(snap(&w)[0], base_snap[0]);

    // 3. Scope slot tool id.
    let mut w = base.clone();
    w.slots[0].tool_id += 1;
    assert_ne!(snap(&w)[2], base_snap[2]);
    assert_eq!(snap(&w)[1], base_snap[1]);

    // 4. Parent quota.
    let mut w = base.clone();
    w.parent_quota += 1;
    assert_ne!(snap(&w)[2], base_snap[2]);

    // 5. Scope nonce.
    let mut w = base.clone();
    w.scope_nonce += 1;
    assert_ne!(snap(&w)[2], base_snap[2]);
    assert_eq!(snap(&w)[3], base_snap[3]);

    // 6. Child identity.
    let mut w = base.clone();
    w.child_member += 1;
    assert_ne!(snap(&w)[1], base_snap[1]);
    assert_ne!(snap(&w)[3], base_snap[3]);
    assert_ne!(snap(&w)[4], base_snap[4]);

    // 7. Delegation quota.
    let mut w = base.clone();
    w.delegation.quota += 1;
    assert_ne!(snap(&w)[3], base_snap[3]);
    assert_ne!(snap(&w)[5], base_snap[5]);
    assert_eq!(snap(&w)[8], base_snap[8]);

    // 8. Credential clearance.
    let mut w = base.clone();
    w.credential.clearance = 5;
    assert_ne!(snap(&w)[4], base_snap[4]);
    assert_eq!(snap(&w)[5], base_snap[5]);
    assert_eq!(snap(&w)[8], base_snap[8]);

    // 9. Invocation argument.
    let mut w = base.clone();
    w.args[0] += 1;
    assert_ne!(snap(&w)[5], base_snap[5]);
    assert_eq!(snap(&w)[4], base_snap[4]);
    assert_eq!(snap(&w)[8], base_snap[8]);

    // 10. Operation tag changes invocation and nullifier.
    let mut w = base.clone();
    w.operation_tag += 1;
    assert_ne!(snap(&w)[5], base_snap[5]);
    assert_ne!(snap(&w)[8], base_snap[8]);
}
