use agent_iam_zkp_ac1::ac1_circuit::is_satisfied;
use agent_iam_zkp_ac1::ac1_io::{cryptographic_verify, prove, setup};
use agent_iam_zkp_ac1::ac1_public_inputs::{Ac1PublicInputs, PUBLIC_INPUT_NAMES};
use agent_iam_zkp_ac1::ac1_relation::{domain_fr, poseidon_hash_native, Scalar, DOMAIN_OPERATION};
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, Ac1Witness, WITNESS_FIELD_NAMES};
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Rig {
    artifacts: agent_iam_zkp_ac1::ac1_io::Ac1SetupArtifacts,
    witness: Ac1Witness,
    public: Ac1PublicInputs,
}

fn new_rig() -> Rig {
    let mut rng = StdRng::seed_from_u64(0x41433100);
    let artifacts = setup(&mut rng).expect("setup must succeed");
    let witness = valid_witness();
    let public = Ac1PublicInputs::from_witness(&witness);
    Rig {
        artifacts,
        witness,
        public,
    }
}

fn s(v: u64) -> Scalar {
    Scalar::from(v)
}

#[derive(Debug)]
struct CaseOutcome {
    constraint_satisfied: bool,
    prove_ok: bool,
    verify_ok: bool,
}

fn classify(label: &str, rig: &Rig, public: &Ac1PublicInputs, witness: &Ac1Witness) -> CaseOutcome {
    let constraint_satisfied = is_satisfied(public, Some(witness));
    // Arkworks 0.5 Groth16::prove asserts R1CS satisfaction. Catch that panic
    // so this matrix can distinguish constraint failure from proof failure.
    let prove_attempt = catch_unwind(AssertUnwindSafe(|| {
        let mut rng = StdRng::seed_from_u64(0x4143a000);
        prove(&rig.artifacts.pk, public, witness, &mut rng)
    }));
    let (prove_ok, verify_ok) = match prove_attempt {
        Ok(Ok(proof)) => (
            true,
            cryptographic_verify(&rig.artifacts.vk, public, &proof).is_ok(),
        ),
        Ok(Err(_)) | Err(_) => (false, false),
    };
    println!(
        "CASE {label}: constraint_satisfied={constraint_satisfied} prove_ok={prove_ok} verify_ok={verify_ok}"
    );
    CaseOutcome {
        constraint_satisfied,
        prove_ok,
        verify_ok,
    }
}

fn assert_rejected(label: &str, rig: &Rig, public: &Ac1PublicInputs, witness: &Ac1Witness) {
    let outcome = classify(label, rig, public, witness);
    assert!(
        !outcome.constraint_satisfied,
        "{label}: R1CS must be unsatisfied"
    );
    assert!(
        !outcome.verify_ok,
        "{label}: verifier must reject (prove_ok={})",
        outcome.prove_ok
    );
}

#[test]
fn ac1_public_input_interface_is_fixed() {
    assert_eq!(
        PUBLIC_INPUT_NAMES,
        [
            "approval_tag",
            "request_commit",
            "policy_version",
            "op_digest",
            "nullifier"
        ]
    );
    assert_eq!(WITNESS_FIELD_NAMES.len(), 23);
    let public = Ac1PublicInputs::from_witness(&valid_witness());
    let values = public.as_vec();
    assert_eq!(values[0], public.approval_tag);
    assert_eq!(values[1], public.request_commit);
    assert_eq!(values[2], public.policy_version);
    assert_eq!(values[3], public.op_digest);
    assert_eq!(values[4], public.nullifier);
}

#[test]
fn ac1_valid_witness_satisfies_relation_and_verifies() {
    let rig = new_rig();
    assert!(is_satisfied(&rig.public, Some(&rig.witness)));
    let mut rng = StdRng::seed_from_u64(0x41439000);
    let proof = prove(&rig.artifacts.pk, &rig.public, &rig.witness, &mut rng)
        .expect("valid witness must produce a proof");
    assert!(cryptographic_verify(&rig.artifacts.vk, &rig.public, &proof).is_ok());
}

#[test]
fn ac1_valid_proof_is_rejected_under_tampered_verifier_public_inputs() {
    let rig = new_rig();
    let mut rng = StdRng::seed_from_u64(0x41439000);
    let proof = prove(&rig.artifacts.pk, &rig.public, &rig.witness, &mut rng)
        .expect("valid witness must produce a proof");

    let mut tampered = rig.public;
    tampered.nullifier += s(1);
    assert!(!is_satisfied(&tampered, Some(&rig.witness)));
    assert!(cryptographic_verify(&rig.artifacts.vk, &tampered, &proof).is_err());
    println!("CASE verifier_public_nullifier_tamper: constraint_satisfied=false prove_ok=true verify_ok=false");
}

#[test]
fn ac1_negative_matrix_is_rejected() {
    let rig = new_rig();
    let base_w = rig.witness.clone();
    let base_p = rig.public;

    // 1. member_id modified.
    let mut w = base_w.clone();
    w.member_id += s(1);
    assert_rejected("member_id", &rig, &base_p, &w);

    // 2. group_id modified.
    let mut w = base_w.clone();
    w.group_id += s(1);
    assert_rejected("group_id", &rig, &base_p, &w);

    // 3. tenant_id modified.
    let mut w = base_w.clone();
    w.tenant_id += s(1);
    assert_rejected("tenant_id", &rig, &base_p, &w);

    // 4. provider_id modified.
    let mut w = base_w.clone();
    w.provider_id += s(1);
    assert_rejected("provider_id", &rig, &base_p, &w);

    // 5. client_id modified.
    let mut w = base_w.clone();
    w.client_id += s(1);
    assert_rejected("client_id", &rig, &base_p, &w);

    // 6. clearance out of policy.
    let mut w = base_w.clone();
    w.clearance = s(2);
    w.bit0 = s(0);
    w.bit1 = s(1);
    w.bit2 = s(0);
    assert_rejected("clearance_policy", &rig, &base_p, &w);

    // 7. authorization scope not satisfied.
    let mut w = base_w.clone();
    w.authorized_op = s(2);
    assert_rejected("authorization_scope", &rig, &base_p, &w);

    // 8. request_ref modified.
    let mut w = base_w.clone();
    w.request_ref += s(1);
    assert_rejected("request_ref", &rig, &base_p, &w);

    // 9. rho_req modified.
    let mut w = base_w.clone();
    w.rho_req += s(1);
    assert_rejected("rho_req", &rig, &base_p, &w);

    // 10. approval nonce modified.
    let mut w = base_w.clone();
    w.approval_nonce += s(1);
    assert_rejected("approval_nonce", &rig, &base_p, &w);

    // 11. holder secret modified.
    let mut w = base_w.clone();
    w.holder_secret += s(1);
    assert_rejected("holder_secret", &rig, &base_p, &w);

    // 12. anchor_tag modified.
    let mut w = base_w.clone();
    w.anchor_tag += s(1);
    assert_rejected("anchor_tag", &rig, &base_p, &w);

    // Extra: rho_tag witness modified.
    let mut w = base_w.clone();
    w.rho_tag += s(1);
    assert_rejected("rho_tag_witness", &rig, &base_p, &w);

    // Extra: approval digest witness modified.
    let mut w = base_w.clone();
    w.approval_digest_fr += s(1);
    assert_rejected("approval_digest_witness", &rig, &base_p, &w);

    // 13. approval_tag public input modified.
    let mut p = base_p;
    p.approval_tag += s(1);
    assert_rejected("public_approval_tag", &rig, &p, &base_w);

    // 14. request_commit public input modified.
    let mut p = base_p;
    p.request_commit += s(1);
    assert_rejected("public_request_commit", &rig, &p, &base_w);

    // 15. op_digest public input modified.
    let mut p = base_p;
    p.op_digest += s(1);
    assert_rejected("public_op_digest", &rig, &p, &base_w);

    // 16. nullifier public input modified.
    let mut p = base_p;
    p.nullifier += s(1);
    assert_rejected("public_nullifier", &rig, &p, &base_w);

    // 17. policy_version public input modified.
    let mut p = base_p;
    p.policy_version = s(2);
    assert_rejected("public_policy_version", &rig, &p, &base_w);

    // 18. public input order swapped.
    let mut p = base_p;
    std::mem::swap(&mut p.approval_tag, &mut p.request_commit);
    assert_rejected("public_input_order_swap", &rig, &p, &base_w);

    // 19. cross-domain replacement of request_commit.
    let mut p = base_p;
    p.request_commit = poseidon_hash_native(&[
        domain_fr(DOMAIN_OPERATION),
        base_w.request_ref,
        base_w.rho_req,
    ]);
    assert_rejected("cross_domain_request_commit", &rig, &p, &base_w);

    // 20. identity_blinding modified; identity_commit must change.
    let mut w = base_w.clone();
    w.identity_blinding += s(1);
    assert_rejected("identity_blinding", &rig, &base_p, &w);
}
