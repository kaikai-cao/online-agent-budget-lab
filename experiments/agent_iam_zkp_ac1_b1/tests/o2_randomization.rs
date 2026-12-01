//! P2.3.2.2-B.1: O2 identity-direct randomization with real Groth16 proofs.
//!
//! The B-stage randomization test covered the original AC-1 relation only.
//! This test repeats the positive randomization checks on the O2 relation,
//! whose approval digest absorbs identity fields directly instead of using a
//! separate identity_commit Poseidon.

use agent_iam_zkp_ac1::ac1_public_inputs::Ac1PublicInputs;
use agent_iam_zkp_ac1::ac1_relation::Scalar;
use agent_iam_zkp_ac1::ac1_witness::{valid_witness, Ac1Witness};
use agent_iam_zkp_ac1_perf::opt_identity_direct;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;

struct Case {
    label: &'static str,
    approval_tag_changes: bool,
    request_commit_changes: bool,
    op_digest_changes: bool,
}

fn expect_change(actual: bool, expected: bool, label: &str, field: &str) {
    assert_eq!(
        actual, expected,
        "{label}: {field} change={actual}, expected={expected}"
    );
}

#[test]
fn o2_randomization_real_proof_verify() {
    let base_witness = valid_witness();
    let base_public = opt_identity_direct::public_inputs_from_witness(&base_witness);

    let mut setup_rng = StdRng::seed_from_u64(0x4232_0001);
    let artifacts = opt_identity_direct::setup(&mut setup_rng).expect("O2 setup must succeed");

    let cases = [
        Case {
            label: "identity_blinding",
            approval_tag_changes: true,
            request_commit_changes: false,
            op_digest_changes: false,
        },
        Case {
            label: "rho_tag",
            approval_tag_changes: true,
            request_commit_changes: false,
            op_digest_changes: false,
        },
        Case {
            label: "rho_req",
            approval_tag_changes: true,
            request_commit_changes: true,
            op_digest_changes: true,
        },
    ];

    for (case_index, case) in cases.iter().enumerate() {
        let mut witness: Ac1Witness = base_witness.clone();
        match case.label {
            "identity_blinding" => witness.identity_blinding += Scalar::from(1u64),
            "rho_tag" => witness.rho_tag += Scalar::from(1u64),
            "rho_req" => witness.rho_req += Scalar::from(1u64),
            other => panic!("unknown case {other}"),
        }

        // Every case recomputes O2 public inputs from the mutated witness.
        let public: Ac1PublicInputs = opt_identity_direct::public_inputs_from_witness(&witness);

        let approval_tag_changed = public.approval_tag != base_public.approval_tag;
        let request_commit_changed = public.request_commit != base_public.request_commit;
        let op_digest_changed = public.op_digest != base_public.op_digest;
        let nullifier_stable = public.nullifier == base_public.nullifier;
        let policy_stable = public.policy_version == base_public.policy_version;

        expect_change(
            approval_tag_changed,
            case.approval_tag_changes,
            case.label,
            "approval_tag",
        );
        expect_change(
            request_commit_changed,
            case.request_commit_changes,
            case.label,
            "request_commit",
        );
        expect_change(
            op_digest_changed,
            case.op_digest_changes,
            case.label,
            "op_digest",
        );
        assert!(
            nullifier_stable,
            "{}: nullifier changed while holder_secret and approval_nonce were fixed",
            case.label
        );
        assert!(
            policy_stable,
            "{}: policy_version changed unexpectedly",
            case.label
        );

        assert!(
            opt_identity_direct::is_satisfied(&public, &witness),
            "{}: O2 R1CS must be satisfied",
            case.label
        );

        let mut prove_rng = StdRng::seed_from_u64(0x4239_0000 + case_index as u64);
        let proof = opt_identity_direct::prove(&artifacts.pk, &public, &witness, &mut prove_rng)
            .expect("O2 proof must be generated");
        let verify_ok = opt_identity_direct::verify_raw(&artifacts.vk, &public.as_vec(), &proof);
        assert!(verify_ok, "{}: O2 verifier must accept", case.label);

        println!(
            "O2_RANDOMIZATION {}: approval_tag_changed={} request_commit_changed={} op_digest_changed={} nullifier_stable={} r1cs=true proof=true verify={}",
            case.label,
            approval_tag_changed,
            request_commit_changed,
            op_digest_changed,
            nullifier_stable,
            verify_ok
        );
    }

    println!("O2_IDENTITY_RANDOMIZATION=PASS");
    println!("O2_TAG_RANDOMIZATION=PASS");
    println!("O2_REQUEST_RANDOMIZATION=PASS");
    println!("O2_NULLIFIER_STABILITY=PASS");
    println!("O2_REAL_PROOF_VERIFY=PASS");
}
